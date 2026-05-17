package server

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// Config holds all server configuration.
type Config struct {
	ListenAddr   string
	SharedSecret string

	// LDAP
	LDAPServer string
	LDAPPort   int
	LDAPUseTLS bool
	BaseDN     string
	Domain     string // NetBIOS domain name, e.g. "CONTOSO"
	UPNSuffix  string // UPN suffix for Azure MFA lookup, e.g. "contoso.com"

	// Azure MFA
	TenantID   string
	AppID      string
	Cert       *x509.Certificate
	PrivateKey *rsa.PrivateKey

	// Logging
	Debug bool // Log individual RADIUS attributes
}

// MFASession tracks a pending MFA challenge awaiting TOTP response.
type MFASession struct {
	SessionID string // Azure MFA session ID from BeginTwoWayAuthentication
	UPN       string
	ExpiresAt time.Time
}

// Server is the custom RADIUS server with LDAP + Azure MFA.
type Server struct {
	cfg      Config
	listener *net.UDPConn
	mfa      *MFAClient
	wg       sync.WaitGroup
	stopCh   chan struct{}

	// MFA challenge sessions (sessionKey -> session)
	mu       sync.Mutex
	sessions map[string]*MFASession
}

// New creates a new RADIUS server.
func New(cfg Config) (*Server, error) {
	mfa, err := NewMFAClient(cfg.TenantID, cfg.AppID, cfg.Cert, cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("create MFA client: %w", err)
	}

	return &Server{
		cfg:      cfg,
		mfa:      mfa,
		stopCh:   make(chan struct{}),
		sessions: make(map[string]*MFASession),
	}, nil
}

// Start begins listening for RADIUS requests.
func (s *Server) Start() error {
	addr, err := net.ResolveUDPAddr("udp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("resolve addr: %w", err)
	}

	s.listener, err = net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer s.listener.Close()

	// Start session cleanup goroutine
	go s.cleanupSessions()

	log.Printf("RADIUS server listening on %s", s.cfg.ListenAddr)

	buf := make([]byte, 4096)
	for {
		select {
		case <-s.stopCh:
			return nil
		default:
		}

		s.listener.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, remoteAddr, err := s.listener.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			select {
			case <-s.stopCh:
				return nil
			default:
				log.Printf("Read error: %v", err)
				continue
			}
		}

		// Copy packet data for concurrent processing
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		s.wg.Add(1)
		go s.handlePacket(pkt, remoteAddr)
	}
}

// Stop gracefully shuts down the server.
func (s *Server) Stop() {
	close(s.stopCh)
	if s.listener != nil {
		s.listener.Close()
	}
	s.wg.Wait()
}

// cleanupSessions removes expired MFA sessions periodically.
func (s *Server) cleanupSessions() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			now := time.Now()
			for k, sess := range s.sessions {
				if now.After(sess.ExpiresAt) {
					delete(s.sessions, k)
					log.Printf("Cleaned up expired MFA session for %s", sess.UPN)
				}
			}
			s.mu.Unlock()
		}
	}
}

// authResult holds the outcome of authentication processing.
type authResult struct {
	Code         radius.Code
	RejectMsg    string // Reply-Message for Access-Reject
	ChallengeMsg string // Reply-Message for Access-Challenge
	State        []byte // State attribute for Access-Challenge
}

func (s *Server) handlePacket(data []byte, remoteAddr *net.UDPAddr) {
	defer s.wg.Done()

	secret := []byte(s.cfg.SharedSecret)

	if s.cfg.Debug {
		log.Printf("[%s] Received %d bytes", remoteAddr, len(data))
	}

	// Parse the RADIUS packet
	pkt, err := radius.Parse(data, secret)
	if err != nil {
		log.Printf("[%s] Failed to parse RADIUS packet: %v", remoteAddr, err)
		return
	}

	// Only handle Access-Request
	if pkt.Code != radius.CodeAccessRequest {
		log.Printf("[%s] Ignoring non-Access-Request (code %d)", remoteAddr, pkt.Code)
		return
	}

	username := rfc2865.UserName_GetString(pkt)
	log.Printf("[%s] Access-Request for %s", remoteAddr, username)

	// Log all attributes when debug is enabled
	if s.cfg.Debug {
		for _, avp := range pkt.Attributes {
			log.Printf("[%s]   Attr type=%d len=%d value=%s", remoteAddr, avp.Type, len(avp.Attribute), hex.EncodeToString(avp.Attribute))
		}
	}

	// Authenticate
	result := s.authenticate(username, pkt)

	// Build response
	resp := pkt.Response(result.Code)

	switch result.Code {
	case radius.CodeAccessAccept:
		log.Printf("[%s] Access-Accept for %s", remoteAddr, username)

	case radius.CodeAccessReject:
		log.Printf("[%s] Access-Reject for %s: %s", remoteAddr, username, result.RejectMsg)
		if result.RejectMsg != "" {
			rfc2865.ReplyMessage_SetString(resp, result.RejectMsg)
		}

	case radius.CodeAccessChallenge:
		log.Printf("[%s] Access-Challenge for %s", remoteAddr, username)
		if result.ChallengeMsg != "" {
			rfc2865.ReplyMessage_SetString(resp, result.ChallengeMsg)
		}
		if result.State != nil {
			rfc2865.State_Set(resp, result.State)
		}
	}

	// Copy Proxy-State attributes from request to response (RFC 2865 Section 5.33)
	proxyStates, _ := rfc2865.ProxyState_Gets(pkt)
	for _, ps := range proxyStates {
		rfc2865.ProxyState_Add(resp, ps)
	}

	// Encode response — the library computes the correct Response Authenticator
	respBytes, err := resp.Encode()
	if err != nil {
		log.Printf("[%s] Failed to encode response: %v", remoteAddr, err)
		return
	}

	if s.cfg.Debug {
		log.Printf("[%s] Sending %d byte response (code=%d): %s",
			remoteAddr, len(respBytes), respBytes[0],
			hex.EncodeToString(respBytes[:min(40, len(respBytes))]))
	}

	_, err = s.listener.WriteToUDP(respBytes, remoteAddr)
	if err != nil {
		log.Printf("[%s] Failed to send response: %v", remoteAddr, err)
	}
}

func (s *Server) authenticate(username string, pkt *radius.Packet) authResult {
	// Normalize username: strip domain prefix (DOMAIN\user -> user)
	cleanUsername := username
	if idx := strings.Index(username, "\\"); idx >= 0 {
		cleanUsername = username[idx+1:]
	}
	// Strip UPN suffix if present (user@domain -> user)
	upnUsername := cleanUsername
	if idx := strings.Index(cleanUsername, "@"); idx >= 0 {
		upnUsername = cleanUsername[:idx]
	}
	upn := fmt.Sprintf("%s@%s", upnUsername, s.cfg.UPNSuffix)

	// Check for State attribute — presence indicates a challenge response
	state, _ := rfc2865.State_Lookup(pkt)
	password := rfc2865.UserPassword_GetString(pkt)

	if len(state) > 0 {
		// CHALLENGE RESPONSE: user is responding to our Access-Challenge with TOTP
		return s.handleChallengeResponse(cleanUsername, upn, string(state), password)
	}

	if password != "" {
		// PASSWORD MODE: User-Password present — use password+TOTP concatenation
		// This is the fallback for direct RADIUS clients that include credentials
		return s.handlePasswordAuth(cleanUsername, upn, password)
	}

	// NO PASSWORD, NO STATE: Initial request from NPS proxy (no credentials).
	// AD password was already validated by NPS locally via internal API.
	// We only need to handle the MFA second factor.
	return s.handleInitialRequest(cleanUsername, upn)
}

// handleInitialRequest processes the first Access-Request (no password, no state).
// Calls Azure MFA BeginTwoWayAuthentication with SyncCall=true.
// If push notification: blocks until user approves/denies, returns Accept/Reject directly.
// If TOTP challenge: returns Access-Challenge with State for second round.
func (s *Server) handleInitialRequest(username, upn string) authResult {
	log.Printf("  [%s] MFA check for %s (push with fallback to TOTP)", username, upn)

	// Get OAuth2 token
	token, err := s.mfa.getToken()
	if err != nil {
		log.Printf("  [%s] Failed to get MFA token: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA service unavailable"}
	}

	// Call BeginTwoWayAuthentication (SyncCall=true — blocks for push response)
	result, err := s.mfa.beginAuth(token, upn)
	if err != nil {
		log.Printf("  [%s] MFA failed: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA verification failed"}
	}

	// PUSH APPROVED: user tapped Approve on their phone
	if result.Approved {
		log.Printf("  [%s] Push approved", username)
		return authResult{Code: radius.CodeAccessAccept}
	}

	// TOTP CHALLENGE: need user to enter 6-digit code
	if result.Challenge {
		sessionKey := generateUUID()
		s.mu.Lock()
		s.sessions[sessionKey] = &MFASession{
			SessionID: result.SessionID,
			UPN:       upn,
			ExpiresAt: time.Now().Add(120 * time.Second),
		}
		s.mu.Unlock()

		log.Printf("  [%s] TOTP challenge issued", username)
		return authResult{
			Code:         radius.CodeAccessChallenge,
			ChallengeMsg: "Enter your 6-digit verification code from Microsoft Authenticator",
			State:        []byte(sessionKey),
		}
	}

	return authResult{Code: radius.CodeAccessReject, RejectMsg: "Unexpected MFA state"}
}

// handleChallengeResponse processes the second Access-Request (with State from our challenge).
// Extracts TOTP from User-Password and verifies via Azure MFA EndTwoWayAuthentication.
func (s *Server) handleChallengeResponse(username, upn, sessionKey, password string) authResult {
	log.Printf("  [%s] Challenge response received", username)

	// Look up and consume session (one-time use)
	s.mu.Lock()
	session, ok := s.sessions[sessionKey]
	if ok {
		delete(s.sessions, sessionKey)
	}
	s.mu.Unlock()

	if !ok {
		log.Printf("  [%s] Session not found or already consumed", username)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA session expired or invalid"}
	}

	if time.Now().After(session.ExpiresAt) {
		log.Printf("  [%s] Session expired", username)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA session expired"}
	}

	// In challenge-response, User-Password contains the TOTP code
	totp := strings.TrimSpace(password)
	if totp == "" {
		log.Printf("  [%s] No TOTP code in response", username)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "No verification code provided"}
	}

	// Validate TOTP is 6 numeric digits
	if len(totp) != 6 {
		log.Printf("  [%s] TOTP not 6 digits (len=%d)", username, len(totp))
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "Verification code must be 6 digits"}
	}
	for _, c := range totp {
		if c < '0' || c > '9' {
			return authResult{Code: radius.CodeAccessReject, RejectMsg: "Verification code must be numeric"}
		}
	}

	// Verify TOTP via Azure MFA API
	token, err := s.mfa.getToken()
	if err != nil {
		log.Printf("  [%s] Failed to get MFA token: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA service unavailable"}
	}

	err = s.mfa.endAuth(token, session.SessionID, totp)
	if err != nil {
		log.Printf("  [%s] MFA verification failed: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "Incorrect verification code"}
	}

	log.Printf("  [%s] MFA TOTP verified", username)
	return authResult{Code: radius.CodeAccessAccept}
}

// handlePasswordAuth processes requests where User-Password is present.
// This is the legacy flow for direct RADIUS clients that include credentials.
// Splits password into actual_password + TOTP (last 6 digits).
func (s *Server) handlePasswordAuth(username, upn, password string) authResult {
	log.Printf("  [%s] Password+TOTP mode", username)

	if len(password) < 7 {
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "Password too short (must include 6-digit TOTP)"}
	}

	actualPassword := password[:len(password)-6]
	totp := password[len(password)-6:]

	// Validate TOTP is numeric
	for _, c := range totp {
		if c < '0' || c > '9' {
			return authResult{Code: radius.CodeAccessReject, RejectMsg: "Last 6 characters must be numeric TOTP code"}
		}
	}

	// Step 1: LDAP auth
	ldapUser := fmt.Sprintf("%s\\%s", s.cfg.Domain, username)
	log.Printf("  [%s] LDAP bind as %s", username, ldapUser)
	if err := ldapAuth(s.cfg.LDAPServer, s.cfg.LDAPPort, s.cfg.LDAPUseTLS, ldapUser, actualPassword); err != nil {
		log.Printf("  [%s] LDAP auth failed: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "AD password incorrect"}
	}
	log.Printf("  [%s] LDAP auth OK", username)

	// Step 2: Azure MFA TOTP verification
	if err := s.mfa.VerifyTOTP(upn, totp); err != nil {
		log.Printf("  [%s] MFA TOTP failed: %v", username, err)
		return authResult{Code: radius.CodeAccessReject, RejectMsg: "MFA code incorrect"}
	}
	log.Printf("  [%s] MFA TOTP verified", username)

	return authResult{Code: radius.CodeAccessAccept}
}
