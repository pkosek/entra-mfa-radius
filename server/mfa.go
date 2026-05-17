package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	mfaBeginURL = "https://strongauthenticationservice.auth.microsoft.com/StrongAuthenticationService.svc/Connector/BeginTwoWayAuthentication"
	mfaEndURL   = "https://strongauthenticationservice.auth.microsoft.com/StrongAuthenticationService.svc/Connector/EndTwoWayAuthentication"
	mfaScope    = "https://adnotifications.windowsazure.com/StrongAuthenticationService.svc/Connector/.default"
)

// BeginAuthResult holds the outcome of BeginTwoWayAuthentication.
type BeginAuthResult struct {
	Approved  bool   // Push was approved (auth=true, value=Success) — SyncCall blocked until user responded
	Challenge bool   // TOTP challenge mode (auth=challenge, value=Success) — need to call EndAuth with TOTP
	SessionID string // Azure MFA session ID (set in both modes)
}

// MFAClient handles Azure MFA API calls.
type MFAClient struct {
	tenantID   string
	appID      string
	cert       *x509.Certificate
	privateKey *rsa.PrivateKey
	httpClient *http.Client

	// Token cache
	mu          sync.Mutex
	accessToken string
	tokenExpiry time.Time
}

// NewMFAClient creates a new Azure MFA client.
func NewMFAClient(tenantID, appID string, cert *x509.Certificate, key *rsa.PrivateKey) (*MFAClient, error) {
	return &MFAClient{
		tenantID:   tenantID,
		appID:      appID,
		cert:       cert,
		privateKey: key,
		httpClient: &http.Client{Timeout: 65 * time.Second}, // 65s to cover MFA push timeout (~60s)
	}, nil
}

// VerifyTOTP performs the two-step Azure MFA verification:
// 1. BeginTwoWayAuthentication → gets challenge + SessionId
// 2. EndTwoWayAuthentication → submits TOTP → true/false
func (m *MFAClient) VerifyTOTP(upn, totp string) error {
	token, err := m.getToken()
	if err != nil {
		return fmt.Errorf("get token: %w", err)
	}

	// Step 1: Begin
	result, err := m.beginAuth(token, upn)
	if err != nil {
		return fmt.Errorf("begin auth: %w", err)
	}

	// If push was approved, no TOTP needed
	if result.Approved {
		return nil
	}

	// Step 2: End with TOTP
	if err := m.endAuth(token, result.SessionID, totp); err != nil {
		return fmt.Errorf("end auth: %w", err)
	}

	return nil
}

func (m *MFAClient) getToken() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Return cached token if still valid (with 60s buffer)
	if m.accessToken != "" && time.Now().Before(m.tokenExpiry.Add(-60*time.Second)) {
		return m.accessToken, nil
	}

	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", m.tenantID)

	// Build JWT client assertion
	jwt, err := m.buildJWT(tokenURL)
	if err != nil {
		return "", fmt.Errorf("build JWT: %w", err)
	}

	// Request token
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {m.appID},
		"scope":                 {mfaScope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {jwt},
	}

	resp, err := m.httpClient.PostForm(tokenURL, form)
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("token request failed (%d): %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}

	m.accessToken = tokenResp.AccessToken
	m.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)

	return m.accessToken, nil
}

func (m *MFAClient) buildJWT(audience string) (string, error) {
	now := time.Now().UTC()

	// x5t = base64(sha1(cert DER)) — certificate thumbprint for Azure AD
	x5t := base64.StdEncoding.EncodeToString(sha1Sum(m.cert.Raw))

	header := map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"x5t": x5t,
	}

	payload := map[string]interface{}{
		"aud": audience,
		"iss": m.appID,
		"sub": m.appID,
		"jti": generateUUID(),
		"nbf": now.Unix(),
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	}

	headerJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(payload)

	// Standard Base64 (not URL-safe) with padding trimmed — matches what Azure expects
	b64Header := strings.TrimRight(base64.StdEncoding.EncodeToString(headerJSON), "=")
	b64Payload := strings.TrimRight(base64.StdEncoding.EncodeToString(payloadJSON), "=")

	sigInput := b64Header + "." + b64Payload

	hash := sha256.Sum256([]byte(sigInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privateKey, crypto.SHA256, hash[:])
	if err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}

	b64Sig := strings.TrimRight(base64.StdEncoding.EncodeToString(sig), "=")

	return sigInput + "." + b64Sig, nil
}

func (m *MFAClient) beginAuth(token, upn string) (*BeginAuthResult, error) {
	contextID := generateUUID()

	xmlBody := fmt.Sprintf(`<BeginTwoWayAuthenticationRequest>
  <Version>1.0</Version>
  <UserPrincipalName>%s</UserPrincipalName>
  <Lcid>en-us</Lcid>
  <AuthenticationMethodProperties xmlns:a="http://schemas.microsoft.com/2003/10/Serialization/Arrays">
    <a:KeyValueOfstringstring><a:Key>OverrideVoiceOtp</a:Key><a:Value>false</a:Value></a:KeyValueOfstringstring>
    <a:KeyValueOfstringstring><a:Key>OverrideNumberMatchingWithOTP</a:Key><a:Value>false</a:Value></a:KeyValueOfstringstring>
  </AuthenticationMethodProperties>
  <ContextId>%s</ContextId>
  <SyncCall>true</SyncCall>
  <RequireUserMatch>true</RequireUserMatch>
  <CallerName>radius</CallerName>
  <CallerIP>UNKNOWN:</CallerIP>
</BeginTwoWayAuthenticationRequest>`, escapeXML(upn), contextID)

	req, err := http.NewRequest("POST", mfaBeginURL, strings.NewReader(xmlBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "AzureMfaNpsExt")

	log.Printf("    BeginTwoWayAuthentication for %s (SyncCall=true, will block for push)...", upn)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("begin request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read begin response: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("begin failed (%d): %s", resp.StatusCode, string(body))
	}

	// Parse XML response
	bodyStr := string(body)
	sessionID := extractXMLValue(bodyStr, "SessionId")
	authResult := extractXMLValue(bodyStr, "AuthenticationResult")
	resultValue := extractXMLValue(bodyStr, "Value")

	log.Printf("    BeginAuth response: auth=%s value=%s sessionId=%s",
		authResult, resultValue, truncate(sessionID, 12))

	if sessionID == "" {
		return nil, fmt.Errorf("no SessionId in begin response")
	}

	// auth=true, value=Success → push was approved by user
	if authResult == "true" && resultValue == "Success" {
		return &BeginAuthResult{
			Approved:  true,
			SessionID: sessionID,
		}, nil
	}

	// auth=challenge, value=Success → TOTP challenge mode (need EndAuth with code)
	if authResult == "challenge" && resultValue == "Success" {
		return &BeginAuthResult{
			Challenge: true,
			SessionID: sessionID,
		}, nil
	}

	// auth=false → user denied or timed out
	if authResult == "false" {
		errDetail := extractXMLValue(bodyStr, "Error")
		return nil, fmt.Errorf("MFA denied: value=%s error=%s", resultValue, errDetail)
	}

	return nil, fmt.Errorf("unexpected begin result: auth=%s value=%s body=%s",
		authResult, resultValue, truncate(bodyStr, 200))
}

// truncate returns s truncated to n characters.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func (m *MFAClient) endAuth(token, sessionID, otp string) error {
	xmlBody := fmt.Sprintf(`<EndTwoWayAuthenticationRequest>
  <Version>1.0</Version>
  <SessionId>%s</SessionId>
  <AdditionalAuthData>%s</AdditionalAuthData>
</EndTwoWayAuthenticationRequest>`, escapeXML(sessionID), escapeXML(otp))

	req, err := http.NewRequest("POST", mfaEndURL, strings.NewReader(xmlBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "AzureMfaNpsExt")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("end request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read end response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("end failed (%d): %s", resp.StatusCode, string(body))
	}

	bodyStr := string(body)
	authResult := extractXMLValue(bodyStr, "AuthenticationResult")
	resultValue := extractXMLValue(bodyStr, "Value")

	if authResult != "true" || resultValue != "Success" {
		errMsg := extractXMLValue(bodyStr, "Error")
		return fmt.Errorf("MFA verification failed: auth=%s value=%s error=%s", authResult, resultValue, errMsg)
	}

	return nil
}

// extractXMLValue is a simple XML value extractor for known tags.
// We avoid full XML parsing since responses are simple and well-known.
func extractXMLValue(xml, tag string) string {
	start := "<" + tag + ">"
	end := "</" + tag + ">"
	idx := strings.Index(xml, start)
	if idx < 0 {
		return ""
	}
	idx += len(start)
	endIdx := strings.Index(xml[idx:], end)
	if endIdx < 0 {
		return ""
	}
	return xml[idx : idx+endIdx]
}

// escapeXML escapes special characters for safe interpolation into XML strings.
func escapeXML(s string) string {
	var buf bytes.Buffer
	xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
