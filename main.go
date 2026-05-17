package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"gopkg.in/natefinch/lumberjack.v2"

	"github.com/pkosek/entra-mfa-radius/server"
)

// Version is set at build time via -ldflags.
var Version = "dev"

const serviceName = "MfaRadius"

func main() {
	configPath := flag.String("config", "config.json", "Path to configuration file")
	showVersion := flag.Bool("version", false, "Show version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mfa-radius %s\n", Version)
		os.Exit(0)
	}

	// Resolve config path relative to executable directory
	cfgPath := resolveExePath(*configPath)

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Setup log rotation
	setupLogging(cfg)

	log.Printf("mfa-radius %s", Version)

	// Validate required config
	if cfg.LDAP.UPNSuffix == "" {
		log.Fatal("ldap.upn_suffix is required (e.g. \"contoso.com\")")
	}
	if cfg.Server.SharedSecret == "" {
		log.Fatal("server.shared_secret is required")
	}
	if cfg.MFA.TenantID == "" {
		log.Fatal("mfa.tenant_id is required")
	}

	// Load certificate
	certPath := cfg.MFA.CertPath
	if !filepath.IsAbs(certPath) {
		certPath = resolveExePath(certPath)
	}
	cert, privateKey, err := loadPFX(certPath, cfg.MFA.CertPassword)
	if err != nil {
		log.Fatalf("Failed to load certificate: %v", err)
	}
	log.Printf("Loaded certificate: %s (expires %s)", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))

	// Create server
	srv, err := server.New(server.Config{
		ListenAddr:   cfg.Server.ListenAddr,
		SharedSecret: cfg.Server.SharedSecret,

		LDAPServer: cfg.LDAP.Server,
		LDAPPort:   cfg.LDAP.Port,
		LDAPUseTLS: cfg.LDAP.UseTLS,
		BaseDN:     cfg.LDAP.BaseDN,
		Domain:     cfg.LDAP.Domain,
		UPNSuffix:  cfg.LDAP.UPNSuffix,

		TenantID:   cfg.MFA.TenantID,
		AppID:      cfg.MFA.AppID,
		Cert:       cert,
		PrivateKey: privateKey,

		Debug: cfg.Log.Debug,
	})
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	// Run as Windows service or interactive console
	if isWindowsService() {
		runService(srv)
	} else {
		runConsole(srv, cfg)
	}
}

// runConsole runs the server interactively with signal handling.
func runConsole(srv *server.Server, cfg *Config) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Println("Shutting down...")
		srv.Stop()
	}()

	log.Printf("Listening on %s (console mode)", cfg.Server.ListenAddr)
	if err := srv.Start(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// setupLogging configures log output with file rotation.
func setupLogging(cfg *Config) {
	logPath := cfg.Log.Path
	if logPath == "" {
		logPath = resolveExePath("mfa-radius.log")
	} else if !filepath.IsAbs(logPath) {
		logPath = resolveExePath(logPath)
	}

	maxSize := cfg.Log.MaxSizeMB
	if maxSize <= 0 {
		maxSize = 10
	}
	maxBackups := cfg.Log.MaxBackups
	if maxBackups <= 0 {
		maxBackups = 5
	}
	maxAge := cfg.Log.MaxAgeDays
	if maxAge <= 0 {
		maxAge = 90
	}

	lj := &lumberjack.Logger{
		Filename:   logPath,
		MaxSize:    maxSize,    // megabytes
		MaxBackups: maxBackups, // number of old files to keep
		MaxAge:     maxAge,     // days
		Compress:   true,
	}

	// Use a writer that always writes to the log file first, then best-effort to stderr.
	// io.MultiWriter fails on first error — in Windows service mode, os.Stderr is
	// unavailable, which would prevent the log file from being written.
	log.SetOutput(&logWriter{file: lj, stderr: os.Stderr})
	log.SetFlags(log.LstdFlags)
}

// logWriter writes to the log file first, then best-effort to stderr.
// This ensures logging works in Windows service mode where stderr is unavailable.
type logWriter struct {
	file   io.Writer
	stderr io.Writer
}

func (w *logWriter) Write(p []byte) (n int, err error) {
	n, err = w.file.Write(p)
	if w.stderr != nil {
		w.stderr.Write(p) // best-effort, ignore error
	}
	return
}

// resolveExePath resolves a relative path against the executable's directory.
// This ensures config/cert paths work correctly when running as a Windows service
// (where the working directory may differ from the exe location).
func resolveExePath(rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	exe, err := os.Executable()
	if err != nil {
		return rel
	}
	return filepath.Join(filepath.Dir(exe), rel)
}

// Config represents the JSON configuration file.
type Config struct {
	Server struct {
		ListenAddr   string `json:"listen_addr"`
		SharedSecret string `json:"shared_secret"`
	} `json:"server"`
	LDAP struct {
		Server    string `json:"server"`
		Port      int    `json:"port"`
		UseTLS    bool   `json:"use_tls"`
		BaseDN    string `json:"base_dn"`
		Domain    string `json:"domain"`
		UPNSuffix string `json:"upn_suffix"`
	} `json:"ldap"`
	MFA struct {
		TenantID     string `json:"tenant_id"`
		AppID        string `json:"app_id"`
		CertPath     string `json:"cert_path"`
		CertPassword string `json:"cert_password"`
	} `json:"mfa"`
	Log struct {
		Path       string `json:"path"`
		MaxSizeMB  int    `json:"max_size_mb"`
		MaxBackups int    `json:"max_backups"`
		MaxAgeDays int    `json:"max_age_days"`
		Debug      bool   `json:"debug"`
	} `json:"log"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	// Defaults
	if cfg.Server.ListenAddr == "" {
		cfg.Server.ListenAddr = ":1812"
	}
	if cfg.LDAP.Port == 0 {
		cfg.LDAP.Port = 389
	}
	if cfg.MFA.AppID == "" {
		// Default: well-known Azure Multi-Factor Auth Client service principal
		cfg.MFA.AppID = "981f26a1-7f43-403b-a875-f8b09b8cd720"
	}
	if cfg.MFA.CertPath == "" {
		cfg.MFA.CertPath = "cert.pfx"
	}
	return &cfg, nil
}

func loadPFX(path, password string) (*x509.Certificate, *rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read PFX: %w", err)
	}

	privateKey, cert, err := decodePFX(data, password)
	if err != nil {
		return nil, nil, fmt.Errorf("decode PFX: %w", err)
	}

	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("certificate key is not RSA")
	}

	return cert, rsaKey, nil
}
