package server

import (
	"crypto/tls"
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// ldapAuth validates credentials by performing an LDAP simple bind.
// bindUser should be in DOMAIN\user format.
func ldapAuth(server string, port int, useTLS bool, bindUser, password string) error {
	addr := fmt.Sprintf("%s:%d", server, port)

	var conn *ldap.Conn
	var err error

	if useTLS {
		conn, err = ldap.DialTLS("tcp", addr, &tls.Config{
			InsecureSkipVerify: true, // Internal AD cert
		})
	} else {
		conn, err = ldap.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("LDAP connect to %s: %w", addr, err)
	}
	defer conn.Close()

	// Simple bind with domain\user + password
	if err := conn.Bind(bindUser, password); err != nil {
		return fmt.Errorf("LDAP bind failed: %w", err)
	}

	return nil
}
