//go:build !windows

package main

import "github.com/pkosek/entra-mfa-radius/server"

func isWindowsService() bool {
	return false
}

func runService(_ *server.Server) {
	panic("Windows service mode is not available on this platform")
}
