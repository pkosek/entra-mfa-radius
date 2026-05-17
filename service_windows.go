//go:build windows

package main

import (
	"log"

	"golang.org/x/sys/windows/svc"

	"github.com/pkosek/entra-mfa-radius/server"
)

func isWindowsService() bool {
	is, err := svc.IsWindowsService()
	if err != nil {
		return false
	}
	return is
}

// mfaService implements svc.Handler for the Windows Service Control Manager.
type mfaService struct {
	srv *server.Server
}

func (s *mfaService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.srv.Start()
	}()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Println("Service started")

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				log.Println("Service stop requested")
				changes <- svc.Status{State: svc.StopPending}
				s.srv.Stop()
				return false, 0
			}
		case err := <-errCh:
			if err != nil {
				log.Printf("Server error: %v", err)
				return true, 1
			}
			return false, 0
		}
	}
}

func runService(srv *server.Server) {
	log.Printf("Starting as Windows service (%s)", serviceName)
	err := svc.Run(serviceName, &mfaService{srv: srv})
	if err != nil {
		log.Fatalf("Service run failed: %v", err)
	}
}
