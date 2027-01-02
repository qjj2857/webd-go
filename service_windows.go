//go:build windows

package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const windowsServiceName = "WebdGo"

type serviceCommand struct{ action, config string }

func parseServiceArgs(a []string) (serviceCommand, bool, error) {
	if len(a) == 0 {
		return serviceCommand{}, false, nil
	}
	x := strings.ToLower(a[0])
	switch x {
	case "service-install", "service-uninstall", "service-start", "service-stop":
	default:
		return serviceCommand{}, false, nil
	}
	c := serviceCommand{action: x}
	for i := 1; i < len(a); i++ {
		if a[i] == "-c" && i+1 < len(a) {
			c.config = a[i+1]
			i++
		} else {
			return c, true, fmt.Errorf("unexpected service argument %q", a[i])
		}
	}
	return c, true, nil
}
func serviceImagePath(config string) (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	exe, e = filepath.Abs(exe)
	if e != nil {
		return "", e
	}
	parts := []string{exe, "-service-run"}
	if config != "" {
		c, e := filepath.Abs(config)
		if e != nil {
			return "", e
		}
		parts = append(parts, "-c", c)
	}
	for i := range parts {
		parts[i] = `"` + strings.ReplaceAll(parts[i], `"`, `\"`) + `"`
	}
	return strings.Join(parts, " "), nil
}
func runServiceCommand(c serviceCommand) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(windowsServiceName)
	if c.action == "service-install" {
		if c.config == "" {
			return errors.New("service-install requires -c with a config file")
		}
		abs, er := filepath.Abs(c.config)
		if er != nil {
			return er
		}
		if _, er = os.Stat(abs); er != nil {
			return er
		}
		c.config = abs
		image, er := serviceImagePath(c.config)
		if er != nil {
			return er
		}
		cfg := mgr.Config{DisplayName: "webd-go 文件服务", Description: "webd-go 网页与 WebDAV 文件服务", StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, BinaryPathName: image, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS}
		if e == nil {
			defer s.Close()
			oldCfg, ce := s.Config()
			if ce != nil {
				return ce
			}
			cfg.ServiceStartName = oldCfg.ServiceStartName
			cfg.Password = oldCfg.Password
			cfg.Dependencies = oldCfg.Dependencies
			cfg.LoadOrderGroup = oldCfg.LoadOrderGroup
			cfg.SidType = oldCfg.SidType
			return s.UpdateConfig(cfg)
		}
		if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return e
		}
		s, e = m.CreateService(windowsServiceName, image, cfg)
		if e != nil {
			return e
		}
		return s.Close()
	}
	if e != nil {
		return e
	}
	defer s.Close()
	switch c.action {
	case "service-uninstall":
		st, er := s.Query()
		if er != nil {
			return er
		}
		if st.State != svc.Stopped {
			_, er = s.Control(svc.Stop)
			if er != nil && !errors.Is(er, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return er
			}
			deadline := time.Now().Add(30 * time.Second)
			for st.State != svc.Stopped && time.Now().Before(deadline) {
				time.Sleep(250 * time.Millisecond)
				st, er = s.Query()
				if er != nil {
					return er
				}
			}
			if st.State != svc.Stopped {
				return errors.New("service did not stop within 30 seconds")
			}
		}
		return s.Delete()
	case "service-start":
		return s.Start()
	case "service-stop":
		_, e = s.Control(svc.Stop)
		return e
	}
	return errors.New("unknown service command")
}

type webdService struct{}

func (webdService) Execute(a []string, r <-chan svc.ChangeRequest, out chan<- svc.Status) (bool, uint32) {
	stop := make(chan struct{})
	cfg := ""
	for i := 1; i+1 < len(a); i++ {
		if a[i] == "-c" {
			cfg = a[i+1]
		}
	}
	done := make(chan error, 1)
	ready := make(chan error, 1)
	go func() { err := runServiceServer(cfg, stop, ready); done <- err }()
	select {
	case err := <-ready:
		if err != nil {
			out <- svc.Status{State: svc.Stopped}
			return false, 1
		}
	case err := <-done:
		out <- svc.Status{State: svc.Stopped}
		if err != nil {
			return false, 1
		}
		return false, 0
	}
	out <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case req := <-r:
			if req.Cmd == svc.Interrogate {
				out <- req.CurrentStatus
			} else if req.Cmd == svc.Stop || req.Cmd == svc.Shutdown {
				out <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				close(stop)
				err := <-done
				out <- svc.Status{State: svc.Stopped}
				if err != nil {
					return false, 1
				}
				return false, 0
			}
		case err := <-done:
			out <- svc.Status{State: svc.Stopped}
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
func runServiceEntrypoint(a []string) error {
	os.Args = append([]string{os.Args[0]}, a...)
	return svc.Run(windowsServiceName, webdService{})
}
func runServiceServer(path string, stopping <-chan struct{}, ready chan<- error) error {
	cfg, e := loadConfigPath(path)
	if e != nil {
		ready <- e
		return e
	}
	return runServer(cfg, func(_ *Server, stop func()) { ready <- nil; <-stopping; stop() })
}
