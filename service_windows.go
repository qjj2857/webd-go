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
	"syscall"
	"time"
	"unsafe"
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
		parts[i] = syscall.EscapeArg(parts[i])
	}
	return strings.Join(parts, " "), nil
}
func updateExistingService(s *mgr.Service, c mgr.Config) error {
	name, e := windows.UTF16PtrFromString(c.DisplayName)
	if e != nil {
		return e
	}
	desc, e := windows.UTF16PtrFromString(c.Description)
	if e != nil {
		return e
	}
	path, e := windows.UTF16PtrFromString(c.BinaryPathName)
	if e != nil {
		return e
	}
	if e = windows.ChangeServiceConfig(s.Handle, c.ServiceType, c.StartType, c.ErrorControl, path, nil, nil, nil, nil, nil, name); e != nil {
		return e
	}
	description := windows.SERVICE_DESCRIPTION{Description: desc}
	return windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_DESCRIPTION, (*byte)(unsafe.Pointer(&description)))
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
			return updateExistingService(s, cfg)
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
		if e = stopService(s, 30*time.Second); e != nil {
			return e
		}
		return s.Delete()
	case "service-start":
		st, er := s.Query()
		if er != nil {
			return er
		}
		if st.State == svc.Running {
			return nil
		}
		if st.State != svc.StartPending {
			if er = s.Start(); er != nil {
				return er
			}
		}
		return waitServiceState(s, svc.Running, 30*time.Second)
	case "service-stop":
		return stopService(s, 30*time.Second)
	}
	return errors.New("unknown service command")
}

type webdService struct{}

func parseSCMConfigArgs(a []string) (string, error) {
	if len(a) == 0 {
		return "", errors.New("missing SCM service name")
	}
	if a[0] != windowsServiceName {
		return "", fmt.Errorf("unexpected SCM service %q", a[0])
	}
	cfg := ""
	for i := 1; i < len(a); i++ {
		switch a[i] {
		case "-service-run":
			if i != 1 {
				return "", errors.New("unexpected service mode argument")
			}
		case "-c":
			if cfg != "" || i+1 >= len(a) || a[i+1] == "" {
				return "", errors.New("service -c requires one config path")
			}
			cfg = a[i+1]
			i++
		default:
			return "", fmt.Errorf("unexpected SCM argument %q", a[i])
		}
	}
	return cfg, nil
}
func stopService(s *mgr.Service, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, e := s.Query()
		if e != nil {
			return e
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
		case svc.StartPending:
		case svc.Running:
			_, e = s.Control(svc.Stop)
			if e != nil && !errors.Is(e, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(e, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
				return e
			}
		default:
			return fmt.Errorf("cannot stop service in state %v", st.State)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not stop within %s", timeout)
}
func waitServiceState(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, e := s.Query()
		if e != nil {
			return e
		}
		if st.State == want {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not reach %v within %s", want, timeout)
}
func (webdService) Execute(a []string, r <-chan svc.ChangeRequest, out chan<- svc.Status) (bool, uint32) {
	stop := make(chan struct{})
	cfg, parseErr := parseSCMConfigArgs(a)
	if parseErr != nil {
		out <- svc.Status{State: svc.Stopped, Win32ExitCode: 87}
		return false, 87
	}
	out <- svc.Status{State: svc.StartPending, WaitHint: 30000, CheckPoint: 1}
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
				out <- svc.Status{State: svc.StopPending, WaitHint: 30000, CheckPoint: 1}
				close(stop)
				ticker := time.NewTicker(5 * time.Second)
				checkpoint := uint32(1)
				var err error
				waiting := true
				for waiting {
					select {
					case err = <-done:
						waiting = false
					case <-ticker.C:
						checkpoint++
						out <- svc.Status{State: svc.StopPending, WaitHint: 30000, CheckPoint: checkpoint}
					}
				}
				ticker.Stop()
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
