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
func serviceArgs(config string) []string { return []string{"-service-run", "-c", config} }
func serviceImagePath(exe string, args []string) string {
	parts := []string{syscall.EscapeArg(exe)}
	for _, arg := range args {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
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
	if e == nil {
		defer s.Close()
	}
	if c.action == "service-install" {
		if c.config == "" {
			return errors.New("service-install requires -c with a config file")
		}
		abs, er := filepath.Abs(c.config)
		if er != nil {
			return er
		}
		info, er := os.Stat(abs)
		if er != nil {
			return er
		}
		if !info.Mode().IsRegular() {
			return errors.New("service configuration must be a regular file")
		}
		exe, er := os.Executable()
		if er != nil {
			return er
		}
		args := serviceArgs(abs)
		cfg := mgr.Config{DisplayName: "webd-go 文件服务", Description: "webd-go 网页与 WebDAV 文件服务", StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS}
		if e == nil {
			cfg.BinaryPathName = serviceImagePath(exe, args)
			return updateExistingService(s, cfg)
		}
		if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return e
		}
		s, e = m.CreateService(windowsServiceName, exe, cfg, args...)
		if e != nil {
			return e
		}
		return s.Close()
	}
	if e != nil {
		return e
	}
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

type webdService struct{ config string }

// ImagePath arguments belong to the process, not to StartService.
func parseServiceConfig(a []string) (string, error) {
	if len(a) != 2 || a[0] != "-c" || !filepath.IsAbs(a[1]) {
		return "", errors.New("-service-run requires -c and an absolute configuration path")
	}
	return a[1], nil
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
		if st.State == svc.Stopped && want == svc.Running {
			return fmt.Errorf("service startup failed (Windows code %d)", st.Win32ExitCode)
		}
		if st.State == want {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not reach %v within %s", want, timeout)
}
func (h webdService) Execute(a []string, r <-chan svc.ChangeRequest, out chan<- svc.Status) (bool, uint32) {
	// SCM supplies the service name followed by optional transient arguments.
	if len(a) != 1 || !strings.EqualFold(a[0], windowsServiceName) || h.config == "" {
		return false, 87
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	ready := make(chan struct{}, 1)
	status := svc.Status{State: svc.StartPending, WaitHint: 30000, CheckPoint: 1}
	out <- status
	go func() { done <- runServiceServer(h.config, stop, ready) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ready:
			status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			out <- status
		case <-tick.C:
			if status.State != svc.Running {
				status.CheckPoint++
				out <- status
			}
		case req, ok := <-r:
			if !ok {
				r = nil
			}
			if req.Cmd == svc.Interrogate {
				out <- status
				continue
			}
			if (!ok || req.Cmd == svc.Stop || req.Cmd == svc.Shutdown) && status.State != svc.StopPending {
				ready = nil
				status = svc.Status{State: svc.StopPending, WaitHint: 30000, CheckPoint: 1}
				out <- status
				close(stop)
			}
		case err := <-done:
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
func runServiceEntrypoint(a []string) error {
	path, err := parseServiceConfig(a)
	if err != nil {
		return err
	}
	return svc.Run(windowsServiceName, webdService{config: path})
}
func runServiceServer(path string, stopping <-chan struct{}, ready chan<- struct{}) error {
	cfg, e := loadConfigPath(path)
	if e != nil {
		return e
	}
	return runServer(cfg, func(_ *Server, stop func()) { ready <- struct{}{}; <-stopping; stop() })
}
