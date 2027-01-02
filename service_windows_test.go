//go:build windows

package main

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceImageArgs(t *testing.T) {
	exe := `C:\Program Files\webd-go.exe`
	cfg := `D:\共享 配置\web-go.conf`
	argv, err := windows.DecomposeCommandLine(serviceImagePath(exe, serviceArgs(cfg)))
	if err != nil || len(argv) != 4 || argv[0] != exe || argv[1] != "-service-run" {
		t.Fatal(argv, err)
	}
	if got, err := parseServiceConfig(argv[2:]); err != nil || got != cfg {
		t.Fatal(got, err)
	}
	for _, bad := range [][]string{nil, {"-c"}, {"-c", "relative"}, {"-x", cfg}, {"-c", cfg, "-c", cfg}} {
		if _, err := parseServiceConfig(bad); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestServiceLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "服务 配置.conf")
	h := webdService{config: cfg}
	args := []string{windowsServiceName}
	if _, code := h.Execute([]string{windowsServiceName, "-c", "other"}, nil, nil); code != 87 {
		t.Fatal(code)
	}
	if err := os.WriteFile(cfg, []byte("Webd.Root \""+filepath.ToSlash(dir)+"\"\nWebd.Listen 127.0.0.1:0\nWebd.Protocol http\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changes := make(chan svc.ChangeRequest, 1)
	states := make(chan svc.Status, 8)
	exit := make(chan uint32, 1)
	go func() { _, code := h.Execute(args, changes, states); exit <- code }()
	defer close(changes)
	expect := func(want svc.State) {
		t.Helper()
		select {
		case st := <-states:
			if st.State != want {
				t.Fatal(st)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("missing status", want)
		}
	}
	expect(svc.StartPending)
	expect(svc.Running)
	changes <- svc.ChangeRequest{Cmd: svc.Stop}
	expect(svc.StopPending)
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatal(code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timeout")
	}
	h.config = filepath.Join(dir, "missing.conf")
	if _, code := h.Execute(args, nil, states); code == 0 {
		t.Fatal("missing configuration accepted")
	}
	expect(svc.StartPending)
}

func TestParseServiceArgs(t *testing.T) {
	for _, tc := range []struct {
		args           []string
		known          bool
		action, config string
		bad            bool
	}{{nil, false, "", "", false}, {[]string{"service-install", "-c", "D:\\webd\\webd.conf"}, true, "service-install", "D:\\webd\\webd.conf", false}, {[]string{"service-start"}, true, "service-start", "", false}, {[]string{"service-remove"}, false, "", "", false}, {[]string{"service-install", "-x"}, true, "service-install", "", true}} {
		got, known, err := parseServiceArgs(tc.args)
		if known != tc.known || got.action != tc.action || got.config != tc.config || (err != nil) != tc.bad {
			t.Errorf("%v -> %#v %v %v", tc.args, got, known, err)
		}
	}
}
