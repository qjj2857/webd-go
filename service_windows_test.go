//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestParseSCMConfigArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
		bad  bool
	}{{[]string{"WebdGo", "-service-run", "-c", `C:\web\web-go.conf`}, `C:\web\web-go.conf`, false}, {[]string{"WebdGo", "-service-run"}, "", false}, {[]string{"Other", "-c", "x"}, "", true}, {[]string{"WebdGo", "-service-run", "-c"}, "", true}, {[]string{"WebdGo", "-service-run", "-x"}, "", true}, {[]string{"WebdGo", "-service-run", "-c", "a", "-c", "b"}, "", true}} {
		got, e := parseSCMConfigArgs(tc.args)
		if (e != nil) != tc.bad || got != tc.want {
			t.Errorf("%q => %q, %v", tc.args, got, e)
		}
	}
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
	path, err := serviceImagePath(`C:\Program Files\webd\web-go.conf`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(path, `-service-run -c "C:\Program Files\webd\web-go.conf"`) {
		t.Fatalf("image path %q", path)
	}
}
