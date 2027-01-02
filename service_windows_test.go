//go:build windows

package main

import (
	"strings"
	"testing"
)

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
	path, err := serviceImagePath(`C:\\webd\\webd.conf`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(path, `"-c" "C:\webd\webd.conf"`) {
		t.Fatalf("image path %q", path)
	}
}
