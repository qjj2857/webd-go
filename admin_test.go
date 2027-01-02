package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminOverviewRequiresExplicitAdmin(t *testing.T) {
	s := newServer(&Config{
		Root: t.TempDir(), Guest: 0,
		Users: []User{
			{Name: "staff", Pass: "staff-pass", Perms: PermR | PermL | PermM},
			{Name: "admin", Pass: "admin-pass", Perms: PermR | PermL},
		},
		Admins: []string{"admin"},
		Groups: map[string][]string{"engineering": {"staff"}},
		Shares: map[string]Share{"eng": {Name: "Engineering", Root: "engineering"}},
	})
	for _, tc := range []struct {
		name, user, pass string
		want             int
	}{
		{"anonymous", "", "", 401},
		{"file manager is not admin", "staff", "staff-pass", 403},
		{"explicit admin", "admin", "admin-pass", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/admin/overview", nil)
			if tc.user != "" {
				req.SetBasicAuth(tc.user, tc.pass)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
			if tc.want == 200 {
				var payload map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(w.Body.String(), "admin-pass") || strings.Contains(w.Body.String(), "staff-pass") {
					t.Fatal("admin overview leaked credentials")
				}
			}
		})
	}
}

func TestMeAndListExposeIsAdminFlag(t *testing.T) {
	s := newServer(&Config{
		Root: t.TempDir(), Guest: 0,
		Users: []User{
			{Name: "staff", Pass: "pw", Perms: PermR | PermL},
			{Name: "admin", Pass: "pw", Perms: PermR | PermL},
		},
		Admins: []string{"admin"},
	})
	for _, tc := range []struct {
		user string
		want bool
	}{{"staff", false}, {"admin", true}} {
		for _, target := range []string{"/api/me", "/api/list?path=/"} {
			req := httptest.NewRequest("GET", target, nil)
			req.SetBasicAuth(tc.user, "pw")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("%s %s = %d %s", tc.user, target, w.Code, w.Body.String())
			}
			var payload struct {
				IsAdmin bool `json:"is_admin"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.IsAdmin != tc.want {
				t.Fatalf("%s %s is_admin=%v want %v body=%s", tc.user, target, payload.IsAdmin, tc.want, w.Body.String())
			}
		}
	}
}

func TestAdminValidationRejectsCaseCollidingUsersAndAtPrefix(t *testing.T) {
	for _, name := range []string{"@g", "@private", "@shared", "@users"} {
		if validAdminName(name) {
			t.Fatalf("validAdminName(%q) = true, want false", name)
		}
	}
	base := func() adminConfigInput {
		return adminConfigInput{
			Users:  []adminConfigUser{{Name: "alice", Perms: "rl"}, {Name: "admin", Perms: "rl"}},
			Groups: map[string][]string{},
			Shares: []adminConfigShare{},
			Grants: []adminConfigGrant{},
			Admins: []string{"admin"},
		}
	}
	in := base()
	in.Users = append(in.Users, adminConfigUser{Name: "Bob", Perms: "rl"}, adminConfigUser{Name: "bob", Perms: "rl"})
	if err := validateAdminInput(in); err == nil {
		t.Fatal("case-insensitive duplicate users were accepted")
	}
	in = base()
	in.Users = append(in.Users, adminConfigUser{Name: "@g", Perms: "rl"})
	if err := validateAdminInput(in); err == nil {
		t.Fatal("@-prefixed user was accepted")
	}
	in = base()
	in.Groups["@g"] = []string{"alice"}
	if err := validateAdminInput(in); err == nil {
		t.Fatal("@-prefixed group was accepted")
	}
	in = base()
	in.Shares = append(in.Shares, adminConfigShare{ID: "@private", Name: "Private", Root: "private"})
	if err := validateAdminInput(in); err == nil {
		t.Fatal("@-prefixed share ID was accepted")
	}
}
