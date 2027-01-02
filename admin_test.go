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
