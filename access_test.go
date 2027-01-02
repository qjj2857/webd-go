package main

import "testing"

func TestSharePermissionsAndPathResolution(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{
		Root: root,
		Groups: map[string][]string{
			"engineering": {"alice", "manager"},
			"leads":       {"manager"},
		},
		Shares: map[string]Share{
			"eng": {Name: "Engineering", Root: "departments/engineering"},
			"pub": {Name: "Public", Root: "public"},
		},
		Grants: []Grant{
			{Share: "eng", Subject: "@engineering", Perms: PermR | PermL},
			{Share: "eng", Subject: "manager", Perms: PermU | PermM},
			{Share: "pub", Subject: "@engineering", Perms: PermR | PermL},
		},
	}
	s := newServer(cfg)
	if p, ok := s.sharePermission("alice", "eng"); !ok || p != PermR|PermL {
		t.Fatalf("group permissions = %q, %v", p, ok)
	}
	if p, ok := s.sharePermission("manager", "eng"); !ok || p != PermR|PermL|PermU|PermM {
		t.Fatalf("combined permissions = %q, %v", p, ok)
	}
	if _, ok := s.sharePermission("outsider", "eng"); ok {
		t.Fatal("ungranted user received access")
	}
	physical, perms, ok := s.resolveShare("alice", "/eng/docs/file.docx")
	if !ok || perms != PermR|PermL || physical != "/departments/engineering/docs/file.docx" {
		t.Fatalf("resolveShare = %q %q %v", physical, perms, ok)
	}
	if _, _, ok := s.resolveShare("alice", "/unknown/file"); ok {
		t.Fatal("unknown share resolved")
	}
	if _, _, ok := s.resolveShare("outsider", "/eng/file"); ok {
		t.Fatal("unauthorized share resolved")
	}
}
