package main

import (
	"path"
	"path/filepath"
	"strings"
)

// sharePermission resolves a user/group grant for a configured share. Groups
// map to user names; direct user grants use the username as the subject.
func (s *Server) sharePermission(user, shareID string) (Perm, bool) {
	if len(s.cfg.Shares) == 0 {
		return 0, false
	}
	if _, ok := s.cfg.Shares[shareID]; !ok {
		return 0, false
	}
	groups := map[string]bool{}
	for group, members := range s.cfg.Groups {
		for _, member := range members {
			if member == user {
				groups[group] = true
			}
		}
	}
	var perms Perm
	for _, grant := range s.cfg.Grants {
		if grant.Share != shareID {
			continue
		}
		if grant.Subject == user || strings.HasPrefix(grant.Subject, "@") && groups[strings.TrimPrefix(grant.Subject, "@")] {
			perms |= grant.Perms
		}
	}
	return perms, perms != 0
}

// resolveShare maps a virtual path /shareID/relative/path to an existing
// physical location under the configured server root.
func (s *Server) resolveShare(user, virtual string) (string, Perm, bool) {
	clean := strings.Trim(path.Clean("/"+strings.TrimPrefix(virtual, "/")), "/")
	if clean == "" || clean == "." {
		return "", 0, false
	}
	shareID, rest, found := strings.Cut(clean, "/")
	share, ok := s.cfg.Shares[shareID]
	if !ok {
		return "", 0, false
	}
	perms, allowed := s.sharePermission(user, shareID)
	if !allowed {
		return "", 0, false
	}
	physicalRoot := share.Root
	if !filepath.IsAbs(physicalRoot) {
		physicalRoot = filepath.Join(s.root, filepath.FromSlash(physicalRoot))
	}
	relRoot, err := filepath.Rel(s.root, physicalRoot)
	if err != nil || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relRoot) {
		return "", 0, false
	}
	physical := filepath.ToSlash(relRoot)
	if found && rest != "" {
		physical = path.Join(physical, rest)
	}
	return physical, perms, true
}

func (s *Server) effectivePerm(user string, base Perm) Perm {
	if len(s.cfg.Shares) == 0 {
		return base
	}
	var all Perm
	for id := range s.cfg.Shares {
		p, _ := s.sharePermission(user, id)
		all |= p
	}
	return base & all
}
