package main

import (
	"path"
	"path/filepath"
	"strings"
)

func cloneGroups(src map[string][]string) map[string][]string {
	dst := make(map[string][]string, len(src))
	for k, v := range src {
		dst[k] = append([]string(nil), v...)
	}
	return dst
}

func cloneShares(src map[string]Share) map[string]Share {
	dst := make(map[string]Share, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (s *Server) sharePermission(user, shareID string) (Perm, bool) {
	live := s.live.Load()
	if live == nil {
		return 0, false
	}
	if _, ok := live.shares[shareID]; !ok {
		return 0, false
	}
	groups := map[string]bool{}
	for group, members := range live.groups {
		for _, member := range members {
			if member == user {
				groups[group] = true
			}
		}
	}
	var perms Perm
	for _, grant := range live.grants {
		if grant.Share != shareID {
			continue
		}
		if grant.Subject == user || strings.HasPrefix(grant.Subject, "@") && groups[strings.TrimPrefix(grant.Subject, "@")] {
			perms |= grant.Perms
		}
	}
	return perms, perms != 0
}

func (s *Server) resolveShare(user, virtual string) (string, Perm, bool) {
	live := s.live.Load()
	if live == nil {
		return "", 0, false
	}
	for _, part := range strings.Split(strings.ReplaceAll(virtual, "\\", "/"), "/") {
		if part == ".." {
			return "", 0, false
		}
	}
	clean := strings.Trim(path.Clean("/"+strings.TrimPrefix(virtual, "/")), "/")
	if clean == "" || clean == "." {
		return "", 0, false
	}
	shareID, rest, found := strings.Cut(clean, "/")
	share, ok := live.shares[shareID]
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

func (s *Server) resolveUserPath(user, virtual string, base Perm) (rel string, full string, perms Perm, code int) {
	live := s.live.Load()
	if live == nil || len(live.shares) == 0 {
		rel, full, code = s.resolve(virtual, base)
		return rel, full, base, code
	}
	physical, sharePerm, ok := s.resolveShare(user, virtual)
	if !ok {
		return "", "", 0, 404
	}
	perms = base & sharePerm
	if perms == 0 {
		return "", "", 0, 403
	}
	rel, full, code = s.resolve("/"+physical, perms)
	return rel, full, perms, code
}

func (s *Server) effectivePerm(user string, base Perm) Perm {
	live := s.live.Load()
	if live == nil || len(live.shares) == 0 {
		return base
	}
	var all Perm
	for id := range live.shares {
		p, _ := s.sharePermission(user, id)
		all |= p
	}
	return base & all
}
