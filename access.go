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

func validShareFolderName(id string, sh Share) string {
	name := strings.TrimSpace(sh.Name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\r\n\x00") {
		return id
	}
	return name
}

// buildShareFolders chooses the folder names visible to one user. A share's
// display name is used only when it cannot collide with another authorized
// share's ID or folder name; otherwise the unambiguous share ID is kept.
func buildShareFolders(shares map[string]Share, ids []string) map[string]string {
	folders := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return folders
	}
	reservedIDs := make(map[string]bool, len(ids))
	for _, id := range ids {
		reservedIDs[id] = true
	}
	for _, id := range ids {
		folder := validShareFolderName(id, shares[id])
		if folder != id && reservedIDs[folder] {
			folder = id
		}
		folders[id] = folder
	}
	counts := make(map[string]int, len(ids))
	for _, id := range ids {
		counts[folders[id]]++
	}
	for _, id := range ids {
		if counts[folders[id]] > 1 {
			folders[id] = id
		}
	}
	return folders
}

// shareFolders returns the display folder name for every share authorized to
// user. Direct share-ID URLs remain accepted for compatibility.
func (s *Server) shareFolders(user string) map[string]string {
	live := s.live.Load()
	if live == nil || len(live.shares) == 0 {
		return nil
	}
	ids := make([]string, 0, len(live.shares))
	for id := range live.shares {
		if p, ok := s.sharePermission(user, id); ok && p != 0 {
			ids = append(ids, id)
		}
	}
	return buildShareFolders(live.shares, ids)
}

// normalizeVirtualPath validates a web/WebDAV virtual path and returns it
// cleaned, slash separated and without a leading slash. The empty string is
// the virtual root.
func normalizeVirtualPath(virtual string) (string, bool) {
	v := strings.ReplaceAll(virtual, "\\", "/")
	for _, part := range strings.Split(v, "/") {
		if part == ".." {
			return "", false
		}
	}
	clean := strings.Trim(path.Clean("/"+strings.TrimPrefix(v, "/")), "/")
	if clean == "." {
		clean = ""
	}
	return clean, true
}

func (s *Server) resolveShareInfo(user, virtual string) (shareID, rest, rootRel, physical string, perms Perm, ok bool) {
	live := s.live.Load()
	if live == nil {
		return "", "", "", "", 0, false
	}
	clean, valid := normalizeVirtualPath(virtual)
	if !valid || clean == "" {
		return "", "", "", "", 0, false
	}
	first, rest, _ := strings.Cut(clean, "/")
	shareID = first
	share, ok := live.shares[shareID]
	perms, allowed := s.sharePermission(user, shareID)
	if !ok || !allowed {
		shareID = ""
		for id, folder := range s.shareFolders(user) {
			if folder == first {
				shareID = id
				break
			}
		}
		if shareID == "" {
			return "", "", "", "", 0, false
		}
		share, ok = live.shares[shareID]
		if !ok {
			return "", "", "", "", 0, false
		}
		perms, allowed = s.sharePermission(user, shareID)
		if !allowed {
			return "", "", "", "", 0, false
		}
	}
	physicalRoot := share.Root
	if !filepath.IsAbs(physicalRoot) {
		physicalRoot = filepath.Join(s.root, filepath.FromSlash(physicalRoot))
	}
	relRoot, err := filepath.Rel(s.root, physicalRoot)
	if err != nil || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relRoot) {
		return "", "", "", "", 0, false
	}
	rootRel = filepath.ToSlash(relRoot)
	if rootRel == "." {
		rootRel = ""
	}
	physical = rootRel
	if rest != "" {
		if physical == "" {
			physical = rest
		} else {
			physical = path.Join(physical, rest)
		}
	}
	return shareID, rest, rootRel, physical, perms, true
}

func (s *Server) resolveShare(user, virtual string) (string, Perm, bool) {
	_, _, _, physical, perms, ok := s.resolveShareInfo(user, virtual)
	return physical, perms, ok
}

type userPath struct {
	rel       string // physical path relative to the server root (slash separated)
	full      string // absolute physical path
	virtual   string // cleaned virtual path without leading slash ("" for root)
	shareID   string // non-empty when shared mode resolved a share
	shareRoot string // physical relative path of the share root ("" for server root)
	shareRel  string // path within the share (same as rel in non-shared mode)
	perms     Perm   // base permissions intersected with the share grant
	owner     string
}

// realWithinShare reports whether full resolves (following symlinks/junctions)
// inside the configured share root. It also verifies the target stays inside
// the server root.
func (s *Server) realWithinShare(shareRootRel, full string) bool {
	rr, ok := realRel(s.rootReal, full)
	if !ok {
		return false
	}
	if shareRootRel == "" {
		return true
	}
	rootFull := filepath.Join(s.root, filepath.FromSlash(shareRootRel))
	rroot, ok := realRel(s.rootReal, rootFull)
	if !ok {
		return false
	}
	if rr == "." {
		rr = ""
	}
	if rroot == "." {
		rroot = ""
	}
	if rroot == "" {
		return true
	}
	return rr == rroot || strings.HasPrefix(rr, rroot+"/")
}

func (l *liveConfig) isAdmin(user string) bool {
	if l == nil {
		return false
	}
	for _, admin := range l.admins {
		if admin == user {
			return true
		}
	}
	return false
}

func (s *Server) resolveUserPathInfo(user, virtual string, base Perm) (p userPath, code int) {
	live := s.live.Load()
	if live != nil && live.privateRoute(virtual) != "" {
		clean, _ := normalizeVirtualPath(virtual)
		return s.resolvePrivatePath(user, clean, base)
	}
	if live == nil || len(live.shares) == 0 {
		rel, full, code := s.resolve(virtual, base)
		p = userPath{rel: rel, full: full, virtual: rel, shareRel: rel, perms: base}
		return p, code
	}
	clean, valid := normalizeVirtualPath(virtual)
	if !valid {
		return userPath{}, 400
	}
	shareID, rest, rootRel, physical, sharePerm, ok := s.resolveShareInfo(user, virtual)
	if !ok {
		// Administrators retain access to the physical root directory even
		// when virtual shares are configured, so files already stored at the
		// root remain visible and editable from the web interface.
		if !live.isAdmin(user) {
			return userPath{}, 404
		}
		rel, full, code := s.resolve(virtual, base)
		if code != 0 {
			return userPath{}, code
		}
		return userPath{rel: rel, full: full, virtual: clean, shareRel: rel, perms: base}, 0
	}
	perms := base & sharePerm
	if perms == 0 {
		return userPath{}, 403
	}
	rel, full, code := s.resolve("/"+physical, perms)
	if code != 0 {
		return userPath{}, code
	}
	if !s.realWithinShare(rootRel, full) {
		return userPath{}, 404
	}
	p = userPath{
		rel:       rel,
		full:      full,
		virtual:   clean,
		shareID:   shareID,
		shareRoot: rootRel,
		shareRel:  rest,
		perms:     perms,
	}
	return p, 0
}

func (s *Server) resolveUserPath(user, virtual string, base Perm) (rel string, full string, perms Perm, code int) {
	p, code := s.resolveUserPathInfo(user, virtual, base)
	return p.rel, p.full, p.perms, code
}

func (s *Server) effectivePerm(user string, base Perm) Perm {
	live := s.live.Load()
	if live == nil || len(live.shares) == 0 {
		return base
	}
	if live.private && live.knownUser(user) {
		return base
	}
	if live.isAdmin(user) {
		return base
	}
	var all Perm
	for id := range live.shares {
		p, _ := s.sharePermission(user, id)
		all |= p
	}
	return base & all
}
