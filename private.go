package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func isPrivateStore(rel string) bool {
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return strings.EqualFold(first, ".webd-private")
}
func internalStore(rel string) bool {
	return isTrash(rel) || isPrivateStore(rel) || isVersionStore(rel) || isStateStore(rel)
}
func (s *Server) privateRoot(user string) string {
	sum := sha256.Sum256([]byte(user))
	return filepath.Join(s.root, ".webd-private", hex.EncodeToString(sum[:]))
}
func (l *liveConfig) knownUser(user string) bool {
	return user != "" && slices.ContainsFunc(l.users, func(u User) bool { return u.Name == user })
}
func (l *liveConfig) privateEntries(user string, users bool) []listEntry {
	if !l.private || !l.knownUser(user) {
		return nil
	}
	var entries []listEntry
	if !users {
		entries = append(entries, listEntry{Name: "@private", Dir: true})
	}
	if slices.Contains(l.admins, user) {
		if !users {
			return append(entries, listEntry{Name: "@users", Dir: true})
		}
		for _, u := range l.users {
			if u.Name != "" && u.Name != "." && u.Name != ".." && validWinName(u.Name) && !strings.ContainsAny(u.Name, `/\`) {
				entries = append(entries, listEntry{Name: u.Name, Dir: true})
			}
		}
	}
	return entries
}
func (l *liveConfig) privateRoute(v string) string {
	if !l.private {
		return ""
	}
	clean, ok := normalizeVirtualPath(v)
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(clean, "/")
	if first == "@private" || first == "@users" {
		return first
	}
	return ""
}
func (s *Server) resolvePrivatePath(user, clean string, base Perm) (userPath, int) {
	l := s.liveCfg()
	if !l.private || !l.knownUser(user) {
		return userPath{}, 404
	}
	first, rest, _ := strings.Cut(clean, "/")
	target := user
	if first == "@users" {
		if !slices.Contains(l.admins, user) {
			return userPath{}, 404
		}
		base &= PermR | PermL | PermS
		if rest == "" {
			if !base.Has(PermL) {
				return userPath{}, 403
			}
			return userPath{virtual: clean, perms: base, shareID: "@users"}, 0
		}
		target, rest, _ = strings.Cut(rest, "/")
		if !l.knownUser(target) {
			return userPath{}, 404
		}
	} else if first != "@private" {
		return userPath{}, 404
	}
	if base == 0 {
		return userPath{}, 403
	}
	if hiddenPath(rest) && !base.Has(PermS) {
		return userPath{}, 404
	}
	root := s.privateRoot(target)
	rootRel := ".webd-private/" + filepath.Base(root)
	// Never follow a junction, including at the store and account boundaries.
	for _, dir := range []string{filepath.Dir(root), root} {
		st, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
				return userPath{}, 500
			}
			st, err = os.Lstat(dir)
		}
		if err != nil || !st.IsDir() || isReparsePoint(st) {
			return userPath{}, 404
		}
	}
	full, rel := root, rootRel
	if rest != "" {
		for _, part := range strings.Split(rest, "/") {
			if runtime.GOOS == "windows" && !validWinName(part) {
				return userPath{}, 400
			}
			full = filepath.Join(full, part)
			rel += "/" + part
			st, err := os.Lstat(full)
			if err == nil && isReparsePoint(st) || err != nil && !os.IsNotExist(err) {
				return userPath{}, 404
			}
		}
	}
	rr, ok := realRel(s.rootReal, full)
	if !ok || rr != rootRel && !strings.HasPrefix(rr, rootRel+"/") {
		return userPath{}, 404
	}
	return userPath{rel: rel, full: full, virtual: clean, shareID: "private:" + target, shareRoot: rootRel, shareRel: rest, perms: base}, 0
}
func (s *Server) auditPrivateRead(user, source string, p userPath, ip string) {
	if strings.HasPrefix(p.virtual, "@users/") || p.virtual == "@users" {
		s.recordAudit(user, source, "private-read", p.virtual, "", ip)
	}
}
