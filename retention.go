package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *Server) trashCutoff() (time.Time, bool) {
	days := s.liveCfg().trashDays
	if days <= 0 {
		return time.Time{}, false
	}
	return time.Now().Add(-time.Duration(days) * 24 * time.Hour), true
}
func (s *Server) pruneTrash() int {
	cutoff, enabled := s.trashCutoff()
	if !enabled {
		return 0
	}
	base := filepath.Join(s.root, ".Trash")
	removed := 0
	_ = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if len(name) < 4 || name[0] != '.' {
			return nil
		}
		stamp, _, ok := strings.Cut(name[1:], ".")
		if !ok {
			return nil
		}
		unix, e := strconv.ParseInt(stamp, 10, 64)
		if e != nil || time.Unix(unix, 0).After(cutoff) {
			return nil
		}
		if os.Remove(p) == nil {
			removed++
		}
		return nil
	})
	return removed
}
