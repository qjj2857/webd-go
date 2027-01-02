package main

import (
	"os"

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
	s.trashMu.Lock()
	defer s.trashMu.Unlock()
	removed := 0
	_ = s.walkTrash(func(full, rel string, st os.FileInfo, deleted time.Time) bool {
		if deleted.After(cutoff) {
			return true
		}
		meta, err := s.trashMeta(rel, false)
		// Only recursively remove directories recorded by this build; legacy directory names are ambiguous.
		if st.IsDir() {
			if err != nil {
				return true
			}
			if m, e := os.Lstat(meta); e != nil || !m.Mode().IsRegular() {
				return true
			}
		}
		if os.RemoveAll(full) == nil {
			removed++
			if err == nil {
				_ = os.Remove(meta)
			}
		}
		return true
	})
	return removed
}
