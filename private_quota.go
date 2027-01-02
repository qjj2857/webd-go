package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func (s *Server) privateQuotaLock(user string) *sync.Mutex {
	lock, _ := s.privateUserLocks.LoadOrStore(user, &sync.Mutex{})
	return lock.(*sync.Mutex)
}
func (s *Server) privateUsed(user string) (int64, error) {
	root := s.privateRoot(user)
	store := filepath.Dir(root)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	if st, err := os.Lstat(store); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	} else if !st.IsDir() || isReparsePoint(st) {
		return 0, fmt.Errorf("private store is not a safe directory")
	}
	total := int64(0)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".webd-upload-") {
			return nil
		}
		if d.IsDir() {
			if p != root {
				if st, e := os.Lstat(p); e != nil {
					return e
				} else if isReparsePoint(st) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
			return nil
		}
		if st.Mode().IsRegular() {
			if st.Size() > int64(^uint64(0)>>1)-total {
				return fmt.Errorf("private usage overflow")
			}
			total += st.Size()
		}
		return nil
	})
	return total, err
}
func (s *Server) checkPrivateQuota(user string, up userPath, newSize int64) error {
	owner := up.owner
	if owner == "" && up.shareID == "private:"+user {
		owner = user
	}
	if owner == "" || newSize < 0 {
		return nil
	}
	quota := s.liveCfg().privateQuotas[owner]
	if quota <= 0 {
		return nil
	}
	used, err := s.privateUsed(owner)
	if err != nil {
		return err
	}
	old := int64(0)
	if st, e := os.Lstat(up.full); e == nil && st.Mode().IsRegular() {
		old = st.Size()
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	needed := used - old + newSize
	if needed > quota {
		return fmt.Errorf("private quota exceeded: used %d, requested %d, limit %d", used-old, newSize, quota)
	}
	return nil
}
func (s *Server) lockPrivateWrite(user string, up userPath) (func(), error) {
	owner := up.owner
	if owner == "" && up.shareID == "private:"+user {
		owner = user
	}
	if owner == "" {
		return func() {}, nil
	}
	lock := s.privateQuotaLock(owner)
	lock.Lock()
	return lock.Unlock, nil
}
