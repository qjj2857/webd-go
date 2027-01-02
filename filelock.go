package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type fileLockRequest struct {
	key   string
	write bool
	ready chan struct{}
}
type fileLockTable struct {
	mu      sync.Mutex
	active  []*fileLockRequest
	waiting []*fileLockRequest
}

func lockKey(p string) string {
	k := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		k = strings.ToLower(k)
	}
	return k
}
func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(filepath.Separator)) || strings.HasPrefix(b, a+string(filepath.Separator))
}
func commonLockPath(a, b string) string {
	a, b = filepath.Clean(a), filepath.Clean(b)
	for {
		rel, e := filepath.Rel(a, b)
		if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return a
		}
		p := filepath.Dir(a)
		if p == a {
			return a
		}
		a = p
	}
}
func conflicts(a, b *fileLockRequest) bool { return pathsOverlap(a.key, b.key) && (a.write || b.write) }
func (t *fileLockTable) grant() {
	for i := 0; i < len(t.waiting); i++ {
		r := t.waiting[i]
		blocked := false
		for _, a := range t.active {
			if conflicts(r, a) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		for _, prior := range t.waiting[:i] {
			if conflicts(r, prior) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		t.active = append(t.active, r)
		t.waiting = append(t.waiting[:i], t.waiting[i+1:]...)
		close(r.ready)
		i--
	}
}
func (t *fileLockTable) lock(path string, write bool) func() {
	r := &fileLockRequest{key: lockKey(path), write: write, ready: make(chan struct{})}
	t.mu.Lock()
	t.waiting = append(t.waiting, r)
	t.grant()
	t.mu.Unlock()
	<-r.ready
	return func() {
		t.mu.Lock()
		for i, a := range t.active {
			if a == r {
				t.active = append(t.active[:i], t.active[i+1:]...)
				break
			}
		}
		t.grant()
		t.mu.Unlock()
	}
}
func (s *Server) lockFile(path string, write bool) func() { return s.fileLocks.lock(path, write) }
func fileETag(st os.FileInfo) string {
	return fmt.Sprintf(`"%x%x"`, st.ModTime().UnixNano(), st.Size())
}
func preconditionsOK(headers http.Header, path string) (bool, error) {
	match, none := headers.Get("If-Match"), headers.Get("If-None-Match")
	st, err := os.Stat(path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	tag := ""
	if exists {
		tag = fileETag(st)
	}
	if match != "" && match != "*" && !etagListMatches(match, tag, false) || match == "*" && !exists || none == "*" && exists || none != "" && none != "*" && etagListMatches(none, tag, true) {
		return false, nil
	}
	return true, nil
}
func checkWritePreconditions(w http.ResponseWriter, r *http.Request, path string) bool {
	ok, err := preconditionsOK(r.Header, path)
	if err != nil {
		http.Error(w, "cannot inspect target", 500)
		return false
	}
	if !ok {
		http.Error(w, "file changed since it was read", http.StatusPreconditionFailed)
		return false
	}
	return true
}
func etagListMatches(header, tag string, weak bool) bool {
	if tag == "" {
		return false
	}
	for _, v := range strings.Split(header, ",") {
		v = strings.TrimSpace(v)
		if v == tag || weak && strings.TrimPrefix(v, "W/") == tag {
			return true
		}
	}
	return false
}
