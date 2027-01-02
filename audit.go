package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type auditRecord struct {
	Time        time.Time `json:"time"`
	User        string    `json:"user"`
	Source      string    `json:"source"`
	Action      string    `json:"action"`
	Path        string    `json:"path"`
	Destination string    `json:"destination,omitempty"`
	IP          string    `json:"ip,omitempty"`
}

const auditMaxBytes int64 = 16 << 20
const auditMaxRead = 2000

func (s *Server) auditPath() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	key := s.cfg.Path
	if key == "" {
		key = s.root
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(base, "webd-go", "audit", hex.EncodeToString(sum[:12]), "audit.jsonl")
}
func (s *Server) recordAudit(user, source, action, virtual, destination, ip string) {
	if virtual == "" || !strings.HasPrefix(virtual, "/") {
		virtual = "/" + strings.TrimPrefix(virtual, "/")
	}
	if destination != "" && !strings.HasPrefix(destination, "/") {
		destination = "/" + destination
	}
	rec := auditRecord{Time: time.Now().UTC(), User: user, Source: source, Action: action, Path: virtual, Destination: destination, IP: ip}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p := s.auditPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		dlog("audit mkdir: %v", err)
		return
	}
	if st, err := os.Stat(p); err == nil && st.Size() >= auditMaxBytes {
		for i := 3; i >= 1; i-- {
			from := p
			if i > 1 {
				from = p + "." + strconv.Itoa(i-1)
			}
			to := p + "." + strconv.Itoa(i)
			if i == 3 {
				_ = os.Remove(to)
			}
			if _, e := os.Stat(from); e == nil {
				_ = os.Rename(from, to)
			}
		}
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		dlog("audit open: %v", err)
		return
	}
	err = json.NewEncoder(f).Encode(rec)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		dlog("audit append: %v", err)
	}
}
func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			httpErr(w, 400, "invalid limit")
			return
		}
		limit = min(n, auditMaxRead)
	}
	user, source, action := r.URL.Query().Get("user"), r.URL.Query().Get("source"), r.URL.Query().Get("action")
	if len(user) > 128 || len(source) > 32 || len(action) > 32 {
		httpErr(w, 400, "filter too long")
		return
	}
	base := s.auditPath()
	paths := []string{base + ".3", base + ".2", base + ".1", base}
	var records []auditRecord
	for _, p := range paths {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			httpErr(w, 500, "cannot read audit log")
			return
		}
		scan := bufio.NewScanner(f)
		scan.Buffer(make([]byte, 4096), 1<<20)
		for scan.Scan() {
			var rec auditRecord
			if json.Unmarshal(scan.Bytes(), &rec) == nil && (user == "" || rec.User == user) && (source == "" || rec.Source == source) && (action == "" || rec.Action == action) {
				records = append(records, rec)
			}
		}
		err = scan.Err()
		_ = f.Close()
		if err != nil {
			httpErr(w, 500, "cannot scan audit log")
			return
		}
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Time.After(records[j].Time) })
	if len(records) > limit {
		records = records[:limit]
	}
	writeJSON(w, 200, map[string]any{"records": records, "limit": limit})
}
