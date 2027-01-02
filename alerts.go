package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const alertMaxBytes int64 = 4 << 20

type alertRecord struct {
	ID             string    `json:"id"`
	Time           time.Time `json:"time"`
	Kind           string    `json:"kind"`
	IP             string    `json:"ip"`
	Message        string    `json:"message"`
	Until          time.Time `json:"until"`
	Acknowledged   bool      `json:"acknowledged"`
	AcknowledgedAt time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string    `json:"acknowledged_by,omitempty"`
}

func (s *Server) alertPath() string {
	p := s.auditPath()
	return filepath.Join(filepath.Dir(p), "alerts.jsonl")
}
func newAlertID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
func (s *Server) recordAlert(kind, ip, message string, until time.Time) {
	id := newAlertID()
	if id == "" {
		dlog("alert id generation failed")
		return
	}
	rec := alertRecord{ID: id, Time: time.Now().UTC(), Kind: kind, IP: ip, Message: message, Until: until.UTC()}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p := s.alertPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		dlog("alert mkdir: %v", err)
		return
	}
	if st, e := os.Stat(p); e == nil && st.Size() >= alertMaxBytes {
		dlog("alert log reached %d byte limit; new alert not persisted", alertMaxBytes)
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		dlog("alert open: %v", err)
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
		dlog("alert append: %v", err)
	}
}
func (s *Server) loadAlertsLocked() ([]alertRecord, error) {
	f, err := os.Open(s.alertPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []alertRecord
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		var a alertRecord
		if json.Unmarshal(scan.Bytes(), &a) == nil && a.ID != "" {
			out = append(out, a)
		}
	}
	return out, scan.Err()
}
func (s *Server) rewriteAlertsLocked(records []alertRecord) error {
	p := s.alertPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".alerts-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err = tmp.Chmod(0600); err != nil {
		return err
	}
	enc := json.NewEncoder(tmp)
	for _, a := range records {
		if err = enc.Encode(a); err != nil {
			return err
		}
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, p); err != nil {
		return err
	}
	ok = true
	return nil
}
func (s *Server) handleAdminAlerts(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.auditMu.Lock()
		records, err := s.loadAlertsLocked()
		s.auditMu.Unlock()
		if err != nil {
			httpErr(w, 500, "cannot read alerts")
			return
		}
		if r.URL.Query().Get("unacked") == "true" {
			filtered := records[:0]
			for _, a := range records {
				if !a.Acknowledged {
					filtered = append(filtered, a)
				}
			}
			records = filtered
		}
		sort.SliceStable(records, func(i, j int) bool { return records[i].Time.After(records[j].Time) })
		writeJSON(w, 200, map[string]any{"alerts": records})
		return
	}
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil || in.ID == "" {
		httpErr(w, 400, "invalid alert id")
		return
	}
	s.auditMu.Lock()
	records, err := s.loadAlertsLocked()
	if err == nil {
		found := false
		for i := range records {
			if records[i].ID == in.ID {
				found = true
				if !records[i].Acknowledged {
					records[i].Acknowledged = true
					records[i].AcknowledgedAt = time.Now().UTC()
					records[i].AcknowledgedBy = admin
				}
				break
			}
		}
		if !found {
			err = os.ErrNotExist
		} else {
			err = s.rewriteAlertsLocked(records)
		}
	}
	s.auditMu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		httpErr(w, 404, "alert not found")
		return
	}
	if err != nil {
		httpErr(w, 500, "cannot save alert acknowledgement")
		return
	}
	s.recordAudit(admin, "admin", "alert-ack", "/alerts/"+in.ID, "", clientIP(r))
	writeJSON(w, 200, map[string]bool{"acknowledged": true})
}
func (s *Server) unacknowledgedAlertCount() int {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	records, err := s.loadAlertsLocked()
	if err != nil {
		return 0
	}
	n := 0
	for _, a := range records {
		if !a.Acknowledged {
			n++
		}
	}
	return n
}
