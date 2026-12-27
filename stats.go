package main

import (
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	statTick    = 500 * time.Millisecond
	statHistory = 120 // 60 seconds at 500ms per sample
)

type dlState struct {
	id        uint64
	ip        string
	user      string
	file      string
	total     int64
	bytes     int64
	lastBytes int64
	speed     int64
}

// tracker keeps live download connections and a short speed history for the GUI.
type tracker struct {
	mu     sync.Mutex
	nextID uint64
	active map[uint64]*dlState
	cum    int64
	prev   int64
	lastAt time.Time
	hist   []int64
	total  int64
}

type dlView struct {
	IP, User, File string
	Bytes, Total   int64
	Speed          int64
}

type statSnapshot struct {
	Downloads []dlView
	Hist      []int64
	Total     int64
	Peak      int64
}

func newTracker() *tracker {
	return &tracker{active: map[uint64]*dlState{}, hist: make([]int64, statHistory)}
}

func (t *tracker) run() {
	tk := time.NewTicker(statTick)
	for range tk.C {
		t.sample()
	}
}

func (t *tracker) begin(ip, user, file string, total int64) uint64 {
	t.mu.Lock()
	t.nextID++
	id := t.nextID
	t.active[id] = &dlState{id: id, ip: ip, user: user, file: file, total: total}
	t.mu.Unlock()
	return id
}

func (t *tracker) end(id uint64) {
	t.mu.Lock()
	delete(t.active, id)
	t.mu.Unlock()
}

func (t *tracker) add(id uint64, n int) {
	if n <= 0 {
		return
	}
	t.mu.Lock()
	t.cum += int64(n)
	if d := t.active[id]; d != nil {
		d.bytes += int64(n)
	}
	t.mu.Unlock()
}

func (t *tracker) sample() {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	dt := now.Sub(t.lastAt).Seconds()
	if t.lastAt.IsZero() || dt <= 0 {
		dt = statTick.Seconds()
	}
	t.lastAt = now
	delta := t.cum - t.prev
	t.prev = t.cum
	var tot int64
	if delta > 0 {
		tot = int64(float64(delta)/dt + 0.5)
	}
	for _, d := range t.active {
		db := d.bytes - d.lastBytes
		d.lastBytes = d.bytes
		if db < 0 {
			db = 0
		}
		d.speed = int64(float64(db)/dt + 0.5)
	}
	t.total = tot
	copy(t.hist, t.hist[1:])
	t.hist[len(t.hist)-1] = tot
}

func (t *tracker) snapshot() statSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := statSnapshot{Hist: append([]int64(nil), t.hist...), Total: t.total}
	for _, d := range t.active {
		snap.Downloads = append(snap.Downloads, dlView{d.ip, d.user, d.file, d.bytes, d.total, d.speed})
	}
	sort.Slice(snap.Downloads, func(i, j int) bool {
		// IDs increase with start order; map iteration is random so sort by file/ip for stable rows.
		if snap.Downloads[i].File != snap.Downloads[j].File {
			return snap.Downloads[i].File < snap.Downloads[j].File
		}
		return snap.Downloads[i].IP < snap.Downloads[j].IP
	})
	for _, v := range snap.Hist {
		if v > snap.Peak {
			snap.Peak = v
		}
	}
	return snap
}

// dlWriter counts bytes written to a download response.
type dlWriter struct {
	http.ResponseWriter
	t  *tracker
	id uint64
}

func (d *dlWriter) Write(p []byte) (int, error) {
	n, err := d.ResponseWriter.Write(p)
	d.t.add(d.id, n)
	return n, err
}
