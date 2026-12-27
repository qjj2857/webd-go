package main

import (
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// pace schedules writes so the average rate never exceeds rate bytes/sec.
// The rate can be changed at runtime (live config reload) via setRate; active
// limit writers pick up the new rate on their next chunk.
type pace struct {
	mu   sync.Mutex
	rate atomic.Int64
	next time.Time
}

func newPace(rate int64) *pace {
	p := &pace{}
	p.rate.Store(rate)
	return p
}

// setRate updates the limit; 0 disables pacing. Changing the rate resets the
// schedule so a lower rate applies immediately instead of waiting out chunks
// already reserved at the old rate.
func (p *pace) setRate(rate int64) {
	if p == nil || p.rate.Load() == rate {
		return
	}
	p.mu.Lock()
	if p.rate.Swap(rate) != rate {
		p.next = time.Time{}
	}
	p.mu.Unlock()
}

// take reserves n bytes and returns how long to wait before sending them.
func (p *pace) take(n int) time.Duration {
	if p == nil || p.rate.Load() <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.rate.Load()
	if r <= 0 {
		p.next = time.Time{}
		return 0
	}
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	d := p.next.Sub(now)
	p.next = p.next.Add(time.Duration(float64(n) / float64(r) * float64(time.Second)))
	return d
}

type limitWriter struct {
	w        io.Writer
	conn     *pace
	connRate func() int64 // per-connection rate getter (nil = fixed conn pace)
	global   *pace
}

// newLimitWriter wraps w with per-connection and global bandwidth limits.
// connRate is queried while writing so a live reload of MaxConnSpeed also
// affects downloads that are already in progress. Either limit may be 0.
func newLimitWriter(w io.Writer, connRate func() int64, global *pace) io.Writer {
	return &limitWriter{w: w, conn: newPace(0), connRate: connRate, global: global}
}

// effectiveRate returns the currently active limit in bytes/sec (0 = unlimited).
func (l *limitWriter) effectiveRate() int64 {
	r := int64(0)
	if l.conn != nil {
		r = l.conn.rate.Load()
	}
	if l.global != nil {
		g := l.global.rate.Load()
		if g > 0 && (r <= 0 || g < r) {
			r = g
		}
	}
	return r
}

func (l *limitWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if l.connRate != nil {
			l.conn.setRate(l.connRate())
		}
		rate := l.effectiveRate()
		if rate <= 0 {
			n, err := l.w.Write(p)
			return total + n, err
		}
		chunk := int(rate / 10) // ~100ms pieces, so throttling is smooth
		if chunk < 1024 {
			chunk = 1024
		}
		if chunk > 32*1024 {
			chunk = 32 * 1024
		}
		n := len(p)
		if n > chunk {
			n = chunk
		}
		d := l.conn.take(n)
		if d2 := l.global.take(n); d2 > d {
			d = d2
		}
		if d > 0 {
			time.Sleep(d)
		}
		m, err := l.w.Write(p[:n])
		total += m
		if err != nil {
			return total, err
		}
		p = p[n:]
	}
	return total, nil
}

type limitResponseWriter struct {
	http.ResponseWriter
	w io.Writer
}

func (l *limitResponseWriter) Write(p []byte) (int, error) { return l.w.Write(p) }
