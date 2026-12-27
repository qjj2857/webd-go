package main

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// pace schedules writes so the average rate never exceeds rate bytes/sec.
type pace struct {
	mu   sync.Mutex
	rate float64
	next time.Time
}

func newPace(rate int64) *pace {
	if rate <= 0 {
		return nil
	}
	return &pace{rate: float64(rate)}
}

// take reserves n bytes and returns how long to wait before sending them.
func (p *pace) take(n int) time.Duration {
	if p == nil || p.rate <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	d := p.next.Sub(now)
	p.next = p.next.Add(time.Duration(float64(n) / p.rate * float64(time.Second)))
	return d
}

type limitWriter struct {
	w            io.Writer
	conn, global *pace
	chunk        int
}

func newLimitWriter(w io.Writer, conn, global *pace) io.Writer {
	if conn == nil && global == nil {
		return w
	}
	rate := 0.0
	if conn != nil {
		rate = conn.rate
	}
	if global != nil && (rate == 0 || global.rate < rate) {
		rate = global.rate
	}
	chunk := int(rate / 10) // ~100ms pieces, so throttling is smooth
	if chunk < 1024 {
		chunk = 1024
	}
	if chunk > 32*1024 {
		chunk = 32 * 1024
	}
	return &limitWriter{w: w, conn: conn, global: global, chunk: chunk}
}

func (l *limitWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > l.chunk {
			n = l.chunk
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
