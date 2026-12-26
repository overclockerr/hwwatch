// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// The web UI is compiled into the binary: templates, the Tailwind build
// (web/static/app.css, regenerated with `make css`) and the Inter font.
//
//go:embed web/templates/*.html web/static
var webFS embed.FS

// webAlert is an alert as served to the browser: the English fields of Alert
// (the web UI, like the log and the journal, is always English) plus an id
// for ordering and resuming the stream.
type webAlert struct {
	ID uint64 `json:"id"`
	*Alert
}

// WebHub keeps the most recent alerts in a ring buffer and fans new ones out
// to the browsers connected to /api/stream.
type WebHub struct {
	mu     sync.Mutex
	buf    []*webAlert // ring buffer, oldest first once wrapped
	next   int
	full   bool
	lastID uint64
	subs   map[chan *webAlert]struct{}
	done   chan struct{}
}

func NewWebHub(size int) *WebHub {
	if size < 1 {
		size = 1
	}
	return &WebHub{buf: make([]*webAlert, size), subs: map[chan *webAlert]struct{}{}, done: make(chan struct{})}
}

// Publish stores a copy of a and sends it to every subscriber. It never
// blocks: when a browser falls behind, its stream refills the gap from the
// history (see sendFrom).
func (h *WebHub) Publish(a *Alert) {
	c := *a
	w := &webAlert{Alert: &c}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastID++
	w.ID = h.lastID
	h.buf[h.next] = w
	h.next = (h.next + 1) % len(h.buf)
	if h.next == 0 {
		h.full = true
	}
	for ch := range h.subs {
		select {
		case ch <- w:
		default:
		}
	}
}

// Snapshot returns the buffered alerts with id > since, oldest first.
func (h *WebHub) Snapshot(since uint64) []*webAlert {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*webAlert
	add := func(s []*webAlert) {
		for _, w := range s {
			if w != nil && w.ID > since {
				out = append(out, w)
			}
		}
	}
	if h.full {
		add(h.buf[h.next:])
	}
	add(h.buf[:h.next])
	return out
}

// subscribe also returns the id of the newest alert already published.
func (h *WebHub) subscribe() (chan *webAlert, uint64) {
	ch := make(chan *webAlert, 256)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs[ch] = struct{}{}
	return ch, h.lastID
}

func (h *WebHub) unsubscribe(ch chan *webAlert) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

// Close ends every open stream so the HTTP server can shut down.
func (h *WebHub) Close() { close(h.done) }

// Preload fills the history from the tail of a -log file (JSON lines), so
// the page is not empty after a restart.
func (h *WebHub) Preload(path string, minSev Severity) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	// Read at most the last 4 MiB: enough for thousands of alerts.
	const maxTail = 4 << 20
	if fi, err := f.Stat(); err == nil && fi.Size() > maxTail {
		if _, err := f.Seek(fi.Size()-maxTail, io.SeekStart); err != nil {
			return err
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var a Alert
		if json.Unmarshal(sc.Bytes(), &a) != nil || a.Title == "" || a.Sev < minSev {
			continue // also skips the partial first line after Seek
		}
		h.Publish(&a)
	}
	return sc.Err()
}

// UnmarshalJSON accepts the values written by MarshalJSON.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	p, err := parseSeverity(v)
	if err != nil {
		return err
	}
	*s = p
	return nil
}

// WebInfo is shown in the page header.
type WebInfo struct {
	Version   string    `json:"version"`
	Host      string    `json:"host"`
	Kernel    string    `json:"kernel"`
	Hooks     int       `json:"hooks"`
	HooksFail int       `json:"hooks_unavailable"`
	Started   time.Time `json:"started"`
	History   int       `json:"history"`
	MinSev    Severity  `json:"min_severity"`
}

type WebServer struct {
	hub  *WebHub
	info WebInfo
	srv  *http.Server
	ln   net.Listener
}

// NewWebServer binds addr right away so a bad address or a port in use is
// reported at startup, not from a background goroutine.
func NewWebServer(addr string, hub *WebHub, info WebInfo) (*WebServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	w := &WebServer{hub: hub, info: info, ln: ln}
	h, err := w.router(isLoopback(ln.Addr()))
	if err != nil {
		ln.Close()
		return nil, err
	}
	w.srv = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return w, nil
}

// URL is the address to open in a browser.
func (w *WebServer) URL() string {
	a := w.ln.Addr().(*net.TCPAddr)
	host := a.IP.String()
	if a.IP.IsUnspecified() {
		host = "localhost"
	} else if a.IP.To4() == nil {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("http://%s:%d/", host, a.Port)
}

// Public reports whether the server is reachable from other machines.
func (w *WebServer) Public() bool { return !isLoopback(w.ln.Addr()) }

func (w *WebServer) Serve() {
	if err := w.srv.Serve(w.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "hwwatch: web:", err)
	}
}

func (w *WebServer) Shutdown() {
	w.hub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = w.srv.Shutdown(ctx)
}

func isLoopback(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.IP.IsLoopback()
}

func (w *WebServer) router(loopback bool) (http.Handler, error) {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), securityHeaders)
	if loopback {
		r.Use(localHostOnly)
	}

	tmpl, err := template.ParseFS(webFS, "web/templates/*.html")
	if err != nil {
		return nil, err
	}
	r.SetHTMLTemplate(tmpl)

	static, err := fs.Sub(webFS, "web/static")
	if err != nil {
		return nil, err
	}
	r.GET("/static/*path", cacheStatic, gin.WrapH(http.StripPrefix("/static/", http.FileServer(http.FS(static)))))

	r.GET("/", w.index)
	api := r.Group("/api")
	api.GET("/info", func(c *gin.Context) { c.JSON(http.StatusOK, w.info) })
	api.GET("/alerts", w.alerts)
	api.GET("/stream", w.stream)
	return r, nil
}

func (w *WebServer) index(c *gin.Context) {
	c.HTML(http.StatusOK, "index.html", gin.H{"Info": w.info})
}

// alerts returns the history, newest first.
//
//	since=ID  only alerts newer than ID
//	limit=N   at most N alerts (default: all)
func (w *WebServer) alerts(c *gin.Context) {
	since, _ := strconv.ParseUint(c.Query("since"), 10, 64)
	list := w.hub.Snapshot(since)
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	if n, err := strconv.Atoi(c.Query("limit")); err == nil && n >= 0 && n < len(list) {
		list = list[:n]
	}
	if list == nil {
		list = []*webAlert{}
	}
	c.JSON(http.StatusOK, list)
}

// stream sends new alerts as Server-Sent Events. The page passes ?since=<id
// of the newest alert it loaded>, and a reconnecting browser sends
// Last-Event-ID; either way, what was missed is replayed from the history
// first. Subscribing before the replay means nothing falls in between.
func (w *WebServer) stream(c *gin.Context) {
	ch, last := w.hub.subscribe()
	defer w.hub.unsubscribe(ch)

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("X-Accel-Buffering", "no")

	c.Writer.WriteHeader(http.StatusOK)

	// hello lets the page notice a daemon restart (ids start over) and reload.
	fmt.Fprintf(c.Writer, "event: hello\ndata: {\"started\":%q}\n\n", w.info.Started.Format(time.RFC3339Nano))

	resume := c.GetHeader("Last-Event-ID") // set by the browser on reconnect
	if resume == "" {
		resume = c.Query("since") // first connection, after loading /api/alerts
	}
	if id, err := strconv.ParseUint(resume, 10, 64); err == nil {
		last = id
		for _, a := range w.hub.Snapshot(id) {
			writeSSE(c.Writer, a)
			last = a.ID
		}
	}
	c.Writer.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-c.Request.Context().Done():
			return
		case <-w.hub.done:
			return
		case <-ping.C:
			fmt.Fprint(c.Writer, ": ping\n\n")
		case a := <-ch:
			if a.ID <= last {
				continue // already sent from the history
			}
			last = w.hub.sendFrom(c.Writer, a, last)
		}
		c.Writer.Flush()
	}
}

// sendFrom writes a, preceded by any alert between last and a that did not fit
// in the subscriber's queue. It returns the id of the last alert written.
func (h *WebHub) sendFrom(w io.Writer, a *webAlert, last uint64) uint64 {
	if a.ID > last+1 {
		for _, m := range h.Snapshot(last) {
			writeSSE(w, m)
			last = m.ID
		}
	}
	if a.ID > last {
		writeSSE(w, a)
		last = a.ID
	}
	return last
}

func writeSSE(w io.Writer, a *webAlert) {
	b, _ := json.Marshal(a)
	fmt.Fprintf(w, "id: %d\nevent: alert\ndata: %s\n\n", a.ID, b)
}

func securityHeaders(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	c.Next()
}

func cacheStatic(c *gin.Context) {
	// Asset URLs carry ?v=<version>, so they can be cached for a long time.
	c.Header("Cache-Control", "public, max-age=86400")
	c.Next()
}

// localHostOnly blocks DNS rebinding: when listening on loopback, a page on
// another site could otherwise point its own hostname at 127.0.0.1 and read
// the alerts. Only requests addressed to a local name are served.
func localHostOnly(c *gin.Context) {
	host := c.Request.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		c.Next()
		return
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		c.Next()
		return
	}
	c.AbortWithStatus(http.StatusForbidden)
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func webInfo(ok, failed, history int, minSev Severity) WebInfo {
	return WebInfo{
		Version: version, Host: hostname(), Kernel: kernelRelease(),
		Hooks: ok, HooksFail: failed, Started: time.Now(), History: history, MinSev: minSev,
	}
}
