// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAlert(i int, sev Severity) *Alert {
	return &Alert{Time: time.Unix(int64(1700000000+i), 0), Sev: sev, Cat: "disk", Dev: "sdb", Title: "Disk I/O error " + string(rune('a'+i))}
}

func TestWebHubRing(t *testing.T) {
	h := NewWebHub(3)
	for i := 0; i < 5; i++ {
		h.Publish(testAlert(i, SevWarn))
	}
	got := h.Snapshot(0)
	if len(got) != 3 || got[0].ID != 3 || got[2].ID != 5 {
		t.Fatalf("ring: got %d alerts, ids %v", len(got), ids(got))
	}
	if got := h.Snapshot(4); len(got) != 1 || got[0].ID != 5 {
		t.Fatalf("since=4: ids %v", ids(got))
	}
}

func ids(l []*webAlert) []uint64 {
	var out []uint64
	for _, w := range l {
		out = append(out, w.ID)
	}
	return out
}

func TestWebHubPreload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hwwatch.jsonl")
	var b strings.Builder
	for i, sev := range []Severity{SevInfo, SevCrit, SevNotice} {
		j, _ := json.Marshal(testAlert(i, sev))
		b.Write(append(j, '\n'))
	}
	b.WriteString("not json\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewWebHub(10)
	if err := h.Preload(p, SevNotice); err != nil {
		t.Fatal(err)
	}
	got := h.Snapshot(0)
	if len(got) != 2 || got[0].Sev != SevCrit || got[1].Sev != SevNotice {
		t.Fatalf("preload: %+v", got)
	}
	if err := NewWebHub(1).Preload(filepath.Join(t.TempDir(), "missing"), SevInfo); err != nil {
		t.Fatalf("missing log file must not be an error: %v", err)
	}
}

func newTestWeb(t *testing.T) (*WebServer, http.Handler) {
	t.Helper()
	hub := NewWebHub(100)
	w := &WebServer{hub: hub, info: WebInfo{Version: "test", Host: "box", History: 100, Started: time.Now()}}
	h, err := w.router(true)
	if err != nil {
		t.Fatal(err)
	}
	return w, h
}

func get(h http.Handler, url, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", url, nil)
	r.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestWebRoutes(t *testing.T) {
	w, h := newTestWeb(t)
	a := testAlert(0, SevCrit)
	w.hub.Publish(a)
	w.hub.Publish(testAlert(1, SevInfo))

	rec := get(h, "/", "localhost:9090")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `lang="en"`) || !strings.Contains(rec.Body.String(), "hwwatch · box") {
		t.Fatalf("index: %d %s", rec.Code, rec.Body.String())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("missing CSP: %q", csp)
	}

	rec = get(h, "/api/alerts", "127.0.0.1:9090")
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0]["id"].(float64) != 2 || list[1]["severity"] != "critical" || list[1]["title"] != a.Title || list[1]["title_local"] != nil {
		t.Fatalf("alerts: %v", list)
	}
	if rec := get(h, "/api/alerts?since=2", "localhost"); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("since: %s", rec.Body.String())
	}
	if rec := get(h, "/api/alerts?limit=1", "localhost"); strings.Count(rec.Body.String(), `"id"`) != 1 {
		t.Fatalf("limit: %s", rec.Body.String())
	}

	for _, p := range []string{"/static/app.css", "/static/app.js", "/static/theme.js", "/static/fonts/InterVariable.woff2"} {
		if rec := get(h, p, "localhost"); rec.Code != 200 || rec.Body.Len() == 0 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func TestWebRejectsForeignHost(t *testing.T) {
	_, h := newTestWeb(t)
	for host, want := range map[string]int{
		"localhost:9090":     200,
		"127.0.0.1:9090":     200,
		"[::1]:9090":         200,
		"evil.example:9090":  403,
		"192.168.1.10:9090":  403,
		"app.localhost:9090": 200,
	} {
		if rec := get(h, "/api/info", host); rec.Code != want {
			t.Errorf("Host %s: got %d, want %d", host, rec.Code, want)
		}
	}
}

func TestWebStream(t *testing.T) {
	w, h := newTestWeb(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	w.hub.Publish(testAlert(0, SevWarn)) // id 1: already loaded by the page
	w.hub.Publish(testAlert(1, SevWarn)) // id 2: missed, must be replayed

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream?since=1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}

	sc := bufio.NewScanner(resp.Body)
	go func() {
		time.Sleep(100 * time.Millisecond)
		w.hub.Publish(testAlert(2, SevCrit)) // id 3: live
	}()
	// Expected: hello, then id 2 (replayed), then id 3 (live); never id 1.
	var got []string
	for len(got) < 3 && sc.Scan() {
		if l := sc.Text(); l == "event: hello" || strings.HasPrefix(l, "id: ") {
			got = append(got, l)
		}
	}
	if s := strings.Join(got, "|"); s != "event: hello|id: 2|id: 3" {
		t.Fatalf("stream: %q", s)
	}
}
