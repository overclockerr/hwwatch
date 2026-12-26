// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
)

func bufSink() (*Sink, *bytes.Buffer) {
	b := &bytes.Buffer{}
	return &Sink{out: b, seen: map[string]*dedup{}}, b
}

// The severity comes as GHES_SEV_*: none, corrected, recoverable, panic.
func TestFirmwareSeverity(t *testing.T) {
	for i, want := range []struct {
		sev  Severity
		text string
	}{{SevInfo, "informational"}, {SevWarn, "corrected"}, {SevWarn, "recoverable"}, {SevCrit, "FATAL"}} {
		a := dec(raw(evCPER, [8]uint64{uint64(i)}, "", "", "", ""))
		if a.Sev != want.sev || !strings.Contains(a.Title, want.text) {
			t.Errorf("severity %d: got %v %q", i, a.Sev, a.Title)
		}
	}
}

func TestKernelBugSeverity(t *testing.T) {
	for text, want := range map[string]Severity{
		"BUG: workqueue lockup - pool cpus=1":                     SevCrit,
		"BUG: Bad page state in process x":                        SevCrit,
		"BUG: KASAN: slab-use-after-free in foo":                  SevCrit,
		"BUG: scheduling while atomic: foo/1":                     SevWarn,
		"BUG: unable to handle page fault for address: 0":         SevInfo, // __die reports it
		"BUG: kernel NULL pointer dereference, address: 0":        SevInfo,
		"watchdog: BUG: soft lockup - CPU#3 stuck for 22s! [x:1]": SevCrit,
	} {
		if a := dec(raw(evPrintk, [8]uint64{1}, "", "", "", text)); a.Sev != want {
			t.Errorf("%q: got %v, want %v", text, a.Sev, want)
		}
	}
}

func TestClockStepSign(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		off  time.Duration
		sign string
	}{{time.Hour, "by +"}, {-time.Hour, "by -"}} {
		n := now.Add(c.off)
		a := dec(raw(evTimeSet, [8]uint64{uint64(n.Unix()), uint64(n.Nanosecond()), uint64(now.UnixNano() + taiOffset())}, "", "", "", ""))
		if !strings.Contains(a.Title, c.sign) {
			t.Errorf("offset %v: %q", c.off, a.Title)
		}
	}
}

func TestSymbolizeHidesAddress(t *testing.T) {
	if s := symbolize(0x1234); strings.Contains(s, "1234") {
		t.Errorf("raw address leaked: %q", s)
	}
}

// A flapping link must end with its current state, not with an old "DOWN".
func TestFlappingLinkOrder(t *testing.T) {
	s, b := bufSink()
	t0 := time.Now()
	for i, up := range []uint64{0, 1, 0, 1} {
		e := raw(evCarrier, [8]uint64{up}, "eno1", "", "", "")
		e.TS = uint64(i) * 1e9
		s.Emit(func() *Alert { return decode(e, t0) })
	}
	s.Flush(t0.Add(15 * time.Second))
	l := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(l) != 4 || !strings.Contains(l[2], "repeated 1×") || !strings.Contains(l[3], "link UP") {
		t.Errorf("got:\n%s", b)
	}
}

func TestServicesPollFailure(t *testing.T) {
	s, b := bufSink()
	m := NewOSMonitor(90, 97)
	users := []session{{name: "ana"}}
	var units []string
	var err error
	m.units = func(*session) ([]string, error) { return units, err }
	m.sessions = func() []session { return users }
	poll := func() string {
		b.Reset()
		m.pollServices(time.Now(), s.Emit)
		return b.String()
	}
	units = []string{"foo.service"}
	if out := poll(); strings.Count(out, "in failed state") != 1 { // same unit and title: second is deduplicated
		t.Errorf("first poll: %q", out)
	}
	units, err = nil, errors.New("timeout")
	if out := poll(); out != "" {
		t.Errorf("a failed poll must not report anything: %q", out)
	}
	if len(m.failed) != 2 {
		t.Errorf("state lost: %v", m.failed)
	}
	units, err, users = []string{"foo.service"}, nil, nil
	if out := poll(); out != "" {
		t.Errorf("logout must not look like a recovery: %q", out)
	}
	units = nil
	if out := poll(); strings.Count(out, "recovered") != 1 {
		t.Errorf("recovery: %q", out)
	}
}

func TestLogRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	l, err := openLog(p, 25)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"aaaaaaaaa\n", "bbbbbbbbb\n", "ccccccccc\n"} {
		if _, err := l.Write([]byte(x)); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := os.ReadFile(p + ".1")
	cur, _ := os.ReadFile(p)
	if string(old) != "aaaaaaaaa\nbbbbbbbbb\n" || string(cur) != "ccccccccc\n" {
		t.Errorf("old=%q cur=%q", old, cur)
	}
}

// Alerts that did not fit in a slow browser's queue come from the history.
func TestStreamRefillsGap(t *testing.T) {
	h := NewWebHub(1000)
	ch, last := h.subscribe()
	var b bytes.Buffer
	for i := 0; i < 300; i++ {
		h.Publish(testAlert(i, SevInfo))
	}
	drain := func() {
		for len(ch) > 0 {
			if a := <-ch; a.ID > last {
				last = h.sendFrom(&b, a, last)
			}
		}
	}
	drain()
	h.Publish(testAlert(300, SevInfo))
	drain()
	if n := strings.Count(b.String(), "event: alert"); n != 301 || last != 301 {
		t.Errorf("sent %d alerts, last id %d", n, last)
	}
}

func TestBuiltinDriverNeedsNoModule(t *testing.T) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skip("no kernel BTF:", err)
	}
	in := &hook{target: "kobject_uevent_env", module: "x"}
	out := &hook{target: "hwwatch_no_such_function", module: "x"}
	clearBuiltin([]*hook{in, out}, kernel)
	if in.module != "" || out.module != "x" {
		t.Errorf("builtin=%q missing=%q", in.module, out.module)
	}
}

// A GPU switching its PCIe link speed every second must not flood the output.
func TestPCIeLinkGroupedPerPort(t *testing.T) {
	s, b := bufSink()
	t0 := time.Now()
	for i := 0; i < 240; i++ {
		now := t0.Add(time.Duration(i) * time.Second)
		for _, port := range []string{"0000:02:04.0", "0000:02:01.0"} {
			e := raw(evPCIeLink, [8]uint64{3, 20 + uint64(i%2), 21}, port, "", "", "")
			e.TS = uint64(i) * 1e9
			s.Emit(func() *Alert { return decode(e, t0) })
		}
		s.Flush(now)
	}
	// Per port: the first change, then summaries at 1 and 3 minutes.
	for _, port := range []string{"0000:02:04.0", "0000:02:01.0"} {
		if n := strings.Count(b.String(), port); n != 3 {
			t.Errorf("%s: %d lines, want 3", port, n)
		}
	}
	if !strings.Contains(b.String(), "(60 changes in 1m0s)") {
		t.Errorf("no summary:\n%s", b)
	}
	s.Flush(t0.Add(time.Hour)) // last summary
	s.Flush(t0.Add(2 * time.Hour))
	if len(s.bursts) != 0 {
		t.Errorf("quiet bursts not forgotten: %d", len(s.bursts))
	}
}

func TestInfoGroupingSparesNotices(t *testing.T) {
	s, b := bufSink()
	now := time.Now()
	for i := 0; i < 10; i++ {
		for _, sev := range []Severity{SevInfo, SevNotice} {
			s.Emit(func() *Alert { return &Alert{Time: now, Sev: sev, Cat: "x", Dev: sev.String(), Title: "t"} })
		}
	}
	if i, n := strings.Count(b.String(), "[x] INFO"), strings.Count(b.String(), "[x] NOTICE"); i != burstFree || n != 10 {
		t.Errorf("info=%d notice=%d", i, n)
	}
}
