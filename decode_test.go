// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func raw(typ uint32, a [8]uint64, s1, s2, s3, msg string) *rawEvent {
	e := &rawEvent{Type: typ, A: a}
	copy(e.S1[:], s1)
	copy(e.S2[:], s2)
	copy(e.S3[:], s3)
	copy(e.Msg[:], msg)
	return e
}

func dec(e *rawEvent) *Alert { return decode(e, time.Now()) }

func TestRawEventLayout(t *testing.T) {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, rawEvent{}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != rawEventSize {
		t.Fatalf("struct event is %d bytes, want %d (keep in sync with the BPF side)", buf.Len(), rawEventSize)
	}
	b := make([]byte, rawEventSize)
	binary.LittleEndian.PutUint32(b[8:], evAER)
	copy(b[80:], "0000:01:00.0")
	e, err := parseRaw(b)
	if err != nil || e.Type != evAER || cstr(e.S1[:]) != "0000:01:00.0" {
		t.Fatalf("parseRaw: %+v %v", e, err)
	}
}

func TestMCE(t *testing.T) {
	cases := []struct {
		status uint64
		sev    Severity
		want   string
	}{
		{mciVal | mciEN | mciAddrV, SevWarn, "corrected"},
		{mciVal | mciEN | mciUC, SevCrit, "UNCORRECTED"},
		{mciVal | mciEN | mciUC | mciPCC, SevCrit, "FATAL"},
		{mciVal | mciDeferred, SevWarn, "deferred"},
	}
	for _, c := range cases {
		// IPID of a UMC bank (HWID 0x96, McaType 0)
		a := dec(raw(evMCE, [8]uint64{c.status, 0x1234, 0, 0, 0x96 << 32, 15, 3, 0}, "", "", "", ""))
		if a.Sev != c.sev || !strings.Contains(a.Title, c.want) || !strings.Contains(a.Title, "UMC") {
			t.Errorf("status %#x: %v %q", c.status, a.Sev, a.Title)
		}
	}
}

func TestAER(t *testing.T) {
	a := dec(raw(evAER, [8]uint64{1 << 6, 2}, "0000:01:00.0", "", "", ""))
	if a.Sev != SevWarn || !strings.Contains(a.Title, "BadTLP") {
		t.Errorf("corrected: %v %q", a.Sev, a.Title)
	}
	a = dec(raw(evAER, [8]uint64{1 << 14, 0}, "0000:01:00.0", "", "", ""))
	if a.Sev != SevCrit || !strings.Contains(a.Title, "CmpltTO") {
		t.Errorf("uncorrected: %v %q", a.Sev, a.Title)
	}
}

func TestNVMe(t *testing.T) {
	// SCT 2 (media) SC 0x81: unrecovered read error
	a := dec(raw(evNVMeStatus, [8]uint64{0x281, 0, 0, 1000}, "nvme0n1", "", "", ""))
	if a.Sev != SevCrit || !strings.Contains(a.Title, "UNRECOVERED") || !strings.Contains(a.Detail, "sector=1000") {
		t.Errorf("media: %v %q %q", a.Sev, a.Title, a.Detail)
	}
	// Admin command (no disk): informational, no bogus sector
	a = dec(raw(evNVMeStatus, [8]uint64{0x10e, 0, 0, ^uint64(0)}, "", "", "", ""))
	if a.Sev != SevInfo || strings.Contains(a.Detail, "sector") {
		t.Errorf("admin: %v %q", a.Sev, a.Detail)
	}
	// SMART AEN: spare below threshold
	a = dec(raw(evNVMeAsync, [8]uint64{0x0201, 0}, "", "", "", ""))
	if a.Sev != SevCrit || !strings.Contains(a.Title, "spare") {
		t.Errorf("aen: %v %q", a.Sev, a.Title)
	}
}

func TestUeventUSB(t *testing.T) {
	msg := make([]byte, 256)
	copy(msg, "Logitech, Inc.")
	copy(msg[128:], "HD Pro Webcam C920")
	a := dec(raw(evUevent, [8]uint64{0, 0, 0x046d, 0x082d, 3}, "3-2", "usb", "usb_device", string(msg)))
	if a.Sev != SevNotice || a.Dev != "usb 3-2 046d:082d" || !strings.Contains(a.Title, "C920") {
		t.Errorf("usb: %v %q %q", a.Sev, a.Dev, a.Title)
	}
	// USB interfaces and the like: informational only
	a = dec(raw(evUevent, [8]uint64{0}, "3-2:1.0", "usb", "usb_interface", ""))
	if a.Sev != SevInfo {
		t.Errorf("interface: %v", a.Sev)
	}
	// Monitor hotplug
	env := make([]byte, 256)
	copy(env[128:], "HOTPLUG=1")
	a = dec(raw(evUevent, [8]uint64{2}, "card1", "drm", "drm_minor", string(env)))
	if a.Sev != SevNotice || !strings.Contains(a.Title, "Monitor") {
		t.Errorf("drm: %v %q", a.Sev, a.Title)
	}
}

func TestPrintk(t *testing.T) {
	a := dec(raw(evPrintk, [8]uint64{3}, "+pci:0000:04:00.0", "pci", "", "r8169 0000:04:00.0 eno1: rtl_rxtx_empty_cond == 0 (loop: 42, delay: 100)."))
	if a.Sev != SevWarn || a.Dev != "pci 0000:04:00.0" {
		t.Errorf("dev_err: %v %q", a.Sev, a.Dev)
	}
	a = dec(raw(evPrintk, [8]uint64{3}, "", "", "", "[Hardware Error]: Corrected error"))
	if a.Sev != SevInfo {
		t.Errorf("MCE duplicate should be info: %v", a.Sev)
	}
}

func TestCstrSanitizes(t *testing.T) {
	if got := cstr([]byte("evil\x1b[31m\nname\x00junk")); got != "evil[31mname" {
		t.Errorf("cstr = %q", got)
	}
}

func TestThresholds(t *testing.T) {
	// NVMe exporting max 83.85 and crit 84.85
	w, c, ok := thresholds("nvme", 83.85, 84.85, true, true)
	if !ok || w != 74.85 || c != 84.85 {
		t.Errorf("nvme: %v %v %v", w, c, ok)
	}
	// amdgpu: crit only
	w, c, _ = thresholds("amdgpu", 0, 97, false, true)
	if w != 87 || c != 97 {
		t.Errorf("amdgpu: %v %v", w, c)
	}
	// k10temp: no exported thresholds
	w, c, ok = thresholds("k10temp", 0, 0, false, false)
	if !ok || w != 85 || c != 95 {
		t.Errorf("k10temp: %v %v", w, c)
	}
	// nonsense crit (-273150 m°C) is ignored
	if _, _, ok := thresholds("x", 0, -273.15, false, true); ok {
		t.Error("implausible threshold accepted")
	}
}

func TestHysteresis(t *testing.T) {
	seq := []struct {
		t    float64
		want int
	}{{80, 0}, {86, 1}, {84, 1}, {81, 0}, {96, 2}, {94, 2}, {91, 1}, {50, 0}}
	lvl := 0
	for _, s := range seq {
		lvl = nextLevel(lvl, s.t, 85, 95, 3)
		if lvl != s.want {
			t.Fatalf("%.0f°C: level %d, want %d", s.t, lvl, s.want)
		}
	}
}

func TestDedup(t *testing.T) {
	var out bytes.Buffer
	s := &Sink{cfg: Config{MinSev: SevInfo, JSON: true}, out: &out, seen: map[string]*dedup{}}
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		s.Emit(func() *Alert {
			return &Alert{Time: t0.Add(time.Duration(i) * time.Second), Sev: SevCrit, Cat: "disk", Dev: "sda", Title: "error"}
		})
	}
	if n := strings.Count(out.String(), "\n"); n != 1 {
		t.Fatalf("want 1 alert before flush, got %d", n)
	}
	s.Flush(t0.Add(time.Minute))
	if !strings.Contains(out.String(), `"repeats":4`) {
		t.Fatalf("missing repeat summary: %s", out.String())
	}
	// State events are not deduplicated (fast plug/unplug).
	out.Reset()
	for i := 0; i < 3; i++ {
		s.Emit(func() *Alert { return &Alert{Time: t0, Sev: SevNotice, Cat: "hotplug", Title: "USB connected"} })
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Fatalf("notice wrongly deduplicated: %d", n)
	}
}

func TestVirtualFiltered(t *testing.T) {
	var out bytes.Buffer
	s := &Sink{cfg: Config{MinSev: SevInfo, JSON: true}, out: &out, seen: map[string]*dedup{}}
	s.Emit(func() *Alert { return dec(raw(evCarrier, [8]uint64{0, 1}, "veth1234", "", "", "")) })
	if out.Len() != 0 {
		t.Fatalf("virtual interface not filtered: %s", out.String())
	}
}

func TestJSONIsStableAcrossLanguages(t *testing.T) {
	defer setLang("en")
	setLang("pt")
	var out bytes.Buffer
	s := &Sink{cfg: Config{MinSev: SevInfo, JSON: true}, out: &out, seen: map[string]*dedup{}}
	s.Emit(func() *Alert { return dec(raw(evBlockError, [8]uint64{7, 4660, 512, 0}, "sdb", "", "", "")) })
	got := out.String()
	if !strings.Contains(got, `"category":"disk"`) || !strings.Contains(got, `"severity":"critical"`) {
		t.Errorf("category/severity must stay English: %s", got)
	}
	if !strings.Contains(got, "MEDIUM error") || strings.Contains(got, "MÍDIA") {
		t.Errorf("JSON title must stay English: %s", got)
	}
}

// The journal gets English; an interactive terminal follows -lang.
func TestTextOutputLanguage(t *testing.T) {
	defer setLang("en")
	setLang("pt")
	ev := raw(evBlockError, [8]uint64{7, 4660, 512, 0}, "sdb", "", "", "")
	for _, c := range []struct {
		jrnl      bool
		want, not string
	}{
		{true, "<2>CRITICAL [disk] sdb Disk I/O error: MEDIUM error", "MÍDIA"},
		{false, "[disk] sdb Erro de E/S em disco: erro de MÍDIA", "MEDIUM"},
	} {
		var out bytes.Buffer
		s := &Sink{cfg: Config{MinSev: SevInfo}, out: &out, jrnl: c.jrnl, seen: map[string]*dedup{}}
		s.Emit(func() *Alert { return dec(ev) })
		if got := out.String(); !strings.Contains(got, c.want) || strings.Contains(got, c.not) {
			t.Errorf("journal=%v: %q", c.jrnl, got)
		}
	}
}

func TestCoredump(t *testing.T) {
	a := dec(raw(evCoredump, [8]uint64{11, 1, 0x10, 0, 1000}, "firefox", "", "", ""))
	if a.Sev != SevWarn || !strings.Contains(a.Title, "SIGSEGV") || !strings.Contains(a.Detail, "0x10") {
		t.Errorf("segv: %v %q %q", a.Sev, a.Title, a.Detail)
	}
	a = dec(raw(evCoredump, [8]uint64{3}, "bash", "", "", ""))
	if a.Sev != SevInfo {
		t.Errorf("SIGQUIT should be info: %v", a.Sev)
	}
}

func TestOOMAndFS(t *testing.T) {
	a := dec(raw(evOOM, [8]uint64{4242, 0, 262144, 0, 1000}, "chrome", "Out of memory", "", ""))
	if a.Sev != SevCrit || !strings.Contains(a.Detail, "1024 MiB") {
		t.Errorf("global oom: %v %q", a.Sev, a.Detail)
	}
	a = dec(raw(evOOM, [8]uint64{1, 0, 0, 1}, "x", "Memory cgroup out of memory", "", ""))
	if a.Sev != SevWarn {
		t.Errorf("cgroup oom: %v", a.Sev)
	}
	a = dec(raw(evFSError, [8]uint64{123}, "nvme0n1p2", "ext4_lookup", "ext4", ""))
	if a.Sev != SevCrit || a.Dev != "nvme0n1p2" {
		t.Errorf("ext4: %v %q", a.Sev, a.Dev)
	}
	a = dec(raw(evMount, [8]uint64{1, 1}, "nvme0n1p2", "ext4", "mount", ""))
	if !strings.Contains(a.Title, "READ-ONLY") {
		t.Errorf("remount ro: %q", a.Title)
	}
}

func TestKernelTextClassification(t *testing.T) {
	a := dec(raw(evPrintk, [8]uint64{0}, "", "", "", "watchdog: BUG: soft lockup - CPU#3 stuck for 22s! [kworker:123]"))
	if a.Sev != SevCrit || !strings.Contains(a.Title, "soft lockup") {
		t.Errorf("soft lockup: %v %q", a.Sev, a.Title)
	}
	a = dec(raw(evPrintk, [8]uint64{3}, "", "", "", "INFO: task jbd2/nvme0n1p2:412 blocked for more than 122 seconds."))
	if a.Sev != SevInfo {
		t.Errorf("hung task via printk should be info (dedicated hook): %v", a.Sev)
	}
}

func TestTaintOnlyNew(t *testing.T) {
	m := &OSMonitor{taint: 1 << 12} // O already set at boot
	if m.NewTaint(12) {
		t.Error("taint already set was reported")
	}
	if !m.NewTaint(9) || m.NewTaint(9) {
		t.Error("taint W should be new exactly once")
	}
}

// Runs against the real /proc and /sys of the machine running the tests.
func TestOSMonitorOnHost(t *testing.T) {
	m := NewOSMonitor(90, 97)
	var got []*Alert
	m.Poll(func(b func() *Alert) { got = append(got, b()) })
	for _, a := range got {
		t.Logf("%s [%s] %s: %s | %s", a.Sev, a.Cat, a.Dev, a.Title, a.Detail)
	}
	m.DiskWarn, m.DiskCrit = 0.001, 0.002 // force an alert on every disk
	got = nil
	m.Poll(func(b func() *Alert) { got = append(got, b()) })
	n := 0
	for _, a := range got {
		if a.Cat == "disk-space" {
			n++
		}
	}
	if n == 0 {
		t.Skip("no regular filesystem visible (container?)")
	}
}
