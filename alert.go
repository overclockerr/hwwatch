// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type Severity int

const (
	SevInfo   Severity = iota // logged only
	SevNotice                 // relevant event (main device plugged/unplugged)
	SevWarn                   // anomaly
	SevCrit                   // hardware failure or risk of data loss
)

var sevNames = [...]string{N("INFO"), N("NOTICE"), N("WARNING"), N("CRITICAL")}

func (s Severity) String() string { return sevNames[s] }

// Local returns the severity name in language l.
func (s Severity) Local(l string) string { return Tl(l, sevNames[s]) }

// MarshalJSON keeps stable, untranslated values for machine consumers.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal([...]string{"info", "notice", "warning", "critical"}[s])
}

func parseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "info":
		return SevInfo, nil
	case "notice":
		return SevNotice, nil
	case "warn", "warning":
		return SevWarn, nil
	case "crit", "critical":
		return SevCrit, nil
	}
	return 0, fmt.Errorf("invalid severity %q (use info, notice, warn, crit)", s)
}

type Alert struct {
	Time    time.Time `json:"time"`
	Sev     Severity  `json:"severity"`
	Cat     string    `json:"category"` // stable identifier, never translated
	Dev     string    `json:"device,omitempty"`
	Title   string    `json:"title"`
	Detail  string    `json:"detail,omitempty"`
	Repeats int       `json:"repeats,omitempty"`
	Virtual bool      `json:"-"`
	Key     string    `json:"-"` // dedup key; empty = Cat+Dev+Title

	// Chatty marks routine events that swing back and forth all the time
	// (PCIe link speed, cooling levels): grouped from the first repeat.
	Chatty bool `json:"-"`

	// Title and Detail are always English (log file, JSON, journal).
	// LocTitle/LocDetail hold the -lang translation, set by localize()
	// when -lang is not English.
	LocTitle  string `json:"-"`
	LocDetail string `json:"-"`
}

// text returns title and detail in English or, if local, in -lang.
func (a *Alert) text(local bool) (string, string) {
	if local && a.LocTitle != "" {
		return a.LocTitle, a.LocDetail
	}
	return a.Title, a.Detail
}

type Config struct {
	MinSev    Severity
	NotifySev Severity
	Notify    bool
	JSON      bool
	LogPath   string
	LogMax    int64 // bytes; 0 = no rotation
	Virtual   bool
}

// Sink receives alerts from every source, deduplicates, prints, logs and notifies.
type Sink struct {
	cfg   Config
	mu    sync.Mutex
	out   io.Writer
	log   *logFile
	color bool
	jrnl  bool // stdout is the journal: a <N> prefix sets the priority

	seen   map[string]*dedup
	bursts map[string]*burst // grouped info events, by Key

	notifyCh      chan *Alert
	notifyDropped int

	web *WebHub // nil unless -web is set
}

type dedup struct {
	last       time.Time
	suppressed int
	sample     *Alert
}

const dedupWindow = 10 * time.Second

// burst groups info events with the same key (same device and kind of event).
type burst struct {
	start   time.Time
	window  time.Duration
	shown   int
	grouped int  // since start
	varied  bool // titles differ: "changes" instead of "repeated"
	title   string
	sample  *Alert // latest grouped event
}

const (
	burstWindow    = time.Minute      // first summary; doubles while the burst goes on
	burstMaxWindow = 15 * time.Minute // longest interval between summaries
	burstFree      = 3                // events shown before grouping starts
)

// groupLocked reports whether a was absorbed by an ongoing burst. Only info
// events are grouped: a notice may be the recovery from an anomaly and must
// always be shown.
func (s *Sink) groupLocked(a *Alert) bool {
	b, ok := s.bursts[a.Key]
	if !ok {
		if s.bursts == nil {
			s.bursts = map[string]*burst{}
		}
		b = &burst{start: a.Time, window: burstWindow, title: a.Title}
		s.bursts[a.Key] = b
	}
	free := burstFree
	if a.Chatty {
		free = 1
	}
	if a.Title != b.title {
		b.varied = true
	}
	if b.shown < free {
		b.shown++
		return false
	}
	b.grouped++
	b.sample = a
	return true
}

// flushBurstsLocked publishes the summary of each burst whose window ended,
// with the latest state, and forgets the ones that went quiet.
func (s *Sink) flushBurstsLocked(now time.Time) {
	for k, b := range s.bursts {
		if now.Sub(b.start) < b.window {
			continue
		}
		if b.grouped == 0 {
			delete(s.bursts, k)
			continue
		}
		r := *b.sample
		r.Repeats = b.grouped
		r.addSuffix(b.grouped, now.Sub(b.start).Round(time.Second), b.varied)
		s.emitLocked(&r)
		b.start, b.grouped = now, 0
		b.window = min(2*b.window, burstMaxWindow)
	}
}

// addSuffix appends the number of grouped events to the title.
func (a *Alert) addSuffix(n int, dur time.Duration, varied bool) {
	suffix := localize(func() *Alert {
		if varied {
			return &Alert{Title: T(" (%d changes in %s)", n, dur)}
		}
		return &Alert{Title: T(" (repeated %d× in %s)", n, dur)}
	})
	a.Title += suffix.Title
	if a.LocTitle != "" {
		a.LocTitle += suffix.LocTitle
	}
}

func NewSink(cfg Config) (*Sink, error) {
	s := &Sink{cfg: cfg, out: os.Stdout, seen: map[string]*dedup{}}
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		s.color = os.Getenv("NO_COLOR") == ""
	}
	s.jrnl = toJournal() && !cfg.JSON
	if cfg.LogPath != "" {
		f, err := openLog(cfg.LogPath, cfg.LogMax)
		if err != nil {
			return nil, err
		}
		s.log = f
	}
	if cfg.Notify {
		s.notifyCh = make(chan *Alert, 64)
		go s.notifier()
	}
	return s, nil
}

// Emit builds an alert with localize() and publishes it. build runs once per
// language, so it must only compute the alert, not change monitor state.
func (s *Sink) Emit(build func() *Alert) {
	a := localize(build)
	if a == nil || (a.Virtual && !s.cfg.Virtual) {
		return
	}
	if a.Key == "" {
		a.Key = a.Cat + "|" + a.Dev + "|" + a.Title
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Anomalies are deduplicated and info events grouped; notices (plug/unplug,
	// recoveries) always pass.
	if a.Sev >= SevWarn {
		if d, ok := s.seen[a.Key]; ok && a.Time.Sub(d.last) < dedupWindow {
			d.suppressed++
			d.sample = a
			return
		}
		s.seen[a.Key] = &dedup{last: a.Time}
	} else if d, ok := s.seen[a.Key]; ok {
		// Recovery with the same key (link up after link down): report the
		// pending repeats first, so the last alert shows the current state.
		s.summarizeLocked(d, a.Time)
	}
	if a.Sev == SevInfo && s.groupLocked(a) {
		return
	}
	s.emitLocked(a)
}

// summarizeLocked publishes how many repeats of d were suppressed, if any.
func (s *Sink) summarizeLocked(d *dedup, now time.Time) {
	if d.suppressed == 0 {
		return
	}
	r := *d.sample
	r.Repeats = d.suppressed
	r.addSuffix(d.suppressed, now.Sub(d.last).Round(time.Second), false)
	d.suppressed = 0
	s.emitLocked(&r)
}

// Flush publishes a summary of suppressed repeats. Called periodically.
func (s *Sink) Flush(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, d := range s.seen {
		if now.Sub(d.last) < dedupWindow {
			continue
		}
		s.summarizeLocked(d, now)
		delete(s.seen, k)
	}
	s.flushBurstsLocked(now)
	if s.notifyDropped > 0 {
		n := s.notifyDropped
		s.notifyDropped = 0
		s.emitLocked(localize(func() *Alert {
			return &Alert{Time: now, Sev: SevWarn, Cat: "hwwatch",
				Title: T("%d desktop notifications dropped (rate limit)", n)}
		}))
	}
}

var sevColor = [...]string{"\x1b[2m", "\x1b[36m", "\x1b[33;1m", "\x1b[41;97;1m"}
var sevJournal = [...]int{6, 5, 4, 2}

func (s *Sink) emitLocked(a *Alert) {
	if a.Sev < s.cfg.MinSev {
		return
	}
	if s.web != nil {
		s.web.Publish(a)
	}
	if s.log != nil {
		b, _ := json.Marshal(a)
		s.log.Write(append(b, '\n'))
	}
	switch {
	case s.cfg.JSON:
		b, _ := json.Marshal(a)
		fmt.Fprintln(s.out, string(b))
	default:
		// The journal gets English; an interactive terminal gets -lang.
		l := userLang
		if s.jrnl {
			l = "en"
		}
		title, detail := a.text(l != "en")
		line := fmt.Sprintf("[%s] %s %s", a.Cat, a.Dev, title)
		if a.Dev == "" {
			line = fmt.Sprintf("[%s] %s", a.Cat, title)
		}
		if detail != "" {
			line += " | " + detail
		}
		sev := a.Sev.Local(l)
		switch {
		case s.jrnl:
			fmt.Fprintf(s.out, "<%d>%s %s\n", sevJournal[a.Sev], sev, line)
		case s.color:
			fmt.Fprintf(s.out, "%s %s%-8s\x1b[0m %s\n", a.Time.Format("15:04:05.000"), sevColor[a.Sev], sev, line)
		default:
			fmt.Fprintf(s.out, "%s %-8s %s\n", a.Time.Format(time.RFC3339), sev, line)
		}
	}
	if s.notifyCh != nil && a.Sev >= s.cfg.NotifySev {
		select {
		case s.notifyCh <- a:
		default:
			s.notifyDropped++
		}
	}
}

// ----------------------------------------------------------------- log file

// logFile is the -log file. When it reaches max bytes it becomes path.1
// (replacing the previous one), so it never uses more than about 2*max.
type logFile struct {
	path      string
	f         *os.File
	size, max int64
}

func openLog(path string, max int64) (*logFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	l := &logFile{path: path, f: f, max: max}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		l.max = 0 // never rename a pipe or a device
	} else {
		l.size = fi.Size()
	}
	return l, nil
}

func (l *logFile) Write(b []byte) (int, error) {
	if l.max > 0 && l.size > 0 && l.size+int64(len(b)) > l.max {
		if err := l.rotate(); err != nil {
			fmt.Fprintln(os.Stderr, "hwwatch: log rotation:", err)
		}
		l.size = 0 // on failure, try again only after another max bytes
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return n, err
}

// rotate keeps writing to the current file if a new one cannot be created.
func (l *logFile) rotate() error {
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	l.f.Close()
	l.f = f
	return nil
}

// ---------------------------------------------------- desktop notifications

// notifier rate-limits notifications (at most 8 per 30 s) so a burst of
// errors cannot flood the screen; the excess still goes to the log/journal.
func (s *Sink) notifier() {
	var window time.Time
	sent := 0
	for a := range s.notifyCh {
		now := time.Now()
		if now.Sub(window) > 30*time.Second {
			window, sent = now, 0
		}
		if sent >= 8 {
			s.mu.Lock()
			s.notifyDropped++
			s.mu.Unlock()
			continue
		}
		sent++
		sendDesktop(a)
	}
}

type session struct {
	name     string
	uid, gid uint32
	bus      string
}

// desktopSessions finds graphical sessions with a user D-Bus. When running as
// a service (root), notify-send runs with each user's credentials.
func desktopSessions() []session {
	var out []session
	dirs, _ := filepath.Glob("/run/user/*/bus")
	for _, bus := range dirs {
		uidStr := filepath.Base(filepath.Dir(bus))
		uid, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil || uid < 1000 {
			continue
		}
		if os.Geteuid() != 0 && uint64(os.Geteuid()) != uid {
			continue
		}
		u, err := user.LookupId(uidStr)
		if err != nil {
			continue
		}
		gid, _ := strconv.ParseUint(u.Gid, 10, 32)
		out = append(out, session{u.Username, uint32(uid), uint32(gid), bus})
	}
	return out
}

// command prepares a program to run as the user of the session, connected to
// its D-Bus.
func (sess session) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + sess.bus,
		"XDG_RUNTIME_DIR=" + filepath.Dir(sess.bus),
	}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: sess.uid, Gid: sess.gid}}
	}
	return cmd
}

var notifySend, _ = exec.LookPath("notify-send")

func escapeMarkup(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func sendDesktop(a *Alert) {
	if notifySend == "" {
		return
	}
	urgency := map[Severity]string{SevInfo: "low", SevNotice: "low", SevWarn: "normal", SevCrit: "critical"}[a.Sev]
	icon := map[Severity]string{SevInfo: "dialog-information", SevNotice: "dialog-information",
		SevWarn: "dialog-warning", SevCrit: "dialog-error"}[a.Sev]
	t, d := a.text(true)
	title := fmt.Sprintf("%s: %s", a.Sev.Local(userLang), t)
	body := strings.TrimSpace(a.Dev + "\n" + d)

	for _, sess := range desktopSessions() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := sess.command(ctx, notifySend, "-a", "hwwatch", "-u", urgency, "-i", icon,
			"--", escapeMarkup(title), escapeMarkup(body))
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "hwwatch: notify-send uid %d: %v\n", sess.uid, err)
		}
		cancel()
	}
}

// irqName returns the handlers registered for an IRQ (e.g. "nvme0q3").
func irqName(irq int) string {
	b, err := os.ReadFile(fmt.Sprintf("/sys/kernel/irq/%d/actions", irq))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// bootTime: BPF timestamps use CLOCK_BOOTTIME (which includes suspend).
func bootTime() time.Time {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return time.Now().Add(-time.Duration(ts.Nano()))
}
