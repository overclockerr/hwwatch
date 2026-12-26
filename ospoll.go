// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// OSMonitor samples OS state that has no suitable kernel event:
//   - failed systemd units (state of PID 1 and user managers, not the kernel);
//   - disk space (the kernel only complains once it already hit ENOSPC);
//   - memory and I/O PSI (the system choking before the OOM killer runs).
type OSMonitor struct {
	DiskWarn, DiskCrit float64

	failed map[string]bool
	levels map[string]int
	taint  uint64
	first  bool

	// Replaced in tests.
	units    func(*session) ([]string, error)
	sessions func() []session
}

func NewOSMonitor(diskWarn, diskCrit float64) *OSMonitor {
	m := &OSMonitor{DiskWarn: diskWarn, DiskCrit: diskCrit, failed: map[string]bool{},
		levels: map[string]int{}, first: true, units: failedUnits, sessions: desktopSessions}
	// Taint flags already set at startup do not raise alerts.
	if b, err := os.ReadFile("/proc/sys/kernel/tainted"); err == nil {
		m.taint, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	return m
}

// NewTaint reports whether the flag was not set yet (and marks it as seen).
func (m *OSMonitor) NewTaint(bit uint64) bool {
	if bit >= 64 || m.taint&(1<<bit) != 0 {
		return false
	}
	m.taint |= 1 << bit
	return true
}

func (m *OSMonitor) Poll(emit func(func() *Alert)) {
	now := time.Now()
	m.pollServices(now, emit)
	m.pollDisks(now, emit)
	m.pollPSI(now, emit)
	m.first = false
}

// --------------------------------------------------------------- services

func (m *OSMonitor) pollServices(now time.Time, emit func(func() *Alert)) {
	cur := map[string]bool{}
	polled := map[string]bool{} // scopes whose state is known in this round
	add := func(scope string, sess *session) {
		units, err := m.units(sess)
		if err != nil {
			// Unknown is not "nothing failed": keep the previous state.
			for k := range m.failed {
				if sc, _, _ := strings.Cut(k, " "); sc == scope {
					cur[k] = true
				}
			}
			return
		}
		polled[scope] = true
		for _, u := range units {
			cur[scope+" "+u] = true
		}
	}
	add("system", nil)
	// User services (pipewire, wireplumber...) of every logged-in user.
	for _, sess := range m.sessions() {
		add(sess.name, &sess)
	}
	for k := range cur {
		if !m.failed[k] {
			scope, unit, _ := strings.Cut(k, " ")
			first := m.first
			emit(func() *Alert {
				a := &Alert{Time: now, Sev: SevWarn, Cat: "service", Dev: unit, Title: T("systemd service failed")}
				if first {
					a.Title = T("systemd service in failed state")
				}
				if scope == "system" {
					a.Detail = T("see: journalctl -u %s", unit)
				} else {
					a.Detail = T("user %s; see: journalctl --user -u %s", scope, unit)
				}
				return a
			})
		}
	}
	for k := range m.failed {
		scope, unit, _ := strings.Cut(k, " ")
		if !cur[k] && polled[scope] { // a user who logged out is not a recovery
			emit(func() *Alert {
				return &Alert{Time: now, Sev: SevNotice, Cat: "service", Dev: unit, Title: T("Service recovered from failed state")}
			})
		}
	}
	m.failed = cur
}

// failedUnits lists the failed units of the system manager or, with a session,
// of that user's manager. It runs as the user instead of using
// --machine=user@.host, which starts a transient unit and a PAM login session
// on every call.
func failedUnits(sess *session) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := []string{"list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"}
	var cmd *exec.Cmd
	if sess == nil {
		cmd = exec.CommandContext(ctx, "systemctl", args...)
	} else {
		cmd = sess.command(ctx, "systemctl", append([]string{"--user"}, args...)...)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var units []string
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units, nil
}

// ------------------------------------------------------------- disk space

var realFS = map[string]bool{"ext4": true, "ext3": true, "ext2": true, "btrfs": true, "xfs": true,
	"vfat": true, "exfat": true, "ntfs3": true, "f2fs": true, "zfs": true, "bcachefs": true}

func (m *OSMonitor) pollDisks(now time.Time, emit func(func() *Alert)) {
	b, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		mp := strings.ReplaceAll(f[1], `\040`, " ")
		var st unix.Statfs_t
		if unix.Statfs(mp, &st) != nil || st.Blocks == 0 {
			continue
		}
		used := float64(st.Blocks - st.Bfree)
		pct := 100 * used / (used + float64(st.Bavail))
		key := "disk " + f[0]
		prev := m.levels[key]
		lvl := nextLevel(prev, pct, m.DiskWarn, m.DiskCrit, 2)
		m.levels[key] = lvl
		if lvl == prev {
			continue
		}
		free := float64(st.Bavail) * float64(st.Bsize) / (1 << 30)
		dev := mp + " (" + f[0] + ")"
		emit(func() *Alert {
			a := &Alert{Time: now, Cat: "disk-space", Dev: dev, Detail: T("%.1f GiB free", free)}
			switch lvl {
			case 2:
				a.Sev, a.Title = SevCrit, T("Disk almost FULL: %.0f%% used", pct)
			case 1:
				a.Sev, a.Title = SevWarn, T("Low disk space: %.0f%% used", pct)
			default:
				a.Sev, a.Title = SevNotice, T("Disk space back to normal: %.0f%% used", pct)
			}
			return a
		})
	}
}

// -------------------------------------------------------------------- PSI

// "full avg10" = share of the last 10 s in which ALL tasks were stalled
// waiting for the resource: the system is choking.
var psiLimits = []struct {
	res, name  string
	warn, crit float64
}{
	{"memory", N("memory"), 10, 30},
	{"io", N("disk I/O"), 40, 80},
}

func psiFull(res string) (float64, bool) {
	b, err := os.ReadFile("/proc/pressure/" + res)
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "full ") {
			continue
		}
		for _, kv := range strings.Fields(l) {
			if v, ok := strings.CutPrefix(kv, "avg10="); ok {
				f, err := strconv.ParseFloat(v, 64)
				return f, err == nil
			}
		}
	}
	return 0, false
}

func (m *OSMonitor) pollPSI(now time.Time, emit func(func() *Alert)) {
	for _, p := range psiLimits {
		v, ok := psiFull(p.res)
		if !ok {
			continue
		}
		key := "psi " + p.res
		prev := m.levels[key]
		lvl := nextLevel(prev, v, p.warn, p.crit, 5)
		m.levels[key] = lvl
		if lvl == prev {
			continue
		}
		emit(func() *Alert {
			a := &Alert{Time: now, Cat: "pressure", Dev: p.res, Detail: fmt.Sprintf("PSI full avg10=%.1f%%", v)}
			switch lvl {
			case 2:
				a.Sev, a.Title = SevCrit, T("System STALLING: out of %s", T(p.name))
			case 1:
				a.Sev, a.Title = SevWarn, T("System slowed down by %s pressure", T(p.name))
			default:
				a.Sev, a.Title = SevNotice, T("%s pressure back to normal", T(p.name))
			}
			return a
		})
	}
}

// taiOffset returns the TAI-UTC offset known to the kernel, in ns (0 if unset).
func taiOffset() int64 {
	var tx unix.Timex
	if _, err := unix.Adjtimex(&tx); err != nil {
		return 0
	}
	return int64(tx.Tai) * 1e9
}
