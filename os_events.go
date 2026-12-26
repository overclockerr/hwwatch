// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var signalNames = map[uint64][2]string{
	3:  {"SIGQUIT", N("quit with core dump")},
	4:  {"SIGILL", N("illegal instruction")},
	5:  {"SIGTRAP", N("debug trap")},
	6:  {"SIGABRT", N("aborted (abort/assert)")},
	7:  {"SIGBUS", N("bus error")},
	8:  {"SIGFPE", N("arithmetic error")},
	11: {"SIGSEGV", N("segmentation fault")},
	24: {"SIGXCPU", N("CPU time limit exceeded")},
	25: {"SIGXFSZ", N("file size limit exceeded")},
	31: {"SIGSYS", N("bad/blocked syscall (seccomp)")},
}

// Flags of /proc/sys/kernel/tainted (Documentation/admin-guide/tainted-kernels.rst).
var taintNames = []string{
	N("P proprietary module"), N("F module force-loaded"), N("S CPU out of spec"),
	N("R module force-unloaded"), N("M machine check (hardware error)"), N("B bad memory page"),
	N("U taint requested by user"), N("D kernel died (oops)"), N("A ACPI table overridden"),
	N("W kernel warning (WARN)"), N("C staging module"), N("I firmware bug workaround"),
	N("O out-of-tree module"), N("E unsigned module"), N("L soft lockup"),
	N("K livepatch"), N("X auxiliary taint"), N("T built with randstruct"), N("N test module"),
	N("J fwctl in use"),
}

func taintName(bit uint64) string {
	if bit < uint64(len(taintNames)) {
		return T(taintNames[bit])
	}
	return fmt.Sprintf("flag %d", bit)
}

// decodeOS handles software/OS events. Returns false for unknown types.
func decodeOS(a *Alert, e *rawEvent, s1, s2, s3 string) bool {
	x := e.A
	switch e.Type {
	case evCoredump:
		sig, desc := fmt.Sprintf("signal %d", x[0]), ""
		if n, ok := signalNames[x[0]]; ok {
			sig, desc = n[0], T(n[1])
		}
		a.Cat, a.Sev = "process", SevWarn
		if x[0] == 3 || x[0] == 5 {
			a.Sev = SevInfo
		}
		a.Dev = fmt.Sprintf("%s[%d]", s1, x[3])
		a.Title = T("Process %s crashed: %s (%s)", s1, sig, desc)
		det := []string{fmt.Sprintf("uid %d", x[4])}
		if x[0] == 11 || x[0] == 7 || x[0] == 4 || x[0] == 8 {
			det = append(det, T("address 0x%x", x[2]))
		}
		if exe := procExe(x[3]); exe != "" {
			det = append(det, exe)
		}
		a.Detail = strings.Join(det, ", ")
		a.Key = "coredump " + s1 + " " + sig

	case evOOM:
		a.Cat, a.Dev = "memory", fmt.Sprintf("%s[%d]", s1, x[0])
		mib := x[2] * 4 / 1024 // badness points ≈ 4 KiB pages
		if x[3] == 1 {
			a.Sev = SevWarn
			a.Title = T("cgroup memory limit: the kernel killed %s", s1)
		} else {
			a.Sev = SevCrit
			a.Title = T("OUT OF MEMORY: the kernel killed %s", s1)
		}
		a.Detail = T("%s, usage ≈ %d MiB, uid %d", s2, mib, x[4])

	case evHungTask:
		a.Cat, a.Sev, a.Dev = "kernel", SevWarn, fmt.Sprintf("%s[%d]", s1, x[0])
		a.Title = T("Task stuck on I/O or a lock for over 2 min (hung task)")

	case evKWarn:
		a.Cat, a.Sev = "kernel", SevWarn
		loc := symbolize(x[1])
		a.Dev = loc
		a.Title = T("Kernel warning (WARN_ON): bug in kernel/driver")
		var det []string
		if s1 != "" {
			det = append(det, fmt.Sprintf("%s:%d", s1, x[0]))
		}
		det = append(det, T("process %s[%d]", s2, x[2]))
		a.Detail = strings.Join(det, ", ")
		a.Key = fmt.Sprintf("kwarn %x", x[1])

	case evOops:
		a.Cat, a.Sev, a.Dev = "kernel", SevCrit, symbolize(x[1])
		a.Title = T("Kernel OOPS: %s (system may be unstable)", s1)
		a.Detail = T("error 0x%x, process %s[%d]", x[0], s2, x[2])

	case evTaint:
		a.Cat, a.Dev = "kernel", "tainted"
		a.Sev = SevWarn
		if x[0] == 0 || x[0] == 12 || x[0] == 13 { // P, O, E: routine with DKMS
			a.Sev = SevNotice
		}
		a.Title = T("Kernel tainted: %s", taintName(x[0]))
		a.Detail = T("by %s", s1)
		a.Key = fmt.Sprintf("taint %d", x[0])

	case evFSError:
		a.Cat, a.Sev, a.Dev = "fs", SevCrit, s1
		a.Title = T("Filesystem error on %s (corruption or I/O failure)", s3)
		a.Detail = T("%s:%d; run fsck on next boot", s2, x[0])
		a.Key = "fserr " + s1 + " " + s2

	case evJournalAbort:
		a.Cat, a.Sev, a.Dev = "fs", SevCrit, s1
		a.Title = T("Journal aborted: the filesystem will become read-only")
		a.Detail = errnoName(x[0])

	case evMount:
		a.Cat = "fs"
		ro := x[0] == 1
		if x[1] == 1 { // remount
			a.Dev = s1 + " (" + s2 + ")"
			if ro {
				a.Sev, a.Title = SevNotice, T("Filesystem remounted READ-ONLY")
			} else {
				a.Sev, a.Title = SevInfo, T("Filesystem remounted read-write")
			}
		} else {
			a.Sev, a.Dev = SevNotice, s1
			if ro {
				a.Title = T("Filesystem %s mounted (read-only)", s2)
			} else {
				a.Title = T("Filesystem %s mounted", s2)
			}
		}
		a.Detail = T("by %s", s3)

	case evUmount:
		a.Cat, a.Sev, a.Dev = "fs", SevNotice, s1
		a.Title = T("Filesystem %s unmounted", s2)
		a.Detail = T("by %s", s3)

	case evTimeSet:
		newNs := int64(x[0])*1e9 + int64(x[1])
		delta := time.Duration(newNs - (int64(x[2]) - taiOffset()))
		a.Cat, a.Dev = "clock", "CLOCK_REALTIME"
		a.Sev = SevInfo
		if delta > 2*time.Second || delta < -2*time.Second {
			a.Sev = SevNotice
		}
		step := delta.Round(time.Millisecond).String()
		if !strings.HasPrefix(step, "-") {
			step = "+" + step
		}
		a.Title = T("System clock stepped by %s", step)
		a.Detail = T("by %s", s1)

	case evModuleLoad:
		a.Cat, a.Sev, a.Dev = "module", SevInfo, s1
		var flags []string
		for b := uint64(0); b < 20; b++ {
			if x[0]&(1<<b) != 0 {
				flags = append(flags, taintName(b))
			}
		}
		if x[1] == 0 {
			flags = append(flags, T("missing/invalid signature"))
		}
		if len(flags) > 0 {
			a.Sev = SevNotice
			a.Title = T("Kernel module loaded (%s)", strings.Join(flags, ", "))
		} else {
			a.Title = T("Kernel module loaded")
		}
		a.Detail = T("by %s", s2)

	case evModuleFree:
		a.Cat, a.Sev, a.Dev = "module", SevInfo, s1
		a.Title = T("Kernel module removed")

	default:
		return false
	}
	return true
}

// Kernel messages that indicate software errors. When a structured hook
// already covers the same event, the printk copy becomes informational.
var kernelPatterns = []struct {
	match string
	sev   Severity
	title string
}{
	{"soft lockup", SevCrit, N("CPU stuck (soft lockup)")},
	{"hard LOCKUP", SevCrit, N("CPU stuck (hard lockup)")},
	{"detected stall", SevCrit, N("RCU stall")},
	{"blocked for more than", SevInfo, ""}, // sched_process_hang
	{"Out of memory", SevInfo, ""},         // oom_kill_process
	{"oom-kill", SevInfo, ""},
	{"BUG: unable to handle", SevInfo, ""},    // __die
	{"BUG: kernel NULL pointer", SevInfo, ""}, // __die
	{"BUG: sleeping function", SevWarn, N("Kernel bug")},
	{"BUG: scheduling while atomic", SevWarn, N("Kernel bug")},
	// Workqueue lockups, bad page state, KASAN...: no other hook sees them.
	{"BUG:", SevCrit, N("Serious kernel bug")},
	{"Oops", SevInfo, ""},
	{"WARNING:", SevInfo, ""},
	{"EXT4-fs error", SevInfo, ""}, // ext4_error
	{"Remounting filesystem read-only", SevCrit, N("Filesystem remounted read-only after an error")},
	{"I/O error", SevWarn, N("I/O error")},
	{"Hardware Error", SevInfo, ""}, // mce_record
	{"AER:", SevInfo, ""},           // aer_event
	{"segfault at", SevInfo, ""},    // vfs_coredump
	{"audit:", SevInfo, ""},
}

func classifyKernelText(text string) (Severity, string, bool) {
	for _, p := range kernelPatterns {
		if strings.Contains(text, p.match) {
			return p.sev, p.title, true
		}
	}
	return 0, "", false
}

// ------------------------------------------------------------- helpers

func procExe(pid uint64) string {
	if pid == 0 {
		return ""
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return exe
}

var (
	ksymOnce sync.Once
	ksyms    []ksym
)

type ksym struct {
	addr uint64
	name string
}

// symbolize turns a kernel address into "function+0xoff [module]". The raw
// address is never shown when it cannot be resolved: alerts reach the web UI
// and notifications, and a kernel address there would defeat KASLR.
func symbolize(addr uint64) string {
	ksymOnce.Do(func() {
		f, err := os.Open("/proc/kallsyms")
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 3 || (fl[1] != "t" && fl[1] != "T") {
				continue
			}
			v, err := strconv.ParseUint(fl[0], 16, 64)
			if err != nil || v == 0 {
				continue
			}
			name := fl[2]
			if len(fl) > 3 {
				name += " " + fl[3]
			}
			ksyms = append(ksyms, ksym{v, name})
		}
		sort.Slice(ksyms, func(i, j int) bool { return ksyms[i].addr < ksyms[j].addr })
	})
	i := sort.Search(len(ksyms), func(i int) bool { return ksyms[i].addr > addr }) - 1
	if i < 0 || addr == 0 {
		return T("unknown function")
	}
	s := ksyms[i]
	name, mod, _ := strings.Cut(s.name, " ")
	out := fmt.Sprintf("%s+0x%x", name, addr-s.addr)
	if mod != "" {
		out += " " + mod
	}
	return out
}
