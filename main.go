// SPDX-License-Identifier: MIT

// hwwatch monitors and alerts on hardware, kernel and OS events using eBPF.
//
// Sources:
//   - tracepoints and fentry/fexit in the kernel (bpf/hwwatch.bpf.c): MCE,
//     EDAC, APEI, AER, IOMMU, NVMe, SATA, GPU, network, hotplug, power, IRQ,
//     NMI and any error a driver reports via dev_err()/pr_err();
//   - software/OS via eBPF: crashing processes (core dump), OOM killer,
//     WARN/Oops/hung task, taint, filesystem errors, mounts, clock steps and
//     module loads;
//   - sampled from userspace: hwmon (temperature, alarms, fans), failed
//     systemd units, disk space, PSI, and the in-kernel IRQ counters.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	var (
		minSev    = flag.String("min", "info", "minimum severity to print: info, notice, warn, crit")
		notifySev = flag.String("notify", "notice", "minimum severity for desktop notifications, or \"off\"")
		jsonOut   = flag.Bool("json", false, "JSON output (one object per line)")
		logPath   = flag.String("log", "", "also append events as JSON lines to this file")
		logMax    = flag.Int64("log-max-mb", 50, "rotate the -log file to FILE.1 when it reaches this size in MiB (0 = never)")
		virtual   = flag.Bool("virtual", false, "include virtual devices (veth, loop, docker...)")
		interval  = flag.Duration("interval", 5*time.Second, "sampling interval for sensors, IRQs and OS state")
		irqStorm  = flag.Uint64("irq-storm", 100000, "interrupts/s on a single IRQ considered a storm")
		noSensors = flag.Bool("no-sensors", false, "disable hwmon sampling")
		noOS      = flag.Bool("no-os", false, "disable failed-service, disk-space and PSI monitoring")
		diskWarn  = flag.Float64("disk-warn", 90, "disk usage % for a warning")
		diskCrit  = flag.Float64("disk-crit", 97, "disk usage % for a critical alert")
		webAddr   = flag.String("web", "", "serve a web UI with live alerts on this address, e.g. 127.0.0.1:9090 (off by default)")
		webHist   = flag.Int("web-history", 1000, "number of recent alerts kept for the web UI")
		langFlag  = flag.String("lang", "auto", "language of the terminal and desktop notifications: en, pt, or auto (from LANG); logs, JSON and the journal are always English")
		check     = flag.Bool("check", false, "check (no root needed) that all targets exist in this kernel, then exit")
		probe     = flag.Bool("probe", false, "load and attach every hook, print the result and exit (needs root)")
		verbose   = flag.Bool("v", false, "list every attached hook at startup")
		showVer   = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("hwwatch %s (%s, %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}
	if err := setLang(*langFlag); err != nil {
		fatal(err)
	}
	// The BPF object is built for x86-64 (va_list, pt_regs and siginfo layout).
	if runtime.GOARCH != "amd64" {
		fatal(errors.New(C("unsupported architecture %s: x86-64 only", runtime.GOARCH)))
	}
	if *interval <= 0 {
		fatal(errors.New(C("-interval must be greater than zero")))
	}
	if *check {
		os.Exit(Check())
	}

	cfg := Config{JSON: *jsonOut, LogPath: *logPath, LogMax: *logMax << 20, Virtual: *virtual}
	var err error
	if cfg.MinSev, err = parseSeverity(*minSev); err != nil {
		fatal(err)
	}
	if *notifySev != "off" {
		cfg.Notify = true
		if cfg.NotifySev, err = parseSeverity(*notifySev); err != nil {
			fatal(err)
		}
	}

	if os.Geteuid() != 0 {
		fatal(errors.New(C("root required (CAP_BPF, CAP_PERFMON and CAP_SYS_ADMIN). Run: sudo hwwatch")))
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		fatal(err)
	}

	mgr, err := NewManager()
	if err != nil {
		fatal(err)
	}
	defer mgr.Close()

	attached := mgr.AttachAll(false)
	uevents, err := mgr.UeventFallback()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hwwatch:", err)
	}
	ok, failed, lines := mgr.Report(*verbose || *probe)
	fmt.Fprintln(os.Stderr, C("hwwatch %s: %d eBPF hooks active, %d unavailable (kernel %s)", version, ok, failed, kernelRelease()))
	for _, l := range lines {
		fmt.Fprintln(os.Stderr, l)
	}
	if uevents != nil {
		fmt.Fprintln(os.Stderr, C("hwwatch: hotplug events via netlink (this kernel does not allow tracing %s)", ueventTarget))
	}
	if attached == 0 {
		fatal(errors.New(C("no hook could be attached")))
	}
	if *probe {
		return
	}

	sink, err := NewSink(cfg)
	if err != nil {
		fatal(err)
	}
	if *webAddr != "" {
		hub := NewWebHub(*webHist)
		if cfg.LogPath != "" {
			if err := hub.Preload(cfg.LogPath, cfg.MinSev); err != nil {
				fmt.Fprintln(os.Stderr, "hwwatch: web: reading history:", err)
			}
		}
		// A web UI that cannot start (port in use...) must not stop the
		// monitoring itself: report it and carry on without it.
		if web, err := NewWebServer(*webAddr, hub, webInfo(ok, failed, *webHist, cfg.MinSev)); err != nil {
			fmt.Fprintln(os.Stderr, C("hwwatch: web UI disabled: %v", err))
		} else {
			defer web.Shutdown()
			go web.Serve()
			sink.web = hub
			fmt.Fprintln(os.Stderr, C("hwwatch: web UI at %s", web.URL()))
			if web.Public() {
				fmt.Fprintln(os.Stderr, C("hwwatch: warning: the web UI has no authentication and is reachable from the network"))
			}
		}
	}

	rd, err := ringbuf.NewReader(mgr.shared["events"])
	if err != nil {
		fatal(err)
	}
	defer rd.Close()

	osmon := NewOSMonitor(*diskWarn, *diskCrit)
	go func() {
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				fmt.Fprintln(os.Stderr, "hwwatch: ringbuf:", err)
				continue
			}
			ev, err := parseRaw(rec.RawSample)
			if err != nil {
				continue
			}
			// Taint flags that were already set are not news (repeated WARN, DKMS...).
			if ev.Type == evTaint && !osmon.NewTaint(ev.A[0]) {
				continue
			}
			// Recomputed per event: the wall clock may have been stepped.
			bt := bootTime()
			sink.Emit(func() *Alert { return decode(ev, bt) })
		}
	}()

	if uevents != nil {
		go uevents.Run(sink.Emit)
	}

	sensors := NewSensors()
	irqs := NewIRQMonitor(mgr.shared["irq_counts"], *irqStorm)
	var lastDrops uint64

	poll := func() {
		now := time.Now()
		if !*noSensors {
			sensors.Poll(sink.Emit)
		}
		irqs.Poll(now, sink.Emit)
		if !*noOS {
			osmon.Poll(sink.Emit)
		}
		if d := sumPerCPU(mgr.shared["drops"], 0); d > lastDrops {
			lost := d - lastDrops
			sink.Emit(func() *Alert {
				return &Alert{Time: now, Sev: SevWarn, Cat: "hwwatch",
					Title: T("%d events lost (ring buffer full)", lost)}
			})
			lastDrops = d
		}
		sink.Flush(now)
	}
	poll()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	retry := time.NewTicker(30 * time.Second)
	defer retry.Stop()

	for {
		select {
		case <-sig:
			fmt.Fprintln(os.Stderr, C("hwwatch: shutting down"))
			return
		case <-tick.C:
			poll()
		case <-retry.C:
			// Modules loaded after startup (e.g. modprobe nvme) and
			// transient failures (EBUSY).
			if n := mgr.AttachAll(true); n > 0 {
				fmt.Fprintln(os.Stderr, C("hwwatch: %d hooks attached late", n))
			}
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "hwwatch:", err)
	os.Exit(1)
}

func sumPerCPU(m *ebpf.Map, key uint32) uint64 {
	var vals []uint64
	if err := m.Lookup(key, &vals); err != nil {
		return 0
	}
	var s uint64
	for _, v := range vals {
		s += v
	}
	return s
}

// IRQMonitor detects interrupt storms (stuck hardware firing IRQs nonstop)
// from the per-IRQ counters kept by the on_irq program.
type IRQMonitor struct {
	m         *ebpf.Map
	threshold uint64
	last      map[uint32]uint64
	lastT     time.Time
	storming  map[uint32]bool
}

func NewIRQMonitor(m *ebpf.Map, threshold uint64) *IRQMonitor {
	return &IRQMonitor{m: m, threshold: threshold, last: map[uint32]uint64{}, storming: map[uint32]bool{}}
}

func (q *IRQMonitor) Poll(now time.Time, emit func(func() *Alert)) {
	var (
		key  uint32
		vals []uint64
	)
	cur := map[uint32]uint64{}
	it := q.m.Iterate()
	for it.Next(&key, &vals) {
		var s uint64
		for _, v := range vals {
			s += v
		}
		if s > 0 {
			cur[key] = s
		}
	}
	dt := now.Sub(q.lastT).Seconds()
	if !q.lastT.IsZero() && dt > 0 {
		for irq, n := range cur {
			rate := uint64(float64(n-q.last[irq]) / dt)
			storm := rate >= q.threshold
			dev := fmt.Sprintf("irq %d %s", irq, irqName(int(irq)))
			if storm && !q.storming[irq] {
				emit(func() *Alert {
					return &Alert{Time: now, Sev: SevWarn, Cat: "irq", Dev: dev, Title: T("Interrupt storm: %d/s", rate)}
				})
			} else if !storm && q.storming[irq] {
				emit(func() *Alert {
					return &Alert{Time: now, Sev: SevNotice, Cat: "irq", Dev: dev, Title: T("Interrupt rate back to normal: %d/s", rate)}
				})
			}
			q.storming[irq] = storm
		}
	}
	q.last, q.lastT = cur, now
}
