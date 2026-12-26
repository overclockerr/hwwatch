// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// rawEvent mirrors "struct event" in bpf/hwwatch.bpf.c (528 bytes, no padding).
type rawEvent struct {
	TS   uint64
	Type uint32
	CPU  uint32
	A    [8]uint64
	S1   [64]byte
	S2   [64]byte
	S3   [64]byte
	Msg  [256]byte
}

const rawEventSize = 528

// Must stay in the same order as enum event_type on the BPF side.
const (
	evMCE = iota + 1
	evEDAC
	evCPER
	evMemFail
	evAER
	evPCIeLink
	evPCIHotplug
	evIOMMUFault
	evAPIC
	evBlockError
	evNVMeStatus
	evNVMeAsync
	evNVMeState
	evNVMeTimeout
	evATAError
	evATAFreeze
	evSCSITimeout
	evGPUTimeout
	evGPUReset
	evCarrier
	evTxTimeout
	evUevent
	evUSBReset
	evProbeFail
	evThermalTrip
	evThermalCrit
	evCooling
	evACPI
	evJack
	evPower
	evPMFail
	evCPUHPFail
	evBadIRQ
	evClocksource
	evNMI
	evPrintk
	evCoredump
	evOOM
	evHungTask
	evKWarn
	evOops
	evTaint
	evFSError
	evJournalAbort
	evMount
	evUmount
	evTimeSet
	evModuleLoad
	evModuleFree
)

func parseRaw(b []byte) (*rawEvent, error) {
	if len(b) < rawEventSize {
		return nil, fmt.Errorf("short event: %d bytes", len(b))
	}
	var e rawEvent
	if err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// cstr converts a C buffer to a string and strips control characters (the
// text may come from USB descriptors, which the device controls).
func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(b), "?"))
}

func errnoName(v uint64) string {
	n := -int64(v)
	names := map[int64]string{1: "EPERM", 2: "ENOENT", 5: "EIO", 11: "EAGAIN", 12: "ENOMEM",
		13: "EACCES", 16: "EBUSY", 22: "EINVAL", 62: "ETIME", 71: "EPROTO", 95: "EOPNOTSUPP",
		110: "ETIMEDOUT", 524: "ENOTSUPP"}
	if s, ok := names[n]; ok {
		return fmt.Sprintf("-%s (%d)", s, -n)
	}
	return fmt.Sprintf("%d", -n)
}

func bits(v uint64, names map[uint]string) string {
	var out []string
	for b := uint(0); b < 64; b++ {
		if v&(1<<b) == 0 {
			continue
		}
		if s, ok := names[b]; ok {
			out = append(out, s)
		} else {
			out = append(out, fmt.Sprintf("bit%d", b))
		}
	}
	return strings.Join(out, "|")
}

func pick(list []string, i uint64) string {
	if i < uint64(len(list)) {
		return list[i]
	}
	return "?"
}

// decode turns a raw event into an alert.
func decode(e *rawEvent, bootTime time.Time) *Alert {
	a := &Alert{Time: bootTime.Add(time.Duration(e.TS)), Sev: SevInfo}
	s1, s2, s3, msg := cstr(e.S1[:]), cstr(e.S2[:]), cstr(e.S3[:]), cstr(e.Msg[:])
	x := e.A

	switch e.Type {
	case evMCE:
		decodeMCE(a, x)

	case evEDAC:
		types := []string{T("corrected"), T("UNCORRECTED"), T("deferred"), T("FATAL"), T("informational")}
		sevs := []Severity{SevWarn, SevCrit, SevWarn, SevCrit, SevInfo}
		t := min(int(x[0]), 4)
		a.Cat, a.Sev, a.Dev = "memory", sevs[t], fmt.Sprintf("mc%d %s", x[2], s1)
		a.Title = T("Memory error %s (EDAC) ×%d", types[t], x[1])
		a.Detail = T("%s address=0x%x syndrome=0x%x %s", s2, x[3], x[4], msg)

	case evCPER:
		// GHES_SEV_* (include/acpi/ghes.h), not the CPER_SEV_* order: the
		// kernel converts the severity before firing the tracepoint.
		sevs := []Severity{SevInfo, SevWarn, SevWarn, SevCrit}
		names := []string{T("informational"), T("corrected"), T("recoverable"), T("FATAL")}
		i := min(int(x[0]), 3)
		a.Cat, a.Sev, a.Dev = "firmware", sevs[i], s1
		a.Title = T("Hardware error reported by firmware (APEI/CPER, %s)", names[i])
		a.Detail = T("%d bytes of vendor data", x[1])

	case evMemFail:
		results := []string{T("ignored"), T("FAILED"), T("delayed"), T("recovered")}
		a.Cat, a.Sev, a.Dev = "memory", SevCrit, fmt.Sprintf("pfn 0x%x", x[0])
		a.Title = T("Faulty RAM page taken offline (memory_failure)")
		a.Detail = T("type=%d recovery=%s", x[1], pick(results, x[2]))

	case evAER:
		decodeAER(a, s1, uint32(x[0]), uint8(x[1]))

	case evPCIeLink:
		reasons := []string{T("retrain"), T("bus added"), T("bwctrl enabled"), T("autonomous bandwidth change"), T("hotplug")}
		a.Cat, a.Dev = "pcie", s1
		a.Title = T("PCIe link now at %s (max %s)", pcieSpeed(x[1]), pcieSpeed(x[2]))
		a.Detail = T("reason: %s", pick(reasons, x[0]))
		a.Key, a.Chatty = "pcielink "+s1, true

	case evPCIHotplug:
		evs := []string{T("link up"), T("link down"), T("card present"), T("card removed")}
		a.Cat, a.Sev, a.Dev = "pcie", SevNotice, s1+" slot "+s2
		a.Title = T("PCIe hotplug: %s", pick(evs, x[0]))

	case evIOMMUFault:
		a.Cat, a.Sev, a.Dev = "iommu", SevWarn, s1
		a.Title = T("IOMMU page fault (invalid DMA from device)")
		a.Detail = fmt.Sprintf("iova=0x%x flags=0x%x", x[0], x[1])
		a.Key = "iommu " + s1

	case evAPIC:
		names := []string{
			T("Processor thermal interrupt"),
			T("MCA corrected-error threshold reached"),
			T("MCA deferred-error interrupt"),
			T("Local APIC error"),
		}
		a.Cat, a.Sev, a.Dev = "cpu", SevWarn, fmt.Sprintf("cpu%d", e.CPU)
		a.Title = names[x[0]&3]
		a.Detail = T("vector %d", x[1])
		a.Key = fmt.Sprintf("apic %d", x[0])

	case evBlockError:
		decodeBlockError(a, s1, x)

	case evNVMeStatus:
		decodeNVMeStatus(a, s1, x)

	case evNVMeAsync:
		decodeNVMeAsync(a, uint32(x[0]), x[1])

	case evNVMeState:
		states := []string{T("new"), T("live"), T("RESETTING"), T("connecting"), T("deleting"), T("deleting (no I/O)"), T("DEAD")}
		sevs := []Severity{SevInfo, SevInfo, SevWarn, SevInfo, SevNotice, SevNotice, SevCrit}
		s := int(x[0])
		if s >= len(states) {
			s = 0
		}
		a.Cat, a.Sev, a.Dev = "nvme", sevs[s], fmt.Sprintf("nvme%d", x[1])
		a.Title = T("NVMe controller changed state to: %s", states[s])

	case evNVMeTimeout:
		a.Cat, a.Sev, a.Dev = "nvme", SevCrit, s1
		a.Title = T("NVMe command timeout")
		a.Detail = fmt.Sprintf("tag %d", x[0])

	case evATAError:
		mask := bits(x[3], map[uint]string{0: "DEV", 1: "HSM", 2: "TIMEOUT", 3: "MEDIA",
			4: "ATA_BUS", 5: "HOST_BUS", 6: "SYSTEM", 7: "INVALID", 8: "OTHER", 9: "NODEV", 10: "NCQ"})
		a.Cat, a.Sev, a.Dev = "sata", SevWarn, fmt.Sprintf("ata%d.%02d", x[0], x[1])
		if x[3]&(1<<1|1<<2|1<<3|1<<4) != 0 {
			a.Sev = SevCrit
		}
		a.Title = T("ATA/SATA error: %s", mask)
		a.Detail = T("recovery action=0x%x", x[2])

	case evATAFreeze:
		a.Cat, a.Dev = "sata", fmt.Sprintf("ata%d", x[0])
		a.Title = T("ATA port frozen for error recovery")

	case evSCSITimeout:
		a.Cat, a.Sev = "scsi", SevCrit
		a.Dev = fmt.Sprintf("%d:%d:%d:%d", x[0], x[1], x[2], x[3])
		a.Title = T("SCSI command timeout")

	case evGPUTimeout:
		a.Cat, a.Sev, a.Dev = "gpu", SevCrit, "amdgpu"
		a.Title = T("GPU hang: job timed out on a command ring")

	case evGPUReset:
		a.Cat, a.Sev, a.Dev = "gpu", SevCrit, s1
		if x[0] == 0 {
			a.Title = T("GPU reset (recovery succeeded)")
		} else {
			a.Title = T("GPU reset FAILED")
			a.Detail = errnoName(x[0])
		}

	case evCarrier:
		a.Cat, a.Dev = "network", s1
		a.Virtual = x[1] == 1
		if x[0] == 1 {
			a.Sev, a.Title = SevNotice, T("Network link UP (cable connected)")
		} else {
			a.Sev, a.Title = SevWarn, T("Network link DOWN (cable/port/negotiation)")
		}
		a.Key = "carrier " + s1

	case evTxTimeout:
		a.Cat, a.Sev, a.Dev = "network", SevCrit, s1
		a.Title = T("Network card transmit timeout (TX watchdog)")
		a.Detail = T("queue %d", x[0])

	case evUevent:
		decodeUevent(a, e, s1, s2, s3)

	case evUSBReset:
		a.Cat, a.Sev = "usb", SevWarn
		a.Dev = fmt.Sprintf("usb %s %04x:%04x %s", s1, x[0], x[1], s2)
		a.Title = T("USB device being reset")

	case evProbeFail:
		a.Cat, a.Sev, a.Dev = "driver", SevWarn, s1
		a.Title = T("Driver %q failed to initialize the device", s2)
		a.Detail = errnoName(x[0])

	case evThermalTrip:
		types := []string{T("active"), T("passive"), T("HOT"), T("CRITICAL")}
		sevs := []Severity{SevInfo, SevWarn, SevCrit, SevCrit}
		t := int(x[0] & 3)
		a.Cat, a.Sev, a.Dev = "thermal", sevs[t], s1
		a.Title = T("Thermal trip point %s reached (%.1f°C)", types[t], float64(int64(x[1]))/1000)

	case evThermalCrit:
		a.Cat, a.Sev, a.Dev = "thermal", SevCrit, s1
		a.Title = T("CRITICAL TEMPERATURE, the kernel will shut the system down (%.1f°C)", float64(int64(x[1]))/1000)

	case evCooling:
		a.Cat, a.Dev = "thermal", s1
		a.Title = T("Cooling device set to level %d", x[0])
		a.Key, a.Chatty = "cooling "+s1, true

	case evACPI:
		a.Cat, a.Dev = "acpi", s2+" "+s1
		if hasAnyPrefix(s2, "button", "ac_adapter", "battery") {
			a.Sev = SevNotice
		}
		a.Title = T("ACPI event %s", s2)
		a.Detail = fmt.Sprintf("type=0x%x data=0x%x", x[0], x[1])
		a.Key = fmt.Sprintf("acpi %s %s %d %d", s2, s1, x[0], x[1])

	case evJack:
		a.Cat, a.Sev, a.Dev = "audio", SevNotice, s1
		if x[0] != 0 {
			a.Title = T("Audio jack: plugged in")
		} else {
			a.Title = T("Audio jack: unplugged")
		}
		a.Key = fmt.Sprintf("jack %s %d", s1, x[0])

	case evPower:
		a.Cat, a.Sev, a.Dev = "power", SevNotice, T("system")
		if x[0] == 1 {
			a.Title = T("System entering suspend")
		} else {
			a.Title = T("System resumed from suspend")
		}
		a.Key = fmt.Sprintf("power %d", x[0])

	case evPMFail:
		a.Cat, a.Sev, a.Dev = "power", SevWarn, s1
		a.Title = T("Power management failure in driver %q", s2)
		a.Detail = errnoName(x[0])

	case evCPUHPFail:
		a.Cat, a.Sev, a.Dev = "cpu", SevCrit, fmt.Sprintf("cpu%d", x[0])
		a.Title = T("Failed to bring a CPU core up/down (hotplug)")
		a.Detail = T("state %d: %s", x[1], errnoName(x[2]))

	case evBadIRQ:
		a.Cat, a.Sev, a.Dev = "irq", SevCrit, fmt.Sprintf("irq %d %s", x[0], irqName(int(x[0])))
		a.Title = T("Unhandled interrupt (\"nobody cared\"): the kernel may disable it")

	case evClocksource:
		a.Cat, a.Sev, a.Dev = "clock", SevWarn, s1
		a.Title = T("Clocksource marked unstable")

	case evNMI:
		names := []string{T("PCI bus SERR (system error)"), T("IOCHK (I/O check error)"), T("unknown NMI")}
		a.Cat, a.Sev, a.Dev = "nmi", SevCrit, fmt.Sprintf("cpu%d", e.CPU)
		a.Title = T("Hardware NMI: %s", names[x[0]%3])
		a.Detail = T("reason=0x%02x", x[1])

	case evPrintk:
		decodePrintk(a, int(x[0]), s1, s2, msg)

	default:
		if decodeOS(a, e, s1, s2, s3) {
			break
		}
		a.Cat, a.Sev, a.Title = "internal", SevWarn, T("unknown event type %d", e.Type)
	}
	return a
}

func pcieSpeed(v uint64) string {
	m := map[uint64]string{20: "2.5GT/s", 21: "5GT/s", 22: "8GT/s", 23: "16GT/s", 24: "32GT/s", 25: "64GT/s"}
	if s, ok := m[v]; ok {
		return s
	}
	return T("unknown")
}

func decodeAER(a *Alert, dev string, status uint32, sev uint8) {
	a.Cat, a.Dev = "pcie", dev
	switch sev {
	case 2:
		a.Sev = SevWarn
		a.Title = T("Corrected PCIe error (AER): %s", bits(uint64(status), map[uint]string{
			0: "RxErr", 6: "BadTLP", 7: "BadDLLP", 8: "Rollover", 12: "Timeout",
			13: "NonFatalErr", 14: "CorrIntErr", 15: "HeaderOF"}))
	default:
		kind := T("NON-FATAL")
		if sev == 1 {
			kind = T("FATAL")
		}
		a.Sev = SevCrit
		a.Title = T("Uncorrected %s PCIe error (AER): %s", kind, bits(uint64(status), map[uint]string{
			4: "DLP", 5: "SDES", 12: "PoisonedTLP", 13: "FCP", 14: "CmpltTO", 15: "CmpltAbrt",
			16: "UnxCmplt", 17: "RxOF", 18: "MalfTLP", 19: "ECRC", 20: "UnsupReq", 21: "ACSViol",
			22: "UncorrIntErr", 23: "BlockedTLP", 24: "AtomicOpBlocked", 25: "TLPBlockedErr",
			26: "PoisonTLPBlocked"}))
	}
	a.Detail = fmt.Sprintf("status=0x%08x", status)
}

func decodeBlockError(a *Alert, disk string, x [8]uint64) {
	status := []string{"ok", T("operation not supported"), T("timeout"), T("no space"), T("transport error"),
		T("target error"), T("reservation conflict"), T("MEDIUM error"), T("protection/integrity error"),
		T("resource unavailable"), T("I/O error")}
	ops := map[uint64]string{0: T("read"), 1: T("write"), 2: "flush", 3: "discard", 5: "secure erase", 9: "write zeroes"}
	st := fmt.Sprintf("status %d", x[0])
	if x[0] < uint64(len(status)) {
		st = status[x[0]]
	}
	op, ok := ops[x[3]]
	if !ok {
		op = fmt.Sprintf("op %d", x[3])
	}
	if disk == "" {
		disk = "?"
	}
	a.Cat, a.Dev, a.Sev = "disk", disk, SevCrit
	switch {
	case x[0] == 1: // unsupported discard/write-zeroes is routine
		a.Sev = SevInfo
	case hasAnyPrefix(disk, "loop", "zram", "dm-", "nbd", "md", "sr"):
		a.Sev = SevWarn // logical device: the real error shows up on the physical disk
	}
	a.Title = T("Disk I/O error: %s during %s", st, op)
	a.Detail = T("sector %d, %d bytes", x[1], x[2])
}

func hasAnyPrefix(s string, p ...string) bool {
	for _, x := range p {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

func decodeNVMeStatus(a *Alert, disk string, x [8]uint64) {
	st := uint16(x[0])
	sct, sc := (st>>8)&7, st&0xff
	names := map[uint16]string{
		0x002: T("invalid field"), 0x004: T("data transfer error"),
		0x005: T("aborted due to power loss"), 0x006: T("internal device error"), 0x007: T("abort requested"),
		0x008: T("aborted (SQ deleted)"), 0x00b: T("invalid namespace"), 0x080: T("LBA out of range"),
		0x081: T("capacity exceeded"), 0x082: T("namespace not ready"), 0x280: T("media WRITE fault"),
		0x281: T("UNRECOVERED read error"), 0x282: T("end-to-end guard check error"), 0x283: T("application tag check error"),
		0x284: T("reference tag check error"), 0x285: T("compare failure"), 0x286: T("access denied"),
		0x287: T("deallocated or unwritten block"), 0x300: T("internal path error"),
	}
	name, ok := names[sct<<8|sc]
	if !ok {
		name = fmt.Sprintf("SCT=%d SC=0x%02x", sct, sc)
	}
	a.Cat = "nvme"
	if disk == "" {
		// Admin command (e.g. a tool querying an unsupported log page).
		a.Dev, a.Sev = fmt.Sprintf("nvme%d (admin)", x[1]), SevInfo
	} else {
		a.Dev, a.Sev = disk, SevWarn
		if sct == 2 || sc == 0x04 || sc == 0x06 {
			a.Sev = SevCrit
		}
	}
	a.Title = T("NVMe command failed: %s", name)
	a.Detail = T("status=0x%04x retries=%d", st, x[2])
	if disk != "" {
		a.Detail += T(" sector=%d", x[3])
	}
	if st&0x4000 != 0 {
		a.Detail += T(" (do not retry)")
	}
}

func decodeNVMeAsync(a *Alert, result uint32, ctrl uint64) {
	typ, info := result&7, (result>>8)&0xff
	a.Cat, a.Dev = "nvme", fmt.Sprintf("nvme%d", ctrl)
	a.Detail = fmt.Sprintf("result=0x%08x", result)
	switch typ {
	case 0:
		a.Sev, a.Title = SevCrit, T("SSD reported a controller error (error AEN, info 0x%x)", info)
	case 1:
		a.Sev = SevCrit
		switch info {
		case 0:
			a.Title = T("SSD SMART: RELIABILITY DEGRADED")
		case 1:
			a.Title = T("SSD SMART: temperature above threshold")
		case 2:
			a.Title = T("SSD SMART: available spare below threshold")
		default:
			a.Title = T("SSD SMART: warning 0x%x", info)
		}
	case 2:
		a.Sev, a.Title = SevNotice, T("SSD notice 0x%x (firmware/namespace/telemetry)", info)
	default:
		a.Sev, a.Title = SevInfo, T("NVMe asynchronous event type %d info 0x%x", typ, info)
	}
}

// decodePrintk handles errors reported by drivers and the kernel via printk.
// Messages that repeat something a structured hook already covers become
// informational.
func decodePrintk(a *Alert, level int, dev, subsys, text string) {
	a.Cat = "kernel"
	a.Dev = strings.TrimPrefix(dev, "+")
	if i := strings.IndexByte(a.Dev, ':'); i >= 0 && a.Dev != "" && (a.Dev[0] == 'c' || a.Dev[0] == 'b' || a.Dev[0] == 'n') && i <= 2 {
		// "c189:2" / "b259:0" / "n2" format: prefix the subsystem for readability
		a.Dev = subsys + " " + a.Dev
	} else if i >= 0 {
		a.Dev = a.Dev[i+1:]
		if subsys != "" {
			a.Dev = subsys + " " + a.Dev
		}
	}
	if a.Dev == "" {
		a.Dev = "kernel"
	}
	switch {
	case level <= 2:
		a.Sev = SevCrit
	case level == 3:
		a.Sev = SevWarn
	default:
		a.Sev = SevInfo
	}
	names := []string{"EMERG", "ALERT", "CRIT", "ERR", "WARNING"}
	if dev == "" {
		a.Title = T("Kernel reported %s", names[min(level, 4)])
	} else {
		a.Title = T("Driver reported %s", names[min(level, 4)])
	}
	if sev, title, ok := classifyKernelText(text); ok {
		a.Sev = sev
		if title != "" {
			a.Title = T(title)
		}
	}
	a.Detail = strings.TrimSpace(text)
	a.Key = "printk " + a.Dev + " " + text
}

func decodeUevent(a *Alert, e *rawEvent, name, subsys, devtype string) {
	actions := []string{T("connected"), T("removed"), T("changed"), T("moved"), T("online"), T("offline"), T("driver bound"), T("driver unbound")}
	act := pick(actions, e.A[0])
	a.Cat, a.Dev = "hotplug", subsys+" "+name
	a.Virtual = e.A[1] == 1
	a.Key = fmt.Sprintf("uevent %d %s %s", e.A[0], subsys, name)
	add, remove, change := e.A[0] == 0, e.A[0] == 1, e.A[0] == 2

	if devtype == "usb_device" {
		speeds := []string{"?", "1.5 Mb/s", "12 Mb/s", "480 Mb/s", "wireless", "5 Gb/s", "10+ Gb/s"}
		vendorName, product := cstr(e.Msg[:128]), cstr(e.Msg[128:])
		a.Dev = fmt.Sprintf("usb %s %04x:%04x", name, e.A[2], e.A[3])
		if add || remove {
			a.Sev = SevNotice
		}
		a.Title = T("USB device %s: %s", act, strings.TrimSpace(vendorName+" "+product))
		a.Detail = T("speed %s", pick(speeds, e.A[4]))
		return
	}

	driver, env := cstr(e.Msg[:128]), cstr(e.Msg[128:])
	label := subsys
	if devtype != "" {
		label += "/" + devtype
	}
	a.Title = T("Device %s %s", label, act)
	var det []string
	if driver != "" {
		det = append(det, "driver "+driver)
	}
	if env != "" {
		det = append(det, env)
	}
	a.Detail = strings.Join(det, ", ")

	switch {
	case subsys == "drm" && change && strings.HasPrefix(env, "HOTPLUG=1"):
		a.Sev, a.Title = SevNotice, T("Monitor connected/disconnected")
		a.Key = "drm hotplug " + name
	case (add || remove) && subsys == "block" && devtype == "disk":
		a.Sev = SevNotice
	case (add || remove) && (subsys == "net" || subsys == "pci" || subsys == "thunderbolt" || subsys == "mmc"):
		a.Sev = SevNotice
	case (subsys == "cpu" || subsys == "memory") && (e.A[0] == 4 || e.A[0] == 5):
		a.Sev = SevNotice
	}
}
