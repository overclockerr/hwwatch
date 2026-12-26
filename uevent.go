// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Hotplug fallback. Some kernels do not allow tracing kobject_uevent_env (it
// is marked notrace: neither fentry nor kprobe can be attached). The kernel
// also multicasts the same events over netlink, the channel udev uses, so
// they are read from there and turned into the same rawEvent as the BPF hook.

const ueventTarget = "kobject_uevent_env"

// ueventActions is in the order of enum kobject_action.
var ueventActions = []string{"add", "remove", "change", "move", "online", "offline", "bind", "unbind"}

// usbSpeeds maps sysfs "speed" (Mb/s) to enum usb_device_speed.
var usbSpeeds = map[string]uint64{"1.5": 1, "12": 2, "480": 3, "5000": 5, "10000": 6, "20000": 6}

type usbInfo struct {
	vendor, product string
	speed           uint64
}

type UeventListener struct {
	fd    int
	sysfs string
	// Names of the USB devices present, by DEVPATH: when the remove event
	// arrives the sysfs directory is already gone.
	usb map[string]usbInfo
}

// NewUeventListener subscribes right away; events wait in the socket buffer
// until Run is called.
func NewUeventListener() (*UeventListener, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return nil, fmt.Errorf("uevent socket: %w", err)
	}
	// Best effort: the kernel caps it at net.core.rmem_max.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	// Group 1 = events from the kernel (group 2 is udev's own).
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("uevent bind: %w", err)
	}
	l := &UeventListener{fd: fd, sysfs: "/sys", usb: map[string]usbInfo{}}
	l.seedUSB()
	return l, nil
}

// Run delivers events until the socket fails.
func (l *UeventListener) Run(emit func(func() *Alert)) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := unix.Recvfrom(l.fd, buf, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS):
			emit(func() *Alert {
				return &Alert{Time: time.Now(), Sev: SevWarn, Cat: "hwwatch", Title: T("hotplug events lost (netlink buffer full)")}
			})
			continue
		case err != nil:
			fmt.Fprintln(os.Stderr, "hwwatch: uevent:", err)
			return
		}
		// Only the kernel (port 0) is trusted: any process can send a
		// message straight to this socket.
		if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 || nl.Groups == 0 {
			continue
		}
		if e := l.parse(buf[:n]); e != nil {
			var ts unix.Timespec
			_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
			e.TS = uint64(ts.Nano())
			bt := bootTime()
			emit(func() *Alert { return decode(e, bt) })
		}
	}
}

// parse converts "action@devpath\0KEY=value\0..." into the event the BPF hook
// would have sent, or nil if it is not a device event.
func (l *UeventListener) parse(b []byte) *rawEvent {
	fields := strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
	env := map[string]string{}
	extra := ""
	for i, f := range fields[1:] {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		env[k] = v
		// The event's own variables (e.g. HOTPLUG=1 for a monitor) come
		// right after SUBSYSTEM; the generic ones follow.
		if i > 0 && strings.HasPrefix(fields[i], "SUBSYSTEM=") && k != "MAJOR" && k != "SEQNUM" {
			extra = f
		}
	}
	action := -1
	for i, a := range ueventActions {
		if a == env["ACTION"] {
			action = i
		}
	}
	path, subsys := env["DEVPATH"], env["SUBSYSTEM"]
	// Modules, drivers and network queues are not hardware. SYNTH_UUID marks
	// events replayed by "udevadm trigger": nothing was plugged in.
	if _, synth := env["SYNTH_UUID"]; synth || action < 0 || subsys == "" || subsys == "queues" ||
		!strings.HasPrefix(path, "/devices/") {
		return nil
	}

	e := &rawEvent{Type: evUevent}
	e.A[0] = uint64(action)
	if strings.HasPrefix(path, "/devices/virtual/") {
		e.A[1] = 1
	}
	putStr(e.S1[:], filepath.Base(path))
	putStr(e.S2[:], subsys)
	putStr(e.S3[:], env["DEVTYPE"])

	if env["DEVTYPE"] == "usb_device" {
		if p := strings.Split(env["PRODUCT"], "/"); len(p) >= 2 { // "46d/82d/11"
			e.A[2], _ = strconv.ParseUint(p[0], 16, 16)
			e.A[3], _ = strconv.ParseUint(p[1], 16, 16)
		}
		u, known := l.usb[path]
		if !known {
			u = l.readUSB(path)
		}
		if env["ACTION"] == "remove" {
			delete(l.usb, path)
		} else {
			l.usb[path] = u
		}
		e.A[4] = u.speed
		putStr(e.Msg[:128], u.vendor)
		putStr(e.Msg[128:], u.product)
		return e
	}
	putStr(e.Msg[:128], env["DRIVER"])
	if env["ACTION"] == "change" {
		putStr(e.Msg[128:], extra)
	}
	return e
}

// putStr copies s as a NUL-terminated C string (dst is zeroed).
func putStr(dst []byte, s string) { copy(dst[:len(dst)-1], s) }

func (l *UeventListener) readUSB(devpath string) usbInfo {
	attr := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(l.sysfs, devpath, name))
		return strings.TrimSpace(string(b))
	}
	return usbInfo{vendor: attr("manufacturer"), product: attr("product"), speed: usbSpeeds[attr("speed")]}
}

// seedUSB records the devices already plugged in, to name them on removal.
func (l *UeventListener) seedUSB() {
	ids, _ := filepath.Glob(filepath.Join(l.sysfs, "bus/usb/devices/*/idVendor"))
	for _, id := range ids {
		dir, err := filepath.EvalSymlinks(filepath.Dir(id))
		if err != nil {
			continue
		}
		path := strings.TrimPrefix(dir, l.sysfs)
		l.usb[path] = l.readUSB(path)
	}
}
