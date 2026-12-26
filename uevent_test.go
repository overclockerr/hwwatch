// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func uevent(action, path string, vars ...string) []byte {
	f := append([]string{action + "@" + path, "ACTION=" + action, "DEVPATH=" + path}, vars...)
	return []byte(strings.Join(append(f, "SEQNUM=1"), "\x00") + "\x00")
}

func TestUeventUSBNames(t *testing.T) {
	const path = "/devices/pci0000:00/usb3/3-2"
	sys := t.TempDir()
	dir := filepath.Join(sys, path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"manufacturer": "Logitech", "product": "C920", "speed": "480"} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := &UeventListener{sysfs: sys, usb: map[string]usbInfo{}}
	vars := []string{"SUBSYSTEM=usb", "MAJOR=189", "DEVTYPE=usb_device", "PRODUCT=46d/82d/11"}
	check := func(action, word string) {
		t.Helper()
		e := l.parse(uevent(action, path, vars...))
		if e == nil {
			t.Fatal("event ignored")
		}
		a := decode(e, time.Now())
		if a.Sev != SevNotice || a.Dev != "usb 3-2 046d:082d" || a.Title != "USB device "+word+": Logitech C920" || a.Detail != "speed 480 Mb/s" {
			t.Errorf("%+v", a)
		}
	}
	check("add", "connected")
	os.RemoveAll(dir) // sysfs is gone by the time the remove event arrives
	check("remove", "removed")
	if len(l.usb) != 0 {
		t.Error("removed device still cached")
	}
}

func TestUeventDecode(t *testing.T) {
	l := &UeventListener{sysfs: t.TempDir(), usb: map[string]usbInfo{}}
	a := decode(l.parse(uevent("change", "/devices/pci0000:00/0000:05:00.0/drm/card1", "SUBSYSTEM=drm", "HOTPLUG=1", "MAJOR=226", "DEVTYPE=drm_minor")), time.Now())
	if a.Title != "Monitor connected/disconnected" || a.Sev != SevNotice {
		t.Errorf("monitor: %+v", a)
	}
	a = decode(l.parse(uevent("add", "/devices/pci0000:00/ata1/block/sdb", "SUBSYSTEM=block", "MAJOR=8", "DEVTYPE=disk")), time.Now())
	if a.Title != "Device block/disk connected" || a.Sev != SevNotice || a.Virtual || a.Detail != "" {
		t.Errorf("disk: %+v", a)
	}
	a = decode(l.parse(uevent("add", "/devices/virtual/net/veth0", "SUBSYSTEM=net")), time.Now())
	if !a.Virtual {
		t.Errorf("veth not virtual: %+v", a)
	}
	for name, b := range map[string][]byte{
		"module":    uevent("add", "/module/nvme", "SUBSYSTEM=module"),
		"queue":     uevent("add", "/devices/pci0000:00/net/eno1/queues/rx-0", "SUBSYSTEM=queues"),
		"synthetic": uevent("add", "/devices/pci0000:00/ata1/block/sdb", "SUBSYSTEM=block", "SYNTH_UUID=0"),
		"garbage":   []byte("libudev\x00\xfe\xed"),
		"empty":     {},
	} {
		if l.parse(b) != nil {
			t.Errorf("%s must be ignored", name)
		}
	}
}

func TestUntraceableHookNotRetriedForever(t *testing.T) {
	h := &hook{err: fmt.Errorf("attach: %w", unix.EBUSY)}
	if !h.retryable() {
		t.Error("first EBUSY must be retried")
	}
	h.tries = maxTries
	if h.retryable() {
		t.Error("retried forever")
	}
	h.err = errModuleMissing
	if !h.retryable() {
		t.Error("a missing module may load at any time")
	}
	if h.netlink = true; h.retryable() {
		t.Error("replaced by netlink: nothing to retry")
	}
}
