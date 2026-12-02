#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end self-test with SIMULATED faults that are safe on real hardware:
#   - scsi_debug opts=2: RAM-backed SCSI disk that returns a "medium error"
#     when sector 4660 is read. Exercises block errors, the printk path and
#     disk hotplug;
#   - mce-inject with flags=sw: a corrected MCE fabricated in software (no CPU
#     register is touched);
#   - a shell that kills itself with SIGSEGV (ends up in systemd-coredump);
#   - a 16 MiB ext4 image in /run mounted through a loop device and unmounted;
#   - a transient systemd unit that fails, then gets reset.
#
# Usage: sudo make selftest
set -u
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0"; exit 1; }
cd "$(dirname "$0")/.."

LOG=$(mktemp /run/hwwatch-selftest.XXXXXX)
IMG=$LOG.img
MNT=$LOG.mnt
UNIT=hwwatch-selftest-fail

./hwwatch -lang en -json -notify off -log "$LOG" -min info >/dev/null 2>"$LOG.err" &
PID=$!
cleanup() {
	kill "$PID" 2>/dev/null
	wait "$PID" 2>/dev/null
	rmmod scsi_debug 2>/dev/null
	umount "$MNT" 2>/dev/null
	rmdir "$MNT" 2>/dev/null
	systemctl reset-failed "$UNIT.service" 2>/dev/null
	rm -f "$IMG" "$LOG" "$LOG.err"
}
trap cleanup EXIT
sleep 3
if ! kill -0 "$PID" 2>/dev/null; then
	echo "hwwatch failed to start:"
	cat "$LOG.err"
	exit 1
fi
head -1 "$LOG.err"

echo "→ simulated disk with a medium error (scsi_debug)"
if modprobe scsi_debug opts=2 dev_size_mb=8 num_tgts=1; then
	sleep 2
	DISK=$(ls /sys/bus/pseudo/drivers/scsi_debug/adapter*/host*/target*/*/block/ 2>/dev/null | head -1)
	if [ -n "$DISK" ]; then
		dd if=/dev/"$DISK" of=/dev/null bs=512 skip=4660 count=1 iflag=direct 2>/dev/null
		sleep 1
	fi
	rmmod scsi_debug
else
	echo "  scsi_debug module not available"
fi

echo "→ corrected MCE fabricated in software (mce-inject)"
modprobe mce-inject 2>/dev/null
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
MI=/sys/kernel/debug/mce-inject
if [ -d "$MI" ]; then
	echo sw >$MI/flags
	echo 0x9c00000000000000 >$MI/status # VAL|EN|MISCV|ADDRV, corrected
	echo 0xdead000 >$MI/addr
	echo 0 >$MI/misc
	echo 0 >$MI/cpu 2>/dev/null
	echo 1 >$MI/bank # writing the bank triggers the injection
else
	echo "  debugfs/mce-inject not available (kernel lockdown?)"
fi

echo "→ process crash (SIGSEGV)"
sh -c 'kill -SEGV $$' 2>/dev/null

echo "→ mount and unmount an ext4 image through a loop device"
truncate -s 16M "$IMG" && mkfs.ext4 -q "$IMG" && mkdir -p "$MNT" &&
	mount -o loop "$IMG" "$MNT" && sleep 1 && umount "$MNT"

echo "→ failing systemd unit"
systemd-run --quiet --unit="$UNIT" false

sleep 8 # at least one sampling and flush cycle

pass=0
fail=0
expect() {
	if grep -q "$2" "$LOG"; then
		echo "  ✓ $1"
		pass=$((pass + 1))
	else
		echo "  ✗ $1"
		fail=$((fail + 1))
	fi
}
echo "Results:"
expect "disk hotplug (kobject_uevent_env)" '"category":"hotplug".*block'
expect "medium error on block device (block_rq_error)" '"category":"disk".*MEDIUM'
expect "error reported via printk (vprintk_emit + console)" '"category":"kernel"'
expect "corrected MCE (mce_record)" '"category":"cpu/mca".*corrected'
expect "process crash (vfs_coredump)" '"category":"process".*SIGSEGV'
expect "mount (vfs_create_mount)" '"category":"fs".*mounted'
expect "unmount (path_umount)" '"category":"fs".*unmounted'
expect "module load (module_load)" '"category":"module"'
expect "failed systemd unit" "\"category\":\"service\".*$UNIT"
echo "$pass passed, $fail failed"
if [ "$fail" != 0 ]; then
	echo "--- log ---"
	cat "$LOG"
	echo "--- stderr ---"
	cat "$LOG.err"
fi
exit "$fail"
