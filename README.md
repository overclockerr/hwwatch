# hwwatch

[![CI](https://github.com/overclockerr/hwwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/overclockerr/hwwatch/actions/workflows/ci.yml)
[![License: MIT + GPL-2.0](https://img.shields.io/badge/license-MIT%20%2B%20GPL--2.0-blue)](#license)

**Hardware, kernel and OS event monitor for Linux, built on eBPF.**

hwwatch hooks into ~60 kernel tracepoints and functions and turns what it sees into clear, deduplicated alerts. It covers machine-check errors, PCIe/AER errors, NVMe SMART warnings, disk I/O errors, GPU hangs, cable unplugs, USB hotplug, process crashes, the OOM killer, kernel warnings, filesystem errors and more. Alerts go to your terminal, the systemd journal, a JSON log and desktop notifications.

🇧🇷 [Leia em português](README.pt-BR.md)

```
21:42:07.113 NOTICE   [hotplug] usb 3-2 046d:082d USB device connected: Logitech, Inc. HD Pro Webcam C920 | speed 480 Mb/s
21:43:15.902 WARNING  [network] eno1 Network link DOWN (cable/port/negotiation)
21:44:02.448 CRITICAL [disk] sdb Disk I/O error: MEDIUM error during read | sector 4660, 512 bytes
21:44:02.451 WARNING  [cpu/mca] cpu0 bank 15 memory controller (UMC) CPU hardware error (MCE) corrected in memory controller (UMC) | status=0x9c00000000000000 ...
21:45:30.010 WARNING  [process] firefox[48213] Process firefox crashed: SIGSEGV (segmentation fault) | uid 1000, address 0x10, /usr/lib/firefox/firefox
21:46:11.774 CRITICAL [memory] chrome[51022] OUT OF MEMORY: the kernel killed chrome | Out of memory, usage ≈ 6144 MiB, uid 1000
```
<sub>Example output.</sub>

## What it monitors

### Hardware

| Area | Kernel hook | Example alert |
|---|---|---|
| CPU, caches, RAM (MCA) | `tp mce_record`, with AMD SMCA bank decoding | `CPU hardware error (MCE) UNCORRECTED in L3 cache` |
| MCA thresholds, deferred errors | `tp threshold_apic_entry`, `deferred_error_apic_entry`, `error_apic_entry`, `thermal_apic_entry` | |
| ECC memory (EDAC) | `tp mc_event` | needs ECC RAM and an EDAC driver |
| Firmware (APEI/GHES) | `tp non_standard_event` | |
| Faulty RAM page | `tp memory_failure_event` | |
| PCIe | `tp aer_event`, `pcie_link_event`, `pci_hp_event` | `Corrected PCIe error (AER): BadTLP` |
| IOMMU | `tp io_page_fault` | invalid DMA from a device |
| NVMe | `tp nvme_complete_rq` (errors only), `nvme_async_event` (SMART), `fexit nvme_change_ctrl_state`, `fentry nvme_timeout` | `SSD SMART: available spare below threshold` |
| Any block device | `tp block_rq_error` | `Disk I/O error: MEDIUM error during read` |
| SATA / SCSI | `tp ata_eh_link_autopsy`, `ata_port_freeze`, `scsi_dispatch_cmd_timeout` | |
| GPU (amdgpu) | `fentry amdgpu_job_timedout`, `fexit amdgpu_device_gpu_recover` | `GPU hang: job timed out on a command ring` |
| Network | `fentry netif_carrier_on/off`, `tp net_dev_xmit_timeout` | `Network link DOWN` |
| Hotplug, any subsystem | `fentry kobject_uevent_env` (kprobe, then netlink fallback) | USB with vendor/product, disks, monitors, PCI, CPUs |
| USB | `fentry usb_reset_device` | |
| Drivers | `fexit really_probe` (probe failures), `tp device_pm_callback_end` | |
| Thermal (kernel) | `tp thermal_zone_trip`, `cdev_update`, `fentry thermal_zone_device_critical` | |
| ACPI, audio, power | `fentry acpi_bus_generate_netlink_event`, `snd_jack_report`, `tp suspend_resume` | power button, headphones plugged |
| CPU hotplug, clock, NMI | `tp cpuhp_exit`, `fentry __clocksource_unstable`, `pci_serr_error`, `io_check_error`, `unknown_nmi_error` | |
| IRQs | `tp irq_handler_entry` (in-kernel counters), `fentry __report_bad_irq` | interrupt storm, "nobody cared" |
| **Any driver error** | `fentry/fexit vprintk_emit` + `tp console` | everything a driver reports with `dev_err()`, `pci_err()`, `netdev_err()`, `pr_err()` |

The last row is the safety net: it catches failures no specific tracepoint covers, such as `amdgpu: ring gfx timeout` or `xhci_hcd: HC died`.

### Software and operating system

| Area | Source | Example alert |
|---|---|---|
| Process crashes | `fentry vfs_coredump` (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS) | `Process firefox crashed: SIGSEGV` |
| Out of memory | `fentry oom_kill_process` (global and cgroup) | `OUT OF MEMORY: the kernel killed chrome` |
| Kernel bugs | `fentry __warn` (WARN_ON), `fentry __die` (Oops), `tp sched_process_hang`, addresses symbolized via `/proc/kallsyms` | `Kernel warning (WARN_ON)` at `amdgpu_dm_...+0x1c [amdgpu]` |
| Lockups, RCU stalls | classified kernel messages | `CPU stuck (soft lockup)` |
| Kernel taint | `fentry add_taint` (new flags only) | |
| Filesystems | `tp ext4_error`, `fentry jbd2_journal_abort` | `Journal aborted: the filesystem will become read-only` |
| Mounts | `fexit vfs_create_mount`, `fexit reconfigure_super`, `fentry/fexit path_umount` (block devices only; legacy `mount(2)` and the new `fsmount` API) | `Filesystem remounted READ-ONLY` |
| Clock | `fentry do_settimeofday64` | `System clock stepped by +3m12s` |
| Kernel modules | `tp module_load`, `module_free` (flags unsigned/out-of-tree modules) | |
| systemd units | `systemctl --state=failed`, system and user managers (sampled) | `systemd service failed: pipewire.service` |
| Disk space | `statfs` on real filesystems (sampled) | `Low disk space: 91% used` |
| Pressure | PSI `full avg10` for memory and I/O (sampled) | `System slowed down by memory pressure` |
| Temperature, fans | hwmon (sampled; sensors raise no kernel events) | `High temperature: 88.0°C` |

## Severities

| | Terminal / journal | Desktop notification (default `-notify notice`) |
|---|---|---|
| `info` | yes | no: USB interfaces, secondary uevents, `dev_warn` |
| `notice` | yes | yes: device plugged/unplugged, monitor, link up, suspend |
| `warning` | yes | yes: corrected errors, link down, high temperature, `dev_err` |
| `critical` | yes | yes, critical urgency: uncorrected errors, media errors, GPU hang |

Repeated `warning`/`critical` alerts within 10 s are grouped ("repeated N×"). Repeated `info` events of the same device or port (such as a GPU changing its PCIe link speed to save power) are grouped too: the first ones are shown, then a summary with the latest state after 1 minute and at growing intervals of up to 15 minutes. Notifications are capped at 8 per 30 s; the rest stays in the log. Virtual devices (Docker veths, loop devices...) are hidden unless you pass `-virtual`.

## Requirements

- **x86-64** Linux with **BTF** (`/sys/kernel/btf/vmlinux`). Arch, Fedora, Ubuntu ≥ 20.10, Debian ≥ 11, RHEL/Rocky ≥ 8.2 and openSUSE ship it.
- **Kernel 6.1 or newer** for every eBPF feature hwwatch uses. Older kernels down to 5.8 work partially (see [Compatibility](#compatibility)).
- **root** (or `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN`), and kernel lockdown not set to `confidentiality`.
- Optional: `notify-send` and a notification daemon for desktop alerts; systemd for service monitoring.

## Install

**Release binary** (static, no dependencies):

```sh
curl -LO https://github.com/overclockerr/hwwatch/releases/latest/download/hwwatch-<version>-linux-amd64.tar.gz
tar xzf hwwatch-*-linux-amd64.tar.gz && cd hwwatch-*-linux-amd64
sudo install -m755 hwwatch /usr/local/bin/
```

**With Go** (≥ 1.26; the compiled eBPF object is committed, so clang is not needed):

```sh
go install github.com/overclockerr/hwwatch@latest
```

**From source** (needs clang and the libbpf headers):

```sh
git clone https://github.com/overclockerr/hwwatch && cd hwwatch
make
```

## Usage

```sh
hwwatch -check          # no root: does this kernel have every hook target?
sudo hwwatch            # run in the foreground
sudo hwwatch -probe     # load and attach every hook, print the result, exit
```

| Flag | Default | |
|---|---|---|
| `-min` | `info` | minimum severity printed: `info`, `notice`, `warn`, `crit` |
| `-notify` | `notice` | minimum severity for desktop notifications, or `off` |
| `-json` | | one JSON object per line on stdout |
| `-log FILE` | | also append JSON lines to FILE |
| `-log-max-mb N` | `50` | rotate FILE to `FILE.1` at this size in MiB; `0` disables it |
| `-web ADDR` | off | serve the web UI on ADDR, e.g. `127.0.0.1:9090` |
| `-web-history N` | `1000` | recent alerts kept for the web UI |
| `-lang` | `auto` | terminal and desktop notification language: `en`, `pt`, or `auto` (from `LANG`) |
| `-virtual` | | include virtual devices |
| `-interval` | `5s` | sampling interval for sensors, IRQs and OS state |
| `-irq-storm` | `100000` | interrupts/s on one IRQ considered a storm |
| `-disk-warn`, `-disk-crit` | `90`, `97` | disk usage % thresholds |
| `-no-sensors`, `-no-os` | | disable hwmon / OS-state sampling |
| `-v` | | list every attached hook at startup |
| `-version` | | print version |

### As a systemd service

```sh
sudo make install
sudo systemctl daemon-reload && sudo systemctl enable --now hwwatch
journalctl -u hwwatch -f      # journal priority follows the alert severity
xdg-open http://localhost:9090/   # web UI, started by the service
```

When running as root, notifications are delivered to every graphical session found in `/run/user/*/bus`, with `notify-send` running under that user's credentials.

### Web UI

From a source checkout, `make web` builds hwwatch and starts the monitor with the web UI in the foreground, without systemd or installing anything (Ctrl+C stops it). Options: `make web WEB_ADDR=127.0.0.1:8080 ARGS="-notify off"`. If the systemd service is running it already uses port 9090, so stop it or choose another port. Without make:

```sh
sudo hwwatch -web 127.0.0.1:9090 -log /var/log/hwwatch.jsonl
```

Open <http://localhost:9090/> for a live view of the alerts: counters per severity (click to filter), search, category filter, grouping by port/device, event or alert (click a group to expand it), a pause button and a light/dark/system theme switch (remembered by the browser). New alerts arrive instantly over Server-Sent Events, and the page catches up on its own after a reconnect or a daemon restart. With `-log`, the history is preloaded from the tail of that file. The page is always in English, like the log, JSON and the journal.

Everything (Gin server, page, Tailwind stylesheet and the Inter font) is compiled into the binary: no CDN, works offline. There is no authentication, so keep it on `127.0.0.1` (requests addressed to other host names are refused, which blocks DNS rebinding) and reach it remotely through an SSH tunnel: `ssh -L 9090:localhost:9090 host`. The systemd service starts it on `127.0.0.1:9090`; to change the address or turn it off, edit `-web` in `ExecStart` with `sudo systemctl edit --full hwwatch`.

After changing classes in `web/templates` or `web/static/app.js`, rebuild the stylesheet with `make css` (needs Node/npm; the generated `web/static/app.css` is committed).

### JSON output

```json
{"time":"2026-12-01T21:44:02.448-03:00","severity":"critical","category":"disk","device":"sdb","title":"Disk I/O error: MEDIUM error during read","detail":"sector 4660, 512 bytes"}
```

JSON output, the `-log` file and everything written to the systemd journal are always in English, whatever `-lang` says, so logs can be searched and parsed the same way on every machine. `-lang` only affects the interactive terminal and desktop notifications.

## How it works

- **One collection per program.** Every eBPF program is loaded and attached on its own, sharing only the maps. If a kernel update renames a function, only that hook is lost; startup prints which ones and why (including the verifier's reason).
- **CO-RE without vmlinux.h.** The C side declares only the struct fields it reads; offsets are relocated at load time from the running kernel's BTF.
- **Offline validation.** `hwwatch -check` resolves every target *and* every CO-RE relocation against `/sys/kernel/btf` without root, so incompatibilities show up before anything touches the kernel.
- **Fallbacks and retries.** `kobject_uevent_env` falls back to a kprobe if its fentry cannot be attached and, on kernels that do not allow tracing it at all, to the netlink uevent channel that udev uses (`-check` cannot tell; `-probe` shows which one is in use). Hooks in modules that load later (e.g. `modprobe nvme`) are retried every 30 s; other transient failures, a few times.
- **Low overhead.** Hot paths (`nvme_complete_rq`, `irq_handler_entry`, `printk`) filter in the kernel and only emit on errors; interrupts are counted, not streamed.

## Compatibility

| Kernel | Status |
|---|---|
| < 5.8 | not supported (no BPF ring buffer) |
| 5.8 – 5.16 | partial: no module hooks before 5.11; hooks using `bpf_strncmp` (hotplug, suspend, mounts) fail |
| 5.17 – 6.0 | almost complete: clock-step hook fails |
| ≥ 6.1 | all eBPF features available; individual hooks depend on what the kernel exposes |

Hook targets change between versions: on 6.1, for example, `mce_record` takes a different struct, `vfs_coredump` is called `do_coredump` and `pcie_link_event` does not exist yet. Run `hwwatch -check` on the target machine to see exactly what is available.

Developed and tested on Arch Linux, kernel 7.3, AMD Zen 2 CPU, AMD Radeon GPU, NVMe SSD.

## Self-test

`sudo make selftest` injects **simulated** faults that are safe on real hardware and checks that each one is detected:

- `scsi_debug opts=2`: a RAM-backed disk that returns a medium error on sector 4660 (block error, printk path, disk hotplug);
- `mce-inject` with `flags=sw`: a corrected MCE fabricated in software, without touching CPU registers. It shows up in `dmesg` as `[Hardware Error]`, but it is simulated;
- a shell that kills itself with SIGSEGV (recorded by `coredumpctl`);
- a 16 MiB ext4 image in `/run` mounted through a loop device and unmounted;
- a transient systemd unit that fails, then gets reset.

## Limitations

- **Fatal errors** (MCE with processor context corrupt, power loss, kernel panic) bring the machine down before userspace can alert. On AMD, the pending MCE is logged on the next boot before hwwatch starts: check `journalctl -k -b -1 | grep -i 'hardware error'`. For panics, use kdump/pstore.
- **EDAC** needs ECC memory; without it `mc_event` never fires, and memory errors on non-ECC RAM are not detectable by software.
- **Temperature** comes from hwmon, sampled every 5 s.
- Processes killed with `SIGKILL` by another process (systemd-oomd, earlyoom) do not dump core and are not reported as crashes.
- The mount alert does not include the mountpoint: with the new mount API the filesystem is created before it is attached to a directory.
- Detailed MCE bank names exist for AMD Zen (SMCA) only; on Intel the alert shows the bank number.
- The filesystem-error hook covers **ext4**; btrfs and xfs errors arrive through the kernel-message classifier.
- While hwwatch runs, modules with hooks (`nvme`, `amdgpu`, `snd`) cannot be unloaded: BPF trampolines hold a reference to them.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports are most useful with the output of `hwwatch -check` and `sudo hwwatch -probe`.

## License

- Userspace (Go code): [MIT](LICENSE).
- eBPF program (`bpf/`): [GPL-2.0-only](LICENSES/GPL-2.0-only.txt). It is loaded into the kernel and uses GPL-only helpers.
- Inter font (`web/static/fonts/`): [SIL Open Font License 1.1](LICENSES/OFL-1.1.txt).

Every source file carries an `SPDX-License-Identifier` header.
