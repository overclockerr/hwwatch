# Changelog

## v0.1.0 (unreleased)

First public release.

- ~60 eBPF hooks covering hardware errors (MCE, EDAC, APEI, AER, IOMMU, NVMe, block, SATA/SCSI, GPU), hotplug, network links, power, IRQs and NMIs.
- Catch-all for errors reported by drivers through printk (`dev_err`, `pr_err`, ...).
- Software and OS events: process crashes, OOM kills, kernel WARN/Oops/hung tasks, taint, ext4 errors, mounts, clock steps, module loads.
- Userspace sampling: hwmon temperatures and fans, failed systemd units, disk space, PSI.
- Per-hook isolation, kprobe fallback, retry of module and transient failures.
- `-check` (offline target and CO-RE validation) and `-probe` (load test).
- Terminal, journal, JSON and desktop notification output; deduplication and rate limiting.
- Web UI (`-web`): live alert view in the browser, built with Gin, Tailwind CSS and Inter, embedded in the binary.
- English and Brazilian Portuguese messages in the terminal and desktop notifications; logs, JSON and the journal are always English.
