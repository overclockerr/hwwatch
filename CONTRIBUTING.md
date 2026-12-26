# Contributing

## Build and test

Requirements: Go ≥ 1.26, clang, libbpf headers (`libbpf` on Arch, `libbpf-dev` on Debian/Ubuntu, `libbpf-devel` on Fedora).

```sh
make            # builds bpf/hwwatch.bpf.o and the binary
make test       # go vet + unit tests (no root)
make check      # resolves every hook and CO-RE relocation against this kernel (no root)
make probe      # loads every program through the verifier and attaches it (root)
make selftest   # injects simulated faults and checks detection end to end (root)
```

`bpf/hwwatch.bpf.o` is committed so that `go install` works without clang. Rebuild it with `make` whenever you change `bpf/hwwatch.bpf.c`, and commit both files together with `bpf/SHA256SUMS`, which `make` updates and CI checks.

## Layout

| File | Role |
|---|---|
| `bpf/hwwatch.bpf.c` | every eBPF program; minimal CO-RE struct definitions |
| `hooks.go` | loads each program in its own collection, attaches, retries, `-check` |
| `event.go`, `mce.go`, `os_events.go` | decode raw events into alerts |
| `uevent.go` | hotplug over netlink when `kobject_uevent_env` cannot be traced |
| `sensors.go`, `ospoll.go` | userspace sampling (hwmon, systemd, disk space, PSI) |
| `alert.go` | severities, dedup, terminal/journal/JSON output, desktop notifications |
| `i18n.go`, `i18n_pt.go` | `T()`/`N()` and the Portuguese catalog |

## Adding a hook

1. Add the program to `bpf/hwwatch.bpf.c`. Declare only the struct fields you read, inside the `preserve_access_index` block. In module tracepoints, NULL-check pointer arguments before using them (the verifier treats them as possibly NULL).
2. Add a value to `enum event_type` **and** the matching constant in `event.go`, in the same position.
3. Decode it in `decode()` (or `decodeOS()`), with a stable English `Cat` and a severity.
4. Wrap every human-readable string in `T("...")`, or `N("...")` for package-level tables, and add the Portuguese translation to `i18n_pt.go`. `TestCatalogsComplete` fails on missing translations or mismatched format verbs.
5. Add a decoder test, then run `make test check probe`.

If the target lives in a kernel module, add it to `targetModule` in `hooks.go` so it is retried when the module loads later.

## Pull requests

- Run `gofmt` and `make test`.
- Mention the kernel version you tested `make probe` on.
- Keep commits focused; one hook or fix per commit is ideal.
