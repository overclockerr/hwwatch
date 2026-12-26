// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// The compiled object is committed so that "go install" works without clang.
// Regenerate it with "make" (or "go generate") after editing the C source.
//
//go:generate make bpf/hwwatch.bpf.o
//go:embed bpf/hwwatch.bpf.o
var bpfObject []byte

// Kernel module that provides each target. Hooks whose module is not loaded
// yet are retried periodically.
var targetModule = map[string]string{
	"nvme_complete_rq":          "nvme_core",
	"nvme_async_event":          "nvme_core",
	"nvme_change_ctrl_state":    "nvme_core",
	"nvme_timeout":              "nvme",
	"amdgpu_job_timedout":       "amdgpu",
	"amdgpu_device_gpu_recover": "amdgpu",
	"snd_jack_report":           "snd",
}

// Maps shared by every program (each program is loaded in its own collection).
var sharedMaps = []string{"events", "drops", "irq_counts", "printk_ctxs", "umount_ctxs"}

type hook struct {
	prog     string
	target   string
	attach   ebpf.AttachType
	module   string
	fallback string // alternative kprobe program, if any
	usedKp   bool
	netlink  bool // events come from UeventListener instead
	tries    int  // failed attempts, not counting a missing module
	link     link.Link
	err      error
}

var errModuleMissing = errors.New("module not loaded")

// maxTries: a function that cannot be traced at all also fails with EBUSY, and
// each attempt leaves a message in the kernel log.
const maxTries = 4

// retryable: worth trying again later (module missing, resource busy).
func (h *hook) retryable() bool {
	if h.netlink {
		return false
	}
	return h.err == nil || errors.Is(h.err, errModuleMissing) ||
		(h.tries < maxTries && (errors.Is(h.err, unix.EBUSY) || errors.Is(h.err, unix.EAGAIN)))
}

func (h *hook) kind() string {
	if h.netlink {
		return "netlink"
	}
	if h.usedKp {
		return "kprobe"
	}
	switch h.attach {
	case ebpf.AttachTraceRawTp:
		return "tracepoint"
	case ebpf.AttachTraceFExit:
		return "fexit"
	}
	return "fentry"
}

// btfName is the BTF type that proves the target exists.
func (h *hook) btfName() string {
	if h.attach == ebpf.AttachTraceRawTp {
		return "btf_trace_" + h.target
	}
	return h.target
}

// clearBuiltin drops the module requirement of targets found in vmlinux.
func clearBuiltin(hooks []*hook, kernel *btf.Spec) {
	for _, h := range hooks {
		if h.module == "" {
			continue
		}
		if _, err := kernel.AnyTypeByName(h.btfName()); err == nil {
			h.module = ""
		}
	}
}

type Manager struct {
	spec   *ebpf.CollectionSpec
	shared map[string]*ebpf.Map
	hooks  []*hook
}

func loadSpec() (*ebpf.CollectionSpec, []*hook, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return nil, nil, err
	}
	var hooks []*hook
	fallbacks := map[string]string{}
	for name, p := range spec.Programs {
		if p.Type == ebpf.Kprobe { // fallback only, never a primary hook
			fallbacks[p.AttachTo] = name
			continue
		}
		hooks = append(hooks, &hook{prog: name, target: p.AttachTo, attach: p.AttachType,
			module: targetModule[p.AttachTo]})
	}
	for _, h := range hooks {
		h.fallback = fallbacks[h.target]
	}
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].prog < hooks[j].prog })
	return spec, hooks, nil
}

func NewManager() (*Manager, error) {
	spec, hooks, err := loadSpec()
	if err != nil {
		return nil, err
	}
	// Drivers built into the kernel (CONFIG_...=y) have no module to wait for.
	if kernel, err := btf.LoadKernelSpec(); err == nil {
		clearBuiltin(hooks, kernel)
	}
	m := &Manager{spec: spec, hooks: hooks, shared: map[string]*ebpf.Map{}}
	for _, name := range sharedMaps {
		mp, err := ebpf.NewMap(spec.Maps[name])
		if err != nil {
			m.Close()
			return nil, fmt.Errorf("create map %s: %w", name, err)
		}
		m.shared[name] = mp
	}
	return m, nil
}

// AttachAll tries every hook that is not attached yet. Each program is loaded
// in its own collection, so a missing target (function renamed in a kernel
// update, module not loaded) disables only that hook. With retry=true only
// hooks that failed for a transient reason are tried again.
func (m *Manager) AttachAll(retry bool) (attached int) {
	var cache *btf.Cache
	for _, h := range m.hooks {
		if h.link != nil || (retry && !h.retryable()) {
			continue
		}
		if h.module != "" && !moduleLoaded(h.module) {
			h.err = fmt.Errorf("%w: %s", errModuleMissing, h.module)
			continue
		}
		if cache == nil {
			cache = btf.NewCache()
		}
		h.err = m.attach(h, h.prog, cache)
		if h.err != nil && h.fallback != "" {
			if err := m.attach(h, h.fallback, cache); err == nil {
				h.err, h.usedKp = nil, true
			} else {
				h.err = fmt.Errorf("%w; kprobe fallback: %s", h.err, shortErr(err))
			}
		}
		if h.err == nil {
			attached++
		} else {
			h.tries++
		}
	}
	return attached
}

func (m *Manager) attach(h *hook, prog string, cache *btf.Cache) error {
	s := m.spec.Copy()
	s.Programs = map[string]*ebpf.ProgramSpec{prog: s.Programs[prog]}
	coll, err := ebpf.NewCollectionWithOptions(s, ebpf.CollectionOptions{
		MapReplacements: m.shared,
		Cache:           cache,
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) && os.Getenv("HWWATCH_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "%s: %+v\n", prog, ve)
		}
		return err
	}
	defer coll.Close() // the link keeps its own reference to the program
	p := coll.Programs[prog]
	var l link.Link
	if p.Type() == ebpf.Kprobe {
		l, err = link.Kprobe(h.target, p, nil)
	} else {
		l, err = link.AttachTracing(link.TracingOptions{Program: p, AttachType: h.attach})
	}
	if err != nil {
		return err
	}
	h.link = l
	return nil
}

// UeventFallback opens the netlink listener if the hotplug hook could not be
// attached. It returns nil when the hook works.
func (m *Manager) UeventFallback() (*UeventListener, error) {
	for _, h := range m.hooks {
		if h.target != ueventTarget || h.link != nil {
			continue
		}
		l, err := NewUeventListener()
		if err != nil {
			return nil, err
		}
		h.netlink = true
		return l, nil
	}
	return nil, nil
}

func moduleLoaded(name string) bool {
	_, err := os.Stat("/sys/kernel/btf/" + name)
	return err == nil
}

// Report lists the state of every hook.
func (m *Manager) Report(verbose bool) (ok, failed int, lines []string) {
	for _, h := range m.hooks {
		if h.link != nil || h.netlink {
			ok++
			if verbose {
				lines = append(lines, fmt.Sprintf("  ✓ %-10s %s", h.kind(), h.target))
			}
			continue
		}
		failed++
		lines = append(lines, fmt.Sprintf("  ✗ %-10s %s: %s", h.kind(), h.target, shortErr(h.err)))
	}
	return
}

func shortErr(err error) string {
	if err == nil {
		return "not attempted"
	}
	// Only the last lines of the verifier log: that is where the reason is.
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) && len(ve.Log) > 0 {
		var tail []string
		for i := len(ve.Log) - 1; i >= 0 && len(tail) < 2; i-- {
			if l := strings.TrimSpace(ve.Log[i]); l != "" && !strings.HasPrefix(l, "processed ") {
				tail = append([]string{l}, tail...)
			}
		}
		return "verifier: " + strings.Join(tail, " / ")
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func (m *Manager) Close() {
	for _, h := range m.hooks {
		if h.link != nil {
			h.link.Close()
		}
	}
	for _, mp := range m.shared {
		mp.Close()
	}
}

// Check verifies, without privileges, that every target exists in the
// running kernel's BTF and that all CO-RE relocations resolve.
func Check() int {
	_, hooks, err := loadSpec()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		fmt.Fprintln(os.Stderr, C("kernel BTF unavailable:"), err)
		return 1
	}
	fmt.Println(C("kernel %s", kernelRelease()))
	modSpecs := map[string]*btf.Spec{}
	missing := 0
	for _, h := range hooks {
		name := h.btfName()
		where := "vmlinux"
		_, err := kernel.AnyTypeByName(name)
		if err != nil && h.module != "" {
			where = h.module
			if _, ok := modSpecs[h.module]; !ok {
				modSpecs[h.module], _ = btf.LoadKernelModuleSpec(h.module)
			}
			if ms := modSpecs[h.module]; ms != nil {
				_, err = ms.AnyTypeByName(name)
			}
		}
		mark := "✓"
		if err != nil {
			mark, missing = "✗", missing+1
			where = C("MISSING")
		}
		fmt.Printf("  %s %-10s %-34s %s\n", mark, h.kind(), h.target, where)
	}
	fmt.Println(C("\n%d hooks, %d missing in this kernel", len(hooks), missing))
	bad := checkCORE()
	// "integrity" (the default with Secure Boot on Fedora/Ubuntu) allows
	// tracing; only "confidentiality" blocks BPF reads of kernel memory.
	if lock, err := os.ReadFile("/sys/kernel/security/lockdown"); err == nil &&
		strings.Contains(string(lock), "[confidentiality]") {
		fmt.Println(C("WARNING: kernel lockdown=confidentiality: BPF tracing is blocked"))
		return 1
	}
	if missing+bad > 0 {
		return 1
	}
	return 0
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return "?"
	}
	return unix.ByteSliceToString(u.Release[:])
}

// checkCORE applies each program's CO-RE relocations against the kernel and
// module BTF, as the library does at load time, but without root. A
// "poison" fixup means a field/type that does not exist in this kernel: the
// program would be rejected with "bad CO-RE relocation".
func checkCORE() int {
	spec, _, err := loadSpec()
	if err != nil {
		return 1
	}
	cache := btf.NewCache()
	kernel, err := cache.Kernel()
	if err != nil {
		return 1
	}
	targets := []*btf.Spec{kernel}
	mods, _ := cache.Modules()
	for _, m := range mods {
		if ms, err := cache.Module(m); err == nil {
			targets = append(targets, ms)
		}
	}
	names := make([]string, 0, len(spec.Programs))
	for n := range spec.Programs {
		names = append(names, n)
	}
	sort.Strings(names)
	bad := 0
	for _, name := range names {
		var relos []*btf.CORERelocation
		for i := range spec.Programs[name].Instructions {
			if r := btf.CORERelocationMetadata(&spec.Programs[name].Instructions[i]); r != nil {
				relos = append(relos, r)
			}
		}
		if len(relos) == 0 {
			continue
		}
		fixups, err := btf.CORERelocate(relos, targets, binary.LittleEndian,
			func(btf.Type) (btf.TypeID, error) { return 0, nil })
		if err != nil {
			fmt.Printf("  ✗ CO-RE %s: %v\n", name, err)
			bad++
			continue
		}
		for i, f := range fixups {
			if strings.HasSuffix(f.String(), "=poison") {
				fmt.Printf("  ✗ CO-RE %s: %s\n", name, relos[i])
				bad++
			}
		}
	}
	if bad == 0 {
		fmt.Println(C("CO-RE relocations: all resolved"))
	} else {
		fmt.Println(C("CO-RE relocations: %d unresolved", bad))
	}
	return bad
}
