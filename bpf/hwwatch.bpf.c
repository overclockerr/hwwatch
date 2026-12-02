// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 overclockerr
//
// Kernel side of hwwatch. Userspace loads every program on its own: if a
// target does not exist in the running kernel, only that hook is lost.
//
// The structs below declare only the fields that are used. CO-RE fixes the
// offsets at load time from the running kernel's BTF, so neither vmlinux.h
// nor bpftool is needed.
#include <linux/types.h>
#include <stdbool.h>
#include <stddef.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// ----------------------------------------------------------------- CO-RE types
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct kset;
struct kobject {
	const char *name;
	struct kobject *parent;
	struct kset *kset;
	unsigned int uevent_suppress : 1;
};
struct kset { struct kobject kobj; };
struct bus_type { const char *name; };
struct class { const char *name; };
struct device_type { const char *name; };
struct device_driver { const char *name; };
struct device {
	struct kobject kobj;
	struct device *parent;
	const struct device_type *type;
	const struct bus_type *bus;
	struct device_driver *driver;
	const struct class *class;
};

struct mce {
	__u64 status, misc, addr, synd, ipid;
	__u8 bank;
	__u32 extcpu, socketid;
};
struct mce_hw_err { struct mce m; };

struct pci_bus {
	struct device dev;
	struct pci_dev *self;
	unsigned char max_bus_speed, cur_bus_speed;
};
struct pci_dev { struct device dev; };

struct usb_device_descriptor { __u16 idVendor, idProduct; };
enum usb_device_speed { USB_SPEED_UNKNOWN = 0 }; // an enum in the kernel, not an int
struct usb_device {
	enum usb_device_speed speed;
	struct device dev;
	struct usb_device_descriptor descriptor;
	char *product, *manufacturer;
};

struct net_device {
	unsigned long state;
	char name[16];
	struct device dev;
};

struct gendisk { char disk_name[32]; };
struct request_queue { struct gendisk *disk; };
struct request {
	struct request_queue *q;
	__u32 cmd_flags;
	int tag;
	unsigned long long __sector;
};

struct nvme_ctrl { int instance; };
struct nvme_request {
	__u8 retries;
	__u16 status;
	struct nvme_ctrl *ctrl;
};

struct ata_port { unsigned int print_id; };
struct ata_link { struct ata_port *ap; };
struct ata_device { struct ata_link *link; unsigned int devno; };

struct Scsi_Host { unsigned int host_no; };
struct scsi_device {
	struct Scsi_Host *host;
	unsigned int id, channel;
	__u64 lun;
};
struct scsi_cmnd { struct scsi_device *device; };

struct thermal_zone_device { char type[20]; int temperature; };
struct thermal_cooling_device { const char *type; };

struct irq_data { unsigned int irq; };
struct irq_desc { struct irq_data irq_data; };
struct clocksource { const char *name; };
struct snd_jack { const char *id; int hw_status_cache; };
struct amdgpu_device { struct device *dev; };
struct dev_printk_info { char subsystem[16]; char device[48]; };
// --- operating system
struct kernel_siginfo { int si_signo; int si_code; };
struct kuid { unsigned int val; };
struct cred { struct kuid uid; };
struct task_struct {
	int pid, tgid;
	char comm[16];
	const struct cred *real_cred;
};
struct oom_control {
	void *memcg;
	unsigned long totalpages;
	struct task_struct *chosen;
	long chosen_points;
};
// Fields used by __die (ip) and by the kp_uevent kprobe (di, si, dx).
struct pt_regs { unsigned long di, si, dx, ip; };
struct file_system_type { const char *name; };
struct super_block {
	char s_id[32];
	unsigned long s_flags;
	struct file_system_type *s_type;
	void *s_bdev;
};
struct vfsmount { struct super_block *mnt_sb; };
struct dentry { struct super_block *d_sb; };
struct fs_context {
	struct file_system_type *fs_type;
	struct dentry *root;
	const char *source;
	unsigned int sb_flags, sb_flags_mask;
};
struct path { struct vfsmount *mnt; };
struct timespec64 { long long tv_sec; long tv_nsec; };
struct module { char name[56]; bool sig_ok; unsigned long taints; };
struct journal_s { char j_devname[56]; };
struct __va_list_tag {
	unsigned int gp_offset;
	void *overflow_arg_area, *reg_save_area;
};

#pragma clang attribute pop

// Opaque types: only the pointer is used.
struct drm_sched_job;
struct irqaction;

// --------------------------------------------------------------------- events
// Keep in sync with event.go.
enum event_type {
	EV_MCE = 1,
	EV_EDAC,
	EV_CPER,
	EV_MEMFAIL,
	EV_AER,
	EV_PCIE_LINK,
	EV_PCI_HOTPLUG,
	EV_IOMMU_FAULT,
	EV_APIC,
	EV_BLOCK_ERROR,
	EV_NVME_STATUS,
	EV_NVME_ASYNC,
	EV_NVME_STATE,
	EV_NVME_TIMEOUT,
	EV_ATA_ERROR,
	EV_ATA_FREEZE,
	EV_SCSI_TIMEOUT,
	EV_GPU_TIMEOUT,
	EV_GPU_RESET,
	EV_CARRIER,
	EV_TX_TIMEOUT,
	EV_UEVENT,
	EV_USB_RESET,
	EV_PROBE_FAIL,
	EV_THERMAL_TRIP,
	EV_THERMAL_CRIT,
	EV_COOLING,
	EV_ACPI,
	EV_JACK,
	EV_POWER,
	EV_PM_FAIL,
	EV_CPUHP_FAIL,
	EV_BAD_IRQ,
	EV_CLOCKSOURCE,
	EV_NMI,
	EV_PRINTK,
	// operating system / software
	EV_COREDUMP,
	EV_OOM,
	EV_HUNG_TASK,
	EV_KWARN,
	EV_OOPS,
	EV_TAINT,
	EV_FS_ERROR,
	EV_JOURNAL_ABORT,
	EV_MOUNT,
	EV_UMOUNT,
	EV_TIME_SET,
	EV_MODULE_LOAD,
	EV_MODULE_FREE,
};

struct event {
	__u64 ts;
	__u32 type;
	__u32 cpu;
	__u64 a[8];
	char s1[64];
	char s2[64];
	char s3[64];
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 << 20);
} events SEC(".maps");

// Events dropped because the ring buffer was full.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

// Per-IRQ counters. One event per interrupt would be far too much; userspace
// reads these periodically and computes the rate.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} irq_counts SEC(".maps");

static __always_inline struct event *ev_new(__u32 type)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&drops, &zero);

		if (n)
			(*n)++;
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_boot_ns();
	e->type = type;
	e->cpu = bpf_get_smp_processor_id();
	return e;
}

#define READ_STR(dst, src) bpf_probe_read_kernel_str(dst, sizeof(dst), src)

static __always_inline void read_dev_name(char *dst, __u32 size, const struct device *dev)
{
	bpf_probe_read_kernel_str(dst, size, BPF_CORE_READ(dev, kobj.name));
}

// ---------------------------------------------------------- CPU, RAM and RAS
SEC("tp_btf/mce_record")
int BPF_PROG(on_mce, struct mce_hw_err *err)
{
	struct event *e = ev_new(EV_MCE);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(err, m.status);
	e->a[1] = BPF_CORE_READ(err, m.addr);
	e->a[2] = BPF_CORE_READ(err, m.misc);
	e->a[3] = BPF_CORE_READ(err, m.synd);
	e->a[4] = BPF_CORE_READ(err, m.ipid);
	e->a[5] = BPF_CORE_READ(err, m.bank);
	e->a[6] = BPF_CORE_READ(err, m.extcpu);
	e->a[7] = BPF_CORE_READ(err, m.socketid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/mc_event")
int BPF_PROG(on_edac, unsigned int err_type, const char *error_msg,
	     const char *label, int error_count, __u8 mc_index, __s8 top,
	     __s8 mid, __s8 low, unsigned long address, __u8 grain_bits,
	     unsigned long syndrome, const char *detail)
{
	struct event *e = ev_new(EV_EDAC);

	if (!e)
		return 0;
	e->a[0] = err_type;
	e->a[1] = (__u32)error_count;
	e->a[2] = mc_index;
	e->a[3] = address;
	e->a[4] = syndrome;
	READ_STR(e->s1, label);
	READ_STR(e->s2, error_msg);
	READ_STR(e->msg, detail);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/non_standard_event")
int BPF_PROG(on_cper, const void *sec_type, const void *fru_id,
	     const char *fru_text, __u8 sev, const __u8 *err, __u32 len)
{
	struct event *e = ev_new(EV_CPER);

	if (!e)
		return 0;
	e->a[0] = sev;
	e->a[1] = len;
	READ_STR(e->s1, fru_text);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/memory_failure_event")
int BPF_PROG(on_memory_failure, unsigned long pfn, int type, int result)
{
	struct event *e = ev_new(EV_MEMFAIL);

	if (!e)
		return 0;
	e->a[0] = pfn;
	e->a[1] = (__u32)type;
	e->a[2] = (__u32)result;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int apic_event(__u32 kind, int vector)
{
	struct event *e = ev_new(EV_APIC);

	if (!e)
		return 0;
	e->a[0] = kind;
	e->a[1] = (__u32)vector;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/thermal_apic_entry")
int BPF_PROG(on_apic_thermal, int vector) { return apic_event(0, vector); }

SEC("tp_btf/threshold_apic_entry")
int BPF_PROG(on_apic_threshold, int vector) { return apic_event(1, vector); }

SEC("tp_btf/deferred_error_apic_entry")
int BPF_PROG(on_apic_deferred, int vector) { return apic_event(2, vector); }

SEC("tp_btf/error_apic_entry")
int BPF_PROG(on_apic_error, int vector) { return apic_event(3, vector); }

static __always_inline int nmi_event(__u32 kind, __u8 reason)
{
	struct event *e = ev_new(EV_NMI);

	if (!e)
		return 0;
	e->a[0] = kind;
	e->a[1] = reason;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/pci_serr_error")
int BPF_PROG(on_nmi_serr, unsigned char reason) { return nmi_event(0, reason); }

SEC("fentry/io_check_error")
int BPF_PROG(on_nmi_iochk, unsigned char reason) { return nmi_event(1, reason); }

SEC("fentry/unknown_nmi_error")
int BPF_PROG(on_nmi_unknown, unsigned char reason) { return nmi_event(2, reason); }

SEC("tp_btf/cpuhp_exit")
int BPF_PROG(on_cpuhp_exit, unsigned int cpu, int state, int idx, int ret)
{
	struct event *e;

	if (ret >= 0)
		return 0;
	e = ev_new(EV_CPUHP_FAIL);
	if (!e)
		return 0;
	e->a[0] = cpu;
	e->a[1] = (__u32)state;
	e->a[2] = (__s64)ret;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/__clocksource_unstable")
int BPF_PROG(on_clocksource_unstable, struct clocksource *cs)
{
	struct event *e = ev_new(EV_CLOCKSOURCE);

	if (!e)
		return 0;
	READ_STR(e->s1, BPF_CORE_READ(cs, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ----------------------------------------------------------------- interrupts
SEC("tp_btf/irq_handler_entry")
int BPF_PROG(on_irq, int irq, struct irqaction *action)
{
	__u32 key = irq;
	__u64 *n = bpf_map_lookup_elem(&irq_counts, &key);

	if (n)
		(*n)++;
	return 0;
}

SEC("fentry/__report_bad_irq")
int BPF_PROG(on_bad_irq, struct irq_desc *desc)
{
	struct event *e = ev_new(EV_BAD_IRQ);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(desc, irq_data.irq);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ------------------------------------------------------------- PCIe and IOMMU
SEC("tp_btf/aer_event")
int BPF_PROG(on_aer, const char *dev_name, __u32 status, __u8 severity)
{
	struct event *e = ev_new(EV_AER);

	if (!e)
		return 0;
	e->a[0] = status;
	e->a[1] = severity;
	READ_STR(e->s1, dev_name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/pcie_link_event")
int BPF_PROG(on_pcie_link, struct pci_bus *bus, unsigned int reason)
{
	struct event *e = ev_new(EV_PCIE_LINK);

	if (!e)
		return 0;
	e->a[0] = reason;
	e->a[1] = BPF_CORE_READ(bus, cur_bus_speed);
	e->a[2] = BPF_CORE_READ(bus, max_bus_speed);
	READ_STR(e->s1, BPF_CORE_READ(bus, self, dev.kobj.name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/pci_hp_event")
int BPF_PROG(on_pci_hotplug, const char *port, const char *slot, int event)
{
	struct event *e = ev_new(EV_PCI_HOTPLUG);

	if (!e)
		return 0;
	e->a[0] = (__u32)event;
	READ_STR(e->s1, port);
	READ_STR(e->s2, slot);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/io_page_fault")
int BPF_PROG(on_iommu_fault, struct device *dev, unsigned long iova, int flags)
{
	struct event *e = ev_new(EV_IOMMU_FAULT);

	if (!e)
		return 0;
	e->a[0] = iova;
	e->a[1] = (__u32)flags;
	read_dev_name(e->s1, sizeof(e->s1), dev);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// -------------------------------------------------------------------- storage
static __always_inline void read_disk(char *dst, __u32 size, struct request *rq)
{
	struct gendisk *disk = BPF_CORE_READ(rq, q, disk);

	if (disk)
		bpf_probe_read_kernel_str(dst, size, &disk->disk_name);
}

SEC("tp_btf/block_rq_error")
int BPF_PROG(on_block_error, struct request *rq, __u8 error, unsigned int nr_bytes)
{
	struct event *e = ev_new(EV_BLOCK_ERROR);

	if (!e)
		return 0;
	e->a[0] = error;
	e->a[1] = BPF_CORE_READ(rq, __sector);
	e->a[2] = nr_bytes;
	e->a[3] = BPF_CORE_READ(rq, cmd_flags) & 0xff;
	read_disk(e->s1, sizeof(e->s1), rq);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/nvme_complete_rq")
int BPF_PROG(on_nvme_complete, struct request *rq)
{
	// blk_mq_rq_to_pdu(): the driver's data sits right after the request.
	struct nvme_request *nr;
	struct event *e;
	__u16 status;

	// For module tracepoints the verifier treats every pointer argument as
	// possibly NULL and rejects pointer arithmetic before this check.
	if (!rq)
		return 0;
	nr = (void *)rq + bpf_core_type_size(struct request);
	status = BPF_CORE_READ(nr, status);
	if (!status) // hot path: practically every I/O returns here
		return 0;
	e = ev_new(EV_NVME_STATUS);
	if (!e)
		return 0;
	e->a[0] = status;
	e->a[1] = BPF_CORE_READ(nr, ctrl, instance);
	e->a[2] = BPF_CORE_READ(nr, retries);
	e->a[3] = BPF_CORE_READ(rq, __sector);
	read_disk(e->s1, sizeof(e->s1), rq);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/nvme_async_event")
int BPF_PROG(on_nvme_async, struct nvme_ctrl *ctrl, __u32 result)
{
	struct event *e;

	if (!ctrl) // see on_nvme_complete
		return 0;
	e = ev_new(EV_NVME_ASYNC);
	if (!e)
		return 0;
	e->a[0] = result;
	e->a[1] = BPF_CORE_READ(ctrl, instance);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fexit/nvme_change_ctrl_state")
int BPF_PROG(on_nvme_state, struct nvme_ctrl *ctrl, int new_state, bool changed)
{
	struct event *e;

	if (!changed)
		return 0;
	e = ev_new(EV_NVME_STATE);
	if (!e)
		return 0;
	e->a[0] = (__u32)new_state;
	e->a[1] = BPF_CORE_READ(ctrl, instance);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/nvme_timeout")
int BPF_PROG(on_nvme_timeout, struct request *rq)
{
	struct event *e = ev_new(EV_NVME_TIMEOUT);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(rq, tag);
	read_disk(e->s1, sizeof(e->s1), rq);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/ata_eh_link_autopsy")
int BPF_PROG(on_ata_error, struct ata_device *dev, unsigned int action,
	     unsigned int err_mask)
{
	struct event *e;

	if (!err_mask)
		return 0;
	e = ev_new(EV_ATA_ERROR);
	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(dev, link, ap, print_id);
	e->a[1] = BPF_CORE_READ(dev, devno);
	e->a[2] = action;
	e->a[3] = err_mask;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/ata_port_freeze")
int BPF_PROG(on_ata_freeze, struct ata_port *ap)
{
	struct event *e = ev_new(EV_ATA_FREEZE);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(ap, print_id);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/scsi_dispatch_cmd_timeout")
int BPF_PROG(on_scsi_timeout, struct scsi_cmnd *cmd)
{
	struct event *e = ev_new(EV_SCSI_TIMEOUT);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(cmd, device, host, host_no);
	e->a[1] = BPF_CORE_READ(cmd, device, channel);
	e->a[2] = BPF_CORE_READ(cmd, device, id);
	e->a[3] = BPF_CORE_READ(cmd, device, lun);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// --------------------------------------------------------------------- GPU
SEC("fentry/amdgpu_job_timedout")
int BPF_PROG(on_gpu_timeout, struct drm_sched_job *job)
{
	struct event *e = ev_new(EV_GPU_TIMEOUT);

	if (!e)
		return 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fexit/amdgpu_device_gpu_recover")
int BPF_PROG(on_gpu_reset, struct amdgpu_device *adev, void *job, void *rctx, int ret)
{
	struct event *e = ev_new(EV_GPU_RESET);

	if (!e)
		return 0;
	e->a[0] = (__s64)ret;
	read_dev_name(e->s1, sizeof(e->s1), BPF_CORE_READ(adev, dev));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// -------------------------------------------------------------------- network
#define LINK_STATE_NOCARRIER_BIT 2

static __always_inline int carrier_event(struct net_device *dev, bool up)
{
	bool was_down = BPF_CORE_READ(dev, state) & (1UL << LINK_STATE_NOCARRIER_BIT);
	struct event *e;

	if (up != was_down) // drivers repeat the call without a state change
		return 0;
	e = ev_new(EV_CARRIER);
	if (!e)
		return 0;
	e->a[0] = up;
	e->a[1] = !BPF_CORE_READ(dev, dev.parent); // 1 = virtual interface
	READ_STR(e->s1, &dev->name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/netif_carrier_on")
int BPF_PROG(on_carrier_up, struct net_device *dev) { return carrier_event(dev, true); }

SEC("fentry/netif_carrier_off")
int BPF_PROG(on_carrier_down, struct net_device *dev) { return carrier_event(dev, false); }

SEC("tp_btf/net_dev_xmit_timeout")
int BPF_PROG(on_tx_timeout, struct net_device *dev, int queue)
{
	struct event *e = ev_new(EV_TX_TIMEOUT);

	if (!e)
		return 0;
	e->a[0] = (__u32)queue;
	READ_STR(e->s1, &dev->name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ------------------------------------------------ hotplug of any subsystem
static __always_inline int handle_uevent(struct kobject *kobj, int action, char **envp)
{
	struct device *dev;
	struct event *e;
	const struct bus_type *bus;
	const struct class *class;
	char kset[8] = {};

	// Only kobjects in the "devices" kset are embedded in a struct device.
	// Modules, drivers, net queues and so on are not hardware.
	READ_STR(kset, BPF_CORE_READ(kobj, kset, kobj.name));
	if (bpf_strncmp(kset, sizeof(kset), "devices"))
		return 0;
	if (BPF_CORE_READ_BITFIELD_PROBED(kobj, uevent_suppress))
		return 0;

	dev = (void *)kobj - bpf_core_field_offset(struct device, kobj);
	bus = BPF_CORE_READ(dev, bus);
	class = BPF_CORE_READ(dev, class);
	if (!bus && !class) // the kernel filters these out too
		return 0;

	e = ev_new(EV_UEVENT);
	if (!e)
		return 0;
	e->a[0] = (__u32)action;
	e->a[1] = class && !bus && !BPF_CORE_READ(dev, parent); // virtual
	READ_STR(e->s1, BPF_CORE_READ(kobj, name));
	if (bus)
		READ_STR(e->s2, BPF_CORE_READ(bus, name));
	else
		READ_STR(e->s2, BPF_CORE_READ(class, name));
	READ_STR(e->s3, BPF_CORE_READ(dev, type, name));

	if (!bpf_strncmp(e->s3, sizeof("usb_device"), "usb_device")) {
		struct usb_device *u = (void *)dev -
			bpf_core_field_offset(struct usb_device, dev);

		e->a[2] = BPF_CORE_READ(u, descriptor.idVendor);
		e->a[3] = BPF_CORE_READ(u, descriptor.idProduct);
		e->a[4] = BPF_CORE_READ(u, speed);
		// msg = manufacturer (128 bytes) + product (128 bytes)
		bpf_probe_read_kernel_str(e->msg, 128, BPF_CORE_READ(u, manufacturer));
		bpf_probe_read_kernel_str(e->msg + 128, 128, BPF_CORE_READ(u, product));
	} else {
		// msg = driver (128 bytes) + first extra variable (128 bytes),
		// e.g. "HOTPLUG=1" when a monitor is plugged in.
		char *env0 = NULL;

		bpf_probe_read_kernel_str(e->msg, 128, BPF_CORE_READ(dev, driver, name));
		if (envp && !bpf_probe_read_kernel(&env0, sizeof(env0), envp) && env0)
			bpf_probe_read_kernel_str(e->msg + 128, 128, env0);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/kobject_uevent_env")
int BPF_PROG(on_uevent, struct kobject *kobj, int action, char **envp)
{
	return handle_uevent(kobj, action, envp);
}

// Fallback used when the fentry cannot be attached (e.g. EBUSY: another
// trampoline already owns the function); kprobes use a different ftrace
// mechanism. Arguments are read straight from pt_regs (x86-64 ABI: di, si,
// dx). BPF_KPROBE is not used because libbpf expects the UAPI register names
// (rdi...) while CO-RE needs the kernel ones.
SEC("kprobe/kobject_uevent_env")
int kp_uevent(struct pt_regs *ctx)
{
	return handle_uevent((struct kobject *)ctx->di, (int)ctx->si, (char **)ctx->dx);
}

SEC("fentry/usb_reset_device")
int BPF_PROG(on_usb_reset, struct usb_device *u)
{
	struct event *e = ev_new(EV_USB_RESET);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(u, descriptor.idVendor);
	e->a[1] = BPF_CORE_READ(u, descriptor.idProduct);
	READ_STR(e->s1, BPF_CORE_READ(u, dev.kobj.name));
	READ_STR(e->s2, BPF_CORE_READ(u, product));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

#define ENXIO 6
#define ENODEV 19
#define EPROBE_DEFER 517

SEC("fexit/really_probe")
int BPF_PROG(on_probe, struct device *dev, const struct device_driver *drv, int ret)
{
	struct event *e;

	// ENODEV/ENXIO = "not my device"; EPROBE_DEFER = try again later.
	if (ret >= 0 || ret == -ENODEV || ret == -ENXIO || ret == -EPROBE_DEFER)
		return 0;
	e = ev_new(EV_PROBE_FAIL);
	if (!e)
		return 0;
	e->a[0] = (__s64)ret;
	read_dev_name(e->s1, sizeof(e->s1), dev);
	READ_STR(e->s2, BPF_CORE_READ(drv, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ------------------------------------------------- thermal, ACPI and power
SEC("tp_btf/thermal_zone_trip")
int BPF_PROG(on_thermal_trip, struct thermal_zone_device *tz, int trip, int type)
{
	struct event *e = ev_new(EV_THERMAL_TRIP);

	if (!e)
		return 0;
	e->a[0] = (__u32)type;
	e->a[1] = (__s64)BPF_CORE_READ(tz, temperature);
	READ_STR(e->s1, &tz->type);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/thermal_zone_device_critical")
int BPF_PROG(on_thermal_critical, struct thermal_zone_device *tz)
{
	struct event *e = ev_new(EV_THERMAL_CRIT);

	if (!e)
		return 0;
	e->a[1] = (__s64)BPF_CORE_READ(tz, temperature);
	READ_STR(e->s1, &tz->type);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/cdev_update")
int BPF_PROG(on_cooling, struct thermal_cooling_device *cdev, unsigned long target)
{
	struct event *e = ev_new(EV_COOLING);

	if (!e)
		return 0;
	e->a[0] = target;
	READ_STR(e->s1, BPF_CORE_READ(cdev, type));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/acpi_bus_generate_netlink_event")
int BPF_PROG(on_acpi, const char *device_class, const char *bus_id, __u8 type, int data)
{
	struct event *e = ev_new(EV_ACPI);

	if (!e)
		return 0;
	e->a[0] = type;
	e->a[1] = (__u32)data;
	READ_STR(e->s1, bus_id);
	READ_STR(e->s2, device_class);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/snd_jack_report")
int BPF_PROG(on_jack, struct snd_jack *jack, int status)
{
	struct event *e;

	if (!jack || BPF_CORE_READ(jack, hw_status_cache) == status)
		return 0;
	e = ev_new(EV_JACK);
	if (!e)
		return 0;
	e->a[0] = (__u32)status;
	READ_STR(e->s1, BPF_CORE_READ(jack, id));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/suspend_resume")
int BPF_PROG(on_suspend, const char *action, int val, bool start)
{
	struct event *e;
	char name[16] = {};

	READ_STR(name, action);
	if (bpf_strncmp(name, sizeof(name), "suspend_enter"))
		return 0;
	e = ev_new(EV_POWER);
	if (!e)
		return 0;
	e->a[0] = start;
	e->a[1] = (__u32)val;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/device_pm_callback_end")
int BPF_PROG(on_pm_end, struct device *dev, int error)
{
	struct event *e;

	if (!error)
		return 0;
	e = ev_new(EV_PM_FAIL);
	if (!e)
		return 0;
	e->a[0] = (__s64)error;
	read_dev_name(e->s1, sizeof(e->s1), dev);
	READ_STR(e->s2, BPF_CORE_READ(dev, driver, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------- errors reported by drivers
//
// Safety net: every driver that uses dev_err()/pci_err()/netdev_err()/pr_err()
// goes through vprintk_emit(). Its entry gives the level and the device; the
// "console" tracepoint, fired inside the same call, gives the formatted text.
// The map links both. An interrupt that printks inside that window can
// overwrite the entry; in that rare case one message is lost.
struct printk_ctx {
	int level;
	char subsystem[16];
	char device[48];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct printk_ctx);
} printk_ctxs SEC(".maps");

static __always_inline __u32 printk_key(void)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	// The idle task (tid 0) exists on every CPU.
	return tid ? tid : 0x80000000u | bpf_get_smp_processor_id();
}

// Level embedded in the format: KERN_SOH + digit, or "%s..." with the level as
// the first argument (libata does this). x86-64 va_list ABI.
static __always_inline int printk_level(const char *fmt, struct __va_list_tag *args)
{
	char b[2] = {};

	bpf_probe_read_kernel(b, sizeof(b), fmt);
	if (b[0] == '%' && b[1] == 's') {
		__u32 off = BPF_CORE_READ(args, gp_offset);
		void *slot = off < 48 ? BPF_CORE_READ(args, reg_save_area) + off
				      : BPF_CORE_READ(args, overflow_arg_area);
		const char *str = NULL;

		bpf_probe_read_kernel(&str, sizeof(str), slot);
		b[0] = 0;
		bpf_probe_read_kernel(b, sizeof(b), str);
	}
	if (b[0] != 1 || b[1] < '0' || b[1] > '7')
		return -1;
	return b[1] - '0';
}

SEC("fentry/vprintk_emit")
int BPF_PROG(on_printk_enter, int facility, int level,
	     const struct dev_printk_info *info, const char *fmt,
	     struct __va_list_tag *args)
{
	struct printk_ctx c = {};
	__u32 key;

	if (facility != 0) // text written by userspace to /dev/kmsg
		return 0;
	if (level < 0)
		level = printk_level(fmt, args);
	// With a device: up to WARNING (4). Without one: up to ERR (3).
	if (level < 0 || level > (info ? 4 : 3))
		return 0;

	c.level = level;
	if (info) {
		READ_STR(c.subsystem, &info->subsystem);
		READ_STR(c.device, &info->device);
	}
	key = printk_key();
	bpf_map_update_elem(&printk_ctxs, &key, &c, BPF_ANY);
	return 0;
}

SEC("fexit/vprintk_emit")
int BPF_PROG(on_printk_exit)
{
	__u32 key = printk_key();

	bpf_map_delete_elem(&printk_ctxs, &key);
	return 0;
}

SEC("tp_btf/console")
int BPF_PROG(on_console, const char *text, size_t len)
{
	__u32 key = printk_key();
	struct printk_ctx *c = bpf_map_lookup_elem(&printk_ctxs, &key);
	struct event *e;

	if (!c)
		return 0;
	e = ev_new(EV_PRINTK);
	if (!e)
		return 0;
	e->a[0] = c->level;
	__builtin_memcpy(e->s1, c->device, sizeof(c->device));
	__builtin_memcpy(e->s2, c->subsystem, sizeof(c->subsystem));
	// The text is not NUL-terminated; the buffer is already zeroed.
	if (len > sizeof(e->msg) - 1)
		len = sizeof(e->msg) - 1;
	bpf_probe_read_kernel(e->msg, len & 0xff, text); // explicit bound for the verifier
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ========================================================== operating system

// A process died from a core-dumping signal (SIGSEGV, SIGBUS, SIGILL, SIGFPE,
// SIGABRT, SIGSYS...). Runs in the context of the crashing process.
SEC("fentry/vfs_coredump")
int BPF_PROG(on_coredump, const struct kernel_siginfo *si)
{
	struct event *e = ev_new(EV_COREDUMP);
	__u64 addr = 0;

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(si, si_signo);
	e->a[1] = (__u32)BPF_CORE_READ(si, si_code);
	// _sifields._sigfault._addr: offset 16 on x86-64 (stable ABI)
	bpf_probe_read_kernel(&addr, sizeof(addr), (void *)si + 16);
	e->a[2] = addr;
	e->a[3] = bpf_get_current_pid_tgid() >> 32;
	e->a[4] = (__u32)bpf_get_current_uid_gid();
	bpf_get_current_comm(e->s1, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/oom_kill_process")
int BPF_PROG(on_oom, struct oom_control *oc, const char *message)
{
	struct event *e = ev_new(EV_OOM);
	struct task_struct *t = BPF_CORE_READ(oc, chosen);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(t, tgid);
	e->a[1] = BPF_CORE_READ(oc, totalpages);
	e->a[2] = BPF_CORE_READ(oc, chosen_points);
	e->a[3] = BPF_CORE_READ(oc, memcg) != NULL;
	e->a[4] = BPF_CORE_READ(t, real_cred, uid.val);
	READ_STR(e->s1, &t->comm);
	READ_STR(e->s2, message);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Task in D state (uninterruptible) for longer than hung_task_timeout_secs.
SEC("tp_btf/sched_process_hang")
int BPF_PROG(on_hung_task, struct task_struct *t)
{
	struct event *e = ev_new(EV_HUNG_TASK);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(t, pid);
	READ_STR(e->s1, &t->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// WARN_ON()/WARN() hit inside the kernel: a kernel or driver bug.
SEC("fentry/__warn")
int BPF_PROG(on_kwarn, const char *file, int line, void *caller)
{
	struct event *e = ev_new(EV_KWARN);

	if (!e)
		return 0;
	e->a[0] = (__u32)line;
	e->a[1] = (__u64)caller;
	e->a[2] = bpf_get_current_pid_tgid() >> 32;
	READ_STR(e->s1, file);
	bpf_get_current_comm(e->s2, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Oops: a serious fault inside the kernel (BUG(), general protection fault,
// bad pointer). The current process is killed; the system may be unstable.
SEC("fentry/__die")
int BPF_PROG(on_oops, const char *str, struct pt_regs *regs, long err)
{
	struct event *e = ev_new(EV_OOPS);

	if (!e)
		return 0;
	e->a[0] = err;
	e->a[1] = BPF_CORE_READ(regs, ip);
	e->a[2] = bpf_get_current_pid_tgid() >> 32;
	READ_STR(e->s1, str);
	bpf_get_current_comm(e->s2, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/add_taint")
int BPF_PROG(on_taint, unsigned int flag)
{
	struct event *e = ev_new(EV_TAINT);

	if (!e)
		return 0;
	e->a[0] = flag;
	bpf_get_current_comm(e->s1, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/ext4_error")
int BPF_PROG(on_ext4_error, struct super_block *sb, const char *function, unsigned int line)
{
	struct event *e = ev_new(EV_FS_ERROR);

	if (!e)
		return 0;
	e->a[0] = line;
	READ_STR(e->s1, &sb->s_id);
	READ_STR(e->s2, function);
	READ_STR(e->s3, BPF_CORE_READ(sb, s_type, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/jbd2_journal_abort")
int BPF_PROG(on_journal_abort, struct journal_s *j, int err)
{
	struct event *e = ev_new(EV_JOURNAL_ABORT);

	if (!e)
		return 0;
	e->a[0] = (__s64)err;
	READ_STR(e->s1, &j->j_devname);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

#define SB_RDONLY 1
#define MAX_ERRNO 4095

// vfs_create_mount() and reconfigure_super() are shared by the legacy
// mount(2) syscall and the new API (fsopen/fsmount/move_mount) used by
// util-linux >= 2.39 and udisks. Only block-device filesystems: Docker and
// systemd create hundreds of overlay/tmpfs/proc mounts.
SEC("fexit/vfs_create_mount")
int BPF_PROG(on_mount, struct fs_context *fc, struct vfsmount *ret)
{
	struct super_block *sb;
	struct event *e;

	if ((unsigned long)ret >= (unsigned long)-MAX_ERRNO || !ret)
		return 0;
	sb = BPF_CORE_READ(ret, mnt_sb);
	if (!BPF_CORE_READ(sb, s_bdev))
		return 0;
	e = ev_new(EV_MOUNT);
	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(sb, s_flags) & SB_RDONLY;
	READ_STR(e->s1, BPF_CORE_READ(fc, source));
	READ_STR(e->s2, BPF_CORE_READ(sb, s_type, name));
	bpf_get_current_comm(e->s3, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fexit/reconfigure_super")
int BPF_PROG(on_remount, struct fs_context *fc, int ret)
{
	struct super_block *sb = BPF_CORE_READ(fc, root, d_sb);
	struct event *e;

	// Only interesting when the read-only/read-write mode changed.
	if (ret || !(BPF_CORE_READ(fc, sb_flags_mask) & SB_RDONLY) || !BPF_CORE_READ(sb, s_bdev))
		return 0;
	e = ev_new(EV_MOUNT);
	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(fc, sb_flags) & SB_RDONLY;
	e->a[1] = 1; // remount
	READ_STR(e->s1, &sb->s_id);
	READ_STR(e->s2, BPF_CORE_READ(sb, s_type, name));
	bpf_get_current_comm(e->s3, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

struct umount_ctx {
	char s_id[32];
	char fstype[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct umount_ctx);
} umount_ctxs SEC(".maps");

// On path_umount exit the superblock may already be gone, so the data is
// saved on entry and emitted only if the unmount succeeded.
SEC("fentry/path_umount")
int BPF_PROG(on_umount_enter, struct path *path)
{
	struct super_block *sb = BPF_CORE_READ(path, mnt, mnt_sb);
	struct umount_ctx c = {};
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	if (!BPF_CORE_READ(sb, s_bdev))
		return 0;
	READ_STR(c.s_id, &sb->s_id);
	READ_STR(c.fstype, BPF_CORE_READ(sb, s_type, name));
	bpf_map_update_elem(&umount_ctxs, &tid, &c, BPF_ANY);
	return 0;
}

SEC("fexit/path_umount")
int BPF_PROG(on_umount_exit, struct path *path, int flags, int ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct umount_ctx *c = bpf_map_lookup_elem(&umount_ctxs, &tid);
	struct event *e;

	if (!c)
		return 0;
	if (!ret && (e = ev_new(EV_UMOUNT))) {
		__builtin_memcpy(e->s1, c->s_id, sizeof(c->s_id));
		__builtin_memcpy(e->s2, c->fstype, sizeof(c->fstype));
		bpf_get_current_comm(e->s3, 16);
		bpf_ringbuf_submit(e, 0);
	}
	bpf_map_delete_elem(&umount_ctxs, &tid);
	return 0;
}

// System clock stepped (date -s, clock_settime, NTP step). TAI before the
// change lets userspace compute the size of the jump.
SEC("fentry/do_settimeofday64")
int BPF_PROG(on_time_set, const struct timespec64 *ts)
{
	struct event *e = ev_new(EV_TIME_SET);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(ts, tv_sec);
	e->a[1] = BPF_CORE_READ(ts, tv_nsec);
	e->a[2] = bpf_ktime_get_tai_ns();
	bpf_get_current_comm(e->s1, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/module_load")
int BPF_PROG(on_module_load, struct module *mod)
{
	struct event *e = ev_new(EV_MODULE_LOAD);

	if (!e)
		return 0;
	e->a[0] = BPF_CORE_READ(mod, taints);
	e->a[1] = BPF_CORE_READ(mod, sig_ok);
	READ_STR(e->s1, &mod->name);
	bpf_get_current_comm(e->s2, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/module_free")
int BPF_PROG(on_module_free, struct module *mod)
{
	struct event *e = ev_new(EV_MODULE_FREE);

	if (!e)
		return 0;
	READ_STR(e->s1, &mod->name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
