// SPDX-License-Identifier: MIT

package main

import "fmt"

// MCi_STATUS bits (shared by Intel and AMD; AMD-specific ones are marked).
const (
	mciVal      = 1 << 63
	mciOver     = 1 << 62
	mciUC       = 1 << 61
	mciEN       = 1 << 60
	mciAddrV    = 1 << 58
	mciPCC      = 1 << 57
	mciDeferred = 1 << 44 // AMD
	mciPoison   = 1 << 43 // AMD
)

// SMCA bank types (AMD Zen), indexed by (HWID, McaType) from MCA_IPID.
// Source: arch/x86/kernel/cpu/mce/amd.c.
var smcaBanks = map[[2]uint64]string{
	{0xb0, 0x0}: N("Load-Store unit (LS)"), {0xb0, 0x10}: N("Load-Store unit (LS)"),
	{0xb0, 0x1}: N("instruction cache (IF)"), {0xb0, 0x2}: N("L2 cache"),
	{0xb0, 0x3}: N("decoder (DE)"), {0xb0, 0x5}: N("execution unit (EX)"),
	{0xb0, 0x6}: N("floating point (FP)"), {0xb0, 0x7}: N("L3 cache"),
	{0x2e, 0x0}: "Data Fabric (CS)", {0x2e, 0x2}: "Data Fabric (CS)",
	{0x2e, 0x1}: "Data Fabric (PIE)",
	{0x96, 0x0}: N("memory controller (UMC)"), {0x96, 0x1}: N("memory controller (UMC)"),
	{0x05, 0x0}: "Parameter Block", {0xff, 0x0}: "Platform Security Processor", {0xff, 0x1}: "Platform Security Processor",
	{0x01, 0x0}: "System Management Unit", {0x01, 0x1}: "System Management Unit", {0x01, 0x2}: "MP5",
	{0x18, 0x0}: "Northbridge IO (NBIO)", {0x46, 0x0}: N("PCIe controller"), {0x46, 0x1}: N("PCIe controller"),
}

func smcaBank(ipid uint64) string {
	hwid, mcatype := (ipid>>32)&0xfff, (ipid>>48)&0xffff
	if s, ok := smcaBanks[[2]uint64{hwid, mcatype}]; ok {
		return T(s)
	}
	return ""
}

func decodeMCE(a *Alert, x [8]uint64) {
	status, addr, misc, synd, ipid := x[0], x[1], x[2], x[3], x[4]
	bank, extcpu, socket := x[5], x[6], x[7]

	a.Cat = "cpu/mca"
	a.Dev = fmt.Sprintf("cpu%d bank %d", extcpu, bank)
	unit := smcaBank(ipid)
	if unit != "" {
		a.Dev += " " + unit
	}

	kind := T("corrected")
	a.Sev = SevWarn
	switch {
	case status&mciUC != 0 && status&mciPCC != 0:
		kind, a.Sev = T("FATAL (processor context corrupt)"), SevCrit
	case status&mciUC != 0:
		kind, a.Sev = T("UNCORRECTED"), SevCrit
	case status&mciDeferred != 0:
		kind = T("deferred (corrupt data not consumed yet)")
	}
	if unit != "" {
		a.Title = T("CPU hardware error (MCE) %s in %s", kind, unit)
	} else {
		a.Title = T("CPU hardware error (MCE) %s", kind)
	}

	a.Detail = fmt.Sprintf("status=0x%016x xec=0x%x socket=%d", status, (status>>16)&0x3f, socket)
	if status&mciAddrV != 0 {
		a.Detail += T(" address=0x%x", addr)
	}
	if status&mciOver != 0 {
		a.Detail += T(" (overflow: earlier errors were lost)")
	}
	if status&mciPoison != 0 {
		a.Detail += " (poison)"
	}
	if misc != 0 {
		a.Detail += fmt.Sprintf(" misc=0x%x", misc)
	}
	if synd != 0 {
		a.Detail += fmt.Sprintf(" synd=0x%x", synd)
	}
	if ipid != 0 {
		a.Detail += fmt.Sprintf(" ipid=0x%x", ipid)
	}
}
