// ============================================================================
// MicaNT: Milestone 132 — Hardware HAL 100% Parity Closure ABI
//         (Live Intel VT-d Queued Invalidation GSTS.QIES=1 + Interrupt Remapping
//          GSTS.IRES=1 + EIM=1 + 128-Bit IRTEs w/ SVT=1, Live AMD-Vi IOMMUv2
//          IVRS/DTE/CmdRing Driver, Deep ACPI AML _PRT/_OSC/_STA & FACS Wake
//          Vector, Live Intel 6300ESB PCI Hardware Watchdog & 688-Export WDK)
// (include/micant/shared/abi/hal_closure132.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M132_HAL_MAGIC            = 0x484C3332u; // 'HL32'
inline constexpr uint32_t MICA_IOCTL_DIAG_M132_HAL_AUDIT = 0x002201D8u;

// SSN 0x178 (NtHalClosureControl132) Operation Codes
inline constexpr uint32_t MICA_HAL132_OP_FLUSH_VTD_QI    = 1u; // Submit live VT-d QI IOTLB + IEC invalidation & Wait
inline constexpr uint32_t MICA_HAL132_OP_PING_WATCHDOG   = 2u; // Reload Intel 6300ESB PCI Hardware Watchdog keepalive
inline constexpr uint32_t MICA_HAL132_OP_VERIFY_NVME_IR  = 3u; // Verify live NVMe MSI-X IRQ increments through VT-d IRTE!
inline constexpr uint32_t MICA_HAL132_OP_QUERY_FACS_WAKE = 4u; // Query ACPI FACS Wake Vector + S3/S4/S5 SLP_TYP

#pragma pack(push, 1)

struct MicaHal132OpReq {
    uint32_t op;            // MICA_HAL132_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaHal132OpReq) == 40, "MicaHal132OpReq must be 40 bytes");

struct MicaHal132Telemetry {
    uint32_t magic;                     // MICA_M132_HAL_MAGIC ('HL32')
    uint32_t vtdQiSupported;            // 8
    uint32_t vtdQiActive;               // 12 (GSTS.QIES == 1)
    uint32_t vtdIrSupported;            // 16
    uint32_t vtdEimSupported;           // 20
    uint32_t vtdEimActive;              // 24 (IRTA.EIME == 1 for x2APIC!)
    uint32_t vtdIrtps;                  // 28 (GSTS.IRTPS == 1)
    uint32_t vtdIres;                   // 32 (GSTS.IRES == 1)
    uint32_t vtdCfiStrict;              // 36 (GSTS.CFIS == 0: no legacy bypass!)
    uint32_t vtdGstsFinal;              // 40 (e.g. 0xC7000000 = TES|RTPS|QIES|IRES|IRTPS)
    uint64_t vtdIqaPhys;                // 48
    uint64_t vtdIrtaPhys;               // 56
    uint32_t vtdQiWaitSeq;              // 64 (Live Queued Invalidation completions!)
    uint32_t vtdIecInvCount;            // 68
    uint32_t vtdIrteCount;              // 72
    uint32_t vtdNvmeRemappable;         // 76 (NVMe MSI-X armed in VT-d Remappable Format!)
    uint32_t vtdNvmeMsgAddr;            // 80 (e.g. 0xFEE00030 = Format=1 | Handle=1)
    uint32_t vtdNvmeIrqDelta;           // 84 (Live NVMe IRQs delivered through IRTE[1]!)
    uint32_t vtdNicRemappable;          // 88 (e1000e MSI armed in VT-d Remappable Format!)
    uint32_t vtdNicMsgAddr;             // 92 (e.g. 0xFEE00050 = Format=1 | Handle=2)
    uint32_t vtdIoApicRemappable;       // 96 (ACPI SCI IOAPIC RTE armed in Remappable Format!)
    uint32_t vtdNvmeSvtVerified;        // 100 (IRTE[1] SVT=1 Source-ID validated against NVMe BDF!)

    // AMD-Vi (IOMMUv2) ACPI IVRS & Hardware State
    uint32_t amdviIvrsFound;            // 104
    uint32_t amdviActive;               // 108 (IOMMU_CTRL.IommuEn=1 & CmdBufEn=1)
    uint32_t amdviCmdWaitOk;            // 112 (COMPLETION_WAIT hardware writeback succeeded!)
    uint32_t amdviDeviceId;             // 116
    uint64_t amdviMmioPhys;             // 124
    uint64_t amdviDevTabPhys;           // 132
    uint32_t amdviStatusReg;            // 136
    uint32_t amdviIommuCount;           // 140

    // Deep ACPI 6.x AML (_PRT / _OSC / _STA / _ADR) & FACS Wake Vector
    uint32_t acpiFacsFound;             // 144
    uint32_t acpiFacsVersion;           // 148
    uint64_t acpiFacsPhys;              // 156
    uint64_t acpiFacsWakeVector;        // 164
    uint32_t acpiPrtMethodFound;        // 168
    uint32_t acpiPrtEntryCount;         // 172 (Real decoded Q35 PCI _PRT routing entries!)
    uint32_t acpiStaMethodCount;        // 176
    uint32_t acpiAdrNameCount;          // 180
    uint32_t acpiOscMethodFound;        // 184
    uint32_t acpiSleepStatesMask;       // 188 (bit 3=S3, bit 4=S4, bit 5=S5)
    uint32_t acpiS3SlpTypA;             // 192
    uint32_t acpiS4SlpTypA;             // 196

    // Live Intel 6300ESB PCI Hardware Watchdog (VID 0x8086, DID 0x25AB)
    uint32_t wdtPresent;                // 200
    uint32_t wdtActive;                 // 204
    uint32_t wdtPciBdf;                 // 208
    uint32_t wdtReloadCount;            // 212
    uint64_t wdtMmioPhys;               // 220
    uint32_t wdtConfigReadback;         // 224
    uint32_t wdtLockReadback;           // 228

    // WDK 688 + IOMMU Domain Interface + Hardware Counter + AP Telemetry
    uint32_t wdk688Calls;               // 232
    uint32_t apHal132Calls;             // 236
    uint32_t iommuDomainsCreated;       // 240
    uint32_t iommuRangesMapped;         // 244
    uint32_t iommuDomainFlushes;        // 248
    uint32_t hwCountersAllocated;       // 248
    uint64_t reservedTail[8];           // 312
    uint32_t reservedPad[2];            // 320
};
static_assert(sizeof(MicaHal132Telemetry) == 320, "MicaHal132Telemetry must be 320 bytes");

struct MicaM132WdkAuditReply {
    uint32_t magic;                     // MICA_M132_HAL_MAGIC ('HL32')
    uint32_t statusCode;                // 0 = all 8 WDK exports verified
    uint32_t hwCountersOk;              // HalAllocateHardwareCounters + HalFreeHardwareCounters
    uint32_t iommuIfaceOk;              // IoGetIommuInterfaceEx
    uint32_t iommuDomainOk;             // IommuDomainCreate + IommuMapLogicalRange + IommuFlushDomain
    uint32_t acpiWakeVecOk;             // HalQueryAcpiWakeVector
    uint32_t watchdogInfoOk;            // KeQueryWatchdogTimerInformation
    uint32_t iommuType;                 // 1 = Intel VT-d (DMA+IR+QI), 2 = AMD-Vi
    uint64_t facsPhys;
    uint32_t wdtReloads;
    uint32_t qiCompletions;
    uint32_t wdkCallCount;              // >= 8
    uint32_t wdkExportCount;            // 688
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM132WdkAuditReply) == 64, "MicaM132WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
