// ============================================================================
// MicaNT: Milestone 129 — Deep Hardware HAL 100% Parity ABI
//   Live Intel VT-d IOMMU DMA Remapping (GSTS.TES=1 + FRCD_REG Fault Trap),
//   Per-Vector PCIe MSI-X Affinity & Cross-Core KINTERRUPT Delivery,
//   Deep ACPI (SSDT + _CRS Resource Decoding + PM1a_EN SCI),
//   4-Core CR4.MCE / IA32_MCG_CAP WHEA HAL & 664-Export WDK!
// (include/micant/shared/abi/hal_hardening129.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M129_HAL_MAGIC               = 0x48413132u; // 'HA12'
inline constexpr uint32_t MICA_IOCTL_DIAG_M129_HAL_WDK_AUDIT = 0x002201CCu;

// Reset / Firmware fallback capability bitmask
inline constexpr uint32_t MICA_HAL_RESET_UEFI_RT            = 1u << 0;
inline constexpr uint32_t MICA_HAL_RESET_ACPI_REG           = 1u << 1;
inline constexpr uint32_t MICA_HAL_RESET_ACPI_S5            = 1u << 2;
inline constexpr uint32_t MICA_HAL_RESET_CF9_KBD            = 1u << 3;

#pragma pack(push, 1)

struct MicaWheaErrorPacket {
    uint32_t signature;      // 0x57484541 ('WHEA')
    uint32_t version;        // 2
    uint32_t length;         // sizeof(MicaWheaErrorPacket) = 64
    uint32_t flags;
    uint32_t errorType;      // 0=Processor(MCA), 1=Memory, 2=PCIe, 3=Generic
    uint32_t errorSeverity;  // 0=Recoverable, 1=Fatal, 2=Corrected, 3=Informational
    uint32_t errorSourceId;
    uint32_t bankIndex;
    uint64_t mcaStatus;
    uint64_t mcaAddr;
    uint64_t mcaMisc;
    uint32_t apicId;
    uint32_t reserved0;
};
static_assert(sizeof(MicaWheaErrorPacket) == 64, "MicaWheaErrorPacket must be 64 bytes");

struct MicaHal129Telemetry {
    uint32_t magic;                     // MICA_M129_HAL_MAGIC ('HA12')
    uint32_t reservedHdr;

    // 1. Live Hardware Intel VT-d IOMMU DMA Remapping (GSTS.TES = 1)
    uint32_t vtdActive;                 // 1 if GSTS.TES == 1 AND GSTS.RTPS == 1
    uint32_t vtdRtps;                   // 1 if GSTS.RTPS == 1
    uint32_t vtdTes;                    // 1 if GSTS.TES == 1
    uint32_t vtdAwLevels;               // 4 (48-bit 4-level SL) or 3 (39-bit 3-level SL)
    uint32_t vtdDomainCount;            // Active VT-d domains
    uint32_t vtdMappedGb;               // Gigabytes identity-mapped in authorized DMA domain
    uint32_t vtdContextInvalidations;
    uint32_t vtdIotlbInvalidations;
    uint32_t vtdGstsBefore;
    uint32_t vtdGstsAfter;
    uint64_t vtdCapReg;
    uint64_t vtdEcapReg;
    uint64_t vtdRootTablePhys;
    uint64_t vtdSlPml4Phys;

    // Live Hardware VT-d DMA Isolation & Fault Recording Proof (FRCD_REG against PCIe NVMe!)
    uint32_t vtdFaultTestPassed;        // 1 if blocked DMA + FRCD latched + cleared + remapped read OK
    uint32_t vtdFaultBlockedNvme;       // 1 if NVMe read to unmapped guard page failed in hardware
    uint32_t vtdFaultGuardIntact;       // 1 if all 4096 bytes of guard page stayed 0xCC
    uint32_t vtdFaultFrcdValid;         // 1 if hardware FRCD_REG bit 127 (F) latched
    uint32_t vtdFaultReason;            // Hardware VT-d Fault Reason (e.g. 0x05/0x06)
    uint32_t vtdFaultSourceId;          // Hardware PCI Source-ID (e.g. 0x0020 = 00:04.0 NVMe)
    uint32_t vtdRemapReadBackOk;        // 1 if remapped read succeeded with GPT MBR 0x55 0xAA!
    uint32_t vtdFstsBeforeClear;
    uint32_t vtdFstsAfterClear;
    uint32_t vtdFaultPad0;
    uint64_t vtdFaultAddr;              // Exact physical address latched by VT-d FRCD_REG

    // 2. Per-Vector PCIe MSI-X Affinity Routing & Cross-Core KINTERRUPT Delivery
    uint32_t msixDevicesEnumerated;
    uint32_t msixAffinityTestPassed;
    uint32_t msixTargetApicId;
    uint32_t msixProgrammedVector;
    uint32_t msixReadbackAddr;          // e.g. 0xFEE02000 (AP Core 2!)
    uint32_t msixReadbackData;          // Programmed IDT vector
    uint32_t crossCoreIrqPassed;
    uint32_t crossCoreIrqTargetApic;
    uint32_t crossCoreIrqObservedApic;
    uint32_t crossCoreIrqVector;
    uint32_t crossCoreIrqObservedIrql;
    uint32_t crossCoreIrqCount;

    // 3. Deep ACPI (SSDT + _CRS Resource Decoding + Live PM1a_EN SCI + Reset Fallback)
    uint32_t acpiSsdtCount;
    uint32_t acpiCrsBlocksDecoded;
    uint32_t acpiCrsIrqDescs;
    uint32_t acpiCrsIoDescs;
    uint32_t acpiCrsMemDescs;
    uint32_t acpiCrsBusDescs;
    uint32_t acpiPm1aEvtPort;
    uint32_t acpiPm1aEnArmed;
    uint32_t acpiPm1aEnReadback;
    uint32_t acpiPm1aStsReadback;
    uint32_t acpiSciGsi;
    uint32_t acpiResetFallbackMask;

    // 4. 4-Core Hardware CR4.MCE + IA32_MCG_CAP / IA32_MCi_* WHEA HAL
    uint32_t mceSupported;
    uint32_t mcaSupported;
    uint32_t mceCoresMask;              // 0x0000000F across all 4 physical cores
    uint32_t mcaBankCount;
    uint32_t mcaCtlPresent;
    uint32_t mcaBanksCleared;
    uint64_t mcgCapMsr;
    uint64_t mcgStatusMsr;
    uint32_t wheaErrorsReported;
    uint32_t wheaActiveNmiCallbacks;
    uint32_t wheaTotalNmiRegs;
    uint32_t wheaPad0;

    // 5. WDK 664 & AP Concurrency Telemetry
    uint32_t wdk664Calls;
    uint32_t apHal129Calls;
    uint32_t reservedTail[4];
};
static_assert(sizeof(MicaHal129Telemetry) == 304, "MicaHal129Telemetry must be 304 bytes");

struct MicaM129WdkAuditReply {
    uint32_t magic;            // MICA_M129_HAL_MAGIC ('HA12')
    uint32_t statusCode;       // 0 = all 8 HAL/IOMMU/WHEA WDK exports verified
    uint32_t translateBusOk;   // HalTranslateBusAddress
    uint32_t irqVectorOk;      // HalGetInterruptVector + HalEnable/DisableSystemInterrupt
    uint32_t halAdapterOk;     // HalGetAdapter
    uint32_t wheaReportOk;     // WheaReportHwError
    uint32_t nmiCallbackOk;    // KeRegisterNmiCallback + KeDeregisterNmiCallback (0 leak)
    uint32_t vtdTesActive;     // 1 if live Intel VT-d GSTS.TES == 1
    uint64_t translatedPhys;
    uint32_t assignedVector;
    uint32_t activeNmiAfter;   // Must be 0
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;   // 664
    uint32_t reserved[2];
};
static_assert(sizeof(MicaM129WdkAuditReply) == 64, "MicaM129WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
