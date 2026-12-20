// ============================================================================
// MicaNT: Canonical 100% Clean-Room Windows NT x64 HAL ABI
// (include/micant/shared/abi/hal_full.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across ntoskrnl.exe, native PE32+ .sys
//   drivers, ntdll.dll, kernel32.dll, and Win32 diagnostic tools:
//     - NtQueryHalTelemetry (SSN 0xB5) / QueryHalTelemetryMica
//     - Full ACPI Platform Table telemetry (FADT/SCI/ACPI_ENABLE, DSDT _S3/_S4/_S5,
//       MADT Multi-I/O APIC + ISOs + NMIs, HPET, MCFG, DMAR, SRAT, BGRT, WAET)
//     - PCIe ECAM / PCI Bus Configuration, BARs & Capability Lists (PM/MSI/PCIe/MSI-X)
//     - Multi-Source Calibrated Clocks (HPET, PM-Timer, TSC, LAPIC) + KeStallExecutionProcessor
//     - Dynamic KINTERRUPT Vector Allocator & Chained ISR Dispatch Telemetry
//     - HAL DMA Adapter Common Buffers (< 4 GiB) & Scatter-Gather Lists
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_HAL_MAX_PCI_SNAPSHOT = 16u;
inline constexpr uint32_t MICA_HAL_MAX_SG_ELEMENTS  = 16u;

// Authentic Windows NT TIME_FIELDS structure
struct MicaTimeFields {
    uint16_t year{0};
    uint16_t month{0};
    uint16_t day{0};
    uint16_t hour{0};
    uint16_t minute{0};
    uint16_t second{0};
    uint16_t milliseconds{0};
    uint16_t weekday{0};
};
static_assert(sizeof(MicaTimeFields) == 16, "MicaTimeFields must be 16 bytes");

struct MicaPciDeviceDesc {
    uint8_t  bus{0};
    uint8_t  device{0};
    uint8_t  function{0};
    uint8_t  headerType{0};
    uint16_t vendorId{0};
    uint16_t deviceId{0};
    uint8_t  classCode{0};
    uint8_t  subclass{0};
    uint8_t  progIf{0};
    uint8_t  irqLine{0};
    uint8_t  pmCapOffset{0};
    uint8_t  msiCapOffset{0};
    uint8_t  pcieCapOffset{0};
    uint8_t  msixCapOffset{0};
    uint64_t bars[6]{};
};
static_assert(sizeof(MicaPciDeviceDesc) == 64, "MicaPciDeviceDesc must be 64 bytes");

struct MicaScatterGatherElement {
    uint64_t physAddr{0};
    uint32_t length{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaScatterGatherElement) == 16, "MicaScatterGatherElement must be 16 bytes");

struct MicaScatterGatherList {
    uint32_t                 numberOfElements{0};
    uint32_t                 reserved{0};
    MicaScatterGatherElement elements[MICA_HAL_MAX_SG_ELEMENTS]{};
};

struct MicaHalFullTelemetry {
    // 1. ACPI Platform & Power Management
    uint32_t acpiRevision{0};
    uint32_t acpiTableCount{0};
    uint32_t acpiModeEnabled{0};     // 1 if FADT PM1a_CNT.SCI_EN == 1
    uint32_t sciIrq{0};
    uint32_t sciVector{0};
    uint32_t sciRouted{0};
    uint32_t sciIrqCount{0};
    uint32_t pm1aEvtPort{0};
    uint32_t pm1aCntPort{0};
    uint32_t pmTimerPort{0};
    uint32_t pmTimerDelta{0};        // Live advancing 3.579545 MHz ACPI PM-Timer delta
    uint32_t hasDsdt{0};
    uint32_t hasS5{0};
    uint32_t hasS3{0};
    uint32_t hasS4{0};
    uint32_t hasBgrt{0};
    uint32_t hasWaet{0};
    uint32_t hasMcfg{0};
    uint32_t hasDmar{0};
    uint32_t dmarDrhdCount{0};
    uint32_t hasSrat{0};
    uint32_t sratNumaNodes{0};
    uint32_t madtCpuCount{0};
    uint32_t madtIoApicCount{0};
    uint32_t madtIsoCount{0};
    uint32_t madtLapicNmiCount{0};

    // 2. PCI / PCIe ECAM Bus, BARs & Capability Discovery
    uint32_t pciUsesEcam{0};
    uint32_t pciDeviceCount{0};
    uint64_t pciEcamPhys{0};
    uint32_t pciPmCapCount{0};
    uint32_t pciMsiCapCount{0};
    uint32_t pciPcieCapCount{0};
    uint32_t pciMsixCapCount{0};
    MicaPciDeviceDesc pciDevices[MICA_HAL_MAX_PCI_SNAPSHOT]{};

    // 3. Multi-Source Calibrated Clocks, Precision Stall & RTC
    uint64_t hpetFreqHz{0};
    uint64_t pmTimerFreqHz{0};
    uint64_t tscCalibratedHz{0};
    uint64_t lapicCalibratedHz{0};
    uint32_t hasInvariantTsc{0};
    uint32_t hasTscDeadline{0};
    uint32_t stallRequestedUs{0};
    uint32_t stallMeasuredUs{0};
    MicaTimeFields rtcTime{};
    uint64_t rtcFileTime100ns{0};

    // 4. Multi-I/O APIC & Dynamic KINTERRUPT Vector Allocator
    uint32_t ioApicOnlineCount{0};
    uint32_t totalGsiCapacity{0};
    uint32_t dynVectorsAllocated{0};
    uint32_t dynVectorsFreed{0};
    uint32_t dynActiveVectors{0};
    uint32_t dynIsrFiresTotal{0};
    uint32_t lastDynVector{0};
    uint32_t lastDynIrql{0};

    // 5. HAL DMA Adapter Common Buffers (< 4 GiB) & Scatter-Gather Lists
    uint32_t dmaCommonAllocs{0};
    uint32_t dmaCommonFrees{0};
    uint32_t dmaActiveCommonBufs{0};
    uint32_t dmaSgBuilds{0};
    uint32_t dmaSgMaxElements{0};
    uint32_t reserved0{0};
    uint64_t dmaTotalBytesAllocated{0};
    uint64_t dmaActiveBytes{0};
};

} // namespace micant::abi
