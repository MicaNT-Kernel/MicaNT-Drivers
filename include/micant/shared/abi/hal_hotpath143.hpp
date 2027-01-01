// ============================================================================
// MicaNT: Milestone 143 — Pillar 2 (Hardware HAL & IOMMU)
//         True 100% Live Hot-Path Shared ABI
// (include/micant/shared/abi/hal_hotpath143.hpp)
//
// Description:
//   Canonical Ring-0 <-> Ring-3 <-> WDK Driver shared ABI for Milestone 143:
//     - Strict Non-Identity Per-BDF Intel VT-d IOVA Isolation Domains
//       (NVMe DID=2 @ IOVA 0x200000000 vs e1000e DID=3 @ IOVA 0x200100000)
//       with live hardware DMA translation + cross-device FRCD_REG fault trap
//     - Clean-Room Recursive ACPI AML Bytecode Virtual Machine executing
//       QEMU Q35's real live DSDT methods (_STA, _ADR, _CRS, _S5_, If/Store/ALU)
//     - +8 Unique HAL WDK Exports (768 -> 776) + micadiag.sys Audit IOCTL
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_M143_HALHP_MAGIC            = 0x3334314Du; // 'M143'
inline constexpr uint32_t MICA_M143_HALHP_VERSION          = 1u;
inline constexpr uint32_t MICA_IOCTL_DIAG_M143_HALHP_AUDIT = 0x00220204u;

inline constexpr uint64_t MICA_VTD143_NVME_IOVA            = 0x0000000200000000ULL;
inline constexpr uint64_t MICA_VTD143_NIC_IOVA             = 0x0000000200100000ULL;

struct MicaHalHotPath143Telemetry {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t vtdPerBdfDomainsActive{0};
    uint32_t nvmeDomainId{0};
    uint32_t nicDomainId{0};
    uint32_t nvmePciBdf{0};
    uint32_t nicPciBdf{0};
    uint32_t nvmeNonIdentityDmaOk{0};
    uint32_t crossDeviceFaultTrapped{0};
    uint32_t crossDeviceFaultReason{0};
    uint32_t crossDeviceFaultSid{0};
    uint32_t crossDeviceNicBufIntact{0};
    uint64_t nvmePrivateIova{0};
    uint64_t nvmeBackingPhys{0};
    uint64_t nicPrivateIova{0};
    uint64_t nicBackingPhys{0};
    uint64_t crossDeviceFaultAddr{0};
    uint32_t amlVmExecuted{0};
    uint32_t amlDsdtLength{0};
    uint32_t amlMethodsIndexed{0};
    uint32_t amlMethodsEvaluated{0};
    uint32_t amlOpcodesExecuted{0};
    uint32_t amlStaEvaluatedOk{0};
    uint32_t amlCrsEvaluatedOk{0};
    uint32_t amlS5PackageVal{0};
    uint32_t amlExprSelfTestVal{0};
    uint32_t wdkExportCount{0};
    uint32_t apQueryCalls{0};
    uint32_t wdk776Calls{0};
};
static_assert(sizeof(MicaHalHotPath143Telemetry) == 136u, "MicaHalHotPath143Telemetry ABI size");

struct MicaM143WdkAuditReply {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t halDmaAdapterFlushOk{0};
    uint32_t halSwIntProfileOk{0};
    uint32_t halSetRtcOk{0};
    uint32_t wdkCallCount{0};
    uint32_t wdkExportCount{0};
    uint32_t reserved0{0};
    uint64_t dmaCounterObserved{0};
    uint64_t profileIntervalSet{0};
    uint64_t reserved1{0};
};
static_assert(sizeof(MicaM143WdkAuditReply) == 56u, "MicaM143WdkAuditReply ABI size");

} // namespace micant::abi
