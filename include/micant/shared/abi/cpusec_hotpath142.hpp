// ============================================================================
// MicaNT: Milestone 142 — Pillar 3 (CPU Security & VBS/HVCI)
//         True 100% Live Hot-Path Shared ABI
// (include/micant/shared/abi/cpusec_hotpath142.hpp)
//
// Description:
//   Canonical Ring-0 <-> Ring-3 <-> WDK Driver shared ABI for Milestone 142:
//     - Live VTL0 -> VTL1 Secure Kernel Crypto Service executing authentic
//       FIPS 180-4 SHA-256 over a hardware NPT-sealed VTL1 root key inside
//       real AMD-V VMRUN (VTL0 access to key traps with VMEXIT 0x400 #NPF!)
//     - Live Ring-0 Kernel CFG enforced inside sys_loader::dispatchIrpToDevice
//       on EVERY live .sys driver IRP dispatch
//     - Live CR4.PKS Hardware-Sealed Kernel CFG Target Table (IA32_PKRS WD5=1,
//       tamper write traps with hardware #PF Err=0x23 PK|W|P, U=0!)
//     - Live IA32_SPEC_CTRL / IBPB Cross-PID Context-Switch Telemetry
//     - +8 Unique Security WDK Exports (760 -> 768) + micadiag.sys Audit IOCTL
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_M142_CPUSECHP_MAGIC            = 0x3234314Du; // 'M142'
inline constexpr uint32_t MICA_M142_CPUSECHP_VERSION          = 1u;
inline constexpr uint32_t MICA_IOCTL_DIAG_M142_CPUSECHP_AUDIT = 0x00220200u;

inline constexpr uint32_t MICA_VTL1_OP_SHA256_SIGN            = 1u;
inline constexpr uint32_t MICA_VTL1_OP_SHA256_VERIFY          = 2u;
inline constexpr uint32_t MICA_VTL1_OP_KEY_NPF_PROOF          = 3u;

struct MicaVtl1Service142Req {
    uint32_t op{0};
    uint32_t messageLen{0};
    uint8_t  message[64]{};
    uint8_t  digest[32]{};
    uint64_t vmexitCode{0};
    uint64_t vmexitInfo1{0};
    uint32_t verifiedOk{0};
    uint32_t status{0};
};
static_assert(sizeof(MicaVtl1Service142Req) == 128u, "MicaVtl1Service142Req ABI size");

struct MicaCpuSecProbe142Resp {
    uint32_t forgedIrpCfgStatus{0};   // Expected STATUS_CONTROL_FLOW_VIOLATION (0xC0000409)
    uint32_t pksCfgTamperFaulted{0};  // Expected 1
    uint32_t pksCfgTamperErrCode{0};  // Expected 0x23 (PK|W|P, U=0)
    uint32_t pksCfgIntact{0};         // Expected 1
};
static_assert(sizeof(MicaCpuSecProbe142Resp) == 16u, "MicaCpuSecProbe142Resp ABI size");

struct MicaCpuSecHotPath142Telemetry {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t vtl1EnclaveReady{0};
    uint32_t pksCfgTableSealed{0};
    uint32_t pksTamperFaultErr{0};
    uint32_t liveDriverCfgTargetCount{0};
    uint32_t specCtrlMsrPresent{0};
    uint32_t wdkExportCount{0};
    uint64_t vtl1ServiceCallsTotal{0};
    uint64_t vtl1KeyNpfTrapsTotal{0};
    uint64_t liveDriverCfgChecks{0};
    uint64_t liveDriverCfgBlocked{0};
    uint64_t pksUnsealWriteResealOps{0};
    uint64_t crossPidContextSwitches{0};
    uint64_t ibpbBarriersTotal{0};
    uint64_t kptiEntriesTotal{0};
    uint64_t pksCurrentPkrs{0};
    uint32_t apQueryCalls{0};
    uint32_t wdk768Calls{0};
};
static_assert(sizeof(MicaCpuSecHotPath142Telemetry) == 112u, "MicaCpuSecHotPath142Telemetry ABI size");

struct MicaM142WdkAuditReply {
    uint32_t magic{0};
    uint32_t version{0};
    uint32_t seValidateImageOk{0};
    uint32_t psProtectedProcOk{0};
    uint32_t mmModAndTokenNoChildOk{0};
    uint32_t seSigningAndFlushOk{0};
    uint32_t wdkCallCount{0};
    uint32_t wdkExportCount{0};
    uint64_t liveDriverCfgChecks{0};
    uint64_t vtl1ServiceCalls{0};
    uint64_t reserved{0};
};
static_assert(sizeof(MicaM142WdkAuditReply) == 56u, "MicaM142WdkAuditReply ABI size");

} // namespace micant::abi
