// ============================================================================
// MicaNT: Canonical 100% Clean-Room Deep CPU Security, Minimal-Trampoline
//         KVA Shadow (.kvacode/.kvadata), Hardware PKU PTE Isolation,
//         Live AMD-V SVM / Intel VT-x VBS/HVCI & Speculation Policy ABI
// (include/micant/shared/abi/cpusec_hardening130.hpp)
//
// Milestone 130:
//   - True Minimal-Trampoline KVA Shadow / KPTI: .kvacode + .kvadata only;
//     entire ntoskrnl.exe .text/.rdata/MZ header strictly P=0 in userCr3!
//   - Live Hardware PKU (CR4.PKE + PTE[62:59] + WRPKRU -> real #PF PK=1!)
//   - Live Hardware Virtualization: AMD-V SVM (EFER.SVME + VMCB + 4-Level NPT
//     HVCI W^X + live VMRUN -> VMMCALL -> VMEXIT 0x81) & Intel VT-x/EPT engine
//   - Speculation Control Policy (IBRS/STIBP/SSBD/IBPB/VERW/RSB/PCID/INVPCID/CET)
//   - +8 authentic Security/VBS/HVCI WDK exports (664 -> 672 unique WDK!)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M130_CPUSEC_MAGIC = 0x30335343u; // 'CS30'
inline constexpr uint32_t MICA_IOCTL_DIAG_M130_CPUSEC_WDK_AUDIT = 0x002201D0u;

// NtCpuSecControl130 (SSN 0x174) Operations
inline constexpr uint32_t MICA_CPUSEC130_OP_SET_PKEY             = 1u;
inline constexpr uint32_t MICA_CPUSEC130_OP_QUERY_PKEY           = 2u;
inline constexpr uint32_t MICA_CPUSEC130_OP_SET_SPEC_POLICY      = 3u;
inline constexpr uint32_t MICA_CPUSEC130_OP_QUERY_SPEC_POLICY    = 4u;
inline constexpr uint32_t MICA_CPUSEC130_OP_INVOKE_VBS_HYPERCALL = 5u;

// Per-Process Speculation Control Policy Bitmask (Windows NT ProcessSpeculationControlPolicy)
inline constexpr uint32_t MICA_SPEC_POLICY_SSBD_ENABLED       = (1u << 0);
inline constexpr uint32_t MICA_SPEC_POLICY_IBRS_ENABLED       = (1u << 1);
inline constexpr uint32_t MICA_SPEC_POLICY_STIBP_ENABLED      = (1u << 2);
inline constexpr uint32_t MICA_SPEC_POLICY_KVA_SHADOW_STRICT  = (1u << 3);
inline constexpr uint32_t MICA_SPEC_POLICY_VERW_MD_CLEAR      = (1u << 4);
inline constexpr uint32_t MICA_SPEC_POLICY_CET_STRICT         = (1u << 5);

// Hypervisor / VBS Feature Flags (returned by HvlGetHypervisorFeatures)
inline constexpr uint32_t MICA_HVL_FEAT_AMD_SVM         = (1u << 0);
inline constexpr uint32_t MICA_HVL_FEAT_AMD_NPT         = (1u << 1);
inline constexpr uint32_t MICA_HVL_FEAT_LIVE_VMRUN      = (1u << 2);
inline constexpr uint32_t MICA_HVL_FEAT_INTEL_VMX       = (1u << 3);
inline constexpr uint32_t MICA_HVL_FEAT_INTEL_EPT       = (1u << 4);
inline constexpr uint32_t MICA_HVL_FEAT_VTL1_HVCI_WX    = (1u << 5);
inline constexpr uint32_t MICA_HVL_FEAT_MINIMAL_KPTI    = (1u << 6);
inline constexpr uint32_t MICA_HVL_FEAT_HARDWARE_PKU    = (1u << 7);

// Live AMD-V VMMCALL Guest Attestation Constants
inline constexpr uint64_t MICA_SVM_VBS_MAGIC_RAX        = 0x4D49434156425331ULL; // 'MICAVBS1'
inline constexpr uint64_t MICA_SVM_VMEXIT_VMMCALL       = 0x0000000000000081ULL;

struct MicaCpuSec130OpReq {
    uint32_t op{0};
    uint32_t param1{0};      // pkey (0..15) or spec policy mask or hypercall ID
    uint32_t param2{0};      // pageCount or output flags
    uint32_t status{0};      // NTSTATUS output
    uint64_t targetVa{0};    // Ring-3 VA for SET_PKEY / QUERY_PKEY
    uint64_t outVal64{0};    // Raw PTE or guest RAX / hypercall result
    uint64_t outAux64{0};    // SVM exitCode or policy readback
};
static_assert(sizeof(MicaCpuSec130OpReq) == 40, "MicaCpuSec130OpReq must be 40 bytes");

struct MicaCpuSec130Telemetry {
    uint32_t magic{0};

    // 1. True Minimal-Trampoline .kvacode / .kvadata KVA Shadow (KPTI)
    uint32_t kvaMinimalShadowActive{0};
    uint32_t kvaCodePages{0};
    uint32_t kvaDataPages{0};
    uint32_t kernelTotalImagePages{0};
    uint32_t userMappedKernelPages{0};
    uint32_t userUnmappedKernelPages{0};
    uint32_t staticShadowPtsUsed{0};
    uint32_t probeTextUnmappedInUser{0};
    uint32_t probeMzUnmappedInUser{0};
    uint32_t probeRdataUnmappedInUser{0};
    uint32_t probeKvaCodeMappedInUser{0};
    uint64_t kvaCodeVa{0};
    uint64_t kvaDataVa{0};
    uint64_t probeTextVa{0};
    uint64_t probeMzHeaderVa{0};
    uint64_t probeRdataVa{0};
    uint64_t kptiEntriesTotal{0};
    uint64_t kptiExitsTotal{0};
    uint64_t rsbStuffsTotal{0};
    uint64_t verwTotalExecutions{0};

    // 2. Live Hardware Memory Protection Keys (PKU CR4.PKE + PTE[62:59])
    uint32_t pkeCoresMask{0};
    uint32_t pkuPteUpdatesTotal{0};

    // 3. Live Hardware Virtualization: AMD-V SVM + NPT HVCI & Intel VT-x/EPT Engine
    uint32_t svmSupported{0};
    uint32_t svmEnabled{0};
    uint32_t svmNptSupported{0};
    uint32_t svmNptActive{0};
    uint32_t svmRevision{0};
    uint32_t svmNasid{0};
    uint32_t svmLiveVmrunPassed{0};
    uint32_t svmVmrunCount{0};
    uint64_t svmLastExitCode{0};
    uint64_t svmLastGuestRax{0};
    uint64_t svmGuestRipBefore{0};
    uint64_t svmGuestRipAfter{0};
    uint64_t svmVmcbPhys{0};
    uint64_t svmHsavePhys{0};
    uint64_t svmNptCr3Phys{0};

    uint32_t vmxSupported{0};
    uint32_t eptBuilderReady{0};
    uint64_t vmxFeatureControlMsr{0};
    uint64_t vmxBasicMsr{0};
    uint64_t vmxEptVpidCapMsr{0};
    uint64_t eptTablePhys{0};

    // 4. VTL1 HVCI (Hypervisor-Protected Code Integrity) & W^X Invariants
    uint32_t hvciActive{0};
    uint32_t hvciNptWxVerified{0};
    uint32_t hvciRwxKernelPages{0};
    uint32_t hvciRwxDriverPages{0};
    uint32_t hvciProtectedSections{0};
    uint32_t hvlFeatureMask{0};

    // 5. Speculation Control, PCID/INVPCID, CET & 672-WDK Concurrency Counters
    uint32_t pcideCoresMask{0};
    uint32_t invpcidSupported{0};
    uint32_t specCtrlCoresMask{0};
    uint32_t mdClearSupported{0};
    uint32_t cetCoresMask{0};
    uint32_t callerSpecPolicyFlags{0};
    uint32_t specPolicyUpdatesTotal{0};
    uint32_t tlbFullFlushesTotal{0};
    uint64_t ibpbBarriersTotal{0};
    uint32_t wdk672Calls{0};
    uint32_t apCpuSec130Calls{0};
};
static_assert(sizeof(MicaCpuSec130Telemetry) == 328, "MicaCpuSec130Telemetry must be 328 bytes");

struct MicaM130WdkAuditReply {
    uint32_t magic{0};
    uint32_t statusCode{0};
    uint32_t specCtrlInfoOk{0};
    uint32_t flushTbOk{0};
    uint32_t protectDriverSecOk{0};
    uint32_t codeIntegrityOk{0};
    uint32_t hvlConnectionOk{0};
    uint32_t hvlFeaturesMask{0};
    uint32_t hvlHypercallOk{0};
    uint32_t mitigationsMask{0};
    uint64_t hvlHypercallResult{0};
    uint32_t wdkCallCount{0};
    uint32_t wdkExportCount{0};
    uint64_t reserved0{0};
};
static_assert(sizeof(MicaM130WdkAuditReply) == 64, "MicaM130WdkAuditReply must be 64 bytes");

} // namespace micant::abi
