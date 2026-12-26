// ============================================================================
// MicaNT: Milestone 133 — CPU Security 100% Parity Closure ABI
//         (Live 4-Core Supervisor Protection Keys CR4.PKS + IA32_PKRS #PF.PK=1,
//          Live 4-Core AMD-V SVM VMRUN + 3 Live Hardware NPT #NPF (VMEXIT 0x400)
//          HVCI Violation Traps [Read VTL1 Secret / Exec NX / Write RO],
//          Complete Intel VT-x VMX Engine, Per-Process PCID/INVPCID ASID Pool,
//          Intel CET Shadow Stack Engine, Live Ring-0 Kernel CFG Guard,
//          LA57/VGIF Silicon Probes & 696-Export Unique WDK!)
// (include/micant/shared/abi/cpusec_closure133.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M133_CPUSEC_MAGIC            = 0x43533333u; // 'CS33'
inline constexpr uint32_t MICA_IOCTL_DIAG_M133_CPUSEC_AUDIT = 0x002201DCu;
inline constexpr uint64_t MICA_SVM_VMEXIT_NPF               = 0x0000000000000400ULL;

// SSN 0x17A (NtCpuSecClosureControl133) Operation Codes
inline constexpr uint32_t MICA_CPUSEC133_OP_PROBE_PKS_TRAPS     = 1u; // Live Ring-0 PKS WD5 & AD5 #PF.PK=1 proof!
inline constexpr uint32_t MICA_CPUSEC133_OP_RUN_SVM_CURRENT_CPU = 2u; // Execute live AMD-V VMRUN on THIS physical core!
inline constexpr uint32_t MICA_CPUSEC133_OP_RUN_NPT_HVCI_TRAPS  = 3u; // Run all 3 live NPT #NPF (0x400) HVCI traps!
inline constexpr uint32_t MICA_CPUSEC133_OP_TEST_KERNEL_CFG     = 4u; // Verify valid & rogue Ring-0 CFG indirect targets!
inline constexpr uint32_t MICA_CPUSEC133_OP_ALLOC_PCID          = 5u; // Allocate/query 12-bit PCID ASID for caller PID!

#pragma pack(push, 1)

struct MicaCpuSec133OpReq {
    uint32_t op;            // MICA_CPUSEC133_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaCpuSec133OpReq) == 40, "MicaCpuSec133OpReq must be 40 bytes");

struct MicaCpuSec133Telemetry {
    uint32_t magic;                     // 4: MICA_M133_CPUSEC_MAGIC ('CS33')

    // 1. Live 4-Core Hardware Supervisor Protection Keys (CR4.PKS + IA32_PKRS MSR 0x6E1)
    uint32_t pksSupported;              // 8
    uint32_t pksCoresMask;              // 12 (0x0000000F across all 4/4 cores!)
    uint32_t pksSupervisorKey;          // 16 (5)
    uint32_t pksProbePassed;            // 20 (Write WD5 #PF=0x23 & Read AD5 #PF=0x21 + data intact!)
    uint32_t pksWriteFaultErr;          // 24 (0x23 = PK|W|P, U=0!)
    uint32_t pksReadFaultErr;           // 28 (0x21 = PK|P, U=0!)
    uint32_t pksDataIntact;             // 32
    uint32_t pksProbeRuns;              // 36
    uint64_t pksTaggedPte;              // 44 (Raw supervisor leaf PTE with PTE[62:59]=5!)
    uint64_t pksSecretVa;               // 52

    // 2. Live 4-Core AMD-V SVM Hypervisor & 3 Live Hardware NPT #NPF (VMEXIT 0x400) HVCI Violation Traps!
    uint32_t svmLiveCoresMask;          // 56 (bitmask of physical cores that executed live VMRUN -> 0xF!)
    uint32_t svmPerCoreRunsTotal;       // 60
    uint32_t npfAll3TrapsPassed;        // 64
    uint32_t npfTrapRunsTotal;          // 68
    uint64_t npfSecretExitCode;         // 76 (0x400 VMEXIT_NPF)
    uint64_t npfSecretExitInfo1;        // 84 (P=0 Not-Present!)
    uint64_t npfSecretExitInfo2;        // 92 (phys(VTL1 secret))
    uint64_t npfNxExecExitCode;         // 100 (0x400 VMEXIT_NPF)
    uint64_t npfNxExecExitInfo1;        // 108 (P=1 | I=1 Instruction Fetch NX violation!)
    uint64_t npfNxExecExitInfo2;        // 116 (phys(NX probe page))
    uint64_t npfRoWriteExitCode;        // 124 (0x400 VMEXIT_NPF)
    uint64_t npfRoWriteExitInfo1;       // 132 (P=1 | W=1 Read-Only write violation!)
    uint64_t npfRoWriteExitInfo2;       // 140 (phys(RO code mirror))
    uint32_t npfRoMirrorIntact;         // 144 (0 bytes corrupted!)
    uint32_t svmVgifSupported;          // 148 (CPUID 0x8000000A EDX[16] VGIF!)

    // 3. Complete Intel VT-x VMX, Per-Process PCID/INVPCID ASID, Intel CET Shadow Stack, LA57 & Kernel CFG Guard!
    uint32_t vmxEngineReady;            // 152 (VMXON/VMCS 4 KiB regions & 4-level EPT ready!)
    uint32_t vmxHardwareActive;         // 156 (1 on physical Intel VT-x silicon, 0 on QEMU AMD-V)
    uint64_t vmxOnRegionPhys;           // 164
    uint64_t vmxVmcsRegionPhys;         // 172
    uint32_t pcidManagerActive;         // 176
    uint32_t pcidHwEnabled;             // 180 (CR4.PCIDE active on physical Intel/AMD silicon)
    uint32_t pcidAllocatedCount;        // 184
    uint32_t callerPcid;                // 188 (Assigned 12-bit ASID 1..4095 for caller PID!)
    uint32_t cetEngineReady;            // 192 (4-core 4 KiB supervisor shadow stacks initialized!)
    uint32_t cetHardwareActive;         // 196 (CR4.CET + IA32_S_CET on CET silicon)
    uint64_t cetPl0SspBase;             // 204
    uint32_t la57Supported;             // 208 (CPUID 7.0 ECX[16] 5-level paging capability!)
    uint32_t cfgGuardActive;            // 212
    uint32_t cfgRegisteredTargets;      // 216
    uint32_t cfgValidCallsTotal;        // 220
    uint32_t cfgBlockedCallsTotal;      // 224

    // 4. WDK 696 + AP Concurrency Telemetry
    uint32_t wdk696Calls;               // 228
    uint32_t apCpuSec133Calls;          // 232
    uint64_t reservedTail[11];          // 320
};
static_assert(sizeof(MicaCpuSec133Telemetry) == 320, "MicaCpuSec133Telemetry must be 320 bytes");

struct MicaM133WdkAuditReply {
    uint32_t magic;                     // MICA_M133_CPUSEC_MAGIC ('CS33')
    uint32_t statusCode;                // 0 = all 8 WDK exports verified
    uint32_t pksKeyOk;                  // KeSetSupervisorProtectionKey + KeQuerySupervisorProtectionKey
    uint32_t hvciEnforceOk;             // HvlEnforceHvciCodeIntegrity
    uint32_t vtl1EnclaveOk;             // HvlQueryVtl1EnclaveStatus
    uint32_t kernelCfgOk;               // KeVerifyKernelCfgTarget
    uint32_t pcidAllocOk;               // KeAllocateProcessPcid
    uint32_t cetStatusOk;               // KeQueryCetShadowStackStatus
    uint32_t vmxCapsOk;                 // HvlQueryVmxEptCapabilities
    uint32_t pksCoresMask;
    uint32_t svmCoresMask;
    uint32_t npfTrapsOk;
    uint32_t allocatedPcid;
    uint32_t wdkCallCount;              // >= 8
    uint32_t wdkExportCount;            // 696
    uint32_t reserved;
};
static_assert(sizeof(MicaM133WdkAuditReply) == 64, "MicaM133WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
