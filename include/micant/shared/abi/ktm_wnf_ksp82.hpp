#pragma once
/**
 * @file ktm_wnf_ksp82.hpp
 * @brief Clean-Room Windows NT x64 Kernel Transaction Manager (Tm / KTM),
 *        Windows Notification Facility (WNF), Ring-0 CNG Key Storage Provider (KSP),
 *        Sovereign ktmw32.dll (43rd Known DLL) & ncrypt.dll (44th Known DLL),
 *        and 288-Export Unique WDK ABI (Milestone 82).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, ktmw32.dll, ncrypt.dll,
 * and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_KTM_WNF_KSP82_MAGIC            = 0x4B573832u; // 'KW82'
inline constexpr uint32_t MICA_IOCTL_DIAG_KTMWNF82_WDK_AUDIT  = 0x00220110u;

// Disjoint per-PID Ring-0 Handle Tags (0x78 & 0x7A — unused by all prior tags 0x64..0x76)
inline constexpr uint64_t MICA_KTM_TX_HANDLE_TAG              = 0x78000000ULL;
inline constexpr uint64_t MICA_NCRYPT_HANDLE_TAG              = 0x7A000000ULL;

// Transaction outcomes (authentic NT TRANSACTION_OUTCOME)
inline constexpr uint32_t MICA_TX_OUTCOME_UNDETERMINED        = 1u;
inline constexpr uint32_t MICA_TX_OUTCOME_COMMITTED           = 2u;
inline constexpr uint32_t MICA_TX_OUTCOME_ABORTED             = 3u;

// WNF State Name Lifetimes
inline constexpr uint32_t MICA_WNF_SCOPE_SYSTEM               = 0u;
inline constexpr uint32_t MICA_WNF_SCOPE_SESSION              = 1u;
inline constexpr uint32_t MICA_WNF_SCOPE_PROCESS_TEMP         = 2u;

// Well-known pre-seeded MicaNT boot WNF state name
inline constexpr uint64_t MICA_WNF_BOOT_STATUS_STATE          = 0x41C6013DA3BC0875ULL;

// Ring-0 NtKtmWnfKspOpMica (SSN 0x114) operation codes
// KTM (Kernel Transaction Manager)
inline constexpr uint32_t MICA_K82_OP_TX_CREATE               = 1u;
inline constexpr uint32_t MICA_K82_OP_TX_OPEN                 = 2u;
inline constexpr uint32_t MICA_K82_OP_TX_COMMIT               = 3u;
inline constexpr uint32_t MICA_K82_OP_TX_ROLLBACK             = 4u;
inline constexpr uint32_t MICA_K82_OP_TX_QUERY                = 5u;
inline constexpr uint32_t MICA_K82_OP_TX_SET_INFO             = 6u;
inline constexpr uint32_t MICA_K82_OP_TX_STAGE_REG            = 7u;
inline constexpr uint32_t MICA_K82_OP_TX_CLOSE                = 8u;
inline constexpr uint32_t MICA_K82_OP_TX_OBJ_CREATE           = 9u;

// WNF (Windows Notification Facility)
inline constexpr uint32_t MICA_K82_OP_WNF_CREATE              = 10u;
inline constexpr uint32_t MICA_K82_OP_WNF_UPDATE              = 11u;
inline constexpr uint32_t MICA_K82_OP_WNF_QUERY               = 12u;
inline constexpr uint32_t MICA_K82_OP_WNF_DELETE_DATA         = 13u;
inline constexpr uint32_t MICA_K82_OP_WNF_DELETE_NAME         = 14u;

// CNG Key Storage Provider (KSP / ncrypt.dll)
inline constexpr uint32_t MICA_K82_OP_KSP_OPEN_PROV           = 15u;
inline constexpr uint32_t MICA_K82_OP_KSP_CREATE_KEY          = 16u;
inline constexpr uint32_t MICA_K82_OP_KSP_OPEN_KEY            = 17u;
inline constexpr uint32_t MICA_K82_OP_KSP_FINALIZE_KEY        = 18u;
inline constexpr uint32_t MICA_K82_OP_KSP_DELETE_KEY          = 19u;
inline constexpr uint32_t MICA_K82_OP_KSP_FREE_OBJ            = 20u;
inline constexpr uint32_t MICA_K82_OP_KSP_SET_PROP            = 21u;
inline constexpr uint32_t MICA_K82_OP_KSP_GET_PROP            = 22u;
inline constexpr uint32_t MICA_K82_OP_KSP_ENCRYPT             = 23u;
inline constexpr uint32_t MICA_K82_OP_KSP_DECRYPT             = 24u;
inline constexpr uint32_t MICA_K82_OP_KSP_SIGN_HASH           = 25u;
inline constexpr uint32_t MICA_K82_OP_KSP_VERIFY_SIG          = 26u;
inline constexpr uint32_t MICA_K82_OP_KSP_ENUM_KEY            = 27u;

#pragma pack(push, 1)

struct MicaKtmTxInfo {
    uint8_t  uowGuid[16];
    uint32_t outcome;            // 1=Undetermined, 2=Committed, 3=Aborted
    uint32_t isolationLevel;
    uint32_t isolationFlags;
    uint32_t timeoutMs;
    uint32_t stagedRegOps;
    uint32_t handleCount;
    char     description[24];
};
static_assert(sizeof(MicaKtmTxInfo) == 64, "MicaKtmTxInfo must be 64 bytes");

struct MicaKtmWnfKspOpReq {
    uint32_t op;
    uint32_t status;
    uint64_t handle;
    uint64_t val64;              // WNF stateName, key handle, or extra 64-bit arg
    uint64_t inBufVa;
    uint64_t outBufVa;
    uint32_t inBufBytes;
    uint32_t outBufBytes;
    uint32_t outLen;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
    uint32_t flags;
    uint8_t  guid[16];
    char     name[64];           // Key name / value name / tx description
    char     subKey[64];         // Alg ID / property name / HKLM subkey path
    uint32_t reserved[10];
};
static_assert(sizeof(MicaKtmWnfKspOpReq) == 256, "MicaKtmWnfKspOpReq must be 256 bytes");

struct MicaKtmWnfKsp82Telemetry {
    uint32_t magic;                      // MICA_KTM_WNF_KSP82_MAGIC ('KW82')
    uint32_t txCreated;
    uint32_t txActive;
    uint32_t txCommitted;
    uint32_t txRolledBack;
    uint32_t txAutoRolledBack;
    uint32_t txRegCommitted;
    uint32_t wnfStatesCreated;
    uint32_t wnfStatesActive;
    uint32_t wnfUpdatesTotal;
    uint32_t wnfQueriesTotal;
    uint32_t kspHandlesOpened;
    uint32_t kspHandlesActive;
    uint32_t kspHandlesAutoReclaimed;
    uint32_t kspKeysPersisted;
    uint32_t kspEncryptOps;
    uint32_t kspDecryptOps;
    uint32_t kspSignOps;
    uint32_t kspVerifyOps;
    uint32_t apKtmWnfKspCalls;
    uint32_t wdkKtmWnfKspCalls;
    uint32_t wdkExportCount;             // 288
    uint32_t knownDllCount;              // 44
    uint32_t apiSetContractCount;        // 58
};
static_assert(sizeof(MicaKtmWnfKsp82Telemetry) == 96, "MicaKtmWnfKsp82Telemetry must be 96 bytes");

struct MicaKtmWnfKsp82WdkAuditReply {
    uint32_t magic;                      // MICA_KTM_WNF_KSP82_MAGIC ('KW82')
    uint32_t wdkTotalExports;            // 288
    uint32_t fsRtlWildMatchOk;
    uint32_t fsRtlWildDetectOk;
    uint32_t fsRtlAreNamesEqOk;
    uint32_t zwTxCommitOk;
    uint32_t zwTxRollbackOk;
    uint32_t rtlFirstRunClearIdx;
    uint32_t rtlFirstRunClearLen;
    uint32_t rtlLongestRunClearIdx;
    uint32_t rtlLongestRunClearLen;
    uint32_t reserved[5];
};
static_assert(sizeof(MicaKtmWnfKsp82WdkAuditReply) == 64, "MicaKtmWnfKsp82WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
