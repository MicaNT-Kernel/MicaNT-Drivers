// ============================================================================
// MicaNT: Milestone 131 — UEFI Boot 100% Parity Closure ABI
//         (Authenticode PE/COFF X.509/PKCS#7 RSA-2048 + UEFI Secure Boot db/dbx,
//          TPM 2.0 CRB/TIS MMIO + TCG 2.0 Crypto-Agile Event Log Replay,
//          Windows NT hiberfil.sys PO_MEMORY_IMAGE S4 Hibernate/Resume,
//          UEFI GOP Multi-Mode Table & LoadedImage/DevicePath Handover)
// (include/micant/shared/abi/uefi_closure131.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across BOOTX64.EFI, ntoskrnl.exe, micadiag.sys, ntdll.dll,
// kernel32.dll, and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M131_UEFI_MAGIC            = 0x55453133u;           // 'UE13'
inline constexpr uint64_t MICA_UEFI_HANDOVER131_MAGIC     = 0x5545464931333130ULL; // "UEFI1310"
inline constexpr uint32_t MICA_IOCTL_DIAG_M131_UEFI_AUDIT = 0x002201D4u;

// Windows NT PO_MEMORY_IMAGE Canonical Signatures ('hibr' / 'wake' / 'rstr')
inline constexpr uint32_t MICA_HIBER_SIG_HIBR             = 0x72626968u; // 'hibr'
inline constexpr uint32_t MICA_HIBER_SIG_WAKE             = 0x656B6177u; // 'wake'
inline constexpr uint32_t MICA_HIBER_SIG_RSTR             = 0x72747372u; // 'rstr'

// TPM 2.0 Hardware Interface Types (TCG PC Client Platform TPM Profile 2.0)
inline constexpr uint32_t MICA_TPM2_IFACE_ABSENT          = 0u;
inline constexpr uint32_t MICA_TPM2_IFACE_FIFO_TIS        = 1u;
inline constexpr uint32_t MICA_TPM2_IFACE_CRB             = 2u;

// SSN 0x176 (NtUefiClosureControl131) Operation Codes
inline constexpr uint32_t MICA_UEFI131_OP_VERIFY_AUTHENTICODE = 1u; // Re-verify ntoskrnl.exe Authenticode + tamper/dbx self-tests
inline constexpr uint32_t MICA_UEFI131_OP_REPLAY_TCG2_LOG     = 2u; // Cryptographically replay TCG 2.0 event log PCRs 0..15
inline constexpr uint32_t MICA_UEFI131_OP_HIBER_ROUNDTRIP     = 3u; // Write C:\hiberfil.sys, verify CRC32/SHA-256, simulate S4 wake, clean up
inline constexpr uint32_t MICA_UEFI131_OP_QUERY_GOP_MODE      = 4u; // Query specific UEFI GOP mode index (param1)
inline constexpr uint32_t MICA_UEFI131_OP_TBS_PROBE           = 5u; // Submit TPM2_GetCapability via kernel TBS/CRB driver

inline constexpr uint32_t MICA_UEFI131_MAX_GOP_MODES      = 32u;
inline constexpr uint32_t MICA_UEFI131_MAX_TCG2_EVENTS    = 16u;

#pragma pack(push, 1)

struct MicaGopModeEntry {
    uint32_t modeIndex;
    uint32_t width;
    uint32_t height;
    uint32_t pixelsPerScanLine;
};
static_assert(sizeof(MicaGopModeEntry) == 16, "MicaGopModeEntry must be 16 bytes");

struct MicaTcg2EventSummary {
    uint32_t pcrIndex;
    uint32_t eventType;
    uint8_t  digest[32];
    char     description[24];
};
static_assert(sizeof(MicaTcg2EventSummary) == 64, "MicaTcg2EventSummary must be 64 bytes");

struct MicaUefiHandover131 {
    uint64_t magic;                             // MICA_UEFI_HANDOVER131_MAGIC
    uint32_t version;                           // 1
    uint32_t reserved0;

    // 1. PE/COFF Authenticode X.509/PKCS#7 RSA-2048 + UEFI Secure Boot db/dbx Enforcement
    uint32_t authenticodeDirPresent;
    uint32_t authenticodeCertSize;
    uint32_t authenticodeRsaBits;               // 2048
    uint32_t authenticodeHashMatched;
    uint32_t authenticodeRsaVerified;
    uint32_t authenticodeX509Valid;
    uint32_t authenticodeDbAllowed;
    uint32_t authenticodeDbxClean;
    uint32_t authenticodeTamperRejected;
    uint32_t authenticodeDbxRevokeRejected;
    uint32_t dbEntryCount;
    uint32_t dbxEntryCount;
    uint8_t  authenticodePeDigest[32];
    uint8_t  authenticodeCertSha256[32];
    char     authenticodeSignerSubject[48];

    // 2. TCG PC Client 2.0 Crypto-Agile Boot Event Log
    uint32_t tcg2ProtocolPresent;
    uint32_t tcg2EventCount;
    uint32_t tcg2PcrMask;
    uint32_t reservedTcg0;
    MicaTcg2EventSummary tcg2Events[MICA_UEFI131_MAX_TCG2_EVENTS];
    uint8_t  tcg2Pcr0Digest[32];
    uint8_t  tcg2Pcr2Digest[32];
    uint8_t  tcg2Pcr4Digest[32];
    uint8_t  tcg2Pcr7Digest[32];
    uint8_t  tcg2Pcr8Digest[32];

    // 3. UEFI GOP Multi-Mode Table & EFI_LOADED_IMAGE_PROTOCOL / DevicePath
    uint32_t gopTotalModes;
    uint32_t gopSelectedMode;
    uint32_t gopCapturedModes;
    uint32_t bootDevicePathNodeCount;
    MicaGopModeEntry gopModes[MICA_UEFI131_MAX_GOP_MODES];
    uint64_t loadedImageBase;
    uint64_t loadedImageSize;
    char     bootDevicePathText[64];
    char     bootFilePath[64];
};

struct MicaUefi131OpReq {
    uint32_t op;            // MICA_UEFI131_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaUefi131OpReq) == 40, "MicaUefi131OpReq must be 40 bytes");

struct MicaUefi131Telemetry {
    uint32_t magic;                             // MICA_M131_UEFI_MAGIC ('UE13')
    uint32_t handoverValid;                     // 8

    // Authenticode PE/COFF X.509/PKCS#7 RSA-2048 + db/dbx
    uint32_t authenticodeDirPresent;            // 12
    uint32_t authenticodeCertSize;              // 16
    uint32_t authenticodeRsaBits;               // 20
    uint32_t authenticodeHashMatched;           // 24
    uint32_t authenticodeRsaVerified;           // 28
    uint32_t authenticodeX509Valid;             // 32
    uint32_t authenticodeDbAllowed;             // 36
    uint32_t authenticodeDbxClean;              // 40
    uint32_t authenticodeTamperRejected;        // 44
    uint32_t authenticodeDbxRevokeRejected;     // 48
    uint32_t dbEntryCount;                      // 52
    uint32_t dbxEntryCount;                     // 56
    uint64_t authenticodeDigestPrefix;          // 64
    uint64_t authenticodeCertHashPrefix;        // 72
    char     authenticodeSignerSubject[48];     // 120

    // TPM 2.0 CRB/TIS Hardware Probe + TCG 2.0 Event Log Replay
    uint32_t tpm2MmioProbed;                    // 124
    uint32_t tpm2InterfaceType;                 // 128 (0=Absent, 1=TIS, 2=CRB)
    uint32_t tpm2RawDidVid;                     // 132
    uint32_t tcg2ProtocolPresent;               // 136
    uint32_t tcg2EventCount;                    // 140
    uint32_t tcg2PcrMask;                       // 144
    uint32_t tcg2ReplayVerified;                // 148 (all replayed PCRs match boot PCRs bit-for-bit!)
    uint32_t tcg2ReplayMatchCount;              // 152
    uint64_t tcg2Pcr8ReplayPrefix;              // 160
    uint32_t tbsContextsCreated;                // 164
    uint32_t tbsCommandsSubmitted;              // 168

    // Windows NT hiberfil.sys PO_MEMORY_IMAGE S4 Hibernate & Resume
    uint32_t hiberSupported;                    // 172
    uint32_t hiberWriteOk;                      // 176
    uint32_t hiberResumeVerifyOk;               // 180
    uint32_t hiberCleanedUp;                    // 184
    uint32_t hiberImageBytes;                   // 188
    uint32_t hiberHeaderCrc32;                  // 192
    uint32_t hiberLastSig;                      // 196 ('rstr' after clean cycle)
    uint32_t hiberRangeCount;                   // 200
    uint32_t hiberRoundtripsTotal;              // 204
    uint32_t hiberContextMatchMask;             // 208 (bitmask of CR0/CR3/CR4/EFER/PAT/LSTAR/KPP verified!)

    // UEFI GOP Multi-Mode Table & LoadedImage/DevicePath
    uint32_t gopTotalModes;                     // 212
    uint32_t gopSelectedMode;                   // 216
    uint32_t gopCapturedModes;                  // 220
    uint32_t bootDevicePathNodeCount;           // 224
    uint64_t loadedImageBase;                   // 232
    uint64_t loadedImageSize;                   // 240
    char     bootDevicePathText[64];            // 304
    char     bootFilePath[48];                  // 352

    // WDK 680 + AP Concurrency Telemetry
    uint32_t wdk680Calls;                       // 356
    uint32_t apUefi131Calls;                    // 360
    uint32_t authVerifyCallsTotal;              // 364
    uint32_t entropyBytesProvided;              // 368
    uint64_t reservedTail[2];                   // 384
};
static_assert(sizeof(MicaUefi131Telemetry) == 384, "MicaUefi131Telemetry must be 384 bytes");

struct MicaM131WdkAuditReply {
    uint32_t magic;                             // MICA_M131_UEFI_MAGIC ('UE13')
    uint32_t statusCode;                        // 0 = all 8 WDK exports verified
    uint32_t ciValidateOk;                      // CiValidateFileObject + CiCheckSignedFile
    uint32_t tbsSubmitOk;                       // TbsiContextCreate + TbsipSubmitCommand
    uint32_t poHiberOk;                         // PoSetHiberRange + PoStartNextPowerIrp
    uint32_t halDisplayOk;                      // HalQueryDisplayParameters
    uint32_t bootEntropyOk;                     // ExQueryBootEntropyInformation
    uint32_t displayWidth;
    uint32_t displayHeight;
    uint32_t displayModes;
    uint32_t hiberRangesRegistered;
    uint32_t wdkCallCount;                      // >= 8
    uint32_t wdkExportCount;                    // 680
    uint32_t reserved[3];
};
static_assert(sizeof(MicaM131WdkAuditReply) == 64, "MicaM131WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
