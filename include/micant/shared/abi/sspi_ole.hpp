#pragma once
/**
 * @file sspi_ole.hpp
 * @brief Clean-Room Windows NT x64 Security Support Provider Interface (SSPI /
 *        secur32.dll), OLE Automation (oleaut32.dll) & 216-Export WDK ABI
 *        (Milestone 73).
 *
 * 100% self-contained (<cstdint> & <cstddef> only) for zero-drift sharing across
 * Ring-0 ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll, secur32.dll,
 * oleaut32.dll, and standalone MicaNT-Drivers (-ffreestanding -Wall -Wextra
 * -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_SSPI_OLE73_MAGIC                = 0x534F3733u; // 'SO73'
inline constexpr uint32_t MICA_IOCTL_DIAG_SSPIOLE73_WDK_AUDIT  = 0x002200ECu;

// Disjoint 8-bit Handle Tag for Ring-0 SSPI Credential & Security Context Handles
inline constexpr uint64_t MICA_SSPI_HANDLE_TAG                 = 0x5C000000ULL;
inline constexpr uint64_t MICA_SSPI_SUBTAG_CRED                = 0x00100000ULL;
inline constexpr uint64_t MICA_SSPI_SUBTAG_CTX                 = 0x00200000ULL;

// SSN 0x103 (NtSspiOpMica) Operation Codes
inline constexpr uint32_t MICA_SSPI_OP_ENUM_PACKAGES           = 1u;
inline constexpr uint32_t MICA_SSPI_OP_ACQUIRE_CRED            = 2u;
inline constexpr uint32_t MICA_SSPI_OP_FREE_CRED               = 3u;
inline constexpr uint32_t MICA_SSPI_OP_INIT_CTX                = 4u;
inline constexpr uint32_t MICA_SSPI_OP_ACCEPT_CTX              = 5u;
inline constexpr uint32_t MICA_SSPI_OP_DELETE_CTX              = 6u;
inline constexpr uint32_t MICA_SSPI_OP_QUERY_CTX               = 7u;
inline constexpr uint32_t MICA_SSPI_OP_MAKE_SIG                = 8u;
inline constexpr uint32_t MICA_SSPI_OP_VERIFY_SIG              = 9u;
inline constexpr uint32_t MICA_SSPI_OP_ENCRYPT_MSG             = 10u;
inline constexpr uint32_t MICA_SSPI_OP_DECRYPT_MSG             = 11u;

// Authentic Win64 SSPI Status Codes (SECURITY_STATUS)
inline constexpr uint32_t MICA_SEC_E_OK                        = 0x00000000u;
inline constexpr uint32_t MICA_SEC_I_CONTINUE_NEEDED           = 0x00090312u;
inline constexpr uint32_t MICA_SEC_E_INVALID_HANDLE            = 0x80090301u;
inline constexpr uint32_t MICA_SEC_E_SECPKG_NOT_FOUND          = 0x80090305u;
inline constexpr uint32_t MICA_SEC_E_INVALID_TOKEN             = 0x80090308u;
inline constexpr uint32_t MICA_SEC_E_MESSAGE_ALTERED           = 0x8009030Fu;
inline constexpr uint32_t MICA_SEC_E_OUT_OF_SEQUENCE           = 0x80090310u;
inline constexpr uint32_t MICA_SEC_E_BUFFER_TOO_SMALL          = 0x80090321u;

// SSPI Package IDs
inline constexpr uint32_t MICA_SSPI_PKG_NEGOTIATE              = 1u;
inline constexpr uint32_t MICA_SSPI_PKG_NTLM                   = 2u;
inline constexpr uint32_t MICA_SSPI_PKG_SCHANNEL               = 3u;

// SSPI QueryContextAttributes IDs
inline constexpr uint32_t MICA_SECPKG_ATTR_SIZES               = 0u;
inline constexpr uint32_t MICA_SECPKG_ATTR_NAMES               = 1u;
inline constexpr uint32_t MICA_SECPKG_ATTR_STREAM_SIZES        = 4u;
inline constexpr uint32_t MICA_SECPKG_ATTR_SESSION_KEY         = 9u;

// Authentic WDK ANSI_STRING Layout (16 bytes, 216-Export WDK)
struct MicaDdkAnsiString {
    uint16_t length;
    uint16_t maximumLength;
    uint32_t reserved;
    char*    buffer;
};

// Ring-0 SSPI Package Descriptor (128 bytes)
struct MicaSspiPkgDesc {
    uint32_t capabilities;
    uint16_t version;
    uint16_t rpcId;
    uint32_t maxToken;
    uint32_t pkgId;
    char     name[48];
    char     comment[64];
};

// Unified SMAP-Hardened SSN 0x103 (NtSspiOpMica) Request Packet (320 bytes)
struct MicaSspiOpReq {
    uint32_t op;                 // MICA_SSPI_OP_*
    uint32_t param0;             // credUse / contextReq / attrId / qop
    uint32_t param1;             // seqNo / pkgId
    uint32_t outSecStatus;       // MICA_SEC_E_* / MICA_SEC_I_*
    uint32_t outContextAttr;     // ISC_RET_* / ASC_RET_*
    uint32_t outCount;           // package count / bytes written
    uint64_t credHandle;         // input/output Cred handle
    uint64_t ctxHandle;          // input/output Context handle
    uint64_t inBufVa;            // input token / plaintext / ciphertext
    uint32_t inBufBytes;
    uint32_t auxBufBytes;        // trailer / sig / header capacity
    uint64_t auxBufVa;           // signature / header+trailer buffer
    uint64_t outBufVa;           // output token / ciphertext / query struct
    uint32_t outBufBytes;        // in: capacity, out: written
    uint32_t outAuxBytes;        // out: trailer/sig bytes written
    char     packageName[48];
    char     principalName[64];
    char     targetName[64];
    uint32_t reserved[16];
};

// SSN 0x104: NtQuerySspiOle73Telemetry Snapshot (96 bytes)
struct MicaSspiOle73Telemetry {
    uint32_t magic;                  // MICA_SSPI_OLE73_MAGIC ('SO73')
    uint32_t credHandlesOpened;
    uint32_t credHandlesActive;
    uint32_t ctxHandlesOpened;
    uint32_t ctxHandlesActive;
    uint32_t handshakesCompleted;
    uint32_t messagesSigned;
    uint32_t messagesVerified;
    uint32_t messagesEncrypted;
    uint32_t messagesDecrypted;
    uint32_t tamperRejects;
    uint32_t handlesAutoReclaimed;
    uint32_t apSspiCalls;
    uint32_t wdkRegStrCalls;
    uint32_t wdkExportCount;         // 216
    uint32_t reserved[9];
};

// IOCTL 0x002200EC: Milestone 73 216-Export WDK Audit Reply (micadiag.sys, 212 IAT imports) (64 bytes)
struct MicaSspiOle73WdkAuditReply {
    uint32_t magic;                  // MICA_SSPI_OLE73_MAGIC ('SO73')
    uint32_t exportsTested;          // 8
    uint32_t zwCreateKeyOk;          // 1 (ZwCreateKey + disposition)
    uint32_t zwSetQueryOk;           // 1 (ZwSetValueKey + ZwQueryValueKey)
    uint32_t zwOpenKeyOk;            // 1 (ZwOpenKey re-open + readback)
    uint32_t zwQueryValue;           // 0x73737373
    uint32_t ansiToUniOk;            // 1 (RtlInitAnsiString + RtlAnsiStringToUnicodeString)
    uint32_t uniToAnsiOk;            // 1 (RtlUnicodeStringToAnsiString exact round-trip)
    uint32_t freeAnsiOk;             // 1 (RtlFreeAnsiString + RtlFreeUnicodeString 0-leak)
    uint32_t wdkTotalExports;        // 216
    uint32_t reserved[6];
};

static_assert(sizeof(MicaDdkAnsiString) == 16, "MicaDdkAnsiString ABI mismatch");
static_assert(sizeof(MicaSspiPkgDesc) == 128, "MicaSspiPkgDesc ABI mismatch");
static_assert(sizeof(MicaSspiOpReq) == 320, "MicaSspiOpReq ABI mismatch");
static_assert(sizeof(MicaSspiOle73Telemetry) == 96, "MicaSspiOle73Telemetry ABI mismatch");
static_assert(sizeof(MicaSspiOle73WdkAuditReply) == 64, "MicaSspiOle73WdkAuditReply ABI mismatch");

} // namespace micant::abi
