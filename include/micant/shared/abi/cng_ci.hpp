#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Windows NT x64 CNG Cryptography, DPAPI,
//         Certificate Store & Kernel Code Integrity (Ci) ABI
// (include/micant/shared/abi/cng_ci.hpp)
//
// Milestone 63:
//   - Disjoint Kernel Crypto / CertStore Handle Tags:
//       MICA_CNG_ALG_HANDLE_TAG   = 0x4A000000ULL
//       MICA_CNG_HASH_HANDLE_TAG  = 0x4C000000ULL
//       MICA_CNG_KEY_HANDLE_TAG   = 0x4E000000ULL
//       MICA_CERT_STORE_HANDLE_TAG = 0x52000000ULL
//   - Unified SMAP-hardened Ring-0 syscalls:
//       0xF1: NtCngCryptoOpMica      (BCrypt* / SHA-256 / SHA-512 / HMAC / AES-256-GCM / PBKDF2 / HKDF / Ed25519 / CSPRNG)
//       0xF2: NtDpapiCertOpMica      (SID-bound DPAPI Protect/Unprotect + CertStore Open/Enum/Find/Verify/Add)
//       0xF3: NtCodeIntegrityOpMica  (Ci PE32+ SHA-256 + RFC 8032 Ed25519 signature validation & policy)
//
// Pure freestanding ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// ============================================================================
// 1. Disjoint Handle Tags (zero collision with Ob/Pipe/Job/ALPC/Proc/Tok/IOCP/Thread/Dbg/Sec/AFD)
// ============================================================================
inline constexpr uint64_t MICA_CNG_HANDLE_TAG_MASK   = 0xFF000000ULL;
inline constexpr uint64_t MICA_CNG_ALG_HANDLE_TAG    = 0x4A000000ULL;
inline constexpr uint64_t MICA_CNG_HASH_HANDLE_TAG   = 0x4C000000ULL;
inline constexpr uint64_t MICA_CNG_KEY_HANDLE_TAG    = 0x4E000000ULL;
inline constexpr uint64_t MICA_CERT_STORE_HANDLE_TAG = 0x52000000ULL;

// ============================================================================
// 2. Canonical Windows NT Crypto & Code Integrity Status Codes
// ============================================================================
inline constexpr int32_t MICA_STATUS_AUTH_TAG_MISMATCH  = static_cast<int32_t>(0xC000A002u);
inline constexpr int32_t MICA_STATUS_INVALID_SIGNATURE  = static_cast<int32_t>(0xC000A000u);
inline constexpr int32_t MICA_STATUS_INVALID_IMAGE_HASH = static_cast<int32_t>(0xC0000428u);
inline constexpr int32_t MICA_STATUS_DECRYPTION_FAILED  = static_cast<int32_t>(0xC000028Bu);
inline constexpr int32_t MICA_STATUS_CRYPTO_NOT_FOUND   = static_cast<int32_t>(0xC0000225u);

// ============================================================================
// 3. CNG Algorithm Identifiers & Flags
// ============================================================================
inline constexpr uint32_t MICA_CNG_ALG_NONE        = 0u;
inline constexpr uint32_t MICA_CNG_ALG_SHA256      = 1u;
inline constexpr uint32_t MICA_CNG_ALG_SHA512      = 2u;
inline constexpr uint32_t MICA_CNG_ALG_HMAC_SHA256 = 3u;
inline constexpr uint32_t MICA_CNG_ALG_AES_GCM     = 4u;
inline constexpr uint32_t MICA_CNG_ALG_PBKDF2      = 5u;
inline constexpr uint32_t MICA_CNG_ALG_HKDF        = 6u;
inline constexpr uint32_t MICA_CNG_ALG_ED25519     = 7u;
inline constexpr uint32_t MICA_CNG_ALG_RNG         = 8u;

inline constexpr uint32_t MICA_BCRYPT_ALG_HANDLE_HMAC_FLAG = 0x00000008u;

// ============================================================================
// 4. SSN 0xF1 (NtCngCryptoOpMica) Operation Codes
// ============================================================================
inline constexpr uint32_t MICA_CNG_OP_OPEN_ALG        = 1u;
inline constexpr uint32_t MICA_CNG_OP_CLOSE_ALG       = 2u;
inline constexpr uint32_t MICA_CNG_OP_CREATE_HASH     = 3u;
inline constexpr uint32_t MICA_CNG_OP_HASH_DATA       = 4u;
inline constexpr uint32_t MICA_CNG_OP_FINISH_HASH     = 5u;
inline constexpr uint32_t MICA_CNG_OP_DESTROY_HASH    = 6u;
inline constexpr uint32_t MICA_CNG_OP_ONESHOT_HASH    = 7u;
inline constexpr uint32_t MICA_CNG_OP_GEN_SYM_KEY     = 8u;
inline constexpr uint32_t MICA_CNG_OP_DESTROY_KEY     = 9u;
inline constexpr uint32_t MICA_CNG_OP_ENCRYPT_AEAD    = 10u;
inline constexpr uint32_t MICA_CNG_OP_DECRYPT_AEAD    = 11u;
inline constexpr uint32_t MICA_CNG_OP_PBKDF2          = 12u;
inline constexpr uint32_t MICA_CNG_OP_HKDF            = 13u;
inline constexpr uint32_t MICA_CNG_OP_VERIFY_ED25519  = 14u;
inline constexpr uint32_t MICA_CNG_OP_GEN_RANDOM      = 15u;
inline constexpr uint32_t MICA_CNG_OP_QUERY_TELEMETRY = 16u;

// ============================================================================
// 5. SSN 0xF2 (NtDpapiCertOpMica) Operation Codes & Constants
// ============================================================================
inline constexpr uint32_t MICA_DPAPI_OP_PROTECT          = 1u;
inline constexpr uint32_t MICA_DPAPI_OP_UNPROTECT        = 2u;
inline constexpr uint32_t MICA_CERT_OP_OPEN_STORE        = 10u;
inline constexpr uint32_t MICA_CERT_OP_CLOSE_STORE       = 11u;
inline constexpr uint32_t MICA_CERT_OP_ENUM              = 12u;
inline constexpr uint32_t MICA_CERT_OP_FIND_THUMBPRINT   = 13u;
inline constexpr uint32_t MICA_CERT_OP_FIND_SUBJECT      = 14u;
inline constexpr uint32_t MICA_CERT_OP_VERIFY_CHAIN      = 15u;
inline constexpr uint32_t MICA_CERT_OP_ADD_CERT          = 16u;

inline constexpr uint32_t MICA_CRYPTPROTECT_UI_FORBIDDEN  = 0x00000001u;
inline constexpr uint32_t MICA_CRYPTPROTECT_LOCAL_MACHINE = 0x00000004u;

inline constexpr uint32_t MICA_DPAPI_BLOB_MAGIC   = 0x49504144u; // "DAPI"
inline constexpr uint32_t MICA_DPAPI_BLOB_VERSION = 1u;

inline constexpr uint32_t MICA_CERT_STORE_ROOT             = 1u;
inline constexpr uint32_t MICA_CERT_STORE_TRUSTEDPUBLISHER = 2u;
inline constexpr uint32_t MICA_CERT_STORE_CA               = 3u;
inline constexpr uint32_t MICA_CERT_STORE_MY               = 4u;

inline constexpr uint32_t MICA_CERT_FLAG_IS_ROOT        = (1u << 0);
inline constexpr uint32_t MICA_CERT_FLAG_CODE_SIGNING   = (1u << 1);
inline constexpr uint32_t MICA_CERT_FLAG_BUILTIN_ANCHOR = (1u << 2);
inline constexpr uint32_t MICA_CERT_FLAG_ED25519_KEY    = (1u << 3);

// ============================================================================
// 6. SSN 0xF3 (NtCodeIntegrityOpMica) Operation Codes & Policy
// ============================================================================
inline constexpr uint32_t MICA_CI_OP_VALIDATE_FILE   = 1u;
inline constexpr uint32_t MICA_CI_OP_VALIDATE_BUFFER = 2u;
inline constexpr uint32_t MICA_CI_OP_GET_POLICY      = 3u;
inline constexpr uint32_t MICA_CI_OP_SET_POLICY      = 4u;
inline constexpr uint32_t MICA_CI_OP_QUERY_TELEMETRY = 5u;

inline constexpr uint32_t MICA_CI_POLICY_AUDIT   = 0u;
inline constexpr uint32_t MICA_CI_POLICY_ENFORCE = 1u;

// ============================================================================
// 7. Wire ABI Structures (Packed, Freestanding, Zero STL)
// ============================================================================
#pragma pack(push, 1)

struct MicaDpapiBlobHeader {
    uint32_t magic;            // MICA_DPAPI_BLOB_MAGIC ("DAPI")
    uint32_t version;          // 1
    uint32_t flags;            // MICA_CRYPTPROTECT_*
    uint32_t plaintextLen;     // Original plaintext length in bytes
    uint8_t  sidHash[16];      // First 16 bytes of SHA-256(ownerSid) or LOCAL_MACHINE sentinel
    uint8_t  nonce[12];        // 96-bit CSPRNG nonce
    uint8_t  tag[16];          // 128-bit AES-256-GCM authentication tag
    uint32_t reserved;         // 0
};

struct MicaCertInfo {
    uint32_t certId;
    uint32_t storeId;
    uint32_t flags;
    uint32_t serialNumber;
    uint64_t notBeforeFileTime;
    uint64_t notAfterFileTime;
    uint8_t  thumbprintSha256[32];
    uint8_t  publicKeyEd25519[32];
    char     subject[64];
    char     issuer[64];
    uint32_t issuerCertId;
    uint32_t reserved[7];
};

struct MicaCiValidateResult {
    int32_t  status;               // 0 = verified, 0xC0000428 = invalid image hash / tamper
    uint32_t fileSize;
    uint32_t hasValidManifest;     // 1 if "MICASIG1" + size + SHA-256 match
    uint32_t hasValidEd25519Sig;   // 1 if RFC 8032 Ed25519 verified against trusted anchor
    uint32_t trustedRootMatched;   // 1 if signing public key matched ROOT/TRUSTEDPUBLISHER cert
    uint32_t tamperDetected;       // 1 if hash or signature mismatch detected
    uint32_t policyMode;           // Active CI policy (AUDIT / ENFORCE)
    uint32_t signerCertId;         // Matched certificate ID in store
    uint8_t  imageSha256[32];      // Computed FIPS 180-4 SHA-256 digest
    char     signerSubject[32];    // Matched signer CN
};

struct MicaCngCiTelemetry {
    uint32_t hwAesNiSupported;
    uint32_t hwShaNiSupported;
    uint32_t hwRdrandSupported;
    uint32_t ciPolicyMode;
    uint32_t activeAlgHandles;
    uint32_t activeHashHandles;
    uint32_t activeKeyHandles;
    uint32_t activeCertStores;
    uint32_t totalCertsInStore;
    uint32_t reclaimedHandles;
    uint32_t totalHashes;
    uint32_t totalAeadEncrypts;
    uint32_t totalAeadDecrypts;
    uint32_t totalAuthTagFailures;
    uint32_t totalKdfDerivations;
    uint32_t totalEd25519Verifies;
    uint32_t totalDpapiProtects;
    uint32_t totalDpapiUnprotects;
    uint32_t totalDpapiSidDenials;
    uint32_t totalCiValidations;
    uint32_t totalCiVerified;
    uint32_t totalCiTamperRejects;
    uint32_t wdkCryptoCalls;
    uint32_t wdkCiCalls;
};

struct MicaCngOpReq {
    uint32_t op;           // MICA_CNG_OP_*
    uint32_t algId;        // MICA_CNG_ALG_*
    uint32_t flags;        // BCRYPT_* flags
    uint32_t auxParam;     // iterations (PBKDF2) / reserved
    uint64_t handle;       // In/Out handle (Alg / Hash / Key)
    uint64_t inPtr;        // Input data / plaintext / ciphertext / password / msg
    uint32_t inLen;
    uint32_t outCap;
    uint64_t outPtr;       // Output digest / ciphertext / plaintext / derived key / telemetry
    uint64_t keyOrSaltPtr; // Secret key / salt / public key
    uint32_t keyOrSaltLen;
    uint32_t ivOrInfoLen;
    uint64_t ivOrInfoPtr;  // Nonce/IV (GCM) / info (HKDF) / signature (Ed25519)
    uint64_t aadPtr;       // Additional Authenticated Data (GCM)
    uint32_t aadLen;
    uint32_t tagLen;       // Auth tag length (16 for GCM)
    uint64_t tagPtr;       // In/Out auth tag pointer (GCM)
    uint32_t outBytes;     // Actual bytes written
    uint32_t reserved;
};

struct MicaDpapiCertOpReq {
    uint32_t op;           // MICA_DPAPI_OP_* or MICA_CERT_OP_*
    uint32_t flags;        // MICA_CRYPTPROTECT_* or storeId
    uint32_t index;        // Enumeration index or certId
    uint32_t inLen;
    uint64_t handle;       // In/Out store handle
    uint64_t inPtr;        // Plaintext / blob / thumbprint / subject / cert struct
    uint64_t entropyPtr;   // Optional DPAPI entropy
    uint32_t entropyLen;
    uint32_t outCap;
    uint64_t outPtr;       // Output blob / plaintext / MicaCertInfo
    uint32_t outLen;       // Actual output bytes or verify status
    uint32_t verifiedOut;  // 1 if chain verified
    char     storeName[32];// Store name ("ROOT", "TRUSTEDPUBLISHER", "CA", "MY")
};

struct MicaCiOpReq {
    uint32_t op;           // MICA_CI_OP_*
    uint32_t flags;        // Policy mode for SET_POLICY
    uint32_t inLen;        // Buffer length for VALIDATE_BUFFER
    uint32_t sigLen;       // Manifest length for VALIDATE_BUFFER
    uint64_t inPtr;        // Buffer pointer for VALIDATE_BUFFER
    uint64_t sigPtr;       // Manifest pointer for VALIDATE_BUFFER
    uint64_t outPtr;       // MicaCiValidateResult* or MicaCngCiTelemetry*
    uint32_t outCap;
    uint32_t policyOut;
    char     imagePath[128];
    char     sigPath[128];
};

#pragma pack(pop)

static_assert(sizeof(MicaDpapiBlobHeader) == 64, "MicaDpapiBlobHeader ABI mismatch");
static_assert(sizeof(MicaCertInfo) == 256, "MicaCertInfo ABI mismatch");
static_assert(sizeof(MicaCiValidateResult) == 96, "MicaCiValidateResult ABI mismatch");
static_assert(sizeof(MicaCngCiTelemetry) == 96, "MicaCngCiTelemetry ABI mismatch");
static_assert(sizeof(MicaCngOpReq) == 104, "MicaCngOpReq ABI mismatch");
static_assert(sizeof(MicaDpapiCertOpReq) == 96, "MicaDpapiCertOpReq ABI mismatch");
static_assert(sizeof(MicaCiOpReq) == 304, "MicaCiOpReq ABI mismatch");

} // namespace micant::abi
