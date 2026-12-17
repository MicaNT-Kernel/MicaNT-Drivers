/**
 * @file ksecdd_driver.cpp
 * @brief Sovereign Freestanding Dynamically-Loaded Ring-0 Kernel Security Support
 *        Provider & CNG Cryptography Driver (C:\Windows\System32\drivers\ksecdd.sys).
 *
 * Milestone 63:
 *   Loaded dynamically into canonical high-half PML4[501] (KASLR, W^X, SMAP Locked),
 *   bound to live ntoskrnl.exe 142-export WDK IAT (`BCryptOpenAlgorithmProvider`,
 *   `BCryptCloseAlgorithmProvider`, `BCryptHash`, `BCryptEncrypt`, `BCryptDecrypt`),
 *   exposes `\Device\KsecDD` (`MICA_IOCTL_KSECDD_AUDIT = 0x002200C0`) executing
 *   FIPS 180-4 SHA-256 + NIST SP 800-38D AES-256-GCM encrypt/decrypt + 1-bit tamper
 *   rejection live in Ring 0, and unloads cleanly reclaiming all PFNs & handles.
 *
 * Clean-Room ISO C++23. Zero host STL, zero external dependencies.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cng_ci.hpp"

extern "C" {
__declspec(dllimport) int32_t  DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t  IoCreateDevice(
    micant::abi::MicaDriverObject* drv, uint32_t extSize, const char* devName,
    uint32_t devType, micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void     IoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;
__declspec(dllimport) int32_t  BCryptOpenAlgorithmProvider(void** outAlgHandle, uint32_t algId, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  BCryptCloseAlgorithmProvider(void* algHandle, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  BCryptHash(
    void* algHandle, const uint8_t* secret, uint32_t secretLen,
    const uint8_t* input, uint32_t inputLen, uint8_t* output, uint32_t outputLen
) noexcept;
__declspec(dllimport) int32_t  BCryptEncrypt(
    void* algHandle, const uint8_t* key32, const uint8_t* iv12,
    const uint8_t* aad, uint32_t aadLen, const uint8_t* pt, uint32_t ptLen,
    uint8_t* ct, uint8_t outTag16[16]
) noexcept;
__declspec(dllimport) int32_t  BCryptDecrypt(
    void* algHandle, const uint8_t* key32, const uint8_t* iv12,
    const uint8_t* aad, uint32_t aadLen, const uint8_t* ct, uint32_t ctLen,
    const uint8_t tag16[16], uint8_t* pt
) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;
}

namespace {

micant::abi::MicaDeviceObject* g_ksecDev = nullptr;

int32_t KsecDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_KSECDD_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaKsecddAuditReply)) {
        auto* rep = static_cast<micant::abi::MicaKsecddAuditReply*>(irp->currentStack.systemBuffer);
        for (size_t i = 0; i < sizeof(*rep); ++i) reinterpret_cast<uint8_t*>(rep)[i] = 0u;
        rep->magic        = 0x4B533633u; // 'KS63'
        rep->timestampTsc = KeQuerySystemTime();

        // 1. Live Ring-0 FIPS 180-4 SHA-256("abc") -> BA 78 16 BF 8F 01 CF EA ...
        void* hSha = nullptr;
        int32_t stOpenSha = BCryptOpenAlgorithmProvider(&hSha, micant::abi::MICA_CNG_ALG_SHA256, 0u);
        uint8_t digest[32]{};
        const uint8_t abc[3] = {'a', 'b', 'c'};
        int32_t stHash = (stOpenSha == 0) ? BCryptHash(hSha, nullptr, 0u, abc, 3u, digest, 32u) : -1;
        static constexpr uint8_t kExpectAbc[8] = {0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA};
        bool hashOk = (stHash == 0);
        for (int i = 0; i < 8 && hashOk; ++i) {
            if (digest[i] != kExpectAbc[i]) hashOk = false;
        }
        rep->sha256VectorOk   = hashOk ? 1u : 0u;
        rep->sha256PrefixWord = (static_cast<uint32_t>(digest[0]) << 24) |
                                (static_cast<uint32_t>(digest[1]) << 16) |
                                (static_cast<uint32_t>(digest[2]) << 8)  |
                                (static_cast<uint32_t>(digest[3]));

        // 2. Live Ring-0 AES-256-GCM Authenticated Encrypt -> Decrypt -> 1-Bit Tamper Rejection
        void* hAes = nullptr;
        int32_t stOpenAes = BCryptOpenAlgorithmProvider(&hAes, micant::abi::MICA_CNG_ALG_AES_GCM, 0u);
        uint8_t key32[32]{};
        for (uint32_t i = 0; i < 32u; ++i) key32[i] = static_cast<uint8_t>(0x63u ^ (i * 7u));
        const uint8_t iv12[12] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0};
        const uint8_t aad[8]   = {'K', 'S', 'E', 'C', 'D', 'D', '6', '3'};
        const uint8_t pt[24]   = {'M','i','c','a','N','T','-','K','s','e','c','D','D','-','R','i','n','g','0','-','G','C','M','!'};
        uint8_t ct[24]{};
        uint8_t dec[24]{};
        uint8_t tag[16]{};

        int32_t stEnc = (stOpenAes == 0) ? BCryptEncrypt(hAes, key32, iv12, aad, 8u, pt, 24u, ct, tag) : -1;
        int32_t stDec = (stEnc == 0) ? BCryptDecrypt(hAes, key32, iv12, aad, 8u, ct, 24u, tag, dec) : -1;
        bool rtOk = (stEnc == 0 && stDec == 0);
        for (int i = 0; i < 24 && rtOk; ++i) {
            if (dec[i] != pt[i]) rtOk = false;
        }
        rep->aesGcmRoundTripOk = rtOk ? 1u : 0u;

        // Flip 1 bit of ciphertext -> MUST fail with STATUS_AUTH_TAG_MISMATCH (0xC000A002)
        ct[11] ^= 0x01u;
        uint8_t badDec[24]{};
        int32_t stTamper = (stOpenAes == 0) ? BCryptDecrypt(hAes, key32, iv12, aad, 8u, ct, 24u, tag, badDec) : 0;
        rep->aesGcmTamperRejectOk = (stTamper == micant::abi::MICA_STATUS_AUTH_TAG_MISMATCH) ? 1u : 0u;

        int32_t stClose1 = hSha ? BCryptCloseAlgorithmProvider(hSha, 0u) : -1;
        int32_t stClose2 = hAes ? BCryptCloseAlgorithmProvider(hAes, 0u) : -1;
        rep->algCloseOk  = (stClose1 == 0 && stClose2 == 0) ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaKsecddAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void KsecDriverUnload(micant::abi::MicaDriverObject* /*drv*/) noexcept {
    if (g_ksecDev) {
        IoDeleteDevice(g_ksecDev);
        g_ksecDev = nullptr;
    }
    DbgPrint("[ksecdd.sys] DriverUnload OK -> Released \\Device\\KsecDD cleanly!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    int32_t st = IoCreateDevice(drv, 0u, "\\Device\\KsecDD", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &g_ksecDev);
    if (st != 0) return st;

    drv->driverUnload = &KsecDriverUnload;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &KsecDeviceControl;
    DbgPrint("[ksecdd.sys] Runtime DriverEntry OK -> Registered \\Device\\KsecDD (CNG SHA-256 + AES-256-GCM)!");
    return 0;
}
