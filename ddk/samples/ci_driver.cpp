/**
 * @file ci_driver.cpp
 * @brief Sovereign Freestanding Dynamically-Loaded Ring-0 Kernel Code Integrity
 *        Driver (C:\Windows\System32\drivers\ci.sys).
 *
 * Milestone 63:
 *   Loaded dynamically into canonical high-half PML4[501] (KASLR, W^X, SMAP Locked),
 *   bound to live ntoskrnl.exe 142-export WDK IAT (`CiValidateImageHash`,
 *   `BCryptOpenAlgorithmProvider`, `BCryptCloseAlgorithmProvider`, `BCryptHash`),
 *   exposes `\Device\MicaCi` (`MICA_IOCTL_CI_AUDIT = 0x002200C4`) verifying live
 *   NTFS `\Windows\System32\ntoskrnl.exe` + `\Windows\System32\ntoskrnl.sig` via
 *   FIPS 180-4 SHA-256 + RFC 8032 Ed25519 against Ring-0 Root CA trust anchors,
 *   plus rejecting tampered images with STATUS_INVALID_IMAGE_HASH (0xC0000428).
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
__declspec(dllimport) int32_t  CiValidateImageHash(
    const char* imagePath,
    const char* sigPath,
    const uint8_t* rawBuf,
    uint32_t rawLen,
    micant::abi::MicaCiValidateResult* outResult
) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;
}

namespace {

micant::abi::MicaDeviceObject* g_ciDev = nullptr;

int32_t CiDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_CI_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaCiAuditReply)) {
        auto* rep = static_cast<micant::abi::MicaCiAuditReply*>(irp->currentStack.systemBuffer);
        for (size_t i = 0; i < sizeof(*rep); ++i) reinterpret_cast<uint8_t*>(rep)[i] = 0u;
        rep->magic        = 0x43493633u; // 'CI63'
        rep->timestampTsc = KeQuerySystemTime();

        // 1. Validate live signed ntoskrnl.exe on NTFS 3.1 against ntoskrnl.sig (SHA-256 + RFC 8032 Ed25519)
        micant::abi::MicaCiValidateResult kRes{};
        int32_t stKernel = CiValidateImageHash(
            "\\Windows\\System32\\ntoskrnl.exe",
            "\\Windows\\System32\\ntoskrnl.sig",
            nullptr, 0u, &kRes
        );
        rep->kernelImageVerified = (stKernel == 0 && kRes.hasValidManifest == 1u && kRes.hasValidEd25519Sig == 1u) ? 1u : 0u;
        rep->trustedRootMatched  = kRes.trustedRootMatched;
        rep->kernelFileSize      = kRes.fileSize;
        rep->sha256PrefixWord    = (static_cast<uint32_t>(kRes.imageSha256[0]) << 24) |
                                   (static_cast<uint32_t>(kRes.imageSha256[1]) << 16) |
                                   (static_cast<uint32_t>(kRes.imageSha256[2]) << 8)  |
                                   (static_cast<uint32_t>(kRes.imageSha256[3]));

        // 2. Verify tampered raw buffer against ntoskrnl.sig MUST fail with STATUS_INVALID_IMAGE_HASH (0xC0000428)
        const uint8_t bogusImg[32] = {'M','Z','B','A','D','_','I','M','A','G','E','_','T','A','M','P','E','R','_','6','3',0};
        micant::abi::MicaCiValidateResult badRes{};
        int32_t stBad = CiValidateImageHash(
            nullptr, "\\Windows\\System32\\ntoskrnl.sig",
            bogusImg, sizeof(bogusImg), &badRes
        );
        rep->tamperRejected = (stBad == micant::abi::MICA_STATUS_INVALID_IMAGE_HASH && badRes.tamperDetected == 1u) ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaCiAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void CiDriverUnload(micant::abi::MicaDriverObject* /*drv*/) noexcept {
    if (g_ciDev) {
        IoDeleteDevice(g_ciDev);
        g_ciDev = nullptr;
    }
    DbgPrint("[ci.sys] DriverUnload OK -> Released \\Device\\MicaCi cleanly!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    int32_t st = IoCreateDevice(drv, 0u, "\\Device\\MicaCi", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &g_ciDev);
    if (st != 0) return st;

    drv->driverUnload = &CiDriverUnload;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &CiDeviceControl;
    DbgPrint("[ci.sys] Runtime DriverEntry OK -> Registered \\Device\\MicaCi (SHA-256 + Ed25519 Code Integrity)!");
    return 0;
}
