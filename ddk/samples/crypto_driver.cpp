/**
 * @file crypto_driver.cpp
 * @brief Sovereign Freestanding Dynamically-Loaded Ring-0 Crypto Digest Driver
 *        (C:\Windows\System32\drivers\micacrypto.sys).
 *
 * Loaded AT RUNTIME from Ring 3 via `sc.exe load` -> NtLoadDriver (SSN 0x7A)
 * into canonical high-half PML4[501] (0xFFFFFA80'...), bound to live ntoskrnl.exe
 * exports via PE32+ IAT, and invoked from Ring 3 via NtDeviceIoControlFile (0x7B)
 * while hardware CR4.SMAP is LOCKED (RFLAGS.AC = 0).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"

extern "C" {
__declspec(dllimport) int32_t  DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t  IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;
}

namespace {

uint32_t computeCrc32(const uint8_t* data, uint32_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

uint64_t computeFnv1a64(const uint8_t* data, uint32_t len) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint32_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

int32_t CryptoDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_CRYPTO_HASH &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaCryptoHashReply)) {
        const auto* inBytes = static_cast<const uint8_t*>(irp->currentStack.systemBuffer);
        uint32_t inLen = irp->currentStack.inputLength;
        uint64_t fnv = computeFnv1a64(inBytes, inLen);
        uint32_t crc = computeCrc32(inBytes, inLen);

        auto* rep = static_cast<micant::abi::MicaCryptoHashReply*>(irp->currentStack.systemBuffer);
        rep->fnv64        = fnv;
        rep->crc32        = crc;
        rep->inputLen     = inLen;
        rep->timestampTsc = KeQuerySystemTime();

        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaCryptoHashReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }
    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void CryptoDriverUnload(micant::abi::MicaDriverObject* /*drv*/) noexcept {
    DbgPrint("[micacrypto.sys] DriverUnload OK -> Releasing \\Device\\MicaCrypto!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MicaCrypto", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->driverUnload = &CryptoDriverUnload;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &CryptoDeviceControl;
    DbgPrint("[micacrypto.sys] Runtime DriverEntry OK -> Registered \\Device\\MicaCrypto (IOCTL_CRYPTO_HASH)!");
    return 0;
}
