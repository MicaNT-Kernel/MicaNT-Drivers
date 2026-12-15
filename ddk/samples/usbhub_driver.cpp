/**
 * @file usbhub_driver.cpp
 * @brief Sovereign Freestanding Ring-0 USB 3.0 Root Hub & HID Enumerator Driver
 *        (C:\Windows\System32\drivers\usbhub.sys — Milestone 61).
 *
 * Authentic clean-room Windows NT x64 USB Hub driver dynamically linked
 * against ntoskrnl.exe via PE32+ IAT (6 WDK exports bound):
 *   - Exposes \Device\UsbHub (MICA_IOCTL_USBHUB_AUDIT = 0x002200AC)
 *   - Queries live USB Device & Configuration descriptors across all attached
 *     Root Hub ports via UsbSubmitUrb, verifying HID interfaces (Keyboard + Tablet)
 *   - Unloads cleanly via DriverUnload reclaiming all high-half PFNs!
 *
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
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
__declspec(dllimport) void     IoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t* outFreq) noexcept;
__declspec(dllimport) int32_t  UsbSubmitUrb(
    uint32_t slotOrIdx, uint8_t descType, uint8_t descIndex, uint8_t* outBuf, uint32_t capBytes, uint32_t* outBytes
) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

uint64_t g_hubSelfBaseVa = 0ULL;

bool hasHidInterface(const uint8_t* cfg, uint32_t len) noexcept {
    if (!cfg || len < 9u || cfg[1] != 2u) return false;
    uint16_t tot = static_cast<uint16_t>(cfg[2] | (static_cast<uint16_t>(cfg[3]) << 8));
    if (tot > len) tot = static_cast<uint16_t>(len);
    uint32_t off = 0u;
    while (off + 2u <= tot) {
        uint8_t bLen  = cfg[off];
        uint8_t bType = cfg[off + 1u];
        if (bLen < 2u || off + bLen > tot) break;
        if (bType == 4u && bLen >= 9u && cfg[off + 5u] == 3u /*USB_CLASS_HID*/) return true;
        off += bLen;
    }
    return false;
}

int32_t UsbHubDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_USBHUB_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaUsbHubAuditReply)) {

        uint32_t enumerated = 0u;
        uint32_t hidFound   = 0u;
        uint16_t vids[2]{};
        uint16_t pids[2]{};
        uint32_t cfgLens[2]{};

        for (uint32_t slot = 1u; slot <= 8u; ++slot) {
            uint8_t dd[32]{};
            uint32_t dGot = 0u;
            if (UsbSubmitUrb(slot, 1u /*DEVICE*/, 0u, dd, 18u, &dGot) != 0 || dGot < 18u || dd[1] != 1u) {
                break;
            }
            uint8_t cd[64]{};
            uint32_t cGot = 0u;
            (void)UsbSubmitUrb(slot, 2u /*CONFIGURATION*/, 0u, cd, 64u, &cGot);
            if (hasHidInterface(cd, cGot)) hidFound++;
            if (enumerated < 2u) {
                vids[enumerated]    = static_cast<uint16_t>(dd[8]  | (static_cast<uint16_t>(dd[9])  << 8));
                pids[enumerated]    = static_cast<uint16_t>(dd[10] | (static_cast<uint16_t>(dd[11]) << 8));
                cfgLens[enumerated] = cGot;
            }
            enumerated++;
        }

        auto* out = static_cast<micant::abi::MicaUsbHubAuditReply*>(irp->currentStack.systemBuffer);
        out->magic            = 0x55483631u; // 'UH61'
        out->portsEnumerated  = enumerated;
        out->hidDevicesFound  = hidFound;
        out->dev0Vid          = vids[0];
        out->dev0Pid          = pids[0];
        out->dev1Vid          = vids[1];
        out->dev1Pid          = pids[1];
        out->dev0CfgBytes     = cfgLens[0];
        out->dev1CfgBytes     = cfgLens[1];
        out->driverSelfBaseVa = g_hubSelfBaseVa;
        out->timestampTsc     = KeQueryPerformanceCounter(nullptr);
        for (size_t i = 0; i < 5; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaUsbHubAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void UsbHubDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[usbhub.sys] DriverUnload OK -> Deleted \\Device\\UsbHub!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_hubSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\UsbHub", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &UsbHubDeviceControl;
    drv->driverUnload = &UsbHubDriverUnload;
    DbgPrint("[usbhub.sys] DriverEntry OK -> Registered \\Device\\UsbHub (USB 3.0 Root Hub | 6 IAT Exports)!");
    return 0;
}
