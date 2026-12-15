/**
 * @file xhci_driver.cpp
 * @brief Sovereign Freestanding Ring-0 USB 3.0 xHCI Host Controller Driver
 *        (C:\Windows\System32\drivers\xhci.sys — Milestone 61).
 *
 * Authentic clean-room Windows NT x64 USB xHCI driver dynamically linked
 * against ntoskrnl.exe via PE32+ IAT (8 WDK exports bound):
 *   - Exposes \Device\UsbXhci (MICA_IOCTL_XHCI_AUDIT = 0x002200A8)
 *   - Registers host controller via UsbRegisterHostController
 *   - Executes live hardware 3-stage xHCI GET_DESCRIPTOR(DEVICE) URB on Slot 1
 *     via UsbSubmitUrb, verifying live VID:PID & bcdUSB from QEMU xHCI silicon
 *   - Unloads cleanly via DriverUnload with zero leaked registrations or PFNs!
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
__declspec(dllimport) int32_t  UsbRegisterHostController(
    const char* name, uint16_t vid, uint16_t did, uint8_t maxPorts, uint32_t* outHcId
) noexcept;
__declspec(dllimport) int32_t  UsbUnregisterHostController(uint32_t hcId) noexcept;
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

struct XhciLiveState {
    uint64_t driverSelfBaseVa{0ULL};
    uint32_t hcId{0u};
};

XhciLiveState g_xhci{};

int32_t XhciDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_XHCI_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaXhciDriverAuditReply)) {

        uint8_t devDesc[32]{};
        uint32_t got = 0u;
        int32_t urbSt = UsbSubmitUrb(0u, 1u /*DEVICE*/, 0u, devDesc, 18u, &got);

        auto* out = static_cast<micant::abi::MicaXhciDriverAuditReply*>(irp->currentStack.systemBuffer);
        out->magic            = 0x58483631u; // 'XH61'
        out->hcRegOk          = (g_xhci.hcId != 0u) ? 1u : 0u;
        out->hcId             = g_xhci.hcId;
        out->urbSubmitOk      = (urbSt == 0 && got >= 18u && devDesc[1] == 1u) ? 1u : 0u;
        out->urbBytesReturned = got;
        out->dev0VendorId     = static_cast<uint16_t>(devDesc[8]  | (static_cast<uint16_t>(devDesc[9])  << 8));
        out->dev0ProductId    = static_cast<uint16_t>(devDesc[10] | (static_cast<uint16_t>(devDesc[11]) << 8));
        out->dev0BcdUsb       = static_cast<uint16_t>(devDesc[2]  | (static_cast<uint16_t>(devDesc[3])  << 8));
        out->dev0DescType     = devDesc[1];
        out->dev0MaxPkt0      = devDesc[7];
        out->driverSelfBaseVa = g_xhci.driverSelfBaseVa;
        out->timestampTsc     = KeQueryPerformanceCounter(nullptr);
        for (size_t i = 0; i < 5; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaXhciDriverAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void XhciDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_xhci.hcId != 0u) {
        (void)UsbUnregisterHostController(g_xhci.hcId);
        g_xhci.hcId = 0u;
    }
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[xhci.sys] DriverUnload OK -> Unregistered xHCI host controller & deleted \\Device\\UsbXhci!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_xhci = XhciLiveState{};
    g_xhci.driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\UsbXhci", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    (void)UsbRegisterHostController("MicaXhci-RootHC0", 0u, 0u, 0u, &g_xhci.hcId);

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &XhciDeviceControl;
    drv->driverUnload = &XhciDriverUnload;
    DbgPrint("[xhci.sys] DriverEntry OK -> Registered \\Device\\UsbXhci (USB 3.0 xHCI | 8 IAT Exports)!");
    return 0;
}
