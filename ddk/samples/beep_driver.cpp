/**
 * @file beep_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Driver (C:\Windows\System32\drivers\beep.sys)
 *
 * Dynamically imports Ring-0 services from ntoskrnl.exe via authentic PE32+ IAT,
 * registers \Device\Beep, and handles IOCTL_BEEP_SET (0x00010000) in Ring 0.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"

extern "C" {
__declspec(dllimport) int32_t DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
}

namespace {

struct BeepDeviceExt {
    uint32_t lastFreqHz;
    uint32_t lastDurationMs;
    uint32_t beepCount;
};

struct BeepSetParams {
    uint32_t frequencyHz;
    uint32_t durationMs;
};

int32_t BeepCreateClose(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    irp->ioStatus.status = 0;
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return 0;
}

int32_t BeepDeviceControl(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_BEEP_SET &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.inputLength >= sizeof(BeepSetParams)) {
        const auto* p = static_cast<const BeepSetParams*>(irp->currentStack.systemBuffer);
        if (dev && dev->deviceExtension) {
            auto* ext = static_cast<BeepDeviceExt*>(dev->deviceExtension);
            ext->lastFreqHz = p->frequencyHz;
            ext->lastDurationMs = p->durationMs;
            ext->beepCount++;
        }
        irp->ioStatus.status = 0;
        irp->ioStatus.information = p->frequencyHz;
        IoCompleteRequest(irp, 0);
        return 0;
    }
    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, sizeof(BeepDeviceExt), "\\Device\\Beep", micant::abi::MICA_FILE_DEVICE_BEEP, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_CREATE]         = &BeepCreateClose;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_CLOSE]          = &BeepCreateClose;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &BeepDeviceControl;

    DbgPrint("[beep.sys] DriverEntry OK -> Registered \\Device\\Beep (IOCTL_BEEP_SET ready)!");
    return 0;
}
