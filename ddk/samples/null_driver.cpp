/**
 * @file null_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Driver (C:\Windows\System32\drivers\null.sys)
 *
 * Dynamically imports Ring-0 services from ntoskrnl.exe via authentic PE32+ IAT
 * (IoCreateDevice, IoCompleteRequest, DbgPrint), registers \Device\Null, and
 * handles IRP_MJ_CREATE / IRP_MJ_CLOSE / IRP_MJ_READ / IRP_MJ_WRITE in Ring 0.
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

int32_t NullCreateClose(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    irp->ioStatus.status = 0;
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return 0;
}

int32_t NullRead(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    // Reading \Device\Null returns EOF (0 bytes) just like Windows NT null.sys
    irp->ioStatus.status = 0;
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return 0;
}

int32_t NullWrite(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    // Writing to \Device\Null discards payload and reports full input length written
    irp->ioStatus.status = 0;
    irp->ioStatus.information = irp->currentStack.inputLength;
    IoCompleteRequest(irp, 0);
    return 0;
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\Null", micant::abi::MICA_FILE_DEVICE_NULL, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_CREATE] = &NullCreateClose;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_CLOSE]  = &NullCreateClose;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_READ]   = &NullRead;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_WRITE]  = &NullWrite;

    DbgPrint("[null.sys] DriverEntry OK -> Registered \\Device\\Null via ntoskrnl.exe IAT!");
    return 0;
}
