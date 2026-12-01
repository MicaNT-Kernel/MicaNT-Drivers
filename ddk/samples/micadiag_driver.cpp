/**
 * @file micadiag_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Diagnostics Driver (C:\Windows\System32\drivers\micadiag.sys)
 *
 * Exercises the full ntoskrnl.exe PE32+ IAT export set in Ring 0:
 *   DbgPrint, IoCreateDevice, IoCompleteRequest, ExAllocatePoolWithTag,
 *   ExFreePool, KeQuerySystemTime, and MmGetPhysicalAddress.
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
__declspec(dllimport) void*    ExAllocatePoolWithTag(uint32_t poolType, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) void     ExFreePool(void* ptr) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;
__declspec(dllimport) uint64_t MmGetPhysicalAddress(const void* va) noexcept;
}

namespace {

struct DiagPingReply {
    uint64_t driverPhysAddr;
    uint64_t timestampTsc;
    uint32_t magic;
    uint32_t poolOk;
};

int32_t DiagDeviceControl(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_PING &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(DiagPingReply)) {
        auto* out = static_cast<DiagPingReply*>(irp->currentStack.systemBuffer);
        void* scratch = ExAllocatePoolWithTag(0, 64, 0x67616944u); // 'Diag'
        out->driverPhysAddr = MmGetPhysicalAddress(reinterpret_cast<const void*>(dev->driverObject->driverStart));
        out->timestampTsc   = KeQuerySystemTime();
        out->magic          = 0x4D494341u; // 'MICA'
        out->poolOk         = (scratch != nullptr) ? 1u : 0u;
        if (scratch) ExFreePool(scratch);
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(DiagPingReply);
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
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MicaDiag", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &DiagDeviceControl;
    DbgPrint("[micadiag.sys] DriverEntry OK -> Registered \\Device\\MicaDiag (7/7 ntoskrnl exports bound)!");
    return 0;
}
