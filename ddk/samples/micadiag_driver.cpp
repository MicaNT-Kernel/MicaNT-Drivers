/**
 * @file micadiag_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Diagnostics Driver (C:\Windows\System32\drivers\micadiag.sys)
 *
 * Exercises the expanded Milestone 39 ntoskrnl.exe PE32+ IAT WDK export surface in Ring 0:
 *   DbgPrint, IoCreateDevice, IoDeleteDevice, IoCompleteRequest, ExAllocatePoolWithTag,
 *   ExAllocatePool2, ExFreePool, KeQuerySystemTime, MmGetPhysicalAddress,
 *   KeGetCurrentIrql, KeRaiseIrql, KeLowerIrql, KeInsertQueueDpc, & SeSinglePrivilegeCheck.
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
__declspec(dllimport) void*    ExAllocatePoolWithTag(uint32_t poolType, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) void*    ExAllocatePool2(uint64_t poolFlags, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) void     ExFreePool(void* ptr) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;
__declspec(dllimport) uint64_t MmGetPhysicalAddress(const void* va) noexcept;
__declspec(dllimport) uint8_t  KeGetCurrentIrql() noexcept;
__declspec(dllimport) uint8_t  KeRaiseIrql(uint8_t newIrql) noexcept;
__declspec(dllimport) void     KeLowerIrql(uint8_t newIrql) noexcept;
__declspec(dllimport) int32_t  KeInsertQueueDpc(
    micant::abi::MicaWdkDpcRoutineFn routine,
    void* deferredContext,
    void* sysArg1,
    void* sysArg2
) noexcept;
__declspec(dllimport) int32_t  SeSinglePrivilegeCheck(uint32_t privilegeId) noexcept;
}

namespace {

struct DiagPingReply {
    uint64_t driverPhysAddr;
    uint64_t timestampTsc;
    uint32_t magic;
    uint32_t poolOk;
};

struct DiagDpcCtx {
    volatile uint32_t executed{0};
    volatile uint32_t argEcho{0};
    volatile uint8_t  observedIrql{0xFF};
};

void DiagWdkDpcRoutine(void* deferredContext, void* sysArg1, void* /*sysArg2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagDpcCtx*>(deferredContext);
    c->observedIrql = KeGetCurrentIrql();
    c->argEcho      = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(sysArg1));
    c->executed     = 1u;
}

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

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaWdkAuditReply)) {
        auto* out = static_cast<micant::abi::MicaWdkAuditReply*>(irp->currentStack.systemBuffer);
        auto* p2  = static_cast<uint8_t*>(ExAllocatePool2(0x40ULL, 64, 0x324B4457u)); // 'WDK2'
        bool zeroed = (p2 != nullptr);
        for (size_t i = 0; zeroed && i < 64; ++i) {
            if (p2[i] != 0) zeroed = false;
        }
        if (p2) ExFreePool(p2);

        DiagDpcCtx dpcCtx{};
        uint8_t irqlBefore = KeGetCurrentIrql();
        uint8_t prevIrql   = KeRaiseIrql(2u); // DISPATCH_LEVEL on hardware CR8!
        uint8_t irqlRaised = KeGetCurrentIrql();
        KeInsertQueueDpc(&DiagWdkDpcRoutine, &dpcCtx, reinterpret_cast<void*>(0xD0C39001ULL), nullptr);
        KeLowerIrql(prevIrql); // Must auto-retire DiagWdkDpcRoutine at DISPATCH_LEVEL then restore PASSIVE!
        uint8_t irqlAfter = KeGetCurrentIrql();

        out->driverPhysAddr   = MmGetPhysicalAddress(reinterpret_cast<const void*>(dev->driverObject->driverStart));
        out->magic            = 0x57444B39u; // 'WDK9'
        out->pool2Ok          = zeroed ? 1u : 0u;
        out->irqlBefore       = irqlBefore;
        out->irqlRaised       = irqlRaised;
        out->irqlRestored     = irqlAfter;
        out->dpcIrqlObserved  = dpcCtx.observedIrql;
        out->dpcExecuted      = dpcCtx.executed;
        out->privCheckAllowed = static_cast<uint32_t>(SeSinglePrivilegeCheck(10u)); // SE_LOAD_DRIVER_PRIVILEGE
        out->dpcMagicArg      = dpcCtx.argEcho;
        out->reserved         = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void DiagDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[micadiag.sys] DriverUnload OK -> IoDeleteDevice(\\Device\\MicaDiag) complete!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MicaDiag", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &DiagDeviceControl;
    drv->driverUnload = &DiagDriverUnload;
    DbgPrint("[micadiag.sys] DriverEntry OK -> Registered \\Device\\MicaDiag (14 WDK ntoskrnl.exe IAT exports bound)!");
    return 0;
}
