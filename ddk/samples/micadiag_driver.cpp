/**
 * @file micadiag_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Diagnostics Driver (C:\Windows\System32\drivers\micadiag.sys)
 *
 * Exercises the expanded Milestone 45 ntoskrnl.exe PE32+ IAT WDK + HAL export surface in Ring 0:
 *   DbgPrint, IoCreateDevice, IoDeleteDevice, IoCompleteRequest, ExAllocatePoolWithTag,
 *   ExAllocatePool2, ExFreePool, KeQuerySystemTime, MmGetPhysicalAddress,
 *   KeGetCurrentIrql, KeRaiseIrql, KeLowerIrql, KeInsertQueueDpc, SeSinglePrivilegeCheck,
 *   KeStallExecutionProcessor, KeQueryPerformanceCounter, HalGetBusDataByOffset,
 *   HalAllocateCommonBuffer, HalFreeCommonBuffer, MmMapIoSpace, MmUnmapIoSpace,
 *   IoConnectInterrupt, IoDisconnectInterrupt, & HalRequestIpi.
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
__declspec(dllimport) void     KeStallExecutionProcessor(uint32_t microseconds) noexcept;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t* outFreq) noexcept;
__declspec(dllimport) uint32_t HalGetBusDataByOffset(uint32_t bus, uint32_t slot, void* buf, uint32_t offset, uint32_t len) noexcept;
__declspec(dllimport) void*    HalAllocateCommonBuffer(uint32_t lengthBytes, uint64_t* outPhys) noexcept;
__declspec(dllimport) void     HalFreeCommonBuffer(uint32_t lengthBytes, uint64_t physAddr, void* virtAddr) noexcept;
__declspec(dllimport) void*    MmMapIoSpace(uint64_t physAddr, size_t sizeBytes) noexcept;
__declspec(dllimport) void     MmUnmapIoSpace(void* virtAddr, size_t sizeBytes) noexcept;
__declspec(dllimport) int32_t  IoConnectInterrupt(
    void** outObj, micant::abi::MicaDriverIsrFn isr, void* ctx, uint32_t reqVec, uint32_t* outVec
) noexcept;
__declspec(dllimport) void     IoDisconnectInterrupt(void* intObj) noexcept;
__declspec(dllimport) void     HalRequestIpi(uint32_t vector) noexcept;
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

struct DiagHalIsrCtx {
    volatile uint32_t fireCount{0};
    volatile uint32_t observedIrql{0};
};

uint8_t DiagHalIsrRoutine(void* /*interruptObj*/, void* serviceContext) noexcept {
    if (!serviceContext) return 0u;
    auto* c = static_cast<DiagHalIsrCtx*>(serviceContext);
    c->observedIrql = static_cast<uint32_t>(KeGetCurrentIrql());
    c->fireCount    = c->fireCount + 1u;
    return 1u; // Handled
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

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_HAL_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaHalAuditReply)) {
        auto* out = static_cast<micant::abi::MicaHalAuditReply*>(irp->currentStack.systemBuffer);
        out->magic = 0x48414C35u; // 'HAL5'
        out->reserved = 0u;

        // 1. PCI Config Space audit via HalGetBusDataByOffset
        uint32_t id0 = 0xFFFFFFFFu;
        (void)HalGetBusDataByOffset(0u, 0u, &id0, 0u, 4u);
        out->pciVendor00 = static_cast<uint16_t>(id0 & 0xFFFFu);
        out->pciDevice00 = static_cast<uint16_t>((id0 >> 16) & 0xFFFFu);
        uint32_t devFound = 0u;
        for (uint32_t slot = 0u; slot < 32u; ++slot) {
            uint32_t id = 0xFFFFFFFFu;
            if (HalGetBusDataByOffset(0u, slot, &id, 0u, 4u) == 4u) {
                uint16_t v = static_cast<uint16_t>(id & 0xFFFFu);
                if (v != 0xFFFFu && v != 0x0000u) devFound++;
            }
        }
        out->pciDevicesFound = devFound;

        // 2. KeQueryPerformanceCounter + KeStallExecutionProcessor(5000 us)
        uint64_t qpf = 0;
        uint64_t t0 = KeQueryPerformanceCounter(&qpf);
        KeStallExecutionProcessor(5000u);
        uint64_t t1 = KeQueryPerformanceCounter(nullptr);
        uint64_t dq = (t1 > t0) ? (t1 - t0) : 0ULL;
        out->qpcFrequency    = qpf;
        out->qpcDelta        = dq;
        out->stallMeasuredUs = (qpf >= 1000000ULL) ? static_cast<uint32_t>(dq / (qpf / 1000000ULL)) : 0u;

        // 3. Contiguous < 4 GiB HalAllocateCommonBuffer (8 KiB) + readback + zero-leak free
        uint64_t dmaPhys = 0;
        void* dmaVa = HalAllocateCommonBuffer(8192u, &dmaPhys);
        out->dmaPhysAddr = dmaPhys;
        out->dmaVirtAddr = reinterpret_cast<uint64_t>(dmaVa);
        uint32_t dmaOk = 0u;
        if (dmaVa && dmaPhys != 0 && dmaPhys < 0x100000000ULL) {
            auto* bytes = static_cast<volatile uint8_t*>(dmaVa);
            bytes[0] = 0x4Du; bytes[4095] = 0x49u; bytes[4096] = 0x43u; bytes[8191] = 0x41u;
            if (bytes[0] == 0x4Du && bytes[4095] == 0x49u && bytes[4096] == 0x43u && bytes[8191] == 0x41u) {
                dmaOk = 1u;
            }
            HalFreeCommonBuffer(8192u, dmaPhys, dmaVa);
        }
        out->dmaReadbackOk = dmaOk;

        // 4. MmMapIoSpace(HPET @ 0xFED00000, 4096) + GCAP_ID read + zero-leak MmUnmapIoSpace
        out->mmioMapOk       = 0u;
        out->mmioHpetGcapLow = 0u;
        if (void* hpetVa = MmMapIoSpace(0xFED00000ULL, 4096u)) {
            uint32_t gcapLo = *reinterpret_cast<const volatile uint32_t*>(hpetVa);
            out->mmioHpetGcapLow = gcapLo;
            out->mmioMapOk       = (gcapLo != 0u && gcapLo != 0xFFFFFFFFu) ? 1u : 0u;
            MmUnmapIoSpace(hpetVa, 4096u);
        }

        // 5. Dynamic IoConnectInterrupt -> Live Hardware Local APIC Self-IPI -> ISR at CR8 DIRQL -> IoDisconnectInterrupt
        DiagHalIsrCtx isrCtx{};
        void* hInt = nullptr;
        uint32_t assignedVec = 0u;
        int32_t connSt = IoConnectInterrupt(&hInt, &DiagHalIsrRoutine, &isrCtx, 0u, &assignedVec);
        out->dynVector          = assignedVec;
        out->dynIsrFiredCount   = 0u;
        out->dynIsrObservedIrql = 0u;
        out->dynDisconnectOk    = 0u;
        if (connSt == 0 && hInt != nullptr && assignedVec >= 0x50u && assignedVec < 0x60u) {
            HalRequestIpi(assignedVec);
            HalRequestIpi(assignedVec);
            out->dynIsrFiredCount   = isrCtx.fireCount;
            out->dynIsrObservedIrql = isrCtx.observedIrql;
            IoDisconnectInterrupt(hInt);
            out->dynDisconnectOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaHalAuditReply);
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
    DbgPrint("[micadiag.sys] DriverEntry OK -> Registered \\Device\\MicaDiag (24 WDK+HAL ntoskrnl.exe IAT exports bound)!");
    return 0;
}
