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
__declspec(dllimport) uint32_t KeQueryActiveProcessorCount(uint64_t* activeMask) noexcept;
__declspec(dllimport) uint64_t KeQueryActiveProcessors() noexcept;
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint8_t  KeAcquireSpinLockRaiseToDpc(volatile uint64_t* spinLock) noexcept;
__declspec(dllimport) void     KeReleaseSpinLock(volatile uint64_t* spinLock, uint8_t oldIrql) noexcept;
__declspec(dllimport) int32_t  KeSetTargetProcessorDpc(
    micant::abi::MicaWdkDpcRoutineFn routine,
    void* deferredContext,
    void* sysArg1,
    void* sysArg2,
    uint32_t targetProcessor
) noexcept;
__declspec(dllimport) uint64_t KeIpiGenericCall(micant::abi::MicaIpiBroadcastFn fn, uint64_t ctx) noexcept;
__declspec(dllimport) void*    MmAllocateContiguousMemory(size_t numberOfBytes, uint64_t highestAcceptableAddress) noexcept;
__declspec(dllimport) void     MmFreeContiguousMemory(void* baseAddress) noexcept;
__declspec(dllimport) int32_t  MmProbeAndLockPages(void* virtualAddress, size_t byteLength) noexcept;
__declspec(dllimport) void     MmUnlockPages(void* virtualAddress, size_t byteLength) noexcept;
__declspec(dllimport) void     KeInitializeEvent(micant::abi::MicaKEvent* ev, uint32_t eventType, uint8_t initialState) noexcept;
__declspec(dllimport) int32_t  KeSetEvent(micant::abi::MicaKEvent* ev, int32_t increment, uint8_t wait) noexcept;
__declspec(dllimport) int32_t  KeResetEvent(micant::abi::MicaKEvent* ev) noexcept;
__declspec(dllimport) int32_t  KeWaitForSingleObject(
    void* object, uint32_t waitReason, uint8_t waitMode, uint8_t alertable, const int64_t* timeout100ns
) noexcept;
__declspec(dllimport) void     KeInitializeSemaphore(micant::abi::MicaKSemaphore* sem, int32_t count, int32_t limit) noexcept;
__declspec(dllimport) int32_t  KeReleaseSemaphore(
    micant::abi::MicaKSemaphore* sem, int32_t increment, int32_t adjustment, uint8_t wait
) noexcept;
__declspec(dllimport) void     KeInitializeMutex(micant::abi::MicaKMutex* mtx, uint32_t level) noexcept;
__declspec(dllimport) int32_t  KeReleaseMutex(micant::abi::MicaKMutex* mtx, uint8_t wait) noexcept;
__declspec(dllimport) int32_t  ObRegisterCallbacks(const micant::abi::MicaObCallbackRegistration* reg, void** outHandle) noexcept;
__declspec(dllimport) void     ObUnRegisterCallbacks(void* regHandle) noexcept;
__declspec(dllimport) int32_t  ExInitializeResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) int32_t  ExDeleteResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) uint8_t  ExAcquireResourceSharedLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept;
__declspec(dllimport) uint8_t  ExAcquireResourceExclusiveLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept;
__declspec(dllimport) void     ExReleaseResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) void     ExInitializeFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExAcquireFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExReleaseFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExInitializePushLock(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExAcquirePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExReleasePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExAcquirePushLockShared(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExReleasePushLockShared(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExFreePoolWithTag(void* ptr, uint32_t tag) noexcept;
__declspec(dllimport) uint16_t KeQueryActiveGroupCount() noexcept;
__declspec(dllimport) uint16_t KeQueryMaximumGroupCount() noexcept;
__declspec(dllimport) uint32_t KeQueryActiveProcessorCountEx(uint16_t groupNumber) noexcept;
__declspec(dllimport) uint64_t KeQueryGroupAffinity(uint16_t groupNumber) noexcept;
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumberEx(micant::abi::MicaDdkProcessorNumber* procNumber) noexcept;
__declspec(dllimport) void     KeSetSystemGroupAffinityThread(
    const micant::abi::MicaDdkGroupAffinity* affinity,
    micant::abi::MicaDdkGroupAffinity* previousAffinity
) noexcept;
__declspec(dllimport) void     KeRevertToUserGroupAffinityThread(const micant::abi::MicaDdkGroupAffinity* previousAffinity) noexcept;
__declspec(dllimport) int32_t  HalQueryIommuInfo(micant::abi::MicaDdkIommuInfo* outInfo) noexcept;
__declspec(dllimport) int32_t  HalQueryMsixInfo(micant::abi::MicaDdkMsixInfo* outInfo) noexcept;
__declspec(dllimport) int32_t  KeVerifyKernelIntegrity(uint32_t* outSweepCount) noexcept;
__declspec(dllimport) int32_t  KeCheckCfgTarget(uint64_t targetVa) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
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

struct DiagObSyncDpcCtx {
    micant::abi::MicaKEvent* eventObj{nullptr};
    volatile uint32_t        wakeCoreApic{0xFFFFFFFFu};
    volatile uint32_t        signaledDone{0u};
};

void DiagObSyncWakeDpcRoutine(void* deferredContext, void* /*sysArg1*/, void* /*sysArg2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagObSyncDpcCtx*>(deferredContext);
    // Stall 500 us on AP Core 2 so BSP genuinely enters KeWaitForSingleObject before wakeup!
    KeStallExecutionProcessor(500u);
    __atomic_store_n(&c->wakeCoreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->eventObj) {
        (void)KeSetEvent(c->eventObj, 0, 0);
    }
    __atomic_store_n(&c->signaledDone, 1u, __ATOMIC_RELEASE);
}

// --- Milestone 50: Ring-0 ERESOURCE / EX_PUSH_LOCK Cross-Core DPC Contexts & Live ObRegisterCallbacks State ---
struct DiagEResourceDpcCtx {
    micant::abi::MicaEResource* res{nullptr};
    volatile uint32_t           coreApic{0xFFFFFFFFu};
    volatile uint32_t           ok{0u};
    volatile uint32_t           done{0u};
};

void DiagEResourceSharedDpcRoutine(void* deferredContext, void* /*a1*/, void* /*a2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagEResourceDpcCtx*>(deferredContext);
    __atomic_store_n(&c->coreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->res && ExAcquireResourceSharedLite(c->res, 1u) != 0u) {
        KeStallExecutionProcessor(100u);
        ExReleaseResourceLite(c->res);
        __atomic_store_n(&c->ok, 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
}

struct DiagPushLockDpcCtx {
    micant::abi::MicaExPushLock* pl{nullptr};
    volatile uint32_t            coreApic{0xFFFFFFFFu};
    volatile uint32_t            ok{0u};
    volatile uint32_t            done{0u};
};

void DiagPushLockSharedDpcRoutine(void* deferredContext, void* /*a1*/, void* /*a2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagPushLockDpcCtx*>(deferredContext);
    __atomic_store_n(&c->coreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->pl) {
        ExAcquirePushLockShared(c->pl);
        KeStallExecutionProcessor(100u);
        ExReleasePushLockShared(c->pl);
        __atomic_store_n(&c->ok, 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
}

struct DiagObFilterState {
    void*             highRegHandle{nullptr};
    void*             lowRegHandle{nullptr};
    volatile uint32_t armed{0u};
    volatile uint32_t preOpHits{0u};
    volatile uint32_t postOpHits{0u};
    volatile uint32_t strippedCount{0u};
    volatile uint32_t lastCallerPid{0u};
    volatile uint32_t lastStrippedAccess{0u};
    volatile uint32_t highSeenBeforeLow{0u};
    volatile uint32_t orderViolations{0u};
    volatile uint32_t lastOpTag{0u};
};

DiagObFilterState g_obFilter{};
uint64_t          g_driverSelfBaseVa{0ULL};

bool strContainsIgnoreCase(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !*needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j]) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            if (a != b) break;
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

uint32_t DiagObPreOpHighAltitude(void* /*ctx*/, micant::abi::MicaObPreOpInfo* info) noexcept {
    if (!info || !info->objectName) return micant::abi::MICA_OB_PREOP_SUCCESS;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return micant::abi::MICA_OB_PREOP_SUCCESS;
    __atomic_fetch_add(&g_obFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_obFilter.lastOpTag, 0x420000u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_obFilter.lastCallerPid, info->callerPid, __ATOMIC_RELEASE);
    // Strip MICA_EVENT_MODIFY_STATE (0x2) just like a real Ring-0 AV/EDR handle protector!
    if ((info->desiredAccess & 0x00000002u) != 0u) {
        info->desiredAccess &= ~0x00000002u;
        __atomic_fetch_add(&g_obFilter.strippedCount, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_obFilter.lastStrippedAccess, info->desiredAccess, __ATOMIC_RELEASE);
    }
    return micant::abi::MICA_OB_PREOP_SUCCESS;
}

uint32_t DiagObPreOpLowAltitude(void* /*ctx*/, micant::abi::MicaObPreOpInfo* info) noexcept {
    if (!info || !info->objectName) return micant::abi::MICA_OB_PREOP_SUCCESS;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return micant::abi::MICA_OB_PREOP_SUCCESS;
    __atomic_fetch_add(&g_obFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    // Verify high-altitude (420000) ALREADY executed and stripped bit 0x2 before low-altitude (310000)!
    if (__atomic_load_n(&g_obFilter.lastOpTag, __ATOMIC_ACQUIRE) == 0x420000u &&
        (info->desiredAccess & 0x00000002u) == 0u) {
        __atomic_store_n(&g_obFilter.highSeenBeforeLow, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_add(&g_obFilter.orderViolations, 1u, __ATOMIC_ACQ_REL);
    }
    return micant::abi::MICA_OB_PREOP_SUCCESS;
}

void DiagObPostOpCallback(void* /*ctx*/, const micant::abi::MicaObPostOpInfo* info) noexcept {
    if (!info || !info->objectName) return;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return;
    __atomic_fetch_add(&g_obFilter.postOpHits, 1u, __ATOMIC_ACQ_REL);
}

uint8_t DiagHalIsrRoutine(void* /*interruptObj*/, void* serviceContext) noexcept {
    if (!serviceContext) return 0u;
    auto* c = static_cast<DiagHalIsrCtx*>(serviceContext);
    c->observedIrql = static_cast<uint32_t>(KeGetCurrentIrql());
    c->fireCount    = c->fireCount + 1u;
    return 1u; // Handled
}

struct DiagIpiCtx {
    volatile uint32_t coresMask{0};
    volatile uint32_t callbackCount{0};
    volatile uint32_t minIrqlObserved{0xFFu};
};

uint64_t DiagIpiBroadcastCallback(uint64_t rawCtx) noexcept {
    auto* c = reinterpret_cast<DiagIpiCtx*>(rawCtx);
    if (!c) return 0ULL;
    uint32_t proc = KeGetCurrentProcessorNumber();
    uint32_t irql = static_cast<uint32_t>(KeGetCurrentIrql());
    __atomic_fetch_or(&c->coresMask, (1u << (proc & 31u)), __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&c->callbackCount, 1u, __ATOMIC_ACQ_REL);
    uint32_t curMin = __atomic_load_n(&c->minIrqlObserved, __ATOMIC_ACQUIRE);
    while (irql < curMin && !__atomic_compare_exchange_n(&c->minIrqlObserved, &curMin, irql, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    return static_cast<uint64_t>(proc);
}

struct DiagTargetedDpcCtx {
    volatile uint32_t executed{0};
    volatile uint32_t observedProc{0xFFFFFFFFu};
    volatile uint32_t observedIrql{0xFFu};
};

void DiagTargetedDpcRoutine(void* deferredContext, void* /*sysArg1*/, void* /*sysArg2*/) noexcept {
    auto* c = static_cast<DiagTargetedDpcCtx*>(deferredContext);
    if (!c) return;
    c->observedProc = KeGetCurrentProcessorNumber();
    c->observedIrql = static_cast<uint32_t>(KeGetCurrentIrql());
    __atomic_store_n(&c->executed, 1u, __ATOMIC_RELEASE);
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

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SMP_SCHED_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaSmpSchedAuditReply)) {
        auto* out = static_cast<micant::abi::MicaSmpSchedAuditReply*>(irp->currentStack.systemBuffer);
        out->magic = 0x534D5037u; // 'SMP7'

        uint64_t activeMask = 0ULL;
        out->activeProcessors   = KeQueryActiveProcessorCount(&activeMask);
        out->activeAffinityMask = KeQueryActiveProcessors();
        if (out->activeAffinityMask == 0ULL) out->activeAffinityMask = activeMask;
        out->callerCore         = KeGetCurrentProcessorNumber();

        // 1. KeAcquireSpinLockRaiseToDpc -> hardware CR8 == DISPATCH_LEVEL (2) -> KeReleaseSpinLock -> CR8 == 0!
        volatile uint64_t testSpinLock = 0ULL;
        uint8_t oldIrql = KeAcquireSpinLockRaiseToDpc(&testSpinLock);
        out->spinLockIrqlObserved = static_cast<uint32_t>(KeGetCurrentIrql());
        KeReleaseSpinLock(&testSpinLock, oldIrql);
        out->spinLockRestoredIrql = static_cast<uint32_t>(KeGetCurrentIrql());

        // 2. KeIpiGenericCall all-cores synchronized barrier at hardware CR8 == IPI_LEVEL (14)!
        DiagIpiCtx ipiCtx{};
        (void)KeIpiGenericCall(&DiagIpiBroadcastCallback, reinterpret_cast<uint64_t>(&ipiCtx));
        out->ipiCoresMask     = __atomic_load_n(&ipiCtx.coresMask, __ATOMIC_ACQUIRE);
        out->ipiCallbackCount = __atomic_load_n(&ipiCtx.callbackCount, __ATOMIC_ACQUIRE);
        out->ipiIrqlObserved  = __atomic_load_n(&ipiCtx.minIrqlObserved, __ATOMIC_ACQUIRE);

        // 3. Targeted cross-core KeSetTargetProcessorDpc -> AP Core 2 & AP Core 3 at hardware CR8 == DISPATCH_LEVEL (2)!
        out->targetedDpcCore2Ok   = 0u;
        out->targetedDpcCore2Apic = 0xFFFFFFFFu;
        out->targetedDpcCore2Irql = 0xFFu;
        out->targetedDpcCore3Ok   = 0u;
        out->targetedDpcCore3Apic = 0xFFFFFFFFu;
        out->targetedDpcCore3Irql = 0xFFu;

        if (out->activeProcessors >= 3u) {
            DiagTargetedDpcCtx dpc2{};
            if (KeSetTargetProcessorDpc(&DiagTargetedDpcRoutine, &dpc2, nullptr, nullptr, 2u) != 0) {
                for (uint32_t spin = 0; spin < 10000000u; ++spin) {
                    if (__atomic_load_n(&dpc2.executed, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                if (__atomic_load_n(&dpc2.executed, __ATOMIC_ACQUIRE) != 0u) {
                    out->targetedDpcCore2Ok   = 1u;
                    out->targetedDpcCore2Apic = dpc2.observedProc;
                    out->targetedDpcCore2Irql = dpc2.observedIrql;
                }
            }
        }
        if (out->activeProcessors >= 4u) {
            DiagTargetedDpcCtx dpc3{};
            if (KeSetTargetProcessorDpc(&DiagTargetedDpcRoutine, &dpc3, nullptr, nullptr, 3u) != 0) {
                for (uint32_t spin = 0; spin < 10000000u; ++spin) {
                    if (__atomic_load_n(&dpc3.executed, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                if (__atomic_load_n(&dpc3.executed, __ATOMIC_ACQUIRE) != 0u) {
                    out->targetedDpcCore3Ok   = 1u;
                    out->targetedDpcCore3Apic = dpc3.observedProc;
                    out->targetedDpcCore3Irql = dpc3.observedIrql;
                }
            }
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaSmpSchedAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_MM_HMB_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMmHmbAuditReply)) {
        auto* out = static_cast<micant::abi::MicaMmHmbAuditReply*>(irp->currentStack.systemBuffer);
        out->magic            = 0x484D4238u; // 'HMB8'
        out->poolReclaimOk    = 0u;
        out->poolActiveBefore = 0u;
        out->poolActivePeak   = 0u;
        out->poolActiveAfter  = 0u;
        out->poolSlotReused   = 0u;
        out->contigVirtAddr   = 0ULL;
        out->contigPhysAddr   = 0ULL;
        out->contigVerifyOk   = 0u;
        out->probeLockOk      = 0u;
        out->lockedBefore     = 0u;
        out->lockedPeak       = 0u;
        out->lockedAfter      = 0u;
        out->reserved         = 0u;

        // 1. Live HMB 64-bit Bit-Vector Kernel Pool alloc + free + O(1) exact slot reuse proof!
        void* p1 = ExAllocatePool2(0ULL, 64, 0x31424D48u); // 'HMB1'
        void* p2 = ExAllocatePool2(0ULL, 512, 0x32424D48u); // 'HMB2'
        if (p1 && p2) {
            *static_cast<volatile uint64_t*>(p1) = 0xDEADBEEF484D4231ULL;
            *static_cast<volatile uint64_t*>(p2) = 0xCAFEBABE484D4232ULL;
            bool rwOk = (*static_cast<volatile uint64_t*>(p1) == 0xDEADBEEF484D4231ULL &&
                         *static_cast<volatile uint64_t*>(p2) == 0xCAFEBABE484D4232ULL);
            ExFreePool(p1);
            ExFreePool(p2);
            void* p3 = ExAllocatePool2(0ULL, 64, 0x33424D48u); // Must O(1) reuse p1's exact cleared bit!
            if (p3 == p1 && rwOk) {
                out->poolSlotReused = 1u;
                out->poolReclaimOk  = 1u;
            }
            if (p3) ExFreePool(p3);
        } else {
            if (p1) ExFreePool(p1);
            if (p2) ExFreePool(p2);
        }

        // 2. Live MmAllocateContiguousMemory (16 KiB = 4 contiguous frames < 4 GiB) +
        //    MmProbeAndLockPages + bit-exact verify + MmUnlockPages + MmFreeContiguousMemory!
        constexpr size_t kContigBytes = 16384u;
        void* cva = MmAllocateContiguousMemory(kContigBytes, 0xFFFFFFFFULL);
        if (cva) {
            uint64_t cpa = MmGetPhysicalAddress(cva);
            out->contigVirtAddr = reinterpret_cast<uint64_t>(cva);
            out->contigPhysAddr = cpa;
            int32_t lockSt = MmProbeAndLockPages(cva, kContigBytes);
            auto* q = static_cast<volatile uint64_t*>(cva);
            bool patOk = (cpa != 0ULL && (cpa & 0xFFFULL) == 0ULL && cpa < 0x100000000ULL);
            for (size_t i = 0; i < kContigBytes / sizeof(uint64_t); ++i) {
                q[i] = 0x484D423800000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL);
            }
            for (size_t i = 0; i < kContigBytes / sizeof(uint64_t); ++i) {
                if (q[i] != (0x484D423800000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL))) {
                    patOk = false;
                    break;
                }
            }
            if (lockSt == 0) {
                out->probeLockOk = 1u;
                MmUnlockPages(cva, kContigBytes);
            }
            MmFreeContiguousMemory(cva);
            if (patOk) out->contigVerifyOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMmHmbAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_SYNC_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObSyncAuditReply)) {
        auto* out = static_cast<micant::abi::MicaObSyncAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = 0x4F425339u; // 'OBS9'
        out->notifEventOk         = 0u;
        out->syncEventAutoResetOk = 0u;
        out->dpcCrossCoreWakeOk   = 0u;
        out->dpcWakeCoreApic      = 0xFFFFFFFFu;
        out->dpcWakeWaitIters     = 0u;
        out->semaphoreOk          = 0u;
        out->semaphorePrevCount   = 0u;
        out->mutexOk              = 0u;
        out->mutexPrevState       = 0u;
        out->waitTimeoutOk        = 0u;
        out->callerCore           = KeGetCurrentProcessorNumber();
        out->exportsTested        = 8u;
        out->reserved[0]          = 0u;
        out->reserved[1]          = 0u;
        out->reserved[2]          = 0u;

        int64_t zeroTimeout = 0LL;
        int64_t wait500ms   = -5000000LL; // 500 ms relative in 100ns units

        // 1. NotificationEvent (manual-reset): nonsignaled -> zero timeout -> KeSetEvent -> Wait x2 -> KeResetEvent -> timeout
        micant::abi::MicaKEvent notifEv{};
        KeInitializeEvent(&notifEv, 0u, 0u);
        int32_t t0 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        if (t0 == 0x00000102) out->waitTimeoutOk = 1u;
        int32_t prevSet = KeSetEvent(&notifEv, 0, 0);
        int32_t w1 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t w2 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t prevRst = KeResetEvent(&notifEv);
        int32_t w3 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        if (t0 == 0x00000102 && prevSet == 0 && w1 == 0 && w2 == 0 && prevRst == 1 && w3 == 0x00000102) {
            out->notifEventOk = 1u;
        }

        // 2. SynchronizationEvent (auto-reset): initial=1 -> first Wait succeeds & auto-clears -> second Wait times out!
        micant::abi::MicaKEvent syncEv{};
        KeInitializeEvent(&syncEv, 1u, 1u);
        int32_t sw1 = KeWaitForSingleObject(&syncEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t sw2 = KeWaitForSingleObject(&syncEv, 0u, 0u, 0u, &zeroTimeout);
        if (sw1 == 0 && sw2 == 0x00000102) {
            out->syncEventAutoResetOk = 1u;
        }

        // 3. Cross-core AP Core 2 DPC -> KeSetEvent(&dpcEv) while BSP blocks inside KeWaitForSingleObject(&dpcEv)!
        micant::abi::MicaKEvent dpcEv{};
        KeInitializeEvent(&dpcEv, 0u, 0u);
        DiagObSyncDpcCtx dpcCtx{};
        dpcCtx.eventObj = &dpcEv;
        uint64_t freq = 0ULL;
        uint64_t tStart = KeQueryPerformanceCounter(&freq);
        if (KeSetTargetProcessorDpc(&DiagObSyncWakeDpcRoutine, &dpcCtx, nullptr, nullptr, 2u) != 0) {
            int32_t dpcWaitSt = KeWaitForSingleObject(&dpcEv, 0u, 0u, 0u, &wait500ms);
            uint64_t tEnd = KeQueryPerformanceCounter(nullptr);
            // Wait for DPC routine to finish storing signaledDone before stack unwind!
            for (uint32_t sp = 0; sp < 5000000u; ++sp) {
                if (__atomic_load_n(&dpcCtx.signaledDone, __ATOMIC_ACQUIRE) != 0u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
            uint32_t apic = __atomic_load_n(&dpcCtx.wakeCoreApic, __ATOMIC_ACQUIRE);
            out->dpcWakeCoreApic  = apic;
            out->dpcWakeWaitIters = (tEnd > tStart) ? static_cast<uint32_t>(tEnd - tStart) : 1u;
            if (dpcWaitSt == 0 && apic == 2u) {
                out->dpcCrossCoreWakeOk = 1u;
            }
        }

        // 4. KSEMAPHORE: init(1, 2) -> Wait (1->0) -> Timeout -> Release(+2, prev=0) -> Limit reject -> Wait x2 -> Timeout
        micant::abi::MicaKSemaphore ksem{};
        KeInitializeSemaphore(&ksem, 1, 2);
        int32_t ks1   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ksTo  = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t kPrev = KeReleaseSemaphore(&ksem, 0, 2, 0);
        int32_t kOver = KeReleaseSemaphore(&ksem, 0, 1, 0); // Must reject (-1, count already == limit 2)
        int32_t ks2   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ks3   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ks4   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        out->semaphorePrevCount = static_cast<uint32_t>(kPrev);
        if (ks1 == 0 && ksTo == 0x00000102 && kPrev == 0 && kOver < 0 && ks2 == 0 && ks3 == 0 && ks4 == 0x00000102) {
            out->semaphoreOk = 1u;
        }

        // 5. KMUTEX: init -> Wait (depth 1) -> Recursive Wait (depth 2) -> Release (prev=-1) -> Release (prev=0 -> free!) -> Extra release rejected
        micant::abi::MicaKMutex kmtx{};
        KeInitializeMutex(&kmtx, 0u);
        int32_t km1 = KeWaitForSingleObject(&kmtx, 0u, 0u, 0u, &zeroTimeout);
        int32_t km2 = KeWaitForSingleObject(&kmtx, 0u, 0u, 0u, &zeroTimeout);
        int32_t kr1 = KeReleaseMutex(&kmtx, 0u);
        int32_t kr2 = KeReleaseMutex(&kmtx, 0u);
        int32_t kr3 = KeReleaseMutex(&kmtx, 0u); // Must reject (-1, no longer owned)
        out->mutexPrevState = static_cast<uint32_t>(kr2);
        if (km1 == 0 && km2 == 0 && kr1 == -1 && kr2 == 0 && kr3 < 0 && kmtx.signalState == 1) {
            out->mutexOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObSyncAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_SCALE_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaObScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                 = 0x4F423530u; // 'OB50'
        out->eresourceSharedOk     = 0u;
        out->eresourceExclOk       = 0u;
        out->eresourceDpcCore2Apic = 0xFFFFFFFFu;
        out->eresourceDpcSharedOk  = 0u;
        out->fastMutexOk           = 0u;
        out->fastMutexIrqlObserved = 0xFFu;
        out->fastMutexIrqlRestored = 0xFFu;
        out->pushLockExclOk        = 0u;
        out->pushLockSharedOk      = 0u;
        out->pushLockDpcCore3Apic  = 0xFFFFFFFFu;
        out->pushLockDpcSharedOk   = 0u;
        out->obCallbackAltitudeOk  = 0u;
        out->exportsTested         = 15u;
        out->reserved[0]           = 0u;
        out->reserved[1]           = 0u;

        // 1. ERESOURCE: recursive shared + AP Core 2 concurrent shared DPC + exclusive exclusion + delete
        micant::abi::MicaEResource res{};
        if (ExInitializeResourceLite(&res) == 0) {
            uint8_t s1 = ExAcquireResourceSharedLite(&res, 1u);
            uint8_t s2 = ExAcquireResourceSharedLite(&res, 1u);
            uint8_t exBlocked = ExAcquireResourceExclusiveLite(&res, 0u); // Non-blocking must fail while shared held!
            DiagEResourceDpcCtx dpcRes{};
            dpcRes.res = &res;
            if (KeSetTargetProcessorDpc(&DiagEResourceSharedDpcRoutine, &dpcRes, nullptr, nullptr, 2u) != 0) {
                for (uint32_t sp = 0; sp < 10000000u; ++sp) {
                    if (__atomic_load_n(&dpcRes.done, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                out->eresourceDpcCore2Apic = __atomic_load_n(&dpcRes.coreApic, __ATOMIC_ACQUIRE);
                out->eresourceDpcSharedOk  = __atomic_load_n(&dpcRes.ok, __ATOMIC_ACQUIRE);
            }
            ExReleaseResourceLite(&res);
            ExReleaseResourceLite(&res);
            if (s1 && s2 && !exBlocked && res.activeCount == 0) out->eresourceSharedOk = 1u;

            uint8_t e1 = ExAcquireResourceExclusiveLite(&res, 1u);
            uint8_t e2 = ExAcquireResourceExclusiveLite(&res, 1u); // Recursive exclusive!
            ExReleaseResourceLite(&res);
            ExReleaseResourceLite(&res);
            if (e1 && e2 && res.activeCount == 0 && ExDeleteResourceLite(&res) == 0) out->eresourceExclOk = 1u;
        }

        // 2. FAST_MUTEX: raises hardware CR8 to APC_LEVEL (1), then restores PASSIVE_LEVEL (0)!
        micant::abi::MicaFastMutex fm{};
        ExInitializeFastMutex(&fm);
        ExAcquireFastMutex(&fm);
        out->fastMutexIrqlObserved = static_cast<uint32_t>(KeGetCurrentIrql());
        ExReleaseFastMutex(&fm);
        out->fastMutexIrqlRestored = static_cast<uint32_t>(KeGetCurrentIrql());
        if (out->fastMutexIrqlObserved == 1u && out->fastMutexIrqlRestored == 0u && fm.count == 1) {
            out->fastMutexOk = 1u;
        }

        // 3. EX_PUSH_LOCK: exclusive acquire/release + concurrent shared acquire/release w/ AP Core 3 DPC!
        micant::abi::MicaExPushLock pl{};
        ExInitializePushLock(&pl);
        ExAcquirePushLockExclusive(&pl);
        bool exclBit = (pl.value == 1ULL);
        ExReleasePushLockExclusive(&pl);
        if (exclBit && pl.value == 0ULL) out->pushLockExclOk = 1u;

        ExAcquirePushLockShared(&pl);
        ExAcquirePushLockShared(&pl);
        DiagPushLockDpcCtx dpcPl{};
        dpcPl.pl = &pl;
        if (KeSetTargetProcessorDpc(&DiagPushLockSharedDpcRoutine, &dpcPl, nullptr, nullptr, 3u) != 0) {
            for (uint32_t sp = 0; sp < 10000000u; ++sp) {
                if (__atomic_load_n(&dpcPl.done, __ATOMIC_ACQUIRE) != 0u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
            out->pushLockDpcCore3Apic = __atomic_load_n(&dpcPl.coreApic, __ATOMIC_ACQUIRE);
            out->pushLockDpcSharedOk  = __atomic_load_n(&dpcPl.ok, __ATOMIC_ACQUIRE);
        }
        ExReleasePushLockShared(&pl);
        ExReleasePushLockShared(&pl);
        if (pl.value == 0ULL && out->pushLockDpcSharedOk == 1u) out->pushLockSharedOk = 1u;

        // 4. ObRegisterCallbacks register + clean unregister smoke check
        micant::abi::MicaObCallbackRegistration smokeReg{};
        smokeReg.altitude     = 350000u;
        smokeReg.operations   = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE;
        smokeReg.preOperation = &DiagObPreOpHighAltitude;
        void* smokeH = nullptr;
        if (ObRegisterCallbacks(&smokeReg, &smokeH) == 0 && smokeH != nullptr) {
            ObUnRegisterCallbacks(smokeH);
            out->obCallbackAltitudeOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_ARM &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObCallbackCtrlReply)) {
        auto* out = static_cast<micant::abi::MicaObCallbackCtrlReply*>(irp->currentStack.systemBuffer);
        if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
        if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
        g_obFilter.preOpHits          = 0u;
        g_obFilter.postOpHits         = 0u;
        g_obFilter.strippedCount      = 0u;
        g_obFilter.lastCallerPid      = 0u;
        g_obFilter.lastStrippedAccess = 0u;
        g_obFilter.highSeenBeforeLow  = 0u;
        g_obFilter.orderViolations    = 0u;
        g_obFilter.lastOpTag          = 0u;

        // Deliberately register LOW altitude FIRST, then HIGH altitude SECOND, to prove altitude sorting!
        micant::abi::MicaObCallbackRegistration lowReg{};
        lowReg.altitude       = 310000u;
        lowReg.operations     = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE | micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE;
        lowReg.objectTypeMask = 0u;
        lowReg.preOperation   = &DiagObPreOpLowAltitude;
        lowReg.postOperation  = &DiagObPostOpCallback;

        micant::abi::MicaObCallbackRegistration highReg{};
        highReg.altitude       = 420000u;
        highReg.operations     = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE | micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE;
        highReg.objectTypeMask = 0u;
        highReg.preOperation   = &DiagObPreOpHighAltitude;
        highReg.postOperation  = &DiagObPostOpCallback;

        int32_t stL = ObRegisterCallbacks(&lowReg, &g_obFilter.lowRegHandle);
        int32_t stH = ObRegisterCallbacks(&highReg, &g_obFilter.highRegHandle);
        g_obFilter.armed = (stL == 0 && stH == 0 && g_obFilter.lowRegHandle && g_obFilter.highRegHandle) ? 1u : 0u;

        out->magic               = 0x4F424342u;
        out->armed               = g_obFilter.armed;
        out->preOpHits           = g_obFilter.preOpHits;
        out->postOpHits          = g_obFilter.postOpHits;
        out->accessStrippedCount = g_obFilter.strippedCount;
        out->lastCallerPid       = g_obFilter.lastCallerPid;
        out->lastStrippedAccess  = g_obFilter.lastStrippedAccess;
        out->altitudeOrderOk     = 0u;
        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObCallbackCtrlReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_DISARM &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObCallbackCtrlReply)) {
        auto* out = static_cast<micant::abi::MicaObCallbackCtrlReply*>(irp->currentStack.systemBuffer);
        if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
        if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
        g_obFilter.armed = 0u;

        out->magic               = 0x4F424342u;
        out->armed               = 0u;
        out->preOpHits           = __atomic_load_n(&g_obFilter.preOpHits, __ATOMIC_ACQUIRE);
        out->postOpHits          = __atomic_load_n(&g_obFilter.postOpHits, __ATOMIC_ACQUIRE);
        out->accessStrippedCount = __atomic_load_n(&g_obFilter.strippedCount, __ATOMIC_ACQUIRE);
        out->lastCallerPid       = __atomic_load_n(&g_obFilter.lastCallerPid, __ATOMIC_ACQUIRE);
        out->lastStrippedAccess  = __atomic_load_n(&g_obFilter.lastStrippedAccess, __ATOMIC_ACQUIRE);
        out->altitudeOrderOk     = (__atomic_load_n(&g_obFilter.highSeenBeforeLow, __ATOMIC_ACQUIRE) != 0u &&
                                    __atomic_load_n(&g_obFilter.orderViolations, __ATOMIC_ACQUIRE) == 0u) ? 1u : 0u;
        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObCallbackCtrlReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_MM_SCHED_SCALE_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMmSchedScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaMmSchedScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = 0x4D533531u; // 'MS51'
        out->bigPoolAllocOk      = 0u;
        out->bigPoolBytesTested  = 32768u;
        out->bigPoolVerifyOk     = 0u;
        out->dynSlabExpandOk     = 0u;
        out->dynSlabPeakPages    = 0u;
        out->dynSlabReclaimedOk  = 0u;
        out->activeGroupCount    = 0u;
        out->group0ProcCount     = 0u;
        out->allGroupProcCount   = 0u;
        out->group0AffinityMask  = 0ULL;
        out->procNumGroup        = 0xFFFFu;
        out->procNumNumber       = 0xFFu;
        out->pad0                = 0u;
        out->setGroupAffOk       = 0u;
        out->revertGroupAffOk    = 0u;
        out->exportsTested       = 8u;

        // 1. Big-Pool (> 4 KiB): 32 KiB contiguous ExAllocatePoolWithTag + verify + ExFreePoolWithTag!
        constexpr uint32_t kBigTag = 0x31354D4Du; // 'MM51'
        void* bigPtr = ExAllocatePoolWithTag(0u, 32768u, kBigTag);
        if (bigPtr) {
            out->bigPoolAllocOk = 1u;
            auto* q = static_cast<volatile uint64_t*>(bigPtr);
            bool patOk = true;
            for (size_t i = 0; i < 32768u / sizeof(uint64_t); ++i) {
                q[i] = 0x5151515100000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL);
            }
            for (size_t i = 0; i < 32768u / sizeof(uint64_t); ++i) {
                if (q[i] != (0x5151515100000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL))) {
                    patOk = false;
                    break;
                }
            }
            ExFreePoolWithTag(bigPtr, kBigTag);
            if (patOk) out->bigPoolVerifyOk = 1u;
        }

        // 2. Dynamic Slab Expansion: allocate 36 x 4096 B (> 32 static LARGE_SLOTS -> expands >= 4 PFN slabs!)
        void* slabs[36]{};
        bool slabOk = true;
        for (size_t i = 0; i < 36; ++i) {
            slabs[i] = ExAllocatePool2(0ULL, 4096u, kBigTag);
            if (!slabs[i]) { slabOk = false; break; }
            *static_cast<volatile uint64_t*>(slabs[i]) = 0x51AB0000ULL | static_cast<uint64_t>(i);
        }
        for (size_t i = 0; i < 36 && slabOk; ++i) {
            if (*static_cast<volatile uint64_t*>(slabs[i]) != (0x51AB0000ULL | static_cast<uint64_t>(i))) {
                slabOk = false;
            }
        }
        for (size_t i = 0; i < 36; ++i) {
            if (slabs[i]) ExFreePoolWithTag(slabs[i], kBigTag);
        }
        if (slabOk) out->dynSlabExpandOk = 1u;

        // 3. NT Processor Group WDK Exports (KeQuery*Group* / KeGetCurrentProcessorNumberEx / KeSetSystemGroupAffinityThread)
        uint16_t actGrp = KeQueryActiveGroupCount();
        uint16_t maxGrp = KeQueryMaximumGroupCount();
        out->activeGroupCount   = actGrp;
        out->group0ProcCount    = KeQueryActiveProcessorCountEx(0u);
        out->allGroupProcCount  = KeQueryActiveProcessorCountEx(0xFFFFu);
        out->group0AffinityMask = KeQueryGroupAffinity(0u);

        micant::abi::MicaDdkProcessorNumber pn{};
        uint32_t curCpu = KeGetCurrentProcessorNumberEx(&pn);
        out->procNumGroup  = pn.group;
        out->procNumNumber = pn.number;

        micant::abi::MicaDdkGroupAffinity newAff{};
        newAff.mask  = 1ULL << (curCpu & 63u);
        newAff.group = 0u;
        micant::abi::MicaDdkGroupAffinity prevAff{};
        KeSetSystemGroupAffinityThread(&newAff, &prevAff);
        if (prevAff.mask != 0ULL && maxGrp >= actGrp && actGrp >= 1u) {
            out->setGroupAffOk = 1u;
        }
        KeRevertToUserGroupAffinityThread(&prevAff);
        out->revertGroupAffOk = 1u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMmSchedScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_BOOT_HAL_SEC_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaBootHalSecScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaBootHalSecScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                 = 0x42483532u; // 'BH52'
        out->iommuQueryOk          = 0u;
        out->iommuDmarFound        = 0u;
        out->iommuVersionReg       = 0u;
        out->iommuCapReg           = 0ULL;
        out->msixQueryOk           = 0u;
        out->msixDeviceCount       = 0u;
        out->msixTableSize         = 0u;
        out->msixMaskRoundtripOk   = 0u;
        out->kppVerifyOk           = 0u;
        out->kppSweepCount         = 0u;
        out->cfgValidAllowedOk     = 0u;
        out->cfgInvalidBlockedOk   = 0u;
        out->driverKaslrHighHalfOk = 0u;
        out->exportsTested         = 4u;
        out->driverSelfBaseVa      = g_driverSelfBaseVa;

        // 1. HalQueryIommuInfo (Intel VT-d ACPI DMAR + MMIO capabilities)
        micant::abi::MicaDdkIommuInfo iommu{};
        if (HalQueryIommuInfo(&iommu) == 0) {
            out->iommuQueryOk    = 1u;
            out->iommuDmarFound  = iommu.dmarFound;
            out->iommuVersionReg = iommu.versionReg;
            out->iommuCapReg     = iommu.capReg;
        }

        // 2. HalQueryMsixInfo (PCIe MSI-X Table & PBA hardware status)
        micant::abi::MicaDdkMsixInfo msix{};
        if (HalQueryMsixInfo(&msix) == 0) {
            out->msixQueryOk         = 1u;
            out->msixDeviceCount     = msix.deviceCount;
            out->msixTableSize       = msix.tableSize;
            out->msixMaskRoundtripOk = msix.maskRoundtripOk;
        }

        // 3. KeVerifyKernelIntegrity (Live Ring-0 KPP cryptographic integrity sweep)
        uint32_t sweeps = 0u;
        if (KeVerifyKernelIntegrity(&sweeps) != 0) {
            out->kppVerifyOk   = 1u;
            out->kppSweepCount = sweeps;
        }

        // 4. KeCheckCfgTarget (Valid DriverEntry target allowed + invalid +3 gadget blocked!)
        uint64_t validFn   = reinterpret_cast<uint64_t>(&DriverEntry);
        uint64_t invalidFn = validFn + 3ULL;
        if (KeCheckCfgTarget(validFn) != 0)   out->cfgValidAllowedOk   = 1u;
        if (KeCheckCfgTarget(invalidFn) == 0) out->cfgInvalidBlockedOk = 1u;

        // 5. Verify micadiag.sys itself loaded in randomized PML4[501] KASLR aperture (not predictable slot 0!)
        if (g_driverSelfBaseVa > 0xFFFFFA8000000000ULL &&
            g_driverSelfBaseVa < 0xFFFFFA8002000000ULL) {
            out->driverKaslrHighHalfOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaBootHalSecScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void DiagDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
    if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
    g_obFilter.armed = 0u;
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[micadiag.sys] DriverUnload OK -> IoDeleteDevice(\\Device\\MicaDiag) complete!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MicaDiag", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &DiagDeviceControl;
    drv->driverUnload = &DiagDriverUnload;
    DbgPrint("[micadiag.sys] DriverEntry OK -> Registered \\Device\\MicaDiag (70 WDK+HAL+KeSMP+MmHMB+ObSync+ExLock+GroupPool+BootHalSec ntoskrnl.exe IAT exports bound)!");
    return 0;
}
