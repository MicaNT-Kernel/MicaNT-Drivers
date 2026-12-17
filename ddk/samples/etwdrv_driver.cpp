/**
 * @file etwdrv_driver.cpp
 * @brief Milestone 62 Dynamic Ring-0 PE32+ ETW & Process/Image Notify Kernel Driver (etwdrv.sys)
 *
 * Dynamically loaded into High-Half PML4[501] KASLR W^X SMAP-locked Ring-0 space.
 * Registers \Device\MicaEtwDrv, binds custom ETW provider {E7D20062-4D49-4341-4E54-455457445256}
 * via EtwRegister, hooks live process creation/exit via PsSetCreateProcessNotifyRoutineEx
 * and image loads via PsSetLoadImageNotifyRoutine, emits live binary ETW events via EtwWrite,
 * and unregisters 100% of resources cleanly in DriverUnload (0 leaked callbacks/providers/PFNs).
 *
 * Clean-Room ISO C++23. Freestanding. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dbg_etw.hpp"

extern "C" {

__declspec(dllimport) void     DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t  IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* name,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void     IoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t boost) noexcept;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t* freq) noexcept;
__declspec(dllimport) int32_t  EtwRegister(
    const micant::abi::MicaGuid* providerId,
    void* enableCallback,
    void* callbackContext,
    uint64_t* outRegHandle
) noexcept;
__declspec(dllimport) int32_t  EtwUnregister(uint64_t regHandle) noexcept;
__declspec(dllimport) int32_t  EtwWrite(
    uint64_t regHandle,
    const micant::abi::MicaEtwEventDescriptor* desc,
    const void* payload,
    uint32_t payloadLen
) noexcept;
__declspec(dllimport) int32_t  PsSetCreateProcessNotifyRoutineEx(
    micant::abi::MicaPsCreateProcessNotifyExFn routine,
    uint8_t remove
) noexcept;
__declspec(dllimport) int32_t  PsSetLoadImageNotifyRoutine(
    micant::abi::MicaPsLoadImageNotifyFn routine
) noexcept;
__declspec(dllimport) int32_t  PsRemoveLoadImageNotifyRoutine(
    micant::abi::MicaPsLoadImageNotifyFn routine
) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

uint64_t          g_selfBaseVa      = 0ULL;
uint64_t          g_providerHandle  = 0ULL;
uint32_t          g_psRegOk         = 0u;
uint32_t          g_imgRegOk        = 0u;
volatile uint32_t g_procCreates     = 0u;
volatile uint32_t g_procExits       = 0u;
volatile uint32_t g_imageLoads      = 0u;
volatile uint32_t g_eventsEmitted   = 0u;

struct EtwDrvPayload {
    uint32_t tag;
    uint32_t pid;
    uint32_t aux;
    uint32_t pad;
    uint64_t baseOrAddr;
};

void OnProcessNotify(micant::abi::MicaPsCreateNotifyInfo* info) noexcept {
    if (!info) return;
    if (info->isCreate != 0u) {
        __atomic_fetch_add(&g_procCreates, 1u, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&g_procExits, 1u, __ATOMIC_RELAXED);
    }
    if (g_providerHandle != 0ULL) {
        micant::abi::MicaEtwEventDescriptor desc{};
        desc.id      = (info->isCreate != 0u) ? 101u : 102u;
        desc.version = 1u;
        desc.level   = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
        desc.opcode  = (info->isCreate != 0u) ? 1u : 2u;
        desc.keyword = 0x1ULL;
        EtwDrvPayload pay{
            (info->isCreate != 0u) ? 0x43524541u : 0x45584954u,
            info->processId,
            (info->isCreate != 0u) ? info->parentProcessId : info->exitStatus,
            0u,
            g_selfBaseVa
        };
        if (EtwWrite(g_providerHandle, &desc, &pay, sizeof(pay)) == 0) {
            __atomic_fetch_add(&g_eventsEmitted, 1u, __ATOMIC_RELAXED);
        }
    }
}

void OnImageLoadNotify(const micant::abi::MicaPsImageInfo* info) noexcept {
    if (!info) return;
    __atomic_fetch_add(&g_imageLoads, 1u, __ATOMIC_RELAXED);
    if (g_providerHandle != 0ULL) {
        micant::abi::MicaEtwEventDescriptor desc{};
        desc.id      = 103u;
        desc.version = 1u;
        desc.level   = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
        desc.opcode  = 10u;
        desc.keyword = 0x2ULL;
        EtwDrvPayload pay{
            0x494D474Cu,
            info->processId,
            info->imageSize,
            info->isKernelDriver,
            info->imageBase
        };
        if (EtwWrite(g_providerHandle, &desc, &pay, sizeof(pay)) == 0) {
            __atomic_fetch_add(&g_eventsEmitted, 1u, __ATOMIC_RELAXED);
        }
    }
}

int32_t EtwDrvDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (!irp) return static_cast<int32_t>(0xC000000Du);
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_ETWDRV_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaEtwDrvAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        auto* out = static_cast<micant::abi::MicaEtwDrvAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = 0x45573632u; // 'EW62'
        out->providerRegOk       = (g_providerHandle != 0ULL) ? 1u : 0u;
        out->psNotifyRegOk       = g_psRegOk;
        out->imgNotifyRegOk      = g_imgRegOk;
        out->procCreateCallbacks = __atomic_load_n(&g_procCreates, __ATOMIC_ACQUIRE);
        out->procExitCallbacks   = __atomic_load_n(&g_procExits, __ATOMIC_ACQUIRE);
        out->imageLoadCallbacks  = __atomic_load_n(&g_imageLoads, __ATOMIC_ACQUIRE);
        out->etwEventsEmitted    = __atomic_load_n(&g_eventsEmitted, __ATOMIC_ACQUIRE);
        out->providerHandle      = g_providerHandle;
        out->driverSelfBaseVa    = g_selfBaseVa;
        out->timestampTsc        = KeQueryPerformanceCounter(nullptr);
        out->reserved[0]         = 0u;
        out->reserved[1]         = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaEtwDrvAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void EtwDrvUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_psRegOk)  { (void)PsSetCreateProcessNotifyRoutineEx(&OnProcessNotify, 1u); g_psRegOk = 0u; }
    if (g_imgRegOk) { (void)PsRemoveLoadImageNotifyRoutine(&OnImageLoadNotify);      g_imgRegOk = 0u; }
    if (g_providerHandle != 0ULL) { (void)EtwUnregister(g_providerHandle); g_providerHandle = 0ULL; }
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[etwdrv.sys] DriverUnload OK -> Unregistered ETW provider + Ps/Image callbacks & deleted \\Device\\MicaEtwDrv!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_selfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0u, "\\Device\\MicaEtwDrv", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    if (EtwRegister(&micant::abi::MICA_ETW_GUID_ETWDRV_PROVIDER, nullptr, nullptr, &g_providerHandle) != 0) {
        g_providerHandle = 0ULL;
    }
    if (PsSetCreateProcessNotifyRoutineEx(&OnProcessNotify, 0u) == 0) {
        g_psRegOk = 1u;
    }
    if (PsSetLoadImageNotifyRoutine(&OnImageLoadNotify) == 0) {
        g_imgRegOk = 1u;
    }

    // Emit initial DriverEntry startup event through our live Ring-0 ETW provider!
    if (g_providerHandle != 0ULL) {
        micant::abi::MicaEtwEventDescriptor desc{};
        desc.id      = 100u;
        desc.version = 1u;
        desc.level   = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
        desc.opcode  = 0u;
        desc.keyword = 0x1ULL;
        EtwDrvPayload pay{ 0x494E4954u, 4u, 62u, 0u, g_selfBaseVa };
        if (EtwWrite(g_providerHandle, &desc, &pay, sizeof(pay)) == 0) {
            __atomic_fetch_add(&g_eventsEmitted, 1u, __ATOMIC_RELAXED);
        }
    }

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &EtwDrvDeviceControl;
    drv->driverUnload = &EtwDrvUnload;
    DbgPrint("[etwdrv.sys] DriverEntry OK -> Registered \\Device\\MicaEtwDrv (EtwRegister + PsNotify + ImageNotify live)!");
    return 0;
}
