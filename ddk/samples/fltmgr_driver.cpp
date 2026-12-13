/**
 * @file fltmgr_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Filesystem Filter Manager Driver (C:\Windows\System32\drivers\fltmgr.sys)
 *
 * Authentic clean-room Windows NT x64 Filter Manager driver dynamically linked against
 * ntoskrnl.exe via PE32+ IAT. Exposes \Device\FltMgr and exercises altitude-sorted
 * dual-minifilter Pre-Op / Post-Op interception across both C:\ (NTFS 3.1) and E:\ (Ext4),
 * including active Ring-0 Pre-Op STATUS_ACCESS_DENIED (0xC0000022) file-open blocking.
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
__declspec(dllimport) int32_t  FltRegisterFilter(
    const micant::abi::MicaFltRegistration* reg,
    void** outHandle
) noexcept;
__declspec(dllimport) void     FltUnregisterFilter(void* filterHandle) noexcept;
__declspec(dllimport) int32_t  FltStartFiltering(void* filterHandle) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

struct FltMgrLiveState {
    void*             lowHandle{nullptr};
    void*             highHandle{nullptr};
    uint64_t          driverSelfBaseVa{0ULL};
    volatile uint32_t filtersArmed{0u};
    volatile uint32_t preCreateHits{0u};
    volatile uint32_t postCreateHits{0u};
    volatile uint32_t preReadHits{0u};
    volatile uint32_t postReadHits{0u};
    volatile uint32_t blockedCreates{0u};
    volatile uint32_t ext4Hits{0u};
    volatile uint32_t preOrderOk{0u};
    volatile uint32_t postOrderOk{0u};
    volatile uint32_t orderViolations{0u};
    volatile uint32_t lastBlockedPid{0u};
    volatile uint32_t lastPreAlt{0u};
    volatile uint32_t lastPostAlt{0u};
    volatile uint64_t totalBytesObserved{0ULL};
};

FltMgrLiveState g_flt{};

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

void copyName(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i]) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

// High-Altitude Minifilter (385000 - FSFilter Activity Monitor):
// MUST run FIRST in Pre-Op (descending altitude) and LAST in Post-Op (ascending altitude)!
uint32_t FltHighPreOp(
    micant::abi::MicaFltCallbackData* data,
    void* /*filterContext*/,
    void** completionContext
) noexcept {
    if (!data) return micant::abi::MICA_FLT_PREOP_SUCCESS_NO_CALLBACK;

    __atomic_store_n(&g_flt.lastPreAlt, 385000u, __ATOMIC_RELEASE);
    if (data->volumeId == 1u) {
        __atomic_fetch_add(&g_flt.ext4Hits, 1u, __ATOMIC_ACQ_REL);
    }

    if (data->majorFunction == micant::abi::MICA_IRP_MJ_CREATE) {
        __atomic_fetch_add(&g_flt.preCreateHits, 1u, __ATOMIC_ACQ_REL);
        if (data->filePath && strContainsIgnoreCase(data->filePath, "M53BlockedSecret")) {
            data->ioStatus = static_cast<int32_t>(0xC0000022u); // STATUS_ACCESS_DENIED
            __atomic_fetch_add(&g_flt.blockedCreates, 1u, __ATOMIC_ACQ_REL);
            __atomic_store_n(&g_flt.lastBlockedPid, data->callerPid, __ATOMIC_RELEASE);
            return micant::abi::MICA_FLT_PREOP_COMPLETE;
        }
    } else if (data->majorFunction == micant::abi::MICA_IRP_MJ_READ) {
        __atomic_fetch_add(&g_flt.preReadHits, 1u, __ATOMIC_ACQ_REL);
    }

    if (completionContext) {
        *completionContext = reinterpret_cast<void*>(static_cast<uintptr_t>(0x385000u));
    }
    return micant::abi::MICA_FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

uint32_t FltHighPostOp(
    micant::abi::MicaFltCallbackData* data,
    void* /*filterContext*/,
    void* completionContext
) noexcept {
    if (!data) return micant::abi::MICA_FLT_POSTOP_FINISHED_PROCESSING;
    uint32_t prevPost = __atomic_load_n(&g_flt.lastPostAlt, __ATOMIC_ACQUIRE);
    if (prevPost == 320000u && reinterpret_cast<uintptr_t>(completionContext) == 0x385000u) {
        __atomic_store_n(&g_flt.postOrderOk, 1u, __ATOMIC_RELEASE);
    } else if (prevPost != 0u) {
        __atomic_fetch_add(&g_flt.orderViolations, 1u, __ATOMIC_ACQ_REL);
    }
    __atomic_store_n(&g_flt.lastPostAlt, 385000u, __ATOMIC_RELEASE);
    return micant::abi::MICA_FLT_POSTOP_FINISHED_PROCESSING;
}

// Low-Altitude Minifilter (320000 - FSFilter Anti-Virus):
// MUST run SECOND in Pre-Op (after 385000) and FIRST in Post-Op (before 385000)!
uint32_t FltLowPreOp(
    micant::abi::MicaFltCallbackData* data,
    void* /*filterContext*/,
    void** completionContext
) noexcept {
    if (!data) return micant::abi::MICA_FLT_PREOP_SUCCESS_NO_CALLBACK;
    uint32_t prevPre = __atomic_load_n(&g_flt.lastPreAlt, __ATOMIC_ACQUIRE);
    if (prevPre == 385000u) {
        __atomic_store_n(&g_flt.preOrderOk, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_add(&g_flt.orderViolations, 1u, __ATOMIC_ACQ_REL);
    }
    __atomic_store_n(&g_flt.lastPreAlt, 320000u, __ATOMIC_RELEASE);
    if (completionContext) {
        *completionContext = reinterpret_cast<void*>(static_cast<uintptr_t>(0x320000u));
    }
    return micant::abi::MICA_FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

uint32_t FltLowPostOp(
    micant::abi::MicaFltCallbackData* data,
    void* /*filterContext*/,
    void* completionContext
) noexcept {
    if (!data) return micant::abi::MICA_FLT_POSTOP_FINISHED_PROCESSING;
    if (reinterpret_cast<uintptr_t>(completionContext) == 0x320000u) {
        __atomic_store_n(&g_flt.lastPostAlt, 320000u, __ATOMIC_RELEASE);
    }
    if (data->majorFunction == micant::abi::MICA_IRP_MJ_CREATE) {
        __atomic_fetch_add(&g_flt.postCreateHits, 1u, __ATOMIC_ACQ_REL);
    } else if (data->majorFunction == micant::abi::MICA_IRP_MJ_READ) {
        __atomic_fetch_add(&g_flt.postReadHits, 1u, __ATOMIC_ACQ_REL);
        if (data->bytesTransferred > 0u) {
            __atomic_fetch_add(&g_flt.totalBytesObserved, static_cast<uint64_t>(data->bytesTransferred), __ATOMIC_ACQ_REL);
        }
    }
    return micant::abi::MICA_FLT_POSTOP_FINISHED_PROCESSING;
}

void disarmFilters() noexcept {
    if (g_flt.highHandle) {
        FltUnregisterFilter(g_flt.highHandle);
        g_flt.highHandle = nullptr;
    }
    if (g_flt.lowHandle) {
        FltUnregisterFilter(g_flt.lowHandle);
        g_flt.lowHandle = nullptr;
    }
    __atomic_store_n(&g_flt.filtersArmed, 0u, __ATOMIC_RELEASE);
}

void fillAuditReply(micant::abi::MicaFltMgrAuditReply* out, uint32_t action) noexcept {
    out->magic              = 0x464D3533u; // 'FM53'
    out->action             = action;
    out->filtersArmed       = __atomic_load_n(&g_flt.filtersArmed, __ATOMIC_ACQUIRE);
    out->preCreateHits      = __atomic_load_n(&g_flt.preCreateHits, __ATOMIC_ACQUIRE);
    out->postCreateHits     = __atomic_load_n(&g_flt.postCreateHits, __ATOMIC_ACQUIRE);
    out->preReadHits        = __atomic_load_n(&g_flt.preReadHits, __ATOMIC_ACQUIRE);
    out->postReadHits       = __atomic_load_n(&g_flt.postReadHits, __ATOMIC_ACQUIRE);
    out->blockedCreates     = __atomic_load_n(&g_flt.blockedCreates, __ATOMIC_ACQUIRE);
    out->ext4Hits           = __atomic_load_n(&g_flt.ext4Hits, __ATOMIC_ACQUIRE);
    uint32_t viol           = __atomic_load_n(&g_flt.orderViolations, __ATOMIC_ACQUIRE);
    out->preOrderOk         = (viol == 0u && __atomic_load_n(&g_flt.preOrderOk, __ATOMIC_ACQUIRE) != 0u) ? 1u : 0u;
    out->postOrderOk        = (viol == 0u && __atomic_load_n(&g_flt.postOrderOk, __ATOMIC_ACQUIRE) != 0u) ? 1u : 0u;
    out->lastBlockedPid     = __atomic_load_n(&g_flt.lastBlockedPid, __ATOMIC_ACQUIRE);
    out->driverSelfBaseVa   = g_flt.driverSelfBaseVa;
    out->totalBytesObserved = __atomic_load_n(&g_flt.totalBytesObserved, __ATOMIC_ACQUIRE);
}

int32_t FltMgrDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_FLTMGR_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaFltMgrAuditReply)) {
        uint32_t action = 2u; // Default = query
        if (irp->currentStack.inputLength >= sizeof(micant::abi::MicaFltMgrAuditReq)) {
            const auto* req = static_cast<const micant::abi::MicaFltMgrAuditReq*>(irp->currentStack.systemBuffer);
            action = req->action;
        }

        if (action == 1u) {
            // Reset counters & arm deliberately out-of-order: Low (320000) FIRST, High (385000) SECOND!
            disarmFilters();
            __atomic_store_n(&g_flt.preCreateHits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.postCreateHits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.preReadHits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.postReadHits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.blockedCreates, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.ext4Hits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.preOrderOk, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.postOrderOk, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.orderViolations, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.lastBlockedPid, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.lastPreAlt, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.lastPostAlt, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flt.totalBytesObserved, 0ULL, __ATOMIC_RELEASE);

            const uint32_t opsMask = micant::abi::MICA_FLT_OP_CREATE |
                                     micant::abi::MICA_FLT_OP_READ   |
                                     micant::abi::MICA_FLT_OP_WRITE;

            micant::abi::MicaFltRegistration lowReg{};
            lowReg.altitude       = 320000u;
            lowReg.operationsMask = opsMask;
            lowReg.filterContext  = &g_flt;
            lowReg.preOperation   = &FltLowPreOp;
            lowReg.postOperation  = &FltLowPostOp;
            copyName(lowReg.filterName, "MicaAvLowFilter", sizeof(lowReg.filterName));

            micant::abi::MicaFltRegistration highReg{};
            highReg.altitude       = 385000u;
            highReg.operationsMask = opsMask;
            highReg.filterContext  = &g_flt;
            highReg.preOperation   = &FltHighPreOp;
            highReg.postOperation  = &FltHighPostOp;
            copyName(highReg.filterName, "MicaGuardHighFilter", sizeof(highReg.filterName));

            uint32_t armedCount = 0u;
            if (FltRegisterFilter(&lowReg, &g_flt.lowHandle) == 0 && FltStartFiltering(g_flt.lowHandle) == 0) {
                armedCount++;
            }
            if (FltRegisterFilter(&highReg, &g_flt.highHandle) == 0 && FltStartFiltering(g_flt.highHandle) == 0) {
                armedCount++;
            }
            __atomic_store_n(&g_flt.filtersArmed, armedCount, __ATOMIC_RELEASE);
        } else if (action == 3u) {
            disarmFilters();
        }

        auto* out = static_cast<micant::abi::MicaFltMgrAuditReply*>(irp->currentStack.systemBuffer);
        fillAuditReply(out, action);
        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaFltMgrAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void FltMgrDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    disarmFilters();
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[fltmgr.sys] DriverUnload OK -> Disarmed minifilters & IoDeleteDevice(\\Device\\FltMgr) complete!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_flt.driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\FltMgr", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &FltMgrDeviceControl;
    drv->driverUnload = &FltMgrDriverUnload;
    DbgPrint("[fltmgr.sys] DriverEntry OK -> Registered \\Device\\FltMgr (NTFS 3.1 + Ext4 Altitude Minifilter Manager)!");
    return 0;
}
