/**
 * @file mountmgr_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Mount Point Manager Driver
 *        (C:\Windows\System32\drivers\mountmgr.sys — Milestone 59).
 *
 * Authentic clean-room Windows NT x64 MountMgr driver dynamically linked
 * against ntoskrnl.exe via PE32+ IAT (6 WDK exports bound):
 *   - Exposes \Device\MountPointManager (MICA_IOCTL_MOUNTMGR_AUDIT = 0x00220090)
 *   - Queries live \Device\HarddiskVolume1 (NTFS) & \Device\HarddiskVolume2 (Ext4)
 *     via IoQueryVolumeInformation
 *   - Exercises live Ring-0 dynamic volume mount registration/removal via
 *     IoRegisterVolumeMount (with zero leaked aliases on DriverUnload!)
 *
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/storage_stack.hpp"

extern "C" {
__declspec(dllimport) int32_t DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void    IoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) void    IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) int32_t IoRegisterVolumeMount(const char* dosAlias, const char* targetNtDevice, uint32_t flags) noexcept;
__declspec(dllimport) int32_t IoQueryVolumeInformation(uint32_t volumeIndex, micant::abi::MicaDdkVolumeQuery* outVol) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

uint64_t g_mmBaseVa{0ULL};
uint32_t g_aliasRegistered{0u};

int32_t MountMgrDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_MOUNTMGR_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMountMgrAuditReply)) {
        micant::abi::MicaDdkVolumeQuery v1{}, v2{};
        int32_t st1 = IoQueryVolumeInformation(1u, &v1);
        int32_t st2 = IoQueryVolumeInformation(2u, &v2);

        // Register & verify a dynamic Ring-0 multi-char Titan mount point, then remove cleanly
        int32_t regSt = IoRegisterVolumeMount("MountMgrProbe:", "\\Device\\HarddiskVolume1", 0u);
        if (regSt == 0) g_aliasRegistered = 1u;
        int32_t delSt = (regSt == 0)
            ? IoRegisterVolumeMount("MountMgrProbe:", "", micant::abi::MICA_DDD_REMOVE_DEFINITION)
            : -1;
        if (delSt == 0) g_aliasRegistered = 0u;

        auto* out = static_cast<micant::abi::MicaMountMgrAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = micant::abi::MICA_STORAGE_59_MAGIC;
        out->vol1FsType          = (st1 == 0) ? v1.fsType : 0u;
        out->vol2FsType          = (st2 == 0) ? v2.fsType : 0u;
        out->vol1ClusterSize     = (st1 == 0) ? v1.clusterSize : 0u;
        out->dynamicMountRegOk   = (regSt == 0) ? 1u : 0u;
        out->dynamicMountQueryOk = (delSt == 0) ? 1u : 0u;
        out->vol1Sectors         = (st1 == 0) ? v1.sectorCount : 0ULL;
        out->vol2Sectors         = (st2 == 0) ? v2.sectorCount : 0ULL;
        out->vol1FreeClusters    = (st1 == 0) ? v1.freeClusters : 0ULL;
        out->driverSelfBaseVa    = g_mmBaseVa;
        out->reserved            = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMountMgrAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void MountMgrDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_aliasRegistered) {
        (void)IoRegisterVolumeMount("MountMgrProbe:", "", micant::abi::MICA_DDD_REMOVE_DEFINITION);
        g_aliasRegistered = 0u;
    }
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[mountmgr.sys] DriverUnload OK -> Deleted \\Device\\MountPointManager!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_mmBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);
    g_aliasRegistered = 0u;

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MountPointManager", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &MountMgrDeviceControl;
    drv->driverUnload = &MountMgrDriverUnload;
    DbgPrint("[mountmgr.sys] DriverEntry OK -> Registered \\Device\\MountPointManager (Volume Mount Engine | 6 IAT Exports)!");
    return 0;
}
