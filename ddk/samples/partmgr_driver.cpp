/**
 * @file partmgr_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Partition Manager Driver
 *        (C:\Windows\System32\drivers\partmgr.sys — Milestone 59).
 *
 * Authentic clean-room Windows NT x64 PartMgr driver dynamically linked
 * against ntoskrnl.exe via PE32+ IAT (7 WDK exports bound):
 *   - Exposes \Device\PartMgr (MICA_IOCTL_PARTMGR_AUDIT = 0x0022008C)
 *   - Invokes IoReadPartitionTableEx on Disk 0 (NVMe GPT) & Disk 1 (AHCI Ext4)
 *   - Independently verifies Disk 1's on-disk Ext4 0xEF53 superblock via
 *     IoReadDiskSectors
 *   - Unloads cleanly via DriverUnload with zero leaked PFNs!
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
__declspec(dllimport) int32_t IoReadDiskSectors(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept;
__declspec(dllimport) int32_t IoGetDiskGeometry(uint32_t diskId, uint64_t* outTotalSectors, uint32_t* outSectorSize) noexcept;
__declspec(dllimport) int32_t IoReadPartitionTableEx(uint32_t diskNumber, micant::abi::MicaDdkPartitionSummary* outSum) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

uint64_t g_pmBaseVa{0ULL};

int32_t PartMgrDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_PARTMGR_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaPartMgrAuditReply)) {
        micant::abi::MicaDdkPartitionSummary d0{}, d1{};
        int32_t st0 = IoReadPartitionTableEx(0u, &d0);
        int32_t st1 = IoReadPartitionTableEx(1u, &d1);

        uint64_t d1Secs = 0ULL;
        uint32_t d1SecSz = 0u;
        (void)IoGetDiskGeometry(1u, &d1Secs, &d1SecSz);

        uint8_t sbBuf[1024]{};
        uint32_t ext4Ok = 0u;
        if (d1Secs >= 4ULL && IoReadDiskSectors(1u, 2ULL, 2u, sbBuf) == 0) {
            uint16_t magic = static_cast<uint16_t>(sbBuf[56]) | (static_cast<uint16_t>(sbBuf[57]) << 8);
            if (magic == 0xEF53u) ext4Ok = 1u;
        }

        auto* out = static_cast<micant::abi::MicaPartMgrAuditReply*>(irp->currentStack.systemBuffer);
        out->magic              = micant::abi::MICA_STORAGE_59_MAGIC;
        out->disk0Style         = (st0 == 0) ? d0.partitionStyle : 0u;
        out->disk0PartCount     = (st0 == 0) ? d0.partitionCount : 0u;
        out->disk0PrimaryCrcOk  = (st0 == 0) ? d0.gptPrimaryCrcOk : 0u;
        out->disk0EntriesCrcOk  = (st0 == 0) ? d0.gptEntriesCrcOk : 0u;
        out->disk0BackupGptOk   = (st0 == 0) ? d0.backupGptValid : 0u;
        out->disk0Part1StartLba = (st0 == 0) ? d0.part1StartLba : 0ULL;
        out->disk0Part1Sectors  = (st0 == 0) ? d0.part1SectorCount : 0ULL;
        out->disk1Style         = (st1 == 0) ? d1.partitionStyle : 0u;
        out->disk1Ext4MagicOk   = ext4Ok;
        out->driverSelfBaseVa   = g_pmBaseVa;
        out->reserved           = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaPartMgrAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void PartMgrDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[partmgr.sys] DriverUnload OK -> Deleted \\Device\\PartMgr!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_pmBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\PartMgr", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &PartMgrDeviceControl;
    drv->driverUnload = &PartMgrDriverUnload;
    DbgPrint("[partmgr.sys] DriverEntry OK -> Registered \\Device\\PartMgr (GPT+MBR Partition Engine | 7 IAT Exports)!");
    return 0;
}
