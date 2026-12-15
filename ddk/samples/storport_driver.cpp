/**
 * @file storport_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Storage Port Driver
 *        (C:\Windows\System32\drivers\storport.sys — Milestone 59).
 *
 * Authentic clean-room Windows NT x64 StorPort storage port driver dynamically
 * linked against ntoskrnl.exe via PE32+ IAT (7 WDK exports bound):
 *   - Exposes \Device\StorPort (MICA_IOCTL_STORPORT_AUDIT = 0x00220088)
 *   - Registers host miniport "MicaStorPort-NVMe" via StorPortRegisterMiniport
 *   - Dispatches live SCSI INQUIRY, READ_CAPACITY16, and READ16 (verifying live
 *     "EFI PART" GPT header on Disk 0 NVMe and capacity on Disk 1 AHCI) via
 *     StorPortExecuteSrb
 *   - Unloads cleanly via DriverUnload with zero leaked miniports or PFNs!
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
__declspec(dllimport) int32_t StorPortRegisterMiniport(
    const micant::abi::MicaStorMiniportDesc* desc,
    void** outMiniportHandle
) noexcept;
__declspec(dllimport) int32_t StorPortUnregisterMiniport(void* miniportHandle) noexcept;
__declspec(dllimport) int32_t StorPortExecuteSrb(micant::abi::MicaStorSrb* srb) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

struct StorPortLiveState {
    uint64_t driverSelfBaseVa{0ULL};
    void*    miniportHandle{nullptr};
    uint32_t srbExecuted{0u};
};

StorPortLiveState g_sp{};

void copyName(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (i + 1u < cap && src[i]) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

uint64_t readBe64(const uint8_t* p) noexcept {
    uint64_t v = 0ULL;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

int32_t StorPortDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_STORPORT_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaStorPortAuditReply)) {
        // 1. SCSI INQUIRY on Disk 0 (NVMe)
        uint8_t inq[36]{};
        micant::abi::MicaStorSrb srbInq{};
        srbInq.diskNumber = 0u;
        srbInq.cdbOp = micant::abi::MICA_SCSIOP_INQUIRY;
        srbInq.cdbLen = 6u;
        srbInq.dataTransferLen = sizeof(inq);
        srbInq.dataBuffer = inq;
        int32_t stInq = StorPortExecuteSrb(&srbInq);
        ++g_sp.srbExecuted;
        uint32_t inqOk = (stInq == 0 && srbInq.srbStatus == 1u &&
                          inq[8] == 'M' && inq[9] == 'i' && inq[10] == 'c' && inq[11] == 'a') ? 1u : 0u;

        // 2. SCSI READ_CAPACITY16 on Disk 0 (NVMe)
        uint8_t cap0[32]{};
        micant::abi::MicaStorSrb srbCap0{};
        srbCap0.diskNumber = 0u;
        srbCap0.cdbOp = micant::abi::MICA_SCSIOP_READ_CAPACITY16;
        srbCap0.cdbLen = 16u;
        srbCap0.dataTransferLen = sizeof(cap0);
        srbCap0.dataBuffer = cap0;
        int32_t stCap0 = StorPortExecuteSrb(&srbCap0);
        ++g_sp.srbExecuted;
        uint64_t d0Secs = (stCap0 == 0 && srbCap0.srbStatus == 1u) ? (readBe64(cap0) + 1ULL) : 0ULL;

        // 3. SCSI READ16 LBA 1 on Disk 0 -> verify live "EFI PART" signature
        uint8_t lba1[512]{};
        micant::abi::MicaStorSrb srbRd{};
        srbRd.diskNumber = 0u;
        srbRd.cdbOp = micant::abi::MICA_SCSIOP_READ16;
        srbRd.cdbLen = 16u;
        srbRd.lba = 1ULL;
        srbRd.sectorCount = 1u;
        srbRd.dataTransferLen = sizeof(lba1);
        srbRd.dataBuffer = lba1;
        int32_t stRd = StorPortExecuteSrb(&srbRd);
        ++g_sp.srbExecuted;
        uint32_t gptSigOk = (stRd == 0 && srbRd.srbStatus == 1u &&
                             lba1[0] == 'E' && lba1[1] == 'F' && lba1[2] == 'I' && lba1[3] == ' ' &&
                             lba1[4] == 'P' && lba1[5] == 'A' && lba1[6] == 'R' && lba1[7] == 'T') ? 1u : 0u;

        // 4. SCSI READ_CAPACITY16 on Disk 1 (AHCI SATA)
        uint8_t cap1[32]{};
        micant::abi::MicaStorSrb srbCap1{};
        srbCap1.diskNumber = 1u;
        srbCap1.cdbOp = micant::abi::MICA_SCSIOP_READ_CAPACITY16;
        srbCap1.cdbLen = 16u;
        srbCap1.dataTransferLen = sizeof(cap1);
        srbCap1.dataBuffer = cap1;
        int32_t stCap1 = StorPortExecuteSrb(&srbCap1);
        ++g_sp.srbExecuted;
        uint64_t d1Secs = (stCap1 == 0 && srbCap1.srbStatus == 1u) ? (readBe64(cap1) + 1ULL) : 0ULL;

        auto* out = static_cast<micant::abi::MicaStorPortAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = micant::abi::MICA_STORAGE_59_MAGIC;
        out->miniportRegistered   = (g_sp.miniportHandle != nullptr) ? 1u : 0u;
        out->disk0InquiryOk       = inqOk;
        out->disk0CapOk           = (d0Secs >= 131072ULL) ? 1u : 0u;
        out->disk0GptSigOk        = gptSigOk;
        out->disk1CapOk           = (d1Secs >= 32768ULL) ? 1u : 0u;
        out->disk0Sectors         = d0Secs;
        out->disk1Sectors         = d1Secs;
        out->srbExecuted          = g_sp.srbExecuted;
        out->activeMiniportsAfter = (g_sp.miniportHandle != nullptr) ? 1u : 0u;
        out->driverSelfBaseVa     = g_sp.driverSelfBaseVa;
        out->reserved             = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaStorPortAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void StorPortDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_sp.miniportHandle) {
        (void)StorPortUnregisterMiniport(g_sp.miniportHandle);
        g_sp.miniportHandle = nullptr;
    }
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[storport.sys] DriverUnload OK -> Unregistered StorPort miniport & deleted \\Device\\StorPort!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_sp = StorPortLiveState{};
    g_sp.driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\StorPort", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    micant::abi::MicaStorMiniportDesc mdesc{};
    mdesc.busType  = micant::abi::MICA_BUS_TYPE_NVME;
    mdesc.vendorId = 0x1B36u;
    mdesc.deviceId = 0x0010u;
    mdesc.maxLuns  = 8u;
    mdesc.flags    = 1u;
    copyName(mdesc.miniportName, "MicaStorPort-NVMe", sizeof(mdesc.miniportName));
    (void)StorPortRegisterMiniport(&mdesc, &g_sp.miniportHandle);

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &StorPortDeviceControl;
    drv->driverUnload = &StorPortDriverUnload;
    DbgPrint("[storport.sys] DriverEntry OK -> Registered \\Device\\StorPort (NVMe+AHCI SCSI Miniport | 7 IAT Exports)!");
    return 0;
}
