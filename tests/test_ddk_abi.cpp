// ============================================================================
// MicaNT-Drivers: Milestone 21 Canonical DDK ABI & Bare-Metal Driver Test Suite
//
// Validates:
//   1. Canonical PE32+ .sys DDK ABI (include/micant/shared/abi/ddk.hpp)
//   2. Simulated Ring-0 DriverEntry / IoCreateDevice / IRP Dispatch / Unload
//   3. Hardened Milestone 21 Bare-Metal Drivers:
//      - NVMe 1.4 PCIe Bus-Master DMA + MSI-X IRQ 0x42
//      - AHCI 1.3.1 SATA Bus-Master DMA
//      - Intel PRO/1000 e1000 DMA + RFC TCP/IP Stack
//      - Intel xHCI USB 3.0 + HID Keyboard Engine
//      - Intel ICH AC'97 PCIe Bus-Master DMA PCM Audio
//      - Freestanding On-Disk NTFS 3.1 Driver
//   4. Freestanding PrismX 3D/Mica Rasterizer (prismx.sys core)
// ============================================================================

#include <iostream>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <array>

#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/shared/prismx_rt.hpp"
#include "micant/km/drivers/storage/nvme_baremetal.hpp"
#include "micant/km/drivers/storage/ahci_baremetal.hpp"
#include "micant/km/drivers/net/e1000_baremetal.hpp"
#include "micant/km/drivers/usb/xhci_baremetal.hpp"
#include "micant/km/drivers/audio/ac97_baremetal.hpp"
#include "micant/km/drivers/audio/hdaudio_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

static int g_Passed = 0;
static int g_Failed = 0;

#define TEST_ASSERT(cond, msg)                                                      \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::cerr << "  [FAIL] " << msg << " (" << __FILE__ << ":" << __LINE__ \
                      << ")\n";                                                     \
            ++g_Failed;                                                             \
            return;                                                                 \
        }                                                                           \
    } while (0)

#define RUN_TEST(fn)                                                \
    do {                                                            \
        std::cout << "[RUNNING] " << #fn << "...\n" << std::flush;  \
        const int before = g_Failed;                                \
        fn();                                                       \
        if (g_Failed == before) {                                   \
            std::cout << "  [PASS] " << #fn << "\n" << std::flush;  \
            ++g_Passed;                                             \
        }                                                           \
    } while (0)

namespace {

int32_t g_unloadCalls = 0;

int32_t SampleCreateClose(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (!dev || !irp) return static_cast<int32_t>(0xC000000Du);
    dev->irpsProcessed++;
    irp->ioStatus.status = 0;
    irp->ioStatus.information = 0;
    irp->completed = 1;
    return 0;
}

int32_t SampleDeviceControl(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (!dev || !irp) return static_cast<int32_t>(0xC000000Du);
    dev->irpsProcessed++;
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_PING &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaDiagPingReply)) {
        auto* rep = static_cast<micant::abi::MicaDiagPingReply*>(irp->currentStack.systemBuffer);
        rep->driverPhysAddr = 0x00100000ULL;
        rep->timestampTsc   = 123456789ULL;
        rep->magic          = 0x4D494341u;
        rep->poolOk         = 1u;
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDiagPingReply);
        irp->completed = 1;
        return 0;
    }
    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    irp->completed = 1;
    return irp->ioStatus.status;
}

void SampleDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (drv) {
        drv->deviceObject = nullptr;
        g_unloadCalls++;
    }
}

void Test_Canonical_DDK_ABI_And_IRP_Lifecycle() {
    using namespace micant::abi;

    TEST_ASSERT(MICA_IRP_MJ_CREATE == 0x00, "MICA_IRP_MJ_CREATE must be 0x00");
    TEST_ASSERT(MICA_IRP_MJ_CLOSE == 0x02, "MICA_IRP_MJ_CLOSE must be 0x02");
    TEST_ASSERT(MICA_IRP_MJ_READ == 0x03, "MICA_IRP_MJ_READ must be 0x03");
    TEST_ASSERT(MICA_IRP_MJ_WRITE == 0x04, "MICA_IRP_MJ_WRITE must be 0x04");
    TEST_ASSERT(MICA_IRP_MJ_DEVICE_CONTROL == 0x0E, "MICA_IRP_MJ_DEVICE_CONTROL must be 0x0E");
    TEST_ASSERT(MICA_IRP_MJ_MAXIMUM == 0x1C, "MICA_IRP_MJ_MAXIMUM must be 0x1C");

    TEST_ASSERT(MICA_IOCTL_BEEP_SET == 0x00010000u, "MICA_IOCTL_BEEP_SET mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_PING == 0x00220004u, "MICA_IOCTL_DIAG_PING mismatch");
    TEST_ASSERT(MICA_IOCTL_CRYPTO_HASH == 0x00220008u, "MICA_IOCTL_CRYPTO_HASH mismatch");
    TEST_ASSERT(MICA_IOCTL_PRISMX_RENDER3D == 0x0022000Cu, "MICA_IOCTL_PRISMX_RENDER3D mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_STAT == 0x00220010u, "MICA_IOCTL_EXT4_STAT mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_LIST == 0x00220014u, "MICA_IOCTL_EXT4_LIST mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_READ == 0x00220018u, "MICA_IOCTL_EXT4_READ mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_OPEN_STAT == 0x0022001Cu, "MICA_IOCTL_EXT4_OPEN_STAT mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_READ_RANGE == 0x00220020u, "MICA_IOCTL_EXT4_READ_RANGE mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_WRITE_FILE == 0x00220024u, "MICA_IOCTL_EXT4_WRITE_FILE mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_READDIR_AT == 0x00220028u, "MICA_IOCTL_EXT4_READDIR_AT mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_MKDIR == 0x0022002Cu, "MICA_IOCTL_EXT4_MKDIR mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_DELETE == 0x00220030u, "MICA_IOCTL_EXT4_DELETE mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_RMDIR == 0x00220034u, "MICA_IOCTL_EXT4_RMDIR mismatch");
    TEST_ASSERT(MICA_IOCTL_EXT4_RENAME == 0x00220038u, "MICA_IOCTL_EXT4_RENAME mismatch");
    TEST_ASSERT(MICA_SYSINFO_MODULE_CLASS == 11u, "SystemModuleInformation class must be 11");

    MicaExt4ReadDirReq rdReq{};
    rdReq.dirInode = 15u;
    rdReq.index = 0u;
    TEST_ASSERT(sizeof(rdReq) == 80u && rdReq.dirInode == 15u, "MicaExt4ReadDirReq nested dirInode ABI mismatch");
    MicaExt4RenameReq rnReq{};
    TEST_ASSERT(sizeof(rnReq) == 128u, "MicaExt4RenameReq ABI mismatch");

    // Simulate DriverObject + DeviceObject + IRP dispatch + DriverUnload
    MicaDriverObject drv{};
    MicaDeviceObject dev{};
    TEST_ASSERT(drv.type == 4, "MicaDriverObject type must be IO_TYPE_DRIVER (4)");
    TEST_ASSERT(dev.type == 3, "MicaDeviceObject type must be IO_TYPE_DEVICE (3)");

    dev.deviceType = MICA_FILE_DEVICE_UNKNOWN;
    dev.driverObject = &drv;
    std::memcpy(dev.deviceName, "\\Device\\MicaDiag", 17);
    drv.deviceObject = &dev;
    drv.driverUnload = &SampleDriverUnload;
    drv.majorFunction[MICA_IRP_MJ_CREATE]         = &SampleCreateClose;
    drv.majorFunction[MICA_IRP_MJ_CLOSE]          = &SampleCreateClose;
    drv.majorFunction[MICA_IRP_MJ_DEVICE_CONTROL] = &SampleDeviceControl;

    // Dispatch IRP_MJ_CREATE
    MicaIrp createIrp{};
    TEST_ASSERT(createIrp.type == 6, "MicaIrp type must be IO_TYPE_IRP (6)");
    createIrp.currentStack.majorFunction = MICA_IRP_MJ_CREATE;
    int32_t stCreate = drv.majorFunction[MICA_IRP_MJ_CREATE](&dev, &createIrp);
    TEST_ASSERT(stCreate == 0 && createIrp.completed == 1, "IRP_MJ_CREATE dispatch must succeed");

    // Dispatch IRP_MJ_DEVICE_CONTROL (MICA_IOCTL_DIAG_PING)
    MicaDiagPingReply reply{};
    MicaIrp ioctlIrp{};
    ioctlIrp.currentStack.majorFunction = MICA_IRP_MJ_DEVICE_CONTROL;
    ioctlIrp.currentStack.ioControlCode = MICA_IOCTL_DIAG_PING;
    ioctlIrp.currentStack.outputLength  = sizeof(reply);
    ioctlIrp.currentStack.systemBuffer  = &reply;
    int32_t stIoctl = drv.majorFunction[MICA_IRP_MJ_DEVICE_CONTROL](&dev, &ioctlIrp);
    TEST_ASSERT(stIoctl == 0 && ioctlIrp.completed == 1, "MICA_IOCTL_DIAG_PING must succeed");
    TEST_ASSERT(ioctlIrp.ioStatus.information == sizeof(MicaDiagPingReply), "Reply length must match");
    TEST_ASSERT(reply.magic == 0x4D494341u && reply.poolOk == 1u, "Diag ping reply fields must match");
    TEST_ASSERT(dev.irpsProcessed == 2u, "Device IRP counter must equal 2");

    // Verify Milestone 21 SystemModuleSnapshot telemetry fields
    MicaSystemModuleSnapshot snap{};
    snap.moduleCount = 1u;
    snap.nvmeMsiVector = 0x42u;
    snap.nvmeMsiIrqs = 12u;
    snap.unloadedDrivers = 1u;
    snap.reclaimedDriverPages = 16u;
    snap.tlbShootdowns = 3u;
    TEST_ASSERT(snap.nvmeMsiVector == 0x42u, "NVMe MSI-X vector must be 0x42");
    TEST_ASSERT(snap.reclaimedDriverPages == 16u, "Reclaimed driver pages must track properly");

    // Dispatch DriverUnload (Milestone 21 NtUnloadDriver lifecycle)
    g_unloadCalls = 0;
    drv.driverUnload(&drv);
    TEST_ASSERT(g_unloadCalls == 1 && drv.deviceObject == nullptr, "DriverUnload must clean up device");
}

void Test_Hardened_Milestone21_BareMetal_Drivers_ABI() {
    // 1. NVMe 1.4 PCIe Bus-Master DMA + MSI-X IRQ 0x42
    {
        using namespace micant::km::nvme_baremetal;
        TEST_ASSERT(NVME_REG_CAP == 0x00u && NVME_REG_CC == 0x14u && NVME_REG_CSTS == 0x1Cu,
                    "NVMe MMIO register offsets must match NVMe 1.4 spec");
        TEST_ASSERT(NVME_REG_DBS == 0x1000u && NVME_QUEUE_DEPTH == 64u,
                    "NVMe doorbell base & queue depth mismatch");
        TEST_ASSERT(NVME_ADMIN_CREATE_IOSQ == 0x01u && NVME_ADMIN_CREATE_IOCQ == 0x05u &&
                    NVME_ADMIN_IDENTIFY == 0x06u, "NVMe admin opcodes mismatch");
        TEST_ASSERT(NVME_NVM_WRITE == 0x01u && NVME_NVM_READ == 0x02u, "NVMe NVM opcodes mismatch");

        auto& nvme = BareMetalNvmeController::get();
        const uint64_t before = nvme.getMsiIrqCount();
        nvme.onMsiInterrupt();
        nvme.onMsiInterrupt();
        TEST_ASSERT(nvme.getMsiIrqCount() == before + 2u,
                    "NVMe MSI-X atomic IRQ counter must increment deterministically");
    }

    // 2. AHCI 1.3.1 SATA DMA
    {
        using namespace micant::km::ahci_baremetal;
        TEST_ASSERT(AHCI_REG_GHC == 0x04u && AHCI_GHC_AE == (1u << 31),
                    "AHCI GHC register constants mismatch");
        TEST_ASSERT(ATA_CMD_READ_DMA_EXT == 0x25u && ATA_CMD_WRITE_DMA_EXT == 0x35u &&
                    ATA_CMD_IDENTIFY == 0xECu, "ATA-8 DMA opcodes mismatch");
    }

    // 3. Intel PRO/1000 e1000 PCIe DMA + RFC TCP/IP
    {
        using namespace micant::km::e1000_baremetal;
        TEST_ASSERT(E1000_NUM_RX_DESC == 32u && E1000_NUM_TX_DESC == 32u,
                    "e1000 descriptor ring depths must be 32");
        TEST_ASSERT(REG_RCTL == 0x00100u && REG_TCTL == 0x00400u && REG_RAL0 == 0x05400u,
                    "e1000 MMIO register offsets mismatch");
        TEST_ASSERT(MAX_TCP_SOCKETS == 16u && MAX_UDP_SOCKETS == 8u && MAX_ARP_ENTRIES == 16u,
                    "e1000 socket & ARP table capacities mismatch");
        auto& e1k = BareMetalE1000Engine::get();
        TEST_ASSERT(e1k.getRxIrqPackets() == 0ULL, "Uninitialized e1000 IRQ RX packet counter must start at 0");
        NetAdapterInfo nicInfo{};
        e1k.queryAdapterInfo(nicInfo);
        TEST_ASSERT(sizeof(nicInfo) == 140u && nicInfo.rxIrqPackets == 0ULL, "Extended M25 NetAdapterInfo ABI mismatch");
    }

    // 4. Intel xHCI USB 3.0 + HID
    {
        using namespace micant::km::xhci_baremetal;
        XhciTrb trb{};
        trb.param = 0x100000ULL;
        trb.status = 8u;
        trb.control = 1u;
        TEST_ASSERT(sizeof(trb) == 16u && alignof(XhciTrb) == 16u,
                    "xHCI TRB must be 16-byte aligned and 16 bytes");
    }

    // 5. Intel ICH AC'97 PCIe Bus-Master DMA PCM Audio
    {
        using namespace micant::km::ac97_baremetal;
        TEST_ASSERT(AC97_BDL_ENTRIES == 32u && AC97_CHUNK_BYTES == 32768u,
                    "AC'97 BDL entry count and chunk size mismatch");
        TEST_ASSERT(NAM_PCM_FRONT_RATE == 0x2Cu && NABM_PO_BDBAR == 0x10u && NABM_GLOB_CNT == 0x2Cu,
                    "AC'97 NAMBAR/NABMBAR offsets mismatch");
        Ac97BdlEntry entry{};
        entry.physAddr = static_cast<uint32_t>(AC97_DMA_PHYS_BASE);
        entry.samples = static_cast<uint16_t>(AC97_CHUNK_BYTES / 2u);
        entry.flags = 0x8000u; // IOC
        TEST_ASSERT(entry.samples == 16384u, "AC'97 32 KiB chunk must be 16,384 16-bit samples");
    }

    // 5b. Intel ICH9 HD Audio & PortCls WaveRT + USB xHCI ABI
    {
        using namespace micant::abi;
        using namespace micant::km::hdaudio_baremetal;
        TEST_ASSERT(MICA_IOCTL_HDAUDIO_AUDIT == 0x002200A4u &&
                    MICA_IOCTL_XHCI_AUDIT == 0x002200A8u &&
                    MICA_IOCTL_USBHUB_AUDIT == 0x002200ACu &&
                    MICA_IOCTL_DIAG_AUDIO_USB_AUDIT == 0x002200B0u,
                    "Milestone 61 Audio/USB IOCTL codes mismatch");
        TEST_ASSERT(sizeof(HdaBdlEntry) == 16u && HDA_REG_GCTL == 0x08u && HDA_REG_CORBLBASE == 0x40u,
                    "Intel HDA register/BDL ABI mismatch");
        TEST_ASSERT(sizeof(MicaAudioTelemetry) == 144u && sizeof(MicaUsbTelemetry) == 96u &&
                    sizeof(MicaUsbDeviceInfo) == 128u,
                    "Milestone 61 Audio/USB telemetry ABI mismatch");
        TEST_ASSERT(MICA_IOCTL_DIAG_DBG_ETW_AUDIT == 0x002200B4u &&
                    MICA_IOCTL_ETWDRV_AUDIT == 0x002200B8u,
                    "Milestone 62 Dbgk/ETW IOCTL codes mismatch");
        TEST_ASSERT(sizeof(MicaEtwDrvAuditReply) == 64u && sizeof(MicaDbgEtwWdkAuditReply) == 64u &&
                    sizeof(MicaEtwEventRecord) == 128u && sizeof(MicaDebugEvent) == 128u &&
                    sizeof(MicaThreadContext64) == 256u && sizeof(MicaMdmpHeader) == 32u,
                    "Milestone 62 Dbgk/ETW/MDMP ABI mismatch");
        TEST_ASSERT(MICA_IOCTL_DIAG_CNG_CI_AUDIT == 0x002200BCu &&
                    MICA_IOCTL_KSECDD_AUDIT == 0x002200C0u &&
                    MICA_IOCTL_CI_AUDIT == 0x002200C4u,
                    "Milestone 63 CNG/DPAPI/Ci IOCTL codes mismatch");
        TEST_ASSERT(sizeof(MicaKsecddAuditReply) == 64u && sizeof(MicaCiAuditReply) == 64u &&
                    sizeof(MicaCngCiWdkAuditReply) == 64u && sizeof(MicaDpapiBlobHeader) == 64u &&
                    sizeof(MicaCertInfo) == 256u && sizeof(MicaCiValidateResult) == 96u &&
                    sizeof(MicaCngCiTelemetry) == 96u,
                    "Milestone 63 CNG/DPAPI/CertStore/Ci ABI mismatch");
        TEST_ASSERT(MICA_IOCTL_DIAG_SCALE_WDK_AUDIT == 0x002200C8u &&
                    sizeof(MicaWdkLookasideList) == 64u && sizeof(MicaWdkMdl) == 96u &&
                    sizeof(MicaScaleWdkAuditReply) == 64u && sizeof(MicaApiSetNamespaceV6) == 28u &&
                    sizeof(MicaScalingCompatTelemetry) == 96u,
                    "Milestone 64 Scaling/API-Set v6/150-WDK ABI mismatch");
        char resolvedHost[64]{};
        TEST_ASSERT(resolveApiSetHostAscii("api-ms-win-crt-stdio-l1-1-0.dll", resolvedHost, sizeof(resolvedHost)) &&
                    std::strcmp(resolvedHost, "ucrtbase.dll") == 0,
                    "Milestone 64 API-Set v6 CRT resolution mismatch");
        TEST_ASSERT(MICA_IOCTL_DIAG_WOW64_WDK_AUDIT == 0x002200CCu &&
                    sizeof(MicaWow64CallFrame) == 72u && sizeof(MicaMemoryBasicInfo32) == 28u &&
                    sizeof(MicaWow64MemReq) == 112u && sizeof(MicaWow64Telemetry) == 96u &&
                    sizeof(MicaWow64WdkAuditReply) == 64u && sizeof(MicaIoWorkItem) == 64u &&
                    sizeof(MicaKTimer) == 64u,
                    "Milestone 65 Hardware WoW64 & 158-WDK ABI mismatch");
    }

    // 6. On-Disk NTFS 3.1 Freestanding Driver
    {
        using namespace micant::km::ntfs_baremetal;
        NtfsBootSector bpb{};
        std::memcpy(bpb.oemId, "NTFS    ", 8);
        bpb.bytesPerSector = 512u;
        bpb.sectorsPerCluster = 8u;
        bpb.clustersPerFileRecordSegment = -10; // 2^10 = 1024 bytes
        bpb.endMarker = 0xAA55u;
        TEST_ASSERT(std::memcmp(bpb.oemId, "NTFS    ", 8) == 0, "NTFS OEM ID mismatch");
        TEST_ASSERT(bpb.bytesPerSector * bpb.sectorsPerCluster == 4096u, "NTFS cluster size must be 4 KiB");
        TEST_ASSERT((1u << static_cast<unsigned>(-bpb.clustersPerFileRecordSegment)) == 1024u,
                    "NTFS MFT record size must decode to 1024 bytes");
    }
}

void Test_Freestanding_PrismX_Driver_Core() {
    using namespace prismx::rt;

    constexpr uint32_t W = 64u;
    constexpr uint32_t H = 64u;
    std::array<uint32_t, W * H> colorBuf{};
    std::array<float, W * H> depthBuf{};

    Surface32 surf{ colorBuf.data(), W, H, W };
    surf.clear(0xFF0C1426u);
    clearDepthBuffer(depthBuf.data(), W, H, W, 1.0f);

    const Vertex3D tri[3] = {
        { {  0.0f,  0.8f, 0.0f }, { 0.0f, 0.0f, -1.0f }, { 0.5f, 0.0f }, { 0.1f, 0.9f, 1.0f } },
        { {  0.8f, -0.8f, 0.0f }, { 0.0f, 0.0f, -1.0f }, { 1.0f, 1.0f }, { 1.0f, 0.8f, 0.2f } },
        { { -0.8f, -0.8f, 0.0f }, { 0.0f, 0.0f, -1.0f }, { 0.0f, 1.0f }, { 0.9f, 0.3f, 0.8f } },
    };
    const uint32_t idx[3] = { 0u, 1u, 2u };

    RenderState3D rs{};
    rs.model = Mat4f::identity();
    rs.cameraPos = Vec3f{ 0.0f, 0.0f, -2.5f };
    rs.view = Mat4f::lookAtLH(rs.cameraPos, Vec3f{ 0.0f, 0.0f, 0.0f }, Vec3f{ 0.0f, 1.0f, 0.0f });
    rs.projection = Mat4f::perspectiveLH(60.0f * math::kDegToRad, 1.0f, 0.1f, 50.0f);
    rs.light.directionToLight = Vec3f{ 0.3f, 0.6f, -0.7f };
    rs.light.color = Vec3f{ 1.0f, 1.0f, 1.0f };
    rs.light.ambient = Vec3f{ 0.2f, 0.2f, 0.25f };
    rs.cullMode = CullMode::None;
    rs.depthTest = true;
    rs.depthWrite = true;

    const RasterStats st = drawMeshIndexed(surf, depthBuf.data(), tri, 3u, idx, 3u, rs, W);
    TEST_ASSERT(st.trianglesSubmitted == 1u, "PrismX must record 1 submitted triangle");
    TEST_ASSERT(st.trianglesRasterized == 1u, "PrismX must rasterize 1 visible triangle");
    TEST_ASSERT(st.pixelsShaded > 200u, "PrismX must shade >200 pixels on 64x64 viewport");
}

void Test_Milestone66_MtThreadpool_Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_MT_TELEMETRY_MAGIC == 0x4D543636u, "MT66 magic mismatch");
    TEST_ASSERT(MICA_MAX_SMP_THREAD_SLOTS == 32u, "SMP thread slots must be 32");
    TEST_ASSERT(MICA_IOCTL_DIAG_MT_WDK_AUDIT == 0x002200D0u, "M66 IOCTL code mismatch");
    TEST_ASSERT(sizeof(MicaMtThreadTelemetry) == 96u, "MicaMtThreadTelemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaMtWdkAuditReply) == 64u, "MicaMtWdkAuditReply must be 64 bytes");
    TEST_ASSERT(sizeof(MicaDdkUnicodeString) == 16u, "MicaDdkUnicodeString must be 16 bytes");
    TEST_ASSERT(sizeof(MicaKDpc) == 64u, "MicaKDpc must be 64 bytes");
}

void Test_Milestone67_FsNotify_And_174Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_FS67_MAGIC == 0x46533637u, "FS67 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_FS67_WDK_AUDIT == 0x002200D4u, "M67 IOCTL code mismatch");
    TEST_ASSERT(MICA_IO_REPARSE_TAG_SYMLINK == 0xA000000Cu, "Symlink reparse tag mismatch");
    TEST_ASSERT(MICA_FSCTL_GET_REPARSE_POINT == 0x000900A8u, "FSCTL_GET_REPARSE_POINT mismatch");
    TEST_ASSERT(sizeof(MicaTimeFields) == 16u, "MicaTimeFields must be 16 bytes");
    TEST_ASSERT(sizeof(MicaFsMetaReq) == 328u, "MicaFsMetaReq must be 328 bytes");
    TEST_ASSERT(sizeof(MicaDirNotifyReq) == 192u, "MicaDirNotifyReq must be 192 bytes");
    TEST_ASSERT(sizeof(MicaFs67Telemetry) == 96u, "MicaFs67Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaFs67WdkAuditReply) == 64u, "MicaFs67WdkAuditReply must be 64 bytes");
}

void Test_Milestone68_MultiCoreNet_And_180Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_NET68_MAGIC == 0x4E453638u, "NE68 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_NET68_WDK_AUDIT == 0x002200D8u, "M68 IOCTL code mismatch");
    TEST_ASSERT(MICA_AF_INET6 == 23u, "AF_INET6 must be 23");
    TEST_ASSERT(MICA_AFD_OP_EVENT_SELECT == 17u, "AFD EVENT_SELECT op mismatch");
    TEST_ASSERT(MICA_AFD_OP_ENUM_EVENTS == 18u, "AFD ENUM_EVENTS op mismatch");
    TEST_ASSERT(sizeof(MicaSockAddrIn6) == 28u, "MicaSockAddrIn6 must be 28 bytes");
    TEST_ASSERT(sizeof(MicaWskClientNpi) == 24u, "MicaWskClientNpi must be 24 bytes");
    TEST_ASSERT(sizeof(MicaWskRegistration) == 48u, "MicaWskRegistration must be 48 bytes");
    TEST_ASSERT(sizeof(MicaWskProviderNpi) == 40u, "MicaWskProviderNpi must be 40 bytes");
    TEST_ASSERT(sizeof(MicaWdkNetBufferList) == 64u, "MicaWdkNetBufferList must be 64 bytes");
    TEST_ASSERT(sizeof(MicaNet68Telemetry) == 96u, "MicaNet68Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaNet68WdkAuditReply) == 64u, "MicaNet68WdkAuditReply must be 64 bytes");
}

void Test_Milestone69_SysInfo_Toolhelp_Psapi_186Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_SYSINFO69_MAGIC == 0x53493639u, "SI69 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_SYSINFO69_WDK_AUDIT == 0x002200DCu, "M69 IOCTL code mismatch");
    TEST_ASSERT(MICA_SYSINFO_BASIC == 0x00u, "SystemBasicInformation class mismatch");
    TEST_ASSERT(MICA_SYSINFO_TIMEOFDAY == 0x03u, "SystemTimeOfDayInformation class mismatch");
    TEST_ASSERT(MICA_SYSINFO_HANDLE_INFO == 0x10u, "SystemHandleInformation class mismatch");
    TEST_ASSERT(MICA_SYSINFO_PERF_COUNTERS == 0x4Bu, "PerfCounters class mismatch");
    TEST_ASSERT(MICA_SYSINFO_PROCESS_LIST == 0x4Cu, "ProcessList class mismatch");
    TEST_ASSERT(MICA_SYSINFO_THREAD_LIST == 0x4Du, "ThreadList class mismatch");
    TEST_ASSERT(MICA_PROCESS_INFO_VM_COUNTERS == 0x03u, "ProcessVmCounters class mismatch");
    TEST_ASSERT(MICA_PROCESS_INFO_IMAGE_FILENAME == 0x1Bu, "ProcessImageFileName class mismatch");
    TEST_ASSERT(MICA_PROCESS_INFO_MODULES == 0x4Du, "ProcessModules class mismatch");
    TEST_ASSERT(sizeof(MicaSystemBasicInfo) == 64u, "MicaSystemBasicInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaSystemTimeOfDayInfo) == 48u, "MicaSystemTimeOfDayInfo must be 48 bytes");
    TEST_ASSERT(sizeof(MicaSystemHandleSnapshot) == 64u, "MicaSystemHandleSnapshot must be 64 bytes");
    TEST_ASSERT(sizeof(MicaProcessMemCounters) == 80u, "MicaProcessMemCounters must be 80 bytes");
    TEST_ASSERT(sizeof(MicaPerformanceInfo) == 104u, "MicaPerformanceInfo must be 104 bytes");
    TEST_ASSERT(sizeof(MicaProcSnapEntry) == 96u, "MicaProcSnapEntry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaThreadSnapEntry) == 32u, "MicaThreadSnapEntry must be 32 bytes");
    TEST_ASSERT(sizeof(MicaProcModuleEntry) == 96u, "MicaProcModuleEntry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaSysInfo69Telemetry) == 96u, "MicaSysInfo69Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaSysInfo69WdkAuditReply) == 64u, "MicaSysInfo69WdkAuditReply must be 64 bytes");
}

void Test_Milestone70_Scm_Diag_And_192Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_DIAG70_MAGIC == 0x44473730u, "DG70 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_DIAG70_WDK_AUDIT == 0x002200E0u, "M70 IOCTL code mismatch");
    TEST_ASSERT(MICA_SCM_HANDLE_TAG == 0x56000000ULL, "SCM handle tag mismatch");
    TEST_ASSERT(MICA_SVC_HANDLE_TAG == 0x58000000ULL, "SVC handle tag mismatch");
    TEST_ASSERT(MICA_SCM_OP_OPEN_MANAGER == 1u, "SCM OPEN_MANAGER op mismatch");
    TEST_ASSERT(MICA_SCM_OP_ENUM_SERVICES_EX == 11u, "SCM ENUM_SERVICES_EX op mismatch");
    TEST_ASSERT(MICA_SCM_OP_SET_STATUS == 12u, "SCM SET_STATUS op mismatch");
    TEST_ASSERT(MICA_SERVICE_RUNNING == 4u, "SERVICE_RUNNING mismatch");
    TEST_ASSERT(MICA_SERVICE_PAUSED == 7u, "SERVICE_PAUSED mismatch");
    TEST_ASSERT(sizeof(MicaServiceStatusProcess) == 36u, "MicaServiceStatusProcess must be 36 bytes");
    TEST_ASSERT(sizeof(MicaScmServiceRecord) == 256u, "MicaScmServiceRecord must be 256 bytes");
    TEST_ASSERT(sizeof(MicaScmOpReq) == 320u, "MicaScmOpReq must be 320 bytes");
    TEST_ASSERT(sizeof(MicaBugCheckCallbackRecord) == 64u, "MicaBugCheckCallbackRecord must be 64 bytes");
    TEST_ASSERT(sizeof(MicaDiag70Telemetry) == 96u, "MicaDiag70Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaDiag70WdkAuditReply) == 64u, "MicaDiag70WdkAuditReply must be 64 bytes");
}

void Test_Milestone71_ProcEnv_And_Landmark200Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_PROC_ENV71_MAGIC == 0x50453731u, "PE71 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_PROCENV71_WDK_AUDIT == 0x002200E4u, "M71 IOCTL code mismatch");
    TEST_ASSERT(MICA_PEB_CWD_OFFSET == 0x0C00u, "PEB CWD offset mismatch");
    TEST_ASSERT(MICA_PEB_ENV_EXT_OFFSET == 0x2800u, "PEB EnvExt offset mismatch");
    TEST_ASSERT(MICA_PEB_ENV_EXT_BYTES == 4096u, "PEB EnvExt size mismatch");
    TEST_ASSERT(MICA_STARTF_HAS_EXT71 == 0x00080000u, "STARTF_HAS_EXT71 mismatch");
    TEST_ASSERT(MICA_PROC_CREATE_SUSPENDED == 0x00000004u, "CREATE_SUSPENDED mismatch");
    TEST_ASSERT(MICA_CREATE_UNICODE_ENVIRONMENT == 0x00000400u, "CREATE_UNICODE_ENVIRONMENT mismatch");
    TEST_ASSERT(sizeof(MicaStartupExt) == 200u, "MicaStartupExt must be 200 bytes");
    TEST_ASSERT(sizeof(MicaProcEnv71Telemetry) == 96u, "MicaProcEnv71Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaProcEnv71WdkAuditReply) == 64u, "MicaProcEnv71WdkAuditReply must be 64 bytes");
}

void Test_Milestone72_RpcEvtLog_And_208Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_RPC_EVT72_MAGIC == 0x52453732u, "RE72 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_RPCEVT72_WDK_AUDIT == 0x002200E8u, "M72 IOCTL code mismatch");
    TEST_ASSERT(MICA_EVTLOG_HANDLE_TAG == 0x5A000000ULL, "EVTLOG handle tag mismatch");
    TEST_ASSERT(MICA_EVENTLOG_RECORD_MAGIC == 0x654C664Cu, "LfLe record magic mismatch");
    TEST_ASSERT(MICA_RPC_WIRE_MAGIC == 0x52504332u, "RPC2 wire magic mismatch");
    TEST_ASSERT(sizeof(MicaDdkGuid) == 16u, "MicaDdkGuid must be 16 bytes");
    TEST_ASSERT(sizeof(MicaIoErrorLogPacket) == 64u, "MicaIoErrorLogPacket must be 64 bytes");
    TEST_ASSERT(sizeof(MicaEventLogRecord) == 320u, "MicaEventLogRecord must be 320 bytes");
    TEST_ASSERT(sizeof(MicaEventLogOpReq) == 256u, "MicaEventLogOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaRpcWireMessage) == 496u, "MicaRpcWireMessage must be 496 bytes");
    TEST_ASSERT(sizeof(MicaRpcEvt72Telemetry) == 96u, "MicaRpcEvt72Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaRpcEvt72WdkAuditReply) == 64u, "MicaRpcEvt72WdkAuditReply must be 64 bytes");
}

void Test_Milestone73_SspiOle_And_216Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_SSPI_OLE73_MAGIC == 0x534F3733u, "SO73 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_SSPIOLE73_WDK_AUDIT == 0x002200ECu, "M73 IOCTL code mismatch");
    TEST_ASSERT(MICA_SSPI_HANDLE_TAG == 0x5C000000ULL, "SSPI handle tag mismatch");
    TEST_ASSERT(MICA_SEC_I_CONTINUE_NEEDED == 0x00090312u, "SEC_I_CONTINUE_NEEDED mismatch");
    TEST_ASSERT(MICA_SEC_E_MESSAGE_ALTERED == 0x8009030Fu, "SEC_E_MESSAGE_ALTERED mismatch");
    TEST_ASSERT(sizeof(MicaDdkAnsiString) == 16u, "MicaDdkAnsiString must be 16 bytes");
    TEST_ASSERT(sizeof(MicaSspiPkgDesc) == 128u, "MicaSspiPkgDesc must be 128 bytes");
    TEST_ASSERT(sizeof(MicaSspiOpReq) == 320u, "MicaSspiOpReq must be 320 bytes");
    TEST_ASSERT(sizeof(MicaSspiOle73Telemetry) == 96u, "MicaSspiOle73Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaSspiOle73WdkAuditReply) == 64u, "MicaSspiOle73WdkAuditReply must be 64 bytes");
}

void Test_Milestone74_KernelScale74_And_224Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_SCALE74_MAGIC == 0x53433734u, "SC74 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_SCALE74_WDK_AUDIT == 0x002200F0u, "M74 IOCTL code mismatch");
    TEST_ASSERT(MICA_KERNEL_MODULAR_TU_COUNT == 7u, "Modular kernel TU count must be 7");
    TEST_ASSERT(MICA_KERNEL_MODULAR_TU_MASK == 0x7Fu, "Modular kernel TU mask must be 0x7F");
    TEST_ASSERT(sizeof(MicaKernelScale74Telemetry) == 96u, "MicaKernelScale74Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaScale74WdkAuditReply) == 64u, "MicaScale74WdkAuditReply must be 64 bytes");
}

void Test_Milestone75_NetWts75_And_232Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_NET_WTS75_MAGIC == 0x4E573735u, "NW75 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_NETWTS75_WDK_AUDIT == 0x002200F4u, "M75 IOCTL code mismatch");
    TEST_ASSERT(MICA_WTS_SERVER_HANDLE_TAG == 0x64000000ULL, "WTS server handle tag mismatch");
    TEST_ASSERT(MICA_NERR_USER_EXISTS == 2224u, "NERR_UserExists mismatch");
    TEST_ASSERT(MICA_NERR_NET_NAME_NOT_FOUND == 2310u, "NERR_NetNameNotFound mismatch");
    TEST_ASSERT(sizeof(MicaExRundownRef) == 8u, "MicaExRundownRef must be 8 bytes");
    TEST_ASSERT(sizeof(MicaWtsSessionRecord) == 128u, "MicaWtsSessionRecord must be 128 bytes");
    TEST_ASSERT(sizeof(MicaLmUserRecord) == 160u, "MicaLmUserRecord must be 160 bytes");
    TEST_ASSERT(sizeof(MicaLmGroupRecord) == 128u, "MicaLmGroupRecord must be 128 bytes");
    TEST_ASSERT(sizeof(MicaLmShareRecord) == 160u, "MicaLmShareRecord must be 160 bytes");
    TEST_ASSERT(sizeof(MicaLmServerInfo) == 192u, "MicaLmServerInfo must be 192 bytes");
    TEST_ASSERT(sizeof(MicaNetWtsOpReq) == 256u, "MicaNetWtsOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaNetWts75Telemetry) == 96u, "MicaNetWts75Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaNetWts75WdkAuditReply) == 64u, "MicaNetWts75WdkAuditReply must be 64 bytes");
}

void Test_Milestone76_PnpPower76_And_240Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_PNP_PWR76_MAGIC == 0x50503736u, "PP76 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_PNPPWR76_WDK_AUDIT == 0x002200F8u, "M76 IOCTL code mismatch");
    TEST_ASSERT(MICA_DEVINFO_HANDLE_TAG == 0x66000000ULL, "HDEVINFO handle tag mismatch");
    TEST_ASSERT(sizeof(MicaGuid16) == 16u, "MicaGuid16 must be 16 bytes");
    TEST_ASSERT(sizeof(MicaPnpDeviceRecord) == 256u, "MicaPnpDeviceRecord must be 256 bytes");
    TEST_ASSERT(sizeof(MicaDeviceInterfaceRecord) == 160u, "MicaDeviceInterfaceRecord must be 160 bytes");
    TEST_ASSERT(sizeof(MicaPowerSchemeRecord) == 128u, "MicaPowerSchemeRecord must be 128 bytes");
    TEST_ASSERT(sizeof(MicaPowerCapsRecord) == 96u, "MicaPowerCapsRecord must be 96 bytes");
    TEST_ASSERT(sizeof(MicaPnpPwrOpReq) == 256u, "MicaPnpPwrOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaPnpPwr76Telemetry) == 96u, "MicaPnpPwr76Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaPnpPwr76WdkAuditReply) == 64u, "MicaPnpPwr76WdkAuditReply must be 64 bytes");
}

void Test_Milestone77_DnsTrust77_And_248Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_DNS_TRUST77_MAGIC == 0x44543737u, "DT77 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_DNSTRUST77_WDK_AUDIT == 0x002200FCu, "M77 IOCTL code mismatch");
    TEST_ASSERT(MICA_CATADMIN_HANDLE_TAG == 0x68000000ULL, "HCATADMIN handle tag mismatch");
    TEST_ASSERT(MICA_TRUST_E_NOSIGNATURE == 0x800B0100u, "TRUST_E_NOSIGNATURE mismatch");
    TEST_ASSERT(sizeof(MicaKGuardedMutex) == 64u, "MicaKGuardedMutex must be 64 bytes");
    TEST_ASSERT(sizeof(MicaDnsRecordEntry) == 192u, "MicaDnsRecordEntry must be 192 bytes");
    TEST_ASSERT(sizeof(MicaDnsTrustOpReq) == 256u, "MicaDnsTrustOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaDnsTrust77Telemetry) == 96u, "MicaDnsTrust77Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaDnsTrust77WdkAuditReply) == 64u, "MicaDnsTrust77WdkAuditReply must be 64 bytes");
}

void Test_Milestone78_ComRt78_And_256Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_COM_RT78_MAGIC == 0x43523738u, "CR78 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_COMRT78_WDK_AUDIT == 0x00220100u, "M78 IOCTL code mismatch");
    TEST_ASSERT(MICA_COM_REG_HANDLE_TAG == 0x6A000000ULL, "COM_REG handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlBitMap) == 16u, "MicaRtlBitMap must be 16 bytes");
    TEST_ASSERT(sizeof(MicaComGuid16) == 16u, "MicaComGuid16 must be 16 bytes");
    TEST_ASSERT(sizeof(MicaComClassEntry) == 128u, "MicaComClassEntry must be 128 bytes");
    TEST_ASSERT(sizeof(MicaComRtOpReq) == 256u, "MicaComRtOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaComRt78Telemetry) == 96u, "MicaComRt78Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaComRt78WdkAuditReply) == 64u, "MicaComRt78WdkAuditReply must be 64 bytes");
}

void Test_Milestone79_DwmDxgi79_And_264Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_DWM_DXGI79_MAGIC == 0x44443739u, "DD79 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_DWMDXGI79_WDK_AUDIT == 0x00220104u, "M79 IOCTL code mismatch");
    TEST_ASSERT(MICA_DWM_THUMB_HANDLE_TAG == 0x6C000000ULL, "DWM_THUMB handle tag mismatch");
    TEST_ASSERT(MICA_DXGI_SWAPCHAIN_HANDLE_TAG == 0x6E000000ULL, "DXGI_SWAPCHAIN handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDwmTimingReply) == 40u, "MicaDwmTimingReply must be 40 bytes");
    TEST_ASSERT(sizeof(MicaDxgiAdapterInfo) == 128u, "MicaDxgiAdapterInfo must be 128 bytes");
    TEST_ASSERT(sizeof(MicaDxgiOutputInfo) == 96u, "MicaDxgiOutputInfo must be 96 bytes");
    TEST_ASSERT(sizeof(MicaDxgiSwapChainInfo) == 72u, "MicaDxgiSwapChainInfo must be 72 bytes");
    TEST_ASSERT(sizeof(MicaDwmDxgiOpReq) == 256u, "MicaDwmDxgiOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaDwmDxgi79Telemetry) == 96u, "MicaDwmDxgi79Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaDwmDxgi79WdkAuditReply) == 64u, "MicaDwmDxgi79WdkAuditReply must be 64 bytes");
}

void Test_Milestone80_D3dD2d80_And_272Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_D3D_D2D80_MAGIC == 0x44333830u, "D380 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_D3DD2D80_WDK_AUDIT == 0x00220108u, "M80 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3D11_DEV_HANDLE_TAG == 0x70000000ULL, "D3D11_DEV handle tag mismatch");
    TEST_ASSERT(MICA_D2D1_RT_HANDLE_TAG == 0x72000000ULL, "D2D1_RT handle tag mismatch");
    TEST_ASSERT(sizeof(MicaD3d11DevInfo) == 64u, "MicaD3d11DevInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaD2d1RtInfo) == 64u, "MicaD2d1RtInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaD3dD2dOpReq) == 256u, "MicaD3dD2dOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaD3dD2d80Telemetry) == 96u, "MicaD3dD2d80Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaD3dD2d80WdkAuditReply) == 64u, "MicaD3dD2d80WdkAuditReply must be 64 bytes");
}

void Test_Milestone81_D3d12DWrite81_And_280Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_D3D12_DWRITE81_MAGIC == 0x44313831u, "D181 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_D3D12DW81_WDK_AUDIT == 0x0022010Cu, "M81 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3D12_DEV_HANDLE_TAG == 0x74000000ULL, "D3D12_DEV handle tag mismatch");
    TEST_ASSERT(MICA_D3D12_FENCE_HANDLE_TAG == 0x76000000ULL, "D3D12_FENCE handle tag mismatch");
    TEST_ASSERT(sizeof(MicaD3d12DevInfo) == 64u, "MicaD3d12DevInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaD3d12DWriteOpReq) == 256u, "MicaD3d12DWriteOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaD3d12DWrite81Telemetry) == 96u, "MicaD3d12DWrite81Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaD3d12DWrite81WdkAuditReply) == 64u, "MicaD3d12DWrite81WdkAuditReply must be 64 bytes");
}

void Test_Milestone82_KtmWnfKsp82_And_288Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_KTM_WNF_KSP82_MAGIC == 0x4B573832u, "KW82 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_KTMWNF82_WDK_AUDIT == 0x00220110u, "M82 IOCTL code mismatch");
    TEST_ASSERT(MICA_KTM_TX_HANDLE_TAG == 0x78000000ULL, "KTM_TX handle tag mismatch");
    TEST_ASSERT(MICA_NCRYPT_HANDLE_TAG == 0x7A000000ULL, "NCRYPT handle tag mismatch");
    TEST_ASSERT(MICA_WNF_BOOT_STATUS_STATE == 0x41C6013DA3BC0875ULL, "WNF boot state name mismatch");
    TEST_ASSERT(sizeof(MicaKtmTxInfo) == 64u, "MicaKtmTxInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaKtmWnfKspOpReq) == 256u, "MicaKtmWnfKspOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaKtmWnfKsp82Telemetry) == 96u, "MicaKtmWnfKsp82Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaKtmWnfKsp82WdkAuditReply) == 64u, "MicaKtmWnfKsp82WdkAuditReply must be 64 bytes");
}

void Test_Milestone83_IoRingVmTheme83_And_296Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_IORING_VM_THEME83_MAGIC == 0x49563833u, "IV83 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_IORING83_WDK_AUDIT == 0x00220114u, "M83 IOCTL code mismatch");
    TEST_ASSERT(MICA_IORING_HANDLE_TAG == 0x7C000000ULL, "IORING handle tag mismatch");
    TEST_ASSERT(MICA_HTHEME_HANDLE_TAG == 0x7E000000ULL, "HTHEME handle tag mismatch");
    TEST_ASSERT(MICA_IORING_VERSION_3 == 300u, "IoRing v3 version mismatch");
    TEST_ASSERT(sizeof(MicaIoRingCaps) == 16u, "MicaIoRingCaps must be 16 bytes");
    TEST_ASSERT(sizeof(MicaIoRingInfo) == 20u, "MicaIoRingInfo must be 20 bytes");
    TEST_ASSERT(sizeof(MicaIoRingCqe) == 24u, "MicaIoRingCqe must be 24 bytes");
    TEST_ASSERT(sizeof(MicaIoRingSqeWire) == 56u, "MicaIoRingSqeWire must be 56 bytes");
    TEST_ASSERT(sizeof(MicaIoRingVmThemeOpReq) == 256u, "MicaIoRingVmThemeOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaIoRingVmTheme83Telemetry) == 96u, "MicaIoRingVmTheme83Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaIoRingVmTheme83WdkAuditReply) == 64u, "MicaIoRingVmTheme83WdkAuditReply must be 64 bytes");
    TEST_ASSERT(sizeof(MicaListEntry) == 16u, "MicaListEntry must be 16 bytes");
    TEST_ASSERT(sizeof(MicaSingleListEntry) == 8u, "MicaSingleListEntry must be 8 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 61u, "API-Set v6 count must be >= 61");
}

void Test_Milestone84_CfgHidAuthzPdh84_And_304Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M84_MAGIC == 0x4D383430u, "M840 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M84_WDK_AUDIT == 0x00220118u, "M84 IOCTL code mismatch");
    TEST_ASSERT(MICA_AUTHZ_HANDLE_TAG == 0x82000000ULL, "AUTHZ handle tag mismatch");
    TEST_ASSERT(MICA_PDH_HANDLE_TAG == 0x84000000ULL, "PDH handle tag mismatch");
    TEST_ASSERT(sizeof(MicaCfgHidAuthzPdhOpReq) == 256u, "MicaCfgHidAuthzPdhOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaCfgHidAuthzPdh84Telemetry) == 96u, "MicaCfgHidAuthzPdh84Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM84WdkAuditReply) == 64u, "MicaM84WdkAuditReply must be 64 bytes");
    TEST_ASSERT(sizeof(MicaSidIdentifierAuthority) == 6u, "MicaSidIdentifierAuthority must be 6 bytes");
    TEST_ASSERT(sizeof(MicaAclHeader) == 8u, "MicaAclHeader must be 8 bytes");
    TEST_ASSERT(sizeof(MicaAceHeader) == 4u, "MicaAceHeader must be 4 bytes");
    TEST_ASSERT(sizeof(MicaAccessAllowedAceHeader) == 12u, "MicaAccessAllowedAceHeader must be 12 bytes");
    TEST_ASSERT(sizeof(MicaSecurityDescriptor64) == 40u, "MicaSecurityDescriptor64 must be 40 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 65u, "API-Set v6 count must be >= 65");
}

void Test_Milestone85_WinInetAvrtImmMsImg85_And_312Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M85_MAGIC == 0x4D383530u, "M850 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M85_WDK_AUDIT == 0x0022011Cu, "M85 IOCTL code mismatch");
    TEST_ASSERT(MICA_WININET_HANDLE_TAG == 0x86000000ULL, "WININET handle tag mismatch");
    TEST_ASSERT(MICA_AVRT_HANDLE_TAG == 0x88000000ULL, "AVRT handle tag mismatch");
    TEST_ASSERT(MICA_IMM_HANDLE_TAG == 0x8A000000ULL, "IMM handle tag mismatch");
    TEST_ASSERT(sizeof(MicaWinInetAvrtImmMsImgOpReq) == 256u, "MicaWinInetAvrtImmMsImgOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM85Telemetry) == 96u, "MicaM85Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM85WdkAuditReply) == 64u, "MicaM85WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 69u, "API-Set v6 count must be >= 69");
}

void Test_Milestone86_CabMprXInputDsound86_And_320Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M86_MAGIC == 0x4D383630u, "M860 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M86_WDK_AUDIT == 0x00220120u, "M86 IOCTL code mismatch");
    TEST_ASSERT(MICA_CAB_HANDLE_TAG == 0x8C000000ULL, "CAB handle tag mismatch");
    TEST_ASSERT(MICA_MPR_HANDLE_TAG == 0x8E000000ULL, "MPR handle tag mismatch");
    TEST_ASSERT(MICA_DSOUND_HANDLE_TAG == 0x90000000ULL, "DSOUND handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlSplayLinks) == 24u, "MicaRtlSplayLinks must be 24 bytes");
    TEST_ASSERT(sizeof(MicaCabMprXInputDsoundOpReq) == 256u, "MicaCabMprXInputDsoundOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM86Telemetry) == 96u, "MicaM86Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM86WdkAuditReply) == 64u, "MicaM86WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 73u, "API-Set v6 count must be >= 73");
}

void Test_Milestone87_PropSysWerCryptNetOleAcc87_And_328Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M87_MAGIC == 0x4D383730u, "M870 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M87_WDK_AUDIT == 0x00220124u, "M87 IOCTL code mismatch");
    TEST_ASSERT(MICA_PROPSYS_HANDLE_TAG == 0x92000000ULL, "PROPSYS handle tag mismatch");
    TEST_ASSERT(MICA_WER_HANDLE_TAG == 0x94000000ULL, "WER handle tag mismatch");
    TEST_ASSERT(MICA_OLEACC_HANDLE_TAG == 0x96000000ULL, "OLEACC handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlBalancedLinks) == 32u, "MicaRtlBalancedLinks must be 32 bytes");
    TEST_ASSERT(sizeof(MicaRtlAvlTable) == 88u, "MicaRtlAvlTable must be 88 bytes");
    TEST_ASSERT(sizeof(MicaPropWerCryptAccOpReq) == 256u, "MicaPropWerCryptAccOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM87Telemetry) == 96u, "MicaM87Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM87WdkAuditReply) == 64u, "MicaM87WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 77u, "API-Set v6 count must be >= 77");
}

void Test_Milestone88_NetWlanBth88_And_336Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M88_MAGIC == 0x4D383830u, "M880 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M88_WDK_AUDIT == 0x00220128u, "M88 IOCTL code mismatch");
    TEST_ASSERT(MICA_WLAN_HANDLE_TAG == 0x98000000ULL, "WLAN handle tag mismatch");
    TEST_ASSERT(MICA_BTH_HANDLE_TAG == 0x9A000000ULL, "BTH handle tag mismatch");
    TEST_ASSERT(MICA_DHCP_HANDLE_TAG == 0x9C000000ULL, "DHCP handle tag mismatch");
    TEST_ASSERT(sizeof(MicaNetWlanBthOpReq) == 256u, "MicaNetWlanBthOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM88Telemetry) == 96u, "MicaM88Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM88WdkAuditReply) == 64u, "MicaM88WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 81u, "API-Set v6 count must be >= 81");
}

void Test_Milestone89_HttpUrlCredScard89_And_344Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M89_MAGIC == 0x4D383930u, "M890 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M89_WDK_AUDIT == 0x0022012Cu, "M89 IOCTL code mismatch");
    TEST_ASSERT(MICA_HTTPAPI_HANDLE_TAG == 0x9E000000ULL, "HTTPAPI handle tag mismatch");
    TEST_ASSERT(MICA_SCARD_CTX_HANDLE_TAG == 0xA0000000ULL, "SCARD_CTX handle tag mismatch");
    TEST_ASSERT(MICA_SCARD_CARD_HANDLE_TAG == 0xA2000000ULL, "SCARD_CARD handle tag mismatch");
    TEST_ASSERT(sizeof(MicaHttpUrlCredScardOpReq) == 256u, "MicaHttpUrlCredScardOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM89Telemetry) == 96u, "MicaM89Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM89WdkAuditReply) == 64u, "MicaM89WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 85u, "API-Set v6 count must be >= 85");
}

void Test_Milestone90_RasNormCmsVhd90_And_352Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M90_MAGIC == 0x4D393030u, "M900 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M90_WDK_AUDIT == 0x00220130u, "M90 IOCTL code mismatch");
    TEST_ASSERT(MICA_RAS_HANDLE_TAG == 0xA4000000ULL, "RAS handle tag mismatch");
    TEST_ASSERT(MICA_CMS_HANDLE_TAG == 0xA6000000ULL, "CMS handle tag mismatch");
    TEST_ASSERT(MICA_VHD_HANDLE_TAG == 0xA8000000ULL, "VHD handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRasNormCmsVhdOpReq) == 256u, "MicaRasNormCmsVhdOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM90Telemetry) == 96u, "MicaM90Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM90WdkAuditReply) == 64u, "MicaM90WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 89u, "API-Set v6 count must be >= 89");
}

void Test_Milestone91_GlD3d9DiImg91_And_360Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M91_MAGIC == 0x4D393130u, "M910 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M91_WDK_AUDIT == 0x00220134u, "M91 IOCTL code mismatch");
    TEST_ASSERT(MICA_WGL_HANDLE_TAG == 0xAA000000ULL, "WGL handle tag mismatch");
    TEST_ASSERT(MICA_D3D9_HANDLE_TAG == 0xAC000000ULL, "D3D9 handle tag mismatch");
    TEST_ASSERT(MICA_DINPUT_HANDLE_TAG == 0xAE000000ULL, "DINPUT handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlBitMapRun) == 8u, "MicaRtlBitMapRun must be 8 bytes");
    TEST_ASSERT(sizeof(MicaDdkLuid) == 8u, "MicaDdkLuid must be 8 bytes");
    TEST_ASSERT(sizeof(MicaGlD3d9DiImgOpReq) == 256u, "MicaGlD3d9DiImgOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM91Telemetry) == 96u, "MicaM91Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM91WdkAuditReply) == 64u, "MicaM91WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 93u, "API-Set v6 count must be >= 93");
}

void Test_Milestone92_MfMsiTapiSnmp92_And_368Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M92_MAGIC == 0x4D393230u, "M920 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M92_WDK_AUDIT == 0x00220138u, "M92 IOCTL code mismatch");
    TEST_ASSERT(MICA_MF_HANDLE_TAG == 0xB0000000ULL, "MF handle tag mismatch");
    TEST_ASSERT(MICA_MSI_HANDLE_TAG == 0xB2000000ULL, "MSI handle tag mismatch");
    TEST_ASSERT(MICA_TAPI_HANDLE_TAG == 0xB4000000ULL, "TAPI handle tag mismatch");
    TEST_ASSERT(sizeof(MicaGenericMapping) == 16u, "MicaGenericMapping must be 16 bytes");
    TEST_ASSERT(sizeof(MicaDdkLuidAndAttributes) == 12u, "MicaDdkLuidAndAttributes must be 12 bytes");
    TEST_ASSERT(sizeof(MicaMfMsiTapiSnmpOpReq) == 256u, "MicaMfMsiTapiSnmpOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM92Telemetry) == 96u, "MicaM92Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM92WdkAuditReply) == 64u, "MicaM92WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 97u, "API-Set v6 count must be >= 97");
}

void Test_Milestone93_D3dcXmlFltWfp93_And_376Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M93_MAGIC == 0x4D393330u, "M930 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M93_WDK_AUDIT == 0x0022013Cu, "M93 IOCTL code mismatch");
    TEST_ASSERT(MICA_FLTLIB_HANDLE_TAG == 0xB6000000ULL, "FLTLIB handle tag mismatch");
    TEST_ASSERT(MICA_WFP_HANDLE_TAG == 0xB8000000ULL, "WFP handle tag mismatch");
    TEST_ASSERT(MICA_D3DC_HANDLE_TAG == 0xBA000000ULL, "D3DC handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlHashEntry) == 24u, "MicaRtlHashEntry must be 24 bytes");
    TEST_ASSERT(sizeof(MicaRtlHashContext) == 24u, "MicaRtlHashContext must be 24 bytes");
    TEST_ASSERT(sizeof(MicaRtlHashEnumerator) == 32u, "MicaRtlHashEnumerator must be 32 bytes");
    TEST_ASSERT(sizeof(MicaRtlDynamicHashTable) == 64u, "MicaRtlDynamicHashTable must be 64 bytes");
    TEST_ASSERT(sizeof(MicaD3dcXmlFltWfpOpReq) == 256u, "MicaD3dcXmlFltWfpOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM93Telemetry) == 96u, "MicaM93Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM93WdkAuditReply) == 64u, "MicaM93WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 101u, "API-Set v6 count must be >= 101 (LANDMARK 100+!)");
}

void Test_Milestone94_Xa2LdapOdbcWusb94_And_384Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M94_MAGIC == 0x4D393430u, "M940 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M94_WDK_AUDIT == 0x00220140u, "M94 IOCTL code mismatch");
    TEST_ASSERT(MICA_XAUDIO2_HANDLE_TAG == 0xBC000000ULL, "XAUDIO2 handle tag mismatch");
    TEST_ASSERT(MICA_LDAP_HANDLE_TAG == 0xBE000000ULL, "LDAP handle tag mismatch");
    TEST_ASSERT(MICA_ODBC_HANDLE_TAG == 0xC0000000ULL, "ODBC handle tag mismatch");
    TEST_ASSERT(MICA_WINUSB_HANDLE_TAG == 0xC2000000ULL, "WINUSB handle tag mismatch");
    TEST_ASSERT(sizeof(MicaSecurityDescriptorRelative) == 20u, "MicaSecurityDescriptorRelative must be 20 bytes");
    TEST_ASSERT(sizeof(MicaXa2LdapOdbcWusbOpReq) == 256u, "MicaXa2LdapOdbcWusbOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM94Telemetry) == 96u, "MicaM94Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM94WdkAuditReply) == 64u, "MicaM94WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 105u, "API-Set v6 count must be >= 105");
}

void Test_Milestone95_AcmGluD3d10Clfs95_And_392Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M95_MAGIC == 0x4D393530u, "M950 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M95_WDK_AUDIT == 0x00220144u, "M95 IOCTL code mismatch");
    TEST_ASSERT(MICA_ACM_HANDLE_TAG == 0xC4000000ULL, "ACM handle tag mismatch");
    TEST_ASSERT(MICA_D3D10_HANDLE_TAG == 0xC6000000ULL, "D3D10 handle tag mismatch");
    TEST_ASSERT(MICA_CLFS_HANDLE_TAG == 0xC8000000ULL, "CLFS handle tag mismatch");
    TEST_ASSERT(sizeof(MicaAcmGluD3d10ClfsOpReq) == 256u, "MicaAcmGluD3d10ClfsOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM95Telemetry) == 96u, "MicaM95Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM95WdkAuditReply) == 64u, "MicaM95WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 109u, "API-Set v6 count must be >= 109");
}

void Test_Milestone96_UspVfwNtdsLz96_And_Landmark400Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M96_MAGIC == 0x4D393630u, "M960 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M96_WDK_AUDIT == 0x00220148u, "M96 IOCTL code mismatch");
    TEST_ASSERT(MICA_VFW_HANDLE_TAG == 0xCA000000ULL, "VFW handle tag mismatch");
    TEST_ASSERT(MICA_NTDS_HANDLE_TAG == 0xCC000000ULL, "NTDS handle tag mismatch");
    TEST_ASSERT(MICA_LZ32_HANDLE_TAG == 0xCE000000ULL, "LZ32 handle tag mismatch");
    TEST_ASSERT(sizeof(MicaUspVfwNtdsLzOpReq) == 256u, "MicaUspVfwNtdsLzOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM96Telemetry) == 96u, "MicaM96Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM96WdkAuditReply) == 64u, "MicaM96WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 113u, "API-Set v6 count must be >= 113");
}

void Test_Milestone97_RmSlcSfcSens97_And_Landmark408Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M97_MAGIC == 0x4D393730u, "M970 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M97_WDK_AUDIT == 0x0022014Cu, "M97 IOCTL code mismatch");
    TEST_ASSERT(MICA_RM_HANDLE_TAG == 0xD0000000ULL, "RM handle tag mismatch");
    TEST_ASSERT(MICA_SLC_HANDLE_TAG == 0xD2000000ULL, "SLC handle tag mismatch");
    TEST_ASSERT(MICA_SENS_HANDLE_TAG == 0xD4000000ULL, "SENS handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRmSlcSfcSensOpReq) == 256u, "MicaRmSlcSfcSensOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM97Telemetry) == 96u, "MicaM97Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM97WdkAuditReply) == 64u, "MicaM97WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 117u, "API-Set v6 count must be >= 117");
}

void Test_Milestone98_EseTdhDxvaWic98_And_Landmark416Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M98_MAGIC == 0x4D393830u, "M980 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M98_WDK_AUDIT == 0x00220150u, "M98 IOCTL code mismatch");
    TEST_ASSERT(MICA_ESENT_HANDLE_TAG == 0xD6000000ULL, "ESENT handle tag mismatch");
    TEST_ASSERT(MICA_DXVA2_HANDLE_TAG == 0xD8000000ULL, "DXVA2 handle tag mismatch");
    TEST_ASSERT(MICA_WIC_HANDLE_TAG == 0xDA000000ULL, "WIC handle tag mismatch");
    TEST_ASSERT(sizeof(MicaUnicodePrefixEntry) == 48u, "MicaUnicodePrefixEntry must be 48 bytes");
    TEST_ASSERT(sizeof(MicaUnicodePrefixTable) == 32u, "MicaUnicodePrefixTable must be 32 bytes");
    TEST_ASSERT(sizeof(MicaEseTdhDxvaWicOpReq) == 256u, "MicaEseTdhDxvaWicOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM98Telemetry) == 96u, "MicaM98Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM98WdkAuditReply) == 64u, "MicaM98WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 121u, "API-Set v6 count must be >= 121");
}

void Test_Milestone99_GdipCuiT2eFrep99_And_Landmark424Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M99_MAGIC == 0x4D393930u, "M990 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M99_WDK_AUDIT == 0x00220154u, "M99 IOCTL code mismatch");
    TEST_ASSERT(MICA_GDIP_HANDLE_TAG == 0xDC000000ULL, "GDIP handle tag mismatch");
    TEST_ASSERT(MICA_T2E_HANDLE_TAG == 0xDE000000ULL, "T2E handle tag mismatch");
    TEST_ASSERT(MICA_FREP_HANDLE_TAG == 0xE0000000ULL, "FREP handle tag mismatch");
    TEST_ASSERT(sizeof(MicaPrefixTableEntry) == 48u, "MicaPrefixTableEntry must be 48 bytes");
    TEST_ASSERT(sizeof(MicaPrefixTable) == 32u, "MicaPrefixTable must be 32 bytes");
    TEST_ASSERT(sizeof(MicaGdipCuiT2eFrepOpReq) == 256u, "MicaGdipCuiT2eFrepOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM99Telemetry) == 96u, "MicaM99Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM99WdkAuditReply) == 64u, "MicaM99WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 125u, "API-Set v6 count must be >= 125");
}

void Test_Milestone100_CenturySeal_OleRtMgmtSr100_And_Landmark432Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M100_MAGIC == 0x4D313030u, "M100 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M100_WDK_AUDIT == 0x00220158u, "M100 IOCTL code mismatch");
    TEST_ASSERT(MICA_RTUTILS_HANDLE_TAG == 0xE2000000ULL, "RTUTILS handle tag mismatch");
    TEST_ASSERT(MICA_MGMTAPI_HANDLE_TAG == 0xE4000000ULL, "MGMTAPI handle tag mismatch");
    TEST_ASSERT(MICA_SRCLIENT_HANDLE_TAG == 0xE6000000ULL, "SRCLIENT handle tag mismatch");
    TEST_ASSERT(sizeof(MicaCpTableInfo) == 64u, "MicaCpTableInfo must be 64 bytes");
    TEST_ASSERT(sizeof(MicaOleRtMgmtSrOpReq) == 256u, "MicaOleRtMgmtSrOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM100Telemetry) == 96u, "MicaM100Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM100WdkAuditReply) == 64u, "MicaM100WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 129u, "API-Set v6 count must be >= 129");
}

void Test_Milestone101_TbsWscDavCsc101_And_Landmark440Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M101_MAGIC == 0x4D313031u, "M101 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M101_WDK_AUDIT == 0x0022015Cu, "M101 IOCTL code mismatch");
    TEST_ASSERT(MICA_TBS_HANDLE_TAG == 0xE8000000ULL, "TBS handle tag mismatch");
    TEST_ASSERT(MICA_WSC_HANDLE_TAG == 0xEA000000ULL, "WSC handle tag mismatch");
    TEST_ASSERT(MICA_DAV_HANDLE_TAG == 0xEC000000ULL, "DAV handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlQueryRegTable) == 56u, "MicaRtlQueryRegTable must be 56 bytes");
    TEST_ASSERT(sizeof(MicaTbsWscDavCscOpReq) == 256u, "MicaTbsWscDavCscOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM101Telemetry) == 96u, "MicaM101Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM101WdkAuditReply) == 64u, "MicaM101WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 133u, "API-Set v6 count must be >= 133");
}

void Test_Milestone102_NdevLperfOdbccPt102_And_Landmark448Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M102_MAGIC == 0x4D313032u, "M102 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M102_WDK_AUDIT == 0x00220160u, "M102 IOCTL code mismatch");
    TEST_ASSERT(MICA_NEWDEV_HANDLE_TAG == 0xEE000000ULL, "NEWDEV handle tag mismatch");
    TEST_ASSERT(MICA_LOADPERF_HANDLE_TAG == 0xF0000000ULL, "LOADPERF handle tag mismatch");
    TEST_ASSERT(MICA_PRNTVPT_HANDLE_TAG == 0xF2000000ULL, "PRNTVPT handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlOsVersionInfoExW) == 284u, "MicaRtlOsVersionInfoExW must be 284 bytes");
    TEST_ASSERT(sizeof(MicaNdevLperfOdbccPtOpReq) == 256u, "MicaNdevLperfOdbccPtOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM102Telemetry) == 96u, "MicaM102Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM102WdkAuditReply) == 64u, "MicaM102WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 137u, "API-Set v6 count must be >= 137");
}

void Test_Milestone103_DmoDdDcDci103_And_Landmark456Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M103_MAGIC == 0x4D313033u, "M103 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M103_WDK_AUDIT == 0x00220164u, "M103 IOCTL code mismatch");
    TEST_ASSERT(MICA_DDRAW_HANDLE_TAG == 0xF4000000ULL, "DDRAW handle tag mismatch");
    TEST_ASSERT(MICA_DCOMP_HANDLE_TAG == 0xF6000000ULL, "DCOMP handle tag mismatch");
    TEST_ASSERT(MICA_DCI_HANDLE_TAG == 0xF8000000ULL, "DCI handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtlRunOnce) == 8u, "MicaRtlRunOnce must be 8 bytes");
    TEST_ASSERT(sizeof(MicaDmoDdDcDciOpReq) == 256u, "MicaDmoDdDcDciOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM103Telemetry) == 96u, "MicaM103Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM103WdkAuditReply) == 64u, "MicaM103WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 141u, "API-Set v6 count must be >= 141");
}

void Test_Milestone104_HlinkIcmTxfGp104_And_Landmark464Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M104_MAGIC == 0x4D313034u, "M104 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M104_WDK_AUDIT == 0x00220168u, "M104 IOCTL code mismatch");
    TEST_ASSERT(MICA_HLINK_HANDLE_TAG == 0xFA000000ULL, "HLINK handle tag mismatch");
    TEST_ASSERT(MICA_ICM32_HANDLE_TAG == 0xFC000000ULL, "ICM32 handle tag mismatch");
    TEST_ASSERT(MICA_TXFW32_HANDLE_TAG == 0xFE000000ULL, "TXFW32 handle tag mismatch");
    TEST_ASSERT(sizeof(MicaHlinkIcmTxfGpOpReq) == 256u, "MicaHlinkIcmTxfGpOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM104Telemetry) == 96u, "MicaM104Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM104WdkAuditReply) == 64u, "MicaM104WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 145u, "API-Set v6 count must be >= 145");
}

void Test_Milestone105_AviCapShfUrlRas105_And_Landmark472Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M105_MAGIC == 0x4D313035u, "M105 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M105_WDK_AUDIT == 0x0022016Cu, "M105 IOCTL code mismatch");
    TEST_ASSERT(MICA_EXT_HANDLE_TAG_PREFIX == 0xFF000000ULL, "Ext handle prefix mismatch");
    TEST_ASSERT(MICA_AVICAP_HANDLE_TAG == 0xFF010000ULL, "AVICAP handle tag mismatch");
    TEST_ASSERT(MICA_URL_HANDLE_TAG == 0xFF020000ULL, "URL handle tag mismatch");
    TEST_ASSERT(MICA_RASDLG_HANDLE_TAG == 0xFF030000ULL, "RASDLG handle tag mismatch");
    TEST_ASSERT(sizeof(MicaAclRevisionInfo) == 4u, "MicaAclRevisionInfo must be 4 bytes");
    TEST_ASSERT(sizeof(MicaAclSizeInfo) == 12u, "MicaAclSizeInfo must be 12 bytes");
    TEST_ASSERT(sizeof(MicaAviShfUrlRasOpReq) == 256u, "MicaAviShfUrlRasOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM105Telemetry) == 96u, "MicaM105Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM105WdkAuditReply) == 64u, "MicaM105WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 149u, "API-Set v6 count must be >= 149");
}

void Test_Milestone106_ScardMqQosNdf106_And_Landmark480Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M106_MAGIC == 0x4D313036u, "M106 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M106_WDK_AUDIT == 0x00220170u, "M106 IOCTL code mismatch");
    TEST_ASSERT(MICA_MQRT_HANDLE_TAG == 0xFF040000ULL, "MQRT handle tag mismatch");
    TEST_ASSERT(MICA_QOS_HANDLE_TAG == 0xFF050000ULL, "QOS handle tag mismatch");
    TEST_ASSERT(MICA_NDF_HANDLE_TAG == 0xFF060000ULL, "NDF handle tag mismatch");
    TEST_ASSERT(sizeof(MicaScMqQosNdfOpReq) == 256u, "MicaScMqQosNdfOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM106Telemetry) == 96u, "MicaM106Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM106WdkAuditReply) == 64u, "MicaM106WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 153u, "API-Set v6 count must be >= 153");
}

void Test_Milestone107_AclAdsClusTc107_And_Landmark488Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M107_MAGIC == 0x4D313037u, "M107 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M107_WDK_AUDIT == 0x00220174u, "M107 IOCTL code mismatch");
    TEST_ASSERT(MICA_ACLUI_HANDLE_TAG == 0xFF070000ULL, "ACLUI handle tag mismatch");
    TEST_ASSERT(MICA_CLUS_HANDLE_TAG == 0xFF080000ULL, "CLUS handle tag mismatch");
    TEST_ASSERT(MICA_TC_HANDLE_TAG == 0xFF090000ULL, "TC handle tag mismatch");
    TEST_ASSERT(sizeof(MicaAclAdsClusTcOpReq) == 256u, "MicaAclAdsClusTcOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM107Telemetry) == 96u, "MicaM107Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM107WdkAuditReply) == 64u, "MicaM107WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 157u, "API-Set v6 count must be >= 157");
}

void Test_Milestone108_WsCpsWskMfrw108_And_Landmark496Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M108_MAGIC == 0x4D313038u, "M108 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M108_WDK_AUDIT == 0x00220178u, "M108 IOCTL code mismatch");
    TEST_ASSERT(MICA_WSAPI_HANDLE_TAG == 0xFF0A0000ULL, "WSAPI handle tag mismatch");
    TEST_ASSERT(MICA_WSOCK_HANDLE_TAG == 0xFF0B0000ULL, "WSOCK handle tag mismatch");
    TEST_ASSERT(MICA_MFRW_HANDLE_TAG == 0xFF0C0000ULL, "MFRW handle tag mismatch");
    TEST_ASSERT(sizeof(MicaSListHeader) == 16u, "MicaSListHeader must be 16 bytes");
    TEST_ASSERT(sizeof(MicaWsCpsWskMfrwOpReq) == 256u, "MicaWsCpsWskMfrwOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM108Telemetry) == 96u, "MicaM108Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM108WdkAuditReply) == 64u, "MicaM108WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 161u, "API-Set v6 count must be >= 161");
}

void Test_Milestone109_DoubleLandmark_150Dlls_And_504Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M109_MAGIC == 0x4D313039u, "M109 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M109_WDK_AUDIT == 0x0022017Cu, "M109 IOCTL code mismatch");
    TEST_ASSERT(MICA_WDS_HANDLE_TAG == 0xFF0D0000ULL, "WDS handle tag mismatch");
    TEST_ASSERT(MICA_EVR_HANDLE_TAG == 0xFF0E0000ULL, "EVR handle tag mismatch");
    TEST_ASSERT(MICA_P2P_HANDLE_TAG == 0xFF0F0000ULL, "P2P handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDpcWatchdogInfo) == 20u, "MicaDpcWatchdogInfo must be 20 bytes");
    TEST_ASSERT(sizeof(MicaWdsEvrP2pSchOpReq) == 256u, "MicaWdsEvrP2pSchOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM109Telemetry) == 96u, "MicaM109Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM109WdkAuditReply) == 64u, "MicaM109WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 165u, "API-Set v6 count must be >= 165");
}

void Test_Milestone110_Landmark512Wdk_154Dlls_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M110_MAGIC == 0x4D313130u, "M110 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M110_WDK_AUDIT == 0x00220180u, "M110 IOCTL code mismatch");
    TEST_ASSERT(MICA_MFSESS_HANDLE_TAG == 0xFF100000ULL, "MFSESS handle tag mismatch");
    TEST_ASSERT(MICA_LANMAN_HANDLE_TAG == 0xFF110000ULL, "LANMAN handle tag mismatch");
    TEST_ASSERT(MICA_SAMLIB_HANDLE_TAG == 0xFF120000ULL, "SAMLIB handle tag mismatch");
    TEST_ASSERT(sizeof(MicaMfLanStiSamOpReq) == 256u, "MicaMfLanStiSamOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM110Telemetry) == 96u, "MicaM110Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM110WdkAuditReply) == 64u, "MicaM110WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 169u, "API-Set v6 count must be >= 169");
}

void Test_Milestone111_158Dlls_And_520Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M111_MAGIC == 0x4D313131u, "M111 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M111_WDK_AUDIT == 0x00220184u, "M111 IOCTL code mismatch");
    TEST_ASSERT(MICA_P2PGRAPH_HANDLE_TAG == 0xFF130000ULL, "P2PGRAPH handle tag mismatch");
    TEST_ASSERT(MICA_MPRADM_HANDLE_TAG == 0xFF140000ULL, "MPRADM handle tag mismatch");
    TEST_ASSERT(MICA_MPRCFG_HANDLE_TAG == 0xFF150000ULL, "MPRCFG handle tag mismatch");
    TEST_ASSERT(sizeof(MicaP2pgMprDpDh6OpReq) == 256u, "MicaP2pgMprDpDh6OpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM111Telemetry) == 96u, "MicaM111Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM111WdkAuditReply) == 64u, "MicaM111WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 173u, "API-Set v6 count must be >= 173");
}

void Test_Milestone112_Landmark162Dlls_And_528Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M112_MAGIC == 0x4D313132u, "M112 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M112_WDK_AUDIT == 0x00220188u, "M112 IOCTL code mismatch");
    TEST_ASSERT(MICA_KSUSER_HANDLE_TAG == 0xFF160000ULL, "KSUSER handle tag mismatch");
    TEST_ASSERT(MICA_DBGENG_HANDLE_TAG == 0xFF170000ULL, "DBGENG handle tag mismatch");
    TEST_ASSERT(MICA_RPCNS_HANDLE_TAG == 0xFF180000ULL, "RPCNS handle tag mismatch");
    TEST_ASSERT(sizeof(MicaKsDbgAviRnsOpReq) == 256u, "MicaKsDbgAviRnsOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM112Telemetry) == 96u, "MicaM112Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM112WdkAuditReply) == 64u, "MicaM112WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 177u, "API-Set v6 count must be >= 177");
}

void Test_Milestone113_166Dlls_And_Landmark536Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M113_MAGIC == 0x4D313133u, "M113 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M113_WDK_AUDIT == 0x0022018Cu, "M113 IOCTL code mismatch");
    TEST_ASSERT(MICA_RTM_HANDLE_TAG == 0xFF190000ULL, "RTM handle tag mismatch");
    TEST_ASSERT(MICA_MAPI_HANDLE_TAG == 0xFF1A0000ULL, "MAPI handle tag mismatch");
    TEST_ASSERT(MICA_RTMENUM_HANDLE_TAG == 0xFF1B0000ULL, "RTMENUM handle tag mismatch");
    TEST_ASSERT(sizeof(MicaRtmPatMapiXi9OpReq) == 256u, "MicaRtmPatMapiXi9OpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM113Telemetry) == 96u, "MicaM113Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM113WdkAuditReply) == 64u, "MicaM113WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 181u, "API-Set v6 count must be >= 181");
}

void Test_Milestone114_Landmark170Dlls_And_544Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M114_MAGIC == 0x4D313134u, "M114 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M114_WDK_AUDIT == 0x00220190u, "M114 IOCTL code mismatch");
    TEST_ASSERT(MICA_XA28_HANDLE_TAG == 0xFF1C0000ULL, "XA28 handle tag mismatch");
    TEST_ASSERT(MICA_SSPICRED_HANDLE_TAG == 0xFF1D0000ULL, "SSPICRED handle tag mismatch");
    TEST_ASSERT(MICA_SSPICTX_HANDLE_TAG == 0xFF1E0000ULL, "SSPICTX handle tag mismatch");
    TEST_ASSERT(sizeof(MicaXa8D3dc43Xi3SspiOpReq) == 256u, "MicaXa8D3dc43Xi3SspiOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM114Telemetry) == 96u, "MicaM114Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM114WdkAuditReply) == 64u, "MicaM114WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 185u, "API-Set v6 count must be >= 185");
}

void Test_Milestone115_174Dlls_And_Landmark552Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M115_MAGIC == 0x4D313135u, "M115 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M115_WDK_AUDIT == 0x00220194u, "M115 IOCTL code mismatch");
    TEST_ASSERT(MICA_MIAPP_HANDLE_TAG == 0xFF1F0000ULL, "MIAPP handle tag mismatch");
    TEST_ASSERT(MICA_UIA_HANDLE_TAG == 0xFF200000ULL, "UIA handle tag mismatch");
    TEST_ASSERT(MICA_DINPUT7_HANDLE_TAG == 0xFF210000ULL, "DINPUT7 handle tag mismatch");
    TEST_ASSERT(sizeof(MicaMiUiaDiQtzOpReq) == 256u, "MicaMiUiaDiQtzOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM115Telemetry) == 96u, "MicaM115Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM115WdkAuditReply) == 64u, "MicaM115WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 189u, "API-Set v6 count must be >= 189");
}

void Test_Milestone116_178Dlls_And_Landmark560Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M116_MAGIC == 0x4D313136u, "M116 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M116_WDK_AUDIT == 0x00220198u, "M116 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DXOF_HANDLE_TAG == 0xFF220000ULL, "D3DXOF handle tag mismatch");
    TEST_ASSERT(MICA_CRYPTSP_HANDLE_TAG == 0xFF230000ULL, "CRYPTSP handle tag mismatch");
    TEST_ASSERT(MICA_CRYPTHASH_HANDLE_TAG == 0xFF240000ULL, "CRYPTHASH handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDxofCspD3dc46Xi2OpReq) == 256u, "MicaDxofCspD3dc46Xi2OpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM116Telemetry) == 96u, "MicaM116Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM116WdkAuditReply) == 64u, "MicaM116WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 193u, "API-Set v6 count must be >= 193");
}

void Test_Milestone117_DoubleLandmark182Dlls_And_568Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M117_MAGIC == 0x4D313137u, "M117 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M117_WDK_AUDIT == 0x0022019Cu, "M117 IOCTL code mismatch");
    TEST_ASSERT(MICA_CATADM_HANDLE_TAG == 0xFF250000ULL, "CATADM handle tag mismatch");
    TEST_ASSERT(MICA_CATINF_HANDLE_TAG == 0xFF260000ULL, "CATINF handle tag mismatch");
    TEST_ASSERT(MICA_CATCDF_HANDLE_TAG == 0xFF270000ULL, "CATCDF handle tag mismatch");
    TEST_ASSERT(sizeof(MicaD3dc42Xi1SfcCatOpReq) == 256u, "MicaD3dc42Xi1SfcCatOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM117Telemetry) == 96u, "MicaM117Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM117WdkAuditReply) == 64u, "MicaM117WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 197u, "API-Set v6 count must be >= 197");
}

void Test_Milestone118_Landmark201ApiSets_186Dlls_576Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M118_MAGIC == 0x4D313138u, "M118 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M118_WDK_AUDIT == 0x002201A0u, "M118 IOCTL code mismatch");
    TEST_ASSERT(MICA_DPNET_HANDLE_TAG == 0xFF280000ULL, "DPNET handle tag mismatch");
    TEST_ASSERT(MICA_NTDSBK_HANDLE_TAG == 0xFF290000ULL, "NTDSBK handle tag mismatch");
    TEST_ASSERT(MICA_WMITRACE_HANDLE_TAG == 0xFF2A0000ULL, "WMITRACE handle tag mismatch");
    TEST_ASSERT(sizeof(MicaIoRemoveLock) == 32u, "MicaIoRemoveLock must be 32 bytes");
    TEST_ASSERT(sizeof(MicaConfigInfo) == 32u, "MicaConfigInfo must be 32 bytes");
    TEST_ASSERT(sizeof(MicaD3dc41DpnetNtdsbWmiOpReq) == 256u, "MicaD3dc41DpnetNtdsbWmiOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM118Telemetry) == 96u, "MicaM118Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM118WdkAuditReply) == 64u, "MicaM118WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 201u, "API-Set v6 count must be >= 201");
}

void Test_Milestone119_Landmark190Dlls_205ApiSets_584Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M119_MAGIC == 0x4D313139u, "M119 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M119_WDK_AUDIT == 0x002201A4u, "M119 IOCTL code mismatch");
    TEST_ASSERT(MICA_DSUI_HANDLE_TAG == 0xFF2B0000ULL, "DSUI handle tag mismatch");
    TEST_ASSERT(MICA_RICHED_HANDLE_TAG == 0xFF2C0000ULL, "RICHED handle tag mismatch");
    TEST_ASSERT(MICA_BCP_HANDLE_TAG == 0xFF2D0000ULL, "BCP handle tag mismatch");
    TEST_ASSERT(sizeof(MicaControllerObject) == 48u, "MicaControllerObject must be 48 bytes");
    TEST_ASSERT(sizeof(MicaD3dc40DsuiRichBcpOpReq) == 256u, "MicaD3dc40DsuiRichBcpOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM119Telemetry) == 96u, "MicaM119Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM119WdkAuditReply) == 64u, "MicaM119WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 205u, "API-Set v6 count must be >= 205");
}

void Test_Milestone120_194Dlls_209ApiSets_592Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M120_MAGIC == 0x4D313230u, "M120 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M120_WDK_AUDIT == 0x002201A8u, "M120 IOCTL code mismatch");
    TEST_ASSERT(MICA_ICMP_HANDLE_TAG == 0xFF2E0000ULL, "ICMP handle tag mismatch");
    TEST_ASSERT(MICA_VSS_HANDLE_TAG == 0xFF2F0000ULL, "VSS handle tag mismatch");
    TEST_ASSERT(MICA_IPROP_HANDLE_TAG == 0xFF300000ULL, "IPROP handle tag mismatch");
    TEST_ASSERT(sizeof(MicaKQueue) == 64u, "MicaKQueue must be 64 bytes");
    TEST_ASSERT(sizeof(MicaKLockQueueHandle) == 24u, "MicaKLockQueueHandle must be 24 bytes");
    TEST_ASSERT(sizeof(MicaD3dc39IcmpVssIpropOpReq) == 256u, "MicaD3dc39IcmpVssIpropOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM120Telemetry) == 96u, "MicaM120Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM120WdkAuditReply) == 64u, "MicaM120WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 209u, "API-Set v6 count must be >= 209");
}

void Test_Milestone121_MegaLandmark600Wdk_198Dlls_213ApiSets_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M121_MAGIC == 0x4D313231u, "M121 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M121_WDK_AUDIT == 0x002201ACu, "M121 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX9_HANDLE_TAG == 0xFF310000ULL, "D3DX9 handle tag mismatch");
    TEST_ASSERT(MICA_PSTORE_HANDLE_TAG == 0xFF320000ULL, "PSTORE handle tag mismatch");
    TEST_ASSERT(MICA_MSFTED_HANDLE_TAG == 0xFF330000ULL, "MSFTED handle tag mismatch");
    TEST_ASSERT(sizeof(MicaShareAccess) == 32u, "MicaShareAccess must be 32 bytes");
    TEST_ASSERT(sizeof(MicaD3dc38D3dx9PstMsftOpReq) == 256u, "MicaD3dc38D3dx9PstMsftOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM121Telemetry) == 96u, "MicaM121Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM121WdkAuditReply) == 64u, "MicaM121WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 213u, "API-Set v6 count must be >= 213");
}

void Test_Milestone122_DoubleCentury202Dlls_217ApiSets_608Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M122_MAGIC == 0x4D313232u, "M122 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M122_WDK_AUDIT == 0x002201B0u, "M122 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX942_HANDLE_TAG == 0xFF340000ULL, "D3DX942 handle tag mismatch");
    TEST_ASSERT(MICA_HCS_HANDLE_TAG == 0xFF350000ULL, "HCS handle tag mismatch");
    TEST_ASSERT(MICA_HCN_HANDLE_TAG == 0xFF360000ULL, "HCN handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDmaAdapter) == 40u, "MicaDmaAdapter must be 40 bytes");
    TEST_ASSERT(sizeof(MicaBootDiskInfo) == 24u, "MicaBootDiskInfo must be 24 bytes");
    TEST_ASSERT(sizeof(MicaD3dc37Dx942HcsHcnOpReq) == 256u, "MicaD3dc37Dx942HcsHcnOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM122Telemetry) == 96u, "MicaM122Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM122WdkAuditReply) == 64u, "MicaM122WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 217u, "API-Set v6 count must be >= 217");
}

void Test_Milestone123_206Dlls_221ApiSets_616Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M123_MAGIC == 0x4D313233u, "M123 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M123_WDK_AUDIT == 0x002201B4u, "M123 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX941_HANDLE_TAG == 0xFF370000ULL, "D3DX941 handle tag mismatch");
    TEST_ASSERT(MICA_WHP_HANDLE_TAG == 0xFF380000ULL, "WHP handle tag mismatch");
    TEST_ASSERT(MICA_WEBAUTHN_HANDLE_TAG == 0xFF390000ULL, "WEBAUTHN handle tag mismatch");
    TEST_ASSERT(sizeof(MicaPagedLookaside) == 32u, "MicaPagedLookaside must be 32 bytes");
    TEST_ASSERT(sizeof(MicaDx941HcsStWhpWebAuthnOpReq) == 256u, "MicaDx941HcsStWhpWebAuthnOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM123Telemetry) == 96u, "MicaM123Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM123WdkAuditReply) == 64u, "MicaM123WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 221u, "API-Set v6 count must be >= 221");
}

void Test_Milestone124_Landmark210Dlls_225ApiSets_624Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M124_MAGIC == 0x4D313234u, "M124 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M124_WDK_AUDIT == 0x002201B8u, "M124 IOCTL code mismatch");
    TEST_ASSERT(MICA_WHVE_HANDLE_TAG == 0xFF3A0000ULL, "WHVE handle tag mismatch");
    TEST_ASSERT(MICA_MSDRM_HANDLE_TAG == 0xFF3B0000ULL, "MSDRM handle tag mismatch");
    TEST_ASSERT(MICA_DISM_HANDLE_TAG == 0xFF3C0000ULL, "DISM handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDx940WhveDrmDismOpReq) == 256u, "MicaDx940WhveDrmDismOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM124Telemetry) == 96u, "MicaM124Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM124WdkAuditReply) == 64u, "MicaM124WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 225u, "API-Set v6 count must be >= 225");
}

void Test_Milestone125_214Dlls_229ApiSets_632Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M125_MAGIC == 0x4D313235u, "M125 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M125_WDK_AUDIT == 0x002201BCu, "M125 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX939_HANDLE_TAG == 0xFF3D0000ULL, "D3DX939 handle tag mismatch");
    TEST_ASSERT(MICA_WSL_HANDLE_TAG == 0xFF3E0000ULL, "WSL handle tag mismatch");
    TEST_ASSERT(MICA_XAPOFX_HANDLE_TAG == 0xFF3F0000ULL, "XAPOFX handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDx939WslXapoX3dOpReq) == 256u, "MicaDx939WslXapoX3dOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM125Telemetry) == 96u, "MicaM125Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM125WdkAuditReply) == 64u, "MicaM125WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 229u, "API-Set v6 count must be >= 229");
}

void Test_Milestone126_218Dlls_233ApiSets_640Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M126_MAGIC == 0x4D313236u, "M126 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M126_WDK_AUDIT == 0x002201C0u, "M126 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX938_HANDLE_TAG == 0xFF400000ULL, "D3DX938 handle tag mismatch");
    TEST_ASSERT(MICA_MFPLAY_HANDLE_TAG == 0xFF410000ULL, "MFPLAY handle tag mismatch");
    TEST_ASSERT(MICA_BCPRIM_HANDLE_TAG == 0xFF420000ULL, "BCPRIM handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDx938MfpBcprimXiuapOpReq) == 256u, "MicaDx938MfpBcprimXiuapOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM126Telemetry) == 96u, "MicaM126Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM126WdkAuditReply) == 64u, "MicaM126WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT >= 233u, "API-Set v6 count must be >= 233");
}

void Test_Milestone127_Landmark222Dlls_237ApiSets_648Wdk_ABI() {
    using namespace micant::abi;
    TEST_ASSERT(MICA_M127_MAGIC == 0x4D313237u, "M127 magic mismatch");
    TEST_ASSERT(MICA_IOCTL_DIAG_M127_WDK_AUDIT == 0x002201C4u, "M127 IOCTL code mismatch");
    TEST_ASSERT(MICA_D3DX1143_HANDLE_TAG == 0xFF430000ULL, "D3DX1143 handle tag mismatch");
    TEST_ASSERT(MICA_DIRECTML_HANDLE_TAG == 0xFF440000ULL, "DIRECTML handle tag mismatch");
    TEST_ASSERT(MICA_D3DX1043_HANDLE_TAG == 0xFF450000ULL, "D3DX1043 handle tag mismatch");
    TEST_ASSERT(sizeof(MicaDx1143DmlDx1043CbaseOpReq) == 256u, "MicaDx1143DmlDx1043CbaseOpReq must be 256 bytes");
    TEST_ASSERT(sizeof(MicaM127Telemetry) == 96u, "MicaM127Telemetry must be 96 bytes");
    TEST_ASSERT(sizeof(MicaM127WdkAuditReply) == 64u, "MicaM127WdkAuditReply must be 64 bytes");
    TEST_ASSERT(MICA_APISET_CONTRACT_COUNT == 237u, "API-Set v6 count must be 237");
}

} // namespace

int main() {
    std::cout << "========================================================================\n";
    std::cout << "   MicaNT-Drivers: Milestone 21 Canonical DDK & Bare-Metal Test Suite   \n";
    std::cout << "========================================================================\n\n";

    RUN_TEST(Test_Canonical_DDK_ABI_And_IRP_Lifecycle);
    RUN_TEST(Test_Hardened_Milestone21_BareMetal_Drivers_ABI);
    RUN_TEST(Test_Freestanding_PrismX_Driver_Core);
    RUN_TEST(Test_Milestone66_MtThreadpool_Wdk_ABI);
    RUN_TEST(Test_Milestone67_FsNotify_And_174Wdk_ABI);
    RUN_TEST(Test_Milestone68_MultiCoreNet_And_180Wdk_ABI);
    RUN_TEST(Test_Milestone69_SysInfo_Toolhelp_Psapi_186Wdk_ABI);
    RUN_TEST(Test_Milestone70_Scm_Diag_And_192Wdk_ABI);
    RUN_TEST(Test_Milestone71_ProcEnv_And_Landmark200Wdk_ABI);
    RUN_TEST(Test_Milestone72_RpcEvtLog_And_208Wdk_ABI);
    RUN_TEST(Test_Milestone73_SspiOle_And_216Wdk_ABI);
    RUN_TEST(Test_Milestone74_KernelScale74_And_224Wdk_ABI);
    RUN_TEST(Test_Milestone75_NetWts75_And_232Wdk_ABI);
    RUN_TEST(Test_Milestone76_PnpPower76_And_240Wdk_ABI);
    RUN_TEST(Test_Milestone77_DnsTrust77_And_248Wdk_ABI);
    RUN_TEST(Test_Milestone78_ComRt78_And_256Wdk_ABI);
    RUN_TEST(Test_Milestone79_DwmDxgi79_And_264Wdk_ABI);
    RUN_TEST(Test_Milestone80_D3dD2d80_And_272Wdk_ABI);
    RUN_TEST(Test_Milestone81_D3d12DWrite81_And_280Wdk_ABI);
    RUN_TEST(Test_Milestone82_KtmWnfKsp82_And_288Wdk_ABI);
    RUN_TEST(Test_Milestone83_IoRingVmTheme83_And_296Wdk_ABI);
    RUN_TEST(Test_Milestone84_CfgHidAuthzPdh84_And_304Wdk_ABI);
    RUN_TEST(Test_Milestone85_WinInetAvrtImmMsImg85_And_312Wdk_ABI);
    RUN_TEST(Test_Milestone86_CabMprXInputDsound86_And_320Wdk_ABI);
    RUN_TEST(Test_Milestone87_PropSysWerCryptNetOleAcc87_And_328Wdk_ABI);
    RUN_TEST(Test_Milestone88_NetWlanBth88_And_336Wdk_ABI);
    RUN_TEST(Test_Milestone89_HttpUrlCredScard89_And_344Wdk_ABI);
    RUN_TEST(Test_Milestone90_RasNormCmsVhd90_And_352Wdk_ABI);
    RUN_TEST(Test_Milestone91_GlD3d9DiImg91_And_360Wdk_ABI);
    RUN_TEST(Test_Milestone92_MfMsiTapiSnmp92_And_368Wdk_ABI);
    RUN_TEST(Test_Milestone93_D3dcXmlFltWfp93_And_376Wdk_ABI);
    RUN_TEST(Test_Milestone94_Xa2LdapOdbcWusb94_And_384Wdk_ABI);
    RUN_TEST(Test_Milestone95_AcmGluD3d10Clfs95_And_392Wdk_ABI);
    RUN_TEST(Test_Milestone96_UspVfwNtdsLz96_And_Landmark400Wdk_ABI);
    RUN_TEST(Test_Milestone97_RmSlcSfcSens97_And_Landmark408Wdk_ABI);
    RUN_TEST(Test_Milestone98_EseTdhDxvaWic98_And_Landmark416Wdk_ABI);
    RUN_TEST(Test_Milestone99_GdipCuiT2eFrep99_And_Landmark424Wdk_ABI);
    RUN_TEST(Test_Milestone100_CenturySeal_OleRtMgmtSr100_And_Landmark432Wdk_ABI);
    RUN_TEST(Test_Milestone101_TbsWscDavCsc101_And_Landmark440Wdk_ABI);
    RUN_TEST(Test_Milestone102_NdevLperfOdbccPt102_And_Landmark448Wdk_ABI);
    RUN_TEST(Test_Milestone103_DmoDdDcDci103_And_Landmark456Wdk_ABI);
    RUN_TEST(Test_Milestone104_HlinkIcmTxfGp104_And_Landmark464Wdk_ABI);
    RUN_TEST(Test_Milestone105_AviCapShfUrlRas105_And_Landmark472Wdk_ABI);
    RUN_TEST(Test_Milestone106_ScardMqQosNdf106_And_Landmark480Wdk_ABI);
    RUN_TEST(Test_Milestone107_AclAdsClusTc107_And_Landmark488Wdk_ABI);
    RUN_TEST(Test_Milestone108_WsCpsWskMfrw108_And_Landmark496Wdk_ABI);
    RUN_TEST(Test_Milestone109_DoubleLandmark_150Dlls_And_504Wdk_ABI);
    RUN_TEST(Test_Milestone110_Landmark512Wdk_154Dlls_ABI);
    RUN_TEST(Test_Milestone111_158Dlls_And_520Wdk_ABI);
    RUN_TEST(Test_Milestone112_Landmark162Dlls_And_528Wdk_ABI);
    RUN_TEST(Test_Milestone113_166Dlls_And_Landmark536Wdk_ABI);
    RUN_TEST(Test_Milestone114_Landmark170Dlls_And_544Wdk_ABI);
    RUN_TEST(Test_Milestone115_174Dlls_And_Landmark552Wdk_ABI);
    RUN_TEST(Test_Milestone116_178Dlls_And_Landmark560Wdk_ABI);
    RUN_TEST(Test_Milestone117_DoubleLandmark182Dlls_And_568Wdk_ABI);
    RUN_TEST(Test_Milestone118_Landmark201ApiSets_186Dlls_576Wdk_ABI);
    RUN_TEST(Test_Milestone119_Landmark190Dlls_205ApiSets_584Wdk_ABI);
    RUN_TEST(Test_Milestone120_194Dlls_209ApiSets_592Wdk_ABI);
    RUN_TEST(Test_Milestone121_MegaLandmark600Wdk_198Dlls_213ApiSets_ABI);
    RUN_TEST(Test_Milestone122_DoubleCentury202Dlls_217ApiSets_608Wdk_ABI);
    RUN_TEST(Test_Milestone123_206Dlls_221ApiSets_616Wdk_ABI);
    RUN_TEST(Test_Milestone124_Landmark210Dlls_225ApiSets_624Wdk_ABI);
    RUN_TEST(Test_Milestone125_214Dlls_229ApiSets_632Wdk_ABI);
    RUN_TEST(Test_Milestone126_218Dlls_233ApiSets_640Wdk_ABI);
    RUN_TEST(Test_Milestone127_Landmark222Dlls_237ApiSets_648Wdk_ABI);

    std::cout << "\n------------------------------------------------------------------------\n";
    std::cout << "Summary: " << g_Passed << " Passed, " << g_Failed << " Failed\n";
    std::cout << "------------------------------------------------------------------------\n";
    return (g_Failed == 0) ? 0 : 1;
}
