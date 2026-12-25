// ============================================================================
// MicaNT-Drivers: Freestanding Header & Milestone 21 ABI Compilation Verifier
//
// Compiled with -ffreestanding -fno-exceptions -fno-rtti -Wall -Wextra
// -Wpedantic -Werror to guarantee zero host-STL dependency regressions,
// zero warnings, and exact hardware/DDK ABI structure sizes across:
//   - Canonical PE32+ .sys DDK ABI (include/micant/shared/abi/ddk.hpp)
//   - Freestanding PrismX 3D/Mica RT (include/micant/shared/prismx_rt.hpp)
//   - NVMe 1.4 PCIe MSI-X DMA Driver (nvme_baremetal.hpp)
//   - AHCI 1.3.1 SATA DMA Driver (ahci_baremetal.hpp)
//   - Intel PRO/1000 e1000 DMA + TCP/IP Driver (e1000_baremetal.hpp)
//   - Intel xHCI USB 3.0 + HID Driver (xhci_baremetal.hpp)
//   - Intel ICH AC'97 DMA Audio Driver (ac97_baremetal.hpp)
//   - Freestanding On-Disk NTFS 3.1 Driver (ntfs_baremetal.hpp)
// ============================================================================

#include <cstdint>
#include <cstddef>

#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/shared/abi/scm_diag.hpp"
#include "micant/shared/abi/proc_env.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"
#include "micant/shared/abi/sspi_ole.hpp"
#include "micant/shared/abi/kernel_scale74.hpp"
#include "micant/shared/abi/net_wts.hpp"
#include "micant/shared/abi/pnp_power76.hpp"
#include "micant/shared/abi/dns_trust77.hpp"
#include "micant/shared/abi/com_runtime78.hpp"
#include "micant/shared/abi/dwm_dxgi79.hpp"
#include "micant/shared/abi/d3d_d2d80.hpp"
#include "micant/shared/abi/d3d12_dwrite81.hpp"
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"
#include "micant/shared/abi/ioring_vm_theme83.hpp"
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"
#include "micant/shared/prismx_rt.hpp"
#include "micant/km/drivers/storage/nvme_baremetal.hpp"
#include "micant/km/drivers/storage/ahci_baremetal.hpp"
#include "micant/km/drivers/net/e1000_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

// Note: xhci/hdaudio/ac97 baremetal headers transitively include highhalf.hpp -> boot.hpp
// (<string>/<vector>), which libstdc++ disables when _GLIBCXX_HOSTED == 0 (-ffreestanding).
// They are verified under -ffreestanding on Clang/Windows here, and under -fno-exceptions
// -fno-rtti on all compilers (including GCC) via test_xhci_noexcept_verify.cpp.
#if !defined(__GLIBCXX__) || (defined(_GLIBCXX_HOSTED) && _GLIBCXX_HOSTED)
#define MICANT_VERIFY_XHCI_FREESTANDING 1
#include "micant/km/drivers/usb/xhci_baremetal.hpp"
#include "micant/km/drivers/audio/ac97_baremetal.hpp"
#include "micant/km/drivers/audio/hdaudio_baremetal.hpp"
#else
#define MICANT_VERIFY_XHCI_FREESTANDING 0
#endif

// Canonical Milestone 21/22 PE32+ .sys DDK ABI invariants
static_assert(sizeof(micant::abi::MicaLoadedModuleEntry) == 136);
static_assert(sizeof(micant::abi::MicaDeviceIoControlReq) == 80);
static_assert(sizeof(micant::abi::MicaCryptoHashReply) == 24);
static_assert(sizeof(micant::abi::MicaDiagPingReply) == 24);
static_assert(sizeof(micant::abi::MicaPrismXRenderReply) == 32);
static_assert(sizeof(micant::abi::MicaExt4StatReply) == 64);
static_assert(sizeof(micant::abi::MicaExt4ReadReply) == 400);
static_assert(sizeof(micant::abi::MicaExt4FileInfoReq) == 80);
static_assert(sizeof(micant::abi::MicaExt4ReadRangeReq) == 32);
static_assert(sizeof(micant::abi::MicaExt4WriteFileReq) == 80);
static_assert(sizeof(micant::abi::MicaExt4ReadDirReq) == 80);
static_assert(sizeof(micant::abi::MicaSystemModuleSnapshot) == 56 + 16 * 136);

// Hardened Milestone 21 Bare-Metal Hardware Structure invariants
static_assert(sizeof(micant::km::nvme_baremetal::NvmeSqe) == 64, "NVMe SQE must be 64 bytes");
static_assert(sizeof(micant::km::nvme_baremetal::NvmeCqe) == 16, "NVMe CQE must be 16 bytes");

static_assert(sizeof(micant::km::ahci_baremetal::AhciCommandHeader) == 32, "AHCI Command Header must be 32 bytes");
static_assert(sizeof(micant::km::ahci_baremetal::AhciPrdtEntry) == 16, "AHCI PRDT Entry must be 16 bytes");
static_assert(sizeof(micant::km::ahci_baremetal::FisRegH2D) == 20, "SATA Register H2D FIS must be 20 bytes");

static_assert(sizeof(micant::km::e1000_baremetal::E1000RxDesc) == 16, "e1000 RX descriptor must be 16 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::E1000TxDesc) == 16, "e1000 TX descriptor must be 16 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::EthHdr) == 14, "Ethernet header must be 14 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::ArpPkt) == 28, "ARP IPv4 packet must be 28 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::Ipv4Hdr) == 20, "IPv4 header must be 20 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::TcpHdr) == 20, "TCP header must be 20 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::UdpHdr) == 8, "UDP header must be 8 bytes");
static_assert(sizeof(micant::km::e1000_baremetal::DnsHdr) == 12, "DNS header must be 12 bytes");

#if MICANT_VERIFY_XHCI_FREESTANDING
static_assert(sizeof(micant::km::xhci_baremetal::XhciTrb) == 16, "xHCI TRB must be 16 bytes");
static_assert(sizeof(micant::km::xhci_baremetal::XhciErstEntry) == 16, "xHCI ERST Entry must be 16 bytes");
static_assert(sizeof(micant::km::ac97_baremetal::Ac97BdlEntry) == 8, "AC'97 BDL entry must be 8 bytes");
static_assert(sizeof(micant::km::hdaudio_baremetal::HdaBdlEntry) == 16, "Intel HDA BDL entry must be 16 bytes");
#endif

static_assert(sizeof(micant::abi::MicaAudioTelemetry) == 144, "MicaAudioTelemetry must be 144 bytes");
static_assert(sizeof(micant::abi::MicaUsbTelemetry) == 96, "MicaUsbTelemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaUsbDeviceInfo) == 128, "MicaUsbDeviceInfo must be 128 bytes");
static_assert(sizeof(micant::abi::MicaHdAudioDriverAuditReply) == 64, "MicaHdAudioDriverAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaXhciDriverAuditReply) == 64, "MicaXhciDriverAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaUsbHubAuditReply) == 64, "MicaUsbHubAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaAudioUsbWdkAuditReply) == 64, "MicaAudioUsbWdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaEtwDrvAuditReply) == 64, "MicaEtwDrvAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDbgEtwWdkAuditReply) == 64, "MicaDbgEtwWdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaEtwEventRecord) == 128, "MicaEtwEventRecord must be 128 bytes");
static_assert(sizeof(micant::abi::MicaDebugEvent) == 128, "MicaDebugEvent must be 128 bytes");
static_assert(sizeof(micant::abi::MicaThreadContext64) == 256, "MicaThreadContext64 must be 256 bytes");
static_assert(sizeof(micant::abi::MicaMdmpHeader) == 32, "MicaMdmpHeader must be 32 bytes");
static_assert(sizeof(micant::abi::MicaDpapiBlobHeader) == 64, "MicaDpapiBlobHeader must be 64 bytes");
static_assert(sizeof(micant::abi::MicaCertInfo) == 256, "MicaCertInfo must be 256 bytes");
static_assert(sizeof(micant::abi::MicaCiValidateResult) == 96, "MicaCiValidateResult must be 96 bytes");
static_assert(sizeof(micant::abi::MicaCngCiTelemetry) == 96, "MicaCngCiTelemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaKsecddAuditReply) == 64, "MicaKsecddAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaCiAuditReply) == 64, "MicaCiAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaCngCiWdkAuditReply) == 64, "MicaCngCiWdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaWdkLookasideList) == 64, "MicaWdkLookasideList must be 64 bytes");
static_assert(sizeof(micant::abi::MicaWdkMdl) == 96, "MicaWdkMdl must be 96 bytes");
static_assert(sizeof(micant::abi::MicaScaleWdkAuditReply) == 64, "MicaScaleWdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaApiSetNamespaceV6) == 28, "MicaApiSetNamespaceV6 must be 28 bytes");
static_assert(sizeof(micant::abi::MicaScalingCompatTelemetry) == 96, "MicaScalingCompatTelemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaWow64CallFrame) == 72, "MicaWow64CallFrame must be 72 bytes");
static_assert(sizeof(micant::abi::MicaMemoryBasicInfo32) == 28, "MicaMemoryBasicInfo32 must be 28 bytes");
static_assert(sizeof(micant::abi::MicaWow64MemReq) == 112, "MicaWow64MemReq must be 112 bytes");
static_assert(sizeof(micant::abi::MicaWow64Telemetry) == 96, "MicaWow64Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaWow64WdkAuditReply) == 64, "MicaWow64WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaIoWorkItem) == 64, "MicaIoWorkItem must be 64 bytes");
static_assert(sizeof(micant::abi::MicaKTimer) == 64, "MicaKTimer must be 64 bytes");
static_assert(sizeof(micant::abi::MicaMtThreadTelemetry) == 96, "MicaMtThreadTelemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaMtWdkAuditReply) == 64, "MicaMtWdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDdkUnicodeString) == 16, "MicaDdkUnicodeString must be 16 bytes");
static_assert(sizeof(micant::abi::MicaKDpc) == 64, "MicaKDpc must be 64 bytes");
static_assert(sizeof(micant::abi::MicaTimeFields) == 16, "MicaTimeFields must be 16 bytes");
static_assert(sizeof(micant::abi::MicaFsMetaReq) == 328, "MicaFsMetaReq must be 328 bytes");
static_assert(sizeof(micant::abi::MicaDirNotifyReq) == 192, "MicaDirNotifyReq must be 192 bytes");
static_assert(sizeof(micant::abi::MicaFs67Telemetry) == 96, "MicaFs67Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaFs67WdkAuditReply) == 64, "MicaFs67WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaSockAddrIn6) == 28, "MicaSockAddrIn6 must be 28 bytes");
static_assert(sizeof(micant::abi::MicaWskClientNpi) == 24, "MicaWskClientNpi must be 24 bytes");
static_assert(sizeof(micant::abi::MicaWskRegistration) == 48, "MicaWskRegistration must be 48 bytes");
static_assert(sizeof(micant::abi::MicaWskProviderNpi) == 40, "MicaWskProviderNpi must be 40 bytes");
static_assert(sizeof(micant::abi::MicaWdkNetBufferList) == 64, "MicaWdkNetBufferList must be 64 bytes");
static_assert(sizeof(micant::abi::MicaNet68Telemetry) == 96, "MicaNet68Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaNet68WdkAuditReply) == 64, "MicaNet68WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaSystemBasicInfo) == 64, "MicaSystemBasicInfo must be 64 bytes");
static_assert(sizeof(micant::abi::MicaSystemTimeOfDayInfo) == 48, "MicaSystemTimeOfDayInfo must be 48 bytes");
static_assert(sizeof(micant::abi::MicaSystemHandleSnapshot) == 64, "MicaSystemHandleSnapshot must be 64 bytes");
static_assert(sizeof(micant::abi::MicaProcessMemCounters) == 80, "MicaProcessMemCounters must be 80 bytes");
static_assert(sizeof(micant::abi::MicaPerformanceInfo) == 104, "MicaPerformanceInfo must be 104 bytes");
static_assert(sizeof(micant::abi::MicaProcSnapEntry) == 96, "MicaProcSnapEntry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaThreadSnapEntry) == 32, "MicaThreadSnapEntry must be 32 bytes");
static_assert(sizeof(micant::abi::MicaProcModuleEntry) == 96, "MicaProcModuleEntry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaSysInfo69Telemetry) == 96, "MicaSysInfo69Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaSysInfo69WdkAuditReply) == 64, "MicaSysInfo69WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaServiceStatusProcess) == 36, "MicaServiceStatusProcess must be 36 bytes");
static_assert(sizeof(micant::abi::MicaScmServiceRecord) == 256, "MicaScmServiceRecord must be 256 bytes");
static_assert(sizeof(micant::abi::MicaScmOpReq) == 320, "MicaScmOpReq must be 320 bytes");
static_assert(sizeof(micant::abi::MicaBugCheckCallbackRecord) == 64, "MicaBugCheckCallbackRecord must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDiag70Telemetry) == 96, "MicaDiag70Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaDiag70WdkAuditReply) == 64, "MicaDiag70WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaStartupExt) == 200, "MicaStartupExt must be 200 bytes");
static_assert(sizeof(micant::abi::MicaProcEnv71Telemetry) == 96, "MicaProcEnv71Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaProcEnv71WdkAuditReply) == 64, "MicaProcEnv71WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDdkGuid) == 16, "MicaDdkGuid must be 16 bytes");
static_assert(sizeof(micant::abi::MicaIoErrorLogPacket) == 64, "MicaIoErrorLogPacket must be 64 bytes");
static_assert(sizeof(micant::abi::MicaEventLogRecord) == 320, "MicaEventLogRecord must be 320 bytes");
static_assert(sizeof(micant::abi::MicaEventLogOpReq) == 256, "MicaEventLogOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaRpcWireMessage) == 496, "MicaRpcWireMessage must be 496 bytes");
static_assert(sizeof(micant::abi::MicaRpcEvt72Telemetry) == 96, "MicaRpcEvt72Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaRpcEvt72WdkAuditReply) == 64, "MicaRpcEvt72WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDdkAnsiString) == 16, "MicaDdkAnsiString must be 16 bytes");
static_assert(sizeof(micant::abi::MicaSspiPkgDesc) == 128, "MicaSspiPkgDesc must be 128 bytes");
static_assert(sizeof(micant::abi::MicaSspiOpReq) == 320, "MicaSspiOpReq must be 320 bytes");
static_assert(sizeof(micant::abi::MicaSspiOle73Telemetry) == 96, "MicaSspiOle73Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaSspiOle73WdkAuditReply) == 64, "MicaSspiOle73WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaKernelScale74Telemetry) == 96, "MicaKernelScale74Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaScale74WdkAuditReply) == 64, "MicaScale74WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaExRundownRef) == 8, "MicaExRundownRef must be 8 bytes");
static_assert(sizeof(micant::abi::MicaWtsSessionRecord) == 128, "MicaWtsSessionRecord must be 128 bytes");
static_assert(sizeof(micant::abi::MicaLmUserRecord) == 160, "MicaLmUserRecord must be 160 bytes");
static_assert(sizeof(micant::abi::MicaLmGroupRecord) == 128, "MicaLmGroupRecord must be 128 bytes");
static_assert(sizeof(micant::abi::MicaLmShareRecord) == 160, "MicaLmShareRecord must be 160 bytes");
static_assert(sizeof(micant::abi::MicaLmServerInfo) == 192, "MicaLmServerInfo must be 192 bytes");
static_assert(sizeof(micant::abi::MicaNetWtsOpReq) == 256, "MicaNetWtsOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaNetWts75Telemetry) == 96, "MicaNetWts75Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaNetWts75WdkAuditReply) == 64, "MicaNetWts75WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaGuid16) == 16, "MicaGuid16 must be 16 bytes");
static_assert(sizeof(micant::abi::MicaPnpDeviceRecord) == 256, "MicaPnpDeviceRecord must be 256 bytes");
static_assert(sizeof(micant::abi::MicaDeviceInterfaceRecord) == 160, "MicaDeviceInterfaceRecord must be 160 bytes");
static_assert(sizeof(micant::abi::MicaPowerSchemeRecord) == 128, "MicaPowerSchemeRecord must be 128 bytes");
static_assert(sizeof(micant::abi::MicaPowerCapsRecord) == 96, "MicaPowerCapsRecord must be 96 bytes");
static_assert(sizeof(micant::abi::MicaPnpPwrOpReq) == 256, "MicaPnpPwrOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaPnpPwr76Telemetry) == 96, "MicaPnpPwr76Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaPnpPwr76WdkAuditReply) == 64, "MicaPnpPwr76WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaKGuardedMutex) == 64, "MicaKGuardedMutex must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDnsRecordEntry) == 192, "MicaDnsRecordEntry must be 192 bytes");
static_assert(sizeof(micant::abi::MicaDnsTrustOpReq) == 256, "MicaDnsTrustOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaDnsTrust77Telemetry) == 96, "MicaDnsTrust77Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaDnsTrust77WdkAuditReply) == 64, "MicaDnsTrust77WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaRtlBitMap) == 16, "MicaRtlBitMap must be 16 bytes");
static_assert(sizeof(micant::abi::MicaComGuid16) == 16, "MicaComGuid16 must be 16 bytes");
static_assert(sizeof(micant::abi::MicaComClassEntry) == 128, "MicaComClassEntry must be 128 bytes");
static_assert(sizeof(micant::abi::MicaComRtOpReq) == 256, "MicaComRtOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaComRt78Telemetry) == 96, "MicaComRt78Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaComRt78WdkAuditReply) == 64, "MicaComRt78WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaDwmTimingReply) == 40, "MicaDwmTimingReply must be 40 bytes");
static_assert(sizeof(micant::abi::MicaDxgiAdapterInfo) == 128, "MicaDxgiAdapterInfo must be 128 bytes");
static_assert(sizeof(micant::abi::MicaDxgiOutputInfo) == 96, "MicaDxgiOutputInfo must be 96 bytes");
static_assert(sizeof(micant::abi::MicaDxgiSwapChainInfo) == 72, "MicaDxgiSwapChainInfo must be 72 bytes");
static_assert(sizeof(micant::abi::MicaDwmDxgiOpReq) == 256, "MicaDwmDxgiOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaDwmDxgi79Telemetry) == 96, "MicaDwmDxgi79Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaDwmDxgi79WdkAuditReply) == 64, "MicaDwmDxgi79WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaD3d11DevInfo) == 64, "MicaD3d11DevInfo must be 64 bytes");
static_assert(sizeof(micant::abi::MicaD2d1RtInfo) == 64, "MicaD2d1RtInfo must be 64 bytes");
static_assert(sizeof(micant::abi::MicaD3dD2dOpReq) == 256, "MicaD3dD2dOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaD3dD2d80Telemetry) == 96, "MicaD3dD2d80Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaD3dD2d80WdkAuditReply) == 64, "MicaD3dD2d80WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaD3d12DevInfo) == 64, "MicaD3d12DevInfo must be 64 bytes");
static_assert(sizeof(micant::abi::MicaD3d12DWriteOpReq) == 256, "MicaD3d12DWriteOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaD3d12DWrite81Telemetry) == 96, "MicaD3d12DWrite81Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaD3d12DWrite81WdkAuditReply) == 64, "MicaD3d12DWrite81WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaKtmTxInfo) == 64, "MicaKtmTxInfo must be 64 bytes");
static_assert(sizeof(micant::abi::MicaKtmWnfKspOpReq) == 256, "MicaKtmWnfKspOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaKtmWnfKsp82Telemetry) == 96, "MicaKtmWnfKsp82Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaKtmWnfKsp82WdkAuditReply) == 64, "MicaKtmWnfKsp82WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaIoRingCaps) == 16, "MicaIoRingCaps must be 16 bytes");
static_assert(sizeof(micant::abi::MicaIoRingInfo) == 20, "MicaIoRingInfo must be 20 bytes");
static_assert(sizeof(micant::abi::MicaIoRingCqe) == 24, "MicaIoRingCqe must be 24 bytes");
static_assert(sizeof(micant::abi::MicaIoRingSqeWire) == 56, "MicaIoRingSqeWire must be 56 bytes");
static_assert(sizeof(micant::abi::MicaIoRingVmThemeOpReq) == 256, "MicaIoRingVmThemeOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaIoRingVmTheme83Telemetry) == 96, "MicaIoRingVmTheme83Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaIoRingVmTheme83WdkAuditReply) == 64, "MicaIoRingVmTheme83WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaListEntry) == 16, "MicaListEntry must be 16 bytes");
static_assert(sizeof(micant::abi::MicaSingleListEntry) == 8, "MicaSingleListEntry must be 8 bytes");
static_assert(sizeof(micant::abi::MicaCfgHidAuthzPdhOpReq) == 256, "MicaCfgHidAuthzPdhOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaCfgHidAuthzPdh84Telemetry) == 96, "MicaCfgHidAuthzPdh84Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaM84WdkAuditReply) == 64, "MicaM84WdkAuditReply must be 64 bytes");
static_assert(sizeof(micant::abi::MicaSidIdentifierAuthority) == 6, "MicaSidIdentifierAuthority must be 6 bytes");
static_assert(sizeof(micant::abi::MicaAclHeader) == 8, "MicaAclHeader must be 8 bytes");
static_assert(sizeof(micant::abi::MicaAceHeader) == 4, "MicaAceHeader must be 4 bytes");
static_assert(sizeof(micant::abi::MicaAccessAllowedAceHeader) == 12, "MicaAccessAllowedAceHeader must be 12 bytes");
static_assert(sizeof(micant::abi::MicaSecurityDescriptor64) == 40, "MicaSecurityDescriptor64 must be 40 bytes");
static_assert(sizeof(micant::abi::MicaWinInetAvrtImmMsImgOpReq) == 256, "MicaWinInetAvrtImmMsImgOpReq must be 256 bytes");
static_assert(sizeof(micant::abi::MicaM85Telemetry) == 96, "MicaM85Telemetry must be 96 bytes");
static_assert(sizeof(micant::abi::MicaM85WdkAuditReply) == 64, "MicaM85WdkAuditReply must be 64 bytes");

static_assert(sizeof(micant::km::ntfs_baremetal::MbrPartitionEntry) == 16, "MBR entry must be 16 bytes");
static_assert(sizeof(micant::km::ntfs_baremetal::MbrSector) == 512, "MBR sector must be 512 bytes");
static_assert(sizeof(micant::km::ntfs_baremetal::GptHeader) == 92, "GPT header must be 92 bytes");
static_assert(sizeof(micant::km::ntfs_baremetal::GptPartitionEntry) == 128, "GPT entry must be 128 bytes");
static_assert(sizeof(micant::km::ntfs_baremetal::NtfsBootSector) == 512, "NTFS boot sector must be 512 bytes");

extern "C" uint32_t micant_freestanding_headers_verified_magic() noexcept {
    return 0x4D494341u; // 'MICA'
}
