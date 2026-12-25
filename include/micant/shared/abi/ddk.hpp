#pragma once
// ============================================================================
// MicaNT: Canonical Freestanding Kernel Driver DDK & System Module ABI
// (include/micant/shared/abi/ddk.hpp)
//
// Shared across ntoskrnl.exe, native PE32+ .sys kernel drivers, kernel32.dll,
// and Ring-3 utilities (driverquery.exe). Zero host STL dependencies.
// ============================================================================

#include <cstdint>
#include <cstddef>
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
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"
#include "micant/shared/abi/net_wlan_bth88.hpp"
#include "micant/shared/abi/http_url_cred_scard89.hpp"
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"

namespace micant::abi {

inline constexpr uint8_t MICA_IRP_MJ_CREATE         = 0x00;
inline constexpr uint8_t MICA_IRP_MJ_CLOSE          = 0x02;
inline constexpr uint8_t MICA_IRP_MJ_READ           = 0x03;
inline constexpr uint8_t MICA_IRP_MJ_WRITE          = 0x04;
inline constexpr uint8_t MICA_IRP_MJ_FLUSH_BUFFERS  = 0x09;
inline constexpr uint8_t MICA_IRP_MJ_DEVICE_CONTROL = 0x0E;
inline constexpr uint8_t MICA_IRP_MJ_CLEANUP        = 0x12;
inline constexpr uint8_t MICA_IRP_MJ_POWER          = 0x16;
inline constexpr uint8_t MICA_IRP_MJ_SYSTEM_CONTROL = 0x17;
inline constexpr uint8_t MICA_IRP_MJ_PNP            = 0x1B;
inline constexpr uint8_t MICA_IRP_MJ_MAXIMUM        = 0x1C;

// Authentic Windows NT PnP Minor Function Codes (IRP_MJ_PNP)
inline constexpr uint8_t MICA_IRP_MN_START_DEVICE           = 0x00;
inline constexpr uint8_t MICA_IRP_MN_QUERY_REMOVE_DEVICE    = 0x01;
inline constexpr uint8_t MICA_IRP_MN_REMOVE_DEVICE          = 0x02;
inline constexpr uint8_t MICA_IRP_MN_CANCEL_REMOVE_DEVICE   = 0x03;
inline constexpr uint8_t MICA_IRP_MN_STOP_DEVICE            = 0x04;
inline constexpr uint8_t MICA_IRP_MN_QUERY_STOP_DEVICE      = 0x05;
inline constexpr uint8_t MICA_IRP_MN_QUERY_DEVICE_RELATIONS = 0x07;
inline constexpr uint8_t MICA_IRP_MN_QUERY_CAPABILITIES     = 0x09;
inline constexpr uint8_t MICA_IRP_MN_QUERY_ID               = 0x13;

// Authentic Windows NT Power Minor Function Codes (IRP_MJ_POWER)
inline constexpr uint8_t MICA_IRP_MN_WAIT_WAKE              = 0x00;
inline constexpr uint8_t MICA_IRP_MN_POWER_SEQUENCE         = 0x01;
inline constexpr uint8_t MICA_IRP_MN_SET_POWER              = 0x02;
inline constexpr uint8_t MICA_IRP_MN_QUERY_POWER            = 0x03;

// Device Power States (DEVICE_POWER_STATE: D0..D3)
inline constexpr uint32_t MICA_POWER_DEVICE_UNSPECIFIED = 0u;
inline constexpr uint32_t MICA_POWER_DEVICE_D0          = 1u;
inline constexpr uint32_t MICA_POWER_DEVICE_D1          = 2u;
inline constexpr uint32_t MICA_POWER_DEVICE_D2          = 3u;
inline constexpr uint32_t MICA_POWER_DEVICE_D3          = 4u;

// WDM Layered IRP Completion Flags & Status
inline constexpr int32_t MICA_STATUS_MORE_PROCESSING_REQUIRED = static_cast<int32_t>(0xC0000016u);
inline constexpr uint8_t MICA_SL_PENDING_RETURNED             = 0x01u;
inline constexpr uint8_t MICA_SL_INVOKE_ON_CANCEL             = 0x20u;
inline constexpr uint8_t MICA_SL_INVOKE_ON_SUCCESS            = 0x40u;
inline constexpr uint8_t MICA_SL_INVOKE_ON_ERROR              = 0x80u;
inline constexpr uint8_t MICA_IRP_MAX_STACK_LOCATIONS         = 8u;

// Authentic Windows NT Filter Manager (FltMgr) Callback Return Statuses
inline constexpr uint32_t MICA_FLT_PREOP_SUCCESS_WITH_CALLBACK = 0u;
inline constexpr uint32_t MICA_FLT_PREOP_COMPLETE              = 1u;
inline constexpr uint32_t MICA_FLT_PREOP_SUCCESS_NO_CALLBACK   = 2u;
inline constexpr uint32_t MICA_FLT_POSTOP_FINISHED_PROCESSING  = 0u;
inline constexpr uint32_t MICA_FLT_OP_CREATE                   = (1u << 0);
inline constexpr uint32_t MICA_FLT_OP_READ                     = (1u << 3);
inline constexpr uint32_t MICA_FLT_OP_WRITE                    = (1u << 4);

inline constexpr uint32_t MICA_FILE_DEVICE_BEEP    = 0x00000001u;
inline constexpr uint32_t MICA_FILE_DEVICE_NULL    = 0x00000015u;
inline constexpr uint32_t MICA_FILE_DEVICE_UNKNOWN = 0x00000022u;

inline constexpr uint32_t MICA_IOCTL_BEEP_SET      = 0x00010000u;
inline constexpr uint32_t MICA_IOCTL_DIAG_PING     = 0x00220004u;
inline constexpr uint32_t MICA_IOCTL_CRYPTO_HASH     = 0x00220008u;
inline constexpr uint32_t MICA_IOCTL_PRISMX_RENDER3D = 0x0022000Cu;
inline constexpr uint32_t MICA_IOCTL_EXT4_STAT       = 0x00220010u;
inline constexpr uint32_t MICA_IOCTL_EXT4_LIST       = 0x00220014u;
inline constexpr uint32_t MICA_IOCTL_EXT4_READ       = 0x00220018u;
inline constexpr uint32_t MICA_IOCTL_EXT4_OPEN_STAT  = 0x0022001Cu;
inline constexpr uint32_t MICA_IOCTL_EXT4_READ_RANGE = 0x00220020u;
inline constexpr uint32_t MICA_IOCTL_EXT4_WRITE_FILE = 0x00220024u;
inline constexpr uint32_t MICA_IOCTL_EXT4_READDIR_AT = 0x00220028u;
inline constexpr uint32_t MICA_IOCTL_EXT4_MKDIR      = 0x0022002Cu;
inline constexpr uint32_t MICA_IOCTL_EXT4_DELETE     = 0x00220030u;
inline constexpr uint32_t MICA_IOCTL_EXT4_RMDIR      = 0x00220034u;
inline constexpr uint32_t MICA_IOCTL_EXT4_RENAME     = 0x00220038u;
inline constexpr uint32_t MICA_IOCTL_DIAG_WDK_AUDIT      = 0x0022003Cu;
inline constexpr uint32_t MICA_IOCTL_DIAG_HAL_AUDIT      = 0x00220040u;
inline constexpr uint32_t MICA_IOCTL_DIAG_SMP_SCHED_AUDIT = 0x00220044u;
inline constexpr uint32_t MICA_IOCTL_DIAG_MM_HMB_AUDIT      = 0x00220048u;
inline constexpr uint32_t MICA_IOCTL_DIAG_OB_SYNC_AUDIT     = 0x0022004Cu;
inline constexpr uint32_t MICA_IOCTL_DIAG_OB_SCALE_AUDIT    = 0x00220050u;
inline constexpr uint32_t MICA_IOCTL_DIAG_OB_CALLBACK_ARM   = 0x00220054u;
inline constexpr uint32_t MICA_IOCTL_DIAG_OB_CALLBACK_DISARM = 0x00220058u;
inline constexpr uint32_t MICA_IOCTL_DIAG_MM_SCHED_SCALE_AUDIT = 0x0022005Cu;
inline constexpr uint32_t MICA_IOCTL_DIAG_BOOT_HAL_SEC_AUDIT   = 0x00220060u;
inline constexpr uint32_t MICA_IOCTL_DIAG_IO_PNP_PO_AUDIT      = 0x00220064u;
inline constexpr uint32_t MICA_IOCTL_FLTMGR_AUDIT              = 0x00220068u;
inline constexpr uint32_t MICA_IOCTL_DIAG_CM_CALLBACK_CTRL     = 0x0022006Cu;
inline constexpr uint32_t MICA_IOCTL_DIAG_CC_WDK_AUDIT         = 0x00220070u;
inline constexpr uint32_t MICA_IOCTL_DIAG_SE_LSA_AUDIT         = 0x00220074u;
inline constexpr uint32_t MICA_IOCTL_TCPIP_AUDIT               = 0x00220078u;
inline constexpr uint32_t MICA_IOCTL_DIAG_NDIS_NET_AUDIT       = 0x0022007Cu;
inline constexpr uint32_t MICA_IOCTL_WIN32K_AUDIT              = 0x00220080u;
inline constexpr uint32_t MICA_IOCTL_DIAG_DXGKRNL_AUDIT        = 0x00220084u;
inline constexpr uint32_t MICA_IOCTL_STORPORT_AUDIT            = 0x00220088u;
inline constexpr uint32_t MICA_IOCTL_PARTMGR_AUDIT             = 0x0022008Cu;
inline constexpr uint32_t MICA_IOCTL_MOUNTMGR_AUDIT            = 0x00220090u;
inline constexpr uint32_t MICA_IOCTL_NTFS_AUDIT                = 0x00220094u;
inline constexpr uint32_t MICA_IOCTL_DIAG_STOR_AUDIT           = 0x00220098u;
inline constexpr uint32_t MICA_IOCTL_HDAUDIO_AUDIT             = 0x002200A4u;
inline constexpr uint32_t MICA_IOCTL_XHCI_AUDIT                = 0x002200A8u;
inline constexpr uint32_t MICA_IOCTL_USBHUB_AUDIT              = 0x002200ACu;
inline constexpr uint32_t MICA_IOCTL_DIAG_AUDIO_USB_AUDIT      = 0x002200B0u;
inline constexpr uint32_t MICA_IOCTL_DIAG_DBG_ETW_AUDIT        = 0x002200B4u;
inline constexpr uint32_t MICA_IOCTL_ETWDRV_AUDIT              = 0x002200B8u;
inline constexpr uint32_t MICA_IOCTL_DIAG_CNG_CI_AUDIT         = 0x002200BCu;
inline constexpr uint32_t MICA_IOCTL_KSECDD_AUDIT              = 0x002200C0u;
inline constexpr uint32_t MICA_IOCTL_CI_AUDIT                  = 0x002200C4u;
inline constexpr uint32_t MICA_IOCTL_DIAG_SCALE_WDK_AUDIT      = 0x002200C8u;
// MICA_IOCTL_DIAG_WOW64_WDK_AUDIT (0x002200CCu) & MicaWow64WdkAuditReply are defined in wow64.hpp (arch-neutral)

// Milestone 55: Authentic Ring-0 Cache Manager (Cc) Pin Flags
inline constexpr uint32_t MICA_CC_PIN_WAIT                     = 0x00000001u;
inline constexpr uint32_t MICA_CC_PIN_EXCLUSIVE                = 0x00000002u;

// Milestone 54: Authentic Ring-0 CmRegisterCallbackEx Operation Codes (REG_NOTIFY_CLASS)
inline constexpr uint32_t MICA_REG_NT_PRE_CREATE_KEY           = 1u;
inline constexpr uint32_t MICA_REG_NT_PRE_SET_VALUE_KEY        = 2u;
inline constexpr uint32_t MICA_REG_NT_PRE_DELETE_KEY           = 3u;
inline constexpr uint32_t MICA_REG_NT_PRE_DELETE_VALUE_KEY     = 4u;

inline constexpr uint32_t MICA_OB_OPERATION_HANDLE_CREATE    = 0x00000001u;
inline constexpr uint32_t MICA_OB_OPERATION_HANDLE_DUPLICATE = 0x00000002u;
inline constexpr uint32_t MICA_OB_PREOP_SUCCESS              = 0x00000000u;

inline constexpr uint32_t MICA_SYSINFO_MODULE_CLASS = 11u; // SystemModuleInformation

struct MicaDriverObject;
struct MicaDeviceObject;
struct MicaIrp;

using MicaDriverDispatchFn      = int32_t (*)(MicaDeviceObject* device, MicaIrp* irp) noexcept;
using MicaIoCompletionRoutineFn = int32_t (*)(MicaDeviceObject* device, MicaIrp* irp, void* context) noexcept;
using MicaDriverUnloadFn        = void (*)(MicaDriverObject* driver) noexcept;
using MicaDriverEntryFn    = int32_t (*)(MicaDriverObject* driver, const char* registryPath) noexcept;
using MicaWdkDpcRoutineFn  = void (*)(void* deferredContext, void* sysArg1, void* sysArg2) noexcept;
using MicaDriverIsrFn      = uint8_t (*)(void* interruptObject, void* serviceContext) noexcept;
using MicaIpiBroadcastFn   = uint64_t (*)(uint64_t context) noexcept;
using MicaSysThreadRoutineFn = void (*)(void* startContext) noexcept;

struct MicaIoStatusBlock {
    int32_t  status{0};
    uint32_t reserved{0};
    uint64_t information{0};
};

struct MicaIoStackLocation {
    uint8_t  majorFunction{0};
    uint8_t  minorFunction{0};
    uint8_t  flags{0};
    uint8_t  control{0};
    uint32_t ioControlCode{0};
    uint32_t inputLength{0};
    uint32_t outputLength{0};
    void*    systemBuffer{nullptr};
};

struct MicaIoStackFrame {
    uint8_t                   majorFunction{0};
    uint8_t                   minorFunction{0};
    uint8_t                   flags{0};
    uint8_t                   control{0};
    uint32_t                  ioControlCode{0};
    uint32_t                  inputLength{0};
    uint32_t                  outputLength{0};
    void*                     systemBuffer{nullptr};
    MicaDeviceObject*         deviceObject{nullptr};
    MicaIoCompletionRoutineFn completionRoutine{nullptr};
    void*                     completionContext{nullptr};
    uint64_t                  arg1{0};
    uint64_t                  arg2{0};
};

struct MicaIrp {
    uint16_t            type{6}; // IO_TYPE_IRP
    uint16_t            size{sizeof(MicaIrp)};
    uint32_t            flags{0};
    MicaIoStatusBlock   ioStatus{};
    MicaIoStackLocation currentStack{};
    uint8_t             completed{0};
    uint8_t             stackCount{1};
    uint8_t             currentLocation{1};
    uint8_t             cancel{0};
    uint8_t             pendingReturned{0};
    uint8_t             pad[3]{};
    MicaIoStackFrame    stack[MICA_IRP_MAX_STACK_LOCATIONS]{};
};

inline MicaIoStackFrame* MicaIoGetCurrentIrpStackLocation(MicaIrp* irp) noexcept {
    if (!irp || irp->currentLocation == 0u || irp->currentLocation > MICA_IRP_MAX_STACK_LOCATIONS) return nullptr;
    return &irp->stack[irp->currentLocation - 1u];
}

inline MicaIoStackFrame* MicaIoGetNextIrpStackLocation(MicaIrp* irp) noexcept {
    if (!irp || irp->currentLocation < 2u || irp->currentLocation > MICA_IRP_MAX_STACK_LOCATIONS + 1u) return nullptr;
    return &irp->stack[irp->currentLocation - 2u];
}

struct MicaDeviceObject {
    uint16_t          type{3}; // IO_TYPE_DEVICE
    uint16_t          size{sizeof(MicaDeviceObject)};
    uint32_t          deviceType{0};
    MicaDriverObject* driverObject{nullptr};
    MicaDeviceObject* nextDevice{nullptr};
    void*             deviceExtension{nullptr};
    uint32_t          deviceExtensionSize{0};
    uint32_t          irpsProcessed{0};
    char              deviceName[48]{};
    MicaDeviceObject* attachedDevice{nullptr}; // Upper filter attached on top of this DO
    MicaDeviceObject* lowerDevice{nullptr};    // Lower DO this filter is attached to
    uint8_t           stackSize{1};            // 1 + lowerDevice->stackSize
    uint8_t           powerState{1};           // 1=D0, 2=D1, 3=D2, 4=D3
    uint8_t           pnpState{0};             // 0=Init, 1=Started, 2=QueryRemove, 3=Removed
    uint8_t           devPad{0};
    uint32_t          deviceFlags{0};
};

struct MicaDriverObject {
    uint16_t             type{4}; // IO_TYPE_DRIVER
    uint16_t             size{sizeof(MicaDriverObject)};
    uint32_t             flags{0};
    void*                driverStart{nullptr};
    uint32_t             driverSize{0};
    uint32_t             reserved{0};
    MicaDeviceObject*    deviceObject{nullptr};
    MicaDriverUnloadFn   driverUnload{nullptr};
    MicaDriverDispatchFn majorFunction[MICA_IRP_MJ_MAXIMUM]{};
    char                 driverName[48]{};
};

// Authentic Ring-0 Kernel Dispatcher Synchronization Objects (KEVENT, KSEMAPHORE, KMUTEX)
struct MicaKEvent {
    uint8_t  type{0};        // 0 = NotificationEvent, 1 = SynchronizationEvent
    uint8_t  reserved[3]{};
    int32_t  signalState{0}; // 0 = nonsignaled, 1 = signaled
    uint64_t spinLock{0};
};

struct MicaKSemaphore {
    uint8_t  type{5};        // 5 = SemaphoreObject
    uint8_t  reserved[3]{};
    int32_t  signalState{0}; // Current count
    int32_t  limit{1};       // Maximum count
    uint32_t pad{0};
    uint64_t spinLock{0};
};

struct MicaKMutex {
    uint8_t  type{2};        // 2 = MutantObject
    uint8_t  reserved[3]{};
    int32_t  signalState{1}; // 1 = unowned/signaled, <=0 = owned (1 - recursionCount)
    uint32_t ownerCore{0xFFFFFFFFu};
    uint32_t recursionCount{0};
    uint64_t spinLock{0};
};

// Milestone 50: Authentic Ring-0 Executive Locks (ERESOURCE, FAST_MUTEX, EX_PUSH_LOCK) & ObRegisterCallbacks
struct MicaEResource {
    int32_t  activeCount{0}; // 0=free, >0=shared reader count, <0=exclusive recursion (-depth)
    uint32_t ownerCore{0xFFFFFFFFu};
    uint32_t exclusiveWaiters{0};
    uint32_t sharedWaiters{0};
    uint32_t flags{0};
    uint32_t initialized{0};
    uint64_t spinLock{0};
    uint64_t sharedAcquires{0};
    uint64_t exclusiveAcquires{0};
};

struct MicaFastMutex {
    int32_t  count{1}; // 1=free, 0=locked
    uint32_t ownerCore{0xFFFFFFFFu};
    uint8_t  oldIrql{0};
    uint8_t  pad[7]{};
    uint64_t spinLock{0};
};

struct MicaExPushLock {
    uint64_t value{0}; // Bit 0 = Exclusive, Bit 1 = Contended, Bits 2..63 = Shared Reader Count
};

struct MicaObPreOpInfo {
    uint32_t    operation{0};
    uint32_t    objectType{0};
    uint32_t    callerPid{0};
    uint32_t    originalDesiredAccess{0};
    uint32_t    desiredAccess{0}; // IN/OUT: Pre-Op may narrow access rights (never escalate!)
    uint32_t    reserved{0};
    const char* objectName{nullptr};
};

struct MicaObPostOpInfo {
    uint32_t    operation{0};
    uint32_t    objectType{0};
    uint32_t    callerPid{0};
    uint32_t    grantedAccess{0};
    uint32_t    status{0};
    uint32_t    reserved{0};
    const char* objectName{nullptr};
};

using MicaObPreOpCallbackFn  = uint32_t (*)(void* regContext, MicaObPreOpInfo* opInfo) noexcept;
using MicaObPostOpCallbackFn = void (*)(void* regContext, const MicaObPostOpInfo* opInfo) noexcept;

struct MicaObCallbackRegistration {
    uint32_t               altitude{0};       // Higher altitude executes first
    uint32_t               operations{0};     // MICA_OB_OPERATION_HANDLE_CREATE | DUPLICATE
    uint32_t               objectTypeMask{0}; // Bitmask (1u << MicaDispatcherType), 0 = all types
    uint32_t               reserved{0};
    void*                  registrationContext{nullptr};
    MicaObPreOpCallbackFn  preOperation{nullptr};
    MicaObPostOpCallbackFn postOperation{nullptr};
};

// Milestone 53: Authentic Ring-0 Filter Manager (FltMgr) Minifilter Callback Contracts
struct MicaFltCallbackData {
    uint8_t     majorFunction{0};    // MICA_IRP_MJ_CREATE / READ / WRITE
    uint8_t     volumeId{0};         // 0 = C:\ NTFS 3.1, 1 = E:\ Ext4
    uint16_t    reserved{0};
    uint32_t    callerPid{0};
    int32_t     ioStatus{0};         // Pre-Op sets NTSTATUS (e.g. 0xC0000022) when returning COMPLETE
    uint32_t    bytesTransferred{0};
    uint64_t    requestedLength{0};
    const char* filePath{nullptr};
};

using MicaFltPreOpFn  = uint32_t (*)(MicaFltCallbackData* data, void* filterContext, void** completionContext) noexcept;
using MicaFltPostOpFn = uint32_t (*)(MicaFltCallbackData* data, void* filterContext, void* completionContext) noexcept;

struct MicaFltRegistration {
    uint32_t        altitude{0};        // Higher altitude runs Pre-Op first & Post-Op last
    uint32_t        operationsMask{0};  // MICA_FLT_OP_CREATE | READ | WRITE
    void*           filterContext{nullptr};
    MicaFltPreOpFn  preOperation{nullptr};
    MicaFltPostOpFn postOperation{nullptr};
    char            filterName[32]{};
};

// Milestone 54: Authentic Ring-0 CmRegisterCallbackEx / CmUnRegisterCallback Contracts
struct MicaCmCallbackInfo {
    uint32_t    notifyClass{0};    // MICA_REG_NT_PRE_*
    uint32_t    callerPid{0};
    uint32_t    hiveIdx{0};
    int32_t     status{0};         // Return 0 to allow, or STATUS_ACCESS_DENIED (0xC0000022) to block!
    const char* keyPath{nullptr};
    const char* valueName{nullptr};
};

using MicaCmRegistryCallbackFn = int32_t (*)(void* callbackContext, uint32_t notifyClass, MicaCmCallbackInfo* info) noexcept;

#pragma pack(push, 1)

struct MicaLoadedModuleEntry {
    char     name[48];
    char     deviceName[48];
    uint64_t baseVa;
    uint64_t entryVa;
    uint32_t imageSize;
    uint32_t relocsApplied;
    uint32_t importsBound;
    uint32_t devicesCreated;
    uint32_t irpsHandled;
    int32_t  initStatus;
};

struct MicaDeviceIoControlReq {
    char     deviceName[48];
    uint32_t ioControlCode;
    uint32_t inputLength;
    uint64_t inputPtr;
    uint32_t outputLength;
    uint32_t outBytesReturned;
    uint64_t outputPtr;
};

struct MicaCryptoHashReply {
    uint64_t fnv64;
    uint32_t crc32;
    uint32_t inputLen;
    uint64_t timestampTsc;
};

struct MicaDiagPingReply {
    uint64_t driverPhysAddr;
    uint64_t timestampTsc;
    uint32_t magic;
    uint32_t poolOk;
};

struct MicaPrismXRenderReply {
    uint32_t width;
    uint32_t height;
    uint32_t trianglesSubmitted;
    uint32_t trianglesRasterized;
    uint32_t pixelsShaded;
    uint32_t framebufferCrc32;
    uint64_t timestampTsc;
};

struct MicaExt4StatReply {
    uint32_t magic;
    uint32_t blockSize;
    uint32_t blocksCount;
    uint32_t inodesCount;
    uint32_t crc32cValid;
    uint32_t dirEntryCount;
    uint32_t diskId;
    uint32_t reserved;
    uint64_t diskSectors;
    char     volumeName[24];
};

struct MicaExt4ReadReply {
    uint32_t fileSize;
    uint32_t bytesReturned;
    uint32_t crc32;
    uint32_t inodeNum;
    char     data[384];
};

struct MicaExt4FileInfoReq {
    char     name[64];
    uint32_t inodeNum;
    uint32_t fileSize;
    uint32_t isDirectory;
    uint32_t createIfMissing;
};

struct MicaExt4ReadRangeReq {
    uint32_t inodeNum;
    uint32_t byteOffset;
    uint32_t length;
    uint32_t outBytesRead;
    uint64_t dstKernelPtr;
    uint64_t reserved;
};

struct MicaExt4WriteFileReq {
    char     name[64];
    uint32_t length;
    uint32_t outInodeNum;
    uint64_t srcKernelPtr;
};

struct MicaExt4ReadDirReq {
    uint32_t dirInode;
    uint32_t index;
    uint32_t fileSize;
    uint32_t isDirectory;
    uint32_t found;
    char     name[60];
};

struct MicaExt4RenameReq {
    char     srcName[64];
    char     dstName[64];
};

struct MicaWdkAuditReply {
    uint64_t driverPhysAddr;
    uint32_t magic;            // 0x57444B39 ('WDK9')
    uint32_t pool2Ok;          // ExAllocatePool2 zero-init verified
    uint8_t  irqlBefore;       // PASSIVE_LEVEL (0)
    uint8_t  irqlRaised;       // DISPATCH_LEVEL (2)
    uint8_t  irqlRestored;     // PASSIVE_LEVEL (0)
    uint8_t  dpcIrqlObserved;  // DISPATCH_LEVEL (2) inside driver DPC!
    uint32_t dpcExecuted;      // 1 if KeInsertQueueDpc retired on KeLowerIrql!
    uint32_t privCheckAllowed; // SeSinglePrivilegeCheck(SE_LOAD_DRIVER_PRIVILEGE)
    uint32_t dpcMagicArg;      // DeferredContext echo (0xD0C39001)
    uint32_t reserved;
};

struct MicaHalAuditReply {
    uint32_t magic;              // 0x48414C35 ('HAL5')
    uint16_t pciVendor00;        // Host bridge vendor ID via HalGetBusDataByOffset
    uint16_t pciDevice00;        // Host bridge device ID via HalGetBusDataByOffset
    uint32_t pciDevicesFound;    // Count of PCI devices scanned by driver via HalGetBusDataByOffset
    uint32_t stallMeasuredUs;    // Elapsed HPET us during KeStallExecutionProcessor(5000)
    uint64_t qpcFrequency;       // KeQueryPerformanceCounter(&freq)
    uint64_t qpcDelta;           // Live QPC delta across 5 ms stall
    uint64_t dmaPhysAddr;        // HalAllocateCommonBuffer physical address (< 4 GiB)
    uint64_t dmaVirtAddr;        // HalAllocateCommonBuffer High-Half virtual address
    uint32_t dmaReadbackOk;      // 1 if 8 KiB common buffer pattern verified & freed cleanly
    uint32_t mmioMapOk;          // 1 if MmMapIoSpace(HPET) + read + MmUnmapIoSpace succeeded
    uint32_t mmioHpetGcapLow;    // Raw HPET GCAP_ID low dword read through MmMapIoSpace
    uint32_t dynVector;          // Dynamic IDT vector allocated via IoConnectInterrupt (0x50..0x5F)
    uint32_t dynIsrFiredCount;   // Live hardware self-IPI ISR invocation count in .sys driver
    uint32_t dynIsrObservedIrql; // Hardware CR8 IRQL observed inside .sys ISR
    uint32_t dynDisconnectOk;    // 1 if IoDisconnectInterrupt cleanly freed vector
    uint32_t reserved;
};

struct MicaSmpSchedAuditReply {
    uint32_t magic;                  // 0x534D5037 ('SMP7')
    uint32_t activeProcessors;       // KeQueryActiveProcessorCount()
    uint64_t activeAffinityMask;     // KeQueryActiveProcessors()
    uint32_t callerCore;             // KeGetCurrentProcessorNumber()
    uint32_t spinLockIrqlObserved;   // CR8 == DISPATCH_LEVEL (2) inside KeAcquireSpinLockRaiseToDpc!
    uint32_t spinLockRestoredIrql;   // CR8 == PASSIVE_LEVEL (0) after KeReleaseSpinLock!
    uint32_t ipiCoresMask;           // Bitmask of all physical cores that executed KeIpiGenericCall (0xF!)
    uint32_t ipiIrqlObserved;        // Hardware CR8 == IPI_LEVEL (14) inside KeIpiGenericCall callback!
    uint32_t ipiCallbackCount;       // Number of physical cores invoked (4)
    uint32_t targetedDpcCore2Ok;     // 1 if KeSetTargetProcessorDpc(..., 2) ran on AP Core 2
    uint32_t targetedDpcCore2Apic;   // Hardware APIC ID observed inside Core 2 DPC (2)
    uint32_t targetedDpcCore2Irql;   // Hardware CR8 observed inside Core 2 DPC (2)
    uint32_t targetedDpcCore3Ok;     // 1 if KeSetTargetProcessorDpc(..., 3) ran on AP Core 3
    uint32_t targetedDpcCore3Apic;   // Hardware APIC ID observed inside Core 3 DPC (3)
    uint32_t targetedDpcCore3Irql;   // Hardware CR8 observed inside Core 3 DPC (2)
};

struct MicaMmHmbAuditReply {
    uint32_t magic;                  // 0x484D4238 ('HMB8')
    uint32_t poolReclaimOk;          // 1 if ExAllocatePool2 + ExFreePool truly reclaimed HMB slab bit
    uint32_t poolActiveBefore;       // Active HMB kernel pool slots before alloc
    uint32_t poolActivePeak;         // Active HMB kernel pool slots during alloc
    uint32_t poolActiveAfter;        // Active HMB kernel pool slots after ExFreePool (== poolActiveBefore!)
    uint32_t poolSlotReused;         // 1 if subsequent alloc reused exact same O(1) HMB pool VA
    uint64_t contigVirtAddr;         // MmAllocateContiguousMemory virtual address
    uint64_t contigPhysAddr;         // MmGetPhysicalAddress verified contiguous < 4 GiB physical address
    uint32_t contigVerifyOk;         // 1 if 16 KiB contiguous write/readback & MmFreeContiguousMemory OK
    uint32_t probeLockOk;            // 1 if MmProbeAndLockPages + MmUnlockPages pinned & restored PFNs
    uint32_t lockedBefore;           // PFN locked count before MmProbeAndLockPages
    uint32_t lockedPeak;             // PFN locked count while locked
    uint32_t lockedAfter;            // PFN locked count after MmUnlockPages (== lockedBefore!)
    uint32_t reserved;
};

struct MicaObSyncAuditReply {
    uint32_t magic;                  // 0x4F425339 ('OBS9')
    uint32_t notifEventOk;           // 1 if KeInitializeEvent(Notification)/Set/Wait/Reset OK
    uint32_t syncEventAutoResetOk;   // 1 if SynchronizationEvent auto-reset on KeWaitForSingleObject
    uint32_t dpcCrossCoreWakeOk;     // 1 if AP Core 2 DPC called KeSetEvent while BSP blocked in KeWaitForSingleObject
    uint32_t dpcWakeCoreApic;        // Hardware APIC ID observed inside DPC wakeup callback (2)
    uint32_t dpcWakeWaitIters;       // Real wait iterations observed before AP Core 2 DPC woke BSP
    uint32_t semaphoreOk;            // 1 if KeInitializeSemaphore/Wait/Release + limit check OK
    uint32_t semaphorePrevCount;     // Previous count returned by KeReleaseSemaphore
    uint32_t mutexOk;                // 1 if KeInitializeMutex/Wait/RecursiveWait/Release/Release OK
    uint32_t mutexPrevState;         // Previous state returned by final KeReleaseMutex
    uint32_t waitTimeoutOk;          // 1 if non-signaled zero-timeout KeWaitForSingleObject returned STATUS_TIMEOUT
    uint32_t callerCore;             // Hardware APIC ID of BSP caller (0)
    uint32_t exportsTested;          // 8 (all 8 new Ke* dispatcher exports!)
    uint32_t reserved[3];
};

struct MicaObScaleAuditReply {
    uint32_t magic;                  // 0x4F423530 ('OB50')
    uint32_t eresourceSharedOk;      // 1 if ERESOURCE recursive shared + release OK
    uint32_t eresourceExclOk;        // 1 if ERESOURCE recursive exclusive + non-blocking shared reject OK
    uint32_t eresourceDpcCore2Apic;  // Hardware APIC ID (2) of AP Core 2 DPC acquiring ERESOURCE shared
    uint32_t eresourceDpcSharedOk;   // 1 if AP Core 2 DPC acquired & released ERESOURCE shared concurrently
    uint32_t fastMutexOk;            // 1 if FAST_MUTEX acquire/release + APC_LEVEL IRQL transition OK
    uint32_t fastMutexIrqlObserved;  // Hardware CR8 observed inside FAST_MUTEX (APC_LEVEL = 1)
    uint32_t fastMutexIrqlRestored;  // Hardware CR8 after ExReleaseFastMutex (PASSIVE_LEVEL = 0)
    uint32_t pushLockExclOk;         // 1 if EX_PUSH_LOCK exclusive acquire/release OK
    uint32_t pushLockSharedOk;       // 1 if EX_PUSH_LOCK shared concurrent acquire/release OK
    uint32_t pushLockDpcCore3Apic;   // Hardware APIC ID (3) of AP Core 3 DPC acquiring EX_PUSH_LOCK shared
    uint32_t pushLockDpcSharedOk;    // 1 if AP Core 3 DPC acquired & released EX_PUSH_LOCK shared
    uint32_t obCallbackAltitudeOk;   // 1 if ObRegisterCallbacks altitude ordering verified
    uint32_t exportsTested;          // 15 (all 15 new M50 Ob/Ex Ring-0 WDK exports!)
    uint32_t reserved[2];
};

struct MicaObCallbackCtrlReply {
    uint32_t magic;                  // 0x4F424342 ('OBCB')
    uint32_t armed;                  // 1 when armed, 0 after disarm
    uint32_t preOpHits;              // Number of Pre-Op callbacks invoked
    uint32_t postOpHits;             // Number of Post-Op callbacks invoked
    uint32_t accessStrippedCount;    // Number of times Pre-Op stripped EVENT_MODIFY_STATE
    uint32_t lastCallerPid;          // Caller PID intercepted by Pre-Op
    uint32_t lastStrippedAccess;     // Access mask after Pre-Op stripping
    uint32_t altitudeOrderOk;        // 1 if high-altitude callback ran before low-altitude callback
};

// Milestone 51: DDK Processor Group Structures (exact WinNT GROUP_AFFINITY / PROCESSOR_NUMBER layout)
struct MicaDdkGroupAffinity {
    uint64_t mask;
    uint16_t group;
    uint16_t reserved[3];
};

struct MicaDdkProcessorNumber {
    uint16_t group;
    uint8_t  number;
    uint8_t  reserved;
};

struct MicaMmSchedScaleAuditReply {
    uint32_t magic;                  // 0x4D533531 ('MS51')
    uint32_t bigPoolAllocOk;         // 1 if ExAllocatePoolWithTag(32 KiB) succeeded
    uint32_t bigPoolBytesTested;     // 32768
    uint32_t bigPoolVerifyOk;        // 1 if 32 KiB pattern verified & ExFreePoolWithTag reclaimed
    uint32_t dynSlabExpandOk;        // 1 if >32x 4 KiB slab allocations triggered dynamic PFN slab expansion
    uint32_t dynSlabPeakPages;       // Peak dynamic PFN slab pages observed
    uint32_t dynSlabReclaimedOk;     // 1 if all dynamic slab pages reclaimed cleanly on free
    uint32_t activeGroupCount;       // KeQueryActiveGroupCount()
    uint32_t group0ProcCount;        // KeQueryActiveProcessorCountEx(0)
    uint32_t allGroupProcCount;      // KeQueryActiveProcessorCountEx(0xFFFF)
    uint64_t group0AffinityMask;     // KeQueryGroupAffinity(0)
    uint16_t procNumGroup;           // KeGetCurrentProcessorNumberEx(&pn) group
    uint8_t  procNumNumber;          // KeGetCurrentProcessorNumberEx(&pn) number
    uint8_t  pad0;
    uint32_t setGroupAffOk;          // 1 if KeSetSystemGroupAffinityThread succeeded
    uint32_t revertGroupAffOk;       // 1 if KeRevertToUserGroupAffinityThread restored affinity
    uint32_t exportsTested;          // 8 (all 8 new M51 WDK exports!)
};

// Milestone 52: DDK IOMMU (VT-d DMAR), PCIe MSI-X & KPP/CFG Audit Structures
struct MicaDdkIommuInfo {
    uint32_t dmarFound;
    uint32_t drhdCount;
    uint32_t mmioMapped;
    uint32_t hostAddrWidth;
    uint64_t drhdPhysBase;
    uint32_t versionReg;
    uint32_t gstsReg;
    uint64_t capReg;
    uint64_t ecapReg;
};

struct MicaDdkMsixInfo {
    uint32_t deviceCount;
    uint32_t vendorDeviceId;
    uint32_t tableSize;
    uint32_t tableBar;
    uint32_t pbaBar;
    uint32_t maskRoundtripOk;
    uint64_t pbaQword0;
};

struct MicaBootHalSecScaleAuditReply {
    uint32_t magic;                  // 0x42483532 ('BH52')
    uint32_t iommuQueryOk;           // 1 if HalQueryIommuInfo succeeded
    uint32_t iommuDmarFound;         // 1 if hardware ACPI DMAR discovered
    uint32_t iommuVersionReg;        // Live VT-d VER_REG
    uint64_t iommuCapReg;            // Live VT-d CAP_REG
    uint32_t msixQueryOk;            // 1 if HalQueryMsixInfo succeeded
    uint32_t msixDeviceCount;        // PCIe MSI-X capable devices discovered
    uint32_t msixTableSize;          // Table size of first MSI-X device
    uint32_t msixMaskRoundtripOk;    // 1 if vector mask/unmask hardware readback verified
    uint32_t kppVerifyOk;            // 1 if KeVerifyKernelIntegrity returned intact
    uint32_t kppSweepCount;          // Live KPP sweep counter
    uint32_t cfgValidAllowedOk;      // 1 if KeCheckCfgTarget allowed DriverEntry
    uint32_t cfgInvalidBlockedOk;    // 1 if KeCheckCfgTarget blocked mid-instruction gadget
    uint32_t driverKaslrHighHalfOk;  // 1 if micadiag.sys itself is in randomized PML4[501] slot
    uint32_t exportsTested;          // 4 (all 4 new M52 WDK exports!)
    uint64_t driverSelfBaseVa;       // Actual KASLR-randomized base VA of micadiag.sys
};

// Milestone 53: WDM 3-Layer Device Stack, PnP, Po & FltMgr Ring-0 Audit Replies
struct MicaIoPnpPoAuditReply {
    uint32_t magic;                  // 0x494F3533 ('IO53')
    uint32_t stackDepthVerified;     // 3 (UpperFilter -> FDO -> PDO)
    uint32_t topDownOrderOk;         // 1 if Filter -> FDO -> PDO dispatch order verified
    uint32_t bottomUpUnwindOk;       // 1 if FDO_Comp -> Filter_Comp unwind order verified
    uint32_t moreProcessingOk;       // 1 if STATUS_MORE_PROCESSING_REQUIRED pause+resume verified
    uint32_t skipLocationOk;         // 1 if IoSkipCurrentIrpStackLocation pass-through verified
    uint32_t pnpStartOk;             // 1 if IRP_MN_START_DEVICE succeeded across stack
    uint32_t pnpQueryIdOk;           // 1 if IRP_MN_QUERY_ID succeeded across stack
    uint32_t pnpQueryRelOk;          // 1 if IRP_MN_QUERY_DEVICE_RELATIONS succeeded
    uint32_t pnpRemoveOk;            // 1 if IRP_MN_QUERY_REMOVE + IRP_MN_REMOVE succeeded
    uint32_t poSetD3Ok;              // 1 if PoCallDriver/PoSetPowerState D0->D3 verified
    uint32_t poSetD0Ok;              // 1 if PoCallDriver/PoSetPowerState D3->D0 verified
    uint32_t irpAllocFreeOk;         // 1 if IoAllocateIrp/IoFreeIrp 0-leak verified
    uint32_t detachCleanupOk;        // 1 if IoDetachDevice + IoDeleteDevice x3 succeeded
    uint32_t dispatchTraceMask;      // Encoded order: 0x00030201 (Filter=3, FDO=2, PDO=1)
    uint32_t unwindTraceMask;        // Encoded order: 0x00000302 (FDO=2, Filter=3)
    uint32_t exportsTested;          // 14 new M53 WDK exports (74 -> 88 total!)
    uint32_t reserved0;
    uint64_t finalPowerStateTrace;   // Encoded D0(1)->D3(4)->D0(1) = 0x00010401
};

struct MicaFltMgrAuditReq {
    uint32_t action;                 // 1 = arm dual altitude filters, 2 = query stats, 3 = disarm
    uint32_t reserved;
};

struct MicaFltMgrAuditReply {
    uint32_t magic;                  // 0x464D3533 ('FM53')
    uint32_t action;
    uint32_t filtersArmed;
    uint32_t preCreateHits;
    uint32_t postCreateHits;
    uint32_t preReadHits;
    uint32_t postReadHits;
    uint32_t blockedCreates;
    uint32_t ext4Hits;
    uint32_t preOrderOk;             // 1 if High(385000) ran before Low(320000) in Pre-Op
    uint32_t postOrderOk;            // 1 if Low(320000) ran before High(385000) in Post-Op
    uint32_t lastBlockedPid;
    uint64_t driverSelfBaseVa;       // KASLR-randomized base VA of fltmgr.sys in PML4[501]
    uint64_t totalBytesObserved;
};

struct MicaCmCallbackCtrlReq {
    uint32_t action;                 // 1 = arm dual altitude callbacks, 2 = query stats, 3 = disarm
    uint32_t reserved;
};

struct MicaCmCallbackCtrlReply {
    uint32_t magic;                  // 0x434D3534 ('CM54')
    uint32_t action;
    uint32_t armed;                  // 2 when both High(380000) & Low(310000) armed, 0 after disarm
    uint32_t preOpHits;
    uint32_t blockedOps;
    uint32_t lastBlockedPid;
    uint32_t altitudeOrderOk;        // 1 if High(380000) executed strictly before Low(310000)
    uint32_t exportsTested;          // 2 (CmRegisterCallbackEx + CmUnRegisterCallback -> 90 total WDK!)
};

struct MicaSystemModuleSnapshot {
    uint32_t              moduleCount;
    uint32_t              smepCoresMask;
    uint32_t              smapCoresMask;
    uint32_t              lapicBusKhz;
    uint32_t              wxProtectedPages;
    uint32_t              totalDriverIrps;
    uint32_t              smapUserCopies;
    uint32_t              nvmeMsiIrqs;
    uint32_t              unloadedDrivers;
    uint32_t              reclaimedDriverPages;
    uint32_t              tlbShootdowns;
    uint32_t              nvmeMsiVector;
    uint32_t              nicMsiIrqs;
    uint32_t              nicMsiVector;
    MicaLoadedModuleEntry modules[16];
};

// Milestone 55: Authentic Ring-0 WDK Cache Manager (Cc) ABI & Audit Structures
struct MicaCcFileSizes {
    int64_t allocationSize;
    int64_t fileSize;
    int64_t validDataLength;
};

struct MicaCcIoStatusBlock {
    int32_t  status;
    uint32_t reserved;
    uint64_t information;
};

struct MicaCcAuditReply {
    uint32_t magic;                  // 0x43433535 ('CC55')
    uint32_t wdkExportsVerified;     // 10 (all 10 new M55 Cc* Ring-0 WDK exports -> 100 total!)
    uint32_t initOk;                 // 1 if CcInitializeCacheMap succeeded
    uint32_t copyWriteOk;            // 1 if CcCopyWrite succeeded
    uint32_t copyReadOk;             // 1 if CcCopyRead verified exact payload
    uint32_t pinOk;                  // 1 if CcPinData returned valid BCB & resident VACB buffer
    uint32_t dirtyPinOk;             // 1 if CcSetDirtyPinnedData + CcUnpinData updated VACB coherently
    uint32_t flushOk;                // 1 if CcFlushCache cleared dirty pages cleanly
    uint32_t purgeOk;                // 1 if CcPurgeCacheSection reclaimed VACB pages cleanly
    uint32_t uninitOk;               // 1 if CcUninitializeCacheMap tore down SHARED_CACHE_MAP
    uint32_t bytesMatched;           // 1 if pinned mutation read back bit-for-bit via CcCopyRead
    uint32_t readAheadGranularity;   // Updated granularity verified via CcSetReadAheadGranularity
    uint32_t activeMapsAfter;        // Must be 0 after uninit
    uint32_t activePinsAfter;        // Must be 0 after unpin
    uint32_t dirtyPagesAfter;        // Must be 0 after flush/purge
    uint32_t vacbPagesAfter;         // Must be 0 after purge/uninit
};

// Milestone 56: Authentic Ring-0 WDK Security Reference Monitor (Se) Subject Context & Audit
struct MicaSeSubjectContext {
    void*    primaryToken;
    void*    clientToken;
    uint32_t impersonationLevel;
    uint32_t processId;
    uint32_t primarySlot;
    uint32_t clientSlot;
};

struct MicaSeLsaAuditReply {
    uint32_t magic;                  // 0x53453536 ('SE56')
    uint32_t wdkExportsVerified;     // 6 (6 new M56 Se* Ring-0 WDK exports -> 106 total!)
    uint32_t captureReleaseOk;       // 1 if SeCaptureSubjectContext + SeReleaseSubjectContext matched refs
    uint32_t accessAllowOk;          // 1 if SeAccessCheck granted SYSTEM/Admin access
    uint32_t accessDenyOk;           // 1 if SeAccessCheck denied Empty DACL / Low-IL write
    uint32_t authIdOk;               // 1 if SeQueryAuthenticationIdToken returned valid LUID
    uint32_t authIdLowPart;          // Observed AuthenticationId.LowPart (e.g. 0x3E7 SYSTEM_LUID)
    uint32_t isAdminSystemOk;        // 1 if SeTokenIsAdmin returned TRUE for SYSTEM token
    uint32_t auditingActiveOk;       // 1 if SeAuditingFileEvents returned TRUE
    uint32_t capturedPid;            // Caller PID captured in subject context
    uint32_t grantedMaskObserved;    // Granted access mask returned by SeAccessCheck
    uint32_t denyStatusObserved;     // STATUS_ACCESS_DENIED (0xC0000022) returned on denied check
    uint32_t activeTokensAfter;      // Active tokens after SeReleaseSubjectContext (no leaks!)
    uint32_t activeHandlesAfter;     // Active token handles
    uint64_t totalWdkSeCalls;        // Cumulative Ring-0 WDK Se* API invocations
};

// Milestone 57: Authentic Ring-0 WDK NDIS 6 Protocol / Adapter / NBL / OID Contracts
using MicaNdisReceiveNblFn = void (*)(void* protocolBindingContext, const void* frameData, uint32_t frameLen, uint32_t ifIndex) noexcept;
using MicaNdisFilterInspectFn = uint32_t (*)(void* filterContext, uint8_t isOutbound, uint8_t ipProto, uint32_t dstIpNet, uint16_t dstPortHost) noexcept;

struct MicaNdisProtocolChars {
    uint32_t             majorNdisVersion;    // 6
    uint32_t             minorNdisVersion;    // 80
    void*                protocolContext;
    MicaNdisReceiveNblFn receiveHandler;
    char                 protocolName[24];
};

struct MicaNdisNetBuffer {
    const void* dataPtr;
    uint32_t    dataLength;
    uint32_t    flags;               // Bit 0 = Loopback NBL, Bit 1 = Checksum Offload
    uint32_t    dstIpNet;
    uint16_t    dstPortHost;
    uint8_t     ipProto;
    uint8_t     reserved0;
    uint64_t    context;
};

struct MicaNdisOidRequest {
    uint32_t oid;
    uint32_t requestType;            // 0 = Query, 1 = Set
    void*    infoBuffer;
    uint32_t infoBufferLength;
    uint32_t bytesWritten;
    uint64_t reserved;
};

struct MicaTcpIpAuditReq {
    uint32_t action;                 // 0 = query/probe NBL+OID, 1 = arm firewall port block, 2 = disarm firewall
    uint32_t blockPortHost;          // e.g. 4444
};

struct MicaTcpIpAuditReply {
    uint32_t magic;                  // 0x4E543537 ('NT57')
    uint32_t action;
    uint32_t protocolRegistered;     // 1 if NdisRegisterProtocolDriver succeeded
    uint32_t adaptersBound;          // 2 (Loopback + e1000e)
    uint32_t oidMacOk;               // 1 if OID_802_3_CURRENT_ADDRESS returned real e1000e MAC
    uint32_t oidLinkUp;              // 1 if OID_GEN_LINK_STATE returned media connected
    uint32_t oidMtuObserved;         // 1500
    uint32_t nblLoopbackSent;        // NBLs transmitted via NdisSendNetBufferLists
    uint32_t nblLoopbackReceived;    // NBLs received via tcpip.sys ReceiveNetBufferLists callback!
    uint32_t firewallArmed;          // 1 when port block active
    uint32_t firewallBlockedPort;    // 4444
    uint32_t firewallBlockedCount;   // Live packets/connects dropped by tcpip.sys filter
    uint8_t  observedMac[6];
    uint16_t reserved0;
    uint64_t driverSelfBaseVa;       // KASLR base VA of tcpip.sys in PML4[501]
};

struct MicaNdisNetAuditReply {
    uint32_t magic;                  // 0x4E543537 ('NT57')
    uint32_t wdkExportsVerified;     // 6 (6 new M57 Ndis* WDK exports -> 112 total!)
    uint32_t protoRegDeregOk;        // 1 if NdisRegisterProtocolDriver + Deregister succeeded cleanly
    uint32_t adapterOpenCloseOk;     // 1 if NdisOpenAdapterEx + CloseAdapterEx succeeded cleanly
    uint32_t oidQueryOk;             // 1 if OID_GEN_LINK_STATE + OID_802_3_CURRENT_ADDRESS + MTU succeeded
    uint32_t nblSendRecvOk;          // 1 if NdisSendNetBufferLists delivered payload to Receive handler
    uint32_t observedMtu;            // 1500
    uint32_t observedLinkUp;         // 1
    uint8_t  observedMac[6];
    uint16_t reserved0;
    uint32_t activeProtocolsAfter;   // Snapshot
    uint32_t activeBindingsAfter;    // Snapshot
    uint64_t totalNdisCalls;
    uint64_t reserved1;
};

// Milestone 58: Authentic Ring-0 WDK Graphics / WDDM (dxgkrnl / win32k.sys) Contracts
struct MicaDxgAdapterDesc {
    uint32_t vendorId;
    uint32_t deviceId;
    uint32_t wddmMajor;              // 3
    uint32_t wddmMinor;              // 2
    uint32_t vramMb;                 // 256
    uint32_t flags;
    char     adapterName[24];
};

struct MicaDxgDisplayMode {
    uint32_t width;
    uint32_t height;
    uint32_t pitchPixels;
    uint32_t bpp;
    uint32_t pixelFormat;
    uint32_t refreshHz;
    uint64_t vsyncCount;
};

struct MicaDxgSurfaceDesc {
    uint32_t width;
    uint32_t height;
    uint32_t format;                 // 87 = DXGI_FORMAT_B8G8R8A8_UNORM
    uint32_t flags;
    uint64_t byteSize;
    uint64_t reserved;
};

struct MicaWin32kDriverAuditReq {
    uint32_t action;                 // 0 = full WDDM probe/present
    uint32_t param;
};

struct MicaWin32kDriverAuditReply {
    uint32_t magic;                  // 0x574B3538 ('WK58')
    uint32_t adapterRegistered;      // 1
    uint32_t modeWidth;              // 1920
    uint32_t modeHeight;             // 1080
    uint32_t modeBpp;                // 32
    uint32_t modeRefreshHz;          // 60
    uint32_t allocCreateDestroyOk;   // 1
    uint32_t presentOk;              // 1
    uint32_t presentCount;
    uint32_t activeSurfacesAfter;    // 0
    uint64_t vsyncBefore;
    uint64_t vsyncAfter;
    uint64_t driverSelfBaseVa;       // KASLR base VA of win32k.sys in PML4[501]
};

struct MicaDxgkAuditReply {
    uint32_t magic;                  // 0x574B3538 ('WK58')
    uint32_t wdkExportsVerified;     // 6 (6 new M58 Dxgk* WDK exports -> 118 total!)
    uint32_t adapterRegUnregOk;      // 1
    uint32_t allocCreateDestroyOk;   // 1
    uint32_t presentOk;              // 1
    uint32_t modeQueryOk;            // 1
    uint32_t observedWidth;          // 1920
    uint32_t observedHeight;         // 1080
    uint32_t observedBpp;            // 32
    uint32_t observedRefreshHz;      // 60
    uint64_t vsyncObserved;
    uint64_t totalWdkGfxCalls;
    uint64_t reserved;
};

// Milestone 59: Authentic Ring-0 WDK Storage Stack (StorPort / PartMgr / MountMgr / NTFS) Contracts
struct MicaStorMiniportDesc {
    uint32_t busType;                // 17 = NVMe, 11 = SATA
    uint32_t vendorId;
    uint32_t deviceId;
    uint32_t maxLuns;
    uint32_t flags;
    uint32_t reserved;
    char     miniportName[24];
};

struct MicaStorSrb {
    uint32_t diskNumber;             // 0 = NVMe, 1 = AHCI
    uint8_t  cdbOp;                  // 0x12 INQUIRY, 0x9E READ_CAP16, 0x88 READ16, 0x8A WRITE16, 0x35 SYNC
    uint8_t  cdbLen;
    uint8_t  srbStatus;              // 0x01 = SRB_STATUS_SUCCESS
    uint8_t  scsiStatus;             // 0x00 = GOOD
    uint32_t dataTransferLen;
    uint32_t flags;
    uint64_t lba;
    uint32_t sectorCount;
    uint32_t reserved0;
    void*    dataBuffer;
    uint8_t  cdb[16];
    uint64_t senseInfo;
};

struct MicaDdkPartitionSummary {
    uint32_t diskNumber;
    uint32_t partitionStyle;         // 0=MBR, 1=GPT, 2=RAW
    uint32_t partitionCount;
    uint32_t gptPrimaryCrcOk;
    uint32_t gptEntriesCrcOk;
    uint32_t backupGptValid;
    uint64_t part1StartLba;
    uint64_t part1SectorCount;
    uint64_t totalDiskSectors;
    uint32_t sectorSize;
    uint32_t part1FsType;            // 1=NTFS, 2=EXT4
    uint64_t reserved;
};

struct MicaDdkVolumeQuery {
    uint32_t volumeIndex;            // 1 = HarddiskVolume1, 2 = HarddiskVolume2
    uint32_t diskNumber;
    uint32_t fsType;
    uint32_t clusterSize;
    uint64_t startingLba;
    uint64_t sectorCount;
    uint64_t totalClusters;
    uint64_t freeClusters;
    char     label[16];
};

struct MicaStorPortAuditReply {
    uint32_t magic;                  // 0x53543539 ('ST59')
    uint32_t miniportRegistered;
    uint32_t disk0InquiryOk;
    uint32_t disk0CapOk;
    uint32_t disk0GptSigOk;          // 1 if SCSI READ16 LBA 1 returned "EFI PART"
    uint32_t disk1CapOk;
    uint64_t disk0Sectors;
    uint64_t disk1Sectors;
    uint32_t srbExecuted;
    uint32_t activeMiniportsAfter;
    uint64_t driverSelfBaseVa;
    uint64_t reserved;
};

struct MicaPartMgrAuditReply {
    uint32_t magic;                  // 0x53543539 ('ST59')
    uint32_t disk0Style;             // 1 = GPT
    uint32_t disk0PartCount;         // >= 1
    uint32_t disk0PrimaryCrcOk;
    uint32_t disk0EntriesCrcOk;
    uint32_t disk0BackupGptOk;
    uint64_t disk0Part1StartLba;     // 2048
    uint64_t disk0Part1Sectors;      // 128991
    uint32_t disk1Style;             // 2 = RAW (Ext4 superfloppy)
    uint32_t disk1Ext4MagicOk;       // 1 if 0xEF53 verified
    uint64_t driverSelfBaseVa;
    uint64_t reserved;
};

struct MicaMountMgrAuditReply {
    uint32_t magic;                  // 0x53543539 ('ST59')
    uint32_t vol1FsType;             // 1 = NTFS
    uint32_t vol2FsType;             // 2 = EXT4
    uint32_t vol1ClusterSize;        // 4096
    uint32_t dynamicMountRegOk;      // 1
    uint32_t dynamicMountQueryOk;    // 1
    uint64_t vol1Sectors;
    uint64_t vol2Sectors;
    uint64_t vol1FreeClusters;
    uint64_t driverSelfBaseVa;
    uint64_t reserved;
};

struct MicaNtfsDriverAuditReply {
    uint32_t magic;                  // 0x53543539 ('ST59')
    uint32_t vbrOemNtfsOk;           // 1 ("NTFS    ")
    uint32_t mft0FileSigOk;          // 1 ("FILE" + USA verified)
    uint32_t mft3VolumeSigOk;        // 1 ("FILE" + USA + $Volume 3.1 verified)
    uint32_t bytesPerCluster;        // 4096
    uint32_t ccBindOk;               // 1
    uint64_t partStartLba;           // 2048
    uint64_t mftStartLcn;            // 4
    uint32_t majorVer;               // 3
    uint32_t minorVer;               // 1
    uint64_t driverSelfBaseVa;
    char     volLabel[8];            // "MicaNT_" prefix
};

struct MicaStorWdkAuditReply {
    uint32_t magic;                  // 0x53543539 ('ST59')
    uint32_t wdkExportsVerified;     // 6 (6 new M59 Storage WDK exports -> 124 total!)
    uint32_t miniportRegUnregOk;     // 1
    uint32_t srbExecOk;              // 1
    uint32_t partTableOk;            // 1
    uint32_t volMountQueryOk;        // 1
    uint64_t disk0Sectors;
    uint64_t part1StartLba;
    uint32_t activeMiniportsAfter;
    uint32_t vol1ClusterSize;
    uint64_t totalStorWdkCalls;
    uint64_t reserved;
};

// Milestone 61: Audio/PortCls (hdaudio.sys) & USB xHCI/Hub (xhci.sys / usbhub.sys) + 130-Export WDK Audits (64 B each)
struct MicaHdAudioDriverAuditReply {
    uint32_t magic;                  // 0x48443631 ('HD61')
    uint32_t subdevRegOk;            // 1
    uint32_t subdevId;
    uint32_t pcmSubmitOk;            // 1
    uint32_t pcmBytesSubmitted;
    uint32_t sampleRate;
    uint64_t driverSelfBaseVa;
    uint64_t timestampTsc;
    uint32_t reserved[6];
};

struct MicaXhciDriverAuditReply {
    uint32_t magic;                  // 0x58483631 ('XH61')
    uint32_t hcRegOk;                // 1
    uint32_t hcId;
    uint32_t urbSubmitOk;            // 1
    uint32_t urbBytesReturned;
    uint16_t dev0VendorId;
    uint16_t dev0ProductId;
    uint16_t dev0BcdUsb;
    uint8_t  dev0DescType;           // 1 = DEVICE
    uint8_t  dev0MaxPkt0;
    uint64_t driverSelfBaseVa;
    uint64_t timestampTsc;
    uint32_t reserved[5];
};

struct MicaUsbHubAuditReply {
    uint32_t magic;                  // 0x55483631 ('UH61')
    uint32_t portsEnumerated;        // >= 2 (usb-kbd + usb-tablet)
    uint32_t hidDevicesFound;        // >= 2
    uint16_t dev0Vid;
    uint16_t dev0Pid;
    uint16_t dev1Vid;
    uint16_t dev1Pid;
    uint32_t dev0CfgBytes;
    uint32_t dev1CfgBytes;
    uint64_t driverSelfBaseVa;
    uint64_t timestampTsc;
    uint32_t reserved[5];
};

struct MicaAudioUsbWdkAuditReply {
    uint32_t magic;                  // 0x41553631 ('AU61')
    uint32_t wdkExportsVerified;     // 6 (Pc* x3 + Usb* x3 -> 130 total WDK exports!)
    uint32_t pcRegUnregOk;           // 1
    uint32_t pcSubmitOk;             // 1
    uint32_t usbRegUnregOk;          // 1
    uint32_t usbUrbOk;               // 1
    uint32_t pcBytesSubmitted;
    uint32_t usbUrbBytes;
    uint16_t usbDev0Vid;
    uint16_t usbDev0Pid;
    uint32_t reserved[7];
};

// Milestone 62: Dynamic etwdrv.sys & 136-Export WDK (ETW + PsNotify) Audit Replies
struct MicaEtwDrvAuditReply {
    uint32_t magic;                  // 0x45573632 ('EW62')
    uint32_t providerRegOk;          // 1
    uint32_t psNotifyRegOk;          // 1
    uint32_t imgNotifyRegOk;         // 1
    uint32_t procCreateCallbacks;
    uint32_t procExitCallbacks;
    uint32_t imageLoadCallbacks;
    uint32_t etwEventsEmitted;
    uint64_t providerHandle;
    uint64_t driverSelfBaseVa;
    uint64_t timestampTsc;
    uint32_t reserved[2];
};

struct MicaDbgEtwWdkAuditReply {
    uint32_t magic;                  // 0x44453632 ('DE62')
    uint32_t wdkExportsVerified;     // 6 (Etw* x3 + PsSet*/Remove* x3 -> 136 total WDK exports!)
    uint32_t etwRegUnregOk;          // 1
    uint32_t etwWriteOk;             // 1
    uint32_t psProcCbOk;             // 1
    uint32_t psImgCbOk;              // 1
    uint32_t activeProvidersAfter;
    uint32_t activePsCbsAfter;
    uint32_t activeImgCbsAfter;
    uint32_t reserved[7];
};

// Milestone 63: Dynamic Ring-0 ksecdd.sys, ci.sys & 142-Export WDK CNG/Ci Audit Replies (64 bytes each)
struct MicaKsecddAuditReply {
    uint32_t magic;                  // 0x4B533633 ('KS63')
    uint32_t sha256VectorOk;         // 1 if Ring-0 BCryptHash("abc") matched FIPS 180-4
    uint32_t aesGcmRoundTripOk;      // 1 if Ring-0 BCryptEncrypt+BCryptDecrypt matched plaintext
    uint32_t aesGcmTamperRejectOk;   // 1 if 1-bit flipped ciphertext returned STATUS_AUTH_TAG_MISMATCH
    uint32_t algCloseOk;             // 1 if all algorithm handles closed cleanly
    uint32_t sha256PrefixWord;       // First 4 bytes big-endian (0xBA7816BF)
    uint64_t timestampTsc;
    uint32_t reserved[8];
};

struct MicaCiAuditReply {
    uint32_t magic;                  // 0x43493633 ('CI63')
    uint32_t kernelImageVerified;    // 1 if \Windows\System32\ntoskrnl.exe + .sig verified
    uint32_t tamperRejected;         // 1 if 1-byte tampered buffer returned 0xC0000428
    uint32_t trustedRootMatched;     // 1
    uint32_t kernelFileSize;
    uint32_t sha256PrefixWord;       // First 4 bytes of ntoskrnl.exe SHA-256
    uint64_t timestampTsc;
    uint32_t reserved[8];
};

struct MicaCngCiWdkAuditReply {
    uint32_t magic;                  // 0x434E3633 ('CN63')
    uint32_t wdkExportsVerified;     // 6 (BCrypt* x5 + CiValidateImageHash x1 -> 142 total WDK exports!)
    uint32_t bcryptOpenCloseOk;      // 1
    uint32_t bcryptHashOk;           // 1
    uint32_t bcryptEncryptOk;        // 1
    uint32_t bcryptDecryptOk;        // 1
    uint32_t bcryptTamperRejectOk;   // 1
    uint32_t ciValidateOk;           // 1
    uint32_t activeAlgAfter;         // 0
    uint32_t activeKeyAfter;         // 0
    uint32_t reserved[6];
};

// Milestone 64: Ring-0 NPAGED_LOOKASIDE_LIST, MDL & 150-Export WDK Scaling Audit
struct MicaWdkLookasideList {
    uint32_t magic;                  // 0x4C415349 ('LASI')
    uint32_t entrySize;              // Fixed slab item byte size
    uint32_t tag;                    // 4-byte NT pool tag
    uint32_t depth;                  // Max cached free items (up to 4 inline)
    uint32_t cachedCount;            // Currently cached free entries
    uint32_t totalAllocates;         // Lifetime ExAllocateFromNPagedLookasideList count
    uint32_t allocateHits;           // Cache hits served from free list
    uint32_t totalFrees;             // Lifetime ExFreeToNPagedLookasideList count
    uint64_t freeSlots[4];           // Inline LIFO lookaside freelist
};

struct MicaWdkMdl {
    uint32_t magic;                  // 0x4D444C36 ('MDL6')
    uint32_t flags;                  // Bit 0 = pages locked, Bit 1 = kernel buffer
    uint64_t startVa;                // Page-aligned virtual base
    uint32_t byteOffset;             // Offset within first page
    uint32_t byteCount;              // Total buffer length in bytes
    uint32_t pageCount;              // Number of physical pages described (<= 8)
    uint32_t reserved0;
    uint64_t pfnArray[8];            // Verified physical page addresses (4 KiB aligned)
};

struct MicaScaleWdkAuditReply {
    uint32_t magic;                  // 0x53433634 ('SC64')
    uint32_t exportsTested;          // 8 (PsCreate/TerminateSystemThread + Lookaside*4 + IoAllocate/FreeMdl)
    uint32_t sysThreadOk;            // 1 if PsCreateSystemThread ran on physical AP core & signaled KEVENT
    uint32_t sysThreadApicId;        // Hardware APIC ID of AP core that executed Ring-0 system thread
    uint32_t sysThreadResult;        // Deterministic value computed by Ring-0 worker thread (0x64C0DE55)
    uint32_t lookasideOk;            // 1 if Init/Alloc/Free/CacheHit/Delete all verified with 0 leaks
    uint32_t lookasideHits;          // >= 2 cache hits from recycled lookaside slots
    uint32_t lookasideReusedAddr;    // 1 if exact recycled VA was returned on re-alloc
    uint32_t mdlOk;                  // 1 if IoAllocateMdl + PFN walk + IoFreeMdl succeeded
    uint32_t mdlPageCount;           // Pages mapped by MDL (e.g., 2 for 8 KiB)
    uint64_t mdlFirstPhys;           // Verified non-zero physical address of page 0
    uint32_t reserved[4];
};

#pragma pack(pop)

static_assert(sizeof(MicaLoadedModuleEntry) == 136, "MicaLoadedModuleEntry ABI mismatch");
static_assert(sizeof(MicaDeviceIoControlReq) == 80, "MicaDeviceIoControlReq ABI mismatch");
static_assert(sizeof(MicaCryptoHashReply) == 24, "MicaCryptoHashReply ABI mismatch");
static_assert(sizeof(MicaPrismXRenderReply) == 32, "MicaPrismXRenderReply ABI mismatch");
static_assert(sizeof(MicaExt4StatReply) == 64, "MicaExt4StatReply ABI mismatch");
static_assert(sizeof(MicaExt4ReadReply) == 400, "MicaExt4ReadReply ABI mismatch");
static_assert(sizeof(MicaExt4FileInfoReq) == 80, "MicaExt4FileInfoReq ABI mismatch");
static_assert(sizeof(MicaExt4ReadRangeReq) == 32, "MicaExt4ReadRangeReq ABI mismatch");
static_assert(sizeof(MicaExt4WriteFileReq) == 80, "MicaExt4WriteFileReq ABI mismatch");
static_assert(sizeof(MicaExt4ReadDirReq) == 80, "MicaExt4ReadDirReq ABI mismatch");
static_assert(sizeof(MicaExt4RenameReq) == 128, "MicaExt4RenameReq ABI mismatch");
static_assert(sizeof(MicaWdkAuditReply) == 36, "MicaWdkAuditReply ABI mismatch");
static_assert(sizeof(MicaSmpSchedAuditReply) == 64, "MicaSmpSchedAuditReply ABI mismatch");
static_assert(sizeof(MicaMmHmbAuditReply) == 64, "MicaMmHmbAuditReply ABI mismatch");
static_assert(sizeof(MicaObSyncAuditReply) == 64, "MicaObSyncAuditReply ABI mismatch");
static_assert(sizeof(MicaObScaleAuditReply) == 64, "MicaObScaleAuditReply ABI mismatch");
static_assert(sizeof(MicaObCallbackCtrlReply) == 32, "MicaObCallbackCtrlReply ABI mismatch");
static_assert(sizeof(MicaKEvent) == 16, "MicaKEvent ABI mismatch");
static_assert(sizeof(MicaKSemaphore) == 24, "MicaKSemaphore ABI mismatch");
static_assert(sizeof(MicaKMutex) == 24, "MicaKMutex ABI mismatch");
static_assert(sizeof(MicaEResource) == 48, "MicaEResource ABI mismatch");
static_assert(sizeof(MicaFastMutex) == 24, "MicaFastMutex ABI mismatch");
static_assert(sizeof(MicaExPushLock) == 8, "MicaExPushLock ABI mismatch");
static_assert(sizeof(MicaObPreOpInfo) == 32, "MicaObPreOpInfo ABI mismatch");
static_assert(sizeof(MicaObPostOpInfo) == 32, "MicaObPostOpInfo ABI mismatch");
static_assert(sizeof(MicaObCallbackRegistration) == 40, "MicaObCallbackRegistration ABI mismatch");
static_assert(sizeof(MicaDdkGroupAffinity) == 16, "MicaDdkGroupAffinity ABI mismatch");
static_assert(sizeof(MicaDdkProcessorNumber) == 4, "MicaDdkProcessorNumber ABI mismatch");
static_assert(sizeof(MicaMmSchedScaleAuditReply) == 64, "MicaMmSchedScaleAuditReply ABI mismatch");
static_assert(sizeof(MicaDdkIommuInfo) == 48, "MicaDdkIommuInfo ABI mismatch");
static_assert(sizeof(MicaDdkMsixInfo) == 32, "MicaDdkMsixInfo ABI mismatch");
static_assert(sizeof(MicaBootHalSecScaleAuditReply) == 72, "MicaBootHalSecScaleAuditReply ABI mismatch");
static_assert(sizeof(MicaFltCallbackData) == 32, "MicaFltCallbackData ABI mismatch");
static_assert(sizeof(MicaFltRegistration) == 64, "MicaFltRegistration ABI mismatch");
static_assert(sizeof(MicaIoPnpPoAuditReply) == 80, "MicaIoPnpPoAuditReply ABI mismatch");
static_assert(sizeof(MicaFltMgrAuditReq) == 8, "MicaFltMgrAuditReq ABI mismatch");
static_assert(sizeof(MicaFltMgrAuditReply) == 64, "MicaFltMgrAuditReply ABI mismatch");
static_assert(sizeof(MicaCmCallbackInfo) == 32, "MicaCmCallbackInfo ABI mismatch");
static_assert(sizeof(MicaCmCallbackCtrlReq) == 8, "MicaCmCallbackCtrlReq ABI mismatch");
static_assert(sizeof(MicaCmCallbackCtrlReply) == 32, "MicaCmCallbackCtrlReply ABI mismatch");
static_assert(sizeof(MicaCcFileSizes) == 24, "MicaCcFileSizes ABI mismatch");
static_assert(sizeof(MicaCcIoStatusBlock) == 16, "MicaCcIoStatusBlock ABI mismatch");
static_assert(sizeof(MicaCcAuditReply) == 64, "MicaCcAuditReply ABI mismatch");
static_assert(sizeof(MicaSeSubjectContext) == 32, "MicaSeSubjectContext ABI mismatch");
static_assert(sizeof(MicaSeLsaAuditReply) == 64, "MicaSeLsaAuditReply ABI mismatch");
static_assert(sizeof(MicaNdisProtocolChars) == 48, "MicaNdisProtocolChars ABI mismatch");
static_assert(sizeof(MicaNdisNetBuffer) == 32, "MicaNdisNetBuffer ABI mismatch");
static_assert(sizeof(MicaNdisOidRequest) == 32, "MicaNdisOidRequest ABI mismatch");
static_assert(sizeof(MicaTcpIpAuditReq) == 8, "MicaTcpIpAuditReq ABI mismatch");
static_assert(sizeof(MicaTcpIpAuditReply) == 64, "MicaTcpIpAuditReply ABI mismatch");
static_assert(sizeof(MicaNdisNetAuditReply) == 64, "MicaNdisNetAuditReply ABI mismatch");
static_assert(sizeof(MicaDxgAdapterDesc) == 48, "MicaDxgAdapterDesc ABI mismatch");
static_assert(sizeof(MicaDxgDisplayMode) == 32, "MicaDxgDisplayMode ABI mismatch");
static_assert(sizeof(MicaDxgSurfaceDesc) == 32, "MicaDxgSurfaceDesc ABI mismatch");
static_assert(sizeof(MicaWin32kDriverAuditReq) == 8, "MicaWin32kDriverAuditReq ABI mismatch");
static_assert(sizeof(MicaWin32kDriverAuditReply) == 64, "MicaWin32kDriverAuditReply ABI mismatch");
static_assert(sizeof(MicaDxgkAuditReply) == 64, "MicaDxgkAuditReply ABI mismatch");
static_assert(sizeof(MicaStorMiniportDesc) == 48, "MicaStorMiniportDesc ABI mismatch");
static_assert(sizeof(MicaStorSrb) == 64, "MicaStorSrb ABI mismatch");
static_assert(sizeof(MicaDdkPartitionSummary) == 64, "MicaDdkPartitionSummary ABI mismatch");
static_assert(sizeof(MicaDdkVolumeQuery) == 64, "MicaDdkVolumeQuery ABI mismatch");
static_assert(sizeof(MicaStorPortAuditReply) == 64, "MicaStorPortAuditReply ABI mismatch");
static_assert(sizeof(MicaPartMgrAuditReply) == 64, "MicaPartMgrAuditReply ABI mismatch");
static_assert(sizeof(MicaMountMgrAuditReply) == 64, "MicaMountMgrAuditReply ABI mismatch");
static_assert(sizeof(MicaNtfsDriverAuditReply) == 64, "MicaNtfsDriverAuditReply ABI mismatch");
static_assert(sizeof(MicaStorWdkAuditReply) == 64, "MicaStorWdkAuditReply ABI mismatch");
static_assert(sizeof(MicaHdAudioDriverAuditReply) == 64, "MicaHdAudioDriverAuditReply ABI mismatch");
static_assert(sizeof(MicaXhciDriverAuditReply) == 64, "MicaXhciDriverAuditReply ABI mismatch");
static_assert(sizeof(MicaUsbHubAuditReply) == 64, "MicaUsbHubAuditReply ABI mismatch");
static_assert(sizeof(MicaAudioUsbWdkAuditReply) == 64, "MicaAudioUsbWdkAuditReply ABI mismatch");
static_assert(sizeof(MicaEtwDrvAuditReply) == 64, "MicaEtwDrvAuditReply ABI mismatch");
static_assert(sizeof(MicaDbgEtwWdkAuditReply) == 64, "MicaDbgEtwWdkAuditReply ABI mismatch");
static_assert(sizeof(MicaKsecddAuditReply) == 64, "MicaKsecddAuditReply ABI mismatch");
static_assert(sizeof(MicaCiAuditReply) == 64, "MicaCiAuditReply ABI mismatch");
static_assert(sizeof(MicaCngCiWdkAuditReply) == 64, "MicaCngCiWdkAuditReply ABI mismatch");
// Milestone 65: Authentic Ring-0 WDK IoWorkItem, KeTimer & IoIs32bitProcess (158-Export WDK)
// Milestone 66: Authentic Ring-0 WDK UNICODE_STRING, KDPC, KSPIN_LOCK, & Ps/Io Current Process/Thread (166-Export WDK)
using MicaIoWorkItemRoutineFn = void (*)(MicaDeviceObject* deviceObject, void* context) noexcept;

struct MicaDdkUnicodeString {
    uint16_t  length;
    uint16_t  maximumLength;
    uint32_t  reserved;
    uint16_t* buffer;
};

struct MicaKDpc {
    uint32_t magic;             // 0x4B445043 ('KDPC')
    uint32_t targetCore;        // 0xFFFFFFFF = any AP
    uint64_t deferredRoutine;   // void(*)(void* ctx, void* arg1, void* arg2)
    uint64_t deferredContext;
    uint64_t systemArgument1;
    uint64_t systemArgument2;
    uint64_t reserved[3];
};

struct MicaIoWorkItem {
    uint32_t magic;             // 0x57524B49 ('WRKI')
    uint32_t state;             // 0=Idle, 1=Queued, 2=Running, 3=Completed
    uint64_t deviceObjectPtr;
    uint64_t routinePtr;
    uint64_t contextPtr;
    uint32_t queueType;         // 0=CriticalWorkQueue, 1=DelayedWorkQueue
    uint32_t executedApicId;
    uint64_t reserved[3];
};

struct MicaKTimer {
    uint32_t magic;             // 0x4B544D52 ('KTMR')
    uint32_t signaled;          // 0=NotSignaled, 1=Signaled
    uint32_t armed;             // 0=Disarmed, 1=Armed
    uint32_t periodMs;
    uint64_t dueTimeHpetTicks;  // Absolute HPET counter ticks when timer expires
    uint64_t dpcRoutinePtr;     // Optional KDPC callback fired on expiry
    uint64_t dpcContextPtr;
    uint64_t reserved[3];
};

static_assert(sizeof(MicaWdkLookasideList) == 64, "MicaWdkLookasideList ABI mismatch");
static_assert(sizeof(MicaWdkMdl) == 96, "MicaWdkMdl ABI mismatch");
static_assert(sizeof(MicaScaleWdkAuditReply) == 64, "MicaScaleWdkAuditReply ABI mismatch");
static_assert(sizeof(MicaIoWorkItem) == 64, "MicaIoWorkItem ABI mismatch");
static_assert(sizeof(MicaKTimer) == 64, "MicaKTimer ABI mismatch");
static_assert(sizeof(MicaDdkUnicodeString) == 16, "MicaDdkUnicodeString ABI mismatch");
static_assert(sizeof(MicaKDpc) == 64, "MicaKDpc ABI mismatch");
static_assert(sizeof(MicaTimeFields) == 16, "MicaTimeFields ABI mismatch");
static_assert(sizeof(MicaSystemModuleSnapshot) == 56 + 16 * 136, "MicaSystemModuleSnapshot ABI mismatch");

} // namespace micant::abi
