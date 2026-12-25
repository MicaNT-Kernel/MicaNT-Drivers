// ============================================================================
// MicaNT: Milestone 128 — Deep UEFI Boot, Runtime Services, MAT W^X,
//         4-Core IA32_PAT Write-Combining & Firmware Table ABI
// (include/micant/shared/abi/uefi_hardening128.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across BOOTX64.EFI, ntoskrnl.exe, micadiag.sys, ntdll.dll,
// kernel32.dll, and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M128_UEFI_MAGIC            = 0x55453132u;           // 'UE12'
inline constexpr uint64_t MICA_UEFI_HANDOVER128_MAGIC     = 0x5545464931323830ULL; // "UEFI1280"
inline constexpr uint32_t MICA_IOCTL_DIAG_M128_UEFI_WDK_AUDIT = 0x002201C8u;

// Authentic Win32 GetSystemFirmwareTable / EnumSystemFirmwareTables Provider Signatures
inline constexpr uint32_t MICA_FW_TABLE_SIG_ACPI          = 0x41435049u; // 'ACPI'
inline constexpr uint32_t MICA_FW_TABLE_SIG_FIRM          = 0x4649524Du; // 'FIRM'
inline constexpr uint32_t MICA_FW_TABLE_SIG_RSMB          = 0x52534D42u; // 'RSMB'

// UEFI Memory Attribute bits (UEFI 2.10 Spec Section 7.2 / EFI_MEMORY_ATTRIBUTES_TABLE)
inline constexpr uint64_t MICA_EFI_MEMORY_UC              = 0x0000000000000001ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_WC              = 0x0000000000000002ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_WT              = 0x0000000000000004ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_WB              = 0x0000000000000008ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_RP              = 0x0000000000002000ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_XP              = 0x0000000000004000ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_RO              = 0x0000000000020000ULL;
inline constexpr uint64_t MICA_EFI_MEMORY_RUNTIME         = 0x8000000000000000ULL;

// UEFI Variable Attribute bits (UEFI 2.10 Spec Section 8.2)
inline constexpr uint32_t MICA_EFI_VAR_NON_VOLATILE       = 0x00000001u;
inline constexpr uint32_t MICA_EFI_VAR_BOOTSERVICE_ACCESS = 0x00000002u;
inline constexpr uint32_t MICA_EFI_VAR_RUNTIME_ACCESS     = 0x00000004u;

// Kernel BCD Policy Enforcement Flags (parsed from \EFI\MicaNT\BCD.ini LoadOptions)
inline constexpr uint32_t MICA_BCD_POL_KASLR              = 1u << 0;
inline constexpr uint32_t MICA_BCD_POL_HIGHHALF           = 1u << 1;
inline constexpr uint32_t MICA_BCD_POL_SIGNEDBOOT         = 1u << 2;
inline constexpr uint32_t MICA_BCD_POL_KPP                = 1u << 3;
inline constexpr uint32_t MICA_BCD_POL_NX_ALWAYSON        = 1u << 4;
inline constexpr uint32_t MICA_BCD_POL_SAFEBOOT           = 1u << 5;
inline constexpr uint32_t MICA_BCD_POL_DEBUG              = 1u << 6;
inline constexpr uint32_t MICA_BCD_POL_COM1               = 1u << 7;

// SSN 0x171 (NtFirmwareEnvAndTableOp128) Operation Codes
inline constexpr uint32_t MICA_FW_OP_ENUM_TABLES          = 1u;
inline constexpr uint32_t MICA_FW_OP_GET_TABLE            = 2u;
inline constexpr uint32_t MICA_FW_OP_GET_ENV_VAR          = 3u;
inline constexpr uint32_t MICA_FW_OP_SET_ENV_VAR          = 4u;
inline constexpr uint32_t MICA_FW_OP_QUERY_VAR_INFO       = 5u;

// Expected 4-Core IA32_PAT MSR (0x277): PAT0=WB(6) PAT1=WT(4) PAT2=UC-(7) PAT3=UC(0) PAT4=WC(1) PAT5=WP(5) PAT6=UC-(7) PAT7=UC(0)
inline constexpr uint64_t MICA_EXPECTED_IA32_PAT_MSR      = 0x0007050100070406ULL;

inline constexpr uint32_t MICA_UEFI128_MAX_MAT_DESCS      = 48u;
inline constexpr uint32_t MICA_UEFI128_MAX_SMBIOS_RAW     = 8192u;

#pragma pack(push, 1)

struct MicaUefiMemAttrDesc {
    uint64_t physStart;
    uint64_t numPages;
    uint64_t attribute;
    uint32_t memType;
    uint32_t reserved;
};
static_assert(sizeof(MicaUefiMemAttrDesc) == 32, "MicaUefiMemAttrDesc must be 32 bytes");

struct MicaUefiHandover128 {
    uint64_t magic;
    uint32_t version;
    uint32_t uefiSpecRevision;
    uint32_t firmwareRevision;
    uint32_t gopWidth;
    uint32_t gopHeight;
    uint32_t reserved0;
    uint64_t gopPhysBase;
    uint64_t gopSizeBytes;
    char     firmwareVendor[32];

    // EFI_MEMORY_ATTRIBUTES_TABLE (or fallback EFI_MEMORY_RUNTIME descriptors)
    uint32_t memAttrTableFound;
    uint32_t memAttrVersion;
    uint32_t memAttrCount;
    uint32_t rtMemMapCount;
    MicaUefiMemAttrDesc memAttrDescs[MICA_UEFI128_MAX_MAT_DESCS];

    // Secure Boot Database & Boot Manager Variables (pre-ExitBootServices snapshot)
    uint32_t secureBoot;
    uint32_t setupMode;
    uint32_t vendorKeys;
    uint32_t auditMode;
    uint32_t deployedMode;
    uint32_t bootCurrent;
    uint32_t bootOrderCount;
    uint32_t reservedSec0;
    uint32_t pkSize;
    uint32_t kekSize;
    uint32_t dbSize;
    uint32_t dbxSize;

    // Raw SMBIOS 3.0 / 2.x Structure Table Capture
    uint64_t smbiosEntryPhys;
    uint64_t smbiosTablePhys;
    uint8_t  smbiosMajor;
    uint8_t  smbiosMinor;
    uint8_t  smbiosIs30;
    uint8_t  smbiosPad0;
    uint32_t smbiosRawLen;
    uint8_t  smbiosRaw[MICA_UEFI128_MAX_SMBIOS_RAW];
};

struct MicaUefi128Telemetry {
    uint32_t magic;                 // MICA_M128_UEFI_MAGIC ('UE12')
    uint32_t handoverValid;
    uint32_t uefiSpecRevision;
    uint32_t firmwareRevision;
    char     firmwareVendor[32];

    // Live Post-Boot UEFI Runtime Services via PML4[502] (0xFFFFFB00'...)
    uint64_t rtServicesVa;
    uint32_t rtGetTimeOk;
    uint32_t rtGetVarOk;
    uint32_t rtEnumVarsOk;
    uint32_t rtSetVarRoundtripOk;
    uint32_t rtQueryVarInfoOk;
    uint32_t rtResetWired;
    uint32_t rtEnumeratedVarCount;
    uint32_t rtSetVarStatusLo;
    uint32_t rtQueryVarStatusLo;
    uint16_t rtYear;
    uint8_t  rtMonth;
    uint8_t  rtDay;
    uint8_t  rtHour;
    uint8_t  rtMinute;
    uint8_t  rtSecond;
    uint8_t  rtPad0;
    uint64_t rtMaxVarStorage;
    uint64_t rtRemVarStorage;
    uint64_t rtMaxVarSize;

    // PML4[502] EFI_MEMORY_ATTRIBUTES_TABLE W^X Enforcement
    uint32_t matTableFound;
    uint32_t matDescriptorCount;
    uint32_t matWxEnforced;
    uint32_t matRoPages;
    uint32_t matXpPages;
    uint32_t matRxCodePages;
    uint32_t matRwDataPages;
    uint32_t matStaticPtsUsed;

    // 4-Core Hardware IA32_PAT (MSR 0x277) + GOP Framebuffer WC + MmMapIoSpaceEx WC
    uint32_t patSupported;
    uint32_t patCoresMask;
    uint64_t patExpectedMsr;
    uint64_t patActualMsr;
    uint32_t gopWcActive;
    uint32_t gopWcPages;
    uint64_t gopPhysBase;
    uint64_t gopPteSample;
    uint32_t mmioExWcTested;
    uint32_t mmioExWcPad;
    uint64_t mmioExWcPteSample;

    // SMBIOS 3.0 / 2.x Parsed Telemetry & ACPI Raw Firmware Tables
    uint32_t smbiosValid;
    uint32_t smbiosIs30;
    uint32_t smbiosMajor;
    uint32_t smbiosMinor;
    uint32_t smbiosRawLen;
    uint32_t smbiosStructCount;
    uint32_t smbiosDimmCount;
    uint32_t smbiosTotalRamMb;
    char     smbiosBiosVendor[32];
    char     smbiosBiosVersion[32];
    char     smbiosSysManufacturer[32];
    char     smbiosSysProduct[32];
    char     smbiosCpuVersion[48];
    uint32_t acpiTableCount;
    uint32_t acpiFirmwareTableOps;

    // Secure Boot DB & BCD Policy Enforcement
    uint32_t secureBoot;
    uint32_t setupMode;
    uint32_t vendorKeys;
    uint32_t bootCurrent;
    uint32_t bootOrderCount;
    uint32_t pkSize;
    uint32_t kekSize;
    uint32_t dbSize;
    uint32_t dbxSize;
    uint32_t bcdPolicyFlags;
    uint32_t bcdSafeMode;
    uint32_t bcdKernelDebug;
    uint32_t bcdSignedBoot;
    uint32_t bcdKaslr;

    // WDK 656 + Win32 Firmware API + AP Concurrency Telemetry
    uint32_t wdk656Calls;
    uint32_t fwApiCalls;
    uint32_t apFwCalls;
    uint32_t reservedTail;
    uint32_t reservedTail2;
};
static_assert(sizeof(MicaUefi128Telemetry) == 512, "MicaUefi128Telemetry must be 512 bytes");

struct MicaFirmwareOpReq {
    uint32_t op;            // MICA_FW_OP_*
    uint32_t providerSig;   // 'RSMB', 'ACPI', 'FIRM'
    uint32_t tableId;       // e.g. 'FACP', 'APIC', 'DSDT', 0 for 'RSMB'
    uint32_t flags;
    uint32_t attributes;    // UEFI variable attributes (0x6 volatile / 0x7 NV)
    uint32_t status;        // NTSTATUS
    uint32_t efiStatusLo;   // Low 32 bits of raw EFI_STATUS
    uint32_t outBytes;      // Required or written bytes
    uint32_t nameLen;       // UTF-16 char count (excluding NUL)
    uint32_t guidData1;
    uint16_t guidData2;
    uint16_t guidData3;
    uint8_t  guidData4[8];
    uint16_t nameW[64];
    uint64_t bufVa;         // Userland buffer VA (SMAP-copied by Ring-0!)
    uint32_t bufLen;        // Userland buffer capacity in bytes
    uint32_t reserved0;
};
static_assert(sizeof(MicaFirmwareOpReq) == 196, "MicaFirmwareOpReq must be 196 bytes");

struct MicaM128WdkAuditReply {
    uint32_t magic;            // MICA_M128_UEFI_MAGIC ('UE12')
    uint32_t statusCode;       // 0 = all 8 WDK exports + MmMapIoSpaceEx WC verified
    uint32_t exFwVarOk;        // ExGetFirmwareEnvironmentVariable + ExSetFirmwareEnvironmentVariable
    uint32_t halEnvVarOk;      // HalGetEnvironmentVariable + HalSetEnvironmentVariable
    uint32_t halRtcOk;         // HalQueryRealTimeClock
    uint32_t halReturnWiredOk; // HalReturnToFirmware (dry-run audit mode)
    uint32_t cacheFlushOk;     // KeFlushWriteBuffer + KeInvalidateAllCaches
    uint32_t mmioExWcOk;       // MmMapIoSpaceEx(PAGE_WRITECOMBINE) real PAT4 PTE + MmUnmapIoSpace
    uint64_t mmioExWcPte;      // Live hardware PTE proving PTE_PAT_4KB (bit 7) set & PCD/PWT clear
    uint16_t rtcYear;
    uint8_t  rtcMonth;
    uint8_t  rtcDay;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;   // 656
    uint32_t reserved[3];
};
static_assert(sizeof(MicaM128WdkAuditReply) == 64, "MicaM128WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
