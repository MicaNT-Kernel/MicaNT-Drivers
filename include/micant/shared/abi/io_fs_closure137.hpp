// ============================================================================
// MicaNT: Milestone 137 — Pillar 7: I/O Manager, Storage Stack, Cache Manager
//         & Filesystems 100% Parity Closure (Windows 11 BypassIO Direct Storage
//         Fast-Path + FltMgr Minifilter Veto, Asynchronous Cancel-Safe IRP
//         Queues [IoCsq* / IoSetCancelRoutine] + 3-Layer IRP Stack Unwinding,
//         NTFS 3.1 Alternate Data Streams [file:stream], Reparse Points
//         [IO_REPARSE_TAG_SYMLINK], Sparse Files [FSCTL_SET_SPARSE /
//         FSCTL_QUERY_ALLOCATED_RANGES], Live USN Change Journal, Byte-Range
//         File Locking [STATUS_LOCK_NOT_GRANTED] & 728-Export Unique WDK!)
// (include/micant/shared/abi/io_fs_closure137.hpp)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// Shared across ntoskrnl.exe, micadiag.sys, ntdll.dll, kernel32.dll,
// and Win32 native tests.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M137_IOFS_MAGIC            = 0x494F3337u; // 'IO37'
inline constexpr uint32_t MICA_IOCTL_DIAG_M137_IOFS_AUDIT = 0x002201ECu;

// Authentic Windows NT FSCTL & Reparse / Status Constants
inline constexpr uint32_t MICA_FSCTL_MANAGE_BYPASS_IO       = 0x00090440u;
inline constexpr uint32_t MICA_IO137_REPARSE_TAG_SYMLINK    = 0xA000000Cu;
inline constexpr uint32_t MICA_IO137_STATUS_CANCELLED       = 0xC0000120u;
inline constexpr uint32_t MICA_IO137_STATUS_LOCK_NOT_GRANT  = 0xC0000055u;
inline constexpr uint32_t MICA_IO137_STATUS_NOT_SUPPORTED   = 0xC00000BBu;

// SSN 0x182 (NtIoFsClosureControl137) Operation Codes
inline constexpr uint32_t MICA_IO137_OP_TEST_BYPASSIO       = 1u; // BypassIO Fast-Path (FltMgr->NTFS->PartMgr->NVMe) + Legacy Minifilter Veto!
inline constexpr uint32_t MICA_IO137_OP_TEST_CSQ_UNWIND     = 2u; // Cancel-Safe IRP Queue (IoCsq* + Cancel) + 3-Layer IRP Stack Unwinding!
inline constexpr uint32_t MICA_IO137_OP_TEST_NTFS_ADS_REP   = 3u; // NTFS 3.1 Alternate Data Streams (file:stream) + Reparse Symlink (0xA000000C)!
inline constexpr uint32_t MICA_IO137_OP_TEST_SPARSE_USN     = 4u; // NTFS Sparse Files (1MiB/8KiB Alloc Ranges) + Live USN Change Journal!
inline constexpr uint32_t MICA_IO137_OP_TEST_BYTERANGE_LOCK = 5u; // Byte-Range File Locking (Shared vs Exclusive STATUS_LOCK_NOT_GRANTED)!

#pragma pack(push, 1)

struct MicaIoFs137OpReq {
    uint32_t op;            // MICA_IO137_OP_*
    uint32_t param1;
    uint32_t param2;
    uint32_t status;        // NTSTATUS
    uint64_t outVal64;
    uint64_t outAux64;
    uint64_t outExtra64;
};
static_assert(sizeof(MicaIoFs137OpReq) == 40, "MicaIoFs137OpReq must be 40 bytes");

struct MicaIoFs137Telemetry {
    uint32_t magic;                     // 4: MICA_M137_IOFS_MAGIC ('IO37')

    // 1. Windows 11 BypassIO Direct Storage Fast-Path & FltMgr Veto (28 bytes -> 32)
    uint32_t bypassIoLayersReady;       // 8  (0x0000000F = FltMgr|NTFS|PartMgr|NVMe!)
    uint32_t bypassIoEnableCount;       // 12
    uint32_t bypassIoFastReadsTotal;    // 16
    uint32_t bypassIoVetoCount;         // 20 (Legacy minifilter veto -> STATUS_NOT_SUPPORTED!)
    uint32_t bypassIoActiveStreams;     // 24 (0 after disable!)
    uint32_t bypassIoProofPassed;       // 28
    uint32_t fsNotifyReportsTotal;      // 32

    // 2. Cancel-Safe IRP Queues (IoCsq*) & 3-Layer IRP Stack Unwinding (28 bytes -> 60)
    uint32_t csqQueuesInitialized;      // 36
    uint32_t csqIrpsInsertedTotal;      // 40
    uint32_t csqIrpsDequeuedTotal;      // 44
    uint32_t csqIrpsCancelledTotal;     // 48 (STATUS_CANCELLED!)
    uint32_t csqIrpsPendingNow;         // 52 (0 after drain -> zero leak!)
    uint32_t irp3LayerUnwindTrace;      // 56 (0x02010012 = Down 2->1->0, Unwind 0->1->2!)
    uint32_t csqUnwindProofPassed;      // 60

    // 3. NTFS 3.1 Alternate Data Streams & Reparse Points (24 bytes -> 84)
    uint32_t ntfsAdsActiveStreams;      // 64 (0 after cleanup!)
    uint32_t ntfsAdsRoundtripsTotal;    // 68
    uint32_t ntfsReparseActiveCount;    // 72 (0 after delete!)
    uint32_t ntfsReparseResolvesTotal;  // 76
    uint32_t ntfsLastReparseTag;        // 80 (0xA000000C = IO_REPARSE_TAG_SYMLINK!)
    uint32_t ntfsAdsReparseProofPassed; // 84

    // 4. NTFS Sparse Files & Live USN Change Journal (40 bytes -> 124)
    uint32_t sparseLogicalBytes;        // 88  (1,048,576 = 1 MiB)
    uint32_t sparseAllocatedBytes;      // 92  (8,192 = 2x 4 KiB extents!)
    uint32_t sparseRangeCount;          // 96  (2)
    uint32_t usnRecordsEmittedTotal;    // 100
    uint64_t usnJournalId;              // 108
    uint64_t usnNextOffset;             // 116
    uint32_t sparseUsnProofPassed;      // 120
    uint32_t fileExclLocksActive;       // 124 (0 after release!)

    // 5. Real Byte-Range File Locking [FsRtlCheckLockForReadAccess] (20 bytes -> 144)
    uint32_t byteLocksActive;           // 128 (0 after unlock -> zero leak!)
    uint32_t byteLocksGrantedTotal;     // 132
    uint32_t byteLocksDeniedTotal;      // 136 (STATUS_LOCK_NOT_GRANTED!)
    uint32_t byteLockReadChecksTotal;   // 140
    uint32_t byteLockProofPassed;       // 144

    // 6. WDK 728 & AP Concurrency Telemetry (8 bytes -> 152)
    uint32_t wdk728Calls;               // 148
    uint32_t apIoFs137Calls;            // 152
    uint32_t reservedTail[42];          // 320
};
static_assert(sizeof(MicaIoFs137Telemetry) == 320, "MicaIoFs137Telemetry must be 320 bytes");

struct MicaM137WdkAuditReply {
    uint32_t magic;                     // 4: MICA_M137_IOFS_MAGIC ('IO37')
    uint32_t statusCode;                // 8: 0 = all 8 WDK exports verified
    uint32_t cancelRoutineOk;           // 12: IoSetCancelRoutine
    uint32_t fileExclOk;                // 16: FsRtlAcquireFileExclusive + FsRtlReleaseFile
    uint32_t byteRangeLockOk;           // 20: FsRtlCheckLockForReadAccess
    uint32_t notifyReportOk;            // 24: FsRtlNotifyFullReportChange
    uint32_t csqOpsOk;                  // 28: IoCsqInitializeEx + IoCsqInsertIrpEx + IoCsqRemoveNextIrp
    uint32_t observedBypassLayers;      // 32 (0xF)
    uint32_t observedUsnRecords;        // 36
    uint32_t observedSparseAllocBytes;  // 40 (8192)
    uint32_t wdkCallCount;              // 44 (>= 8)
    uint32_t wdkExportCount;            // 48 (728)
    uint32_t reserved[4];               // 64
};
static_assert(sizeof(MicaM137WdkAuditReply) == 64, "MicaM137WdkAuditReply must be 64 bytes");

#pragma pack(pop)

} // namespace micant::abi
