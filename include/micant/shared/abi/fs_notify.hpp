#pragma once
/**
 * @file fs_notify.hpp
 * @brief Clean-Room Windows NT x64 Real-Time Filesystem Metadata, Reparse-Point
 *        Symbolic Links, Hard Links, Live Directory Change Notifications
 *        (ReadDirectoryChangesW / NtNotifyChangeDirectoryFile), & 174-Export WDK
 *        ABI Contracts (Milestone 67).
 *
 * Shared cleanly across Ring-0 ntoskrnl.exe, ntdll.dll, kernel32.dll, micadiag.sys,
 * and MicaNT-Drivers (0-byte drift, -ffreestanding -Wall -Wextra -Wpedantic -Werror).
 */

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_FS67_MAGIC                  = 0x46533637u; // 'FS67'
inline constexpr uint32_t MICA_IOCTL_DIAG_FS67_WDK_AUDIT   = 0x002200D4u;

// Authentic Windows NT FILE_ACTION_* codes (FILE_NOTIFY_INFORMATION.Action)
inline constexpr uint32_t MICA_FILE_ACTION_ADDED            = 0x00000001u;
inline constexpr uint32_t MICA_FILE_ACTION_REMOVED          = 0x00000002u;
inline constexpr uint32_t MICA_FILE_ACTION_MODIFIED         = 0x00000003u;
inline constexpr uint32_t MICA_FILE_ACTION_RENAMED_OLD_NAME = 0x00000004u;
inline constexpr uint32_t MICA_FILE_ACTION_RENAMED_NEW_NAME = 0x00000005u;

// Authentic Windows NT FILE_NOTIFY_CHANGE_* filter masks
inline constexpr uint32_t MICA_FILE_NOTIFY_CHANGE_FILE_NAME  = 0x00000001u;
inline constexpr uint32_t MICA_FILE_NOTIFY_CHANGE_DIR_NAME   = 0x00000002u;
inline constexpr uint32_t MICA_FILE_NOTIFY_CHANGE_ATTRIBUTES = 0x00000004u;
inline constexpr uint32_t MICA_FILE_NOTIFY_CHANGE_SIZE       = 0x00000008u;
inline constexpr uint32_t MICA_FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010u;

// Authentic Windows NT FILE_ATTRIBUTE_* flags
inline constexpr uint32_t MICA_FILE_ATTR_READONLY      = 0x00000001u;
inline constexpr uint32_t MICA_FILE_ATTR_HIDDEN        = 0x00000002u;
inline constexpr uint32_t MICA_FILE_ATTR_SYSTEM        = 0x00000004u;
inline constexpr uint32_t MICA_FILE_ATTR_DIRECTORY     = 0x00000010u;
inline constexpr uint32_t MICA_FILE_ATTR_ARCHIVE       = 0x00000020u;
inline constexpr uint32_t MICA_FILE_ATTR_NORMAL        = 0x00000080u;
inline constexpr uint32_t MICA_FILE_ATTR_REPARSE_POINT = 0x00000400u;
inline constexpr uint32_t MICA_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;

// Authentic Windows NT Reparse Tags & FSCTL codes
inline constexpr uint32_t MICA_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003u;
inline constexpr uint32_t MICA_IO_REPARSE_TAG_SYMLINK     = 0xA000000Cu;
inline constexpr uint32_t MICA_FSCTL_GET_REPARSE_POINT    = 0x000900A8u;

// SSN 0xFA: NtFsMetaControl operation codes
inline constexpr uint32_t MICA_FS_OP_QUERY_BY_PATH    = 1u;
inline constexpr uint32_t MICA_FS_OP_QUERY_BY_HANDLE  = 2u;
inline constexpr uint32_t MICA_FS_OP_SET_ATTR_PATH    = 3u;
inline constexpr uint32_t MICA_FS_OP_SET_TIME_HANDLE  = 4u;
inline constexpr uint32_t MICA_FS_OP_SET_END_OF_FILE  = 5u;
inline constexpr uint32_t MICA_FS_OP_SET_DISPOSITION  = 6u;
inline constexpr uint32_t MICA_FS_OP_CREATE_SYMLINK   = 7u;
inline constexpr uint32_t MICA_FS_OP_CREATE_HARDLINK  = 8u;
inline constexpr uint32_t MICA_FS_OP_READ_SYMLINK     = 9u;
inline constexpr uint32_t MICA_FS_OP_SET_ATTR_HANDLE  = 10u;

// SSN 0xFA: Unified SMAP-Locked File Metadata / Link / Truncate / Disposition Request (328 B)
struct MicaFsMetaReq {
    uint32_t op;                // MICA_FS_OP_*
    uint32_t flags;             // e.g. symlink dir flag, deleteFile bool, openReparsePoint
    uint64_t handle;            // Kernel file handle for handle-based ops
    uint32_t attributes;        // FILE_ATTRIBUTE_*
    uint32_t nNumberOfLinks;    // Hard link count (>= 1)
    uint64_t fileSize;          // Exact byte size (or target EOF for SET_END_OF_FILE)
    uint64_t fileIndex;         // MFT record number or Ext4 inode number
    uint32_t reparseTag;        // 0 or MICA_IO_REPARSE_TAG_SYMLINK
    uint32_t volumeSerial;      // Volume serial (0x4D494341 NTFS, 0x45585434 Ext4)
    uint64_t creationTime;      // 100-ns FILETIME since 1601-01-01 UTC
    uint64_t lastAccessTime;    // 100-ns FILETIME
    uint64_t lastWriteTime;     // 100-ns FILETIME
    char     path[128];         // UTF-8/ASCII path (input for path ops, output canonical path for handle ops)
    char     targetPath[128];   // Target path for symlink/hardlink ops
};

// SSN 0xF9: NtNotifyChangeDirectoryFile Request/Reply (192 B)
struct MicaDirNotifyReq {
    uint64_t dirHandle;         // Directory handle opened via CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)
    uint32_t watchSubtree;      // 1 = recursive subtree watch, 0 = direct children only
    uint32_t notifyFilter;      // MICA_FILE_NOTIFY_CHANGE_* bitmask
    uint64_t timeoutMs;         // Max wait ms (0xFFFFFFFF = infinite / bounded kernel poll)
    uint32_t afterSeq;          // In: last seen sequence (0 = current tail on first call); Out: event seq
    uint32_t outAction;         // MICA_FILE_ACTION_*
    uint32_t outNameLenChars;   // Relative filename length in characters
    uint32_t outHasMore;        // 1 if additional queued events remain (e.g., RENAMED_NEW_NAME)
    char     outFileName[128];  // Relative path from watched directory (ASCII -> UTF-16LE in ReadDirectoryChangesW)
    uint32_t reserved[6];
};

// SSN 0xFB: NtQueryFs67Telemetry Snapshot (96 B)
struct MicaFs67Telemetry {
    uint32_t magic;                // MICA_FS67_MAGIC ('FS67')
    uint32_t dirWatchesServiced;   // ReadDirectoryChangesW / NtNotifyChangeDirectoryFile calls completed
    uint32_t dirEventsPublished;   // Total live kernel FS events published (ADDED/MODIFIED/RENAMED/REMOVED)
    uint32_t symlinksCreated;      // Total reparse-point symlinks created
    uint32_t symlinksResolved;     // Total transparent symlink resolutions
    uint32_t hardLinksCreated;     // Total hard links created
    uint32_t metaQueriesServiced;  // Total path/handle metadata queries serviced
    uint32_t setEndOfFileOps;      // Total SetEndOfFile truncations/extensions
    uint32_t deleteOnCloseOps;     // Total FileDispositionInfo delete-on-close completions
    uint32_t dosSymLinksActive;    // Active Ring-0 IoCreateSymbolicLink entries (0 at idle!)
    uint32_t zwFileOpsServiced;    // Total Ring-0 ZwCreateFile/ZwReadFile/ZwWriteFile/ZwClose ops
    uint32_t wdkExportCount;       // 174
    uint32_t reserved[12];
};

// IOCTL 0x002200D4: Milestone 67 174-Export WDK Audit Reply (micadiag.sys, 170 IAT imports) (64 B)
struct MicaFs67WdkAuditReply {
    uint32_t magic;                // MICA_FS67_MAGIC ('FS67')
    uint32_t exportsTested;        // 8 (IoCreate/DeleteSymLink, ZwCreate/Read/Write/Close, KeQuerySystemTime, RtlTimeToTimeFields)
    uint32_t dosSymLinkOk;         // 1
    uint32_t zwFileRoundtripOk;    // 1
    uint32_t zwBytesVerified;      // Bytes written & verified bit-exact via ZwReadFile on NTFS 3.1
    uint32_t sysTimeNonZero;       // 1
    uint16_t timeFieldsYear;       // Authentic Gregorian year from RtlTimeToTimeFields
    uint16_t timeFieldsMonth;      // 1..12
    uint16_t timeFieldsDay;        // 1..31
    uint16_t timeFieldsWeekday;    // 0..6 (0=Sunday)
    uint32_t timeFieldsOk;         // 1 (verified both live time & exact known reference epoch 2026-12-19!)
    uint32_t wdkTotalExports;      // 174
    uint32_t reserved[6];
};

static_assert(sizeof(MicaFsMetaReq) == 328, "MicaFsMetaReq ABI mismatch");
static_assert(sizeof(MicaDirNotifyReq) == 192, "MicaDirNotifyReq ABI mismatch");
static_assert(sizeof(MicaFs67Telemetry) == 96, "MicaFs67Telemetry ABI mismatch");
static_assert(sizeof(MicaFs67WdkAuditReply) == 64, "MicaFs67WdkAuditReply ABI mismatch");

} // namespace micant::abi
