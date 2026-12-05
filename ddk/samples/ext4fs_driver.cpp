/**
 * @file ext4fs_driver.cpp
 * @brief Sovereign Dynamically-Loaded Ring-0 Full-Featured Writable Ext4 Kernel Driver
 *        (C:\Windows\System32\drivers\ext4fs.sys).
 *
 * Loaded AT RUNTIME from Ring 3 via `sc.exe load` -> NtLoadDriver (SSN 0x7A)
 * into canonical high-half PML4[501] (0xFFFFFA80'...), bound to live ntoskrnl.exe
 * exports via PE32+ IAT (`DbgPrint`, `IoCreateDevice`, `IoCompleteRequest`,
 * `IoReadDiskSectors`, `IoWriteDiskSectors`, `IoGetDiskGeometry`), and executed
 * while hardware CR4.SMEP & CR4.SMAP are LOCKED (RFLAGS.AC = 0).
 *
 * Mounts Disk 1 (ICH9 AHCI SATA Bus-Master DMA) directly from Ring 0 as `\Device\Ext4Vol`
 * (routed by ntoskrnl.exe VFS from `\DosDevices\E:` / `E:\`):
 *  - Parses genuine Ext4 Superblock (magic 0xEF53 @ offset 1024)
 *  - Verifies AND re-seals Linux Castagnoli CRC32C (`0x82F63B78`) superblock checksum
 *  - Reads & updates BGDT, Block/Inode Bitmaps, 256-byte Inode Table, & Nested Directories
 *  - Supports full multi-level path traversal, `mkdir` (`.`, `..`, parent link count, used_dirs),
 *    file creation/writes, AND `delete` (directory unlink + extent block & inode bitmap reclaim!)
 *  - Traverses & allocates Ext4 Extent Trees (`0xF30A`, depth-0 inline & depth-1 leaf)
 *  - Serves STAT, LIST, READ, plus full Win32 VFS OPEN_STAT, READ_RANGE, WRITE_FILE, READDIR_AT,
 *    MKDIR, and DELETE IOCTLs
 *  - Supports clean runtime unload (`NtUnloadDriver`, SSN 0x7C) with full PFN reclaim!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllimport) int32_t DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void    IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) int32_t IoReadDiskSectors(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept;
__declspec(dllimport) int32_t IoWriteDiskSectors(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, const void* src) noexcept;
__declspec(dllimport) int32_t IoGetDiskGeometry(uint32_t diskId, uint64_t* outTotalSectors, uint32_t* outSectorSize) noexcept;

} // extern "C"

namespace {

constexpr uint32_t EXT4_DISK_ID = 1u; // Secondary ICH9 AHCI SATA Disk
constexpr uint16_t EXT4_MAGIC = 0xEF53u;
constexpr uint16_t EXT4_EXTENT_MAGIC = 0xF30Au;
constexpr uint32_t EXT4_EXTENTS_FL = 0x00080000u;

#pragma pack(push, 1)
struct Ext4ExtentHeader {
    uint16_t eh_magic;
    uint16_t eh_entries;
    uint16_t eh_max;
    uint16_t eh_depth;
    uint32_t eh_generation;
};

struct Ext4Extent {
    uint32_t ee_block;
    uint16_t ee_len;
    uint16_t ee_start_hi;
    uint32_t ee_start_lo;
};

struct Ext4ExtentIdx {
    uint32_t ei_block;
    uint32_t ei_leaf_lo;
    uint16_t ei_leaf_hi;
    uint16_t ei_unused;
};

struct Ext4DirEntry2 {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;
};
#pragma pack(pop)

struct MountedExt4State {
    bool     mounted{false};
    uint32_t diskId{EXT4_DISK_ID};
    uint64_t diskSectors{0};
    uint32_t sectorSize{512};
    uint32_t blockSize{4096};
    uint32_t blocksCount{0};
    uint32_t inodesCount{0};
    uint32_t freeBlocksCount{0};
    uint32_t freeInodesCount{0};
    uint16_t usedDirsCount{1};
    uint32_t inodesPerGroup{0};
    uint32_t inodeSize{256};
    uint32_t roCompatFeatures{0};
    bool     crc32cValid{false};
    uint32_t bg0BlockBitmapBlk{0};
    uint32_t bg0InodeBitmapBlk{0};
    uint32_t bg0InodeTableBlk{0};
    uint32_t rootDirEntryCount{0};
    char     volumeName[24]{};
};

MountedExt4State s_vol{};
alignas(16) uint8_t s_blkBuf[4096];
alignas(16) uint8_t s_dirBuf[4096];
alignas(16) uint8_t s_extLeafBuf[4096];
alignas(16) uint8_t s_bmpBuf[4096];
alignas(16) uint8_t s_inodeBuf[256];

uint16_t rd16(const uint8_t* p, size_t off) noexcept {
    return static_cast<uint16_t>(p[off]) | (static_cast<uint16_t>(p[off + 1]) << 8);
}

uint32_t rd32(const uint8_t* p, size_t off) noexcept {
    return static_cast<uint32_t>(p[off]) |
           (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) |
           (static_cast<uint32_t>(p[off + 3]) << 24);
}

void wr16(uint8_t* p, size_t off, uint16_t v) noexcept {
    p[off]     = static_cast<uint8_t>(v & 0xFFu);
    p[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32(uint8_t* p, size_t off, uint32_t v) noexcept {
    p[off]     = static_cast<uint8_t>(v & 0xFFu);
    p[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

uint32_t computeCrc32cRaw(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
        }
    }
    return crc;
}

uint32_t crc32IeeeUpdate(uint32_t crc, const uint8_t* data, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc;
}

bool readBlock(uint64_t blkNum, void* dst) noexcept {
    uint32_t secsPerBlk = s_vol.blockSize / 512u;
    if (secsPerBlk == 0 || secsPerBlk > 8u) return false;
    return IoReadDiskSectors(s_vol.diskId, blkNum * secsPerBlk, secsPerBlk, dst) == 0;
}

bool writeBlock(uint64_t blkNum, const void* src) noexcept {
    uint32_t secsPerBlk = s_vol.blockSize / 512u;
    if (secsPerBlk == 0 || secsPerBlk > 8u) return false;
    return IoWriteDiskSectors(s_vol.diskId, blkNum * secsPerBlk, secsPerBlk, src) == 0;
}

bool readInode(uint32_t ino, uint8_t outInode[256]) noexcept {
    if (ino == 0 || ino > s_vol.inodesCount || s_vol.inodesPerGroup == 0) return false;
    uint32_t idxInGrp = (ino - 1u) % s_vol.inodesPerGroup;
    uint64_t byteOff  = static_cast<uint64_t>(idxInGrp) * s_vol.inodeSize;
    uint64_t blkOff   = byteOff / s_vol.blockSize;
    uint32_t inBlkOff = static_cast<uint32_t>(byteOff % s_vol.blockSize);
    if (!readBlock(s_vol.bg0InodeTableBlk + blkOff, s_blkBuf)) return false;
    uint32_t copyLen = (s_vol.inodeSize < 256u) ? s_vol.inodeSize : 256u;
    if (inBlkOff + copyLen > s_vol.blockSize) return false;
    memset(outInode, 0, 256);
    memcpy(outInode, s_blkBuf + inBlkOff, copyLen);
    return true;
}

bool writeInode(uint32_t ino, const uint8_t inInode[256]) noexcept {
    if (ino == 0 || ino > s_vol.inodesCount || s_vol.inodesPerGroup == 0) return false;
    uint32_t idxInGrp = (ino - 1u) % s_vol.inodesPerGroup;
    uint64_t byteOff  = static_cast<uint64_t>(idxInGrp) * s_vol.inodeSize;
    uint64_t blkOff   = byteOff / s_vol.blockSize;
    uint32_t inBlkOff = static_cast<uint32_t>(byteOff % s_vol.blockSize);
    if (!readBlock(s_vol.bg0InodeTableBlk + blkOff, s_blkBuf)) return false;
    uint32_t copyLen = (s_vol.inodeSize < 256u) ? s_vol.inodeSize : 256u;
    if (inBlkOff + copyLen > s_vol.blockSize) return false;
    memcpy(s_blkBuf + inBlkOff, inInode, copyLen);
    return writeBlock(s_vol.bg0InodeTableBlk + blkOff, s_blkBuf);
}

bool flushSuperblockAndBgdt() noexcept {
    // 1. Update Superblock free counts & re-seal exact Linux Castagnoli CRC32C @ 0x3FC!
    if (IoReadDiskSectors(s_vol.diskId, 0, 8, s_blkBuf) != 0) return false;
    uint8_t* sb = s_blkBuf + 1024;
    wr32(sb, 0x0C, s_vol.freeBlocksCount);
    wr32(sb, 0x10, s_vol.freeInodesCount);
    if ((s_vol.roCompatFeatures & 0x0400u) != 0) {
        uint32_t crc = computeCrc32cRaw(sb, 0x3FC);
        wr32(sb, 0x3FC, crc);
    }
    if (IoWriteDiskSectors(s_vol.diskId, 0, 8, s_blkBuf) != 0) return false;

    // 2. Update Group 0 BGDT free counts & used_dirs_count
    uint64_t bgdtBlk = (s_vol.blockSize == 1024u) ? 2ULL : 1ULL;
    if (!readBlock(bgdtBlk, s_blkBuf)) return false;
    wr16(s_blkBuf, 0x0C, static_cast<uint16_t>(s_vol.freeBlocksCount & 0xFFFFu));
    wr16(s_blkBuf, 0x0E, static_cast<uint16_t>(s_vol.freeInodesCount & 0xFFFFu));
    wr16(s_blkBuf, 0x10, s_vol.usedDirsCount);
    return writeBlock(bgdtBlk, s_blkBuf);
}

bool allocFreeInode(uint32_t& outIno) noexcept {
    if (s_vol.bg0InodeBitmapBlk == 0 || s_vol.freeInodesCount == 0) return false;
    if (!readBlock(s_vol.bg0InodeBitmapBlk, s_bmpBuf)) return false;
    uint32_t maxIdx = (s_vol.inodesPerGroup < s_vol.blockSize * 8u) ? s_vol.inodesPerGroup : (s_vol.blockSize * 8u);
    for (uint32_t idx = 11u; idx < maxIdx; ++idx) {
        if ((s_bmpBuf[idx >> 3] & (1u << (idx & 7u))) == 0) {
            s_bmpBuf[idx >> 3] |= static_cast<uint8_t>(1u << (idx & 7u));
            if (!writeBlock(s_vol.bg0InodeBitmapBlk, s_bmpBuf)) return false;
            s_vol.freeInodesCount--;
            outIno = idx + 1u;
            return true;
        }
    }
    return false;
}

bool freeInodeBit(uint32_t ino) noexcept {
    if (ino <= 11u || ino > s_vol.inodesPerGroup || s_vol.bg0InodeBitmapBlk == 0) return false;
    if (!readBlock(s_vol.bg0InodeBitmapBlk, s_bmpBuf)) return false;
    uint32_t idx = ino - 1u;
    if ((s_bmpBuf[idx >> 3] & (1u << (idx & 7u))) != 0) {
        s_bmpBuf[idx >> 3] &= static_cast<uint8_t>(~(1u << (idx & 7u)));
        if (!writeBlock(s_vol.bg0InodeBitmapBlk, s_bmpBuf)) return false;
        s_vol.freeInodesCount++;
    }
    return true;
}

bool allocContiguousBlocks(uint32_t count, uint32_t& outStartBlk) noexcept {
    if (count == 0 || count > 32u || s_vol.bg0BlockBitmapBlk == 0 || s_vol.freeBlocksCount < count) return false;
    if (!readBlock(s_vol.bg0BlockBitmapBlk, s_bmpBuf)) return false;
    uint32_t maxBlk = (s_vol.blocksCount < s_vol.blockSize * 8u) ? s_vol.blocksCount : (s_vol.blockSize * 8u);
    uint32_t runStart = 0;
    uint32_t runLen = 0;
    for (uint32_t b = 69u; b < maxBlk; ++b) {
        bool used = (s_bmpBuf[b >> 3] & (1u << (b & 7u))) != 0;
        if (!used) {
            if (runLen == 0) runStart = b;
            runLen++;
            if (runLen == count) {
                for (uint32_t k = 0; k < count; ++k) {
                    uint32_t tb = runStart + k;
                    s_bmpBuf[tb >> 3] |= static_cast<uint8_t>(1u << (tb & 7u));
                }
                if (!writeBlock(s_vol.bg0BlockBitmapBlk, s_bmpBuf)) return false;
                s_vol.freeBlocksCount -= count;
                outStartBlk = runStart;
                return true;
            }
        } else {
            runLen = 0;
        }
    }
    return false;
}

bool freeBlockRange(uint32_t startBlk, uint32_t count) noexcept {
    if (count == 0 || s_vol.bg0BlockBitmapBlk == 0) return true;
    uint32_t maxBlk = (s_vol.blocksCount < s_vol.blockSize * 8u) ? s_vol.blocksCount : (s_vol.blockSize * 8u);
    if (startBlk < 69u || startBlk + count > maxBlk) return false;
    if (!readBlock(s_vol.bg0BlockBitmapBlk, s_bmpBuf)) return false;
    for (uint32_t k = 0; k < count; ++k) {
        uint32_t tb = startBlk + k;
        if ((s_bmpBuf[tb >> 3] & (1u << (tb & 7u))) != 0) {
            s_bmpBuf[tb >> 3] &= static_cast<uint8_t>(~(1u << (tb & 7u)));
            s_vol.freeBlocksCount++;
        }
    }
    return writeBlock(s_vol.bg0BlockBitmapBlk, s_bmpBuf);
}

bool resolveInodeExtentBlock(const uint8_t inode[256], uint32_t logicalBlk, uint64_t& outPhysBlk) noexcept {
    const auto* hdr = reinterpret_cast<const Ext4ExtentHeader*>(inode + 0x28);
    if (hdr->eh_magic != EXT4_EXTENT_MAGIC) return false;

    const Ext4ExtentHeader* curHdr = hdr;
    if (curHdr->eh_depth == 1 && curHdr->eh_entries > 0) {
        const auto* idxs = reinterpret_cast<const Ext4ExtentIdx*>(curHdr + 1);
        uint32_t chosen = 0;
        for (uint16_t i = 0; i < curHdr->eh_entries && i < 4; ++i) {
            if (idxs[i].ei_block <= logicalBlk) chosen = i;
        }
        uint64_t leafBlk = static_cast<uint64_t>(idxs[chosen].ei_leaf_lo) |
                           (static_cast<uint64_t>(idxs[chosen].ei_leaf_hi) << 32);
        if (!readBlock(leafBlk, s_extLeafBuf)) return false;
        curHdr = reinterpret_cast<const Ext4ExtentHeader*>(s_extLeafBuf);
        if (curHdr->eh_magic != EXT4_EXTENT_MAGIC || curHdr->eh_depth != 0) return false;
    }

    if (curHdr->eh_depth != 0) return false;
    const auto* exts = reinterpret_cast<const Ext4Extent*>(curHdr + 1);
    uint16_t maxEnt = (curHdr == hdr) ? 4u : 340u;
    for (uint16_t i = 0; i < curHdr->eh_entries && i < maxEnt; ++i) {
        uint32_t len = exts[i].ee_len & 0x7FFFu;
        if (logicalBlk >= exts[i].ee_block && logicalBlk < exts[i].ee_block + len) {
            uint64_t start = static_cast<uint64_t>(exts[i].ee_start_lo) |
                             (static_cast<uint64_t>(exts[i].ee_start_hi) << 32);
            outPhysBlk = start + (logicalBlk - exts[i].ee_block);
            return true;
        }
    }
    return false;
}

char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool eqName(const char* a, uint8_t aLen, const char* b, bool ignoreCase) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (i < aLen && b[i] != '\0') {
        char ca = ignoreCase ? toLowerAscii(a[i]) : a[i];
        char cb = ignoreCase ? toLowerAscii(b[i]) : b[i];
        if (ca != cb) return false;
        ++i;
    }
    return (i == aLen && b[i] == '\0');
}

uint32_t findInDir(uint32_t dirIno, const char* name) noexcept {
    if (dirIno == 0 || !name || name[0] == '\0') return 0;
    uint8_t dirInode[256]{};
    if (!readInode(dirIno, dirInode)) return 0;
    if ((rd16(dirInode, 0x00) & 0xF000u) != 0x4000u) return 0; // Must be S_IFDIR
    uint64_t dirBlk = 0;
    if (!resolveInodeExtentBlock(dirInode, 0, dirBlk) || !readBlock(dirBlk, s_dirBuf)) return 0;

    for (int pass = 0; pass < 2; ++pass) {
        size_t pos = 0;
        while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
            const auto* de = reinterpret_cast<const Ext4DirEntry2*>(s_dirBuf + pos);
            if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
            if (de->inode != 0 && de->name_len > 0) {
                const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                if (eqName(nm, de->name_len, name, pass == 1)) {
                    return de->inode;
                }
            }
            pos += de->rec_len;
        }
    }
    return 0;
}

const char* stripLeadingSlashes(const char* p) noexcept {
    while (p && (*p == '/' || *p == '\\')) ++p;
    return p;
}

bool splitParentAndLeaf(const char* rawPath, uint32_t& outParentIno, char outLeaf[60]) noexcept {
    outParentIno = 2u;
    outLeaf[0] = '\0';
    if (!rawPath) return false;

    char norm[64]{};
    const char* p = stripLeadingSlashes(rawPath);
    size_t len = 0;
    while (p[len] && len + 1 < sizeof(norm)) {
        norm[len] = (p[len] == '\\') ? '/' : p[len];
        ++len;
    }
    while (len > 0 && norm[len - 1] == '/') --len;
    norm[len] = '\0';
    if (len == 0) return false;

    uint32_t curDir = 2u;
    size_t start = 0;
    while (start < len) {
        size_t slash = start;
        while (slash < len && norm[slash] != '/') ++slash;
        size_t compLen = slash - start;
        if (compLen == 0 || compLen >= 56) return false;

        char comp[60]{};
        memcpy(comp, norm + start, compLen);
        comp[compLen] = '\0';

        if (slash >= len) {
            // Final component (leaf)
            outParentIno = curDir;
            memcpy(outLeaf, comp, compLen + 1);
            return true;
        }
        // Intermediate directory component — must already exist & be a directory
        uint32_t nextIno = findInDir(curDir, comp);
        if (nextIno == 0) return false;
        uint8_t nextRaw[256]{};
        if (!readInode(nextIno, nextRaw) || (rd16(nextRaw, 0x00) & 0xF000u) != 0x4000u) return false;
        curDir = nextIno;
        start = slash + 1;
        while (start < len && norm[start] == '/') ++start;
    }
    return false;
}

uint32_t resolvePathInode(const char* rawPath) noexcept {
    const char* clean = stripLeadingSlashes(rawPath);
    if (!clean || clean[0] == '\0') return 2u;
    uint32_t parentIno = 2u;
    char leaf[60]{};
    if (!splitParentAndLeaf(clean, parentIno, leaf)) return 0;
    return findInDir(parentIno, leaf);
}

bool appendDirEntry(uint32_t dirIno, uint32_t childIno, uint8_t fileType, const char* leafName) noexcept {
    size_t nameLen = 0;
    while (leafName[nameLen] && nameLen < 56) ++nameLen;
    if (nameLen == 0 || nameLen >= 56) return false;

    uint8_t dirInode[256]{};
    if (!readInode(dirIno, dirInode)) return false;
    uint64_t dirBlk = 0;
    if (!resolveInodeExtentBlock(dirInode, 0, dirBlk) || !readBlock(dirBlk, s_dirBuf)) return false;

    uint16_t newEntryMinLen = static_cast<uint16_t>(((8u + nameLen + 3u) / 4u) * 4u);
    size_t pos = 0;
    bool inserted = false;
    while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
        auto* de = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + pos);
        if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
        if (de->inode == 0 && de->rec_len >= newEntryMinLen) {
            // Reuse deleted entry slot directly
            de->inode     = childIno;
            de->name_len  = static_cast<uint8_t>(nameLen);
            de->file_type = fileType;
            memcpy(s_dirBuf + pos + 8, leafName, nameLen);
            inserted = true;
            break;
        }
        uint16_t actualLen = static_cast<uint16_t>(((8u + de->name_len + 3u) / 4u) * 4u);
        if (de->rec_len >= actualLen + newEntryMinLen) {
            uint16_t slack = static_cast<uint16_t>(de->rec_len - actualLen);
            de->rec_len = actualLen;
            size_t newPos = pos + actualLen;
            auto* ne = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + newPos);
            ne->inode     = childIno;
            ne->rec_len   = slack;
            ne->name_len  = static_cast<uint8_t>(nameLen);
            ne->file_type = fileType;
            memcpy(s_dirBuf + newPos + 8, leafName, nameLen);
            inserted = true;
            break;
        }
        pos += de->rec_len;
    }
    if (!inserted) return false;
    if (!writeBlock(dirBlk, s_dirBuf)) return false;
    if (dirIno == 2u) s_vol.rootDirEntryCount++;
    return true;
}

bool createEmptyFileAtPath(const char* relPath, uint32_t& outIno) noexcept {
    uint32_t parentIno = 2u;
    char leaf[60]{};
    if (!splitParentAndLeaf(relPath, parentIno, leaf)) return false;
    if ((leaf[0] == '.' && leaf[1] == '\0') || (leaf[0] == '.' && leaf[1] == '.' && leaf[2] == '\0')) return false;
    if (findInDir(parentIno, leaf) != 0) return false;

    uint32_t newIno = 0;
    uint32_t startBlk = 0;
    if (!allocFreeInode(newIno)) return false;
    if (!allocContiguousBlocks(1u, startBlk)) return false;

    memset(s_blkBuf, 0, s_vol.blockSize);
    if (!writeBlock(startBlk, s_blkBuf)) return false;

    uint8_t rawIno[256]{};
    wr16(rawIno, 0x00, 0x81A4u); // S_IFREG | 0644
    wr32(rawIno, 0x04, 0u);
    wr32(rawIno, 0x08, 1735689600u);
    wr32(rawIno, 0x0C, 1735689600u);
    wr32(rawIno, 0x10, 1735689600u);
    wr16(rawIno, 0x1A, 1u);
    wr32(rawIno, 0x1C, s_vol.blockSize / 512u);
    wr32(rawIno, 0x20, EXT4_EXTENTS_FL);
    auto* eh = reinterpret_cast<Ext4ExtentHeader*>(rawIno + 0x28);
    eh->eh_magic      = EXT4_EXTENT_MAGIC;
    eh->eh_entries    = 1u;
    eh->eh_max        = 4u;
    eh->eh_depth      = 0u;
    eh->eh_generation = 0u;
    auto* ex = reinterpret_cast<Ext4Extent*>(rawIno + 0x28 + sizeof(Ext4ExtentHeader));
    ex->ee_block    = 0u;
    ex->ee_len      = 1u;
    ex->ee_start_hi = 0u;
    ex->ee_start_lo = startBlk;
    wr16(rawIno, 0x80, 32u);
    if (!writeInode(newIno, rawIno)) return false;

    if (!appendDirEntry(parentIno, newIno, 1u /*EXT4_FT_REG_FILE*/, leaf)) return false;
    if (!flushSuperblockAndBgdt()) return false;
    outIno = newIno;
    return true;
}

bool createDirAtPath(const char* relPath, uint32_t& outIno) noexcept {
    uint32_t parentIno = 2u;
    char leaf[60]{};
    if (!splitParentAndLeaf(relPath, parentIno, leaf)) return false;
    if ((leaf[0] == '.' && leaf[1] == '\0') || (leaf[0] == '.' && leaf[1] == '.' && leaf[2] == '\0')) return false;
    if (findInDir(parentIno, leaf) != 0) return false;

    uint32_t newIno = 0;
    uint32_t dirBlk = 0;
    if (!allocFreeInode(newIno)) return false;
    if (!allocContiguousBlocks(1u, dirBlk)) return false;

    // Populate authentic Linux Ext4 directory block with '.' and '..' entries
    memset(s_blkBuf, 0, s_vol.blockSize);
    auto* dot = reinterpret_cast<Ext4DirEntry2*>(s_blkBuf);
    dot->inode     = newIno;
    dot->rec_len   = 12u;
    dot->name_len  = 1u;
    dot->file_type = 2u; // EXT4_FT_DIR
    s_blkBuf[8]    = '.';

    auto* dotdot = reinterpret_cast<Ext4DirEntry2*>(s_blkBuf + 12);
    dotdot->inode     = parentIno;
    dotdot->rec_len   = static_cast<uint16_t>(s_vol.blockSize - 12u);
    dotdot->name_len  = 2u;
    dotdot->file_type = 2u;
    s_blkBuf[20]      = '.';
    s_blkBuf[21]      = '.';
    if (!writeBlock(dirBlk, s_blkBuf)) return false;

    // Write canonical 256-byte directory inode (S_IFDIR | 0755, links=2)
    uint8_t rawIno[256]{};
    wr16(rawIno, 0x00, 0x41EDu); // S_IFDIR | 0755 (0o040755)
    wr32(rawIno, 0x04, s_vol.blockSize);
    wr32(rawIno, 0x08, 1735689600u);
    wr32(rawIno, 0x0C, 1735689600u);
    wr32(rawIno, 0x10, 1735689600u);
    wr16(rawIno, 0x1A, 2u); // i_links_count = 2 (parent + '.')
    wr32(rawIno, 0x1C, s_vol.blockSize / 512u);
    wr32(rawIno, 0x20, EXT4_EXTENTS_FL);
    auto* eh = reinterpret_cast<Ext4ExtentHeader*>(rawIno + 0x28);
    eh->eh_magic      = EXT4_EXTENT_MAGIC;
    eh->eh_entries    = 1u;
    eh->eh_max        = 4u;
    eh->eh_depth      = 0u;
    eh->eh_generation = 0u;
    auto* ex = reinterpret_cast<Ext4Extent*>(rawIno + 0x28 + sizeof(Ext4ExtentHeader));
    ex->ee_block    = 0u;
    ex->ee_len      = 1u;
    ex->ee_start_hi = 0u;
    ex->ee_start_lo = dirBlk;
    wr16(rawIno, 0x80, 32u);
    if (!writeInode(newIno, rawIno)) return false;

    if (!appendDirEntry(parentIno, newIno, 2u /*EXT4_FT_DIR*/, leaf)) return false;

    // Increment parent directory i_links_count for the new '..' link
    uint8_t parentRaw[256]{};
    if (readInode(parentIno, parentRaw)) {
        uint16_t links = rd16(parentRaw, 0x1A);
        wr16(parentRaw, 0x1A, static_cast<uint16_t>(links + 1u));
        writeInode(parentIno, parentRaw);
    }

    s_vol.usedDirsCount++;
    if (!flushSuperblockAndBgdt()) return false;
    outIno = newIno;
    return true;
}

bool deleteFileAtPath(const char* relPath) noexcept {
    uint32_t parentIno = 2u;
    char leaf[60]{};
    if (!splitParentAndLeaf(relPath, parentIno, leaf)) return false;
    if ((leaf[0] == '.' && leaf[1] == '\0') || (leaf[0] == '.' && leaf[1] == '.' && leaf[2] == '\0')) return false;

    uint8_t parentRaw[256]{};
    if (!readInode(parentIno, parentRaw)) return false;
    uint64_t parentDirBlk = 0;
    if (!resolveInodeExtentBlock(parentRaw, 0, parentDirBlk) || !readBlock(parentDirBlk, s_dirBuf)) return false;

    uint32_t targetIno = 0;
    size_t targetPos = 0;
    size_t prevPos = 0;
    bool hasPrev = false;
    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        size_t pos = 0;
        hasPrev = false;
        while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
            auto* de = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + pos);
            if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
            if (de->inode != 0 && de->name_len > 0) {
                const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                if (eqName(nm, de->name_len, leaf, pass == 1)) {
                    targetIno = de->inode;
                    targetPos = pos;
                    found = true;
                    break;
                }
            }
            prevPos = pos;
            hasPrev = true;
            pos += de->rec_len;
        }
    }
    if (!found || targetIno <= 11u) return false;

    uint8_t targetRaw[256]{};
    if (!readInode(targetIno, targetRaw)) return false;
    if ((rd16(targetRaw, 0x00) & 0xF000u) != 0x8000u) return false; // Regular files only

    // 1. Unlink directory entry from parent directory block
    auto* targetDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + targetPos);
    if (hasPrev) {
        auto* prevDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + prevPos);
        prevDe->rec_len = static_cast<uint16_t>(prevDe->rec_len + targetDe->rec_len);
    } else {
        targetDe->inode = 0;
    }
    if (!writeBlock(parentDirBlk, s_dirBuf)) return false;
    if (parentIno == 2u && s_vol.rootDirEntryCount > 0) s_vol.rootDirEntryCount--;

    // 2. Reclaim all inline depth-0 extent data blocks back to Block Bitmap
    const auto* eh = reinterpret_cast<const Ext4ExtentHeader*>(targetRaw + 0x28);
    if (eh->eh_magic == EXT4_EXTENT_MAGIC && eh->eh_depth == 0) {
        const auto* exts = reinterpret_cast<const Ext4Extent*>(eh + 1);
        for (uint16_t i = 0; i < eh->eh_entries && i < 4u; ++i) {
            uint32_t blen = exts[i].ee_len & 0x7FFFu;
            freeBlockRange(exts[i].ee_start_lo, blen);
        }
    }

    // 3. Mark inode deleted (links=0, dtime set) & reclaim inode bit in Inode Bitmap
    wr16(targetRaw, 0x1A, 0u);          // i_links_count = 0
    wr32(targetRaw, 0x14, 1735689600u); // i_dtime
    wr32(targetRaw, 0x04, 0u);          // i_size_lo = 0
    wr32(targetRaw, 0x1C, 0u);          // i_blocks_lo = 0
    writeInode(targetIno, targetRaw);
    freeInodeBit(targetIno);

    // 4. Flush BGDT + Superblock + re-seal Castagnoli CRC32C @ 0x3FC!
    return flushSuperblockAndBgdt();
}

bool removeDirAtPath(const char* relPath, int32_t& outStatus) noexcept {
    outStatus = static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    uint32_t parentIno = 2u;
    char leaf[60]{};
    if (!splitParentAndLeaf(relPath, parentIno, leaf)) return false;
    if ((leaf[0] == '.' && leaf[1] == '\0') || (leaf[0] == '.' && leaf[1] == '.' && leaf[2] == '\0')) {
        outStatus = static_cast<int32_t>(0xC000000Du);
        return false;
    }

    uint8_t parentRaw[256]{};
    if (!readInode(parentIno, parentRaw)) return false;
    uint64_t parentDirBlk = 0;
    if (!resolveInodeExtentBlock(parentRaw, 0, parentDirBlk) || !readBlock(parentDirBlk, s_dirBuf)) return false;

    uint32_t targetIno = 0;
    size_t targetPos = 0;
    size_t prevPos = 0;
    bool hasPrev = false;
    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        size_t pos = 0;
        hasPrev = false;
        while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
            auto* de = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + pos);
            if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
            if (de->inode != 0 && de->name_len > 0) {
                const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                if (eqName(nm, de->name_len, leaf, pass == 1)) {
                    targetIno = de->inode;
                    targetPos = pos;
                    found = true;
                    break;
                }
            }
            prevPos = pos;
            hasPrev = true;
            pos += de->rec_len;
        }
    }
    if (!found || targetIno <= 11u) return false;

    uint8_t targetRaw[256]{};
    if (!readInode(targetIno, targetRaw)) return false;
    if ((rd16(targetRaw, 0x00) & 0xF000u) != 0x4000u) {
        outStatus = static_cast<int32_t>(0xC0000103u); // STATUS_NOT_A_DIRECTORY
        return false;
    }

    // Verify target directory is strictly empty (only '.' and '..' permitted)
    uint64_t targetDirBlk = 0;
    if (resolveInodeExtentBlock(targetRaw, 0, targetDirBlk) && readBlock(targetDirBlk, s_blkBuf)) {
        size_t pos = 0;
        while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
            const auto* de = reinterpret_cast<const Ext4DirEntry2*>(s_blkBuf + pos);
            if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
            if (de->inode != 0 && de->name_len > 0) {
                const char* nm = reinterpret_cast<const char*>(s_blkBuf + pos + 8);
                bool isDot    = (de->name_len == 1 && nm[0] == '.');
                bool isDotDot = (de->name_len == 2 && nm[0] == '.' && nm[1] == '.');
                if (!isDot && !isDotDot) {
                    outStatus = static_cast<int32_t>(0xC0000101u); // STATUS_DIRECTORY_NOT_EMPTY
                    return false;
                }
            }
            pos += de->rec_len;
        }
    }

    // 1. Unlink directory entry from parent directory block
    auto* targetDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + targetPos);
    if (hasPrev) {
        auto* prevDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + prevPos);
        prevDe->rec_len = static_cast<uint16_t>(prevDe->rec_len + targetDe->rec_len);
    } else {
        targetDe->inode = 0;
    }
    if (!writeBlock(parentDirBlk, s_dirBuf)) {
        outStatus = static_cast<int32_t>(0xC0000185u);
        return false;
    }
    if (parentIno == 2u && s_vol.rootDirEntryCount > 0) s_vol.rootDirEntryCount--;

    // 2. Decrement parent directory i_links_count for removed '..' link
    uint16_t pLinks = rd16(parentRaw, 0x1A);
    if (pLinks > 2u) {
        wr16(parentRaw, 0x1A, static_cast<uint16_t>(pLinks - 1u));
        writeInode(parentIno, parentRaw);
    }

    // 3. Reclaim all inline depth-0 extent blocks of target directory
    const auto* eh = reinterpret_cast<const Ext4ExtentHeader*>(targetRaw + 0x28);
    if (eh->eh_magic == EXT4_EXTENT_MAGIC && eh->eh_depth == 0) {
        const auto* exts = reinterpret_cast<const Ext4Extent*>(eh + 1);
        for (uint16_t i = 0; i < eh->eh_entries && i < 4u; ++i) {
            uint32_t blen = exts[i].ee_len & 0x7FFFu;
            freeBlockRange(exts[i].ee_start_lo, blen);
        }
    }

    // 4. Mark directory inode deleted & reclaim inode bit + BGDT usedDirsCount
    wr16(targetRaw, 0x1A, 0u);
    wr32(targetRaw, 0x14, 1735689600u);
    wr32(targetRaw, 0x04, 0u);
    wr32(targetRaw, 0x1C, 0u);
    writeInode(targetIno, targetRaw);
    freeInodeBit(targetIno);
    if (s_vol.usedDirsCount > 1u) s_vol.usedDirsCount--;

    if (!flushSuperblockAndBgdt()) {
        outStatus = static_cast<int32_t>(0xC0000185u);
        return false;
    }
    outStatus = 0;
    return true;
}

bool renamePath(const char* srcRel, const char* dstRel, int32_t& outStatus) noexcept {
    outStatus = static_cast<int32_t>(0xC0000034u);
    uint32_t srcParentIno = 2u, dstParentIno = 2u;
    char srcLeaf[60]{}, dstLeaf[60]{};
    if (!splitParentAndLeaf(srcRel, srcParentIno, srcLeaf)) return false;
    if (!splitParentAndLeaf(dstRel, dstParentIno, dstLeaf)) return false;
    if ((srcLeaf[0] == '.' && (srcLeaf[1] == '\0' || (srcLeaf[1] == '.' && srcLeaf[2] == '\0'))) ||
        (dstLeaf[0] == '.' && (dstLeaf[1] == '\0' || (dstLeaf[1] == '.' && dstLeaf[2] == '\0')))) {
        outStatus = static_cast<int32_t>(0xC000000Du);
        return false;
    }

    uint32_t srcIno = findInDir(srcParentIno, srcLeaf);
    if (srcIno <= 11u) {
        outStatus = static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
        return false;
    }
    if (findInDir(dstParentIno, dstLeaf) != 0) {
        outStatus = static_cast<int32_t>(0xC0000035u); // STATUS_OBJECT_NAME_COLLISION
        return false;
    }

    uint8_t srcRaw[256]{};
    if (!readInode(srcIno, srcRaw)) return false;
    bool isDir = ((rd16(srcRaw, 0x00) & 0xF000u) == 0x4000u);
    if (isDir && dstParentIno == srcIno) {
        outStatus = static_cast<int32_t>(0xC000000Du); // Cannot move dir into itself
        return false;
    }

    // 1. Insert new directory entry pointing to exact same inode (zero data copy!)
    if (!appendDirEntry(dstParentIno, srcIno, isDir ? 2u : 1u, dstLeaf)) {
        outStatus = static_cast<int32_t>(0xC0000185u);
        return false;
    }

    // 2. Unlink old directory entry from srcParentIno
    uint8_t srcParentRaw[256]{};
    uint64_t srcParentBlk = 0;
    if (!readInode(srcParentIno, srcParentRaw) ||
        !resolveInodeExtentBlock(srcParentRaw, 0, srcParentBlk) ||
        !readBlock(srcParentBlk, s_dirBuf)) {
        outStatus = static_cast<int32_t>(0xC0000185u);
        return false;
    }
    size_t targetPos = 0, prevPos = 0;
    bool hasPrev = false, found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        size_t pos = 0;
        hasPrev = false;
        while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
            auto* de = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + pos);
            if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
            if (de->inode == srcIno && de->name_len > 0) {
                const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                if (eqName(nm, de->name_len, srcLeaf, pass == 1)) {
                    targetPos = pos;
                    found = true;
                    break;
                }
            }
            prevPos = pos;
            hasPrev = true;
            pos += de->rec_len;
        }
    }
    if (found) {
        auto* targetDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + targetPos);
        if (hasPrev) {
            auto* prevDe = reinterpret_cast<Ext4DirEntry2*>(s_dirBuf + prevPos);
            prevDe->rec_len = static_cast<uint16_t>(prevDe->rec_len + targetDe->rec_len);
        } else {
            targetDe->inode = 0;
        }
        if (!writeBlock(srcParentBlk, s_dirBuf)) {
            outStatus = static_cast<int32_t>(0xC0000185u);
            return false;
        }
        if (srcParentIno == 2u && s_vol.rootDirEntryCount > 0) s_vol.rootDirEntryCount--;
    }

    // 3. If moving a directory across parents, update '..' and parent link counts!
    if (isDir && srcParentIno != dstParentIno) {
        uint64_t movedDirBlk = 0;
        if (resolveInodeExtentBlock(srcRaw, 0, movedDirBlk) && readBlock(movedDirBlk, s_blkBuf)) {
            size_t pos = 0;
            while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
                auto* de = reinterpret_cast<Ext4DirEntry2*>(s_blkBuf + pos);
                if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
                if (de->inode != 0 && de->name_len == 2 && s_blkBuf[pos + 8] == '.' && s_blkBuf[pos + 9] == '.') {
                    de->inode = dstParentIno;
                    writeBlock(movedDirBlk, s_blkBuf);
                    break;
                }
                pos += de->rec_len;
            }
        }
        uint16_t oldLinks = rd16(srcParentRaw, 0x1A);
        if (oldLinks > 2u) {
            wr16(srcParentRaw, 0x1A, static_cast<uint16_t>(oldLinks - 1u));
            writeInode(srcParentIno, srcParentRaw);
        }
        uint8_t dstParentRaw[256]{};
        if (readInode(dstParentIno, dstParentRaw)) {
            uint16_t newLinks = rd16(dstParentRaw, 0x1A);
            wr16(dstParentRaw, 0x1A, static_cast<uint16_t>(newLinks + 1u));
            writeInode(dstParentIno, dstParentRaw);
        }
    }

    if (!flushSuperblockAndBgdt()) {
        outStatus = static_cast<int32_t>(0xC0000185u);
        return false;
    }
    outStatus = 0;
    return true;
}

bool writeFileContents(const char* relPath, const uint8_t* data, uint32_t len, uint32_t& outIno) noexcept {
    if (!relPath || relPath[0] == '\0' || len > 65536u) return false;
    uint32_t ino = resolvePathInode(relPath);
    if (ino == 0) {
        if (!createEmptyFileAtPath(relPath, ino)) return false;
    }
    if (!readInode(ino, s_inodeBuf)) return false;
    if ((rd16(s_inodeBuf, 0x00) & 0xF000u) != 0x8000u) return false;

    auto* eh = reinterpret_cast<Ext4ExtentHeader*>(s_inodeBuf + 0x28);
    if (eh->eh_magic != EXT4_EXTENT_MAGIC || eh->eh_depth != 0 || eh->eh_entries == 0) return false;
    auto* ex = reinterpret_cast<Ext4Extent*>(s_inodeBuf + 0x28 + sizeof(Ext4ExtentHeader));

    uint32_t blocksNeeded = (len == 0) ? 1u : ((len + s_vol.blockSize - 1u) / s_vol.blockSize);
    uint32_t curLen = ex[0].ee_len & 0x7FFFu;
    uint32_t startBlk = ex[0].ee_start_lo;

    bool allocatedNew = false;
    // Free any trailing extents beyond extent[0] on multi-extent overwrite so zero blocks leak
    if (eh->eh_entries > 1u) {
        uint16_t lim = (eh->eh_entries <= 4u) ? eh->eh_entries : 4u;
        for (uint16_t e = 1u; e < lim; ++e) {
            uint32_t eLen = ex[e].ee_len & 0x7FFFu;
            if (ex[e].ee_start_lo != 0 && eLen > 0) {
                freeBlockRange(ex[e].ee_start_lo, eLen);
            }
            memset(&ex[e], 0, sizeof(Ext4Extent));
        }
        eh->eh_entries = 1u;
        wr32(s_inodeBuf, 0x1C, curLen * (s_vol.blockSize / 512u));
        allocatedNew = true;
    }

    if (blocksNeeded > curLen) {
        uint32_t newStart = 0;
        if (!allocContiguousBlocks(blocksNeeded, newStart)) return false;
        freeBlockRange(startBlk, curLen);
        startBlk = newStart;
        ex[0].ee_block    = 0u;
        ex[0].ee_len      = static_cast<uint16_t>(blocksNeeded);
        ex[0].ee_start_hi = 0u;
        ex[0].ee_start_lo = startBlk;
        wr32(s_inodeBuf, 0x1C, blocksNeeded * (s_vol.blockSize / 512u));
        allocatedNew = true;
    } else if (blocksNeeded < curLen) {
        // Reclaim excess tail blocks immediately on shrinking overwrite!
        freeBlockRange(startBlk + blocksNeeded, curLen - blocksNeeded);
        ex[0].ee_len = static_cast<uint16_t>(blocksNeeded);
        wr32(s_inodeBuf, 0x1C, blocksNeeded * (s_vol.blockSize / 512u));
        allocatedNew = true;
    }

    for (uint32_t b = 0; b < blocksNeeded; ++b) {
        memset(s_blkBuf, 0, s_vol.blockSize);
        uint32_t off = b * s_vol.blockSize;
        if (off < len && data) {
            uint32_t chunk = (len - off < s_vol.blockSize) ? (len - off) : s_vol.blockSize;
            memcpy(s_blkBuf, data + off, chunk);
        }
        if (!writeBlock(static_cast<uint64_t>(startBlk) + b, s_blkBuf)) return false;
    }

    wr32(s_inodeBuf, 0x04, len);
    wr32(s_inodeBuf, 0x6C, 0u);
    if (!writeInode(ino, s_inodeBuf)) return false;
    if (allocatedNew) {
        if (!flushSuperblockAndBgdt()) return false;
    }
    outIno = ino;
    return true;
}

bool mountAhciExt4() noexcept {
    memset(&s_vol, 0, sizeof(s_vol));
    s_vol.diskId = EXT4_DISK_ID;

    uint64_t totalSectors = 0;
    uint32_t secSize = 0;
    if (IoGetDiskGeometry(EXT4_DISK_ID, &totalSectors, &secSize) != 0 || totalSectors < 16) {
        return false;
    }
    s_vol.diskSectors = totalSectors;
    s_vol.sectorSize  = secSize;

    if (IoReadDiskSectors(EXT4_DISK_ID, 0, 8, s_blkBuf) != 0) return false;
    const uint8_t* sb = s_blkBuf + 1024;
    if (rd16(sb, 0x38) != EXT4_MAGIC) return false;

    uint32_t logBlk = rd32(sb, 0x18);
    if (logBlk > 2) return false;
    s_vol.blockSize        = 1024u << logBlk;
    s_vol.inodesCount      = rd32(sb, 0x00);
    s_vol.blocksCount      = rd32(sb, 0x04);
    s_vol.freeBlocksCount  = rd32(sb, 0x0C);
    s_vol.freeInodesCount  = rd32(sb, 0x10);
    s_vol.inodesPerGroup   = rd32(sb, 0x28);
    s_vol.inodeSize        = rd16(sb, 0x58);
    if (s_vol.inodeSize == 0) s_vol.inodeSize = 128u;
    s_vol.roCompatFeatures = rd32(sb, 0x64);

    size_t vn = 0;
    while (vn < 16 && sb[0x78 + vn] != 0) {
        s_vol.volumeName[vn] = static_cast<char>(sb[0x78 + vn]);
        ++vn;
    }
    s_vol.volumeName[vn] = '\0';

    if ((s_vol.roCompatFeatures & 0x0400u) != 0) {
        uint32_t stored = rd32(sb, 0x3FC);
        uint32_t calc   = computeCrc32cRaw(sb, 0x3FC);
        s_vol.crc32cValid = (stored == calc);
        if (!s_vol.crc32cValid) return false;
    } else {
        s_vol.crc32cValid = true;
    }

    uint64_t bgdtBlk = (s_vol.blockSize == 1024u) ? 2ULL : 1ULL;
    if (!readBlock(bgdtBlk, s_blkBuf)) return false;
    s_vol.bg0BlockBitmapBlk = rd32(s_blkBuf, 0x00);
    s_vol.bg0InodeBitmapBlk = rd32(s_blkBuf, 0x04);
    s_vol.bg0InodeTableBlk  = rd32(s_blkBuf, 0x08);
    s_vol.usedDirsCount     = rd16(s_blkBuf, 0x10);
    if (s_vol.bg0InodeTableBlk == 0) return false;

    if (!readInode(2u, s_inodeBuf)) return false;
    uint64_t rootBlk = 0;
    if (!resolveInodeExtentBlock(s_inodeBuf, 0, rootBlk)) return false;
    if (!readBlock(rootBlk, s_dirBuf)) return false;

    uint32_t count = 0;
    size_t pos = 0;
    while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
        const auto* de = reinterpret_cast<const Ext4DirEntry2*>(s_dirBuf + pos);
        if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
        if (de->inode != 0 && de->name_len > 0) {
            const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
            if (!(de->name_len == 1 && nm[0] == '.') &&
                !(de->name_len == 2 && nm[0] == '.' && nm[1] == '.')) {
                count++;
            }
        }
        pos += de->rec_len;
    }
    s_vol.rootDirEntryCount = count;
    s_vol.mounted = true;
    return true;
}

void appendStr(char* dst, size_t& pos, size_t cap, const char* s) noexcept {
    while (s && *s && pos + 1 < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
}

void appendDec(char* dst, size_t& pos, size_t cap, uint64_t val) noexcept {
    char rev[24]{};
    int r = 0;
    if (val == 0) rev[r++] = '0';
    else { while (val > 0 && r < 22) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; } }
    while (r > 0 && pos + 1 < cap) dst[pos++] = rev[--r];
    dst[pos] = '\0';
}

int32_t Ext4DeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (!s_vol.mounted || !irp->currentStack.systemBuffer) {
        irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
        irp->ioStatus.information = 0;
        IoCompleteRequest(irp, 0);
        return irp->ioStatus.status;
    }

    uint32_t code = irp->currentStack.ioControlCode;

    if (code == micant::abi::MICA_IOCTL_EXT4_STAT &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaExt4StatReply)) {
        auto* rep = static_cast<micant::abi::MicaExt4StatReply*>(irp->currentStack.systemBuffer);
        memset(rep, 0, sizeof(*rep));
        rep->magic         = EXT4_MAGIC;
        rep->blockSize     = s_vol.blockSize;
        rep->blocksCount   = s_vol.blocksCount;
        rep->inodesCount   = s_vol.inodesCount;
        rep->crc32cValid   = s_vol.crc32cValid ? 1u : 0u;
        rep->dirEntryCount = s_vol.rootDirEntryCount;
        rep->diskId        = s_vol.diskId;
        rep->diskSectors   = s_vol.diskSectors;
        memcpy(rep->volumeName, s_vol.volumeName, sizeof(rep->volumeName));
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaExt4StatReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_LIST && irp->currentStack.outputLength >= 64) {
        auto* out = static_cast<char*>(irp->currentStack.systemBuffer);
        size_t cap = irp->currentStack.outputLength;
        size_t outPos = 0;
        out[0] = '\0';

        if (readInode(2u, s_inodeBuf)) {
            uint64_t rootBlk = 0;
            if (resolveInodeExtentBlock(s_inodeBuf, 0, rootBlk) && readBlock(rootBlk, s_dirBuf)) {
                size_t pos = 0;
                while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
                    const auto* de = reinterpret_cast<const Ext4DirEntry2*>(s_dirBuf + pos);
                    if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
                    if (de->inode != 0 && de->name_len > 0 && de->name_len < 64) {
                        const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                        if (!(de->name_len == 1 && nm[0] == '.') &&
                            !(de->name_len == 2 && nm[0] == '.' && nm[1] == '.')) {
                            if (outPos > 0) appendStr(out, outPos, cap, ", ");
                            for (uint8_t k = 0; k < de->name_len && outPos + 1 < cap; ++k) out[outPos++] = nm[k];
                            out[outPos] = '\0';
                            uint8_t fIno[256]{};
                            if (readInode(de->inode, fIno)) {
                                if ((rd16(fIno, 0x00) & 0xF000u) == 0x4000u) {
                                    appendStr(out, outPos, cap, "/");
                                } else {
                                    uint32_t fsz = rd32(fIno, 0x04);
                                    appendStr(out, outPos, cap, "(");
                                    appendDec(out, outPos, cap, fsz);
                                    appendStr(out, outPos, cap, "B)");
                                }
                            }
                        }
                    }
                    pos += de->rec_len;
                }
            }
        }
        irp->ioStatus.status = 0;
        irp->ioStatus.information = outPos + 1;
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_READ &&
        irp->currentStack.inputLength > 0 &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaExt4ReadReply)) {
        char targetName[64]{};
        size_t nLen = (irp->currentStack.inputLength < sizeof(targetName) - 1)
            ? irp->currentStack.inputLength
            : (sizeof(targetName) - 1);
        memcpy(targetName, irp->currentStack.systemBuffer, nLen);
        targetName[nLen] = '\0';

        uint32_t foundIno = resolvePathInode(targetName);
        if (foundIno == 0 || !readInode(foundIno, s_inodeBuf)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000034u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        uint32_t fileSize = rd32(s_inodeBuf, 0x04);
        auto* rep = static_cast<micant::abi::MicaExt4ReadReply*>(irp->currentStack.systemBuffer);
        memset(rep, 0, sizeof(*rep));
        rep->fileSize = fileSize;
        rep->inodeNum = foundIno;

        uint32_t crc = 0xFFFFFFFFu;
        uint32_t bytesRemaining = fileSize;
        uint32_t totalPreview = 0;
        uint32_t numBlks = (fileSize + s_vol.blockSize - 1u) / s_vol.blockSize;
        for (uint32_t lb = 0; lb < numBlks; ++lb) {
            uint64_t physBlk = 0;
            if (!resolveInodeExtentBlock(s_inodeBuf, lb, physBlk) || !readBlock(physBlk, s_blkBuf)) {
                irp->ioStatus.status = static_cast<int32_t>(0xC0000185u);
                irp->ioStatus.information = 0;
                IoCompleteRequest(irp, 0);
                return irp->ioStatus.status;
            }
            uint32_t take = (bytesRemaining < s_vol.blockSize) ? bytesRemaining : s_vol.blockSize;
            crc = crc32IeeeUpdate(crc, s_blkBuf, take);
            if (totalPreview < sizeof(rep->data) - 1) {
                uint32_t room = static_cast<uint32_t>(sizeof(rep->data) - 1 - totalPreview);
                uint32_t cp = (take < room) ? take : room;
                memcpy(rep->data + totalPreview, s_blkBuf, cp);
                totalPreview += cp;
            }
            bytesRemaining -= take;
        }
        rep->data[totalPreview] = '\0';
        rep->bytesReturned = totalPreview;
        rep->crc32 = ~crc;

        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaExt4ReadReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // --- VFS Bridge IOCTLs for Standard Win32 E:\ Routing (\DosDevices\E:) ---

    if (code == micant::abi::MICA_IOCTL_EXT4_OPEN_STAT &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4FileInfoReq)) {
        auto* req = static_cast<micant::abi::MicaExt4FileInfoReq*>(irp->currentStack.systemBuffer);
        req->name[sizeof(req->name) - 1] = '\0';
        const char* clean = stripLeadingSlashes(req->name);
        if (clean[0] == '\0') {
            req->inodeNum    = 2u;
            req->fileSize    = s_vol.blockSize;
            req->isDirectory = 1u;
            irp->ioStatus.status = 0;
            irp->ioStatus.information = sizeof(*req);
            IoCompleteRequest(irp, 0);
            return 0;
        }
        uint32_t ino = resolvePathInode(clean);
        if (ino == 0 && req->createIfMissing != 0) {
            if (!createEmptyFileAtPath(clean, ino)) {
                irp->ioStatus.status = static_cast<int32_t>(0xC0000185u);
                irp->ioStatus.information = 0;
                IoCompleteRequest(irp, 0);
                return irp->ioStatus.status;
            }
        }
        if (ino == 0 || !readInode(ino, s_inodeBuf)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000034u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        uint16_t mode = rd16(s_inodeBuf, 0x00);
        req->inodeNum    = ino;
        req->fileSize    = rd32(s_inodeBuf, 0x04);
        req->isDirectory = ((mode & 0xF000u) == 0x4000u) ? 1u : 0u;
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_MKDIR &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4FileInfoReq)) {
        auto* req = static_cast<micant::abi::MicaExt4FileInfoReq*>(irp->currentStack.systemBuffer);
        req->name[sizeof(req->name) - 1] = '\0';
        uint32_t newDirIno = 0;
        if (!createDirAtPath(req->name, newDirIno)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000035u); // STATUS_OBJECT_NAME_COLLISION
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        req->inodeNum    = newDirIno;
        req->fileSize    = s_vol.blockSize;
        req->isDirectory = 1u;
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_DELETE &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4FileInfoReq)) {
        auto* req = static_cast<micant::abi::MicaExt4FileInfoReq*>(irp->currentStack.systemBuffer);
        req->name[sizeof(req->name) - 1] = '\0';
        if (!deleteFileAtPath(req->name)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000034u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_RMDIR &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4FileInfoReq)) {
        auto* req = static_cast<micant::abi::MicaExt4FileInfoReq*>(irp->currentStack.systemBuffer);
        req->name[sizeof(req->name) - 1] = '\0';
        int32_t rmSt = 0;
        if (!removeDirAtPath(req->name, rmSt)) {
            irp->ioStatus.status = rmSt;
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_RENAME &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4RenameReq)) {
        auto* req = static_cast<micant::abi::MicaExt4RenameReq*>(irp->currentStack.systemBuffer);
        req->srcName[sizeof(req->srcName) - 1] = '\0';
        req->dstName[sizeof(req->dstName) - 1] = '\0';
        int32_t rnSt = 0;
        if (!renamePath(req->srcName, req->dstName, rnSt)) {
            irp->ioStatus.status = rnSt;
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_READ_RANGE &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4ReadRangeReq)) {
        auto* req = static_cast<micant::abi::MicaExt4ReadRangeReq*>(irp->currentStack.systemBuffer);
        req->outBytesRead = 0;
        if (req->dstKernelPtr == 0 || !readInode(req->inodeNum, s_inodeBuf)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC000000Du);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        uint32_t fileSize = rd32(s_inodeBuf, 0x04);
        if (req->byteOffset >= fileSize || req->length == 0) {
            irp->ioStatus.status = 0;
            irp->ioStatus.information = sizeof(*req);
            IoCompleteRequest(irp, 0);
            return 0;
        }
        uint32_t avail = fileSize - req->byteOffset;
        uint32_t toRead = (req->length < avail) ? req->length : avail;
        auto* dst = reinterpret_cast<uint8_t*>(req->dstKernelPtr);
        uint32_t copied = 0;
        while (copied < toRead) {
            uint32_t curOff = req->byteOffset + copied;
            uint32_t lb     = curOff / s_vol.blockSize;
            uint32_t inBlk  = curOff % s_vol.blockSize;
            uint64_t physBlk = 0;
            if (!resolveInodeExtentBlock(s_inodeBuf, lb, physBlk) || !readBlock(physBlk, s_blkBuf)) {
                irp->ioStatus.status = static_cast<int32_t>(0xC0000185u);
                irp->ioStatus.information = 0;
                IoCompleteRequest(irp, 0);
                return irp->ioStatus.status;
            }
            uint32_t chunk = s_vol.blockSize - inBlk;
            if (chunk > toRead - copied) chunk = toRead - copied;
            memcpy(dst + copied, s_blkBuf + inBlk, chunk);
            copied += chunk;
        }
        req->outBytesRead = copied;
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_WRITE_FILE &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4WriteFileReq)) {
        auto* req = static_cast<micant::abi::MicaExt4WriteFileReq*>(irp->currentStack.systemBuffer);
        req->name[sizeof(req->name) - 1] = '\0';
        const auto* src = reinterpret_cast<const uint8_t*>(req->srcKernelPtr);
        uint32_t outIno = 0;
        if (!writeFileContents(req->name, src, req->length, outIno)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000185u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        req->outInodeNum = outIno;
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (code == micant::abi::MICA_IOCTL_EXT4_READDIR_AT &&
        irp->currentStack.inputLength >= sizeof(micant::abi::MicaExt4ReadDirReq)) {
        auto* req = static_cast<micant::abi::MicaExt4ReadDirReq*>(irp->currentStack.systemBuffer);
        uint32_t targetDirIno = req->dirInode ? req->dirInode : 2u;
        req->found = 0;
        req->fileSize = 0;
        req->isDirectory = 0;
        req->name[0] = '\0';
        if (readInode(targetDirIno, s_inodeBuf)) {
            uint64_t dirBlk = 0;
            if (resolveInodeExtentBlock(s_inodeBuf, 0, dirBlk) && readBlock(dirBlk, s_dirBuf)) {
                uint32_t cur = 0;
                size_t pos = 0;
                while (pos + sizeof(Ext4DirEntry2) <= s_vol.blockSize) {
                    const auto* de = reinterpret_cast<const Ext4DirEntry2*>(s_dirBuf + pos);
                    if (de->rec_len < 8 || pos + de->rec_len > s_vol.blockSize) break;
                    if (de->inode != 0 && de->name_len > 0 && de->name_len < sizeof(req->name)) {
                        const char* nm = reinterpret_cast<const char*>(s_dirBuf + pos + 8);
                        if (!(de->name_len == 1 && nm[0] == '.') &&
                            !(de->name_len == 2 && nm[0] == '.' && nm[1] == '.')) {
                            if (cur == req->index) {
                                memcpy(req->name, nm, de->name_len);
                                req->name[de->name_len] = '\0';
                                uint8_t fIno[256]{};
                                if (readInode(de->inode, fIno)) {
                                    req->fileSize    = rd32(fIno, 0x04);
                                    req->isDirectory = ((rd16(fIno, 0x00) & 0xF000u) == 0x4000u) ? 1u : 0u;
                                }
                                req->found = 1u;
                                break;
                            }
                            cur++;
                        }
                    }
                    pos += de->rec_len;
                }
            }
        }
        irp->ioStatus.status = req->found ? 0 : static_cast<int32_t>(0x80000006u);
        irp->ioStatus.information = sizeof(*req);
        IoCompleteRequest(irp, 0);
        return irp->ioStatus.status;
    }

    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void Ext4DriverUnload(micant::abi::MicaDriverObject* /*drv*/) noexcept {
    s_vol.mounted = false;
    DbgPrint("[ext4fs.sys] DriverUnload OK -> Unmounted Disk 1 AHCI Ext4 & Released \\Device\\Ext4Vol!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    if (!mountAhciExt4()) {
        DbgPrint("[ext4fs.sys] ERROR: Failed to mount Ext4 volume on Disk 1 (ICH9 AHCI SATA)!");
        return static_cast<int32_t>(0xC000000Eu);
    }

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\Ext4Vol", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->driverUnload = &Ext4DriverUnload;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &Ext4DeviceControl;
    DbgPrint("[ext4fs.sys] Runtime DriverEntry OK -> Mounted Disk 1 AHCI Ext4 (R/W+Dirs+Del CRC32C OK) as \\Device\\Ext4Vol!");
    return 0;
}
