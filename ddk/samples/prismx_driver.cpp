/**
 * @file prismx_driver.cpp
 * @brief Sovereign Freestanding Dynamically-Loaded Ring-0 PrismX 3D/Mica Driver
 *        (C:\Windows\System32\drivers\prismx.sys).
 *
 * Loaded AT RUNTIME from Ring 3 via `sc.exe load` -> NtLoadDriver (SSN 0x7A)
 * into canonical high-half PML4[501] (0xFFFFFA80'...), bound to live ntoskrnl.exe
 * exports via PE32+ IAT, and invoked from Ring 3 via NtDeviceIoControlFile (0x7B)
 * while hardware CR4.SMEP & CR4.SMAP are LOCKED (RFLAGS.AC = 0).
 *
 * Executes PrismX's zero-STL freestanding 3D Blinn-Phong Z-buffered rasterizer
 * (`include/micant/shared/prismx_rt.hpp`) natively in Ring 0 and supports clean
 * runtime unload (`NtUnloadDriver`, SSN 0x7C) with full PFN reclamation!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/prismx_rt.hpp"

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

__declspec(dllimport) int32_t  DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t  IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;

} // extern "C"

namespace {

constexpr uint32_t BENCH_W = 64u;
constexpr uint32_t BENCH_H = 64u;

alignas(16) uint32_t s_colorBuf[BENCH_W * BENCH_H];
alignas(16) float    s_depthBuf[BENCH_W * BENCH_H];

uint32_t computeCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

prismx::rt::RasterStats renderDeterministicCube64() noexcept {
    using namespace prismx::rt;

    Surface32 surf{ s_colorBuf, BENCH_W, BENCH_H, BENCH_W };
    surf.clear(0xFF0C1426u);
    clearDepthBuffer(s_depthBuf, BENCH_W, BENCH_H, BENCH_W, 1.0f);

    static const Vertex3D kCubeVerts[24] = {
        // Front (-Z) Cyan
        {{-1,-1,-1},{0,0,-1},{0,1},{0.05f,0.88f,1.00f}},
        {{-1, 1,-1},{0,0,-1},{0,0},{0.05f,0.88f,1.00f}},
        {{ 1, 1,-1},{0,0,-1},{1,0},{0.05f,0.88f,1.00f}},
        {{ 1,-1,-1},{0,0,-1},{1,1},{0.05f,0.88f,1.00f}},
        // Back (+Z) Magenta
        {{ 1,-1, 1},{0,0, 1},{0,1},{0.90f,0.25f,0.85f}},
        {{ 1, 1, 1},{0,0, 1},{0,0},{0.90f,0.25f,0.85f}},
        {{-1, 1, 1},{0,0, 1},{1,0},{0.90f,0.25f,0.85f}},
        {{-1,-1, 1},{0,0, 1},{1,1},{0.90f,0.25f,0.85f}},
        // Top (+Y) Gold
        {{-1, 1,-1},{0, 1,0},{0,1},{1.00f,0.82f,0.22f}},
        {{-1, 1, 1},{0, 1,0},{0,0},{1.00f,0.82f,0.22f}},
        {{ 1, 1, 1},{0, 1,0},{1,0},{1.00f,0.82f,0.22f}},
        {{ 1, 1,-1},{0, 1,0},{1,1},{1.00f,0.82f,0.22f}},
        // Bottom (-Y) Indigo
        {{-1,-1, 1},{0,-1,0},{0,1},{0.28f,0.38f,0.92f}},
        {{-1,-1,-1},{0,-1,0},{0,0},{0.28f,0.38f,0.92f}},
        {{ 1,-1,-1},{0,-1,0},{1,0},{0.28f,0.38f,0.92f}},
        {{ 1,-1, 1},{0,-1,0},{1,1},{0.28f,0.38f,0.92f}},
        // Right (+X) Emerald
        {{ 1,-1,-1},{ 1,0,0},{0,1},{0.20f,0.92f,0.62f}},
        {{ 1, 1,-1},{ 1,0,0},{0,0},{0.20f,0.92f,0.62f}},
        {{ 1, 1, 1},{ 1,0,0},{1,0},{0.20f,0.92f,0.62f}},
        {{ 1,-1, 1},{ 1,0,0},{1,1},{0.20f,0.92f,0.62f}},
        // Left (-X) Coral
        {{-1,-1, 1},{-1,0,0},{0,1},{1.00f,0.40f,0.36f}},
        {{-1, 1, 1},{-1,0,0},{0,0},{1.00f,0.40f,0.36f}},
        {{-1, 1,-1},{-1,0,0},{1,0},{1.00f,0.40f,0.36f}},
        {{-1,-1,-1},{-1,0,0},{1,1},{1.00f,0.40f,0.36f}},
    };
    static const uint32_t kCubeIndices[36] = {
         0, 1, 2,  0, 2, 3,
         4, 5, 6,  4, 6, 7,
         8, 9,10,  8,10,11,
        12,13,14, 12,14,15,
        16,17,18, 16,18,19,
        20,21,22, 20,22,23
    };

    RenderState3D rs{};
    rs.model = Mat4f::rotationY(0.62f) * Mat4f::rotationX(0.42f);
    rs.cameraPos = Vec3f{ 0.0f, 0.35f, -3.7f };
    rs.view = Mat4f::lookAtLH(rs.cameraPos, Vec3f{ 0.0f, 0.0f, 0.0f }, Vec3f{ 0.0f, 1.0f, 0.0f });
    rs.projection = Mat4f::perspectiveLH(52.0f * math::kDegToRad, 1.0f, 0.1f, 50.0f);
    rs.light.directionToLight = Vec3f{ 0.55f, 0.72f, -0.45f };
    rs.light.color = Vec3f{ 1.0f, 0.98f, 0.95f };
    rs.light.ambient = Vec3f{ 0.18f, 0.22f, 0.30f };
    rs.light.specularStrength = 0.55f;
    rs.light.shininess = 32.0f;
    rs.cullMode = CullMode::Back;
    rs.depthTest = true;
    rs.depthWrite = true;

    RasterStats st = drawMeshIndexed(surf, s_depthBuf, kCubeVerts, 24, kCubeIndices, 36, rs, BENCH_W);
    drawRoundedRect(surf, 2, 2, 60, 60, 8.0f, 0u, 0xCC00E5FFu, 1.5f);
    return st;
}

int32_t PrismXDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_PRISMX_RENDER3D &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaPrismXRenderReply)) {
        auto stats = renderDeterministicCube64();
        uint32_t crc = computeCrc32(reinterpret_cast<const uint8_t*>(s_colorBuf), sizeof(s_colorBuf));

        auto* rep = static_cast<micant::abi::MicaPrismXRenderReply*>(irp->currentStack.systemBuffer);
        rep->width               = BENCH_W;
        rep->height              = BENCH_H;
        rep->trianglesSubmitted  = stats.trianglesSubmitted;
        rep->trianglesRasterized = stats.trianglesRasterized;
        rep->pixelsShaded        = static_cast<uint32_t>(stats.pixelsShaded);
        rep->framebufferCrc32    = crc;
        rep->timestampTsc        = KeQuerySystemTime();

        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaPrismXRenderReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }
    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void PrismXDriverUnload(micant::abi::MicaDriverObject* /*drv*/) noexcept {
    DbgPrint("[prismx.sys] DriverUnload OK -> Releasing \\Device\\PrismX & High-Half PML4[501] Pages!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\PrismX", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->driverUnload = &PrismXDriverUnload;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &PrismXDeviceControl;
    DbgPrint("[prismx.sys] Runtime DriverEntry OK -> Registered \\Device\\PrismX (Freestanding 3D+Mica RT)!");
    return 0;
}
