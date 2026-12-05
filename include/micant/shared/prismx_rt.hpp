// ============================================================================
// PrismX: Freestanding Real-Time 2D Mica Compositor & 3D Software Rasterizer
//
// Zero-STL, Zero-Heap, Freestanding ISO C++23 Rendering Core.
// Designed for both hosted PrismX applications/DLLs and bare-metal freestanding
// MicaNT Ring-0 / Ring-3 display engines (-ffreestanding -fno-exceptions
// -fno-rtti -nostdlib).
//
// Dependencies: ONLY <cstdint> and <cstddef> (guaranteed freestanding in C++23).
// Zero <vector>, <string>, <iostream>, <cmath>, <cstring>, or heap allocations.
// ============================================================================

#pragma once

#if defined(__has_include)
#  if __has_include(<cstddef>) && __has_include(<cstdint>)
#    include <cstddef>
#    include <cstdint>
#  else
#    include <stddef.h>
#    include <stdint.h>
namespace std {
using ::size_t;
using ::ptrdiff_t;
using ::int8_t;
using ::uint8_t;
using ::int16_t;
using ::uint16_t;
using ::int32_t;
using ::uint32_t;
using ::int64_t;
using ::uint64_t;
} // namespace std
#  endif
#else
#  include <cstddef>
#  include <cstdint>
#endif

// Optional guarded SSE2 SIMD fast-paths (freestanding-safe, zero-STL, zero-heap).
// Disabled automatically when PRISMX_RT_NO_SIMD is defined, on non-SSE2 targets,
// or if <emmintrin.h> is unavailable.
#if !defined(PRISMX_RT_NO_SIMD) && \
    (defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2))
#  if defined(__has_include)
#    if __has_include(<emmintrin.h>)
#      if defined(__GNUC__) && !defined(__clang__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
#        ifndef _MM_MALLOC_H_INCLUDED
#          define _MM_MALLOC_H_INCLUDED
#        endif
#      endif
#      include <emmintrin.h>
#      define PRISMX_RT_HAS_SSE2 1
#    endif
#  endif
#endif
#ifndef PRISMX_RT_HAS_SSE2
#  define PRISMX_RT_HAS_SSE2 0
#endif

namespace prismx::rt {

// ============================================================================
// 1. Freestanding IEEE-754 Math Helpers (Zero <cmath> / libm Dependencies)
// ============================================================================

namespace math {

inline constexpr float kPi       = 3.14159265358979323846f;
inline constexpr float kTwoPi    = 6.28318530717958647692f;
inline constexpr float kHalfPi   = 1.57079632679489661923f;
inline constexpr float kDegToRad = kPi / 180.0f;
inline constexpr float kRadToDeg = 180.0f / kPi;

[[nodiscard]] constexpr std::uint32_t bitCastU32(float f) noexcept {
    return __builtin_bit_cast(std::uint32_t, f);
}

[[nodiscard]] constexpr float bitCastF32(std::uint32_t u) noexcept {
    return __builtin_bit_cast(float, u);
}

[[nodiscard]] constexpr bool isFinite(float x) noexcept {
    return (bitCastU32(x) & 0x7F800000u) != 0x7F800000u;
}

[[nodiscard]] constexpr bool isNaN(float x) noexcept {
    return (bitCastU32(x) & 0x7FFFFFFFu) > 0x7F800000u;
}

[[nodiscard]] constexpr float absf(float x) noexcept {
    return bitCastF32(bitCastU32(x) & 0x7FFFFFFFu);
}

[[nodiscard]] constexpr float minf(float a, float b) noexcept {
    return (a < b) ? a : b;
}

[[nodiscard]] constexpr float maxf(float a, float b) noexcept {
    return (a > b) ? a : b;
}

[[nodiscard]] constexpr float clampf(float x, float lo, float hi) noexcept {
    return !(x > lo) ? lo : ((x > hi) ? hi : x);
}

[[nodiscard]] constexpr float lerpf(float a, float b, float t) noexcept {
    return a + (b - a) * t;
}

[[nodiscard]] constexpr std::int32_t minI32(std::int32_t a, std::int32_t b) noexcept {
    return (a < b) ? a : b;
}

[[nodiscard]] constexpr std::int32_t maxI32(std::int32_t a, std::int32_t b) noexcept {
    return (a > b) ? a : b;
}

[[nodiscard]] constexpr std::int32_t clampI32(std::int32_t x, std::int32_t lo, std::int32_t hi) noexcept {
    return (x < lo) ? lo : ((x > hi) ? hi : x);
}

[[nodiscard]] constexpr std::uint32_t minU32(std::uint32_t a, std::uint32_t b) noexcept {
    return (a < b) ? a : b;
}

[[nodiscard]] constexpr std::uint32_t maxU32(std::uint32_t a, std::uint32_t b) noexcept {
    return (a > b) ? a : b;
}

[[nodiscard]] constexpr float floorf(float x) noexcept {
    if (!isFinite(x) || absf(x) >= 8388608.0f) {
        return x;
    }
    const std::int32_t i = static_cast<std::int32_t>(x);
    const float fi = static_cast<float>(i);
    return (x < fi) ? (fi - 1.0f) : fi;
}

[[nodiscard]] constexpr float ceilf(float x) noexcept {
    if (!isFinite(x) || absf(x) >= 8388608.0f) {
        return x;
    }
    const std::int32_t i = static_cast<std::int32_t>(x);
    const float fi = static_cast<float>(i);
    return (x > fi) ? (fi + 1.0f) : fi;
}

[[nodiscard]] constexpr std::int32_t floorToInt(float x) noexcept {
    if (!isFinite(x)) {
        return 0;
    }
    const float c = clampf(x, -1000000000.0f, 1000000000.0f);
    const std::int32_t i = static_cast<std::int32_t>(c);
    return (c < static_cast<float>(i)) ? (i - 1) : i;
}

[[nodiscard]] constexpr std::int32_t ceilToInt(float x) noexcept {
    if (!isFinite(x)) {
        return 0;
    }
    const float c = clampf(x, -1000000000.0f, 1000000000.0f);
    const std::int32_t i = static_cast<std::int32_t>(c);
    return (c > static_cast<float>(i)) ? (i + 1) : i;
}

[[nodiscard]] constexpr std::uint8_t floatToU8(float v) noexcept {
    if (!(v > 0.0f)) {
        return 0u;
    }
    if (v >= 1.0f) {
        return 255u;
    }
    return static_cast<std::uint8_t>(v * 255.0f + 0.5f);
}

[[nodiscard]] inline float sqrtf(float x) noexcept {
    if (isNaN(x)) {
        return x;
    }
    if (x <= 0.0f) {
        return 0.0f;
    }
    if (!isFinite(x)) {
        return x;
    }

    float scale = 1.0f;
    if (x < 1.17549435e-38f) {
        x *= 16777216.0f;     // 2^24
        scale = 0.000244140625f; // 2^-12
    }

    const std::uint32_t u = bitCastU32(x);
    float g = bitCastF32((u >> 1) + 0x1FC00000u);
    g = 0.5f * (g + x / g);
    g = 0.5f * (g + x / g);
    g = 0.5f * (g + x / g);
    g = 0.5f * (g + x / g);
    return g * scale;
}

[[nodiscard]] inline float rsqrtf(float x) noexcept {
    const float s = sqrtf(x);
    return (s > 1e-20f) ? (1.0f / s) : 0.0f;
}

[[nodiscard]] inline float sinf(float x) noexcept {
    if (!isFinite(x)) {
        return 0.0f;
    }
    constexpr double kPiD       = 3.1415926535897932384626433832795;
    constexpr double kTwoPiD    = 6.2831853071795864769252867665590;
    constexpr double kHalfPiD   = 1.5707963267948966192313216916398;
    constexpr double kInvTwoPiD = 1.0 / kTwoPiD;

    const double d = static_cast<double>(x);
    const double cycles = d * kInvTwoPiD;
    if (!(cycles > -4.5e15 && cycles < 4.5e15)) {
        return 0.0f;
    }
    const std::int64_t q = static_cast<std::int64_t>(cycles >= 0.0 ? (cycles + 0.5) : (cycles - 0.5));
    double r = d - static_cast<double>(q) * kTwoPiD;
    if (r > kHalfPiD) {
        r = kPiD - r;
    } else if (r < -kHalfPiD) {
        r = -kPiD - r;
    }

    const double r2 = r * r;
    const double poly =
        1.0 + r2 * (-1.0 / 6.0
            + r2 * ( 1.0 / 120.0
            + r2 * (-1.0 / 5040.0
            + r2 * ( 1.0 / 362880.0
            + r2 * (-1.0 / 39916800.0
            + r2 * ( 1.0 / 6227020800.0))))));
    return static_cast<float>(r * poly);
}

[[nodiscard]] inline float cosf(float x) noexcept {
    if (!isFinite(x)) {
        return 1.0f;
    }
    constexpr double kPiD       = 3.1415926535897932384626433832795;
    constexpr double kTwoPiD    = 6.2831853071795864769252867665590;
    constexpr double kHalfPiD   = 1.5707963267948966192313216916398;
    constexpr double kInvTwoPiD = 1.0 / kTwoPiD;

    const double d = static_cast<double>(x);
    const double cycles = d * kInvTwoPiD;
    if (!(cycles > -4.5e15 && cycles < 4.5e15)) {
        return 1.0f;
    }
    const std::int64_t q = static_cast<std::int64_t>(cycles >= 0.0 ? (cycles + 0.5) : (cycles - 0.5));
    double r = d - static_cast<double>(q) * kTwoPiD;
    if (r < 0.0) {
        r = -r;
    }
    double sign = 1.0;
    if (r > kHalfPiD) {
        r = kPiD - r;
        sign = -1.0;
    }

    const double r2 = r * r;
    const double poly =
        1.0 + r2 * (-0.5
            + r2 * ( 1.0 / 24.0
            + r2 * (-1.0 / 720.0
            + r2 * ( 1.0 / 40320.0
            + r2 * (-1.0 / 3628800.0
            + r2 * ( 1.0 / 479001600.0
            + r2 * (-1.0 / 87178291200.0)))))));
    return static_cast<float>(sign * poly);
}

[[nodiscard]] inline float tanf(float x) noexcept {
    const float c = cosf(x);
    const float s = sinf(x);
    if (absf(c) < 1e-12f) {
        return (s >= 0.0f) ? 1e12f : -1e12f;
    }
    return s / c;
}

[[nodiscard]] inline float powf(float base, float exponent) noexcept {
    if (exponent == 0.0f) {
        return 1.0f;
    }
    if (!isFinite(base) || !isFinite(exponent) || base <= 0.0f) {
        return 0.0f;
    }
    if (base == 1.0f) {
        return 1.0f;
    }
    if (exponent == 1.0f) {
        return base;
    }

    std::int32_t expBiasAdjust = 0;
    if (base < 1.17549435e-38f) {
        base *= 16777216.0f; // 2^24
        expBiasAdjust = -24;
    }

    const std::uint32_t u = bitCastU32(base);
    const std::int32_t e = static_cast<std::int32_t>((u >> 23) & 0xFFu) - 127 + expBiasAdjust;
    const float mf = bitCastF32((u & 0x007FFFFFu) | 0x3F800000u);

    const double m = static_cast<double>(mf);
    const double y = (m - 1.0) / (m + 1.0);
    const double y2 = y * y;
    const double lnM = 2.0 * y * (
        1.0 + y2 * (1.0 / 3.0
            + y2 * (1.0 / 5.0
            + y2 * (1.0 / 7.0
            + y2 * (1.0 / 9.0
            + y2 * (1.0 / 11.0
            + y2 * (1.0 / 13.0)))))));

    constexpr double kLn2 = 0.69314718055994530941723212145818;
    const double lnBase = lnM + static_cast<double>(e) * kLn2;
    const double t = (static_cast<double>(exponent) * lnBase) / kLn2;

    if (t < -126.0) {
        return 0.0f;
    }
    if (t > 127.0) {
        return 3.402823466e+38f;
    }

    const std::int32_t n = static_cast<std::int32_t>(t >= 0.0 ? (t + 0.5) : (t - 0.5));
    const double f = (t - static_cast<double>(n)) * kLn2;
    const double ef =
        1.0 + f * (1.0
            + f * (0.5
            + f * (1.0 / 6.0
            + f * (1.0 / 24.0
            + f * (1.0 / 120.0
            + f * (1.0 / 720.0
            + f * (1.0 / 5040.0
            + f * (1.0 / 40320.0))))))));

    const float pow2n = bitCastF32(static_cast<std::uint32_t>(n + 127) << 23);
    return static_cast<float>(ef * static_cast<double>(pow2n));
}

} // namespace math

// ============================================================================
// 2. BGRA32 Pixel Packing & Exact Fixed-Point Alpha Arithmetic
//    Little-endian word layout: 0xAARRGGBB (memory bytes: [B, G, R, A])
//    Matches Windows DIB / DXGI_FORMAT_B8G8R8A8_UNORM / UEFI GOP BGRX8.
// ============================================================================

[[nodiscard]] constexpr std::uint32_t packBGRA(
    std::uint8_t b, std::uint8_t g, std::uint8_t r, std::uint8_t a = 255u) noexcept {
    return (static_cast<std::uint32_t>(a) << 24) |
           (static_cast<std::uint32_t>(r) << 16) |
           (static_cast<std::uint32_t>(g) << 8)  |
            static_cast<std::uint32_t>(b);
}

[[nodiscard]] constexpr std::uint32_t packRGBA(
    std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a = 255u) noexcept {
    return packBGRA(b, g, r, a);
}

[[nodiscard]] constexpr std::uint8_t unpackB(std::uint32_t px) noexcept {
    return static_cast<std::uint8_t>(px & 0xFFu);
}

[[nodiscard]] constexpr std::uint8_t unpackG(std::uint32_t px) noexcept {
    return static_cast<std::uint8_t>((px >> 8) & 0xFFu);
}

[[nodiscard]] constexpr std::uint8_t unpackR(std::uint32_t px) noexcept {
    return static_cast<std::uint8_t>((px >> 16) & 0xFFu);
}

[[nodiscard]] constexpr std::uint8_t unpackA(std::uint32_t px) noexcept {
    return static_cast<std::uint8_t>((px >> 24) & 0xFFu);
}

// Exact round-to-nearest division by 255 for all x in [0, 65025].
[[nodiscard]] constexpr std::uint32_t div255(std::uint32_t x) noexcept {
    return (x + 128u + ((x + 128u) >> 8)) >> 8;
}

[[nodiscard]] constexpr std::uint8_t clampU8(std::uint32_t v) noexcept {
    return (v > 255u) ? static_cast<std::uint8_t>(255u) : static_cast<std::uint8_t>(v);
}

[[nodiscard]] constexpr std::uint32_t premultiplyBGRA(std::uint32_t straightBGRA) noexcept {
    const std::uint32_t a = unpackA(straightBGRA);
    if (a == 255u) {
        return straightBGRA;
    }
    if (a == 0u) {
        return 0u;
    }
    const std::uint32_t b = div255(static_cast<std::uint32_t>(unpackB(straightBGRA)) * a);
    const std::uint32_t g = div255(static_cast<std::uint32_t>(unpackG(straightBGRA)) * a);
    const std::uint32_t r = div255(static_cast<std::uint32_t>(unpackR(straightBGRA)) * a);
    return packBGRA(static_cast<std::uint8_t>(b),
                    static_cast<std::uint8_t>(g),
                    static_cast<std::uint8_t>(r),
                    static_cast<std::uint8_t>(a));
}

[[nodiscard]] constexpr std::uint32_t unpremultiplyBGRA(std::uint32_t premulBGRA) noexcept {
    const std::uint32_t a = unpackA(premulBGRA);
    if (a == 255u) {
        return premulBGRA;
    }
    if (a == 0u) {
        return 0u;
    }
    const std::uint32_t half = a >> 1;
    const std::uint32_t b = (static_cast<std::uint32_t>(unpackB(premulBGRA)) * 255u + half) / a;
    const std::uint32_t g = (static_cast<std::uint32_t>(unpackG(premulBGRA)) * 255u + half) / a;
    const std::uint32_t r = (static_cast<std::uint32_t>(unpackR(premulBGRA)) * 255u + half) / a;
    return packBGRA(clampU8(b), clampU8(g), clampU8(r), static_cast<std::uint8_t>(a));
}

enum class AlphaMode : std::uint8_t {
    Straight      = 0,
    Premultiplied = 1
};

// Exact Porter-Duff SrcOver for Premultiplied BGRA32:
//   C_out = C_s + C_d * (1 - A_s)
//   A_out = A_s + A_d * (1 - A_s)
[[nodiscard]] constexpr std::uint32_t blendSrcOverPremul(
    std::uint32_t dstBGRA, std::uint32_t srcBGRA) noexcept {
    const std::uint32_t sa = unpackA(srcBGRA);
    if (sa == 0u && (srcBGRA & 0x00FFFFFFu) == 0u) {
        return dstBGRA;
    }
    if (sa == 255u) {
        return srcBGRA;
    }
    const std::uint32_t invSa = 255u - sa;
    const std::uint32_t outB = static_cast<std::uint32_t>(unpackB(srcBGRA)) +
                               div255(static_cast<std::uint32_t>(unpackB(dstBGRA)) * invSa);
    const std::uint32_t outG = static_cast<std::uint32_t>(unpackG(srcBGRA)) +
                               div255(static_cast<std::uint32_t>(unpackG(dstBGRA)) * invSa);
    const std::uint32_t outR = static_cast<std::uint32_t>(unpackR(srcBGRA)) +
                               div255(static_cast<std::uint32_t>(unpackR(dstBGRA)) * invSa);
    const std::uint32_t outA = sa + div255(static_cast<std::uint32_t>(unpackA(dstBGRA)) * invSa);
    return packBGRA(clampU8(outB), clampU8(outG), clampU8(outR), clampU8(outA));
}

// Exact Porter-Duff SrcOver for Straight BGRA32:
//   A_out = A_s + A_d * (1 - A_s)
//   C_out = (C_s * A_s + C_d * A_d * (1 - A_s)) / A_out
[[nodiscard]] constexpr std::uint32_t blendSrcOverStraight(
    std::uint32_t dstBGRA, std::uint32_t srcBGRA) noexcept {
    const std::uint32_t sa = unpackA(srcBGRA);
    if (sa == 0u) {
        return dstBGRA;
    }
    if (sa == 255u) {
        return srcBGRA;
    }
    const std::uint32_t da = unpackA(dstBGRA);
    if (da == 0u) {
        return srcBGRA;
    }
    const std::uint32_t invSa = 255u - sa;
    if (da == 255u) {
        const std::uint32_t outB = div255(static_cast<std::uint32_t>(unpackB(srcBGRA)) * sa +
                                          static_cast<std::uint32_t>(unpackB(dstBGRA)) * invSa);
        const std::uint32_t outG = div255(static_cast<std::uint32_t>(unpackG(srcBGRA)) * sa +
                                          static_cast<std::uint32_t>(unpackG(dstBGRA)) * invSa);
        const std::uint32_t outR = div255(static_cast<std::uint32_t>(unpackR(srcBGRA)) * sa +
                                          static_cast<std::uint32_t>(unpackR(dstBGRA)) * invSa);
        return packBGRA(static_cast<std::uint8_t>(outB),
                        static_cast<std::uint8_t>(outG),
                        static_cast<std::uint8_t>(outR),
                        255u);
    }

    const std::uint32_t sa255 = sa * 255u;
    const std::uint32_t daInv = da * invSa;
    const std::uint32_t aOut255 = sa255 + daInv; // in [1, 65025]
    const std::uint32_t half = aOut255 >> 1;

    const std::uint32_t outB = (static_cast<std::uint32_t>(unpackB(srcBGRA)) * sa255 +
                                static_cast<std::uint32_t>(unpackB(dstBGRA)) * daInv + half) / aOut255;
    const std::uint32_t outG = (static_cast<std::uint32_t>(unpackG(srcBGRA)) * sa255 +
                                static_cast<std::uint32_t>(unpackG(dstBGRA)) * daInv + half) / aOut255;
    const std::uint32_t outR = (static_cast<std::uint32_t>(unpackR(srcBGRA)) * sa255 +
                                static_cast<std::uint32_t>(unpackR(dstBGRA)) * daInv + half) / aOut255;
    const std::uint32_t outA = div255(aOut255);
    return packBGRA(clampU8(outB), clampU8(outG), clampU8(outR), clampU8(outA));
}

[[nodiscard]] constexpr std::uint32_t blendSrcOver(
    std::uint32_t dstBGRA, std::uint32_t srcBGRA, AlphaMode mode = AlphaMode::Straight) noexcept {
    return (mode == AlphaMode::Premultiplied)
        ? blendSrcOverPremul(dstBGRA, srcBGRA)
        : blendSrcOverStraight(dstBGRA, srcBGRA);
}

// ============================================================================
// 2b. Scalar & Guarded SSE2 Row Kernels (Exact Bit-for-Bit Parity, Zero-Heap)
// ============================================================================

namespace detail {

[[nodiscard]] constexpr bool isConstantEvaluated() noexcept {
#if defined(__cpp_if_consteval) && __cpp_if_consteval >= 202106L
    if consteval {
        return true;
    } else {
        return false;
    }
#else
    return __builtin_is_constant_evaluated();
#endif
}

namespace scalar {

constexpr void fillRowU32(std::uint32_t* dst, std::uint32_t count, std::uint32_t val) noexcept {
    for (std::uint32_t i = 0u; i < count; ++i) {
        dst[i] = val;
    }
}

inline void fillRowF32(float* dst, std::uint32_t count, float val) noexcept {
    for (std::uint32_t i = 0u; i < count; ++i) {
        dst[i] = val;
    }
}

inline void blendRowPremul(std::uint32_t* row, std::uint32_t count, std::uint32_t srcBGRA) noexcept {
    for (std::uint32_t i = 0u; i < count; ++i) {
        row[i] = blendSrcOverPremul(row[i], srcBGRA);
    }
}

inline void blendRowStraight(std::uint32_t* row, std::uint32_t count, std::uint32_t srcBGRA) noexcept {
    for (std::uint32_t i = 0u; i < count; ++i) {
        row[i] = blendSrcOverStraight(row[i], srcBGRA);
    }
}

inline void applyMicaLumaRow(
    std::uint32_t* row,
    std::uint32_t count,
    std::uint32_t tintLuma,
    std::uint32_t lumaOp) noexcept {
    const std::uint32_t invLumaOp = 255u - lumaOp;
    const std::uint32_t lumaTerm = tintLuma * lumaOp;
    for (std::uint32_t i = 0u; i < count; ++i) {
        const std::uint32_t px = row[i];
        const std::uint32_t b   = div255(static_cast<std::uint32_t>(unpackB(px)) * invLumaOp + lumaTerm);
        const std::uint32_t g   = div255(static_cast<std::uint32_t>(unpackG(px)) * invLumaOp + lumaTerm);
        const std::uint32_t rCh = div255(static_cast<std::uint32_t>(unpackR(px)) * invLumaOp + lumaTerm);
        row[i] = packBGRA(static_cast<std::uint8_t>(b),
                          static_cast<std::uint8_t>(g),
                          static_cast<std::uint8_t>(rCh),
                          unpackA(px));
    }
}

inline void applyMicaLumaTintRow(
    std::uint32_t* row,
    std::uint32_t count,
    std::uint32_t tintLuma,
    std::uint32_t lumaOp,
    std::uint32_t tintBGRA,
    AlphaMode tintMode) noexcept {
    const std::uint32_t invLumaOp = 255u - lumaOp;
    const std::uint32_t lumaTerm = tintLuma * lumaOp;
    for (std::uint32_t i = 0u; i < count; ++i) {
        std::uint32_t px = row[i];
        const std::uint32_t b   = div255(static_cast<std::uint32_t>(unpackB(px)) * invLumaOp + lumaTerm);
        const std::uint32_t g   = div255(static_cast<std::uint32_t>(unpackG(px)) * invLumaOp + lumaTerm);
        const std::uint32_t rCh = div255(static_cast<std::uint32_t>(unpackR(px)) * invLumaOp + lumaTerm);
        px = packBGRA(static_cast<std::uint8_t>(b),
                      static_cast<std::uint8_t>(g),
                      static_cast<std::uint8_t>(rCh),
                      unpackA(px));
        row[i] = blendSrcOver(px, tintBGRA, tintMode);
    }
}

inline void blitRowPremul(
    std::uint32_t* dst,
    const std::uint32_t* src,
    std::uint32_t count,
    std::uint8_t opacity,
    bool reverse) noexcept {
    if (opacity == 255u) {
        if (!reverse) {
            for (std::uint32_t x = 0u; x < count; ++x) {
                dst[x] = blendSrcOverPremul(dst[x], src[x]);
            }
        } else {
            for (std::uint32_t x = count; x-- > 0u;) {
                dst[x] = blendSrcOverPremul(dst[x], src[x]);
            }
        }
        return;
    }
    const std::uint32_t op = opacity;
    if (!reverse) {
        for (std::uint32_t x = 0u; x < count; ++x) {
            const std::uint32_t sp = src[x];
            const std::uint32_t scaled = packBGRA(
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackB(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackG(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackR(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackA(sp)) * op)));
            dst[x] = blendSrcOverPremul(dst[x], scaled);
        }
    } else {
        for (std::uint32_t x = count; x-- > 0u;) {
            const std::uint32_t sp = src[x];
            const std::uint32_t scaled = packBGRA(
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackB(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackG(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackR(sp)) * op)),
                static_cast<std::uint8_t>(div255(static_cast<std::uint32_t>(unpackA(sp)) * op)));
            dst[x] = blendSrcOverPremul(dst[x], scaled);
        }
    }
}

inline void blitRowStraight(
    std::uint32_t* dst,
    const std::uint32_t* src,
    std::uint32_t count,
    std::uint8_t opacity,
    bool reverse) noexcept {
    if (opacity == 255u) {
        if (!reverse) {
            for (std::uint32_t x = 0u; x < count; ++x) {
                dst[x] = blendSrcOverStraight(dst[x], src[x]);
            }
        } else {
            for (std::uint32_t x = count; x-- > 0u;) {
                dst[x] = blendSrcOverStraight(dst[x], src[x]);
            }
        }
        return;
    }
    const std::uint32_t op = opacity;
    if (!reverse) {
        for (std::uint32_t x = 0u; x < count; ++x) {
            const std::uint32_t sp = src[x];
            const std::uint32_t sa = div255(static_cast<std::uint32_t>(unpackA(sp)) * op);
            const std::uint32_t scaled = (sp & 0x00FFFFFFu) | (sa << 24);
            dst[x] = blendSrcOverStraight(dst[x], scaled);
        }
    } else {
        for (std::uint32_t x = count; x-- > 0u;) {
            const std::uint32_t sp = src[x];
            const std::uint32_t sa = div255(static_cast<std::uint32_t>(unpackA(sp)) * op);
            const std::uint32_t scaled = (sp & 0x00FFFFFFu) | (sa << 24);
            dst[x] = blendSrcOverStraight(dst[x], scaled);
        }
    }
}

} // namespace scalar

#if PRISMX_RT_HAS_SSE2
namespace simd {

#if defined(__GNUC__) || defined(__clang__)
using UnalignedM128iPtr      = __m128i_u*;
using ConstUnalignedM128iPtr = const __m128i_u*;
#else
using UnalignedM128iPtr      = __m128i*;
using ConstUnalignedM128iPtr = const __m128i*;
#endif

[[nodiscard]] inline __m128i loadU128(const std::uint32_t* p) noexcept {
    return _mm_loadu_si128(reinterpret_cast<ConstUnalignedM128iPtr>(p));
}

inline void storeU128(std::uint32_t* p, __m128i v) noexcept {
    _mm_storeu_si128(reinterpret_cast<UnalignedM128iPtr>(p), v);
}

// Exact round-to-nearest division by 255 for 8 unsigned 16-bit lanes in [0, 65025].
// Matches scalar div255(x) = (x + 128 + ((x + 128) >> 8)) >> 8 bit-for-bit.
[[nodiscard]] inline __m128i div255Epu16(__m128i x) noexcept {
    const __m128i c128 = _mm_set1_epi16(128);
    const __m128i t = _mm_add_epi16(x, c128);
    return _mm_srli_epi16(_mm_add_epi16(t, _mm_srli_epi16(t, 8)), 8);
}

inline void fillRowU32(std::uint32_t* dst, std::uint32_t count, std::uint32_t val) noexcept {
    const __m128i v = _mm_set1_epi32(static_cast<int>(val));
    std::uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        storeU128(dst + i, v);
    }
    for (; i < count; ++i) {
        dst[i] = val;
    }
}

inline void fillRowF32(float* dst, std::uint32_t count, float val) noexcept {
    const __m128 v = _mm_set1_ps(val);
    std::uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        _mm_storeu_ps(dst + i, v);
    }
    for (; i < count; ++i) {
        dst[i] = val;
    }
}

inline void blendRowPremul(std::uint32_t* row, std::uint32_t count, std::uint32_t srcBGRA) noexcept {
    const std::uint32_t sa = unpackA(srcBGRA);
    const std::uint32_t invSa = 255u - sa;

    const __m128i zero    = _mm_setzero_si128();
    const __m128i src4    = _mm_set1_epi32(static_cast<int>(srcBGRA));
    const __m128i src16   = _mm_unpacklo_epi8(src4, zero);
    const __m128i invSa16 = _mm_set1_epi16(static_cast<short>(invSa));

    std::uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const __m128i dst4  = loadU128(row + i);
        const __m128i dstLo = _mm_unpacklo_epi8(dst4, zero);
        const __m128i dstHi = _mm_unpackhi_epi8(dst4, zero);

        const __m128i scaledLo = div255Epu16(_mm_mullo_epi16(dstLo, invSa16));
        const __m128i scaledHi = div255Epu16(_mm_mullo_epi16(dstHi, invSa16));

        const __m128i outLo = _mm_add_epi16(src16, scaledLo);
        const __m128i outHi = _mm_add_epi16(src16, scaledHi);

        // Signed 16-bit values in [0, 510] saturate cleanly to [0, 255], matching clampU8 bit-for-bit.
        storeU128(row + i, _mm_packus_epi16(outLo, outHi));
    }
    for (; i < count; ++i) {
        row[i] = blendSrcOverPremul(row[i], srcBGRA);
    }
}

inline void blendRowStraight(std::uint32_t* row, std::uint32_t count, std::uint32_t srcBGRA) noexcept {
    const std::uint32_t sa = unpackA(srcBGRA);
    const std::uint32_t invSa = 255u - sa;

    const __m128i zero      = _mm_setzero_si128();
    const __m128i src4      = _mm_set1_epi32(static_cast<int>(srcBGRA));
    const __m128i alphaMask = _mm_set1_epi32(static_cast<int>(0xFF000000u));
    const __m128i invSa16   = _mm_set1_epi16(static_cast<short>(invSa));

    const std::uint16_t sB = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackB(srcBGRA)) * sa);
    const std::uint16_t sG = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackG(srcBGRA)) * sa);
    const std::uint16_t sR = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackR(srcBGRA)) * sa);
    const std::uint16_t sA = static_cast<std::uint16_t>(255u * sa);
    const __m128i srcMulSa16 = _mm_set_epi16(
        static_cast<short>(sA), static_cast<short>(sR), static_cast<short>(sG), static_cast<short>(sB),
        static_cast<short>(sA), static_cast<short>(sR), static_cast<short>(sG), static_cast<short>(sB));

    std::uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const __m128i dst4      = loadU128(row + i);
        const __m128i dstAlphas = _mm_and_si128(dst4, alphaMask);
        if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, alphaMask)) == 0xFFFF) {
            const __m128i dstLo = _mm_unpacklo_epi8(dst4, zero);
            const __m128i dstHi = _mm_unpackhi_epi8(dst4, zero);

            const __m128i sumLo = _mm_add_epi16(srcMulSa16, _mm_mullo_epi16(dstLo, invSa16));
            const __m128i sumHi = _mm_add_epi16(srcMulSa16, _mm_mullo_epi16(dstHi, invSa16));

            const __m128i outLo = div255Epu16(sumLo);
            const __m128i outHi = div255Epu16(sumHi);
            storeU128(row + i, _mm_packus_epi16(outLo, outHi));
        } else if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, zero)) == 0xFFFF) {
            storeU128(row + i, src4);
        } else {
            row[i + 0u] = blendSrcOverStraight(row[i + 0u], srcBGRA);
            row[i + 1u] = blendSrcOverStraight(row[i + 1u], srcBGRA);
            row[i + 2u] = blendSrcOverStraight(row[i + 2u], srcBGRA);
            row[i + 3u] = blendSrcOverStraight(row[i + 3u], srcBGRA);
        }
    }
    for (; i < count; ++i) {
        row[i] = blendSrcOverStraight(row[i], srcBGRA);
    }
}

// Exact 4-pixel-wide SSE2 Mica luminosity pass:
//   B,G,R = div255(c * (255 - lumaOp) + tintLuma * lumaOp)
//   A     = unchanged (div255(a * 255 + 0) == a for all a in [0, 255])
inline void applyMicaLumaRow(
    std::uint32_t* row,
    std::uint32_t count,
    std::uint32_t tintLuma,
    std::uint32_t lumaOp) noexcept {
    const std::uint32_t invLumaOp = 255u - lumaOp;
    const std::uint16_t inv16     = static_cast<std::uint16_t>(invLumaOp);
    const std::uint16_t term16    = static_cast<std::uint16_t>(tintLuma * lumaOp);

    const __m128i zero      = _mm_setzero_si128();
    const __m128i lumaMul16 = _mm_set_epi16(
        255, static_cast<short>(inv16), static_cast<short>(inv16), static_cast<short>(inv16),
        255, static_cast<short>(inv16), static_cast<short>(inv16), static_cast<short>(inv16));
    const __m128i lumaAdd16 = _mm_set_epi16(
        0, static_cast<short>(term16), static_cast<short>(term16), static_cast<short>(term16),
        0, static_cast<short>(term16), static_cast<short>(term16), static_cast<short>(term16));

    std::uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const __m128i dst4   = loadU128(row + i);
        const __m128i dstLo  = _mm_unpacklo_epi8(dst4, zero);
        const __m128i dstHi  = _mm_unpackhi_epi8(dst4, zero);

        const __m128i lumaLo = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstLo, lumaMul16), lumaAdd16));
        const __m128i lumaHi = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstHi, lumaMul16), lumaAdd16));
        storeU128(row + i, _mm_packus_epi16(lumaLo, lumaHi));
    }
    if (i < count) {
        scalar::applyMicaLumaRow(row + i, count - i, tintLuma, lumaOp);
    }
}

// Exact 4-pixel-wide fused SSE2 Mica luminosity + tint blend pass:
//   Stage 1: B,G,R = div255(c * (255 - lumaOp) + tintLuma * lumaOp), A unchanged
//   Stage 2: blendSrcOver(lumaPx, tintBGRA, tintMode)
// Zero intermediate memory writes; bit-exact with scalar::applyMicaLumaTintRow
// across all 256 alpha/luminosity levels and all destination alpha layouts.
inline void applyMicaLumaTintRow(
    std::uint32_t* row,
    std::uint32_t count,
    std::uint32_t tintLuma,
    std::uint32_t lumaOp,
    std::uint32_t tintBGRA,
    AlphaMode tintMode) noexcept {
    const std::uint32_t sa = unpackA(tintBGRA);
    if (sa == 255u) {
        fillRowU32(row, count, tintBGRA);
        return;
    }
    if (sa == 0u && (tintMode == AlphaMode::Straight || (tintBGRA & 0x00FFFFFFu) == 0u)) {
        applyMicaLumaRow(row, count, tintLuma, lumaOp);
        return;
    }

    const std::uint32_t invLumaOp = 255u - lumaOp;
    const std::uint16_t inv16     = static_cast<std::uint16_t>(invLumaOp);
    const std::uint16_t term16    = static_cast<std::uint16_t>(tintLuma * lumaOp);

    const __m128i zero      = _mm_setzero_si128();
    const __m128i lumaMul16 = _mm_set_epi16(
        255, static_cast<short>(inv16), static_cast<short>(inv16), static_cast<short>(inv16),
        255, static_cast<short>(inv16), static_cast<short>(inv16), static_cast<short>(inv16));
    const __m128i lumaAdd16 = _mm_set_epi16(
        0, static_cast<short>(term16), static_cast<short>(term16), static_cast<short>(term16),
        0, static_cast<short>(term16), static_cast<short>(term16), static_cast<short>(term16));

    const std::uint32_t invSa = 255u - sa;
    const __m128i invSa16     = _mm_set1_epi16(static_cast<short>(invSa));
    const __m128i src4        = _mm_set1_epi32(static_cast<int>(tintBGRA));

    std::uint32_t i = 0u;
    if (tintMode == AlphaMode::Premultiplied) {
        const __m128i src16 = _mm_unpacklo_epi8(src4, zero);
        for (; i + 4u <= count; i += 4u) {
            const __m128i dst4   = loadU128(row + i);
            const __m128i dstLo  = _mm_unpacklo_epi8(dst4, zero);
            const __m128i dstHi  = _mm_unpackhi_epi8(dst4, zero);

            const __m128i lumaLo = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstLo, lumaMul16), lumaAdd16));
            const __m128i lumaHi = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstHi, lumaMul16), lumaAdd16));

            const __m128i outLo  = _mm_add_epi16(src16, div255Epu16(_mm_mullo_epi16(lumaLo, invSa16)));
            const __m128i outHi  = _mm_add_epi16(src16, div255Epu16(_mm_mullo_epi16(lumaHi, invSa16)));
            storeU128(row + i, _mm_packus_epi16(outLo, outHi));
        }
    } else {
        const __m128i alphaMask = _mm_set1_epi32(static_cast<int>(0xFF000000u));
        const std::uint16_t sB  = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackB(tintBGRA)) * sa);
        const std::uint16_t sG  = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackG(tintBGRA)) * sa);
        const std::uint16_t sR  = static_cast<std::uint16_t>(static_cast<std::uint32_t>(unpackR(tintBGRA)) * sa);
        const std::uint16_t sA  = static_cast<std::uint16_t>(255u * sa);
        const __m128i srcMulSa16 = _mm_set_epi16(
            static_cast<short>(sA), static_cast<short>(sR), static_cast<short>(sG), static_cast<short>(sB),
            static_cast<short>(sA), static_cast<short>(sR), static_cast<short>(sG), static_cast<short>(sB));

        for (; i + 4u <= count; i += 4u) {
            const __m128i dst4      = loadU128(row + i);
            const __m128i dstAlphas = _mm_and_si128(dst4, alphaMask);
            if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, zero)) == 0xFFFF) {
                storeU128(row + i, src4);
                continue;
            }
            const __m128i dstLo  = _mm_unpacklo_epi8(dst4, zero);
            const __m128i dstHi  = _mm_unpackhi_epi8(dst4, zero);
            const __m128i lumaLo = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstLo, lumaMul16), lumaAdd16));
            const __m128i lumaHi = div255Epu16(_mm_add_epi16(_mm_mullo_epi16(dstHi, lumaMul16), lumaAdd16));

            if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, alphaMask)) == 0xFFFF) {
                const __m128i sumLo = _mm_add_epi16(srcMulSa16, _mm_mullo_epi16(lumaLo, invSa16));
                const __m128i sumHi = _mm_add_epi16(srcMulSa16, _mm_mullo_epi16(lumaHi, invSa16));
                storeU128(row + i, _mm_packus_epi16(div255Epu16(sumLo), div255Epu16(sumHi)));
            } else {
                alignas(16) std::uint32_t tmp[4];
                storeU128(tmp, _mm_packus_epi16(lumaLo, lumaHi));
                row[i + 0u] = blendSrcOverStraight(tmp[0], tintBGRA);
                row[i + 1u] = blendSrcOverStraight(tmp[1], tintBGRA);
                row[i + 2u] = blendSrcOverStraight(tmp[2], tintBGRA);
                row[i + 3u] = blendSrcOverStraight(tmp[3], tintBGRA);
            }
        }
    }

    if (i < count) {
        scalar::applyMicaLumaTintRow(row + i, count - i, tintLuma, lumaOp, tintBGRA, tintMode);
    }
}

// Exact Granlund-Montgomery unsigned 16-bit constant division floor(x / win)
// for all odd win = 2*r + 1 (r in [1, 127]) and all x in [0, 255*win + r].
// Exhaustively bit-exact with scalar (sum + r) / (2*r + 1) across all radii 1..127.
struct DivWinMagic16 {
    std::uint16_t mExt;
    std::uint32_t shift;
};

[[nodiscard]] constexpr DivWinMagic16 makeDivWinMagic16(std::uint32_t radius) noexcept {
    const std::uint32_t win = 2u * radius + 1u;
    std::uint32_t k = 0u;
    while ((1u << (k + 1u)) <= win) {
        ++k;
    }
    const std::uint64_t num   = (static_cast<std::uint64_t>(1u) << (17u + k)) + static_cast<std::uint64_t>(win - 1u);
    const std::uint64_t mFull = num / static_cast<std::uint64_t>(win);
    return DivWinMagic16{ static_cast<std::uint16_t>(mFull - 65536u), k };
}

[[nodiscard]] inline __m128i divConstEpu16(__m128i x, __m128i mExt16, __m128i shiftVec) noexcept {
    const __m128i t1   = _mm_mulhi_epu16(x, mExt16);
    const __m128i diff = _mm_srli_epi16(_mm_sub_epi16(x, t1), 1);
    return _mm_srl_epi16(_mm_add_epi16(diff, t1), shiftVec);
}

inline constexpr std::uint32_t kMaxSse2BoxBlurRadius = 127u;

// SSE2 2-row simultaneous horizontal box blur (8 unsigned 16-bit channels per vector).
// Zero heap allocations (1024-byte stack ring buffer); bit-exact with scalar boxBlur.
inline void boxBlurHorizontalPair(
    std::uint32_t* row0,
    std::uint32_t* row1,
    std::uint32_t len,
    std::uint32_t radius) noexcept {
    std::uint32_t ring[2u * (kMaxSse2BoxBlurRadius + 1u)]{};
    const std::uint32_t ringMod = radius + 1u;

    const __m128i zero      = _mm_setzero_si128();
    const __m128i rPlus1    = _mm_set1_epi16(static_cast<short>(radius + 1u));
    const __m128i halfWin16 = _mm_set1_epi16(static_cast<short>(radius));
    const DivWinMagic16 mag = makeDivWinMagic16(radius);
    const __m128i mExt16    = _mm_set1_epi16(static_cast<short>(mag.mExt));
    const __m128i shiftVec  = _mm_cvtsi32_si128(static_cast<int>(mag.shift));

    auto unpackPair = [&](std::uint32_t p0, std::uint32_t p1) noexcept -> __m128i {
        return _mm_unpacklo_epi8(
            _mm_set_epi32(0, 0, static_cast<int>(p1), static_cast<int>(p0)), zero);
    };

    const __m128i first16 = unpackPair(row0[0], row1[0]);
    const __m128i last16  = unpackPair(row0[len - 1u], row1[len - 1u]);

    __m128i sum16 = _mm_mullo_epi16(first16, rPlus1);
    for (std::uint32_t k = 1u; k <= radius; ++k) {
        const __m128i in16 = (k < len) ? unpackPair(row0[k], row1[k]) : last16;
        sum16 = _mm_add_epi16(sum16, in16);
    }

    std::uint32_t curSlot = 0u;
    std::uint32_t outSlot = 1u;
    for (std::uint32_t i = 0u; i < len; ++i) {
        const std::uint32_t orig0 = row0[i];
        const std::uint32_t orig1 = row1[i];

        const __m128i q16    = divConstEpu16(_mm_add_epi16(sum16, halfWin16), mExt16, shiftVec);
        const __m128i packed = _mm_packus_epi16(q16, zero);
        row0[i] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(packed));
        row1[i] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(packed, 4)));

        __m128i out16;
        if (i <= radius) {
            out16 = first16;
        } else {
            out16 = unpackPair(ring[outSlot * 2u + 0u], ring[outSlot * 2u + 1u]);
            if (++outSlot == ringMod) {
                outSlot = 0u;
            }
        }
        ring[curSlot * 2u + 0u] = orig0;
        ring[curSlot * 2u + 1u] = orig1;
        if (++curSlot == ringMod) {
            curSlot = 0u;
        }

        const std::size_t inIdx = static_cast<std::size_t>(i) + radius + 1u;
        const __m128i in16 = (inIdx >= static_cast<std::size_t>(len - 1u))
            ? last16
            : unpackPair(row0[inIdx], row1[inIdx]);

        sum16 = _mm_add_epi16(_mm_sub_epi16(sum16, out16), in16);
    }
}

// SSE2 single-line box blur (handles odd trailing row or trailing single column).
inline void boxBlurLineSingle(
    std::uint32_t* line,
    std::size_t stride,
    std::uint32_t len,
    std::uint32_t radius) noexcept {
    std::uint32_t ring[kMaxSse2BoxBlurRadius + 1u]{};
    const std::uint32_t ringMod = radius + 1u;

    const __m128i zero      = _mm_setzero_si128();
    const __m128i rPlus1    = _mm_set1_epi16(static_cast<short>(radius + 1u));
    const __m128i halfWin16 = _mm_set1_epi16(static_cast<short>(radius));
    const DivWinMagic16 mag = makeDivWinMagic16(radius);
    const __m128i mExt16    = _mm_set1_epi16(static_cast<short>(mag.mExt));
    const __m128i shiftVec  = _mm_cvtsi32_si128(static_cast<int>(mag.shift));

    auto unpackOne = [&](std::uint32_t px) noexcept -> __m128i {
        return _mm_unpacklo_epi8(_mm_cvtsi32_si128(static_cast<int>(px)), zero);
    };

    const __m128i first16 = unpackOne(line[0]);
    const __m128i last16  = unpackOne(line[static_cast<std::size_t>(len - 1u) * stride]);

    __m128i sum16 = _mm_mullo_epi16(first16, rPlus1);
    for (std::uint32_t k = 1u; k <= radius; ++k) {
        const __m128i in16 = (k < len)
            ? unpackOne(line[static_cast<std::size_t>(k) * stride])
            : last16;
        sum16 = _mm_add_epi16(sum16, in16);
    }

    std::uint32_t curSlot = 0u;
    std::uint32_t outSlot = 1u;
    for (std::uint32_t i = 0u; i < len; ++i) {
        std::uint32_t& slot = line[static_cast<std::size_t>(i) * stride];
        const std::uint32_t orig = slot;

        const __m128i q16 = divConstEpu16(_mm_add_epi16(sum16, halfWin16), mExt16, shiftVec);
        slot = static_cast<std::uint32_t>(_mm_cvtsi128_si32(_mm_packus_epi16(q16, zero)));

        __m128i out16;
        if (i <= radius) {
            out16 = first16;
        } else {
            out16 = unpackOne(ring[outSlot]);
            if (++outSlot == ringMod) {
                outSlot = 0u;
            }
        }
        ring[curSlot] = orig;
        if (++curSlot == ringMod) {
            curSlot = 0u;
        }

        const std::size_t inIdx = static_cast<std::size_t>(i) + radius + 1u;
        const __m128i in16 = (inIdx >= static_cast<std::size_t>(len - 1u))
            ? last16
            : unpackOne(line[inIdx * stride]);

        sum16 = _mm_add_epi16(_mm_sub_epi16(sum16, out16), in16);
    }
}

// SSE2 4-column simultaneous vertical box blur (16 channels per step with contiguous 16B loads).
// Zero heap allocations (2048-byte stack ring buffer); bit-exact with scalar boxBlur.
inline void boxBlurVerticalQuad(
    std::uint32_t* baseCol,
    std::size_t pitchPixels,
    std::uint32_t len,
    std::uint32_t radius) noexcept {
    alignas(16) std::uint32_t ring[4u * (kMaxSse2BoxBlurRadius + 1u)]{};
    const std::uint32_t ringMod = radius + 1u;

    const __m128i zero      = _mm_setzero_si128();
    const __m128i rPlus1    = _mm_set1_epi16(static_cast<short>(radius + 1u));
    const __m128i halfWin16 = _mm_set1_epi16(static_cast<short>(radius));
    const DivWinMagic16 mag = makeDivWinMagic16(radius);
    const __m128i mExt16    = _mm_set1_epi16(static_cast<short>(mag.mExt));
    const __m128i shiftVec  = _mm_cvtsi32_si128(static_cast<int>(mag.shift));

    const __m128i first4  = loadU128(baseCol);
    const __m128i last4   = loadU128(baseCol + static_cast<std::size_t>(len - 1u) * pitchPixels);
    const __m128i firstLo = _mm_unpacklo_epi8(first4, zero);
    const __m128i firstHi = _mm_unpackhi_epi8(first4, zero);
    const __m128i lastLo  = _mm_unpacklo_epi8(last4, zero);
    const __m128i lastHi  = _mm_unpackhi_epi8(last4, zero);

    __m128i sumLo = _mm_mullo_epi16(firstLo, rPlus1);
    __m128i sumHi = _mm_mullo_epi16(firstHi, rPlus1);
    for (std::uint32_t k = 1u; k <= radius; ++k) {
        if (k < len) {
            const __m128i px4 = loadU128(baseCol + static_cast<std::size_t>(k) * pitchPixels);
            sumLo = _mm_add_epi16(sumLo, _mm_unpacklo_epi8(px4, zero));
            sumHi = _mm_add_epi16(sumHi, _mm_unpackhi_epi8(px4, zero));
        } else {
            sumLo = _mm_add_epi16(sumLo, lastLo);
            sumHi = _mm_add_epi16(sumHi, lastHi);
        }
    }

    std::uint32_t curSlot = 0u;
    std::uint32_t outSlot = 1u;
    for (std::uint32_t i = 0u; i < len; ++i) {
        std::uint32_t* slot = baseCol + static_cast<std::size_t>(i) * pitchPixels;
        const __m128i orig4 = loadU128(slot);

        const __m128i qLo = divConstEpu16(_mm_add_epi16(sumLo, halfWin16), mExt16, shiftVec);
        const __m128i qHi = divConstEpu16(_mm_add_epi16(sumHi, halfWin16), mExt16, shiftVec);
        storeU128(slot, _mm_packus_epi16(qLo, qHi));

        __m128i outLo;
        __m128i outHi;
        if (i <= radius) {
            outLo = firstLo;
            outHi = firstHi;
        } else {
            const __m128i out4 = loadU128(ring + static_cast<std::size_t>(outSlot) * 4u);
            outLo = _mm_unpacklo_epi8(out4, zero);
            outHi = _mm_unpackhi_epi8(out4, zero);
            if (++outSlot == ringMod) {
                outSlot = 0u;
            }
        }
        storeU128(ring + static_cast<std::size_t>(curSlot) * 4u, orig4);
        if (++curSlot == ringMod) {
            curSlot = 0u;
        }

        const std::size_t inIdx = static_cast<std::size_t>(i) + radius + 1u;
        __m128i inLo;
        __m128i inHi;
        if (inIdx >= static_cast<std::size_t>(len - 1u)) {
            inLo = lastLo;
            inHi = lastHi;
        } else {
            const __m128i in4 = loadU128(baseCol + inIdx * pitchPixels);
            inLo = _mm_unpacklo_epi8(in4, zero);
            inHi = _mm_unpackhi_epi8(in4, zero);
        }

        sumLo = _mm_add_epi16(_mm_sub_epi16(sumLo, outLo), inLo);
        sumHi = _mm_add_epi16(_mm_sub_epi16(sumHi, outHi), inHi);
    }
}

// Pure-SSE2 4-pixel premultiplied SrcOver blit block (bit-exact with blendSrcOverPremul).
[[nodiscard]] inline __m128i blendPremulBlock4(
    __m128i dst4,
    __m128i src4,
    __m128i zero,
    __m128i c255,
    bool scaleOpacity,
    __m128i op16) noexcept {
    __m128i srcLo = _mm_unpacklo_epi8(src4, zero);
    __m128i srcHi = _mm_unpackhi_epi8(src4, zero);
    if (scaleOpacity) {
        srcLo = div255Epu16(_mm_mullo_epi16(srcLo, op16));
        srcHi = div255Epu16(_mm_mullo_epi16(srcHi, op16));
    }
    const __m128i dstLo = _mm_unpacklo_epi8(dst4, zero);
    const __m128i dstHi = _mm_unpackhi_epi8(dst4, zero);

    const __m128i saLo = _mm_shufflehi_epi16(
        _mm_shufflelo_epi16(srcLo, _MM_SHUFFLE(3, 3, 3, 3)), _MM_SHUFFLE(3, 3, 3, 3));
    const __m128i saHi = _mm_shufflehi_epi16(
        _mm_shufflelo_epi16(srcHi, _MM_SHUFFLE(3, 3, 3, 3)), _MM_SHUFFLE(3, 3, 3, 3));
    const __m128i invSaLo = _mm_sub_epi16(c255, saLo);
    const __m128i invSaHi = _mm_sub_epi16(c255, saHi);

    const __m128i outLo = _mm_add_epi16(srcLo, div255Epu16(_mm_mullo_epi16(dstLo, invSaLo)));
    const __m128i outHi = _mm_add_epi16(srcHi, div255Epu16(_mm_mullo_epi16(dstHi, invSaHi)));
    return _mm_packus_epi16(outLo, outHi);
}

inline void blitRowPremul(
    std::uint32_t* dst,
    const std::uint32_t* src,
    std::uint32_t count,
    std::uint8_t opacity,
    bool reverse) noexcept {
    const __m128i zero = _mm_setzero_si128();
    const __m128i c255 = _mm_set1_epi16(255);
    const bool scaleOp = (opacity != 255u);
    const __m128i op16 = _mm_set1_epi16(static_cast<short>(opacity));

    if (!reverse) {
        std::uint32_t i = 0u;
        for (; i + 4u <= count; i += 4u) {
            const __m128i s4 = loadU128(src + i);
            const __m128i d4 = loadU128(dst + i);
            storeU128(dst + i, blendPremulBlock4(d4, s4, zero, c255, scaleOp, op16));
        }
        if (i < count) {
            scalar::blitRowPremul(dst + i, src + i, count - i, opacity, false);
        }
    } else {
        std::uint32_t i = count;
        while (i >= 4u) {
            i -= 4u;
            const __m128i s4 = loadU128(src + i);
            const __m128i d4 = loadU128(dst + i);
            storeU128(dst + i, blendPremulBlock4(d4, s4, zero, c255, scaleOp, op16));
        }
        if (i > 0u) {
            scalar::blitRowPremul(dst, src, i, opacity, true);
        }
    }
}

// Pure-SSE2 4-pixel straight SrcOver blit block (bit-exact with blendSrcOverStraight).
[[nodiscard]] inline __m128i blendStraightBlock4(
    __m128i dst4,
    __m128i src4,
    __m128i zero,
    __m128i c255,
    __m128i alphaMask,
    bool scaleOpacity,
    __m128i opAlphaMul16) noexcept {
    if (scaleOpacity) {
        const __m128i sLo = div255Epu16(_mm_mullo_epi16(_mm_unpacklo_epi8(src4, zero), opAlphaMul16));
        const __m128i sHi = div255Epu16(_mm_mullo_epi16(_mm_unpackhi_epi8(src4, zero), opAlphaMul16));
        src4 = _mm_packus_epi16(sLo, sHi);
    }

    const __m128i srcAlphas = _mm_and_si128(src4, alphaMask);
    if (_mm_movemask_epi8(_mm_cmpeq_epi32(srcAlphas, zero)) == 0xFFFF) {
        return dst4;
    }
    if (_mm_movemask_epi8(_mm_cmpeq_epi32(srcAlphas, alphaMask)) == 0xFFFF) {
        return src4;
    }

    const __m128i dstAlphas = _mm_and_si128(dst4, alphaMask);
    if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, alphaMask)) == 0xFFFF) {
        const __m128i srcLo = _mm_unpacklo_epi8(src4, zero);
        const __m128i srcHi = _mm_unpackhi_epi8(src4, zero);
        const __m128i dstLo = _mm_unpacklo_epi8(dst4, zero);
        const __m128i dstHi = _mm_unpackhi_epi8(dst4, zero);

        const __m128i saLo = _mm_shufflehi_epi16(
            _mm_shufflelo_epi16(srcLo, _MM_SHUFFLE(3, 3, 3, 3)), _MM_SHUFFLE(3, 3, 3, 3));
        const __m128i saHi = _mm_shufflehi_epi16(
            _mm_shufflelo_epi16(srcHi, _MM_SHUFFLE(3, 3, 3, 3)), _MM_SHUFFLE(3, 3, 3, 3));
        const __m128i invSaLo = _mm_sub_epi16(c255, saLo);
        const __m128i invSaHi = _mm_sub_epi16(c255, saHi);

        const __m128i sumLo = _mm_add_epi16(_mm_mullo_epi16(srcLo, saLo), _mm_mullo_epi16(dstLo, invSaLo));
        const __m128i sumHi = _mm_add_epi16(_mm_mullo_epi16(srcHi, saHi), _mm_mullo_epi16(dstHi, invSaHi));
        return _mm_or_si128(_mm_packus_epi16(div255Epu16(sumLo), div255Epu16(sumHi)), alphaMask);
    }

    if (_mm_movemask_epi8(_mm_cmpeq_epi32(dstAlphas, zero)) == 0xFFFF) {
        const __m128i srcZeroMask = _mm_cmpeq_epi32(srcAlphas, zero);
        return _mm_or_si128(_mm_and_si128(srcZeroMask, dst4), _mm_andnot_si128(srcZeroMask, src4));
    }

    alignas(16) std::uint32_t dTmp[4];
    alignas(16) std::uint32_t sTmp[4];
    alignas(16) std::uint32_t oTmp[4];
    storeU128(dTmp, dst4);
    storeU128(sTmp, src4);
    oTmp[0] = blendSrcOverStraight(dTmp[0], sTmp[0]);
    oTmp[1] = blendSrcOverStraight(dTmp[1], sTmp[1]);
    oTmp[2] = blendSrcOverStraight(dTmp[2], sTmp[2]);
    oTmp[3] = blendSrcOverStraight(dTmp[3], sTmp[3]);
    return loadU128(oTmp);
}

inline void blitRowStraight(
    std::uint32_t* dst,
    const std::uint32_t* src,
    std::uint32_t count,
    std::uint8_t opacity,
    bool reverse) noexcept {
    const __m128i zero      = _mm_setzero_si128();
    const __m128i c255      = _mm_set1_epi16(255);
    const __m128i alphaMask = _mm_set1_epi32(static_cast<int>(0xFF000000u));
    const bool scaleOp      = (opacity != 255u);
    const __m128i opAlphaMul16 = _mm_set_epi16(
        static_cast<short>(opacity), 255, 255, 255,
        static_cast<short>(opacity), 255, 255, 255);

    if (!reverse) {
        std::uint32_t i = 0u;
        for (; i + 4u <= count; i += 4u) {
            const __m128i s4 = loadU128(src + i);
            const __m128i d4 = loadU128(dst + i);
            storeU128(dst + i, blendStraightBlock4(d4, s4, zero, c255, alphaMask, scaleOp, opAlphaMul16));
        }
        if (i < count) {
            scalar::blitRowStraight(dst + i, src + i, count - i, opacity, false);
        }
    } else {
        std::uint32_t i = count;
        while (i >= 4u) {
            i -= 4u;
            const __m128i s4 = loadU128(src + i);
            const __m128i d4 = loadU128(dst + i);
            storeU128(dst + i, blendStraightBlock4(d4, s4, zero, c255, alphaMask, scaleOp, opAlphaMul16));
        }
        if (i > 0u) {
            scalar::blitRowStraight(dst, src, i, opacity, true);
        }
    }
}

} // namespace simd
#endif // PRISMX_RT_HAS_SSE2

} // namespace detail

// ============================================================================
// 3. RectI & Surface32 (Caller-Owned BGRA32 Framebuffer Descriptor)
// ============================================================================

struct RectI {
    std::int32_t x{ 0 };
    std::int32_t y{ 0 };
    std::int32_t w{ 0 };
    std::int32_t h{ 0 };

    [[nodiscard]] constexpr std::int64_t right64() const noexcept {
        return static_cast<std::int64_t>(x) + static_cast<std::int64_t>(w);
    }

    [[nodiscard]] constexpr std::int64_t bottom64() const noexcept {
        return static_cast<std::int64_t>(y) + static_cast<std::int64_t>(h);
    }

    [[nodiscard]] constexpr bool isEmpty() const noexcept {
        return w <= 0 || h <= 0;
    }

    [[nodiscard]] constexpr RectI intersect(const RectI& o) const noexcept {
        if (isEmpty() || o.isEmpty()) {
            return RectI{ 0, 0, 0, 0 };
        }
        const std::int64_t x0 = (x > o.x) ? static_cast<std::int64_t>(x) : static_cast<std::int64_t>(o.x);
        const std::int64_t y0 = (y > o.y) ? static_cast<std::int64_t>(y) : static_cast<std::int64_t>(o.y);
        const std::int64_t r0 = right64();
        const std::int64_t r1 = o.right64();
        const std::int64_t b0 = bottom64();
        const std::int64_t b1 = o.bottom64();
        const std::int64_t x1 = (r0 < r1) ? r0 : r1;
        const std::int64_t y1 = (b0 < b1) ? b0 : b1;
        if (x1 <= x0 || y1 <= y0) {
            return RectI{ 0, 0, 0, 0 };
        }
        return RectI{
            static_cast<std::int32_t>(x0),
            static_cast<std::int32_t>(y0),
            static_cast<std::int32_t>(x1 - x0),
            static_cast<std::int32_t>(y1 - y0)
        };
    }
};

struct Surface32 {
    std::uint32_t* pixels{ nullptr };
    std::uint32_t  width{ 0 };
    std::uint32_t  height{ 0 };
    std::uint32_t  pitchPixels{ 0 };

    [[nodiscard]] constexpr bool isValid() const noexcept {
        return pixels != nullptr && width > 0u && height > 0u && pitchPixels >= width;
    }

    [[nodiscard]] constexpr RectI bounds() const noexcept {
        return RectI{
            0, 0,
            static_cast<std::int32_t>(width),
            static_cast<std::int32_t>(height)
        };
    }

    [[nodiscard]] constexpr bool inBounds(std::int32_t x, std::int32_t y) const noexcept {
        return isValid() &&
               x >= 0 && y >= 0 &&
               static_cast<std::uint32_t>(x) < width &&
               static_cast<std::uint32_t>(y) < height;
    }

    [[nodiscard]] constexpr std::uint32_t* rowPtr(std::uint32_t y) const noexcept {
        return pixels + static_cast<std::size_t>(y) * static_cast<std::size_t>(pitchPixels);
    }

    [[nodiscard]] constexpr std::uint32_t getPixel(
        std::int32_t x, std::int32_t y, std::uint32_t fallback = 0u) const noexcept {
        if (!inBounds(x, y)) {
            return fallback;
        }
        return rowPtr(static_cast<std::uint32_t>(y))[static_cast<std::size_t>(x)];
    }

    constexpr void putPixel(std::int32_t x, std::int32_t y, std::uint32_t bgra) const noexcept {
        if (!inBounds(x, y)) {
            return;
        }
        rowPtr(static_cast<std::uint32_t>(y))[static_cast<std::size_t>(x)] = bgra;
    }

    constexpr void clear(std::uint32_t bgra) const noexcept {
        if (!isValid()) {
            return;
        }
#if PRISMX_RT_HAS_SSE2
        if (!detail::isConstantEvaluated()) {
            for (std::uint32_t y = 0u; y < height; ++y) {
                detail::simd::fillRowU32(rowPtr(y), width, bgra);
            }
            return;
        }
#endif
        for (std::uint32_t y = 0u; y < height; ++y) {
            detail::scalar::fillRowU32(rowPtr(y), width, bgra);
        }
    }

    constexpr void fillRect(
        std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h,
        std::uint32_t bgra, const RectI* clip = nullptr) const noexcept {
        if (!isValid() || w <= 0 || h <= 0) {
            return;
        }
        RectI r = RectI{ x, y, w, h }.intersect(bounds());
        if (clip != nullptr) {
            r = r.intersect(*clip);
        }
        if (r.isEmpty()) {
            return;
        }
        const std::uint32_t x0 = static_cast<std::uint32_t>(r.x);
        const std::uint32_t y0 = static_cast<std::uint32_t>(r.y);
        const std::uint32_t rw = static_cast<std::uint32_t>(r.w);
        const std::uint32_t y1 = y0 + static_cast<std::uint32_t>(r.h);
#if PRISMX_RT_HAS_SSE2
        if (!detail::isConstantEvaluated()) {
            for (std::uint32_t py = y0; py < y1; ++py) {
                detail::simd::fillRowU32(rowPtr(py) + x0, rw, bgra);
            }
            return;
        }
#endif
        for (std::uint32_t py = y0; py < y1; ++py) {
            detail::scalar::fillRowU32(rowPtr(py) + x0, rw, bgra);
        }
    }
};

// ============================================================================
// 4. 2D Mica Compositor Primitives (Zero-Heap)
// ============================================================================

inline void blendPixel(
    const Surface32& dst,
    std::int32_t x,
    std::int32_t y,
    std::uint32_t srcBGRA,
    AlphaMode mode = AlphaMode::Straight) noexcept {
    if (!dst.inBounds(x, y)) {
        return;
    }
    std::uint32_t& slot = dst.rowPtr(static_cast<std::uint32_t>(y))[static_cast<std::size_t>(x)];
    slot = blendSrcOver(slot, srcBGRA, mode);
}

inline void fillRectAlpha(
    const Surface32& dst,
    std::int32_t x,
    std::int32_t y,
    std::int32_t w,
    std::int32_t h,
    std::uint32_t srcBGRA,
    AlphaMode mode = AlphaMode::Straight,
    const RectI* clip = nullptr) noexcept {
    if (!dst.isValid() || w <= 0 || h <= 0) {
        return;
    }
    const std::uint32_t sa = unpackA(srcBGRA);
    if (sa == 0u && (mode == AlphaMode::Straight || (srcBGRA & 0x00FFFFFFu) == 0u)) {
        return;
    }
    RectI r = RectI{ x, y, w, h }.intersect(dst.bounds());
    if (clip != nullptr) {
        r = r.intersect(*clip);
    }
    if (r.isEmpty()) {
        return;
    }
    if (sa == 255u) {
        dst.fillRect(r.x, r.y, r.w, r.h, srcBGRA);
        return;
    }

    const std::uint32_t x0 = static_cast<std::uint32_t>(r.x);
    const std::uint32_t y0 = static_cast<std::uint32_t>(r.y);
    const std::uint32_t rw = static_cast<std::uint32_t>(r.w);
    const std::uint32_t y1 = y0 + static_cast<std::uint32_t>(r.h);

    if (mode == AlphaMode::Premultiplied) {
        for (std::uint32_t py = y0; py < y1; ++py) {
            std::uint32_t* row = dst.rowPtr(py) + x0;
#if PRISMX_RT_HAS_SSE2
            detail::simd::blendRowPremul(row, rw, srcBGRA);
#else
            detail::scalar::blendRowPremul(row, rw, srcBGRA);
#endif
        }
    } else {
        for (std::uint32_t py = y0; py < y1; ++py) {
            std::uint32_t* row = dst.rowPtr(py) + x0;
#if PRISMX_RT_HAS_SSE2
            detail::simd::blendRowStraight(row, rw, srcBGRA);
#else
            detail::scalar::blendRowStraight(row, rw, srcBGRA);
#endif
        }
    }
}

namespace detail {

[[nodiscard]] inline std::uint32_t blendPremulFloatsOverDst(
    std::uint32_t dstBGRA,
    float pb, float pg, float pr, float pa,
    AlphaMode dstMode) noexcept {
    if (pa <= 0.0f && pb <= 0.0f && pg <= 0.0f && pr <= 0.0f) {
        return dstBGRA;
    }
    const std::uint32_t srcPremul = packBGRA(
        math::floatToU8(pb),
        math::floatToU8(pg),
        math::floatToU8(pr),
        math::floatToU8(pa));
    if (dstMode == AlphaMode::Premultiplied) {
        return blendSrcOverPremul(dstBGRA, srcPremul);
    }
    if (unpackA(dstBGRA) == 255u) {
        return blendSrcOverPremul(dstBGRA, srcPremul);
    }
    const std::uint32_t dstPremul = premultiplyBGRA(dstBGRA);
    const std::uint32_t outPremul = blendSrcOverPremul(dstPremul, srcPremul);
    return unpremultiplyBGRA(outPremul);
}

inline void decodeToPremulFloats(
    std::uint32_t bgra, AlphaMode mode,
    float& outB, float& outG, float& outR, float& outA) noexcept {
    constexpr float kInv255 = 1.0f / 255.0f;
    outA = static_cast<float>(unpackA(bgra)) * kInv255;
    if (mode == AlphaMode::Premultiplied) {
        outB = static_cast<float>(unpackB(bgra)) * kInv255;
        outG = static_cast<float>(unpackG(bgra)) * kInv255;
        outR = static_cast<float>(unpackR(bgra)) * kInv255;
    } else {
        outB = static_cast<float>(unpackB(bgra)) * kInv255 * outA;
        outG = static_cast<float>(unpackG(bgra)) * kInv255 * outA;
        outR = static_cast<float>(unpackR(bgra)) * kInv255 * outA;
    }
}

} // namespace detail

// Analytic SDF anti-aliased rounded rectangle with optional border.
// Guarantees exact 4-way mirror symmetry, seam-free fill/border transition,
// strict bounds clipping (zero OOB writes), and SSE2-accelerated interior spans.
inline void drawRoundedRect(
    const Surface32& dst,
    std::int32_t x,
    std::int32_t y,
    std::int32_t w,
    std::int32_t h,
    float cornerRadius,
    std::uint32_t fillBGRA,
    std::uint32_t borderBGRA = 0u,
    float borderWidth = 0.0f,
    AlphaMode mode = AlphaMode::Straight,
    const RectI* clip = nullptr) noexcept {
    if (!dst.isValid() || w <= 0 || h <= 0) {
        return;
    }
    if (clip != nullptr && clip->isEmpty()) {
        return;
    }

    const bool hasFill   = (unpackA(fillBGRA) > 0u) || (mode == AlphaMode::Premultiplied && fillBGRA != 0u);
    const bool hasBorder = (borderWidth > 0.0f) &&
                           ((unpackA(borderBGRA) > 0u) || (mode == AlphaMode::Premultiplied && borderBGRA != 0u));
    if (!hasFill && !hasBorder) {
        return;
    }

    // Expand evaluation box by 1px for outer anti-aliasing fringe, then clip strictly to surface.
    const std::int64_t bx0 = static_cast<std::int64_t>(x) - 1;
    const std::int64_t by0 = static_cast<std::int64_t>(y) - 1;
    const std::int64_t bx1 = static_cast<std::int64_t>(x) + static_cast<std::int64_t>(w) + 1;
    const std::int64_t by1 = static_cast<std::int64_t>(y) + static_cast<std::int64_t>(h) + 1;

    const std::int64_t cx0 = (clip != nullptr) ? static_cast<std::int64_t>(clip->x) : 0;
    const std::int64_t cy0 = (clip != nullptr) ? static_cast<std::int64_t>(clip->y) : 0;
    const std::int64_t cx1 = (clip != nullptr) ? clip->right64() : static_cast<std::int64_t>(dst.width);
    const std::int64_t cy1 = (clip != nullptr) ? clip->bottom64() : static_cast<std::int64_t>(dst.height);

    std::int64_t minX = bx0;
    if (minX < 0) minX = 0;
    if (minX < cx0) minX = cx0;

    std::int64_t minY = by0;
    if (minY < 0) minY = 0;
    if (minY < cy0) minY = cy0;

    std::int64_t maxX = bx1;
    if (maxX > static_cast<std::int64_t>(dst.width)) maxX = static_cast<std::int64_t>(dst.width);
    if (maxX > cx1) maxX = cx1;

    std::int64_t maxY = by1;
    if (maxY > static_cast<std::int64_t>(dst.height)) maxY = static_cast<std::int64_t>(dst.height);
    if (maxY > cy1) maxY = cy1;

    if (minX >= maxX || minY >= maxY) {
        return;
    }

    const float hx = static_cast<float>(w) * 0.5f;
    const float hy = static_cast<float>(h) * 0.5f;
    const float centerX = static_cast<float>(x) + hx;
    const float centerY = static_cast<float>(y) + hy;
    const float r = math::clampf(cornerRadius, 0.0f, math::minf(hx, hy));
    const float bw = hasBorder ? math::clampf(borderWidth, 0.0f, math::minf(hx, hy)) : 0.0f;
    const float innerHx = hx - r;
    const float innerHy = hy - r;
    const std::uint32_t fillA = unpackA(fillBGRA);

    float fillPB = 0.0f, fillPG = 0.0f, fillPR = 0.0f, fillPA = 0.0f;
    float bordPB = 0.0f, bordPG = 0.0f, bordPR = 0.0f, bordPA = 0.0f;
    if (hasFill) {
        detail::decodeToPremulFloats(fillBGRA, mode, fillPB, fillPG, fillPR, fillPA);
    }
    if (hasBorder) {
        detail::decodeToPremulFloats(borderBGRA, mode, bordPB, bordPG, bordPR, bordPA);
    }

    const float minXf = static_cast<float>(minX);
    const float maxXf = static_cast<float>(maxX);

    for (std::int64_t py = minY; py < maxY; ++py) {
        std::uint32_t* row = dst.rowPtr(static_cast<std::uint32_t>(py));
        const float dy = math::absf((static_cast<float>(py) + 0.5f) - centerY) - innerHy;
        const float my = math::maxf(dy, 0.0f);
        const float my2 = my * my;

        auto evalSdfPixel = [&](std::int64_t px) noexcept {
            const float dx = math::absf((static_cast<float>(px) + 0.5f) - centerX) - innerHx;
            const float mx = math::maxf(dx, 0.0f);
            const float outsideDist = math::sqrtf(mx * mx + my2);
            const float insideDist  = math::minf(math::maxf(dx, dy), 0.0f);
            const float sd = outsideDist + insideDist - r;

            const float outerCov = math::clampf(0.5f - sd, 0.0f, 1.0f);
            if (outerCov <= 0.0f) {
                return;
            }

            const float fillCov = hasBorder
                ? math::clampf(0.5f - (sd + bw), 0.0f, 1.0f)
                : outerCov;
            const float borderCov = hasBorder
                ? math::maxf(0.0f, outerCov - fillCov)
                : 0.0f;

            std::uint32_t& dstPx = row[static_cast<std::size_t>(px)];
            if (fillCov >= 1.0f && borderCov <= 0.0f) {
                if (hasFill) {
                    dstPx = blendSrcOver(dstPx, fillBGRA, mode);
                }
            } else if (borderCov >= 1.0f && fillCov <= 0.0f) {
                if (hasBorder) {
                    dstPx = blendSrcOver(dstPx, borderBGRA, mode);
                }
            } else {
                const float pb = fillPB * fillCov + bordPB * borderCov;
                const float pg = fillPG * fillCov + bordPG * borderCov;
                const float pr = fillPR * fillCov + bordPR * borderCov;
                const float pa = fillPA * fillCov + bordPA * borderCov;
                dstPx = detail::blendPremulFloatsOverDst(dstPx, pb, pg, pr, pa, mode);
            }
        };

        auto isPureFillPixel = [&](std::int64_t px) noexcept -> bool {
            const float dx = math::absf((static_cast<float>(px) + 0.5f) - centerX) - innerHx;
            const float mx = math::maxf(dx, 0.0f);
            const float outsideDist = math::sqrtf(mx * mx + my2);
            const float insideDist  = math::minf(math::maxf(dx, dy), 0.0f);
            const float sd = outsideDist + insideDist - r;
            const float outerCov = math::clampf(0.5f - sd, 0.0f, 1.0f);
            if (outerCov < 1.0f) {
                return false;
            }
            const float fillCov = hasBorder
                ? math::clampf(0.5f - (sd + bw), 0.0f, 1.0f)
                : outerCov;
            const float borderCov = hasBorder
                ? math::maxf(0.0f, outerCov - fillCov)
                : 0.0f;
            return fillCov >= 1.0f && borderCov <= 0.0f;
        };

        std::int64_t spanX0 = maxX;
        std::int64_t spanX1 = maxX;
        if (hasFill && dy <= (r - bw - 0.5f)) {
            const float halfSpan = (dy <= 0.0f) ? (hx - bw - 0.5f) : innerHx;
            if (halfSpan > 1.0f) {
                const float loF = math::clampf(centerX - halfSpan - 0.5f, minXf, maxXf);
                const float hiF = math::clampf(centerX + halfSpan - 0.5f, minXf, maxXf);
                spanX0 = static_cast<std::int64_t>(math::ceilToInt(loF));
                spanX1 = static_cast<std::int64_t>(math::floorToInt(hiF)) + 1;
                if (spanX0 < minX) spanX0 = minX;
                if (spanX1 > maxX) spanX1 = maxX;
                while (spanX0 < spanX1 && !isPureFillPixel(spanX0)) {
                    ++spanX0;
                }
                while (spanX1 > spanX0 && !isPureFillPixel(spanX1 - 1)) {
                    --spanX1;
                }
            }
        }

        if (spanX1 > spanX0) {
            for (std::int64_t px = minX; px < spanX0; ++px) {
                evalSdfPixel(px);
            }
            std::uint32_t* spanPtr = row + static_cast<std::size_t>(spanX0);
            const std::uint32_t spanLen = static_cast<std::uint32_t>(spanX1 - spanX0);
            if (fillA == 255u) {
#if PRISMX_RT_HAS_SSE2
                detail::simd::fillRowU32(spanPtr, spanLen, fillBGRA);
#else
                detail::scalar::fillRowU32(spanPtr, spanLen, fillBGRA);
#endif
            } else if (mode == AlphaMode::Premultiplied) {
#if PRISMX_RT_HAS_SSE2
                detail::simd::blendRowPremul(spanPtr, spanLen, fillBGRA);
#else
                detail::scalar::blendRowPremul(spanPtr, spanLen, fillBGRA);
#endif
            } else {
#if PRISMX_RT_HAS_SSE2
                detail::simd::blendRowStraight(spanPtr, spanLen, fillBGRA);
#else
                detail::scalar::blendRowStraight(spanPtr, spanLen, fillBGRA);
#endif
            }
            for (std::int64_t px = spanX1; px < maxX; ++px) {
                evalSdfPixel(px);
            }
        } else {
            for (std::int64_t px = minX; px < maxX; ++px) {
                evalSdfPixel(px);
            }
        }
    }
}

// SSE2-accelerated anti-aliased SDF rounded rectangle fill with clipped bounds.
// Bit-exact between SSE2 and PRISMX_RT_NO_SIMD scalar paths.
inline void fillRoundedRectAlpha(
    const Surface32& dst,
    std::int32_t x,
    std::int32_t y,
    std::int32_t w,
    std::int32_t h,
    float cornerRadius,
    std::uint32_t fillBGRA,
    AlphaMode mode = AlphaMode::Straight,
    const RectI* clip = nullptr) noexcept {
    drawRoundedRect(dst, x, y, w, h, cornerRadius, fillBGRA, 0u, 0.0f, mode, clip);
}

// ============================================================================
// 5. Separable Box-Blur & Acrylic/Mica Backdrop Tint Pass (Zero-Heap)
// ============================================================================

struct MicaBackdropParams {
    std::uint32_t blurRadius{ 4u };
    std::uint32_t blurPasses{ 2u };
    std::uint32_t tintBGRA{ 0x99202020u };
    std::uint8_t  luminosityOpacity{ 0u };
    AlphaMode     tintMode{ AlphaMode::Straight };
};

namespace detail {

inline void boxBlurLineWithScratch(
    std::uint32_t* line,
    std::size_t stride,
    std::uint32_t len,
    std::uint32_t radius,
    std::uint32_t* scratch) noexcept {
    const std::uint32_t win = 2u * radius + 1u;
    const std::uint32_t halfWin = radius;

    std::uint32_t sumB = 0u, sumG = 0u, sumR = 0u, sumA = 0u;
    const std::uint32_t p0 = line[0];
    sumB += static_cast<std::uint32_t>(unpackB(p0)) * (radius + 1u);
    sumG += static_cast<std::uint32_t>(unpackG(p0)) * (radius + 1u);
    sumR += static_cast<std::uint32_t>(unpackR(p0)) * (radius + 1u);
    sumA += static_cast<std::uint32_t>(unpackA(p0)) * (radius + 1u);

    for (std::uint32_t k = 1u; k <= radius; ++k) {
        const std::uint32_t idx = (k < len) ? k : (len - 1u);
        const std::uint32_t px = line[static_cast<std::size_t>(idx) * stride];
        sumB += unpackB(px);
        sumG += unpackG(px);
        sumR += unpackR(px);
        sumA += unpackA(px);
    }

    for (std::uint32_t i = 0u; i < len; ++i) {
        scratch[i] = packBGRA(
            static_cast<std::uint8_t>((sumB + halfWin) / win),
            static_cast<std::uint8_t>((sumG + halfWin) / win),
            static_cast<std::uint8_t>((sumR + halfWin) / win),
            static_cast<std::uint8_t>((sumA + halfWin) / win));

        const std::size_t outIdx = (i <= radius) ? 0u : static_cast<std::size_t>(i - radius);
        const std::size_t inCand = static_cast<std::size_t>(i) + radius + 1u;
        const std::size_t inIdx  = (inCand < static_cast<std::size_t>(len)) ? inCand : static_cast<std::size_t>(len - 1u);
        const std::uint32_t outPx = line[outIdx * stride];
        const std::uint32_t inPx  = line[inIdx * stride];

        sumB = sumB - unpackB(outPx) + unpackB(inPx);
        sumG = sumG - unpackG(outPx) + unpackG(inPx);
        sumR = sumR - unpackR(outPx) + unpackR(inPx);
        sumA = sumA - unpackA(outPx) + unpackA(inPx);
    }

    for (std::uint32_t i = 0u; i < len; ++i) {
        line[static_cast<std::size_t>(i) * stride] = scratch[i];
    }
}

inline void boxBlurLineInPlaceRing(
    std::uint32_t* line,
    std::size_t stride,
    std::uint32_t len,
    std::uint32_t radius,
    std::uint32_t* ring,
    std::uint32_t ringMod) noexcept {
    const std::uint32_t win = 2u * radius + 1u;
    const std::uint32_t halfWin = radius;
    const std::uint32_t firstVal = line[0];
    const std::uint32_t lastVal  = line[static_cast<std::size_t>(len - 1u) * stride];

    std::uint32_t sumB = static_cast<std::uint32_t>(unpackB(firstVal)) * (radius + 1u);
    std::uint32_t sumG = static_cast<std::uint32_t>(unpackG(firstVal)) * (radius + 1u);
    std::uint32_t sumR = static_cast<std::uint32_t>(unpackR(firstVal)) * (radius + 1u);
    std::uint32_t sumA = static_cast<std::uint32_t>(unpackA(firstVal)) * (radius + 1u);

    for (std::uint32_t k = 1u; k <= radius; ++k) {
        const std::uint32_t px = (k < len) ? line[static_cast<std::size_t>(k) * stride] : lastVal;
        sumB += unpackB(px);
        sumG += unpackG(px);
        sumR += unpackR(px);
        sumA += unpackA(px);
    }

    for (std::uint32_t i = 0u; i < len; ++i) {
        std::uint32_t& slot = line[static_cast<std::size_t>(i) * stride];
        const std::uint32_t orig = slot;
        slot = packBGRA(
            static_cast<std::uint8_t>((sumB + halfWin) / win),
            static_cast<std::uint8_t>((sumG + halfWin) / win),
            static_cast<std::uint8_t>((sumR + halfWin) / win),
            static_cast<std::uint8_t>((sumA + halfWin) / win));

        const std::uint32_t outPx = (i <= radius) ? firstVal : ring[(i - radius) % ringMod];
        ring[i % ringMod] = orig;

        const std::size_t inIdx = static_cast<std::size_t>(i) + radius + 1u;
        const std::uint32_t inPx = (inIdx >= static_cast<std::size_t>(len - 1u))
            ? lastVal
            : line[inIdx * stride];

        sumB = sumB - unpackB(outPx) + unpackB(inPx);
        sumG = sumG - unpackG(outPx) + unpackG(inPx);
        sumR = sumR - unpackR(outPx) + unpackR(inPx);
        sumA = sumA - unpackA(outPx) + unpackA(inPx);
    }
}

} // namespace detail

// SSE2-accelerated zero-heap separable box blur on a clipped rectangle.
// Uses exact 16-bit Granlund-Montgomery SSE2 division (2 rows horizontal,
// 4 columns vertical) for radius in [1, 127], and exact 32-bit scalar fallback
// for radius >= 128. 100% bit-exact between SSE2 and PRISMX_RT_NO_SIMD scalar.
inline void blurRectBox(
    const Surface32& surface,
    const RectI& region,
    std::uint32_t radius,
    std::uint32_t passes = 1u,
    std::uint32_t* scratchLine = nullptr,
    std::size_t scratchCapacity = 0u) noexcept {
    if (!surface.isValid() || radius == 0u || passes == 0u) {
        return;
    }
    const RectI r = region.intersect(surface.bounds());
    if (r.isEmpty()) {
        return;
    }

    const std::uint32_t x0 = static_cast<std::uint32_t>(r.x);
    const std::uint32_t y0 = static_cast<std::uint32_t>(r.y);
    const std::uint32_t rw = static_cast<std::uint32_t>(r.w);
    const std::uint32_t rh = static_cast<std::uint32_t>(r.h);
    const std::uint32_t clampedRadius = math::minU32(radius, 65535u);

#if PRISMX_RT_HAS_SSE2
    if (clampedRadius <= detail::simd::kMaxSse2BoxBlurRadius) {
        for (std::uint32_t pass = 0u; pass < passes; ++pass) {
            std::uint32_t y = 0u;
            for (; y + 2u <= rh; y += 2u) {
                detail::simd::boxBlurHorizontalPair(
                    surface.rowPtr(y0 + y) + x0,
                    surface.rowPtr(y0 + y + 1u) + x0,
                    rw, clampedRadius);
            }
            if (y < rh) {
                detail::simd::boxBlurLineSingle(
                    surface.rowPtr(y0 + y) + x0, 1u, rw, clampedRadius);
            }

            std::uint32_t x = 0u;
            for (; x + 4u <= rw; x += 4u) {
                detail::simd::boxBlurVerticalQuad(
                    surface.rowPtr(y0) + (x0 + x),
                    surface.pitchPixels, rh, clampedRadius);
            }
            for (; x < rw; ++x) {
                detail::simd::boxBlurLineSingle(
                    surface.rowPtr(y0) + (x0 + x),
                    surface.pitchPixels, rh, clampedRadius);
            }
        }
        return;
    }
#endif

    const std::uint32_t maxDim = math::maxU32(rw, rh);
    const bool useFullScratch = (scratchLine != nullptr) && (scratchCapacity >= static_cast<std::size_t>(maxDim));

    if (useFullScratch) {
        for (std::uint32_t pass = 0u; pass < passes; ++pass) {
            for (std::uint32_t y = 0u; y < rh; ++y) {
                std::uint32_t* row = surface.rowPtr(y0 + y) + x0;
                detail::boxBlurLineWithScratch(row, 1u, rw, clampedRadius, scratchLine);
            }
            for (std::uint32_t x = 0u; x < rw; ++x) {
                std::uint32_t* col = surface.rowPtr(y0) + (x0 + x);
                detail::boxBlurLineWithScratch(col, surface.pitchPixels, rh, clampedRadius, scratchLine);
            }
        }
    } else {
        constexpr std::uint32_t kInlineRingCap = 129u; // supports radius up to 128 on ~516 bytes of stack
        std::uint32_t inlineRing[kInlineRingCap]{};

        std::uint32_t* ringBuf = inlineRing;
        std::uint32_t ringCap = kInlineRingCap;
        if (scratchLine != nullptr && scratchCapacity > kInlineRingCap) {
            ringBuf = scratchLine;
            ringCap = (scratchCapacity > 65536u) ? 65536u : static_cast<std::uint32_t>(scratchCapacity);
        }
        const std::uint32_t effRadius = math::minU32(clampedRadius, ringCap - 1u);
        const std::uint32_t ringMod = effRadius + 1u;

        if (effRadius > 0u) {
            for (std::uint32_t pass = 0u; pass < passes; ++pass) {
                for (std::uint32_t y = 0u; y < rh; ++y) {
                    std::uint32_t* row = surface.rowPtr(y0 + y) + x0;
                    detail::boxBlurLineInPlaceRing(row, 1u, rw, effRadius, ringBuf, ringMod);
                }
                for (std::uint32_t x = 0u; x < rw; ++x) {
                    std::uint32_t* col = surface.rowPtr(y0) + (x0 + x);
                    detail::boxBlurLineInPlaceRing(col, surface.pitchPixels, rh, effRadius, ringBuf, ringMod);
                }
            }
        }
    }
}

// Separable box-blur + optional Mica/Acrylic luminosity & tint pass.
// Operates with zero heap allocations using either the caller-provided
// scratch line buffer (recommended size >= max(region.w, region.h)) or an
// exact small-stack ring buffer in-place.
inline void applyMicaBackdropBlur(
    const Surface32& surface,
    const RectI& region,
    const MicaBackdropParams& params,
    std::uint32_t* scratchLine = nullptr,
    std::size_t scratchCapacity = 0u) noexcept {
    if (!surface.isValid()) {
        return;
    }
    const RectI r = region.intersect(surface.bounds());
    if (r.isEmpty()) {
        return;
    }

    const std::uint32_t x0 = static_cast<std::uint32_t>(r.x);
    const std::uint32_t y0 = static_cast<std::uint32_t>(r.y);
    const std::uint32_t rw = static_cast<std::uint32_t>(r.w);
    const std::uint32_t rh = static_cast<std::uint32_t>(r.h);

    if (params.blurRadius > 0u && params.blurPasses > 0u) {
        blurRectBox(surface, r, params.blurRadius, params.blurPasses, scratchLine, scratchCapacity);
    }

    const std::uint32_t tintA = unpackA(params.tintBGRA);
    const bool applyLuma = params.luminosityOpacity > 0u;
    const bool applyTint = (tintA > 0u) || (params.tintMode == AlphaMode::Premultiplied && params.tintBGRA != 0u);

    if (!applyLuma && !applyTint) {
        return;
    }

    // Opaque tint completely overwrites every pixel regardless of luminosity adjustment.
    if (applyTint && tintA == 255u) {
        surface.fillRect(r.x, r.y, r.w, r.h, params.tintBGRA);
        return;
    }

    // Fast path when luminosity adjustment is disabled: delegate tint pass directly to fillRectAlpha (SSE2-accelerated).
    if (!applyLuma && applyTint) {
        fillRectAlpha(surface, r.x, r.y, r.w, r.h, params.tintBGRA, params.tintMode);
        return;
    }

    const std::uint32_t tintLuma =
        (77u * unpackR(params.tintBGRA) + 150u * unpackG(params.tintBGRA) + 29u * unpackB(params.tintBGRA)) >> 8;
    const std::uint32_t lumaOp = params.luminosityOpacity;

    if (!applyTint) {
        for (std::uint32_t y = 0u; y < rh; ++y) {
            std::uint32_t* row = surface.rowPtr(y0 + y) + x0;
#if PRISMX_RT_HAS_SSE2
            detail::simd::applyMicaLumaRow(row, rw, tintLuma, lumaOp);
#else
            detail::scalar::applyMicaLumaRow(row, rw, tintLuma, lumaOp);
#endif
        }
        return;
    }

    for (std::uint32_t y = 0u; y < rh; ++y) {
        std::uint32_t* row = surface.rowPtr(y0 + y) + x0;
#if PRISMX_RT_HAS_SSE2
        detail::simd::applyMicaLumaTintRow(row, rw, tintLuma, lumaOp, params.tintBGRA, params.tintMode);
#else
        detail::scalar::applyMicaLumaTintRow(row, rw, tintLuma, lumaOp, params.tintBGRA, params.tintMode);
#endif
    }
}

// ============================================================================
// 6. SSE2-Accelerated RGBA32 / BGRA32 Alpha Blit with Clip Rect & Overlap Safety
// ============================================================================

inline void blitRgba32(
    const Surface32& dst,
    std::int32_t dstX,
    std::int32_t dstY,
    const Surface32& src,
    const RectI* srcRect = nullptr,
    const RectI* dstClip = nullptr,
    std::uint8_t opacity = 255u,
    AlphaMode mode = AlphaMode::Straight) noexcept {
    if (!dst.isValid() || !src.isValid() || opacity == 0u) {
        return;
    }

    const RectI rawSr = (srcRect != nullptr) ? *srcRect : src.bounds();
    if (rawSr.isEmpty()) {
        return;
    }
    if (dstClip != nullptr && dstClip->isEmpty()) {
        return;
    }

    // 64-bit overflow-free intersection of source rect, source bounds,
    // destination bounds, and optional destination clip rect.
    const std::int64_t sx64   = static_cast<std::int64_t>(rawSr.x);
    const std::int64_t sy64   = static_cast<std::int64_t>(rawSr.y);
    const std::int64_t sw64   = static_cast<std::int64_t>(rawSr.w);
    const std::int64_t sh64   = static_cast<std::int64_t>(rawSr.h);
    const std::int64_t dx64   = static_cast<std::int64_t>(dstX);
    const std::int64_t dy64   = static_cast<std::int64_t>(dstY);
    const std::int64_t srcW64 = static_cast<std::int64_t>(src.width);
    const std::int64_t srcH64 = static_cast<std::int64_t>(src.height);
    const std::int64_t dstW64 = static_cast<std::int64_t>(dst.width);
    const std::int64_t dstH64 = static_cast<std::int64_t>(dst.height);

    std::int64_t uMin = 0;
    if (-sx64 > uMin) uMin = -sx64;
    if (-dx64 > uMin) uMin = -dx64;

    std::int64_t vMin = 0;
    if (-sy64 > vMin) vMin = -sy64;
    if (-dy64 > vMin) vMin = -dy64;

    std::int64_t uMax = sw64;
    if (srcW64 - sx64 < uMax) uMax = srcW64 - sx64;
    if (dstW64 - dx64 < uMax) uMax = dstW64 - dx64;

    std::int64_t vMax = sh64;
    if (srcH64 - sy64 < vMax) vMax = srcH64 - sy64;
    if (dstH64 - dy64 < vMax) vMax = dstH64 - dy64;

    if (dstClip != nullptr) {
        const std::int64_t clipUMin = static_cast<std::int64_t>(dstClip->x) - dx64;
        const std::int64_t clipVMin = static_cast<std::int64_t>(dstClip->y) - dy64;
        const std::int64_t clipUMax = dstClip->right64() - dx64;
        const std::int64_t clipVMax = dstClip->bottom64() - dy64;
        if (clipUMin > uMin) uMin = clipUMin;
        if (clipVMin > vMin) vMin = clipVMin;
        if (clipUMax < uMax) uMax = clipUMax;
        if (clipVMax < vMax) vMax = clipVMax;
    }

    if (uMin >= uMax || vMin >= vMax) {
        return;
    }

    const std::uint32_t sx0   = static_cast<std::uint32_t>(sx64 + uMin);
    const std::uint32_t sy0   = static_cast<std::uint32_t>(sy64 + vMin);
    const std::uint32_t dx0   = static_cast<std::uint32_t>(dx64 + uMin);
    const std::uint32_t dy0   = static_cast<std::uint32_t>(dy64 + vMin);
    const std::uint32_t copyW = static_cast<std::uint32_t>(uMax - uMin);
    const std::uint32_t copyH = static_cast<std::uint32_t>(vMax - vMin);

    // 2D overlapping memory order safety (memmove semantics for aliased self-blits).
    const std::size_t srcStartAddr = reinterpret_cast<std::size_t>(src.rowPtr(sy0) + sx0);
    const std::size_t srcEndAddr   = reinterpret_cast<std::size_t>(src.rowPtr(sy0 + copyH - 1u) + sx0 + copyW);
    const std::size_t dstStartAddr = reinterpret_cast<std::size_t>(dst.rowPtr(dy0) + dx0);
    const bool reverseRows = (dstStartAddr > srcStartAddr) && (dstStartAddr < srcEndAddr);
    const std::size_t rowBytes = static_cast<std::size_t>(copyW) * sizeof(std::uint32_t);

    auto blitOneRow = [&](std::uint32_t rowIdx) noexcept {
        const std::uint32_t* sRow = src.rowPtr(sy0 + rowIdx) + sx0;
        std::uint32_t* dRow = dst.rowPtr(dy0 + rowIdx) + dx0;
        const std::size_t sAddr = reinterpret_cast<std::size_t>(sRow);
        const std::size_t dAddr = reinterpret_cast<std::size_t>(dRow);
        const bool reverseCols = (dAddr > sAddr) && (dAddr < sAddr + rowBytes);
#if PRISMX_RT_HAS_SSE2
        const bool subPixelOverlap = reverseCols && ((dAddr - sAddr) < sizeof(std::uint32_t));
        if (!subPixelOverlap) {
            if (mode == AlphaMode::Premultiplied) {
                detail::simd::blitRowPremul(dRow, sRow, copyW, opacity, reverseCols);
            } else {
                detail::simd::blitRowStraight(dRow, sRow, copyW, opacity, reverseCols);
            }
            return;
        }
#endif
        if (mode == AlphaMode::Premultiplied) {
            detail::scalar::blitRowPremul(dRow, sRow, copyW, opacity, reverseCols);
        } else {
            detail::scalar::blitRowStraight(dRow, sRow, copyW, opacity, reverseCols);
        }
    };

    if (!reverseRows) {
        for (std::uint32_t rowIdx = 0u; rowIdx < copyH; ++rowIdx) {
            blitOneRow(rowIdx);
        }
    } else {
        for (std::uint32_t rowIdx = copyH; rowIdx-- > 0u;) {
            blitOneRow(rowIdx);
        }
    }
}

inline void blitSurfaceAlpha(
    const Surface32& dst,
    std::int32_t dstX,
    std::int32_t dstY,
    const Surface32& src,
    const RectI* srcRect = nullptr,
    const RectI* dstClip = nullptr,
    std::uint8_t opacity = 255u,
    AlphaMode mode = AlphaMode::Straight) noexcept {
    blitRgba32(dst, dstX, dstY, src, srcRect, dstClip, opacity, mode);
}

// ============================================================================
// 7. 3D Math Types: Vec2f, Vec3f, Vec4f, Mat4f (Column-Vector, D3D Depth [0,1])
// ============================================================================

struct Vec2f {
    float x{ 0.0f };
    float y{ 0.0f };

    constexpr Vec2f() noexcept = default;
    constexpr Vec2f(float x_, float y_) noexcept : x(x_), y(y_) {}

    [[nodiscard]] constexpr Vec2f operator+(const Vec2f& o) const noexcept { return { x + o.x, y + o.y }; }
    [[nodiscard]] constexpr Vec2f operator-(const Vec2f& o) const noexcept { return { x - o.x, y - o.y }; }
    [[nodiscard]] constexpr Vec2f operator*(float s) const noexcept { return { x * s, y * s }; }

    [[nodiscard]] static constexpr Vec2f lerp(const Vec2f& a, const Vec2f& b, float t) noexcept {
        return { a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t };
    }
};

struct Vec3f {
    float x{ 0.0f };
    float y{ 0.0f };
    float z{ 0.0f };

    constexpr Vec3f() noexcept = default;
    constexpr Vec3f(float x_, float y_, float z_) noexcept : x(x_), y(y_), z(z_) {}
    explicit constexpr Vec3f(float s) noexcept : x(s), y(s), z(s) {}

    [[nodiscard]] constexpr Vec3f operator-() const noexcept { return { -x, -y, -z }; }
    [[nodiscard]] constexpr Vec3f operator+(const Vec3f& o) const noexcept { return { x + o.x, y + o.y, z + o.z }; }
    [[nodiscard]] constexpr Vec3f operator-(const Vec3f& o) const noexcept { return { x - o.x, y - o.y, z - o.z }; }
    [[nodiscard]] constexpr Vec3f operator*(float s) const noexcept { return { x * s, y * s, z * s }; }
    [[nodiscard]] constexpr Vec3f operator*(const Vec3f& o) const noexcept { return { x * o.x, y * o.y, z * o.z }; }
    [[nodiscard]] constexpr Vec3f operator/(float s) const noexcept { return { x / s, y / s, z / s }; }

    [[nodiscard]] constexpr float dot(const Vec3f& o) const noexcept {
        return x * o.x + y * o.y + z * o.z;
    }

    [[nodiscard]] constexpr Vec3f cross(const Vec3f& o) const noexcept {
        return {
            y * o.z - z * o.y,
            z * o.x - x * o.z,
            x * o.y - y * o.x
        };
    }

    [[nodiscard]] constexpr float lengthSq() const noexcept {
        return dot(*this);
    }

    [[nodiscard]] inline float length() const noexcept {
        return math::sqrtf(lengthSq());
    }

    [[nodiscard]] inline Vec3f normalized() const noexcept {
        const float lenSq = lengthSq();
        if (!(lenSq > 1e-24f)) {
            return Vec3f{ 0.0f, 0.0f, 0.0f };
        }
        if (!math::isFinite(lenSq)) {
            if (!math::isFinite(x) || !math::isFinite(y) || !math::isFinite(z)) {
                return Vec3f{ 0.0f, 0.0f, 0.0f };
            }
            const float maxAbs = math::maxf(math::absf(x), math::maxf(math::absf(y), math::absf(z)));
            if (!(maxAbs > 0.0f)) {
                return Vec3f{ 0.0f, 0.0f, 0.0f };
            }
            const float invScale = 1.0f / maxAbs;
            const Vec3f scaled{ x * invScale, y * invScale, z * invScale };
            const float sLenSq = scaled.lengthSq();
            if (!(sLenSq > 1e-24f) || !math::isFinite(sLenSq)) {
                return Vec3f{ 0.0f, 0.0f, 0.0f };
            }
            const float invLen = 1.0f / math::sqrtf(sLenSq);
            return { scaled.x * invLen, scaled.y * invLen, scaled.z * invLen };
        }
        const float invLen = 1.0f / math::sqrtf(lenSq);
        return { x * invLen, y * invLen, z * invLen };
    }

    [[nodiscard]] static constexpr Vec3f lerp(const Vec3f& a, const Vec3f& b, float t) noexcept {
        return {
            a.x + (b.x - a.x) * t,
            a.y + (b.y - a.y) * t,
            a.z + (b.z - a.z) * t
        };
    }
};

struct Vec4f {
    float x{ 0.0f };
    float y{ 0.0f };
    float z{ 0.0f };
    float w{ 1.0f };

    constexpr Vec4f() noexcept = default;
    constexpr Vec4f(float x_, float y_, float z_, float w_) noexcept : x(x_), y(y_), z(z_), w(w_) {}
    constexpr Vec4f(const Vec3f& v, float w_) noexcept : x(v.x), y(v.y), z(v.z), w(w_) {}

    [[nodiscard]] constexpr Vec3f xyz() const noexcept { return { x, y, z }; }
    [[nodiscard]] constexpr Vec4f operator+(const Vec4f& o) const noexcept { return { x + o.x, y + o.y, z + o.z, w + o.w }; }
    [[nodiscard]] constexpr Vec4f operator-(const Vec4f& o) const noexcept { return { x - o.x, y - o.y, z - o.z, w - o.w }; }
    [[nodiscard]] constexpr Vec4f operator*(float s) const noexcept { return { x * s, y * s, z * s, w * s }; }

    [[nodiscard]] constexpr float dot(const Vec4f& o) const noexcept {
        return x * o.x + y * o.y + z * o.z + w * o.w;
    }

    [[nodiscard]] static constexpr Vec4f lerp(const Vec4f& a, const Vec4f& b, float t) noexcept {
        return {
            a.x + (b.x - a.x) * t,
            a.y + (b.y - a.y) * t,
            a.z + (b.z - a.z) * t,
            a.w + (b.w - a.w) * t
        };
    }
};

// Row-major 4x4 matrix using column-vector multiplication (v_out = M * v_in).
// Default perspective / lookAt use Left-Handed Direct3D convention
// (+X right, +Y up, +Z forward, clip-space z in [0, w]).
struct Mat4f {
    float m[4][4]{
        { 1.0f, 0.0f, 0.0f, 0.0f },
        { 0.0f, 1.0f, 0.0f, 0.0f },
        { 0.0f, 0.0f, 1.0f, 0.0f },
        { 0.0f, 0.0f, 0.0f, 1.0f }
    };

    [[nodiscard]] static constexpr Mat4f identity() noexcept {
        return Mat4f{};
    }

    [[nodiscard]] static constexpr Mat4f zero() noexcept {
        Mat4f r{};
        for (int i = 0; i < 4; ++i) {
            for (int j = 0; j < 4; ++j) {
                r.m[i][j] = 0.0f;
            }
        }
        return r;
    }

    [[nodiscard]] static constexpr Mat4f translation(float tx, float ty, float tz) noexcept {
        Mat4f r = identity();
        r.m[0][3] = tx;
        r.m[1][3] = ty;
        r.m[2][3] = tz;
        return r;
    }

    [[nodiscard]] static constexpr Mat4f translation(const Vec3f& t) noexcept {
        return translation(t.x, t.y, t.z);
    }

    [[nodiscard]] static constexpr Mat4f scale(float sx, float sy, float sz) noexcept {
        Mat4f r = identity();
        r.m[0][0] = sx;
        r.m[1][1] = sy;
        r.m[2][2] = sz;
        return r;
    }

    [[nodiscard]] static constexpr Mat4f scale(float s) noexcept {
        return scale(s, s, s);
    }

    [[nodiscard]] static inline Mat4f rotationX(float radians) noexcept {
        Mat4f r = identity();
        const float c = math::cosf(radians);
        const float s = math::sinf(radians);
        r.m[1][1] =  c;
        r.m[1][2] = -s;
        r.m[2][1] =  s;
        r.m[2][2] =  c;
        return r;
    }

    [[nodiscard]] static inline Mat4f rotationY(float radians) noexcept {
        Mat4f r = identity();
        const float c = math::cosf(radians);
        const float s = math::sinf(radians);
        r.m[0][0] =  c;
        r.m[0][2] =  s;
        r.m[2][0] = -s;
        r.m[2][2] =  c;
        return r;
    }

    [[nodiscard]] static inline Mat4f rotationZ(float radians) noexcept {
        Mat4f r = identity();
        const float c = math::cosf(radians);
        const float s = math::sinf(radians);
        r.m[0][0] =  c;
        r.m[0][1] = -s;
        r.m[1][0] =  s;
        r.m[1][1] =  c;
        return r;
    }

    [[nodiscard]] static inline Mat4f lookAtLH(const Vec3f& eye, const Vec3f& target, const Vec3f& up) noexcept {
        const Vec3f zAxis = (target - eye).normalized();
        const Vec3f xAxis = up.cross(zAxis).normalized();
        const Vec3f yAxis = zAxis.cross(xAxis);

        Mat4f r = identity();
        r.m[0][0] = xAxis.x; r.m[0][1] = xAxis.y; r.m[0][2] = xAxis.z; r.m[0][3] = -xAxis.dot(eye);
        r.m[1][0] = yAxis.x; r.m[1][1] = yAxis.y; r.m[1][2] = yAxis.z; r.m[1][3] = -yAxis.dot(eye);
        r.m[2][0] = zAxis.x; r.m[2][1] = zAxis.y; r.m[2][2] = zAxis.z; r.m[2][3] = -zAxis.dot(eye);
        return r;
    }

    [[nodiscard]] static inline Mat4f lookAtRH(const Vec3f& eye, const Vec3f& target, const Vec3f& up) noexcept {
        const Vec3f zAxis = (eye - target).normalized();
        const Vec3f xAxis = up.cross(zAxis).normalized();
        const Vec3f yAxis = zAxis.cross(xAxis);

        Mat4f r = identity();
        r.m[0][0] = xAxis.x; r.m[0][1] = xAxis.y; r.m[0][2] = xAxis.z; r.m[0][3] = -xAxis.dot(eye);
        r.m[1][0] = yAxis.x; r.m[1][1] = yAxis.y; r.m[1][2] = yAxis.z; r.m[1][3] = -yAxis.dot(eye);
        r.m[2][0] = zAxis.x; r.m[2][1] = zAxis.y; r.m[2][2] = zAxis.z; r.m[2][3] = -zAxis.dot(eye);
        return r;
    }

    [[nodiscard]] static inline Mat4f lookAt(const Vec3f& eye, const Vec3f& target, const Vec3f& up) noexcept {
        return lookAtLH(eye, target, up);
    }

    // Left-Handed Perspective Projection mapping z_view in [nearZ, farZ] to z_ndc in [0, 1].
    [[nodiscard]] static inline Mat4f perspectiveLH(float fovYRad, float aspect, float nearZ, float farZ) noexcept {
        Mat4f r = zero();
        if (!math::isFinite(fovYRad) || !math::isFinite(aspect) ||
            !math::isFinite(nearZ) || !math::isFinite(farZ) ||
            fovYRad <= 1e-5f || fovYRad >= math::kPi - 1e-5f ||
            aspect <= 1e-6f || nearZ <= 0.0f || farZ <= nearZ) {
            return identity();
        }
        const float yScale = 1.0f / math::tanf(fovYRad * 0.5f);
        const float xScale = yScale / aspect;
        const float q = farZ / (farZ - nearZ);

        r.m[0][0] = xScale;
        r.m[1][1] = yScale;
        r.m[2][2] = q;
        r.m[2][3] = -nearZ * q;
        r.m[3][2] = 1.0f;
        return r;
    }

    // Right-Handed Perspective Projection mapping z_view in [-nearZ, -farZ] to z_ndc in [0, 1].
    [[nodiscard]] static inline Mat4f perspectiveRH(float fovYRad, float aspect, float nearZ, float farZ) noexcept {
        Mat4f r = zero();
        if (!math::isFinite(fovYRad) || !math::isFinite(aspect) ||
            !math::isFinite(nearZ) || !math::isFinite(farZ) ||
            fovYRad <= 1e-5f || fovYRad >= math::kPi - 1e-5f ||
            aspect <= 1e-6f || nearZ <= 0.0f || farZ <= nearZ) {
            return identity();
        }
        const float yScale = 1.0f / math::tanf(fovYRad * 0.5f);
        const float xScale = yScale / aspect;
        const float q = farZ / (nearZ - farZ);

        r.m[0][0] = xScale;
        r.m[1][1] = yScale;
        r.m[2][2] = q;
        r.m[2][3] = nearZ * q;
        r.m[3][2] = -1.0f;
        return r;
    }

    [[nodiscard]] static inline Mat4f perspective(float fovYRad, float aspect, float nearZ, float farZ) noexcept {
        return perspectiveLH(fovYRad, aspect, nearZ, farZ);
    }

    [[nodiscard]] constexpr Mat4f operator*(const Mat4f& o) const noexcept {
        Mat4f r = zero();
        for (int row = 0; row < 4; ++row) {
            for (int col = 0; col < 4; ++col) {
                r.m[row][col] =
                    m[row][0] * o.m[0][col] +
                    m[row][1] * o.m[1][col] +
                    m[row][2] * o.m[2][col] +
                    m[row][3] * o.m[3][col];
            }
        }
        return r;
    }

    [[nodiscard]] constexpr Vec4f operator*(const Vec4f& v) const noexcept {
        return {
            m[0][0] * v.x + m[0][1] * v.y + m[0][2] * v.z + m[0][3] * v.w,
            m[1][0] * v.x + m[1][1] * v.y + m[1][2] * v.z + m[1][3] * v.w,
            m[2][0] * v.x + m[2][1] * v.y + m[2][2] * v.z + m[2][3] * v.w,
            m[3][0] * v.x + m[3][1] * v.y + m[3][2] * v.z + m[3][3] * v.w
        };
    }

    [[nodiscard]] constexpr Vec3f transformPoint(const Vec3f& p) const noexcept {
        const Vec4f r = (*this) * Vec4f{ p.x, p.y, p.z, 1.0f };
        return { r.x, r.y, r.z };
    }

    [[nodiscard]] constexpr Vec3f transformVector(const Vec3f& v) const noexcept {
        return {
            m[0][0] * v.x + m[0][1] * v.y + m[0][2] * v.z,
            m[1][0] * v.x + m[1][1] * v.y + m[1][2] * v.z,
            m[2][0] * v.x + m[2][1] * v.y + m[2][2] * v.z
        };
    }

    // Cofactor (adjugate transpose) of upper-left 3x3 for exact normal transform under non-uniform scale.
    [[nodiscard]] inline Vec3f transformNormal(const Vec3f& n) const noexcept {
        const float c00 =  (m[1][1] * m[2][2] - m[1][2] * m[2][1]);
        const float c01 = -(m[1][0] * m[2][2] - m[1][2] * m[2][0]);
        const float c02 =  (m[1][0] * m[2][1] - m[1][1] * m[2][0]);

        const float c10 = -(m[0][1] * m[2][2] - m[0][2] * m[2][1]);
        const float c11 =  (m[0][0] * m[2][2] - m[0][2] * m[2][0]);
        const float c12 = -(m[0][0] * m[2][1] - m[0][1] * m[2][0]);

        const float c20 =  (m[0][1] * m[1][2] - m[0][2] * m[1][1]);
        const float c21 = -(m[0][0] * m[1][2] - m[0][2] * m[1][0]);
        const float c22 =  (m[0][0] * m[1][1] - m[0][1] * m[1][0]);

        const float det = m[0][0] * c00 + m[0][1] * c01 + m[0][2] * c02;
        if (!(math::absf(det) > 1e-20f) || !math::isFinite(det)) {
            return transformVector(n).normalized();
        }
        const Vec3f out{
            c00 * n.x + c01 * n.y + c02 * n.z,
            c10 * n.x + c11 * n.y + c12 * n.z,
            c20 * n.x + c21 * n.y + c22 * n.z
        };
        return (det < 0.0f ? -out : out).normalized();
    }
};

// ============================================================================
// 8. 3D Software Rasterizer Pipeline (Zero-Heap, Perspective-Correct, Clipped)
// ============================================================================

enum class TextureFilter : std::uint8_t {
    Nearest  = 0,
    Bilinear = 1
};

enum class TextureWrap : std::uint8_t {
    Clamp  = 0,
    Repeat = 1
};

enum class CullMode : std::uint8_t {
    None  = 0,
    Back  = 1,
    Front = 2
};

struct TextureView {
    const std::uint32_t* pixels{ nullptr };
    std::uint32_t        width{ 0u };
    std::uint32_t        height{ 0u };
    std::uint32_t        pitchPixels{ 0u };
    TextureFilter        filter{ TextureFilter::Nearest };
    TextureWrap          wrap{ TextureWrap::Repeat };

    [[nodiscard]] constexpr bool isValid() const noexcept {
        return pixels != nullptr && width > 0u && height > 0u && pitchPixels >= width;
    }
};

struct DirectionalLight {
    Vec3f directionToLight{ 0.57735027f, 0.57735027f, -0.57735027f };
    Vec3f color{ 1.0f, 1.0f, 1.0f };
    Vec3f ambient{ 0.15f, 0.15f, 0.15f };
    float specularStrength{ 0.4f };
    float shininess{ 32.0f };
    bool  enabled{ true };
};

struct Vertex3D {
    Vec3f position{};
    Vec3f normal{ 0.0f, 0.0f, -1.0f };
    Vec2f uv{};
    Vec3f color{ 1.0f, 1.0f, 1.0f };
};

struct RenderState3D {
    Mat4f              model{ Mat4f::identity() };
    Mat4f              view{ Mat4f::identity() };
    Mat4f              projection{ Mat4f::identity() };
    Vec3f              cameraPos{ 0.0f, 0.0f, 0.0f };
    DirectionalLight   light{};
    const TextureView* texture{ nullptr };
    const RectI*       viewport{ nullptr };
    const RectI*       scissor{ nullptr };
    CullMode           cullMode{ CullMode::None };
    bool               frontCounterClockwise{ false };
    bool               depthTest{ true };
    bool               depthWrite{ true };
    bool               alphaBlend{ false };
};

struct RasterStats {
    std::uint32_t trianglesSubmitted{ 0u };
    std::uint32_t trianglesClipped{ 0u };
    std::uint32_t trianglesCulled{ 0u };
    std::uint32_t trianglesRasterized{ 0u };
    std::uint64_t pixelsShaded{ 0u };
};

inline void clearDepthBuffer(
    float* depthBuf,
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t pitchPixels = 0u,
    float clearValue = 1.0f) noexcept {
    if (depthBuf == nullptr || width == 0u || height == 0u) {
        return;
    }
    const std::uint32_t stride = (pitchPixels >= width) ? pitchPixels : width;
    for (std::uint32_t y = 0u; y < height; ++y) {
        float* row = depthBuf + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride);
#if PRISMX_RT_HAS_SSE2
        detail::simd::fillRowF32(row, width, clearValue);
#else
        detail::scalar::fillRowF32(row, width, clearValue);
#endif
    }
}

namespace detail {

[[nodiscard]] constexpr std::int32_t resolveTexCoord(
    std::int32_t coord, std::int32_t size, TextureWrap wrap) noexcept {
    if (wrap == TextureWrap::Repeat) {
        std::int32_t m = coord % size;
        return (m < 0) ? (m + size) : m;
    }
    return math::clampI32(coord, 0, size - 1);
}

[[nodiscard]] inline Vec4f fetchTexel(
    const TextureView& tex, std::int32_t x, std::int32_t y) noexcept {
    constexpr float kInv255 = 1.0f / 255.0f;
    const std::int32_t cx = resolveTexCoord(x, static_cast<std::int32_t>(tex.width), tex.wrap);
    const std::int32_t cy = resolveTexCoord(y, static_cast<std::int32_t>(tex.height), tex.wrap);
    const std::uint32_t px = tex.pixels[static_cast<std::size_t>(cy) * tex.pitchPixels + static_cast<std::size_t>(cx)];
    return Vec4f{
        static_cast<float>(unpackR(px)) * kInv255,
        static_cast<float>(unpackG(px)) * kInv255,
        static_cast<float>(unpackB(px)) * kInv255,
        static_cast<float>(unpackA(px)) * kInv255
    };
}

[[nodiscard]] inline Vec4f sampleTexture(const TextureView& tex, float u, float v) noexcept {
    if (!tex.isValid()) {
        return Vec4f{ 1.0f, 1.0f, 1.0f, 1.0f };
    }
    if (!math::isFinite(u)) {
        u = 0.0f;
    }
    if (!math::isFinite(v)) {
        v = 0.0f;
    }
    const float fu = (tex.wrap == TextureWrap::Repeat) ? (u - math::floorf(u)) : math::clampf(u, 0.0f, 1.0f);
    const float fv = (tex.wrap == TextureWrap::Repeat) ? (v - math::floorf(v)) : math::clampf(v, 0.0f, 1.0f);

    if (tex.filter == TextureFilter::Nearest) {
        const std::int32_t tx = math::floorToInt(fu * static_cast<float>(tex.width));
        const std::int32_t ty = math::floorToInt(fv * static_cast<float>(tex.height));
        return fetchTexel(tex, tx, ty);
    }

    const float sx = fu * static_cast<float>(tex.width) - 0.5f;
    const float sy = fv * static_cast<float>(tex.height) - 0.5f;
    const std::int32_t x0 = math::floorToInt(sx);
    const std::int32_t y0 = math::floorToInt(sy);
    const float tx = sx - static_cast<float>(x0);
    const float ty = sy - static_cast<float>(y0);

    const Vec4f c00 = fetchTexel(tex, x0,     y0);
    const Vec4f c10 = fetchTexel(tex, x0 + 1, y0);
    const Vec4f c01 = fetchTexel(tex, x0,     y0 + 1);
    const Vec4f c11 = fetchTexel(tex, x0 + 1, y0 + 1);

    const Vec4f top = Vec4f::lerp(c00, c10, tx);
    const Vec4f bot = Vec4f::lerp(c01, c11, tx);
    return Vec4f::lerp(top, bot, ty);
}

[[nodiscard]] constexpr float safeLerpF(float a, float b, float t) noexcept {
    const float diff = b - a;
    if (math::isFinite(diff)) {
        const float r = a + diff * t;
        if (math::isFinite(r)) {
            return r;
        }
    }
    if (!math::isFinite(a) || !math::isFinite(b) || !math::isFinite(t)) {
        return 0.0f;
    }
    const double td = static_cast<double>(t);
    return static_cast<float>(static_cast<double>(a) * (1.0 - td) + static_cast<double>(b) * td);
}

struct ClipVertex {
    Vec4f clipPos{};
    Vec3f worldPos{};
    Vec3f worldNormal{};
    Vec3f color{};
    Vec2f uv{};

    [[nodiscard]] static constexpr ClipVertex lerp(const ClipVertex& a, const ClipVertex& b, float t) noexcept {
        return ClipVertex{
            Vec4f::lerp(a.clipPos, b.clipPos, t),
            Vec3f::lerp(a.worldPos, b.worldPos, t),
            Vec3f::lerp(a.worldNormal, b.worldNormal, t),
            Vec3f::lerp(a.color, b.color, t),
            Vec2f::lerp(a.uv, b.uv, t)
        };
    }

    [[nodiscard]] static constexpr ClipVertex lerpSafe(const ClipVertex& a, const ClipVertex& b, float t) noexcept {
        return ClipVertex{
            Vec4f{ safeLerpF(a.clipPos.x, b.clipPos.x, t),
                   safeLerpF(a.clipPos.y, b.clipPos.y, t),
                   safeLerpF(a.clipPos.z, b.clipPos.z, t),
                   safeLerpF(a.clipPos.w, b.clipPos.w, t) },
            Vec3f{ safeLerpF(a.worldPos.x, b.worldPos.x, t),
                   safeLerpF(a.worldPos.y, b.worldPos.y, t),
                   safeLerpF(a.worldPos.z, b.worldPos.z, t) },
            Vec3f{ safeLerpF(a.worldNormal.x, b.worldNormal.x, t),
                   safeLerpF(a.worldNormal.y, b.worldNormal.y, t),
                   safeLerpF(a.worldNormal.z, b.worldNormal.z, t) },
            Vec3f{ safeLerpF(a.color.x, b.color.x, t),
                   safeLerpF(a.color.y, b.color.y, t),
                   safeLerpF(a.color.z, b.color.z, t) },
            Vec2f{ safeLerpF(a.uv.x, b.uv.x, t),
                   safeLerpF(a.uv.y, b.uv.y, t) }
        };
    }
};

inline constexpr float kMinClipW = 1e-5f;

[[nodiscard]] constexpr bool clipPosFinite(const Vec4f& c) noexcept {
    return math::isFinite(c.x) && math::isFinite(c.y) && math::isFinite(c.z) && math::isFinite(c.w);
}

// Signed distance to each of the 7 homogeneous frustum clip planes (inside iff >= 0).
// Direct3D / Vulkan clip volume: z in [0, w], x in [-w, w], y in [-w, w], w >= kMinClipW.
[[nodiscard]] constexpr float evalClipPlane(const Vec4f& c, int planeIdx) noexcept {
    switch (planeIdx) {
        case 0: return c.z;              // Near:   z >= 0
        case 1: return c.w - kMinClipW;  // Positive W guard: w >= kMinClipW
        case 2: return c.w - c.z;        // Far:    z <= w
        case 3: return c.w + c.x;        // Left:   x >= -w
        case 4: return c.w - c.x;        // Right:  x <= w
        case 5: return c.w + c.y;        // Bottom: y >= -w
        case 6: return c.w - c.y;        // Top:    y <= w
        default: return 1.0f;
    }
}

[[nodiscard]] constexpr double evalClipPlaneD(const Vec4f& c, int planeIdx) noexcept {
    switch (planeIdx) {
        case 0: return static_cast<double>(c.z);
        case 1: return static_cast<double>(c.w) - static_cast<double>(kMinClipW);
        case 2: return static_cast<double>(c.w) - static_cast<double>(c.z);
        case 3: return static_cast<double>(c.w) + static_cast<double>(c.x);
        case 4: return static_cast<double>(c.w) - static_cast<double>(c.x);
        case 5: return static_cast<double>(c.w) + static_cast<double>(c.y);
        case 6: return static_cast<double>(c.w) - static_cast<double>(c.y);
        default: return 1.0;
    }
}

[[nodiscard]] constexpr std::uint32_t computeClipOutcode(const Vec4f& c) noexcept {
    std::uint32_t code = 0u;
    for (int p = 0; p < 7; ++p) {
        const float d = evalClipPlane(c, p);
        const bool outside = math::isFinite(d) ? (d < 0.0f) : (evalClipPlaneD(c, p) < 0.0);
        if (outside) {
            code |= (1u << static_cast<unsigned>(p));
        }
    }
    return code;
}

inline int clipPolygonAgainstPlane(
    const ClipVertex* inVerts,
    int inCount,
    ClipVertex* outVerts,
    int maxOutVerts,
    int planeIdx) noexcept {
    if (inCount <= 0) {
        return 0;
    }
    int outCount = 0;
    const ClipVertex* prev = &inVerts[inCount - 1];
    if (!clipPosFinite(prev->clipPos)) {
        return 0;
    }
    float prevDist = evalClipPlane(prev->clipPos, planeIdx);
    bool prevInside = math::isFinite(prevDist) ? (prevDist >= 0.0f) : (evalClipPlaneD(prev->clipPos, planeIdx) >= 0.0);

    for (int i = 0; i < inCount; ++i) {
        const ClipVertex* curr = &inVerts[i];
        if (!clipPosFinite(curr->clipPos)) {
            return 0;
        }
        const float currDist = evalClipPlane(curr->clipPos, planeIdx);
        const bool currInside = math::isFinite(currDist) ? (currDist >= 0.0f) : (evalClipPlaneD(curr->clipPos, planeIdx) >= 0.0);

        if (currInside != prevInside) {
            float t = 0.0f;
            const float denom = prevDist - currDist;
            if (math::isFinite(prevDist) && math::isFinite(currDist) && math::isFinite(denom)) {
                t = (math::absf(denom) > 1e-12f)
                    ? math::clampf(prevDist / denom, 0.0f, 1.0f)
                    : 0.0f;
            } else {
                const double pd = evalClipPlaneD(prev->clipPos, planeIdx);
                const double cd = evalClipPlaneD(curr->clipPos, planeIdx);
                const double dd = pd - cd;
                const double absDd = (dd < 0.0) ? -dd : dd;
                if (absDd > 1e-30) {
                    double td = pd / dd;
                    if (td < 0.0) {
                        td = 0.0;
                    } else if (td > 1.0) {
                        td = 1.0;
                    }
                    t = static_cast<float>(td);
                }
            }
            if (outCount < maxOutVerts) {
                if (t <= 0.0f) {
                    outVerts[outCount++] = *prev;
                } else if (t >= 1.0f) {
                    outVerts[outCount++] = *curr;
                } else {
                    outVerts[outCount++] = ClipVertex::lerpSafe(*prev, *curr, t);
                }
            }
        }
        if (currInside) {
            if (outCount < maxOutVerts) {
                outVerts[outCount++] = *curr;
            }
        }

        prev = curr;
        prevDist = currDist;
        prevInside = currInside;
    }
    return outCount;
}

[[nodiscard]] constexpr float edgeFunction(const Vec2f& a, const Vec2f& b, const Vec2f& p) noexcept {
    return (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x);
}

// Top-left fill rule for Y-down screen space with clockwise (area2 > 0) winding.
[[nodiscard]] constexpr bool isTopLeftEdge(const Vec2f& a, const Vec2f& b) noexcept {
    return (a.y == b.y && b.x > a.x) || (b.y < a.y);
}

inline void rasterizeClippedTriangle(
    const Surface32& colorTarget,
    float* depthBuf,
    std::uint32_t depthStride,
    const RectI& vp,
    const RectI& scissor,
    const RenderState3D& state,
    const Vec3f& lightDirNorm,
    ClipVertex v0,
    ClipVertex v1,
    ClipVertex v2,
    RasterStats& stats) noexcept {
    if (!clipPosFinite(v0.clipPos) ||
        !clipPosFinite(v1.clipPos) ||
        !clipPosFinite(v2.clipPos) ||
        !(v0.clipPos.w >= kMinClipW * 0.5f) ||
        !(v1.clipPos.w >= kMinClipW * 0.5f) ||
        !(v2.clipPos.w >= kMinClipW * 0.5f)) {
        return;
    }

    float invW0 = 1.0f / v0.clipPos.w;
    float invW1 = 1.0f / v1.clipPos.w;
    float invW2 = 1.0f / v2.clipPos.w;
    if (!math::isFinite(invW0) || !math::isFinite(invW1) || !math::isFinite(invW2)) {
        return;
    }

    const float vpX = static_cast<float>(vp.x);
    const float vpY = static_cast<float>(vp.y);
    const float vpW = static_cast<float>(vp.w);
    const float vpH = static_cast<float>(vp.h);

    Vec2f p0{
        vpX + (v0.clipPos.x * invW0 * 0.5f + 0.5f) * vpW,
        vpY + (0.5f - v0.clipPos.y * invW0 * 0.5f) * vpH
    };
    Vec2f p1{
        vpX + (v1.clipPos.x * invW1 * 0.5f + 0.5f) * vpW,
        vpY + (0.5f - v1.clipPos.y * invW1 * 0.5f) * vpH
    };
    Vec2f p2{
        vpX + (v2.clipPos.x * invW2 * 0.5f + 0.5f) * vpW,
        vpY + (0.5f - v2.clipPos.y * invW2 * 0.5f) * vpH
    };

    float sz0 = v0.clipPos.z * invW0;
    float sz1 = v1.clipPos.z * invW1;
    float sz2 = v2.clipPos.z * invW2;

    if (!math::isFinite(p0.x) || !math::isFinite(p0.y) ||
        !math::isFinite(p1.x) || !math::isFinite(p1.y) ||
        !math::isFinite(p2.x) || !math::isFinite(p2.y) ||
        !math::isFinite(sz0)  || !math::isFinite(sz1)  || !math::isFinite(sz2)) {
        return;
    }

    float area2 = edgeFunction(p0, p1, p2);
    if (!math::isFinite(area2) || math::absf(area2) < 1e-6f) {
        stats.trianglesCulled++;
        return;
    }

    const bool isFront = state.frontCounterClockwise ? (area2 < 0.0f) : (area2 > 0.0f);
    if ((state.cullMode == CullMode::Back && !isFront) ||
        (state.cullMode == CullMode::Front && isFront)) {
        stats.trianglesCulled++;
        return;
    }

    if (area2 < 0.0f) {
        const ClipVertex tmpV = v1; v1 = v2; v2 = tmpV;
        const Vec2f tmpP = p1; p1 = p2; p2 = tmpP;
        const float tmpInvW = invW1; invW1 = invW2; invW2 = tmpInvW;
        const float tmpSz = sz1; sz1 = sz2; sz2 = tmpSz;
        area2 = -area2;
    }

    const float minXf = math::minf(p0.x, math::minf(p1.x, p2.x));
    const float maxXf = math::maxf(p0.x, math::maxf(p1.x, p2.x));
    const float minYf = math::minf(p0.y, math::minf(p1.y, p2.y));
    const float maxYf = math::maxf(p0.y, math::maxf(p1.y, p2.y));

    const std::int32_t scMinX = scissor.x;
    const std::int32_t scMinY = scissor.y;
    const std::int32_t scMaxX = static_cast<std::int32_t>(scissor.right64()) - 1;
    const std::int32_t scMaxY = static_cast<std::int32_t>(scissor.bottom64()) - 1;

    const std::int32_t minX = math::maxI32(scMinX, math::floorToInt(minXf));
    const std::int32_t maxX = math::minI32(scMaxX, math::ceilToInt(maxXf));
    const std::int32_t minY = math::maxI32(scMinY, math::floorToInt(minYf));
    const std::int32_t maxY = math::minI32(scMaxY, math::ceilToInt(maxYf));

    if (minX > maxX || minY > maxY) {
        return;
    }

    const float invArea2 = 1.0f / area2;
    if (!math::isFinite(invArea2) || invArea2 == 0.0f) {
        stats.trianglesCulled++;
        return;
    }

    stats.trianglesRasterized++;
    const bool tl0 = isTopLeftEdge(p1, p2);
    const bool tl1 = isTopLeftEdge(p2, p0);
    const bool tl2 = isTopLeftEdge(p0, p1);
    const bool hasTex = (state.texture != nullptr) && state.texture->isValid();
    const bool hasDepth = (depthBuf != nullptr);

    for (std::int32_t py = minY; py <= maxY; ++py) {
        std::uint32_t* colorRow = colorTarget.rowPtr(static_cast<std::uint32_t>(py));
        float* depthRow = hasDepth
            ? (depthBuf + static_cast<std::size_t>(py) * static_cast<std::size_t>(depthStride))
            : nullptr;
        const float sampleY = static_cast<float>(py) + 0.5f;

        for (std::int32_t px = minX; px <= maxX; ++px) {
            const Vec2f sp{ static_cast<float>(px) + 0.5f, sampleY };
            const float e0 = edgeFunction(p1, p2, sp);
            const float e1 = edgeFunction(p2, p0, sp);
            const float e2 = edgeFunction(p0, p1, sp);

            const bool in0 = (e0 > 0.0f) || (e0 == 0.0f && tl0);
            const bool in1 = (e1 > 0.0f) || (e1 == 0.0f && tl1);
            const bool in2 = (e2 > 0.0f) || (e2 == 0.0f && tl2);
            if (!(in0 && in1 && in2)) {
                continue;
            }

            const float b0 = e0 * invArea2;
            const float b1 = e1 * invArea2;
            const float b2 = e2 * invArea2;

            // NDC depth z/w is linear in screen space.
            const float depth = b0 * sz0 + b1 * sz1 + b2 * sz2;
            if (!math::isFinite(depth) || depth < -1e-5f || depth > 1.00001f) {
                continue;
            }
            const float clampedDepth = math::clampf(depth, 0.0f, 1.0f);

            if (hasDepth && state.depthTest) {
                if (clampedDepth >= depthRow[static_cast<std::size_t>(px)]) {
                    continue;
                }
            }

            // Perspective-correct interpolation via 1/w weights.
            const float w0 = b0 * invW0;
            const float w1 = b1 * invW1;
            const float w2 = b2 * invW2;
            const float wSum = w0 + w1 + w2;
            if (!math::isFinite(wSum) || wSum <= 1e-12f) {
                continue;
            }
            const float invWSum = 1.0f / wSum;
            if (!math::isFinite(invWSum)) {
                continue;
            }
            const float pw0 = w0 * invWSum;
            const float pw1 = w1 * invWSum;
            const float pw2 = w2 * invWSum;

            Vec3f albedo{
                v0.color.x * pw0 + v1.color.x * pw1 + v2.color.x * pw2,
                v0.color.y * pw0 + v1.color.y * pw1 + v2.color.y * pw2,
                v0.color.z * pw0 + v1.color.z * pw1 + v2.color.z * pw2
            };
            float alpha = 1.0f;

            if (hasTex) {
                const float u = v0.uv.x * pw0 + v1.uv.x * pw1 + v2.uv.x * pw2;
                const float v = v0.uv.y * pw0 + v1.uv.y * pw1 + v2.uv.y * pw2;
                const Vec4f texSample = sampleTexture(*state.texture, u, v);
                albedo.x *= texSample.x;
                albedo.y *= texSample.y;
                albedo.z *= texSample.z;
                alpha = texSample.w;
            }

            Vec3f shaded = albedo;
            if (state.light.enabled) {
                const Vec3f interpN{
                    v0.worldNormal.x * pw0 + v1.worldNormal.x * pw1 + v2.worldNormal.x * pw2,
                    v0.worldNormal.y * pw0 + v1.worldNormal.y * pw1 + v2.worldNormal.y * pw2,
                    v0.worldNormal.z * pw0 + v1.worldNormal.z * pw1 + v2.worldNormal.z * pw2
                };
                const Vec3f n = interpN.normalized();
                const float ndotl = math::maxf(0.0f, n.dot(lightDirNorm));

                shaded = Vec3f{
                    albedo.x * (state.light.ambient.x + state.light.color.x * ndotl),
                    albedo.y * (state.light.ambient.y + state.light.color.y * ndotl),
                    albedo.z * (state.light.ambient.z + state.light.color.z * ndotl)
                };

                if (ndotl > 0.0f && state.light.specularStrength > 0.0f) {
                    const Vec3f worldPos{
                        v0.worldPos.x * pw0 + v1.worldPos.x * pw1 + v2.worldPos.x * pw2,
                        v0.worldPos.y * pw0 + v1.worldPos.y * pw1 + v2.worldPos.y * pw2,
                        v0.worldPos.z * pw0 + v1.worldPos.z * pw1 + v2.worldPos.z * pw2
                    };
                    const Vec3f viewDir = (state.cameraPos - worldPos).normalized();
                    const Vec3f halfVec = (lightDirNorm + viewDir).normalized();
                    const float ndoth = math::maxf(0.0f, n.dot(halfVec));
                    if (ndoth > 0.0f) {
                        const float spec = state.light.specularStrength *
                                           math::powf(ndoth, state.light.shininess);
                        shaded.x += state.light.color.x * spec;
                        shaded.y += state.light.color.y * spec;
                        shaded.z += state.light.color.z * spec;
                    }
                }
            }

            if (hasDepth && state.depthWrite) {
                depthRow[static_cast<std::size_t>(px)] = clampedDepth;
            }

            const std::uint32_t outBGRA = packBGRA(
                math::floatToU8(shaded.z),
                math::floatToU8(shaded.y),
                math::floatToU8(shaded.x),
                math::floatToU8(alpha));

            if (state.alphaBlend) {
                colorRow[static_cast<std::size_t>(px)] =
                    blendSrcOverStraight(colorRow[static_cast<std::size_t>(px)], outBGRA);
            } else {
                colorRow[static_cast<std::size_t>(px)] = outBGRA;
            }
            stats.pixelsShaded++;
        }
    }
}

} // namespace detail

// Indexed 3D mesh rasterizer:
//  - Model-View-Projection transformation
//  - Full 7-plane homogeneous 4D frustum clipping (including near z >= 0 and w > 0)
//  - Perspective-correct 1/w barycentric rasterization with top-left fill rule
//  - 32-bit float Z-buffer occlusion (caller-owned depthBuf, zero heap)
//  - Directional Lambertian + Blinn-Phong specular shading & nearest/bilinear texturing
inline RasterStats drawMeshIndexed(
    const Surface32& colorTarget,
    float* depthBuf,
    const Vertex3D* vertices,
    std::size_t vertexCount,
    const std::uint32_t* indices,
    std::size_t indexCount,
    const RenderState3D& state,
    std::uint32_t depthPitchPixels = 0u) noexcept {
    RasterStats stats{};
    if (!colorTarget.isValid() || vertices == nullptr || indices == nullptr ||
        vertexCount == 0u || indexCount < 3u) {
        return stats;
    }

    const RectI vp = (state.viewport != nullptr) ? *state.viewport : colorTarget.bounds();
    if (vp.isEmpty()) {
        return stats;
    }

    RectI scissor = colorTarget.bounds().intersect(vp);
    if (state.scissor != nullptr) {
        scissor = scissor.intersect(*state.scissor);
    }
    if (scissor.isEmpty()) {
        return stats;
    }

    const std::uint32_t depthStride = (depthPitchPixels >= colorTarget.width)
        ? depthPitchPixels
        : colorTarget.width;
    const Mat4f vpMat = state.projection * state.view;
    const Mat4f mvp = vpMat * state.model;
    const Vec3f lightDirNorm = state.light.directionToLight.normalized();

    const std::size_t triCount = indexCount / 3u;
    for (std::size_t t = 0u; t < triCount; ++t) {
        const std::uint32_t i0 = indices[t * 3u + 0u];
        const std::uint32_t i1 = indices[t * 3u + 1u];
        const std::uint32_t i2 = indices[t * 3u + 2u];
        if (i0 >= vertexCount || i1 >= vertexCount || i2 >= vertexCount) {
            continue;
        }
        stats.trianglesSubmitted++;

        const Vertex3D& src0 = vertices[i0];
        const Vertex3D& src1 = vertices[i1];
        const Vertex3D& src2 = vertices[i2];

        detail::ClipVertex cv0{
            mvp * Vec4f{ src0.position, 1.0f },
            state.model.transformPoint(src0.position),
            state.model.transformNormal(src0.normal),
            src0.color,
            src0.uv
        };
        detail::ClipVertex cv1{
            mvp * Vec4f{ src1.position, 1.0f },
            state.model.transformPoint(src1.position),
            state.model.transformNormal(src1.normal),
            src1.color,
            src1.uv
        };
        detail::ClipVertex cv2{
            mvp * Vec4f{ src2.position, 1.0f },
            state.model.transformPoint(src2.position),
            state.model.transformNormal(src2.normal),
            src2.color,
            src2.uv
        };

        if (!detail::clipPosFinite(cv0.clipPos) ||
            !detail::clipPosFinite(cv1.clipPos) ||
            !detail::clipPosFinite(cv2.clipPos)) {
            stats.trianglesCulled++;
            continue;
        }

        const std::uint32_t out0 = detail::computeClipOutcode(cv0.clipPos);
        const std::uint32_t out1 = detail::computeClipOutcode(cv1.clipPos);
        const std::uint32_t out2 = detail::computeClipOutcode(cv2.clipPos);

        // Exact homogeneous trivial reject.
        if ((out0 & out1 & out2) != 0u) {
            stats.trianglesCulled++;
            continue;
        }

        // Fast path: all 3 vertices strictly inside the view frustum.
        if ((out0 | out1 | out2) == 0u) {
            detail::rasterizeClippedTriangle(
                colorTarget, depthBuf, depthStride, vp, scissor, state, lightDirNorm,
                cv0, cv1, cv2, stats);
            continue;
        }

        // Full Sutherland-Hodgman 4D clip against all 7 planes (zero heap).
        stats.trianglesClipped++;
        constexpr int kMaxClipVerts = 12;
        detail::ClipVertex polyA[kMaxClipVerts]{};
        detail::ClipVertex polyB[kMaxClipVerts]{};
        polyA[0] = cv0;
        polyA[1] = cv1;
        polyA[2] = cv2;
        int count = 3;

        const std::uint32_t anyOut = out0 | out1 | out2;
        detail::ClipVertex* srcPoly = polyA;
        detail::ClipVertex* dstPoly = polyB;
        for (int p = 0; p < 7; ++p) {
            if ((anyOut & (1u << static_cast<unsigned>(p))) == 0u) {
                continue;
            }
            count = detail::clipPolygonAgainstPlane(srcPoly, count, dstPoly, kMaxClipVerts, p);
            if (count < 3) {
                break;
            }
            detail::ClipVertex* tmp = srcPoly;
            srcPoly = dstPoly;
            dstPoly = tmp;
        }

        if (count < 3) {
            stats.trianglesCulled++;
            continue;
        }

        // Fan-triangulate the clipped convex polygon.
        for (int k = 1; k + 1 < count; ++k) {
            detail::rasterizeClippedTriangle(
                colorTarget, depthBuf, depthStride, vp, scissor, state, lightDirNorm,
                srcPoly[0], srcPoly[k], srcPoly[k + 1], stats);
        }
    }

    return stats;
}

inline RasterStats drawTriangle3D(
    const Surface32& colorTarget,
    float* depthBuf,
    const Vertex3D& v0,
    const Vertex3D& v1,
    const Vertex3D& v2,
    const RenderState3D& state,
    std::uint32_t depthPitchPixels = 0u) noexcept {
    const Vertex3D verts[3] = { v0, v1, v2 };
    constexpr std::uint32_t indices[3] = { 0u, 1u, 2u };
    return drawMeshIndexed(colorTarget, depthBuf, verts, 3u, indices, 3u, state, depthPitchPixels);
}

} // namespace prismx::rt
