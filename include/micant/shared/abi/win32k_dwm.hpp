// ============================================================================
// MicaNT: Canonical NT Win32k / DWM Compositor, Multi-Window Input Queue,
//         System Clipboard & WDDM/DXGKRNL ABI (Milestone 58)
// (include/micant/shared/abi/win32k_dwm.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, win32k.sys,
//   micadiag.sys, Ring-3 ntdll.dll, gdi32.dll, user32.dll, and Win32 GUI apps:
//     - SSN 0xE5: NtUserWindowOpMica (PostMessage/SendMessage/SetWindowPos/
//       ShowWindow/FindWindow/EnumWindows/WindowFromPoint/Timers/DWM Attrs/
//       Backbuffer Pixel Verify)
//     - SSN 0xE6: NtUserInputOpMica (SendInput mouse+kbd, GetCursorPos,
//       SetCursorPos, GetAsyncKeyState, PumpInput)
//     - SSN 0xE7: NtUserClipboardOpMica (Open/Close/Empty/Set/Get/Format/Seq)
//     - SSN 0xE8: NtWin32kQueryTelemetryMica (MicaWin32kTelemetry + WDK 118)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_WIN32K_58_MAGIC             = 0x574B3538u; // 'WK58'

// Canonical Win32 Window Messages
inline constexpr uint32_t MICA_WM_CREATE                   = 0x0001u;
inline constexpr uint32_t MICA_WM_DESTROY                  = 0x0002u;
inline constexpr uint32_t MICA_WM_MOVE                     = 0x0003u;
inline constexpr uint32_t MICA_WM_SIZE                     = 0x0005u;
inline constexpr uint32_t MICA_WM_ACTIVATE                 = 0x0006u;
inline constexpr uint32_t MICA_WM_SETFOCUS                 = 0x0007u;
inline constexpr uint32_t MICA_WM_KILLFOCUS                = 0x0008u;
inline constexpr uint32_t MICA_WM_SETTEXT                  = 0x000Cu;
inline constexpr uint32_t MICA_WM_GETTEXT                  = 0x000Du;
inline constexpr uint32_t MICA_WM_PAINT                    = 0x000Fu;
inline constexpr uint32_t MICA_WM_CLOSE                    = 0x0010u;
inline constexpr uint32_t MICA_WM_QUIT                     = 0x0012u;
inline constexpr uint32_t MICA_WM_SHOWWINDOW               = 0x0018u;
inline constexpr uint32_t MICA_WM_KEYDOWN                  = 0x0100u;
inline constexpr uint32_t MICA_WM_KEYUP                    = 0x0101u;
inline constexpr uint32_t MICA_WM_CHAR                     = 0x0102u;
inline constexpr uint32_t MICA_WM_TIMER                    = 0x0113u;
inline constexpr uint32_t MICA_WM_MOUSEMOVE                = 0x0200u;
inline constexpr uint32_t MICA_WM_LBUTTONDOWN              = 0x0201u;
inline constexpr uint32_t MICA_WM_LBUTTONUP                = 0x0202u;
inline constexpr uint32_t MICA_WM_RBUTTONDOWN              = 0x0204u;
inline constexpr uint32_t MICA_WM_RBUTTONUP                = 0x0205u;
inline constexpr uint32_t MICA_WM_USER                     = 0x0400u;
inline constexpr uint32_t MICA_WM_APP                      = 0x8000u;

// Canonical Win32 ShowWindow / SetWindowPos / DWM Attributes / Clipboard
inline constexpr int32_t  MICA_SW_HIDE                     = 0;
inline constexpr int32_t  MICA_SW_SHOWNORMAL               = 1;
inline constexpr int32_t  MICA_SW_MINIMIZE                 = 6;
inline constexpr int32_t  MICA_SW_RESTORE                  = 9;

inline constexpr uint32_t MICA_SWP_NOSIZE                  = 0x0001u;
inline constexpr uint32_t MICA_SWP_NOMOVE                  = 0x0002u;
inline constexpr uint32_t MICA_SWP_NOZORDER                = 0x0004u;
inline constexpr uint32_t MICA_SWP_SHOWWINDOW              = 0x0040u;
inline constexpr uint32_t MICA_SWP_HIDEWINDOW              = 0x0080u;

inline constexpr uint32_t MICA_DWMWA_USE_IMMERSIVE_DARK    = 20u;
inline constexpr uint32_t MICA_DWMWA_WINDOW_CORNER_PREF    = 33u;
inline constexpr uint32_t MICA_DWMWA_BORDER_COLOR          = 34u;
inline constexpr uint32_t MICA_DWMWA_SYSTEMBACKDROP_TYPE   = 38u;

inline constexpr uint32_t MICA_DWMSBT_AUTO                 = 0u;
inline constexpr uint32_t MICA_DWMSBT_NONE                 = 1u;
inline constexpr uint32_t MICA_DWMSBT_MAINWINDOW           = 2u; // Frosted Mica
inline constexpr uint32_t MICA_DWMSBT_TRANSIENTWINDOW      = 3u; // Acrylic
inline constexpr uint32_t MICA_DWMSBT_TABBEDWINDOW         = 4u; // Mica Alt

inline constexpr uint32_t MICA_CF_TEXT                     = 1u;
inline constexpr uint32_t MICA_CF_UNICODETEXT              = 13u;

// SSN 0xE5: Win32k Window Manager Operations
inline constexpr uint32_t MICA_W32K_OP_POST_MSG            = 1u;
inline constexpr uint32_t MICA_W32K_OP_SEND_MSG_BEGIN      = 2u;
inline constexpr uint32_t MICA_W32K_OP_SEND_MSG_POLL       = 3u;
inline constexpr uint32_t MICA_W32K_OP_SEND_MSG_REPLY      = 4u;
inline constexpr uint32_t MICA_W32K_OP_SET_WINDOW_POS      = 5u;
inline constexpr uint32_t MICA_W32K_OP_SHOW_WINDOW         = 6u;
inline constexpr uint32_t MICA_W32K_OP_SET_FOREGROUND      = 7u;
inline constexpr uint32_t MICA_W32K_OP_GET_FOREGROUND      = 8u;
inline constexpr uint32_t MICA_W32K_OP_FIND_WINDOW         = 9u;
inline constexpr uint32_t MICA_W32K_OP_GET_WINDOW_RECT     = 10u;
inline constexpr uint32_t MICA_W32K_OP_SET_WINDOW_TEXT     = 11u;
inline constexpr uint32_t MICA_W32K_OP_GET_WINDOW_TEXT     = 12u;
inline constexpr uint32_t MICA_W32K_OP_WINDOW_FROM_POINT   = 13u;
inline constexpr uint32_t MICA_W32K_OP_GET_WINDOW_PID      = 14u;
inline constexpr uint32_t MICA_W32K_OP_IS_WINDOW           = 15u;
inline constexpr uint32_t MICA_W32K_OP_DWM_SET_ATTR        = 16u;
inline constexpr uint32_t MICA_W32K_OP_DWM_GET_ATTR        = 17u;
inline constexpr uint32_t MICA_W32K_OP_SET_TIMER           = 18u;
inline constexpr uint32_t MICA_W32K_OP_KILL_TIMER          = 19u;
inline constexpr uint32_t MICA_W32K_OP_ENUM_WINDOWS        = 20u;
inline constexpr uint32_t MICA_W32K_OP_READ_BACKBUF_PIXEL  = 21u;

// SSN 0xE6: Win32k Hardware Input Operations
inline constexpr uint32_t MICA_INPUT_OP_MOUSE              = 1u;
inline constexpr uint32_t MICA_INPUT_OP_KEY                = 2u;
inline constexpr uint32_t MICA_INPUT_OP_GET_CURSOR_POS     = 3u;
inline constexpr uint32_t MICA_INPUT_OP_SET_CURSOR_POS     = 4u;
inline constexpr uint32_t MICA_INPUT_OP_GET_ASYNC_KEY      = 5u;
inline constexpr uint32_t MICA_INPUT_OP_PUMP               = 6u;

// Mouse event flags for MICA_INPUT_OP_MOUSE
inline constexpr uint32_t MICA_MOUSEEVENTF_MOVE            = 0x0001u;
inline constexpr uint32_t MICA_MOUSEEVENTF_LEFTDOWN        = 0x0002u;
inline constexpr uint32_t MICA_MOUSEEVENTF_LEFTUP          = 0x0004u;
inline constexpr uint32_t MICA_MOUSEEVENTF_RIGHTDOWN       = 0x0008u;
inline constexpr uint32_t MICA_MOUSEEVENTF_RIGHTUP         = 0x0010u;
inline constexpr uint32_t MICA_MOUSEEVENTF_ABSOLUTE        = 0x8000u;

// Key event flags for MICA_INPUT_OP_KEY
inline constexpr uint32_t MICA_KEYEVENTF_KEYUP             = 0x0002u;

// SSN 0xE7: Win32k Ring-0 Clipboard Operations
inline constexpr uint32_t MICA_CLIP_OP_OPEN                = 1u;
inline constexpr uint32_t MICA_CLIP_OP_CLOSE               = 2u;
inline constexpr uint32_t MICA_CLIP_OP_EMPTY               = 3u;
inline constexpr uint32_t MICA_CLIP_OP_SET_DATA            = 4u;
inline constexpr uint32_t MICA_CLIP_OP_GET_DATA            = 5u;
inline constexpr uint32_t MICA_CLIP_OP_IS_FMT_AVAIL        = 6u;
inline constexpr uint32_t MICA_CLIP_OP_GET_SEQ             = 7u;

// SSN 0xE5 Request/Reply (104 B)
struct MicaWin32kOpReq {
    uint32_t op{0u};
    uint32_t msgOrAttr{0u};
    uint64_t hwnd{0u};
    uint64_t outHwnd{0u};
    uint64_t wParam{0u};
    int64_t  lParam{0};
    int64_t  outResult{0};
    int32_t  x{0};
    int32_t  y{0};
    int32_t  w{0};
    int32_t  h{0};
    uint32_t flags{0u};
    uint32_t outValue{0u};
    uint64_t bufVa{0u};
    uint32_t bufLen{0u};
    uint32_t outLen{0u};
    uint64_t syncToken{0u};
    uint32_t outDone{0u};
    uint32_t reserved{0u};
};
static_assert(sizeof(MicaWin32kOpReq) == 104, "MicaWin32kOpReq ABI mismatch");

// SSN 0xE6 Input Request/Reply (48 B)
struct MicaWin32kInputReq {
    uint32_t op{0u};
    uint32_t flags{0u};
    int32_t  dx{0};
    int32_t  dy{0};
    uint32_t vkOrScan{0u};
    uint32_t ch{0u};
    int32_t  outX{0};
    int32_t  outY{0};
    int32_t  outKeyState{0};
    uint32_t outStatus{0u};
    uint64_t reserved{0u};
};
static_assert(sizeof(MicaWin32kInputReq) == 48, "MicaWin32kInputReq ABI mismatch");

// SSN 0xE7 Clipboard Request/Reply (48 B)
struct MicaWin32kClipboardReq {
    uint32_t op{0u};
    uint32_t format{0u};
    uint64_t hwnd{0u};
    uint64_t bufVa{0u};
    uint32_t bufLen{0u};
    uint32_t outLen{0u};
    uint32_t outBool{0u};
    uint32_t outSeq{0u};
    uint64_t reserved{0u};
};
static_assert(sizeof(MicaWin32kClipboardReq) == 48, "MicaWin32kClipboardReq ABI mismatch");

// Window Enumeration Snapshot (128 B)
struct MicaWin32kWindowInfo {
    uint64_t hwnd{0u};
    uint32_t ownerPid{0u};
    uint32_t sessionId{0u};
    int32_t  x{0};
    int32_t  y{0};
    int32_t  clientW{0};
    int32_t  clientH{0};
    uint32_t zOrder{0u};
    uint32_t visible{0u};
    uint32_t minimized{0u};
    uint32_t backdropType{0u};
    uint32_t borderColor{0u};
    uint32_t cornerPref{0u};
    char     title[64]{};
    uint64_t reserved{0u};
};
static_assert(sizeof(MicaWin32kWindowInfo) == 128, "MicaWin32kWindowInfo ABI mismatch");

// SSN 0xE8: Milestone 58 Win32k / DWM / WDDM Telemetry (128 B)
struct MicaWin32kTelemetry {
    uint32_t magic{0u};
    uint32_t wdkExportsTotal{0u};
    uint32_t activeWindows{0u};
    uint32_t visibleWindows{0u};
    uint32_t activeTimers{0u};
    uint32_t registeredGfxAdapters{0u};
    uint32_t activeDxgSurfaces{0u};
    uint32_t clipboardSeq{0u};
    uint32_t clipboardOwnerPid{0u};
    uint32_t screenWidth{0u};
    uint32_t screenHeight{0u};
    uint32_t desktopSessionId{0u};
    uint64_t focusedHwnd{0u};
    int32_t  mouseX{0};
    int32_t  mouseY{0};
    uint64_t totalWindowsCreated{0u};
    uint64_t totalWindowsDestroyed{0u};
    uint64_t totalAutoReclaimedWindows{0u};
    uint64_t totalMessagesPosted{0u};
    uint64_t totalMessagesSent{0u};
    uint64_t totalCompositeFrames{0u};
    uint64_t totalVsyncTicks{0u};
    uint64_t totalWdkGfxCalls{0u};
};
static_assert(sizeof(MicaWin32kTelemetry) == 128, "MicaWin32kTelemetry ABI mismatch");

} // namespace micant::abi
