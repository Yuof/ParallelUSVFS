/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.
FastUSVFS MO2 2.5.2 accelerator module (C) 2026 FastUSVFS contributors.

This file is part of usvfs.

usvfs is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

usvfs is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with usvfs. If not, see <http://www.gnu.org/licenses/>.
*/
#include "mo2_252_accel.h"

#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))

#include "hookcallcontext.h"
#include <spdlog/spdlog.h>
#include <stringcast.h>
#include <stringutils.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <intrin.h>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace usvfs::mo2accel
{

namespace
{

namespace ush = usvfs::shared;
using usvfs::bulk::normalizeLowerPathW;
using usvfs::bulk::ScannedDir;
using usvfs::bulk::ScannedFile;
using usvfs::bulk::ScannedRoot;
using usvfs::bulk::scanDirectoryTree;
using usvfs::bulk::wideToUtf8Fast;

std::atomic<bool> g_processDetaching{false};

bool isEnvFlagSet(const wchar_t* name) noexcept
{
  wchar_t buf[8]{};
  return ::GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf))) > 0 &&
         buf[0] == L'1';
}

bool isMasterAccelDisabled() noexcept
{
  return isEnvFlagSet(L"USVFS_NO_MO2_ACCEL");
}

bool pinSelfModuleOnce() noexcept
{
  static const bool pinned = []() noexcept {
    HMODULE selfMod = nullptr;
    return ::GetModuleHandleExW(
               GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
               reinterpret_cast<LPCWSTR>(&pinSelfModuleOnce), &selfMod) != 0;
  }();
  return pinned;
}

bool getPeIdentity(const std::uint8_t* base, std::size_t& outSize,
                   std::uint32_t& outTimeDateStamp) noexcept
{
  outSize          = 0;
  outTimeDateStamp = 0;
  if (!base) {
    return false;
  }
  const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
      dos->e_lfanew > 0x100000) {
    return false;
  }
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE ||
      nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return false;
  }
  outSize          = nt->OptionalHeader.SizeOfImage;
  outTimeDateStamp = nt->FileHeader.TimeDateStamp;
  return true;
}

std::uint64_t queryDirLastWriteTime(const std::wstring& pathW) noexcept
{
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (!::GetFileAttributesExW(pathW.c_str(), GetFileExInfoStandard, &fad)) {
    return 0;
  }
  return (static_cast<std::uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
         fad.ftLastWriteTime.dwLowDateTime;
}

bool shouldAddToInverseTreeLocal(std::string_view name) noexcept
{
  // Mirrors shouldAddToInverseTree() in usvfs.cpp (.exe / .dll)
  if (name.size() < 4) {
    return false;
  }
  const char* ext = name.data() + name.size() - 4;
  return _strnicmp(ext, ".dll", 4) == 0 || _strnicmp(ext, ".exe", 4) == 0;
}

// ============================================================================
// Portable ModOrganizer.ini mod_directory discovery
// ============================================================================

std::wstring trimWide(std::wstring_view sv)
{
  while (!sv.empty() &&
         (sv.front() == L' ' || sv.front() == L'\t' || sv.front() == L'\r' ||
          sv.front() == L'\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         (sv.back() == L' ' || sv.back() == L'\t' || sv.back() == L'\r' ||
          sv.back() == L'\n')) {
    sv.remove_suffix(1);
  }
  return std::wstring(sv);
}

std::wstring unescapeQtIniPath(std::wstring_view raw)
{
  // Qt QSettings stores paths as forward-slash or @ByteArray(...) or double-backslash
  std::wstring s = trimWide(raw);
  if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
    s = s.substr(1, s.size() - 2);
  }
  if (s.rfind(L"@ByteArray(", 0) == 0 && s.back() == L')') {
    s = s.substr(11, s.size() - 12);
  }
  std::wstring out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == L'\\' && i + 1 < s.size() && s[i + 1] == L'\\') {
      out.push_back(L'\\');
      ++i;
    } else if (s[i] == L'/') {
      out.push_back(L'\\');
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

bool isValidDirW(const std::wstring& p) noexcept
{
  if (p.empty()) {
    return false;
  }
  const DWORD attr = ::GetFileAttributesW(p.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool readIniSettingsDir(const std::wstring& iniPath, const std::wstring& defaultBaseDir,
                        std::wstring& outModsDir)
{
  if (::GetFileAttributesW(iniPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
    return false;
  }
  wchar_t baseBuf[2048]{};
  wchar_t modBuf[2048]{};
  ::GetPrivateProfileStringW(L"Settings", L"base_directory", L"", baseBuf,
                             static_cast<DWORD>(std::size(baseBuf)), iniPath.c_str());
  ::GetPrivateProfileStringW(L"Settings", L"mod_directory", L"", modBuf,
                             static_cast<DWORD>(std::size(modBuf)), iniPath.c_str());

  std::wstring baseDir = unescapeQtIniPath(baseBuf);
  if (baseDir.empty()) {
    baseDir = defaultBaseDir;
  }
  while (baseDir.size() > 3 && baseDir.back() == L'\\') {
    baseDir.pop_back();
  }

  std::wstring modDir = unescapeQtIniPath(modBuf);
  if (modDir.empty()) {
    modDir = baseDir + L"\\mods";
  } else {
    constexpr std::wstring_view kBaseTok = L"%BASE_DIR%";
    const std::size_t pos                = modDir.find(kBaseTok);
    if (pos != std::wstring::npos) {
      modDir.replace(pos, kBaseTok.size(), baseDir);
    } else if (!((modDir.size() >= 2 && modDir[1] == L':') ||
                 (modDir.size() >= 2 && modDir[0] == L'\\' && modDir[1] == L'\\'))) {
      modDir = baseDir + L"\\" + modDir;
    }
  }

  wchar_t fullBuf[MAX_PATH * 4]{};
  const DWORD nFull = ::GetFullPathNameW(
      modDir.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
  if (nFull > 0 && nFull < std::size(fullBuf)) {
    modDir.assign(fullBuf, nFull);
  }
  while (modDir.size() > 3 && modDir.back() == L'\\') {
    modDir.pop_back();
  }
  if (isValidDirW(modDir)) {
    outModsDir = std::move(modDir);
    return true;
  }
  return false;
}

std::wstring discoverMo2ModsDirectory(const std::wstring& exeDir)
{
  std::wstring result;
  // 1. Portable MO2 instance: ModOrganizer.ini right next to ModOrganizer.exe
  if (readIniSettingsDir(exeDir + L"\\ModOrganizer.ini", exeDir, result)) {
    return result;
  }

  // 2. Global MO2 instance (if not portable.txt): check HKCU CurrentInstance
  if (::GetFileAttributesW((exeDir + L"\\portable.txt").c_str()) ==
      INVALID_FILE_ATTRIBUTES) {
    wchar_t instBuf[512]{};
    DWORD sz         = sizeof(instBuf);
    const LSTATUS st = ::RegGetValueW(
        HKEY_CURRENT_USER, L"Software\\Mod Organizer Team\\Mod Organizer",
        L"CurrentInstance", RRF_RT_REG_SZ, nullptr, instBuf, &sz);
    if (st == ERROR_SUCCESS && instBuf[0] != L'\0') {
      wchar_t localApp[MAX_PATH * 2]{};
      const DWORD nLocal = ::GetEnvironmentVariableW(
          L"LOCALAPPDATA", localApp, static_cast<DWORD>(std::size(localApp)));
      if (nLocal > 0 && nLocal < std::size(localApp)) {
        const std::wstring instDir =
            std::wstring(localApp, nLocal) + L"\\ModOrganizer\\" + instBuf;
        if (readIniSettingsDir(instDir + L"\\ModOrganizer.ini", instDir, result)) {
          return result;
        }
      }
    }
  }

  // 3. Conventional fallbacks (.\mods, ..\MODS\mods)
  const std::wstring directMods = exeDir + L"\\mods";
  if (isValidDirW(directMods)) {
    return directMods;
  }
  const std::wstring parentMods = exeDir + L"\\..\\MODS\\mods";
  if (isValidDirW(parentMods)) {
    return parentMods;
  }
  return {};
}

// ============================================================================
// ReShade PEB Fast Check (dxgi.dll+0x41350) + SkyrimSE Early Prefetch
// ============================================================================

using ReShadeDelayedCheckFn = void**(__fastcall*)(void** outIt,
                                                  const std::uint8_t* first,
                                                  const std::uint8_t* last,
                                                  const void* loadedPath);
using LdrLockLoaderLockFn   = LONG(NTAPI*)(ULONG flags, ULONG* disposition, PVOID* cookie);
using LdrUnlockLoaderLockFn = LONG(NTAPI*)(ULONG flags, PVOID cookie);

ReShadeDelayedCheckFn o_ReShadeDelayedCheck = nullptr;
LdrLockLoaderLockFn p_LdrLockLoaderLock     = nullptr;
LdrUnlockLoaderLockFn p_LdrUnlockLoaderLock = nullptr;
std::atomic<bool> g_reshadeFastActive{false};
std::atomic<std::uint64_t> g_reshadeCalls{0};
std::atomic<std::uint64_t> g_reshadeFastSkips{0};
std::atomic<std::uint64_t> g_reshadeFallbacks{0};
std::atomic<std::uint64_t> g_reshadeChecks{0};
std::atomic<std::uint64_t> g_reshadeMismatches{0};

struct UnicodeStringRaw
{
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
};

inline wchar_t normPathCharW(wchar_t c) noexcept
{
  if (c == L'/')
    return L'\\';
  return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

bool wcsPathEqCI(const wchar_t* a, std::size_t aLen, const wchar_t* b,
                 std::size_t bLen) noexcept
{
  if (aLen != bLen)
    return false;
  for (std::size_t i = 0; i < aLen; ++i) {
    if (normPathCharW(a[i]) != normPathCharW(b[i]))
      return false;
  }
  return true;
}

bool isSimpleAsciiPathW(const wchar_t* s, std::size_t len) noexcept
{
  for (std::size_t i = 0; i < len; ++i) {
    const wchar_t ch = s[i];
    if (ch > 0x7F || ch == L'~') {
      return false;
    }
    if (ch == L'.' && i + 1 < len && s[i + 1] == L'.') {
      return false;
    }
  }
  return true;
}

bool extractMsvcPathSpan(const std::uint8_t* entry, const wchar_t*& outPtr,
                         std::size_t& outLen, bool& outIsFullPath) noexcept
{
  const std::size_t len = *reinterpret_cast<const std::size_t*>(entry + 0x10);
  const std::size_t cap = *reinterpret_cast<const std::size_t*>(entry + 0x18);
  const wchar_t* s      = (cap > 7) ? *reinterpret_cast<const wchar_t* const*>(entry)
                                    : reinterpret_cast<const wchar_t*>(entry);
  if (!s || len == 0 || len > 32768)
    return false;
  std::size_t end = len;
  while (end > 0 && (s[end - 1] == L'\\' || s[end - 1] == L'/'))
    --end;
  if (end == 0 || !isSimpleAsciiPathW(s, end))
    return false;
  bool hasSlash = false;
  for (std::size_t i = 0; i < end; ++i) {
    if (s[i] == L'\\' || s[i] == L'/') {
      hasSlash = true;
      break;
    }
  }
  outPtr        = s;
  outLen        = end;
  outIsFullPath = hasSlash;
  return true;
}

int pebConfirmNoneLoaded(const std::uint8_t* first, const std::uint8_t* last) noexcept
{
  if (!p_LdrLockLoaderLock || !p_LdrUnlockLoaderLock)
    return 0;
  constexpr ULONG kTryOnly = 2;  // LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY
  ULONG disp               = 0;
  PVOID cookie             = nullptr;
  if (p_LdrLockLoaderLock(kTryOnly, &disp, &cookie) != 0 || disp != 1) {
    return 0;
  }

  struct PathSpan
  {
    const wchar_t* ptr;
    std::size_t len;
    bool isFull;
  };
  PathSpan spans[64];
  std::size_t nSpans = 0;
  bool tooMany       = false;
  for (const std::uint8_t* p = first; p < last; p += 0x20) {
    const wchar_t* sp = nullptr;
    std::size_t sl    = 0;
    bool isFull       = false;
    if (!extractMsvcPathSpan(p, sp, sl, isFull) || nSpans >= 64) {
      tooMany = true;
      break;
    }
    spans[nSpans++] = {sp, sl, isFull};
  }

  int result = 1;
  if (tooMany) {
    result = 0;
  } else if (nSpans > 0) {
    const auto* peb = reinterpret_cast<const std::uint8_t*>(__readgsqword(0x60));
    const auto* ldr =
        peb ? *reinterpret_cast<const std::uint8_t* const*>(peb + 0x18) : nullptr;
    if (!ldr) {
      result = 0;
    } else {
      const auto* head = reinterpret_cast<const LIST_ENTRY*>(ldr + 0x10);
      for (const LIST_ENTRY* cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        const auto* ent  = reinterpret_cast<const std::uint8_t*>(cur);
        const auto* full = reinterpret_cast<const UnicodeStringRaw*>(ent + 0x48);
        const auto* base = reinterpret_cast<const UnicodeStringRaw*>(ent + 0x58);
        const std::size_t fullLen =
            (full->Buffer && full->Length) ? (full->Length / sizeof(wchar_t)) : 0;
        const std::size_t baseLen =
            (base->Buffer && base->Length) ? (base->Length / sizeof(wchar_t)) : 0;
        if ((fullLen > 0 && !isSimpleAsciiPathW(full->Buffer, fullLen)) ||
            (baseLen > 0 && !isSimpleAsciiPathW(base->Buffer, baseLen))) {
          result = 0;
          break;
        }
        for (std::size_t i = 0; i < nSpans; ++i) {
          if (spans[i].isFull) {
            if (fullLen > 0 &&
                wcsPathEqCI(full->Buffer, fullLen, spans[i].ptr, spans[i].len)) {
              result = 0;
              break;
            }
          } else {
            if (baseLen > 0 &&
                wcsPathEqCI(base->Buffer, baseLen, spans[i].ptr, spans[i].len)) {
              result = 0;
              break;
            }
          }
        }
        if (result == 0)
          break;
      }
    }
  }

  p_LdrUnlockLoaderLock(0, cookie);
  return result;
}

void** __fastcall FastReShadeDelayedCheck(void** outIt, const std::uint8_t* first,
                                          const std::uint8_t* last,
                                          const void* loadedPath)
{
  if (first == last || !first || !last || last < first || ((last - first) & 0x1F) != 0) {
    return o_ReShadeDelayedCheck(outIt, first, last, loadedPath);
  }
  const std::uint64_t idx = g_reshadeCalls.fetch_add(1, std::memory_order_relaxed) + 1;
  if ((idx == 100 || idx == 200 || idx == 400) &&
      !g_processDetaching.load(std::memory_order_acquire)) {
    if (auto log = spdlog::get("usvfs")) {
      log->info("ReShadePebFastCheck stats: calls={}, fastSkips={}, fallbacks={}, "
                "checks={}, MISMATCHES={}",
                idx, g_reshadeFastSkips.load(std::memory_order_relaxed),
                g_reshadeFallbacks.load(std::memory_order_relaxed),
                g_reshadeChecks.load(std::memory_order_relaxed),
                g_reshadeMismatches.load(std::memory_order_relaxed));
    }
  }
  if (!g_reshadeFastActive.load(std::memory_order_acquire)) {
    g_reshadeFallbacks.fetch_add(1, std::memory_order_relaxed);
    return o_ReShadeDelayedCheck(outIt, first, last, loadedPath);
  }

  const int noneLoaded = pebConfirmNoneLoaded(first, last);
  if (noneLoaded == 1) {
    if (idx <= 4 || (idx & 31) == 0) {
      void** r = o_ReShadeDelayedCheck(outIt, first, last, loadedPath);
      g_reshadeChecks.fetch_add(1, std::memory_order_relaxed);
      if (!r || *r != const_cast<std::uint8_t*>(last)) {
        g_reshadeMismatches.fetch_add(1, std::memory_order_relaxed);
        g_reshadeFastActive.store(false, std::memory_order_release);
        if (!g_processDetaching.load(std::memory_order_acquire)) {
          if (auto log = spdlog::get("usvfs")) {
            log->warn("ReShadePebFastCheck parity mismatch at call {}; auto-disabled",
                      idx);
          }
        }
      }
      return r;
    }
    g_reshadeFastSkips.fetch_add(1, std::memory_order_relaxed);
    *outIt = const_cast<std::uint8_t*>(last);
    return outIt;
  }

  g_reshadeFallbacks.fetch_add(1, std::memory_order_relaxed);
  return o_ReShadeDelayedCheck(outIt, first, last, loadedPath);
}

void installReShadePebFastCheck() noexcept
{
  if (isMasterAccelDisabled() || isEnvFlagSet(L"USVFS_NO_RESHADE_FASTCHECK")) {
    return;
  }
  HMODULE hDxgi  = ::GetModuleHandleW(L"dxgi.dll");
  HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
  if (!hDxgi || !hNtdll)
    return;

  const auto* base               = reinterpret_cast<const std::uint8_t*>(hDxgi);
  std::size_t imgSz              = 0;
  std::uint32_t timeDateStamp    = 0;
  constexpr std::uintptr_t kRvaCheck      = 0x41350;
  constexpr std::uint32_t kReshadeStamp   = 0x66e5a620u;
  constexpr std::size_t kReshadeImageSize = 0x493000u;
  if (!getPeIdentity(base, imgSz, timeDateStamp) || timeDateStamp != kReshadeStamp ||
      imgSz != kReshadeImageSize) {
    return;
  }

  p_LdrLockLoaderLock = reinterpret_cast<LdrLockLoaderLockFn>(
      ::GetProcAddress(hNtdll, "LdrLockLoaderLock"));
  p_LdrUnlockLoaderLock = reinterpret_cast<LdrUnlockLoaderLockFn>(
      ::GetProcAddress(hNtdll, "LdrUnlockLoaderLock"));
  if (!p_LdrLockLoaderLock || !p_LdrUnlockLoaderLock)
    return;

  static constexpr std::uint8_t kExp[14] = {0x48, 0x89, 0x5C, 0x24, 0x18, 0x48, 0x89,
                                            0x74, 0x24, 0x20, 0x55, 0x57, 0x41, 0x54};
  if (std::memcmp(base + kRvaCheck, kExp, sizeof(kExp)) != 0 ||
      base[0x4139B] != 0xFF || base[0x4139C] != 0x15) {
    return;
  }

  if (!pinSelfModuleOnce()) {
    return;
  }

  auto* tramp = static_cast<std::uint8_t*>(
      ::VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (!tramp)
    return;
  std::memcpy(tramp, base + kRvaCheck, 14);
  tramp[14] = 0xFF;
  tramp[15] = 0x25;
  std::memset(tramp + 16, 0, 4);
  const auto retAddr = reinterpret_cast<std::uintptr_t>(base + kRvaCheck + 14);
  std::memcpy(tramp + 20, &retAddr, 8);
  DWORD trampOldProt = 0;
  if (!::VirtualProtect(tramp, 64, PAGE_EXECUTE_READ, &trampOldProt)) {
    ::VirtualFree(tramp, 0, MEM_RELEASE);
    return;
  }
  ::FlushInstructionCache(::GetCurrentProcess(), tramp, 28);
  o_ReShadeDelayedCheck = reinterpret_cast<ReShadeDelayedCheckFn>(tramp);

  auto* target  = const_cast<std::uint8_t*>(base + kRvaCheck);
  DWORD oldProt = 0;
  if (!::VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProt))
    return;
  std::uint8_t jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
  const auto fnAddr    = reinterpret_cast<std::uintptr_t>(&FastReShadeDelayedCheck);
  std::memcpy(jmp + 6, &fnAddr, 8);
  std::memcpy(target, jmp, sizeof(jmp));
  ::VirtualProtect(target, 14, oldProt, &oldProt);
  ::FlushInstructionCache(::GetCurrentProcess(), target, 14);
  g_reshadeFastActive.store(true, std::memory_order_release);

  if (auto log = spdlog::get("usvfs")) {
    log->info("ReShadePebFastCheck installed at dxgi.dll+0x41350");
  }
}

struct PrefetchTask
{
  HMODULE pinnedDll = nullptr;
  std::vector<std::wstring> paths;
};

DWORD WINAPI skyrimPrefetchCoordinatorProc(LPVOID param)
{
  std::unique_ptr<PrefetchTask> task(static_cast<PrefetchTask*>(param));
  HMODULE mod = task->pinnedDll;
  const auto t0 = std::chrono::steady_clock::now();
  constexpr std::size_t kThreads = 6;
  std::atomic<std::size_t> nextIdx{0};
  std::atomic<std::uint64_t> totalBytes{0};
  std::atomic<std::uint64_t> filesRead{0};

  auto worker = [&]() {
    usvfs::FunctionGroupLock bypassHooks(usvfs::MutExHookGroup::ALL_GROUPS);
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    std::vector<char> buf(256 * 1024);
    for (;;) {
      if (g_processDetaching.load(std::memory_order_acquire)) {
        break;
      }
      const std::size_t i = nextIdx.fetch_add(1, std::memory_order_relaxed);
      if (i >= task->paths.size())
        break;
      HANDLE h = ::CreateFileW(task->paths[i].c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN,
                               nullptr);
      if (h == INVALID_HANDLE_VALUE)
        continue;
      DWORD nRead      = 0;
      std::uint64_t fb = 0;
      while (!g_processDetaching.load(std::memory_order_acquire) &&
             ::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &nRead,
                        nullptr) &&
             nRead > 0) {
        fb += nRead;
      }
      ::CloseHandle(h);
      if (fb > 0) {
        totalBytes.fetch_add(fb, std::memory_order_relaxed);
        filesRead.fetch_add(1, std::memory_order_relaxed);
      }
    }
  };

  std::vector<std::thread> ths;
  ths.reserve(kThreads);
  for (std::size_t t = 0; t < kThreads; ++t)
    ths.emplace_back(worker);
  for (auto& th : ths)
    th.join();

  if (!g_processDetaching.load(std::memory_order_acquire)) {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    if (auto log = spdlog::get("usvfs")) {
      log->info("skse dll prefetch: {} files, {:.1f} MiB in {} ms",
                filesRead.load(std::memory_order_relaxed),
                static_cast<double>(totalBytes.load(std::memory_order_relaxed)) /
                    (1024.0 * 1024.0),
                ms);
    }
  }
  task.reset();
  if (mod) {
    ::FreeLibraryAndExitThread(mod, 0);
  }
  return 0;
}

void startSkyrimSkseDllPrefetch(usvfs::HookContext* ctx,
                                const boost::filesystem::path& exePath)
{
  if (isMasterAccelDisabled() || isEnvFlagSet(L"USVFS_NO_SKSE_PREFETCH")) {
    return;
  }
  const auto gameDir     = exePath.parent_path();
  const auto dataDirW    = (gameDir / L"Data").wstring();
  const auto pluginsDirW = (gameDir / L"Data" / L"SKSE" / L"Plugins").wstring();
  const std::string dataDirU8 =
      ush::string_cast<std::string>(dataDirW, ush::CodePage::UTF8);
  const std::string pluginsDirU8 =
      ush::string_cast<std::string>(pluginsDirW, ush::CodePage::UTF8);

  std::vector<std::wstring> paths;
  std::vector<std::wstring> cfgPaths;
  paths.reserve(256);
  cfgPaths.reserve(1024);
  paths.push_back((gameDir / L"d3dcompiler_46e.dll").wstring());

  auto hasSuffixCI = [](const std::string& s, const char* suf) noexcept {
    const std::size_t sl = std::strlen(suf);
    return s.size() >= sl && _stricmp(s.c_str() + s.size() - sl, suf) == 0;
  };

  {
    auto node = ctx->redirectionTable()->findNodeView(pluginsDirU8);
    if (node.get() != nullptr) {
      for (auto it = node->filesBegin(); it != node->filesEnd(); ++it) {
        const auto& child = it->second;
        if (child.get() == nullptr || child->isDirectory())
          continue;
        const std::string nm = child->name();
        const char* tgt      = child->data().linkTarget.c_str();
        if (!tgt || !*tgt)
          continue;
        if (hasSuffixCI(nm, ".dll")) {
          paths.push_back(ush::string_cast<std::wstring>(tgt, ush::CodePage::UTF8));
        } else if (hasSuffixCI(nm, ".ini") || hasSuffixCI(nm, ".json") ||
                   hasSuffixCI(nm, ".toml") || hasSuffixCI(nm, ".yaml") ||
                   hasSuffixCI(nm, ".cfg")) {
          cfgPaths.push_back(ush::string_cast<std::wstring>(tgt, ush::CodePage::UTF8));
        }
      }
    }
    auto dNode = ctx->redirectionTable()->findNodeView(dataDirU8);
    if (dNode.get() != nullptr) {
      for (auto it = dNode->filesBegin(); it != dNode->filesEnd(); ++it) {
        const auto& child = it->second;
        if (child.get() == nullptr || child->isDirectory())
          continue;
        const std::string nm = child->name();
        if (hasSuffixCI(nm, "_distr.ini") || hasSuffixCI(nm, "_kid.ini")) {
          const char* tgt = child->data().linkTarget.c_str();
          if (tgt && *tgt) {
            cfgPaths.push_back(ush::string_cast<std::wstring>(tgt, ush::CodePage::UTF8));
          }
        }
      }
    }
  }

  if (paths.size() <= 1)
    return;
  for (auto& cp : cfgPaths)
    paths.push_back(std::move(cp));
  {
    const std::wstring physShaders = (gameDir / L"Data" / L"Skyrim - Shaders.bsa").wstring();
    const std::string shadersU8 =
        ush::string_cast<std::string>(physShaders, ush::CodePage::UTF8);
    bool addedVirtualShaders = false;
    if (auto sNode = ctx->redirectionTable()->findNodeView(shadersU8)) {
      const char* tgt = sNode->data().linkTarget.c_str();
      if (tgt && *tgt) {
        paths.push_back(ush::string_cast<std::wstring>(tgt, ush::CodePage::UTF8));
        addedVirtualShaders = true;
      }
    }
    if (!addedVirtualShaders) {
      paths.push_back(physShaders);
    }
  }
  {
    const std::wstring enbCacheDir = (gameDir / L"enbcache").wstring();
    WIN32_FIND_DATAW fd{};
    HANDLE hf = ::FindFirstFileExW((enbCacheDir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                   FindExSearchNameMatch, nullptr,
                                   FIND_FIRST_EX_LARGE_FETCH);
    if (hf != INVALID_HANDLE_VALUE) {
      do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
          continue;
        paths.push_back(enbCacheDir + L"\\" + fd.cFileName);
      } while (::FindNextFileW(hf, &fd));
      ::FindClose(hf);
    }
  }

  HMODULE selfMod = nullptr;
  if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                            reinterpret_cast<LPCWSTR>(&skyrimPrefetchCoordinatorProc),
                            &selfMod)) {
    return;
  }
  auto* task      = new PrefetchTask();
  task->pinnedDll = selfMod;
  task->paths     = std::move(paths);
  HANDLE hTh = ::CreateThread(nullptr, 0, skyrimPrefetchCoordinatorProc, task, 0, nullptr);
  if (hTh) {
    ::CloseHandle(hTh);
  } else {
    delete task;
    ::FreeLibrary(selfMod);
  }
}

// ============================================================================
// MO2 2.5.2 Accelerators: Mo2PollYield, Mo2FastMeta, PreScan, Mo2FastDirRefresh
// ============================================================================

std::atomic<std::uint64_t> g_mo2PollYields{0};
bool g_mo2PollYieldInstalled = false;
std::atomic<bool> g_mo2TimerBoosted{false};
using TimePeriodFn       = UINT(WINAPI*)(UINT);
using NtDelayExecutionFn = LONG(NTAPI*)(BOOLEAN, PLARGE_INTEGER);
TimePeriodFn g_timeEndPeriod          = nullptr;
NtDelayExecutionFn g_ntDelayExecution = nullptr;

void releaseMo2TimerBoost() noexcept
{
  if (g_mo2TimerBoosted.exchange(false, std::memory_order_acq_rel) && g_timeEndPeriod) {
    g_timeEndPeriod(1);
  }
}

void FastMo2PollYield(const std::int64_t* pMs) noexcept
{
  if (pMs && *pMs == 1) {
    g_mo2PollYields.fetch_add(1, std::memory_order_relaxed);
    if (!g_mo2TimerBoosted.load(std::memory_order_relaxed)) {
      static std::atomic_flag initOnce = ATOMIC_FLAG_INIT;
      if (!initOnce.test_and_set(std::memory_order_acq_rel)) {
        if (HMODULE hWinmm = ::LoadLibraryW(L"winmm.dll")) {
          auto beginFn =
              reinterpret_cast<TimePeriodFn>(::GetProcAddress(hWinmm, "timeBeginPeriod"));
          g_timeEndPeriod =
              reinterpret_cast<TimePeriodFn>(::GetProcAddress(hWinmm, "timeEndPeriod"));
          if (beginFn && beginFn(1) == 0) {
            g_mo2TimerBoosted.store(true, std::memory_order_release);
          }
        }
        if (HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll")) {
          g_ntDelayExecution = reinterpret_cast<NtDelayExecutionFn>(
              ::GetProcAddress(hNtdll, "NtDelayExecution"));
        }
      }
    }
    for (int i = 0; i < 4; ++i) {
      if (::SwitchToThread()) {
        return;
      }
    }
    if (g_ntDelayExecution) {
      LARGE_INTEGER delay{};
      delay.QuadPart = -1500;  // 0.15 ms relative
      g_ntDelayExecution(FALSE, &delay);
    } else {
      ::Sleep(1);
    }
    return;
  }
  if (pMs && *pMs > 0) {
    const auto ms = *pMs > 0x7FFFFFFF ? 0x7FFFFFFFu : static_cast<DWORD>(*pMs);
    ::Sleep(ms);
  }
}

struct Qt6StringRaw
{
  void* d;
  const wchar_t* ptr;
  std::int64_t size;
};
struct Qt6StringListRaw
{
  void* d;
  void* ptr;
  std::int64_t size;
};
using Mo2IniTweaksFn  = Qt6StringListRaw*(__fastcall*)(void* thisMod,
                                                       Qt6StringListRaw* outList);
using Mo2AbsPathFn    = Qt6StringRaw*(__fastcall*)(void* modIface, Qt6StringRaw* outStr);
using Qt6StringDtorFn = void(__fastcall*)(Qt6StringRaw* str);

Mo2IniTweaksFn o_Mo2IniTweaks  = nullptr;
Qt6StringDtorFn g_qt6StringDtor = nullptr;
bool g_mo2FastMetaInstalled    = false;
HANDLE g_mo2MetaDoneEvent      = nullptr;
HANDLE g_mo2PreScanDoneEvent   = nullptr;
std::atomic<bool> g_mo2MetaReady{false};
std::atomic<bool> g_mo2PreScanStarted{false};
std::atomic<std::uint64_t> g_mo2IniTweaksSkipped{0};
std::atomic<std::uint64_t> g_mo2IniTweaksReal{0};
std::atomic<std::uint64_t> g_mo2IniTweaksChecks{0};
std::atomic<std::uint64_t> g_mo2IniTweaksMismatches{0};
std::wstring g_mo2ExeDirW;
// Keyed by full canonical lowercase mod path (not bare folder name!)
std::unordered_set<std::wstring> g_mo2ModsNoIniTweaks;

struct PreScannedEntry
{
  ScannedRoot scanned;
  std::wstring origPathW;
  std::uint64_t rootLastWriteTime{0};
  std::atomic<bool> usedByDirRefresh{false};

  PreScannedEntry() = default;
  PreScannedEntry(PreScannedEntry&& o) noexcept
      : scanned(std::move(o.scanned)),
        origPathW(std::move(o.origPathW)),
        rootLastWriteTime(o.rootLastWriteTime),
        usedByDirRefresh(o.usedByDirRefresh.load(std::memory_order_relaxed))
  {}
};

SRWLOCK g_preScanSrwLock = SRWLOCK_INIT;
std::unordered_map<std::wstring, PreScannedEntry> g_mo2PreScannedMods;
std::atomic<bool> g_mo2PreScanReady{false};
std::atomic<bool> g_mo2PreScanConsumed{false};
std::atomic<bool> g_mo2PreScanInvalidated{false};
std::uint64_t g_mo2PreScanCompletedAtMs = 0;
long long g_mo2PreScanBgMs              = 0;

std::uintptr_t g_mo2FastDirBase = 0;
bool g_mo2FastDirInstalled      = false;
std::atomic<bool> g_mo2FastDirActive{false};
std::atomic<std::uint64_t> g_mo2FastDirHits{0};
std::atomic<std::uint64_t> g_mo2FastDirMisses{0};
std::atomic<std::uint64_t> g_mo2FastDirChecks{0};
std::atomic<std::uint64_t> g_mo2FastDirMismatches{0};

bool containsAsciiTokenCI(const char* buf, DWORD len, const char* pat,
                          DWORD patLen) noexcept
{
  if (len < patLen || patLen == 0) {
    return false;
  }
  const DWORD limit = len - patLen;
  for (DWORD i = 0; i <= limit; ++i) {
    unsigned char c0 = static_cast<unsigned char>(buf[i]);
    if (c0 >= 'A' && c0 <= 'Z') {
      c0 = static_cast<unsigned char>(c0 + ('a' - 'A'));
    }
    if (static_cast<char>(c0) != pat[0]) {
      continue;
    }
    bool ok = true;
    for (DWORD j = 1; j < patLen; ++j) {
      unsigned char c = static_cast<unsigned char>(buf[i + j]);
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<unsigned char>(c + ('a' - 'A'));
      }
      if (static_cast<char>(c) != pat[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      return true;
    }
  }
  return false;
}

bool containsIniTweaksCI(const char* buf, DWORD len) noexcept
{
  // Qt6 QSettings escapes spaces in group names as %20 -> [INI%20Tweaks].
  // Match both literal "ini tweaks" and QSettings-escaped "ini%20tweaks".
  return containsAsciiTokenCI(buf, len, "ini%20tweaks", 12) ||
         containsAsciiTokenCI(buf, len, "ini tweaks", 10);
}

void runMo2BackgroundPreScan(std::wstring modsDir, std::vector<std::wstring> modNames)
{
  const auto t0 = std::chrono::steady_clock::now();
  wchar_t fullBuf[MAX_PATH * 4]{};
  const DWORD nFull = ::GetFullPathNameW(
      modsDir.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
  if (nFull > 0 && nFull < std::size(fullBuf)) {
    modsDir.assign(fullBuf, nFull);
  }
  while (!modsDir.empty() && (modsDir.back() == L'\\' || modsDir.back() == L'/')) {
    modsDir.pop_back();
  }
  if (modNames.empty())
    return;

  struct LocalScannedMod
  {
    std::wstring key;
    std::wstring origPathW;
    std::uint64_t rootMtime = 0;
    ScannedRoot scanned;
  };
  const std::vector<std::string> emptySkips;
  constexpr std::size_t kThreads = 4;
  std::vector<std::vector<LocalScannedMod>> localMaps(kThreads);
  std::atomic<std::size_t> nextIdx{0};

  auto worker = [&](std::size_t tid) {
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    auto& out = localMaps[tid];
    out.reserve(modNames.size() / kThreads + 32);
    for (;;) {
      if (g_processDetaching.load(std::memory_order_acquire))
        break;
      const std::size_t idx = nextIdx.fetch_add(1, std::memory_order_relaxed);
      if (idx >= modNames.size())
        break;
      std::wstring modPath;
      modPath.reserve(modsDir.size() + 1 + modNames[idx].size());
      modPath.append(modsDir);
      modPath.push_back(L'\\');
      modPath.append(modNames[idx]);

      const std::uint64_t rootMtime = queryDirLastWriteTime(modPath);
      ScannedRoot sr;
      sr.fromPreScan = true;
      std::string srcPrefixU8 =
          wideToUtf8Fast(modPath.c_str(), static_cast<int>(modPath.size()));
      srcPrefixU8.push_back('\\');
      sr.valid = scanDirectoryTree(modPath, srcPrefixU8, emptySkips, emptySkips,
                                   shouldAddToInverseTreeLocal, sr.root, sr.nodeCount,
                                   sr.stringBytes);
      out.push_back(LocalScannedMod{normalizeLowerPathW(modPath), std::move(modPath),
                                    rootMtime, std::move(sr)});
    }
  };

  std::vector<std::thread> ths;
  ths.reserve(kThreads);
  for (std::size_t t = 0; t < kThreads; ++t) {
    ths.emplace_back(worker, t);
  }
  for (auto& th : ths)
    th.join();

  if (g_processDetaching.load(std::memory_order_acquire)) {
    return;
  }

  std::unordered_map<std::wstring, PreScannedEntry> combined;
  combined.reserve(modNames.size() + 64);
  for (auto& vec : localMaps) {
    for (auto& item : vec) {
      PreScannedEntry ent;
      ent.scanned           = std::move(item.scanned);
      ent.origPathW         = std::move(item.origPathW);
      ent.rootLastWriteTime = item.rootMtime;
      combined.emplace(std::move(item.key), std::move(ent));
    }
  }
  const auto t1 = std::chrono::steady_clock::now();
  ::AcquireSRWLockExclusive(&g_preScanSrwLock);
  g_mo2PreScannedMods       = std::move(combined);
  g_mo2PreScanCompletedAtMs = ::GetTickCount64();
  g_mo2PreScanBgMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
  g_mo2PreScanReady.store(true, std::memory_order_release);
  ::ReleaseSRWLockExclusive(&g_preScanSrwLock);
}

DWORD WINAPI Mo2MetaWarmThread(LPVOID)
{
  std::wstring modsDir = discoverMo2ModsDirectory(g_mo2ExeDirW);
  std::vector<std::wstring> preScanModNames;
  std::wstring preScanModsDir;
  if (!modsDir.empty()) {
    wchar_t fullBuf[MAX_PATH * 4]{};
    const DWORD nFull = ::GetFullPathNameW(
        modsDir.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
    if (nFull > 0 && nFull < std::size(fullBuf)) {
      modsDir.assign(fullBuf, nFull);
    }
    while (modsDir.size() > 3 && (modsDir.back() == L'\\' || modsDir.back() == L'/')) {
      modsDir.pop_back();
    }

    std::vector<std::wstring> modNames;
    modNames.reserve(4096);
    WIN32_FIND_DATAW fd{};
    const std::wstring pat = modsDir + L"\\*";
    HANDLE hFind = ::FindFirstFileExW(pat.c_str(), FindExInfoBasic, &fd,
                                      FindExSearchLimitToDirectories, nullptr,
                                      FIND_FIRST_EX_LARGE_FETCH);
    if (hFind != INVALID_HANDLE_VALUE) {
      do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
            !(fd.cFileName[0] == L'.' &&
              (fd.cFileName[1] == L'\0' ||
               (fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0')))) {
          modNames.emplace_back(fd.cFileName);
        }
      } while (::FindNextFileW(hFind, &fd));
      ::FindClose(hFind);
    }

    if (!modNames.empty()) {
      constexpr std::size_t kThreads = 8;
      std::vector<std::vector<std::wstring>> localNoTweaks(kThreads);
      std::atomic<std::size_t> nextIdx{0};
      auto worker = [&](std::size_t tid) {
        auto& out = localNoTweaks[tid];
        out.reserve(modNames.size() / kThreads + 32);
        std::wstring modPath;
        std::wstring iniPath;
        modPath.reserve(modsDir.size() + 256);
        iniPath.reserve(modsDir.size() + 272);
        std::vector<char> buf(8192);
        for (;;) {
          if (g_processDetaching.load(std::memory_order_acquire))
            break;
          const std::size_t idx = nextIdx.fetch_add(1, std::memory_order_relaxed);
          if (idx >= modNames.size())
            break;
          modPath.assign(modsDir);
          modPath.push_back(L'\\');
          modPath.append(modNames[idx]);
          iniPath.assign(modPath);
          iniPath.append(L"\\meta.ini");
          bool hasTweaks = false;
          HANDLE hf = ::CreateFileW(iniPath.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
          if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER fsz{};
            if (::GetFileSizeEx(hf, &fsz) && fsz.QuadPart > 0) {
              if (fsz.QuadPart > (1 << 20)) {
                hasTweaks = true;
              } else {
                if (static_cast<std::size_t>(fsz.QuadPart) > buf.size()) {
                  buf.resize(static_cast<std::size_t>(fsz.QuadPart));
                }
                DWORD got = 0;
                if (::ReadFile(hf, buf.data(), static_cast<DWORD>(fsz.QuadPart), &got,
                               nullptr)) {
                  hasTweaks = containsIniTweaksCI(buf.data(), got);
                } else {
                  hasTweaks = true;
                }
              }
            }
            ::CloseHandle(hf);
          }
          if (!hasTweaks) {
            out.push_back(normalizeLowerPathW(modPath));
          }
        }
      };
      std::vector<std::thread> ths;
      ths.reserve(kThreads);
      for (std::size_t t = 0; t < kThreads; ++t) {
        ths.emplace_back(worker, t);
      }
      for (auto& th : ths)
        th.join();
      if (!g_processDetaching.load(std::memory_order_acquire)) {
        g_mo2ModsNoIniTweaks.reserve(modNames.size());
        for (auto& vec : localNoTweaks) {
          for (auto& s : vec) {
            g_mo2ModsNoIniTweaks.insert(std::move(s));
          }
        }
        g_mo2MetaReady.store(true, std::memory_order_release);
        preScanModNames = std::move(modNames);
        preScanModsDir  = std::move(modsDir);
      }
    }
  }
  if (g_mo2MetaDoneEvent) {
    ::SetEvent(g_mo2MetaDoneEvent);
  }
  if (!preScanModNames.empty() && !g_processDetaching.load(std::memory_order_acquire) &&
      !isEnvFlagSet(L"USVFS_NO_MO2_PRESCAN")) {
    g_mo2PreScanStarted.store(true, std::memory_order_release);
    runMo2BackgroundPreScan(std::move(preScanModsDir), std::move(preScanModNames));
  }
  if (g_mo2PreScanDoneEvent) {
    ::SetEvent(g_mo2PreScanDoneEvent);
  }
  return 0;
}

Qt6StringListRaw* __fastcall FastMo2IniTweaks(void* thisMod, Qt6StringListRaw* outList)
{
  if (g_mo2MetaDoneEvent) {
    ::WaitForSingleObject(g_mo2MetaDoneEvent, 5000);
  }
  if (!g_mo2MetaReady.load(std::memory_order_acquire) || !thisMod || !outList) {
    g_mo2IniTweaksReal.fetch_add(1, std::memory_order_relaxed);
    return o_Mo2IniTweaks(thisMod, outList);
  }
  if (!g_qt6StringDtor) {
    if (HMODULE hQt = ::GetModuleHandleW(L"Qt6Core.dll")) {
      g_qt6StringDtor = reinterpret_cast<Qt6StringDtorFn>(
          ::GetProcAddress(hQt, "??1QString@@QEAA@XZ"));
    }
    if (!g_qt6StringDtor) {
      g_mo2MetaReady.store(false, std::memory_order_release);
      g_mo2IniTweaksReal.fetch_add(1, std::memory_order_relaxed);
      return o_Mo2IniTweaks(thisMod, outList);
    }
  }

  void* modIface = static_cast<std::uint8_t*>(thisMod) + 0x10;
  auto** vt      = *reinterpret_cast<void***>(modIface);
  auto absPathFn = reinterpret_cast<Mo2AbsPathFn>(vt[2]);
  Qt6StringRaw pathStr{nullptr, nullptr, 0};
  absPathFn(modIface, &pathStr);

  bool skip = false;
  if (pathStr.ptr && pathStr.size > 0) {
    const std::wstring normFull = normalizeLowerPathW(
        std::wstring_view(pathStr.ptr, static_cast<std::size_t>(pathStr.size)));
    skip = (g_mo2ModsNoIniTweaks.find(normFull) != g_mo2ModsNoIniTweaks.end());
  }
  g_qt6StringDtor(&pathStr);

  if (skip) {
    const auto nSkip =
        g_mo2IniTweaksSkipped.fetch_add(1, std::memory_order_relaxed) + 1;
    if (nSkip <= 4) {
      Qt6StringListRaw* truth = o_Mo2IniTweaks(thisMod, outList);
      g_mo2IniTweaksChecks.fetch_add(1, std::memory_order_relaxed);
      if (truth && truth->size != 0) {
        g_mo2IniTweaksMismatches.fetch_add(1, std::memory_order_relaxed);
        g_mo2MetaReady.store(false, std::memory_order_release);
      }
      return truth;
    }
    outList->d    = nullptr;
    outList->ptr  = nullptr;
    outList->size = 0;
    return outList;
  }

  g_mo2IniTweaksReal.fetch_add(1, std::memory_order_relaxed);
  return o_Mo2IniTweaks(thisMod, outList);
}

void installMo2FastMeta(const std::uint8_t* base, std::size_t imgSz,
                        const wchar_t* exePath, DWORD exeLen) noexcept
{
  if (isEnvFlagSet(L"USVFS_NO_MO2_FAST_META")) {
    return;
  }
  constexpr std::uintptr_t kRvaIniTweaks = 0x16F360;
  if (imgSz < kRvaIniTweaks + 16) {
    return;
  }
  static constexpr std::uint8_t kExpIniTweaks[16] = {
      0x48, 0x89, 0x5C, 0x24, 0x18, 0x48, 0x89, 0x74,
      0x24, 0x20, 0x55, 0x57, 0x41, 0x54, 0x41, 0x56};
  if (std::memcmp(base + kRvaIniTweaks, kExpIniTweaks, sizeof(kExpIniTweaks)) != 0) {
    return;
  }
  if (!pinSelfModuleOnce()) {
    return;
  }
  auto* tramp = static_cast<std::uint8_t*>(
      ::VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (!tramp)
    return;
  std::memcpy(tramp, base + kRvaIniTweaks, 14);
  tramp[14] = 0xFF;
  tramp[15] = 0x25;
  std::memset(tramp + 16, 0, 4);
  const auto retAddr = reinterpret_cast<std::uintptr_t>(base + kRvaIniTweaks + 14);
  std::memcpy(tramp + 20, &retAddr, 8);
  DWORD trampOldProt = 0;
  if (!::VirtualProtect(tramp, 64, PAGE_EXECUTE_READ, &trampOldProt)) {
    ::VirtualFree(tramp, 0, MEM_RELEASE);
    return;
  }
  ::FlushInstructionCache(::GetCurrentProcess(), tramp, 28);
  o_Mo2IniTweaks = reinterpret_cast<Mo2IniTweaksFn>(tramp);

  auto* target  = const_cast<std::uint8_t*>(base + kRvaIniTweaks);
  DWORD oldProt = 0;
  if (!::VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
    return;
  }
  std::uint8_t jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
  const auto fnAddr    = reinterpret_cast<std::uintptr_t>(&FastMo2IniTweaks);
  std::memcpy(jmp + 6, &fnAddr, 8);
  std::memcpy(target, jmp, sizeof(jmp));
  ::VirtualProtect(target, 14, oldProt, &oldProt);
  ::FlushInstructionCache(::GetCurrentProcess(), target, 14);

  std::wstring dir(exePath, exeLen);
  const auto slash = dir.find_last_of(L"\\/");
  if (slash != std::wstring::npos)
    dir.resize(slash);
  g_mo2ExeDirW          = std::move(dir);
  g_mo2MetaDoneEvent    = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  g_mo2PreScanDoneEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (HANDLE hTh = ::CreateThread(nullptr, 0, Mo2MetaWarmThread, nullptr, 0, nullptr)) {
    ::CloseHandle(hTh);
    g_mo2FastMetaInstalled = true;
  } else if (g_mo2MetaDoneEvent) {
    ::SetEvent(g_mo2MetaDoneEvent);
  }
}

// ============================================================================
// MO2 2.5.2 FastDirRefresh (+0x9F820)
// ============================================================================

struct Mo2UnicodeStringRaw
{
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
};
struct Mo2ObjectAttributesRaw
{
  ULONG Length;
  HANDLE RootDirectory;
  Mo2UnicodeStringRaw* ObjectName;
  ULONG Attributes;
  PVOID SecurityDescriptor;
  PVOID SecurityQualityOfService;
};
struct Mo2WStringViewRaw
{
  const wchar_t* data;
  std::size_t size;
};
using Mo2DirCbFn  = void(__fastcall*)(void* ctx, const Mo2WStringViewRaw* name);
using Mo2FileCbFn = void(__fastcall*)(void* ctx, const Mo2WStringViewRaw* name,
                                      std::uint64_t lastWriteTime,
                                      std::uint64_t fileSize);
using Mo2ForEachEntryFn = void(__fastcall*)(void* ctx, void* handlesVec, void* buffersVec,
                                            const Mo2ObjectAttributesRaw* oa,
                                            std::size_t depth, Mo2DirCbFn onDirStart,
                                            Mo2DirCbFn onDirEnd, Mo2FileCbFn onFile);
Mo2ForEachEntryFn o_Mo2ForEachEntry = nullptr;

inline bool utf8ToWideStack(const std::string& u8, wchar_t* stackBuf,
                            std::size_t stackCap, std::wstring& heapBuf,
                            Mo2WStringViewRaw& outView) noexcept
{
  const std::size_t n = u8.size();
  bool ascii          = true;
  for (std::size_t i = 0; i < n; ++i) {
    if (static_cast<unsigned char>(u8[i]) >= 0x80u) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    if (n <= stackCap) {
      for (std::size_t i = 0; i < n; ++i) {
        stackBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(u8[i]));
      }
      outView.data = stackBuf;
      outView.size = n;
      return true;
    }
    heapBuf.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
      heapBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(u8[i]));
    }
    outView.data = heapBuf.data();
    outView.size = n;
    return true;
  }
  const int need =
      ::MultiByteToWideChar(CP_UTF8, 0, u8.data(), static_cast<int>(n), nullptr, 0);
  if (need <= 0) {
    outView.data = stackBuf;
    outView.size = 0;
    return false;
  }
  if (static_cast<std::size_t>(need) <= stackCap) {
    ::MultiByteToWideChar(CP_UTF8, 0, u8.data(), static_cast<int>(n), stackBuf, need);
    outView.data = stackBuf;
    outView.size = static_cast<std::size_t>(need);
    return true;
  }
  heapBuf.resize(static_cast<std::size_t>(need));
  ::MultiByteToWideChar(CP_UTF8, 0, u8.data(), static_cast<int>(n), heapBuf.data(), need);
  outView.data = heapBuf.data();
  outView.size = static_cast<std::size_t>(need);
  return true;
}

void replayScannedDirToMo2(void* ctx, const ScannedDir& dir, Mo2DirCbFn onDirStart,
                           Mo2DirCbFn onDirEnd, Mo2FileCbFn onFile)
{
  wchar_t wbuf[512];
  std::wstring wheap;
  for (const auto& sub : dir.subdirs) {
    if (!onDirStart || !onDirEnd)
      continue;
    Mo2WStringViewRaw sv{};
    if (!utf8ToWideStack(sub.nameU8, wbuf, std::size(wbuf), wheap, sv))
      continue;
    onDirStart(ctx, &sv);
    replayScannedDirToMo2(ctx, sub, onDirStart, onDirEnd, onFile);
    onDirEnd(ctx, &sv);
  }
  for (const auto& f : dir.files) {
    Mo2WStringViewRaw sv{};
    if (!utf8ToWideStack(f.nameU8, wbuf, std::size(wbuf), wheap, sv))
      continue;
    onFile(ctx, &sv, f.stat.lastWriteTime, f.stat.endOfFile);
  }
}

struct DirParityDigest
{
  std::uint64_t dirs    = 0;
  std::uint64_t files   = 0;
  std::uint64_t xorHash = 0;
};

inline std::uint64_t hashParityEntry(const std::wstring& relLower, bool isDir,
                                     std::uint64_t mtime) noexcept
{
  std::uint64_t h =
      14695981039346656037ULL ^ (isDir ? 0xD1D1D1D1ULL : 0xF1F1F1F1ULL);
  for (wchar_t ch : relLower) {
    h ^= static_cast<std::uint64_t>(ch);
    h *= 1099511628211ULL;
  }
  if (!isDir) {
    h ^= mtime;
    h *= 1099511628211ULL;
  }
  h ^= h >> 33;
  h *= 0xFF51AFD7ED558CCDULL;
  h ^= h >> 33;
  return h;
}

void digestScannedDir(const ScannedDir& dir, const std::wstring& relPrefix,
                      DirParityDigest& out)
{
  wchar_t wbuf[512];
  std::wstring wheap;
  for (const auto& sub : dir.subdirs) {
    Mo2WStringViewRaw sv{};
    if (!utf8ToWideStack(sub.nameU8, wbuf, std::size(wbuf), wheap, sv))
      continue;
    std::wstring child = relPrefix;
    child.append(sv.data, sv.size);
    for (wchar_t& c : child) {
      if (c >= L'A' && c <= L'Z')
        c = static_cast<wchar_t>(c + (L'a' - L'A'));
    }
    ++out.dirs;
    out.xorHash ^= hashParityEntry(child, true, 0);
    child.push_back(L'\\');
    digestScannedDir(sub, child, out);
  }
  for (const auto& f : dir.files) {
    Mo2WStringViewRaw sv{};
    if (!utf8ToWideStack(f.nameU8, wbuf, std::size(wbuf), wheap, sv))
      continue;
    std::wstring child = relPrefix;
    child.append(sv.data, sv.size);
    for (wchar_t& c : child) {
      if (c >= L'A' && c <= L'Z')
        c = static_cast<wchar_t>(c + (L'a' - L'A'));
    }
    ++out.files;
    out.xorHash ^= hashParityEntry(child, false, f.stat.lastWriteTime);
  }
}

void digestDiskDir(const std::wstring& dirPathW, const std::wstring& relPrefix,
                   DirParityDigest& out, int depth = 0)
{
  if (depth >= 64)
    return;
  std::wstring pattern;
  const bool needPrefix =
      (dirPathW.size() + 2 >= MAX_PATH) && !ush::startswith(dirPathW.c_str(), LR"(\\?\)");
  pattern.reserve(dirPathW.size() + (needPrefix ? 6 : 2));
  if (needPrefix)
    pattern.append(LR"(\\?\)");
  pattern.append(dirPathW);
  pattern.append(L"\\*");
  WIN32_FIND_DATAW fd{};
  HANDLE h = ::FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
  if (h == INVALID_HANDLE_VALUE)
    return;
  do {
    const wchar_t* fn = fd.cFileName;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      if (fn[0] == L'.' && (fn[1] == L'\0' || (fn[1] == L'.' && fn[2] == L'\0')))
        continue;
      std::wstring child = relPrefix + fn;
      for (wchar_t& c : child) {
        if (c >= L'A' && c <= L'Z')
          c = static_cast<wchar_t>(c + (L'a' - L'A'));
      }
      ++out.dirs;
      out.xorHash ^= hashParityEntry(child, true, 0);
      child.push_back(L'\\');
      digestDiskDir(dirPathW + L"\\" + fn, child, out, depth + 1);
    } else {
      std::wstring child = relPrefix + fn;
      for (wchar_t& c : child) {
        if (c >= L'A' && c <= L'Z')
          c = static_cast<wchar_t>(c + (L'a' - L'A'));
      }
      const std::uint64_t mtime =
          (static_cast<std::uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32) |
          fd.ftLastWriteTime.dwLowDateTime;
      ++out.files;
      out.xorHash ^= hashParityEntry(child, false, mtime);
    }
  } while (::FindNextFileW(h, &fd));
  ::FindClose(h);
}

void __fastcall FastMo2ForEachEntry(void* ctx, void* handlesVec, void* buffersVec,
                                    const Mo2ObjectAttributesRaw* oa, std::size_t depth,
                                    Mo2DirCbFn onDirStart, Mo2DirCbFn onDirEnd,
                                    Mo2FileCbFn onFile)
{
  if (depth == 0 && g_mo2FastDirActive.load(std::memory_order_acquire) &&
      !g_mo2PreScanConsumed.load(std::memory_order_acquire) &&
      reinterpret_cast<std::uintptr_t>(onDirStart) == g_mo2FastDirBase + 0x276340 &&
      reinterpret_cast<std::uintptr_t>(onDirEnd) == g_mo2FastDirBase + 0x276360 &&
      reinterpret_cast<std::uintptr_t>(onFile) == g_mo2FastDirBase + 0x276380 && oa &&
      !oa->RootDirectory && oa->ObjectName && oa->ObjectName->Buffer &&
      oa->ObjectName->Length >= 8) {
    std::wstring_view raw(oa->ObjectName->Buffer,
                          oa->ObjectName->Length / sizeof(wchar_t));
    if (raw.size() > 4 && raw[0] == L'\\' && raw[1] == L'?' && raw[2] == L'?' &&
        raw[3] == L'\\') {
      raw.remove_prefix(4);
    }
    const bool isUnc = (raw.size() >= 4 && (raw[0] == L'U' || raw[0] == L'u') &&
                        (raw[1] == L'N' || raw[1] == L'n') &&
                        (raw[2] == L'C' || raw[2] == L'c') && raw[3] == L'\\');
    if (!isUnc && raw.size() >= 3 && raw[1] == L':') {
      if (g_mo2PreScanStarted.load(std::memory_order_acquire) &&
          !g_mo2PreScanReady.load(std::memory_order_acquire) && g_mo2PreScanDoneEvent) {
        ::WaitForSingleObject(g_mo2PreScanDoneEvent, 5000);
      }
      const std::wstring key = normalizeLowerPathW(raw);
      ::AcquireSRWLockShared(&g_preScanSrwLock);
      auto it = g_mo2PreScannedMods.find(key);
      // Serve each pre-scanned mod at most once during startup refresh so any manual
      // Refresh later in MO2 always reads live disk state.
      if (it != g_mo2PreScannedMods.end() && it->second.scanned.valid &&
          !it->second.usedByDirRefresh.exchange(true, std::memory_order_acq_rel)) {
        const std::uint64_t nHit =
            g_mo2FastDirHits.fetch_add(1, std::memory_order_relaxed) + 1;
        bool parityOk = true;
        if (nHit <= 4 || (nHit & 127u) == 0) {
          DirParityDigest fastD{}, diskD{};
          digestScannedDir(it->second.scanned.root, L"", fastD);
          std::wstring diskPath(raw);
          while (!diskPath.empty() &&
                 (diskPath.back() == L'\\' || diskPath.back() == L'/')) {
            diskPath.pop_back();
          }
          digestDiskDir(diskPath, L"", diskD);
          g_mo2FastDirChecks.fetch_add(1, std::memory_order_relaxed);
          if (fastD.dirs != diskD.dirs || fastD.files != diskD.files ||
              fastD.xorHash != diskD.xorHash) {
            g_mo2FastDirMismatches.fetch_add(1, std::memory_order_relaxed);
            g_mo2FastDirActive.store(false, std::memory_order_release);
            g_mo2PreScanInvalidated.store(true, std::memory_order_release);
            parityOk = false;
          }
        }
        if (parityOk) {
          replayScannedDirToMo2(ctx, it->second.scanned.root, onDirStart, onDirEnd,
                                onFile);
          ::ReleaseSRWLockShared(&g_preScanSrwLock);
          return;
        }
      }
      ::ReleaseSRWLockShared(&g_preScanSrwLock);
    }
    g_mo2FastDirMisses.fetch_add(1, std::memory_order_relaxed);
  }
  o_Mo2ForEachEntry(ctx, handlesVec, buffersVec, oa, depth, onDirStart, onDirEnd, onFile);
}

void installMo2FastDirRefresh(const std::uint8_t* base, std::size_t imgSz) noexcept
{
  if (isEnvFlagSet(L"USVFS_NO_MO2_FAST_DIR")) {
    return;
  }
  constexpr std::uintptr_t kRva = 0x9F820;
  if (imgSz < 0x276390) {
    return;
  }
  static constexpr std::uint8_t kExp[18] = {0x40, 0x55, 0x53, 0x56, 0x57, 0x41,
                                            0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
                                            0x57, 0x48, 0x8D, 0x6C, 0x24, 0xB8};
  if (std::memcmp(base + kRva, kExp, sizeof(kExp)) != 0) {
    return;
  }
  if (!pinSelfModuleOnce()) {
    return;
  }
  auto* tramp = static_cast<std::uint8_t*>(
      ::VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (!tramp)
    return;
  std::memcpy(tramp, base + kRva, 18);
  tramp[18] = 0xFF;
  tramp[19] = 0x25;
  std::memset(tramp + 20, 0, 4);
  const auto retAddr = reinterpret_cast<std::uintptr_t>(base + kRva + 18);
  std::memcpy(tramp + 24, &retAddr, 8);
  DWORD trampOldProt = 0;
  if (!::VirtualProtect(tramp, 64, PAGE_EXECUTE_READ, &trampOldProt)) {
    ::VirtualFree(tramp, 0, MEM_RELEASE);
    return;
  }
  ::FlushInstructionCache(::GetCurrentProcess(), tramp, 32);
  o_Mo2ForEachEntry = reinterpret_cast<Mo2ForEachEntryFn>(tramp);

  auto* target  = const_cast<std::uint8_t*>(base + kRva);
  DWORD oldProt = 0;
  if (!::VirtualProtect(target, 18, PAGE_EXECUTE_READWRITE, &oldProt)) {
    return;
  }
  std::uint8_t jmp[18] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0,    0,    0,
                          0,    0,    0,    0,    0,    0x90, 0x90, 0x90, 0x90};
  const auto fnAddr    = reinterpret_cast<std::uintptr_t>(&FastMo2ForEachEntry);
  std::memcpy(jmp + 6, &fnAddr, 8);
  std::memcpy(target, jmp, sizeof(jmp));
  ::VirtualProtect(target, 18, oldProt, &oldProt);
  ::FlushInstructionCache(::GetCurrentProcess(), target, 18);

  g_mo2FastDirBase      = reinterpret_cast<std::uintptr_t>(base);
  g_mo2FastDirInstalled = true;
  g_mo2FastDirActive.store(true, std::memory_order_release);
}

// ============================================================================
// MO2 2.5.2 FastVersionInfoParse (uibase.dll!MOBase::VersionInfo::parse)
// ============================================================================

struct VersionInfoRaw
{
  std::int32_t m_Scheme;         // +0x00 (1=REGULAR, 2=DECIMALMARK, 3=NUMBERSANDLETTERS, 4=DATE, 5=LITERAL)
  std::uint8_t m_Valid;          // +0x04
  std::uint8_t m_Pad[3];         // +0x05
  std::int32_t m_ReleaseType;    // +0x08 (4=RELEASE_FINAL)
  std::int32_t m_Major;          // +0x0C
  std::int32_t m_Minor;          // +0x10
  std::int32_t m_SubMinor;       // +0x14
  std::int32_t m_SubSubMinor;    // +0x18
  std::int32_t m_DecimalPlaces;  // +0x1C
  Qt6StringRaw m_Rest;           // +0x20
};
static_assert(sizeof(VersionInfoRaw) == 0x38, "MOBase::VersionInfo layout mismatch");

using VersionInfoParseFn = void(__fastcall*)(VersionInfoRaw* self,
                                             const Qt6StringRaw* versionString,
                                             std::int32_t scheme, bool isRest);
using Qt6StringClearFn   = void(__fastcall*)(Qt6StringRaw* str);

VersionInfoParseFn o_VersionInfoParse = nullptr;
Qt6StringClearFn g_qt6StringClear     = nullptr;
Qt6StringDtorFn g_verQt6StringDtor    = nullptr;
bool g_mo2FastVersionInstalled        = false;
std::atomic<bool> g_mo2FastVersionActive{false};
std::atomic<std::uint64_t> g_mo2FastVersionFast{0};
std::atomic<std::uint64_t> g_mo2FastVersionFallback{0};
std::atomic<std::uint64_t> g_mo2FastVersionChecks{0};
std::atomic<std::uint64_t> g_mo2FastVersionMismatches{0};

inline bool parseAsciiUInt32Group(const wchar_t*& p, const wchar_t* end,
                                  std::int32_t& outVal, std::size_t& outLen,
                                  wchar_t& outFirst) noexcept
{
  if (p >= end || *p < L'0' || *p > L'9') {
    return false;
  }
  outFirst           = *p;
  std::uint64_t acc  = 0;
  std::size_t digits = 0;
  while (p < end && *p >= L'0' && *p <= L'9') {
    if (digits >= 9) {
      return false;  // avoid int32 overflow edge cases -> delegate to original
    }
    acc = acc * 10u + static_cast<std::uint64_t>(*p - L'0');
    ++digits;
    ++p;
  }
  outVal = static_cast<std::int32_t>(acc);
  outLen = digits;
  return true;
}

bool tryFastParseVersionInfo(VersionInfoRaw* self, const Qt6StringRaw* versionString,
                             std::int32_t scheme, bool isRest) noexcept
{
  if (!self || !versionString || versionString->size < 0 || versionString->size > 64) {
    return false;
  }

  const std::int32_t initScheme = (scheme == 5 || scheme == 0) ? 1 : scheme;

  if (versionString->size == 0) {
    self->m_Valid       = 0;
    self->m_Scheme      = initScheme;
    self->m_ReleaseType = 4;
    self->m_Major       = 0;
    self->m_Minor       = 0;
    self->m_SubMinor    = 0;
    self->m_SubSubMinor = 0;
    g_qt6StringClear(&self->m_Rest);
    return true;
  }

  if (!versionString->ptr) {
    return false;
  }

  const wchar_t* p   = versionString->ptr;
  const wchar_t* end = p + versionString->size;

  std::int32_t detectedScheme = initScheme;
  if (!isRest && p < end) {
    if (*p == L'f') {
      detectedScheme = 2;
      ++p;
    } else if (*p == L'n') {
      detectedScheme = 3;
      ++p;
    } else if (*p == L'd') {
      detectedScheme = 4;
      ++p;
    }
  }
  std::int32_t outScheme = (scheme == 0) ? detectedScheme : initScheme;

  if (p < end && (*p == L'v' || *p == L'V')) {
    ++p;
  }

  std::int32_t g1 = 0, g2 = 0, g3 = 0, g4 = 0;
  std::size_t g1Len = 0, g2Len = 0, g3Len = 0, g4Len = 0;
  wchar_t g1First = 0, g2First = 0, g3First = 0, g4First = 0;
  bool hasG2 = false, hasG3 = false, hasG4 = false;

  if (!parseAsciiUInt32Group(p, end, g1, g1Len, g1First)) {
    return false;
  }
  if (p < end && *p == L'.') {
    ++p;
    if (!parseAsciiUInt32Group(p, end, g2, g2Len, g2First)) {
      return false;
    }
    hasG2 = true;
    if (p < end && *p == L'.') {
      ++p;
      if (!parseAsciiUInt32Group(p, end, g3, g3Len, g3First)) {
        return false;
      }
      hasG3 = true;
      if (p < end && *p == L'.') {
        ++p;
        if (!parseAsciiUInt32Group(p, end, g4, g4Len, g4First)) {
          return false;
        }
        hasG4 = true;
      }
    }
  }

  // Only fast-path strings completely consumed by ^(\d+)(\.(\d+))?(\.(\d+))?(\.(\d+))?
  if (p != end) {
    return false;
  }

  std::int32_t subMinor    = 0;
  std::int32_t subSubMinor = 0;
  std::int32_t decPlaces   = self->m_DecimalPlaces;

  if (hasG3 && outScheme == 2) {
    outScheme = 1;
  }
  if (hasG3 || outScheme != 2) {
    subMinor    = hasG3 ? g3 : 0;
    subSubMinor = hasG4 ? g4 : 0;
  }
  if (!hasG3 && hasG2 && g2Len > 1 && g2First == L'0') {
    outScheme = 2;
    decPlaces = static_cast<std::int32_t>(g2Len);
  }
  if (outScheme == 4 && g1 < 1900) {
    outScheme = 1;
  }

  self->m_Scheme        = outScheme;
  self->m_Valid         = 1;
  self->m_ReleaseType   = 4;
  self->m_Major         = g1;
  self->m_Minor         = hasG2 ? g2 : 0;
  self->m_SubMinor      = subMinor;
  self->m_SubSubMinor   = subSubMinor;
  self->m_DecimalPlaces = decPlaces;
  g_qt6StringClear(&self->m_Rest);
  return true;
}

void __fastcall FastMo2VersionInfoParse(VersionInfoRaw* self,
                                        const Qt6StringRaw* versionString,
                                        std::int32_t scheme, bool isRest)
{
  if (!g_mo2FastVersionActive.load(std::memory_order_acquire) || !self ||
      !versionString) {
    g_mo2FastVersionFallback.fetch_add(1, std::memory_order_relaxed);
    o_VersionInfoParse(self, versionString, scheme, isRest);
    return;
  }

  const std::int32_t origDecPlaces = self->m_DecimalPlaces;
  if (!tryFastParseVersionInfo(self, versionString, scheme, isRest)) {
    g_mo2FastVersionFallback.fetch_add(1, std::memory_order_relaxed);
    o_VersionInfoParse(self, versionString, scheme, isRest);
    return;
  }

  const std::uint64_t nFast =
      g_mo2FastVersionFast.fetch_add(1, std::memory_order_relaxed) + 1;
  if ((nFast <= 16 || (nFast & 511u) == 0) && g_verQt6StringDtor &&
      !g_processDetaching.load(std::memory_order_acquire)) {
    VersionInfoRaw truth{};
    truth.m_DecimalPlaces = origDecPlaces;
    o_VersionInfoParse(&truth, versionString, scheme, isRest);
    g_mo2FastVersionChecks.fetch_add(1, std::memory_order_relaxed);
    const bool match =
        truth.m_Scheme == self->m_Scheme && truth.m_Valid == self->m_Valid &&
        truth.m_ReleaseType == self->m_ReleaseType && truth.m_Major == self->m_Major &&
        truth.m_Minor == self->m_Minor && truth.m_SubMinor == self->m_SubMinor &&
        truth.m_SubSubMinor == self->m_SubSubMinor &&
        truth.m_DecimalPlaces == self->m_DecimalPlaces &&
        truth.m_Rest.size == self->m_Rest.size;
    g_verQt6StringDtor(&truth.m_Rest);
    if (!match) {
      g_mo2FastVersionMismatches.fetch_add(1, std::memory_order_relaxed);
      g_mo2FastVersionActive.store(false, std::memory_order_release);
      self->m_DecimalPlaces = origDecPlaces;
      o_VersionInfoParse(self, versionString, scheme, isRest);
    }
  }
}

void installMo2FastVersion() noexcept
{
  if (isEnvFlagSet(L"USVFS_NO_MO2_FAST_VERSION")) {
    return;
  }
  HMODULE hUiBase = ::GetModuleHandleW(L"uibase.dll");
  HMODULE hQtCore = ::GetModuleHandleW(L"Qt6Core.dll");
  if (!hUiBase || !hQtCore) {
    return;
  }
  const auto* uiBase              = reinterpret_cast<const std::uint8_t*>(hUiBase);
  std::size_t uiSize              = 0;
  std::uint32_t uiTimeDateStamp   = 0;
  constexpr std::uint32_t kUiStamp = 0x66af3880u;
  constexpr std::size_t kUiSize    = 0x10a000u;
  if (!getPeIdentity(uiBase, uiSize, uiTimeDateStamp) || uiTimeDateStamp != kUiStamp ||
      uiSize != kUiSize) {
    return;
  }

  auto* parseAddr = reinterpret_cast<std::uint8_t*>(::GetProcAddress(
      hUiBase, "?parse@VersionInfo@MOBase@@QEAAXAEBVQString@@W4VersionScheme@12@_N@Z"));
  g_qt6StringClear = reinterpret_cast<Qt6StringClearFn>(
      ::GetProcAddress(hQtCore, "?clear@QString@@QEAAXXZ"));
  g_verQt6StringDtor = reinterpret_cast<Qt6StringDtorFn>(
      ::GetProcAddress(hQtCore, "??1QString@@QEAA@XZ"));
  if (!parseAddr || !g_qt6StringClear || !g_verQt6StringDtor) {
    return;
  }

  static constexpr std::uint8_t kExpPrologue[14] = {
      0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89,
      0x74, 0x24, 0x20, 0x55, 0x57, 0x41, 0x54};
  if (std::memcmp(parseAddr, kExpPrologue, sizeof(kExpPrologue)) != 0) {
    return;
  }
  if (!pinSelfModuleOnce()) {
    return;
  }

  auto* tramp = static_cast<std::uint8_t*>(
      ::VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (!tramp) {
    return;
  }
  std::memcpy(tramp, parseAddr, 14);
  tramp[14] = 0xFF;
  tramp[15] = 0x25;
  std::memset(tramp + 16, 0, 4);
  const auto retAddr = reinterpret_cast<std::uintptr_t>(parseAddr + 14);
  std::memcpy(tramp + 20, &retAddr, 8);
  DWORD trampOldProt = 0;
  if (!::VirtualProtect(tramp, 64, PAGE_EXECUTE_READ, &trampOldProt)) {
    ::VirtualFree(tramp, 0, MEM_RELEASE);
    return;
  }
  ::FlushInstructionCache(::GetCurrentProcess(), tramp, 28);
  o_VersionInfoParse = reinterpret_cast<VersionInfoParseFn>(tramp);

  DWORD oldProt = 0;
  if (!::VirtualProtect(parseAddr, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
    return;
  }
  std::uint8_t jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
  const auto fnAddr    = reinterpret_cast<std::uintptr_t>(&FastMo2VersionInfoParse);
  std::memcpy(jmp + 6, &fnAddr, 8);
  std::memcpy(parseAddr, jmp, sizeof(jmp));
  ::VirtualProtect(parseAddr, 14, oldProt, &oldProt);
  ::FlushInstructionCache(::GetCurrentProcess(), parseAddr, 14);

  g_mo2FastVersionInstalled = true;
  g_mo2FastVersionActive.store(true, std::memory_order_release);
}

void installMo2PollYield() noexcept
{
  if (isMasterAccelDisabled() || isEnvFlagSet(L"USVFS_NO_MO2_POLL_YIELD")) {
    return;
  }
  HMODULE exe = ::GetModuleHandleW(nullptr);
  if (!exe) {
    return;
  }
  wchar_t path[MAX_PATH * 4]{};
  const DWORD len =
      ::GetModuleFileNameW(exe, path, static_cast<DWORD>(std::size(path) - 1));
  if (len < 16) {
    return;
  }
  const wchar_t* baseName = path;
  for (DWORD i = 0; i < len; ++i) {
    if (path[i] == L'\\' || path[i] == L'/') {
      baseName = path + i + 1;
    }
  }
  if (::_wcsicmp(baseName, L"ModOrganizer.exe") != 0) {
    return;
  }

  const auto* base                     = reinterpret_cast<const std::uint8_t*>(exe);
  std::size_t imgSz                    = 0;
  std::uint32_t timeDateStamp          = 0;
  constexpr std::uint32_t kMo252Stamp  = 0x66af392bu;
  constexpr std::size_t kMo252ImgSize  = 0x4d0000u;
  if (!getPeIdentity(base, imgSz, timeDateStamp) || timeDateStamp != kMo252Stamp ||
      imgSz != kMo252ImgSize) {
    return;
  }

  // Exact byte verification for ModOrganizer.exe 2.5.2 rev 9c130cbf
  static constexpr std::uint8_t kExpectedSleepFor[30] = {
      0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0xd1, 0x48, 0x8d, 0x4c,
      0x24, 0x38, 0xe8, 0x2f, 0xf5, 0xff, 0xff, 0x48, 0x8b, 0xc8,
      0xe8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3};
  static constexpr std::uint8_t kCall1[5] = {0xe8, 0xb0, 0xd3, 0xff, 0xff};
  static constexpr std::uint8_t kCall2[5] = {0xe8, 0xd9, 0xd2, 0xff, 0xff};
  static constexpr std::uint8_t kCall3[5] = {0xe8, 0x0c, 0xea, 0xfb, 0xff};

  if (std::memcmp(base + 0x5DFA0, kExpectedSleepFor, sizeof(kExpectedSleepFor)) != 0 ||
      std::memcmp(base + 0x60BEB, kCall1, sizeof(kCall1)) != 0 ||
      std::memcmp(base + 0x60CC2, kCall2, sizeof(kCall2)) != 0 ||
      std::memcmp(base + 0x9F58F, kCall3, sizeof(kCall3)) != 0) {
    return;
  }

  if (!pinSelfModuleOnce()) {
    return;
  }

  auto* target  = const_cast<std::uint8_t*>(base + 0x5DFA0);
  DWORD oldProt = 0;
  if (!::VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
    return;
  }
  std::uint8_t jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
  const auto fnAddr    = reinterpret_cast<std::uintptr_t>(&FastMo2PollYield);
  std::memcpy(jmp + 6, &fnAddr, 8);
  std::memcpy(target, jmp, sizeof(jmp));
  ::VirtualProtect(target, 14, oldProt, &oldProt);
  ::FlushInstructionCache(::GetCurrentProcess(), target, 14);
  g_mo2PollYieldInstalled = true;

  installMo2FastMeta(base, imgSz, path, len);
  installMo2FastDirRefresh(base, imgSz);
  installMo2FastVersion();
}

}  // namespace

void onDllProcessAttach() noexcept
{
  installMo2PollYield();
}

void onDllProcessDetach() noexcept
{
  g_processDetaching.store(true, std::memory_order_release);
  releaseMo2TimerBoost();
}

void onGameInitHooks(usvfs::HookContext* ctx, const boost::filesystem::path& exePath)
{
  if (_wcsicmp(exePath.filename().c_str(), L"SkyrimSE.exe") == 0) {
    installReShadePebFastCheck();
    startSkyrimSkseDllPrefetch(ctx, exePath);
  }
}

void takePreScannedMods(
    std::unordered_map<std::wstring, usvfs::bulk::ScannedRoot>& out, long long& outBgMs)
{
  out.clear();
  outBgMs = 0;
  // Expire startup-only FastMeta cache once VFS linking runs so subsequent MO2 GUI
  // edits to INI tweaks always read fresh meta.ini from disk.
  g_mo2MetaReady.store(false, std::memory_order_release);

  if (g_mo2PreScanStarted.load(std::memory_order_acquire) && g_mo2PreScanDoneEvent) {
    ::WaitForSingleObject(g_mo2PreScanDoneEvent, 15000);
  }
  std::unordered_map<std::wstring, PreScannedEntry> local;
  std::uint64_t completedAtMs = 0;
  ::AcquireSRWLockExclusive(&g_preScanSrwLock);
  g_mo2PreScanConsumed.store(true, std::memory_order_release);
  g_mo2PreScanReady.store(false, std::memory_order_release);
  local.swap(g_mo2PreScannedMods);
  completedAtMs = g_mo2PreScanCompletedAtMs;
  outBgMs       = g_mo2PreScanBgMs;
  ::ReleaseSRWLockExclusive(&g_preScanSrwLock);

  // Freshness gate: if a parity mismatch occurred or more than 15 seconds elapsed since
  // startup pre-scan completed (e.g. user modified/hid/reinstalled mods before launch),
  // discard the startup snapshot so flushPendingLinks() scans live disk state.
  constexpr std::uint64_t kMaxPreScanAgeMs = 15000;
  const std::uint64_t nowMs                = ::GetTickCount64();
  if (g_mo2PreScanInvalidated.load(std::memory_order_acquire) || completedAtMs == 0 ||
      (nowMs >= completedAtMs && (nowMs - completedAtMs) > kMaxPreScanAgeMs)) {
    return;
  }

  out.reserve(local.size());
  for (auto& kv : local) {
    auto& ent = kv.second;
    if (!ent.scanned.valid) {
      continue;
    }
    // Verify each mod root directory's LastWriteTime is unchanged since pre-scan.
    if (ent.rootLastWriteTime != 0 && !ent.origPathW.empty()) {
      const std::uint64_t curMtime = queryDirLastWriteTime(ent.origPathW);
      if (curMtime == 0 || curMtime != ent.rootLastWriteTime) {
        continue;
      }
    }
    out.emplace(kv.first, std::move(ent.scanned));
  }
}

void onBulkLinkFinished(std::uint64_t preScanHits, std::uint64_t preScanMisses,
                        long long bgMs)
{
  auto log = spdlog::get("usvfs");
  if (g_mo2PollYieldInstalled) {
    releaseMo2TimerBoost();
    if (log) {
      log->info("Mo2PollYield active on ModOrganizer.exe 2.5.2 (0x5DFA0): {} 1ms-poll "
                "yields (preScan hit={}/miss={}, bg={} ms)",
                g_mo2PollYields.load(std::memory_order_relaxed), preScanHits,
                preScanMisses, bgMs);
    }
  }
  if (g_mo2FastMetaInstalled && log) {
    log->info("Mo2FastMeta (0x16F360): skipped={}, real={}, checks={}, MISMATCHES={}, "
              "noTweaksSet={}",
              g_mo2IniTweaksSkipped.load(std::memory_order_relaxed),
              g_mo2IniTweaksReal.load(std::memory_order_relaxed),
              g_mo2IniTweaksChecks.load(std::memory_order_relaxed),
              g_mo2IniTweaksMismatches.load(std::memory_order_relaxed),
              g_mo2ModsNoIniTweaks.size());
  }
  if (g_mo2FastDirInstalled && log) {
    log->info("Mo2FastDirRefresh (0x9F820): hits={}, misses={}, checks={}, MISMATCHES={}",
              g_mo2FastDirHits.load(std::memory_order_relaxed),
              g_mo2FastDirMisses.load(std::memory_order_relaxed),
              g_mo2FastDirChecks.load(std::memory_order_relaxed),
              g_mo2FastDirMismatches.load(std::memory_order_relaxed));
  }
  if (g_mo2FastVersionInstalled && log) {
    log->info("Mo2FastVersion (uibase!VersionInfo::parse): fast={}, fallback={}, "
              "checks={}, MISMATCHES={}",
              g_mo2FastVersionFast.load(std::memory_order_relaxed),
              g_mo2FastVersionFallback.load(std::memory_order_relaxed),
              g_mo2FastVersionChecks.load(std::memory_order_relaxed),
              g_mo2FastVersionMismatches.load(std::memory_order_relaxed));
  }
}

}  // namespace usvfs::mo2accel

#endif  // USVFS_ENABLE_MO2_252_ACCEL && x64
