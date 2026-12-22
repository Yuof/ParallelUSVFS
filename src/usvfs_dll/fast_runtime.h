/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.
FastUSVFS runtime acceleration additions (C) 2026 FastUSVFS contributors.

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
#pragma once

#include "hookcallcontext.h"
#include "hookcontext.h"
#include <ntdll_declarations.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace usvfs
{

inline bool isFastRuntimeDisabled()
{
  static const bool disabled = []() {
    wchar_t buf[8]{};
    DWORD n = ::GetEnvironmentVariableW(L"USVFS_NO_FAST_RUNTIME", buf, 8);
    return n > 0 && buf[0] == L'1';
  }();
  return disabled;
}

inline bool isStatCacheDisabled()
{
  static const bool disabled = []() {
    if (isFastRuntimeDisabled()) {
      return true;
    }
    wchar_t buf[8]{};
    DWORD n = ::GetEnvironmentVariableW(L"USVFS_NO_STAT_CACHE", buf, 8);
    return n > 0 && buf[0] == L'1';
  }();
  return disabled;
}

inline unsigned char toLowerAsciiByte(unsigned char c) noexcept
{
  return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

inline bool isPureAscii(std::string_view s) noexcept
{
  for (char ch : s) {
    if (static_cast<unsigned char>(ch) >= 0x80u) {
      return false;
    }
  }
  return true;
}

inline std::string toLowerAsciiString(std::string_view s)
{
  std::string out(s.size(), '\0');
  for (std::size_t i = 0; i < s.size(); ++i) {
    out[i] = static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(s[i])));
  }
  return out;
}

inline std::wstring toLowerWideString(std::wstring_view s)
{
  std::wstring out(s.size(), L'\0');
  bool hasNonAscii = false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const wchar_t c = s[i];
    if (c > 0x7F) {
      hasNonAscii = true;
      out[i]      = c;
    } else if (c >= L'A' && c <= L'Z') {
      out[i] = static_cast<wchar_t>(c + (L'a' - L'A'));
    } else {
      out[i] = c;
    }
  }
  if (hasNonAscii) {
    ::CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
  }
  return out;
}

inline bool eqWideToLowerAsciiOrFallback(std::wstring_view raw,
                                         std::wstring_view alreadyLower)
{
  if (raw.size() != alreadyLower.size()) {
    return false;
  }
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const wchar_t c = raw[i];
    if (c > 0x7F) {
      return toLowerWideString(raw) == alreadyLower;
    }
    const wchar_t lo = (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
    if (lo != alreadyLower[i]) {
      return false;
    }
  }
  return true;
}

inline std::string wideToUtf8FastRuntime(const wchar_t* s, std::size_t wlen)
{
  if (!s || wlen == 0) {
    return {};
  }
  bool ascii = true;
  for (std::size_t i = 0; i < wlen; ++i) {
    if (s[i] > 0x7F) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    std::string out(wlen, '\0');
    for (std::size_t i = 0; i < wlen; ++i) {
      out[i] = static_cast<char>(s[i]);
    }
    return out;
  }
  const int needed = ::WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(wlen),
                                           nullptr, 0, nullptr, nullptr);
  if (needed <= 0) {
    return {};
  }
  std::string out(static_cast<std::size_t>(needed), '\0');
  ::WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(wlen), out.data(), needed,
                        nullptr, nullptr);
  return out;
}

// Fast path canonicalization for normal drive-letter paths without "." or ".." components.
// Returns false if the path needs boost::filesystem::path::lexically_normal fallback.
inline bool fastCanonicalizePathW(const wchar_t* inPath, std::wstring& outW,
                                  std::string& outUtf8)
{
  if (!inPath || !inPath[0]) {
    return false;
  }
  bool hadExtendedPrefix = false;
  if ((inPath[0] == L'\\' && inPath[1] == L'\\' && inPath[2] == L'?' &&
       inPath[3] == L'\\') ||
      (inPath[0] == L'\\' && inPath[1] == L'?' && inPath[2] == L'?' &&
       inPath[3] == L'\\')) {
    inPath += 4;
    hadExtendedPrefix = true;
  }
  const auto isAsciiDriveLetter = [](wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
  };
  if (hadExtendedPrefix) {
    // Reject \\?\UNC\..., \\?\Volume{...}\..., \\?\GLOBALROOT\... -> fallback.
    if (!isAsciiDriveLetter(inPath[0]) || inPath[1] != L':' ||
        (inPath[2] != L'\\' && inPath[2] != L'/')) {
      return false;
    }
  }
  const wchar_t* p = inPath;
  std::wstring joined;
  if (!(isAsciiDriveLetter(p[0]) && p[1] == L':')) {
    if (p[0] == L'\\' || p[0] == L'/') {
      return false;  // UNC or drive-relative root -> fallback
    }
    WCHAR cwd[MAX_PATH];
    DWORD n = ::GetCurrentDirectoryW(MAX_PATH, cwd);
    if (n == 0 || n >= MAX_PATH) {
      return false;
    }
    joined.reserve(n + 1 + ::wcslen(p));
    joined.append(cwd, n);
    if (joined.back() != L'\\' && joined.back() != L'/') {
      joined.push_back(L'\\');
    }
    joined.append(p);
    p = joined.c_str();
    if (!(isAsciiDriveLetter(p[0]) && p[1] == L':')) {
      return false;
    }
  }
  if (p[2] != L'\\' && p[2] != L'/') {
    return false;  // drive-relative like C:foo -> fallback
  }

  // Scan and normalize slashes; bail to fallback on "." or ".." path components.
  const std::size_t rawLen = ::wcslen(p);
  outW.clear();
  outW.reserve(rawLen);
  bool ascii = true;

  std::size_t i = 0;
  while (i < rawLen) {
    wchar_t c = p[i];
    if (c == L'/' || c == L'\\') {
      if (outW.empty() || outW.back() != L'\\') {
        outW.push_back(L'\\');
      }
      ++i;
      continue;
    }
    // Check for "." or ".." component starting right after a separator
    if (c == L'.' && !outW.empty() && outW.back() == L'\\') {
      const wchar_t n1 = (i + 1 < rawLen) ? p[i + 1] : L'\0';
      const wchar_t n2 = (i + 2 < rawLen) ? p[i + 2] : L'\0';
      if (n1 == L'\0' || n1 == L'\\' || n1 == L'/') {
        return false;
      }
      if (n1 == L'.' && (n2 == L'\0' || n2 == L'\\' || n2 == L'/')) {
        return false;
      }
    }
    if (c > 0x7F) {
      ascii = false;
    }
    outW.push_back(c);
    ++i;
  }

  // Strip trailing slash unless it's "X:\"
  while (outW.size() > 3 && outW.back() == L'\\') {
    outW.pop_back();
  }

  if (ascii) {
    outUtf8.resize(outW.size());
    for (std::size_t k = 0; k < outW.size(); ++k) {
      outUtf8[k] = static_cast<char>(outW[k]);
    }
  } else {
    outUtf8 = wideToUtf8FastRuntime(outW.c_str(), outW.size());
  }
  return true;
}

// Normalizes a Win32 or NT path (\??\X:\..., \\?\X:\..., X:\..., .\..., etc.) to a
// backslash-normalized UTF-8 string with ASCII letters lowercased (preserving UTF-8
// bytes >= 0x80 verbatim, matching DirectoryTree::CILess).
inline bool resolveNormalizedUtf8PathW(const wchar_t* pathW, std::string& outLowerUtf8,
                                       bool& isDrivePath, bool& isDeviceOrPipe)
{
  outLowerUtf8.clear();
  isDrivePath    = false;
  isDeviceOrPipe = false;
  if (!pathW || !pathW[0]) {
    return false;
  }
  const wchar_t* p = pathW;
  // NT \Device\... paths never refer to mapped drive paths
  if ((p[0] == L'\\' || p[0] == L'/') && (p[1] == L'D' || p[1] == L'd') &&
      (p[2] == L'E' || p[2] == L'e') && (p[3] == L'V' || p[3] == L'v') &&
      (p[4] == L'I' || p[4] == L'i') && (p[5] == L'C' || p[5] == L'c') &&
      (p[6] == L'E' || p[6] == L'e') && (p[7] == L'\\' || p[7] == L'/')) {
    isDeviceOrPipe = true;
    return true;
  }
  // Win32 \\.\... device/pipe paths (except \\.\X:\)
  if (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'.' && p[3] == L'\\') {
    if (((p[4] >= L'A' && p[4] <= L'Z') || (p[4] >= L'a' && p[4] <= L'z')) &&
        p[5] == L':' && (p[6] == L'\\' || p[6] == L'/')) {
      p += 4;
    } else {
      isDeviceOrPipe = true;
      return true;
    }
  }

  auto normalizeAppend = [&](std::string_view sv) {
    if (sv.size() >= 4 &&
        ((sv[0] == '\\' && sv[1] == '?' && sv[2] == '?' && sv[3] == '\\') ||
         (sv[0] == '\\' && sv[1] == '\\' && sv[2] == '?' && sv[3] == '\\'))) {
      sv.remove_prefix(4);
    }
    outLowerUtf8.reserve(sv.size());
    for (char ch : sv) {
      unsigned char c = static_cast<unsigned char>(ch);
      if (c == '/') {
        c = '\\';
      }
      if (c == '\\' && !outLowerUtf8.empty() && outLowerUtf8.back() == '\\') {
        continue;
      }
      outLowerUtf8.push_back(static_cast<char>(toLowerAsciiByte(c)));
    }
    while (outLowerUtf8.size() > 3 && outLowerUtf8.back() == '\\') {
      outLowerUtf8.pop_back();
    }
    isDrivePath = (outLowerUtf8.size() >= 3 && outLowerUtf8[0] >= 'a' &&
                   outLowerUtf8[0] <= 'z' && outLowerUtf8[1] == ':' &&
                   outLowerUtf8[2] == '\\');
  };

  std::wstring tmpW;
  std::string tmpU8;
  if (fastCanonicalizePathW(p, tmpW, tmpU8)) {
    normalizeAppend(tmpU8);
    return !outLowerUtf8.empty();
  }

  // Strip \??\ or \\?\ prefix before GetFullPathNameW
  if ((p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\') ||
      (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\')) {
    p += 4;
    if ((p[0] == L'U' || p[0] == L'u') && (p[1] == L'N' || p[1] == L'n') &&
        (p[2] == L'C' || p[2] == L'c') && p[3] == L'\\') {
      isDrivePath = false;
      return true;
    }
    if (!(((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
          p[1] == L':')) {
      isDeviceOrPipe = true;
      return true;
    }
  }

  // UNC path \\server\share\...
  if (p[0] == L'\\' && p[1] == L'\\' && p[2] != L'?' && p[2] != L'.') {
    isDrivePath = false;
    return true;
  }

  WCHAR stackBuf[MAX_PATH * 4];
  std::wstring heapBuf;
  const wchar_t* fullPtr = stackBuf;
  DWORD nFull = ::GetFullPathNameW(p, static_cast<DWORD>(std::size(stackBuf)),
                                   stackBuf, nullptr);
  if (nFull == 0) {
    return false;
  }
  if (nFull >= std::size(stackBuf)) {
    heapBuf.resize(nFull + 1);
    nFull = ::GetFullPathNameW(p, static_cast<DWORD>(heapBuf.size()), heapBuf.data(),
                               nullptr);
    if (nFull == 0 || nFull >= heapBuf.size()) {
      return false;
    }
    fullPtr = heapBuf.c_str();
  }
  const std::string fullU8 = wideToUtf8FastRuntime(fullPtr, nFull);
  if (fullU8.empty()) {
    return false;
  }
  normalizeAppend(fullU8);
  return !outLowerUtf8.empty();
}

struct TransparentStringHash
{
  using is_transparent = void;
  std::size_t operator()(std::string_view sv) const noexcept
  {
    return std::hash<std::string_view>{}(sv);
  }
};

struct TransparentStringEqual
{
  using is_transparent = void;
  bool operator()(std::string_view a, std::string_view b) const noexcept
  {
    return a == b;
  }
};

using TransparentStringSet =
    std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual>;

inline wchar_t toLowerAsciiW(wchar_t c) noexcept
{
  return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

// Convert a \??\X:\... NT path into a stack ASCII buffer (without \??\), normalizing
// '/' -> '\' and rejecting non-ASCII, '~' (8.3 short names), '.', '..' components, or long paths.
inline bool wideNtToAsciiUtf8Stack(const wchar_t* ntBuf, std::size_t ntWlen,
                                   char* outBuf, std::size_t outCap,
                                   std::size_t& outLen, bool& origEndsWithSlash) noexcept
{
  if (!ntBuf || ntWlen <= 6 || outCap < 16) {
    return false;
  }
  if (!(ntBuf[0] == L'\\' && ntBuf[1] == L'?' && ntBuf[2] == L'?' &&
        ntBuf[3] == L'\\')) {
    return false;
  }
  const wchar_t* p = ntBuf + 4;
  std::size_t n    = ntWlen - 4;
  while (n > 0 && p[n - 1] == L'\0') {
    --n;
  }
  if (n < 3 || p[1] != L':' || (p[2] != L'\\' && p[2] != L'/')) {
    return false;
  }
  origEndsWithSlash = (p[n - 1] == L'\\' || p[n - 1] == L'/');

  std::size_t o = 0;
  for (std::size_t i = 0; i < n; ++i) {
    wchar_t c = p[i];
    if (c == 0 || c > 0x7F || c == L'~') {
      return false;
    }
    if (c == L'/' || c == L'\\') {
      if (o == 0 || outBuf[o - 1] != '\\') {
        if (o + 1 >= outCap) {
          return false;
        }
        outBuf[o++] = '\\';
      }
      continue;
    }
    if (c == L'.' && o > 0 && outBuf[o - 1] == '\\') {
      const wchar_t n1 = (i + 1 < n) ? p[i + 1] : L'\0';
      const wchar_t n2 = (i + 2 < n) ? p[i + 2] : L'\0';
      if (n1 == L'\0' || n1 == L'\\' || n1 == L'/') {
        return false;
      }
      if (n1 == L'.' && (n2 == L'\0' || n2 == L'\\' || n2 == L'/')) {
        return false;
      }
    }
    if (o + 1 >= outCap) {
      return false;
    }
    outBuf[o++] = static_cast<char>(c);
  }
  outBuf[o] = '\0';
  outLen    = o;
  return o >= 3;
}

// Format a UTF-8 VFS target path as \??\<target> into a stack wchar_t buffer for ASCII targets.
inline bool asciiTargetToNtWideStack(std::string_view targetUtf8, bool origEndsWithSlash,
                                     wchar_t* outW, std::size_t outCap,
                                     std::size_t& outWlen) noexcept
{
  if (targetUtf8.empty() || targetUtf8.size() + 6 >= outCap) {
    return false;
  }
  // Reject UNC/device-like paths that need special handling
  if (targetUtf8.size() > 1 && (targetUtf8[1] == '\\' || targetUtf8[1] == '/')) {
    return false;
  }
  std::size_t len = targetUtf8.size();
  if (!origEndsWithSlash && len > 3 &&
      (targetUtf8[len - 1] == '\\' || targetUtf8[len - 1] == '/')) {
    --len;
  }
  outW[0] = L'\\';
  outW[1] = L'?';
  outW[2] = L'?';
  outW[3] = L'\\';
  for (std::size_t i = 0; i < len; ++i) {
    const unsigned char c = static_cast<unsigned char>(targetUtf8[i]);
    if (c == 0 || c > 0x7F) {
      return false;
    }
    outW[4 + i] = (c == '/') ? L'\\' : static_cast<wchar_t>(c);
  }
  outWlen       = 4 + len;
  outW[outWlen] = L'\0';
  return true;
}

// Lock-free per-generation root prefix filter: lets Nt* hooks skip SHM locks and
// allocations for paths provably outside every mapped VFS subtree.
// Conservatively returns true (fallback to tree lookup) on non-ASCII, 8.3 '~', or '..' paths.
class VfsRootFilter
{
public:
  struct Snapshot
  {
    std::uint64_t gen            = 0;
    std::uint64_t structureEpoch = 0;
    std::uint32_t driveMask      = 0;
    bool hasNonAsciiRoot         = false;
    std::vector<std::wstring> rootsLower;  // e.g. L"e:\\...\\game" (no trailing \)
  };

  static VfsRootFilter& instance()
  {
    static VfsRootFilter inst;
    return inst;
  }

  static bool isDeviceNtPath(const UNICODE_STRING* objName) noexcept
  {
    if (!objName || !objName->Buffer) {
      return false;
    }
    const std::size_t wlen = objName->Length / sizeof(WCHAR);
    const wchar_t* buf     = objName->Buffer;
    return wlen >= 8 && buf[0] == L'\\' && toLowerAsciiW(buf[1]) == L'd' &&
           toLowerAsciiW(buf[2]) == L'e' && toLowerAsciiW(buf[3]) == L'v' &&
           toLowerAsciiW(buf[4]) == L'i' && toLowerAsciiW(buf[5]) == L'c' &&
           toLowerAsciiW(buf[6]) == L'e' && buf[7] == L'\\';
  }

  const Snapshot* ensureInitialized(const HookContext* ctx,
                                    std::uint64_t structureEpoch)
  {
    if (isFastRuntimeDisabled() || !ctx) {
      return nullptr;
    }
    const std::uint64_t gen = HookContext::generation();
    const Snapshot* cur     = m_current.load(std::memory_order_acquire);
    if (cur && cur->gen == gen && cur->structureEpoch == structureEpoch) {
      return cur;
    }
    auto next            = std::make_unique<Snapshot>();
    next->gen            = gen;
    next->structureEpoch = structureEpoch;
    collectMappedRoots(ctx->redirectionTable().get(), L"", *next);
    std::lock_guard<std::mutex> lk(m_buildMutex);
    cur = m_current.load(std::memory_order_relaxed);
    if (cur && cur->gen == gen && cur->structureEpoch == structureEpoch) {
      return cur;
    }
    const Snapshot* raw = next.get();
    m_history.push_back(std::move(next));
    m_current.store(raw, std::memory_order_release);
    return raw;
  }

  const Snapshot* ensureInitialized(const HookContext::ConstPtr& ctx,
                                    std::uint64_t structureEpoch)
  {
    return ensureInitialized(ctx.get(), structureEpoch);
  }

  static bool matchNormalizedWidePath(const wchar_t* p, std::size_t n,
                                      const Snapshot* s,
                                      bool* outOffMappedDrives = nullptr) noexcept
  {
    if (outOffMappedDrives) {
      *outOffMappedDrives = false;
    }
    if (!s || s->rootsLower.empty() || s->hasNonAsciiRoot) {
      return true;
    }
    if (n < 2 || p[1] != L':') {
      return true;
    }
    const wchar_t dl = toLowerAsciiW(p[0]);
    if (dl < L'a' || dl > L'z') {
      return true;
    }
    if ((s->driveMask & (1u << static_cast<unsigned>(dl - L'a'))) == 0) {
      if (outOffMappedDrives) {
        *outOffMappedDrives = true;
      }
      return false;
    }
    // Conservatively bail on "..", 8.3 short names ('~'), or non-ASCII characters.
    for (std::size_t i = 0; i < n; ++i) {
      const wchar_t ch = p[i];
      if (ch > 0x7F || ch == L'~') {
        return true;
      }
      if (ch == L'.' && i + 1 < n && p[i + 1] == L'.') {
        return true;
      }
    }
    for (const auto& root : s->rootsLower) {
      std::size_t pi = 0;
      std::size_t ri = 0;
      bool mismatch  = false;
      while (pi < n && ri < root.size()) {
        wchar_t pc = p[pi];
        if (pc == L'/') {
          pc = L'\\';
        }
        if (pc == L'\\' && pi > 0 && (p[pi - 1] == L'\\' || p[pi - 1] == L'/')) {
          ++pi;
          continue;
        }
        if (toLowerAsciiW(pc) != root[ri]) {
          mismatch = true;
          break;
        }
        ++pi;
        ++ri;
      }
      if (mismatch) {
        continue;
      }
      if (ri == root.size()) {
        if (pi == n || p[pi] == L'\\' || p[pi] == L'/') {
          return true;  // equal to or under root
        }
      } else {
        // pi == n: path ended before root; check if path is a strict ancestor of root
        if (root[ri] == L'\\' || (ri > 0 && root[ri - 1] == L'\\')) {
          return true;
        }
      }
    }
    return false;
  }

  // Returns false ONLY when ntPath is provably outside every mapped VFS root and not
  // an ancestor of any mapped VFS root for the given snapshot.
  bool couldMatchNtPath(const UNICODE_STRING* objName, const Snapshot* s,
                        bool* outOffMappedDrives = nullptr) const noexcept
  {
    if (outOffMappedDrives) {
      *outOffMappedDrives = false;
    }
    if (isFastRuntimeDisabled() || !objName || !objName->Buffer) {
      return true;
    }
    if (isDeviceNtPath(objName)) {
      if (outOffMappedDrives) {
        *outOffMappedDrives = true;
      }
      return false;
    }
    if (!s || s->rootsLower.empty() || s->hasNonAsciiRoot) {
      return true;
    }
    const std::size_t wlen = objName->Length / sizeof(WCHAR);
    const wchar_t* buf     = objName->Buffer;
    if (wlen < 6 ||
        !(buf[0] == L'\\' && buf[1] == L'?' && buf[2] == L'?' && buf[3] == L'\\') ||
        buf[5] != L':') {
      return true;
    }
    const wchar_t* p = buf + 4;
    std::size_t n    = wlen - 4;
    while (n > 0 && p[n - 1] == L'\0') {
      --n;
    }
    return matchNormalizedWidePath(p, n, s, outOffMappedDrives);
  }

  bool couldMatchNtPath(const UNICODE_STRING* objName,
                        std::uint64_t structureEpoch) const noexcept
  {
    const Snapshot* s = m_current.load(std::memory_order_acquire);
    if (!s || s->gen != HookContext::generation() || s->structureEpoch != structureEpoch) {
      return true;
    }
    return couldMatchNtPath(objName, s, nullptr);
  }

  // Lock-free, zero-allocation prefix check for Win32 paths (handles \\?\ and \??\).
  bool couldMatchWin32PathW(const wchar_t* inPath, const Snapshot* s) const noexcept
  {
    if (isFastRuntimeDisabled() || !inPath || !inPath[0] || !s ||
        s->rootsLower.empty() || s->hasNonAsciiRoot) {
      return true;
    }
    const wchar_t* p = inPath;
    if ((p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\') ||
        (p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\')) {
      p += 4;
    }
    if (!p[0] || p[1] != L':' || (p[2] != L'\\' && p[2] != L'/' && p[2] != L'\0')) {
      return true;  // relative, UNC, or drive-relative -> conservative fallback
    }
    return matchNormalizedWidePath(p, ::wcslen(p), s, nullptr);
  }

  bool couldMatchPathUtf8(std::string_view p, const Snapshot* s) const noexcept
  {
    if (isFastRuntimeDisabled() || p.empty() || !s || s->rootsLower.empty() ||
        s->hasNonAsciiRoot) {
      return true;
    }
    if (p.size() >= 4 &&
        ((p[0] == '\\' && p[1] == '?' && p[2] == '?' && p[3] == '\\') ||
         (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\'))) {
      p.remove_prefix(4);
    }
    if (p.size() < 2 || p[1] != ':') {
      return true;
    }
    const unsigned char dl = toLowerAsciiByte(static_cast<unsigned char>(p[0]));
    if (dl < 'a' || dl > 'z') {
      return true;
    }
    if ((s->driveMask & (1u << static_cast<unsigned>(dl - 'a'))) == 0) {
      return false;
    }
    if (p.size() >= 1024) {
      return true;
    }
    wchar_t wbuf[1024];
    for (std::size_t i = 0; i < p.size(); ++i) {
      const unsigned char c = static_cast<unsigned char>(p[i]);
      if (c >= 0x80 || c == '~') {
        return true;
      }
      wbuf[i] = static_cast<wchar_t>(c);
    }
    return matchNormalizedWidePath(wbuf, p.size(), s, nullptr);
  }

private:
  static void collectMappedRoots(const RedirectionTree::NodeT* node,
                                 const std::wstring& curPath, Snapshot& out)
  {
    if (!node) {
      return;
    }
    for (auto it = node->filesBegin(); it != node->filesEnd(); ++it) {
      const RedirectionTree::NodeT* child = it->second.get().get();
      if (!child) {
        continue;
      }
      const std::string& nm = it->second->name();
      std::wstring wnm = shared::string_cast<std::wstring>(nm, shared::CodePage::UTF8);
      for (auto& ch : wnm) {
        if (ch > 0x7F) {
          out.hasNonAsciiRoot = true;
        }
        if (ch == L'/')
          ch = L'\\';
        ch = toLowerAsciiW(ch);
      }
      std::wstring nextPath = curPath.empty() ? wnm : (curPath + L"\\" + wnm);
      if (child->isDirectory() && !child->hasFlag(shared::FLAG_CREATETARGET) &&
          child->data().linkTarget.empty() && child->numNodes() == 1) {
        collectMappedRoots(child, nextPath, out);
      } else {
        while (nextPath.size() > 2 && nextPath.back() == L'\\') {
          nextPath.pop_back();
        }
        if (nextPath.size() >= 2 && nextPath[1] == L':' && nextPath[0] >= L'a' &&
            nextPath[0] <= L'z') {
          out.driveMask |= (1u << static_cast<unsigned>(nextPath[0] - L'a'));
        }
        out.rootsLower.push_back(std::move(nextPath));
      }
    }
  }

  std::atomic<const Snapshot*> m_current{nullptr};
  mutable std::mutex m_buildMutex;
  std::vector<std::unique_ptr<Snapshot>> m_history;
};

// Physical snapshot of mapped destination roots (e.g. Data\) so negative loose-file
// probes that miss the VFS tree can return NOT_FOUND without kernel syscalls.
// Synchronized across processes via TreeMeta::physRootEpoch; skips roots with reparse
// points or non-ASCII paths conservatively.
class PhysicalRootCache
{
public:
  struct RootEntry
  {
    std::string prefixLower;  // e.g. "e:\\...\\game\\data\\"
    TransparentStringSet relEntriesLower;
    std::atomic<bool> dirty{false};

    RootEntry() = default;
    RootEntry(RootEntry&& o) noexcept
        : prefixLower(std::move(o.prefixLower)),
          relEntriesLower(std::move(o.relEntriesLower)),
          dirty(o.dirty.load(std::memory_order_relaxed))
    {}
  };

  static PhysicalRootCache& instance()
  {
    static PhysicalRootCache inst;
    return inst;
  }

  void ensureInitialized(const HookContext::ConstPtr& ctx)
  {
    if (isFastRuntimeDisabled()) {
      return;
    }
    const std::uint64_t gen   = HookContext::generation();
    const std::uint64_t epoch = ctx->redirectionTable().physRootEpoch();
    const bool sameGen        = (m_initGen.load(std::memory_order_acquire) == gen);
    if (sameGen && m_initEpoch.load(std::memory_order_acquire) == epoch) {
      return;
    }
    if (sameGen) {
      // Another process bumped physRootEpoch. Re-scan up to kMaxRescans times (a 17-entry
      // root takes ~0.1ms) instead of permanently disabling PhysicalRootCache.
      if (m_rescanCount.load(std::memory_order_relaxed) >= kMaxRescans) {
        invalidateAll();
        return;
      }
    }
    std::lock_guard<std::mutex> buildLk(m_buildMutex);
    const std::uint64_t curEpoch = ctx->redirectionTable().physRootEpoch();
    const bool curSameGen        = (m_initGen.load(std::memory_order_relaxed) == gen);
    if (curSameGen && m_initEpoch.load(std::memory_order_relaxed) == curEpoch) {
      return;
    }
    if (curSameGen) {
      if (m_rescanCount.fetch_add(1, std::memory_order_relaxed) >= kMaxRescans) {
        invalidateAll();
        return;
      }
    } else {
      m_rescanCount.store(0, std::memory_order_relaxed);
    }

    // Collect FLAG_CREATETARGET directories under ctx, then scan disk outside m_mutex.
    std::vector<std::wstring> targetRoots;
    collectCreateTargets(ctx->redirectionTable().get(), L"", targetRoots);

    std::vector<RootEntry> builtRoots;
    {
      FunctionGroupLock hookGuard(MutExHookGroup::ALL_GROUPS);
      for (const auto& rootW : targetRoots) {
        std::wstring cleanW = rootW;
        while (cleanW.size() > 3 &&
               (cleanW.back() == L'\\' || cleanW.back() == L'/')) {
          cleanW.pop_back();
        }
        const DWORD rootAttr = ::GetFileAttributesW(cleanW.c_str());
        if (rootAttr == INVALID_FILE_ATTRIBUTES ||
            (rootAttr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (rootAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
          continue;
        }
        std::string rootU8 = wideToUtf8FastRuntime(cleanW.c_str(), cleanW.size());
        if (rootU8.empty() || !isPureAscii(rootU8)) {
          continue;
        }
        RootEntry entry;
        entry.prefixLower = toLowerAsciiString(rootU8);
        if (entry.prefixLower.back() != '\\') {
          entry.prefixLower.push_back('\\');
        }
        bool abortScan = false;
        scanPhysicalDir(cleanW, "", entry.relEntriesLower, abortScan, 4096);
        if (!abortScan) {
          if (auto log = spdlog::get("usvfs")) {
            log->info("fast runtime: physical root snapshot '{}' ({} entries)",
                      entry.prefixLower, entry.relEntriesLower.size());
          }
          builtRoots.push_back(std::move(entry));
        }
      }
    }

    std::unique_lock lk(m_mutex);
    m_roots = std::move(builtRoots);
    // If another process bumped physRootEpoch while we scanned, mark roots dirty.
    if (ctx->redirectionTable().physRootEpoch() != curEpoch) {
      for (auto& root : m_roots) {
        root.dirty.store(true, std::memory_order_release);
      }
    }
    m_initEpoch.store(curEpoch, std::memory_order_release);
    m_initGen.store(gen, std::memory_order_release);
  }

  // Returns true iff canonicalPathUtf8 is strictly inside a tracked non-dirty physical
  // root AND does not physically exist on disk.
  // Also sets parentPhysicallyExists if the parent dir exists physically.
  bool isKnownAbsent(const HookContext::ConstPtr& ctx, std::string_view canonicalPathUtf8,
                     bool& parentPhysicallyExists)
  {
    parentPhysicallyExists = false;
    if (isFastRuntimeDisabled() || canonicalPathUtf8.empty() ||
        !isPureAscii(canonicalPathUtf8)) {
      return false;
    }
    // Reject 8.3 short names conservatively
    if (canonicalPathUtf8.find('~') != std::string_view::npos) {
      return false;
    }
    ensureInitialized(ctx);
    const std::uint64_t epoch = ctx->redirectionTable().physRootEpoch();
    if (m_initEpoch.load(std::memory_order_acquire) != epoch) {
      return false;
    }
    std::shared_lock lk(m_mutex);
    if (m_roots.empty()) {
      return false;
    }
    char stackBuf[1024];
    std::string heapLower;
    std::string_view lower;
    if (canonicalPathUtf8.size() < sizeof(stackBuf)) {
      std::size_t n = canonicalPathUtf8.size();
      for (std::size_t i = 0; i < n; ++i) {
        stackBuf[i] = static_cast<char>(
            toLowerAsciiByte(static_cast<unsigned char>(canonicalPathUtf8[i])));
      }
      while (n > 3 && stackBuf[n - 1] == '\\') {
        --n;
      }
      lower = std::string_view(stackBuf, n);
    } else {
      heapLower = toLowerAsciiString(canonicalPathUtf8);
      while (heapLower.size() > 3 && heapLower.back() == '\\') {
        heapLower.pop_back();
      }
      lower = heapLower;
    }
    for (const auto& root : m_roots) {
      if (root.dirty.load(std::memory_order_acquire)) {
        continue;
      }
      if (lower.size() <= root.prefixLower.size()) {
        continue;
      }
      if (std::memcmp(lower.data(), root.prefixLower.data(), root.prefixLower.size()) !=
          0) {
        continue;
      }
      const std::string_view rel = lower.substr(root.prefixLower.size());
      if (root.relEntriesLower.find(rel) != root.relEntriesLower.end()) {
        return false;  // physically exists!
      }
      const std::size_t slash = rel.rfind('\\');
      if (slash == std::string_view::npos) {
        parentPhysicallyExists = true;  // direct child of root (e.g. Data\foo)
      } else {
        const std::string_view parentRel = rel.substr(0, slash);
        parentPhysicallyExists =
            (root.relEntriesLower.find(parentRel) != root.relEntriesLower.end());
      }
      return true;
    }
    return false;
  }

  void invalidateIfUnder(const wchar_t* pathW)
  {
    if (!pathW || !pathW[0] || m_initGen.load(std::memory_order_acquire) == 0) {
      return;
    }
    std::wstring tmpW;
    std::string tmpU8;
    if (!fastCanonicalizePathW(pathW, tmpW, tmpU8)) {
      invalidateAll();
      return;
    }
    invalidateIfUnderUtf8(tmpU8);
  }

  void invalidateIfUnderUtf8(std::string_view pathU8)
  {
    if (pathU8.empty() || m_initGen.load(std::memory_order_acquire) == 0) {
      return;
    }
    std::shared_lock lk(m_mutex);
    if (m_roots.empty()) {
      return;
    }
    std::string lower = toLowerAsciiString(pathU8);
    for (auto& root : m_roots) {
      if (root.dirty.load(std::memory_order_relaxed)) {
        continue;
      }
      if (lower.size() >= root.prefixLower.size() &&
          std::memcmp(lower.data(), root.prefixLower.data(), root.prefixLower.size()) ==
              0) {
        root.dirty.store(true, std::memory_order_release);
      }
    }
  }

  // Checks if a non-rerouted physical write falls strictly under any FLAG_CREATETARGET
  // root; if so, marks only the matching local root dirty and bumps physRootEpoch for
  // cross-process visibility without invalidating unrelated roots (e.g. Stock Game\Data\)
  // in the writing process. Writes outside FLAG_CREATETARGET roots (such as SKSE logs in
  // Documents\My Games\Skyrim Special Edition\SKSE\) do not bump physRootEpoch at all.
  void handlePhysicalWrite(const HookContext* ctx, std::string_view virtualPathUtf8,
                           const wchar_t* physicalPathW)
  {
    if (!ctx) {
      if (physicalPathW && physicalPathW[0]) {
        invalidateIfUnder(physicalPathW);
      }
      return;
    }

    // Build/refresh lightweight list of FLAG_CREATETARGET prefixes (typically 1-2 paths).
    const std::uint64_t gen         = HookContext::generation();
    const std::uint64_t structEpoch = ctx->redirectionTable().structureEpoch();
    std::shared_ptr<const CreateTargetPrefixes> prefixes;
    {
      std::shared_lock lk(m_ctMutex);
      if (m_ctPrefixes && m_ctPrefixes->gen == gen &&
          m_ctPrefixes->structureEpoch == structEpoch) {
        prefixes = m_ctPrefixes;
      }
    }
    if (!prefixes) {
      auto built            = std::make_shared<CreateTargetPrefixes>();
      built->gen            = gen;
      built->structureEpoch = structEpoch;
      std::vector<std::wstring> rawTargets;
      collectCreateTargets(ctx->redirectionTable().get(), L"", rawTargets);
      for (auto& rootW : rawTargets) {
        while (rootW.size() > 3 && (rootW.back() == L'\\' || rootW.back() == L'/')) {
          rootW.pop_back();
        }
        std::string u8 = wideToUtf8FastRuntime(rootW.c_str(), rootW.size());
        if (u8.empty()) {
          built->hasNonDriveTarget = true;
          continue;
        }
        std::string low;
        low.reserve(u8.size() + 1);
        for (char ch : u8) {
          unsigned char c = static_cast<unsigned char>(ch);
          if (c == '/') {
            c = '\\';
          }
          if (c == '\\' && !low.empty() && low.back() == '\\') {
            continue;
          }
          low.push_back(static_cast<char>(toLowerAsciiByte(c)));
        }
        if (low.empty() || low.back() != '\\') {
          low.push_back('\\');
        }
        if (low.size() >= 3 && low[0] >= 'a' && low[0] <= 'z' && low[1] == ':' &&
            low[2] == '\\') {
          built->driveMask |= (1u << static_cast<unsigned>(low[0] - 'a'));
        } else {
          built->hasNonDriveTarget = true;
        }
        built->prefixesLower.push_back(std::move(low));
      }
      std::unique_lock lk(m_ctMutex);
      if (m_ctPrefixes && m_ctPrefixes->gen == gen &&
          m_ctPrefixes->structureEpoch == structEpoch) {
        prefixes = m_ctPrefixes;
      } else {
        m_ctPrefixes = built;
        prefixes     = std::move(built);
      }
    }

    if (prefixes->prefixesLower.empty() && !prefixes->hasNonDriveTarget) {
      return;
    }

    // Normalize candidate path to lowercase-ASCII UTF-8.
    std::string lower;
    bool isDrivePath    = false;
    bool isDeviceOrPipe = false;
    bool resolved       = false;
    if (!virtualPathUtf8.empty()) {
      std::string_view sv = virtualPathUtf8;
      if (sv.size() >= 4 &&
          ((sv[0] == '\\' && sv[1] == '?' && sv[2] == '?' && sv[3] == '\\') ||
           (sv[0] == '\\' && sv[1] == '\\' && sv[2] == '?' && sv[3] == '\\'))) {
        sv.remove_prefix(4);
      }
      lower.reserve(sv.size());
      for (char ch : sv) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c == '/') {
          c = '\\';
        }
        if (c == '\\' && !lower.empty() && lower.back() == '\\') {
          continue;
        }
        lower.push_back(static_cast<char>(toLowerAsciiByte(c)));
      }
      while (lower.size() > 3 && lower.back() == '\\') {
        lower.pop_back();
      }
      isDrivePath = (lower.size() >= 3 && lower[0] >= 'a' && lower[0] <= 'z' &&
                     lower[1] == ':' && lower[2] == '\\');
      resolved    = !lower.empty();
    } else if (physicalPathW && physicalPathW[0]) {
      resolved =
          resolveNormalizedUtf8PathW(physicalPathW, lower, isDrivePath, isDeviceOrPipe);
      if (resolved && isDeviceOrPipe) {
        return;
      }
    }

    bool underCreateTarget = false;
    if (!resolved) {
      underCreateTarget = true;  // conservative fallback only if resolution failed
    } else if (!isDrivePath) {
      underCreateTarget = prefixes->hasNonDriveTarget;
    } else {
      const unsigned driveIdx = static_cast<unsigned>(lower[0] - 'a');
      if ((prefixes->driveMask & (1u << driveIdx)) == 0) {
        return;  // off all create-target drives -> cannot affect PhysicalRootCache
      }
      if (lower.find('~') != std::string::npos) {
        underCreateTarget = true;  // conservative fallback for 8.3 names on target drive
      } else {
        for (const auto& pref : prefixes->prefixesLower) {
          if (lower.size() >= pref.size() &&
              std::memcmp(lower.data(), pref.data(), pref.size()) == 0) {
            underCreateTarget = true;
            break;
          }
        }
      }
    }

    if (!underCreateTarget) {
      return;
    }

    // Mutated path is strictly inside a FLAG_CREATETARGET root: invalidate only the
    // matching local root and advance our local epoch alongside the SHM epoch so other
    // processes rescan while our own unrelated roots (e.g. Stock Game\Data\) stay valid.
    if (auto log = spdlog::get("usvfs")) {
      if (m_loggedInvalidations.fetch_add(1, std::memory_order_relaxed) < 5) {
        log->info("fast runtime: physical root invalidated by write '{}'",
                  !lower.empty()
                      ? lower
                      : (physicalPathW ? wideToUtf8FastRuntime(physicalPathW, ::wcslen(physicalPathW))
                                       : std::string("<unknown>")));
      }
    }
    if (!lower.empty()) {
      invalidateIfUnderUtf8(lower);
    } else if (physicalPathW && physicalPathW[0]) {
      invalidateIfUnder(physicalPathW);
    } else {
      invalidateAll();
    }
    std::uint64_t expectedEpoch = ctx->redirectionTable().physRootEpoch();
    ctx->redirectionTable().bumpPhysRootEpoch();
    m_initEpoch.compare_exchange_strong(expectedEpoch, expectedEpoch + 1,
                                        std::memory_order_acq_rel,
                                        std::memory_order_acquire);
  }

  void invalidateAll()
  {
    if (m_initGen.load(std::memory_order_acquire) == 0) {
      return;
    }
    std::shared_lock lk(m_mutex);
    for (auto& root : m_roots) {
      root.dirty.store(true, std::memory_order_release);
    }
  }

private:
  static void collectCreateTargets(const RedirectionTree::NodeT* node,
                                   const std::wstring& curPath,
                                   std::vector<std::wstring>& out)
  {
    if (!node) {
      return;
    }
    if (node->hasFlag(shared::FLAG_CREATETARGET) && !curPath.empty()) {
      out.push_back(curPath);
      return;  // don't recurse below a create target
    }
    for (auto it = node->filesBegin(); it != node->filesEnd(); ++it) {
      const RedirectionTree::NodeT* child = it->second.get().get();
      if (!child || !child->isDirectory()) {
        continue;
      }
      const std::string& nm = it->second->name();
      std::wstring wnm = shared::string_cast<std::wstring>(nm, shared::CodePage::UTF8);
      std::wstring nextPath = curPath.empty() ? wnm : (curPath + L"\\" + wnm);
      collectCreateTargets(child, nextPath, out);
    }
  }

  static void scanPhysicalDir(const std::wstring& dirW, const std::string& relPrefix,
                              TransparentStringSet& out, bool& abortScan,
                              std::size_t maxEntries, int depth = 0)
  {
    if (abortScan || depth > 32) {
      abortScan = true;
      return;
    }
    std::wstring pat = dirW + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = ::FindFirstFileExW(pat.c_str(), FindExInfoBasic, &fd,
                                  FindExSearchNameMatch, nullptr,
                                  FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
      const DWORD err = ::GetLastError();
      if (err != ERROR_FILE_NOT_FOUND) {
        abortScan = true;
      }
      return;
    }
    do {
      const wchar_t* fn = fd.cFileName;
      if (fn[0] == L'.' && (fn[1] == L'\0' || (fn[1] == L'.' && fn[2] == L'\0'))) {
        continue;
      }
      // Bail on symlinks/junctions so external targets (e.g. RootBuilder) are never hidden.
      if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        abortScan = true;
        break;
      }
      if (out.size() >= maxEntries) {
        abortScan = true;
        break;
      }
      std::string nameU8 = wideToUtf8FastRuntime(fn, ::wcslen(fn));
      if (!isPureAscii(nameU8)) {
        abortScan = true;
        break;
      }
      std::string nameLower = toLowerAsciiString(nameU8);
      std::string rel       = relPrefix.empty() ? nameLower : (relPrefix + "\\" + nameLower);
      out.insert(rel);
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        scanPhysicalDir(dirW + L"\\" + fn, rel, out, abortScan, maxEntries, depth + 1);
      }
    } while (!abortScan && ::FindNextFileW(h, &fd));
    if (!abortScan && ::GetLastError() != ERROR_NO_MORE_FILES) {
      abortScan = true;
    }
    ::FindClose(h);
  }

  struct CreateTargetPrefixes
  {
    std::uint64_t gen            = 0;
    std::uint64_t structureEpoch = 0;
    std::uint32_t driveMask      = 0;
    bool hasNonDriveTarget       = false;
    std::vector<std::string> prefixesLower;
  };

  static constexpr std::uint32_t kMaxRescans = 8;
  mutable std::mutex m_buildMutex;
  mutable std::shared_mutex m_ctMutex;
  std::shared_ptr<const CreateTargetPrefixes> m_ctPrefixes;
  mutable std::shared_mutex m_mutex;
  std::atomic<std::uint64_t> m_initGen{0};
  std::atomic<std::uint64_t> m_initEpoch{0};
  std::atomic<std::uint32_t> m_rescanCount{0};
  std::atomic<std::uint32_t> m_loggedInvalidations{0};
  std::vector<RootEntry> m_roots;
};

// Exact Win32-compatible read-through INI cache for GetPrivateProfileStringA/W.
// Synchronized across processes via TreeMeta::iniEpoch and invalidated on any write/move/copy/delete.
class FastIniCache
{
public:
  struct ParsedIni
  {
    bool exists = false;
    bool bypass = false;
    // sectionLower -> (keyLower -> valueBytes)
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>>
        sections;
  };

  static FastIniCache& instance()
  {
    static FastIniCache inst;
    return inst;
  }

  static bool isAbsDrivePathA(LPCSTR p) noexcept
  {
    if (!p) {
      return false;
    }
    return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
           p[1] == ':' && (p[2] == '\\' || p[2] == '/');
  }

  static bool isAbsDrivePathW(LPCWSTR p) noexcept
  {
    if (!p) {
      return false;
    }
    return ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
           p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
  }

  // Win32 GetPrivateProfileString resolves bare filenames (no '\' or '/') in C:\Windows\,
  // whereas any path containing '\' or '/' (e.g. .\Skyrim.ini, .\Data\SKSE\...\foo.ini,
  // or D:\...) resolves as a normal filesystem path.
  static bool hasPathSeparatorA(LPCSTR p) noexcept
  {
    if (!p) {
      return false;
    }
    for (; *p; ++p) {
      if (*p == '\\' || *p == '/') {
        return true;
      }
    }
    return false;
  }

  static bool hasPathSeparatorW(LPCWSTR p) noexcept
  {
    if (!p) {
      return false;
    }
    for (; *p; ++p) {
      if (*p == L'\\' || *p == L'/') {
        return true;
      }
    }
    return false;
  }

  void syncEpoch(std::uint64_t gen, std::uint64_t shmIniEpoch)
  {
    if (m_cachedGen.load(std::memory_order_acquire) == gen &&
        m_cachedEpoch.load(std::memory_order_acquire) == shmIniEpoch) {
      return;
    }
    std::unique_lock lk(m_mutex);
    if (m_cachedGen.load(std::memory_order_relaxed) != gen ||
        m_cachedEpoch.load(std::memory_order_relaxed) != shmIniEpoch) {
      m_files.clear();
      m_rerouteCache.clear();
      m_entryCount.store(0, std::memory_order_release);
      m_localClearSeq.fetch_add(1, std::memory_order_release);
      m_cachedGen.store(gen, std::memory_order_release);
      m_cachedEpoch.store(shmIniEpoch, std::memory_order_release);
    }
  }

  void advanceEpochIfMatching(std::uint64_t prevEpoch, std::uint64_t newEpoch) noexcept
  {
    m_cachedEpoch.compare_exchange_strong(prevEpoch, newEpoch, std::memory_order_acq_rel,
                                          std::memory_order_acquire);
  }

  void invalidateAll()
  {
    std::unique_lock lk(m_mutex);
    m_files.clear();
    m_rerouteCache.clear();
    m_entryCount.store(0, std::memory_order_release);
    m_localClearSeq.fetch_add(1, std::memory_order_release);
  }

  // Surgical per-file invalidation: only evicts matching entries instead of wiping
  // every cached INI file on unrelated log/cache writes. Returns true if an entry
  // was evicted.
  bool invalidatePath(const wchar_t* pathW)
  {
    if (!pathW || !pathW[0]) {
      return false;
    }
    if (m_entryCount.load(std::memory_order_acquire) == 0) {
      return false;
    }
    const std::wstring keyPath = toLowerWideString(pathW);
    if (keyPath.empty()) {
      return false;
    }
    {
      std::shared_lock lk(m_mutex);
      bool found = (m_files.find(keyPath) != m_files.end());
      if (!found) {
        for (const auto& kv : m_rerouteCache) {
          if (eqWideToLowerAsciiOrFallback(kv.second, keyPath) ||
              eqWideToLowerAsciiOrFallback(kv.first, keyPath)) {
            found = true;
            break;
          }
        }
      }
      if (!found) {
        return false;
      }
    }
    std::unique_lock lk(m_mutex);
    bool evicted = (m_files.erase(keyPath) > 0);
    for (auto it = m_rerouteCache.begin(); it != m_rerouteCache.end();) {
      if (eqWideToLowerAsciiOrFallback(it->second, keyPath) ||
          eqWideToLowerAsciiOrFallback(it->first, keyPath)) {
        it      = m_rerouteCache.erase(it);
        evicted = true;
      } else {
        ++it;
      }
    }
    if (evicted) {
      m_entryCount.store(m_files.size() + m_rerouteCache.size(),
                         std::memory_order_release);
      m_localClearSeq.fetch_add(1, std::memory_order_release);
    }
    return evicted;
  }

  // Returns true if answered from cache (result written to outLen), false to fall back to Win32.
  bool queryA(const std::wstring& reroutedPathW, LPCSTR lpAppName, LPCSTR lpKeyName,
              LPCSTR lpDefault, LPSTR lpReturnedString, DWORD nSize, DWORD& outLen)
  {
    if (isFastRuntimeDisabled() || !lpAppName || !lpKeyName || !lpReturnedString ||
        nSize == 0) {
      return false;
    }
    if (!isAsciiStr(lpAppName) || !isAsciiStr(lpKeyName)) {
      return false;
    }
    const std::wstring keyPath = toLowerWideString(reroutedPathW);
    if (keyPath.empty()) {
      return false;
    }

    auto parsed = getOrLoad(reroutedPathW, keyPath);
    if (!parsed || parsed->bypass) {
      return false;
    }

    std::string secLower = trimAndLower(lpAppName);
    std::string keyLower = trimAndLower(lpKeyName);
    std::string_view val;
    bool found = false;
    if (parsed->exists) {
      auto sit = parsed->sections.find(secLower);
      if (sit != parsed->sections.end()) {
        auto kit = sit->second.find(keyLower);
        if (kit != sit->second.end()) {
          val   = kit->second;
          found = true;
        }
      }
    }

    std::string defBuf;
    if (!found) {
      if (lpDefault) {
        defBuf = lpDefault;
        while (!defBuf.empty() && defBuf.back() == ' ') {
          defBuf.pop_back();
        }
      }
      val = defBuf;
    }

    const std::size_t maxCopy = static_cast<std::size_t>(nSize - 1);
    const std::size_t toCopy  = std::min(val.size(), maxCopy);
    if (toCopy > 0) {
      std::memcpy(lpReturnedString, val.data(), toCopy);
    }
    lpReturnedString[toCopy] = '\0';
    outLen                   = static_cast<DWORD>(toCopy);
    if (!parsed->exists) {
      ::SetLastError(ERROR_FILE_NOT_FOUND);
    }
    return true;
  }

  bool queryW(const std::wstring& reroutedPathW, LPCWSTR lpAppName, LPCWSTR lpKeyName,
              LPCWSTR lpDefault, LPWSTR lpReturnedString, DWORD nSize, DWORD& outLen)
  {
    if (isFastRuntimeDisabled() || !lpAppName || !lpKeyName || !lpReturnedString ||
        nSize == 0) {
      return false;
    }
    std::string appA, keyA;
    if (!wideToAsciiOnly(lpAppName, appA) || !wideToAsciiOnly(lpKeyName, keyA)) {
      return false;
    }
    const std::wstring keyPath = toLowerWideString(reroutedPathW);
    if (keyPath.empty()) {
      return false;
    }
    auto parsed = getOrLoad(reroutedPathW, keyPath);
    if (!parsed || parsed->bypass) {
      return false;
    }

    std::string secLower = trimAndLower(appA.c_str());
    std::string keyLower = trimAndLower(keyA.c_str());
    bool found           = false;
    std::wstring valW;
    if (parsed->exists) {
      auto sit = parsed->sections.find(secLower);
      if (sit != parsed->sections.end()) {
        auto kit = sit->second.find(keyLower);
        if (kit != sit->second.end()) {
          const std::string& raw = kit->second;
          if (!raw.empty()) {
            int wn = ::MultiByteToWideChar(CP_ACP, 0, raw.data(),
                                           static_cast<int>(raw.size()), nullptr, 0);
            if (wn > 0) {
              valW.resize(static_cast<std::size_t>(wn));
              ::MultiByteToWideChar(CP_ACP, 0, raw.data(),
                                    static_cast<int>(raw.size()), valW.data(), wn);
            }
          }
          found = true;
        }
      }
    }
    if (!found && lpDefault) {
      valW = lpDefault;
      while (!valW.empty() && valW.back() == L' ') {
        valW.pop_back();
      }
    }

    const std::size_t maxCopy = static_cast<std::size_t>(nSize - 1);
    const std::size_t toCopy  = std::min(valW.size(), maxCopy);
    if (toCopy > 0) {
      std::memcpy(lpReturnedString, valW.data(), toCopy * sizeof(wchar_t));
    }
    lpReturnedString[toCopy] = L'\0';
    outLen                   = static_cast<DWORD>(toCopy);
    if (!parsed->exists) {
      ::SetLastError(ERROR_FILE_NOT_FOUND);
    }
    return true;
  }

  bool lookupReroute(const std::wstring& inputPath, std::wstring& outRerouted)
  {
    if (isFastRuntimeDisabled()) {
      return false;
    }
    std::shared_lock lk(m_mutex);
    auto it = m_rerouteCache.find(inputPath);
    if (it != m_rerouteCache.end()) {
      outRerouted = it->second;
      return true;
    }
    return false;
  }

  void storeReroute(const std::wstring& inputPath, const std::wstring& rerouted)
  {
    if (isFastRuntimeDisabled()) {
      return;
    }
    std::unique_lock lk(m_mutex);
    if (m_rerouteCache.size() > 512) {
      m_rerouteCache.clear();
    }
    m_rerouteCache.emplace(inputPath, rerouted);
    m_entryCount.fetch_add(1, std::memory_order_release);
  }

private:
  static bool isAsciiStr(const char* s) noexcept
  {
    for (; *s; ++s) {
      if (static_cast<unsigned char>(*s) >= 0x80) {
        return false;
      }
    }
    return true;
  }

  static bool wideToAsciiOnly(const wchar_t* s, std::string& out)
  {
    out.clear();
    for (; *s; ++s) {
      if (*s > 0x7F) {
        return false;
      }
      out.push_back(static_cast<char>(*s));
    }
    return true;
  }

  static std::string trimAndLower(std::string_view sv)
  {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
      sv.remove_suffix(1);
    }
    return toLowerAsciiString(sv);
  }

  static std::string_view trimSpacesTabs(std::string_view sv) noexcept
  {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
      sv.remove_suffix(1);
    }
    return sv;
  }

  std::shared_ptr<ParsedIni> getOrLoad(const std::wstring& pathW,
                                       const std::wstring& keyPath)
  {
    const std::uint64_t clearSeqBefore = m_localClearSeq.load(std::memory_order_acquire);
    const std::uint64_t epochBefore    = m_cachedEpoch.load(std::memory_order_acquire);
    const std::uint64_t genBefore      = m_cachedGen.load(std::memory_order_acquire);
    {
      std::shared_lock lk(m_mutex);
      auto it = m_files.find(keyPath);
      if (it != m_files.end()) {
        return it->second;
      }
    }

    auto parsed = std::make_shared<ParsedIni>();
    {
      FunctionGroupLock hookGuard(MutExHookGroup::ALL_GROUPS);
      HANDLE h = ::CreateFileW(pathW.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
          parsed->exists = false;
        } else {
          parsed->bypass = true;
        }
      } else {
        LARGE_INTEGER fsz{};
        if (!::GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0 ||
            fsz.QuadPart > 2 * 1024 * 1024) {
          parsed->bypass = true;
        } else {
          parsed->exists = true;
          std::string data(static_cast<std::size_t>(fsz.QuadPart), '\0');
          DWORD totalRead = 0;
          while (totalRead < data.size()) {
            DWORD got = 0;
            if (!::ReadFile(h, data.data() + totalRead,
                            static_cast<DWORD>(data.size() - totalRead), &got,
                            nullptr) ||
                got == 0) {
              break;
            }
            totalRead += got;
          }
          data.resize(totalRead);
          parseIniBuffer(data, *parsed);
        }
        ::CloseHandle(h);
      }
    }

    std::unique_lock lk(m_mutex);
    if (m_localClearSeq.load(std::memory_order_acquire) != clearSeqBefore ||
        m_cachedEpoch.load(std::memory_order_acquire) != epochBefore ||
        m_cachedGen.load(std::memory_order_acquire) != genBefore) {
      // Cache was invalidated while reading disk; return result without caching stale data.
      return parsed;
    }
    if (m_files.size() > 512) {
      m_files.clear();
    }
    auto [it, inserted] = m_files.emplace(keyPath, parsed);
    m_entryCount.fetch_add(1, std::memory_order_release);
    return it->second;
  }

  static void parseIniBuffer(const std::string& data, ParsedIni& out)
  {
    // Bypass UTF-16 BOM or embedded NUL bytes.
    // Note: UTF-8 BOM (EF BB BF) is intentionally NOT bypassed: Win32
    // GetPrivateProfileStringA/W treats those 3 bytes as regular ANSI bytes on line 1
    // (so a line-1 "\xEF\xBB\xBF[Section]" is ignored, while subsequent sections parse
    // normally), which matches this parser's line-by-line behavior identically.
    if (data.size() >= 2 &&
        ((static_cast<unsigned char>(data[0]) == 0xFF &&
          static_cast<unsigned char>(data[1]) == 0xFE) ||
         (static_cast<unsigned char>(data[0]) == 0xFE &&
          static_cast<unsigned char>(data[1]) == 0xFF))) {
      out.bypass = true;
      return;
    }

    std::unordered_map<std::string, std::string>* curSection = nullptr;
    std::size_t pos                                          = 0;
    const std::size_t n                                      = data.size();

    while (pos < n) {
      std::size_t eol = pos;
      while (eol < n && data[eol] != '\r' && data[eol] != '\n') {
        if (data[eol] == '\0') {
          out.bypass = true;
          return;
        }
        ++eol;
      }
      std::string_view line(data.data() + pos, eol - pos);
      pos = eol;
      if (pos < n && data[pos] == '\r')
        ++pos;
      if (pos < n && data[pos] == '\n')
        ++pos;

      // Trim leading spaces/tabs
      while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
        line.remove_prefix(1);
      }
      if (line.empty() || line.front() == ';') {
        continue;
      }
      if (line.front() == '[') {
        const std::size_t close = line.find(']', 1);
        if (close != std::string_view::npos) {
          std::string_view secRaw = trimSpacesTabs(line.substr(1, close - 1));
          for (char ch : secRaw) {
            if (static_cast<unsigned char>(ch) >= 0x80) {
              out.bypass = true;
              return;
            }
          }
          std::string secLower = toLowerAsciiString(secRaw);
          // Exact Win32 quirk: only the FIRST [Section] header with a given name is searched.
          auto [sit, inserted] = out.sections.emplace(
              std::move(secLower), std::unordered_map<std::string, std::string>{});
          curSection = inserted ? &sit->second : nullptr;
        }
        continue;
      }
      if (!curSection) {
        continue;
      }
      const std::size_t eq = line.find('=');
      if (eq == std::string_view::npos) {
        continue;
      }
      std::string_view keyRaw = trimSpacesTabs(line.substr(0, eq));
      for (char ch : keyRaw) {
        if (static_cast<unsigned char>(ch) >= 0x80) {
          out.bypass = true;
          return;
        }
      }
      std::string_view valRaw = trimSpacesTabs(line.substr(eq + 1));
      if (valRaw.size() >= 2 &&
          ((valRaw.front() == '"' && valRaw.back() == '"') ||
           (valRaw.front() == '\'' && valRaw.back() == '\''))) {
        valRaw.remove_prefix(1);
        valRaw.remove_suffix(1);
      }
      std::string keyLower = toLowerAsciiString(keyRaw);
      // Exact Win32 quirk: first key occurrence wins.
      curSection->emplace(std::move(keyLower), std::string(valRaw));
    }
  }

  mutable std::shared_mutex m_mutex;
  std::atomic<std::size_t> m_entryCount{0};
  std::atomic<std::uint64_t> m_localClearSeq{0};
  std::atomic<std::uint64_t> m_cachedGen{0};
  std::atomic<std::uint64_t> m_cachedEpoch{0};
  std::unordered_map<std::wstring, std::shared_ptr<ParsedIni>> m_files;
  std::unordered_map<std::wstring, std::wstring> m_rerouteCache;
};

// Tracks any path mutated during the session (write, create, delete, rename, SetFileAttributes)
// so CachedFileStat hits can be served lock-free while m_dirtyCount == 0, and fall back to OS
// syscalls for any path that was mutated. Paired with atomic SHM CachedFileStat::invalidate()
// and TreeMeta::statDirtyEpoch for cross-process invalidation.
class StatDirtyCache
{
public:
  static StatDirtyCache& instance()
  {
    static StatDirtyCache inst;
    return inst;
  }

  void markDirtyUtf8(std::string_view path)
  {
    if (path.empty() || m_overflowAllDirty.load(std::memory_order_acquire)) {
      return;
    }
    std::string key = normalizeKeyUtf8(path);
    if (key.empty()) {
      return;
    }
    std::unique_lock lk(m_mutex);
    if (m_overflowAllDirty.load(std::memory_order_relaxed)) {
      return;
    }
    if (m_dirty.size() >= kMaxDirtyEntries) {
      m_dirty.clear();
      m_overflowAllDirty.store(true, std::memory_order_release);
      m_dirtyCount.fetch_add(1, std::memory_order_release);
      return;
    }
    if (m_dirty.emplace(key).second) {
      std::size_t w1 = 0, w2 = 0;
      std::uint64_t m1 = 0, m2 = 0;
      if (bloomBitsFromUtf8(key, w1, m1, w2, m2)) {
        m_bloom[w1].fetch_or(m1, std::memory_order_release);
        m_bloom[w2].fetch_or(m2, std::memory_order_release);
      } else {
        m_hasUnbloomedDirty.store(true, std::memory_order_release);
      }
      m_dirtyCount.fetch_add(1, std::memory_order_release);
    }
  }

  void markDirtyW(const wchar_t* path)
  {
    if (!path || !path[0] || m_overflowAllDirty.load(std::memory_order_acquire)) {
      return;
    }
    std::string u8 = wideToUtf8FastRuntime(path, ::wcslen(path));
    markDirtyUtf8(u8);
  }

  bool isDirtyUtf8(std::string_view path) const noexcept
  {
    if (m_overflowAllDirty.load(std::memory_order_acquire)) {
      return true;
    }
    if (m_dirtyCount.load(std::memory_order_acquire) == 0 || path.empty()) {
      return false;
    }
    if (!m_hasUnbloomedDirty.load(std::memory_order_acquire)) {
      std::size_t w1 = 0, w2 = 0;
      std::uint64_t m1 = 0, m2 = 0;
      if (bloomBitsFromUtf8(path, w1, m1, w2, m2)) {
        if ((m_bloom[w1].load(std::memory_order_acquire) & m1) == 0 ||
            (m_bloom[w2].load(std::memory_order_acquire) & m2) == 0) {
          return false;
        }
      }
    }
    char stackBuf[1024];
    std::size_t n = 0;
    if (normalizeKeyUtf8Stack(path, stackBuf, sizeof(stackBuf), n)) {
      std::shared_lock lk(m_mutex);
      return m_overflowAllDirty.load(std::memory_order_relaxed) ||
             m_dirty.find(std::string_view(stackBuf, n)) != m_dirty.end();
    }
    std::string key = normalizeKeyUtf8(path);
    std::shared_lock lk(m_mutex);
    return m_overflowAllDirty.load(std::memory_order_relaxed) ||
           m_dirty.find(std::string_view(key)) != m_dirty.end();
  }

  bool isDirtyW(const wchar_t* path) const noexcept
  {
    if (m_overflowAllDirty.load(std::memory_order_acquire)) {
      return true;
    }
    if (m_dirtyCount.load(std::memory_order_acquire) == 0 || !path || !path[0]) {
      return false;
    }
    if (!m_hasUnbloomedDirty.load(std::memory_order_acquire)) {
      std::size_t w1 = 0, w2 = 0;
      std::uint64_t m1 = 0, m2 = 0;
      if (bloomBitsFromW(path, w1, m1, w2, m2)) {
        if ((m_bloom[w1].load(std::memory_order_acquire) & m1) == 0 ||
            (m_bloom[w2].load(std::memory_order_acquire) & m2) == 0) {
          return false;
        }
      }
    }
    char stackBuf[1024];
    std::size_t n = 0;
    if (normalizeKeyWStack(path, stackBuf, sizeof(stackBuf), n)) {
      std::shared_lock lk(m_mutex);
      return m_overflowAllDirty.load(std::memory_order_relaxed) ||
             m_dirty.find(std::string_view(stackBuf, n)) != m_dirty.end();
    }
    std::string u8 = wideToUtf8FastRuntime(path, ::wcslen(path));
    return isDirtyUtf8(u8);
  }

private:
  static constexpr std::size_t kBloomWords = 32;
  static constexpr std::size_t kBloomMask  = (kBloomWords * 64) - 1;

  static void hashToBloom(std::uint64_t h, std::size_t& w1, std::uint64_t& m1,
                          std::size_t& w2, std::uint64_t& m2) noexcept
  {
    const std::size_t b1 = static_cast<std::size_t>(h & kBloomMask);
    const std::size_t b2 = static_cast<std::size_t>((h >> 32) & kBloomMask);
    w1                   = b1 >> 6;
    m1                   = 1ull << (b1 & 63u);
    w2                   = b2 >> 6;
    m2                   = 1ull << (b2 & 63u);
  }

  static bool bloomBitsFromUtf8(std::string_view p, std::size_t& w1, std::uint64_t& m1,
                                std::size_t& w2, std::uint64_t& m2) noexcept
  {
    std::size_t end = p.size();
    while (end > 3 && (p[end - 1] == '\\' || p[end - 1] == '/')) {
      --end;
    }
    if (end <= 3) {
      return false;
    }
    std::size_t start = end;
    while (start > 0 && p[start - 1] != '\\' && p[start - 1] != '/') {
      --start;
    }
    if (start == 0 || start == end) {
      return false;
    }
    std::uint64_t h = 14695981039346656037ull;
    for (std::size_t i = start; i < end; ++i) {
      const unsigned char c = toLowerAsciiByte(static_cast<unsigned char>(p[i]));
      h ^= c;
      h *= 1099511628211ull;
    }
    hashToBloom(h, w1, m1, w2, m2);
    return true;
  }

  static bool bloomBitsFromW(const wchar_t* p, std::size_t& w1, std::uint64_t& m1,
                             std::size_t& w2, std::uint64_t& m2) noexcept
  {
    if (!p) {
      return false;
    }
    std::size_t end = ::wcslen(p);
    while (end > 3 && (p[end - 1] == L'\\' || p[end - 1] == L'/')) {
      --end;
    }
    if (end <= 3) {
      return false;
    }
    std::size_t start = end;
    while (start > 0 && p[start - 1] != L'\\' && p[start - 1] != L'/') {
      --start;
    }
    if (start == 0 || start == end) {
      return false;
    }
    std::uint64_t h = 14695981039346656037ull;
    for (std::size_t i = start; i < end; ++i) {
      const wchar_t wc = p[i];
      if (wc > 0x7F) {
        return false;
      }
      const unsigned char c = toLowerAsciiByte(static_cast<unsigned char>(wc));
      h ^= c;
      h *= 1099511628211ull;
    }
    hashToBloom(h, w1, m1, w2, m2);
    return true;
  }
  static bool normalizeKeyUtf8Stack(std::string_view p, char* out, std::size_t cap,
                                    std::size_t& outLen) noexcept
  {
    if (p.size() >= 4 &&
        ((p[0] == '\\' && p[1] == '?' && p[2] == '?' && p[3] == '\\') ||
         (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\'))) {
      p.remove_prefix(4);
    }
    while (p.size() > 3 && (p.back() == '\\' || p.back() == '/')) {
      p.remove_suffix(1);
    }
    if (p.empty() || p.size() >= cap) {
      return false;
    }
    std::size_t o = 0;
    for (std::size_t i = 0; i < p.size(); ++i) {
      unsigned char c = static_cast<unsigned char>(p[i]);
      if (c == '/')
        c = '\\';
      if (c == '\\' && o > 0 && out[o - 1] == '\\')
        continue;
      out[o++] = static_cast<char>(toLowerAsciiByte(c));
    }
    while (o > 3 && out[o - 1] == '\\')
      --o;
    outLen = o;
    return o > 0;
  }

  static bool normalizeKeyWStack(const wchar_t* p, char* out, std::size_t cap,
                                 std::size_t& outLen) noexcept
  {
    if (!p)
      return false;
    if ((p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\') ||
        (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\')) {
      p += 4;
    }
    std::size_t o = 0;
    for (; *p; ++p) {
      wchar_t c = *p;
      if (c > 0x7F)
        return false;
      if (c == L'/')
        c = L'\\';
      if (c == L'\\' && o > 0 && out[o - 1] == '\\')
        continue;
      if (o + 1 >= cap)
        return false;
      out[o++] = static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(c)));
    }
    while (o > 3 && out[o - 1] == '\\')
      --o;
    outLen = o;
    return o > 0;
  }

  static std::string normalizeKeyUtf8(std::string_view p)
  {
    if (p.size() >= 4 &&
        ((p[0] == '\\' && p[1] == '?' && p[2] == '?' && p[3] == '\\') ||
         (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\'))) {
      p.remove_prefix(4);
    }
    std::string out;
    out.reserve(p.size());
    for (char ch : p) {
      unsigned char c = static_cast<unsigned char>(ch);
      if (c == '/')
        c = '\\';
      if (c == '\\' && !out.empty() && out.back() == '\\')
        continue;
      out.push_back(static_cast<char>(toLowerAsciiByte(c)));
    }
    while (out.size() > 3 && out.back() == '\\')
      out.pop_back();
    return out;
  }

  static constexpr std::size_t kMaxDirtyEntries = 32768;
  mutable std::shared_mutex m_mutex;
  std::atomic<std::uint64_t> m_dirtyCount{0};
  std::atomic<bool> m_overflowAllDirty{false};
  std::atomic<bool> m_hasUnbloomedDirty{false};
  std::atomic<std::uint64_t> m_bloom[kBloomWords]{};
  TransparentStringSet m_dirty;
};

// Reverse mapping from physical source folders/files to virtual SHM paths.
// When a process mutates a non-rerouted physical path inside a mapped source folder
// (e.g. a mod folder or overwrite\), invalidates ONLY the matching SHM node's
// CachedFileStat across all processes instead of globally disabling CachedFileStat
// for the entire VFS.
class MappedSourceRootFilter
{
public:
  struct PrefixMapping
  {
    std::string srcPrefixLower;   // e.g. "d:\mods\moda\" (ends with '\')
    std::string virtPrefixUtf8;   // e.g. "d:\game\data\" (ends with '\')
  };

  struct Snapshot
  {
    std::uint64_t gen            = 0;
    std::uint64_t structureEpoch = 0;
    std::uint32_t driveMask      = 0;
    bool hasNonDriveRoot         = false;
    std::vector<PrefixMapping> prefixMappings;  // sorted by srcPrefixLower
    // Exact physicalFileLower -> virtual path(s) for renamed single-file links.
    std::unordered_map<std::string, std::vector<std::string>> exactFileMap;
  };

  static MappedSourceRootFilter& instance()
  {
    static MappedSourceRootFilter inst;
    return inst;
  }

  // Invalidates matching SHM node CachedFileStat(s) for physicalPathW.
  // Sets invalidatedAnyNode = true if at least one SHM node was invalidated.
  // Returns true if handled precisely (caller must NOT bump global physicalWriteStatEpoch).
  // Returns false only on unresolvable fallback (e.g. unexpandable 8.3 name on a mapped drive).
  bool invalidateMatchingNodes(const HookContext* ctx, const wchar_t* physicalPathW,
                               bool& invalidatedAnyNode)
  {
    invalidatedAnyNode = false;
    if (!ctx || !physicalPathW || !physicalPathW[0]) {
      return true;
    }

    // Resolve and filter device/pipe paths BEFORE building the snapshot.
    std::string lower;
    bool isDrivePath    = false;
    bool isDeviceOrPipe = false;
    const bool resolved =
        resolveNormalizedUtf8PathW(physicalPathW, lower, isDrivePath, isDeviceOrPipe);
    if (resolved && isDeviceOrPipe) {
      return true;
    }

    const std::uint64_t gen            = HookContext::generation();
    const std::uint64_t structureEpoch = ctx->redirectionTable().structureEpoch();
    const Snapshot* snap               = m_current.load(std::memory_order_acquire);
    if (!snap || snap->gen != gen || snap->structureEpoch != structureEpoch) {
      std::lock_guard<std::mutex> lk(m_buildMutex);
      snap = m_current.load(std::memory_order_relaxed);
      if (!snap || snap->gen != gen || snap->structureEpoch != structureEpoch) {
        auto built            = std::make_unique<Snapshot>();
        built->gen            = gen;
        built->structureEpoch = structureEpoch;
        built->prefixMappings.reserve(4096);
        TransparentStringSet seenPairs;
        seenPairs.reserve(8192);
        RecentCache recent;
        std::string virtBuf;
        virtBuf.reserve(512);
        collectMappings(ctx->redirectionTable().get(), virtBuf, *built, seenPairs,
                        recent);
        finalizeMappings(*built);
        if (auto log = spdlog::get("usvfs")) {
          log->info("fast runtime: mapped source filter ready ({} prefix mappings, {} "
                    "exact files, driveMask={:#x}, nonDrive={})",
                    built->prefixMappings.size(), built->exactFileMap.size(),
                    built->driveMask, built->hasNonDriveRoot ? 1 : 0);
        }
        snap = built.get();
        m_history.push_back(std::move(built));
        m_current.store(snap, std::memory_order_release);
      }
    }
    if (snap->prefixMappings.empty() && snap->exactFileMap.empty() &&
        !snap->hasNonDriveRoot) {
      return true;
    }
    if (!resolved) {
      return false;
    }
    if (!isDrivePath) {
      return !snap->hasNonDriveRoot;
    }
    const unsigned driveIdx = static_cast<unsigned>(lower[0] - 'a');
    if ((snap->driveMask & (1u << driveIdx)) == 0) {
      return true;  // off all mapped source drives -> 0 nodes affected
    }

    // If an 8.3 short name appears on a mapped drive, try to expand it via GetLongPathNameW
    // before falling back conservatively.
    if (lower.find('~') != std::string::npos) {
      WCHAR longBuf[MAX_PATH * 4];
      DWORD nLong = 0;
      {
        FunctionGroupLock hookGuard(MutExHookGroup::ALL_GROUPS);
        const wchar_t* p = physicalPathW;
        if ((p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\') ||
            (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\')) {
          p += 4;
        }
        nLong = ::GetLongPathNameW(p, longBuf, static_cast<DWORD>(std::size(longBuf)));
      }
      if (nLong > 0 && nLong < std::size(longBuf)) {
        std::string expanded;
        bool expDrive  = false;
        bool expDevice = false;
        if (resolveNormalizedUtf8PathW(longBuf, expanded, expDrive, expDevice) &&
            expDrive) {
          lower = std::move(expanded);
        }
      } else {
        return false;
      }
    }

    auto invalidateVirtNode = [&](std::string_view virtCandidate) {
      if (auto node = ctx->redirectionTable()->findNodeView(virtCandidate)) {
        node->mutableData().stat.invalidate();
        invalidatedAnyNode = true;
        return;
      }
      // Handle mixed-case non-ASCII filenames on Windows NTFS (where DirectoryTree
      // compares UTF-8 bytes >= 0x80 verbatim while NTFS is Unicode case-insensitive).
      if (!isPureAscii(virtCandidate)) {
        const std::size_t slash = virtCandidate.rfind('\\');
        if (slash != std::string_view::npos && slash >= 2 &&
            slash + 1 < virtCandidate.size()) {
          const std::string_view parentVirt = virtCandidate.substr(0, slash);
          const std::string_view leafU8     = virtCandidate.substr(slash + 1);
          if (auto parentNode = ctx->redirectionTable()->findNodeView(parentVirt)) {
            const int wLen = ::MultiByteToWideChar(
                CP_UTF8, 0, leafU8.data(), static_cast<int>(leafU8.size()), nullptr, 0);
            if (wLen > 0) {
              std::wstring leafW(static_cast<std::size_t>(wLen), L'\0');
              ::MultiByteToWideChar(CP_UTF8, 0, leafU8.data(),
                                    static_cast<int>(leafU8.size()), leafW.data(), wLen);
              for (auto it = parentNode->filesBegin(); it != parentNode->filesEnd();
                   ++it) {
                const auto& child = it->second;
                if (!child.get()) {
                  continue;
                }
                const std::string& nm = child->name();
                if (isPureAscii(nm)) {
                  continue;
                }
                const int cwLen = ::MultiByteToWideChar(
                    CP_UTF8, 0, nm.data(), static_cast<int>(nm.size()), nullptr, 0);
                if (cwLen == wLen) {
                  std::wstring childW(static_cast<std::size_t>(cwLen), L'\0');
                  ::MultiByteToWideChar(CP_UTF8, 0, nm.data(),
                                        static_cast<int>(nm.size()), childW.data(),
                                        cwLen);
                  if (::CompareStringOrdinal(leafW.c_str(), wLen, childW.c_str(), cwLen,
                                             TRUE) == CSTR_EQUAL) {
                    child->mutableData().stat.invalidate();
                    invalidatedAnyNode = true;
                  }
                }
              }
            }
          }
        }
      }
    };

    // 1. Check exact single-file mappings (handles renamed file links like Skyrim.ini).
    if (!snap->exactFileMap.empty()) {
      auto eit = snap->exactFileMap.find(lower);
      if (eit != snap->exactFileMap.end()) {
        for (const auto& vPath : eit->second) {
          invalidateVirtNode(vPath);
        }
      }
    }

    // 2. Check directory prefix mappings: find every mapping whose srcPrefixLower is a
    // prefix of lower (or equal to lower + '\') and invalidate only the corresponding
    // virtual node in SHM.
    if (!snap->prefixMappings.empty()) {
      std::string lowerWithSlash = lower;
      if (lowerWithSlash.back() != '\\') {
        lowerWithSlash.push_back('\\');
      }
      auto it = std::upper_bound(
          snap->prefixMappings.begin(), snap->prefixMappings.end(), lowerWithSlash,
          [](const std::string& val, const PrefixMapping& m) {
            return val < m.srcPrefixLower;
          });
      while (it != snap->prefixMappings.begin()) {
        --it;
        const std::string& sp = it->srcPrefixLower;
        if (lowerWithSlash.size() >= sp.size() &&
            std::memcmp(lowerWithSlash.data(), sp.data(), sp.size()) == 0) {
          std::string virtCandidate = it->virtPrefixUtf8;
          if (lower.size() > sp.size()) {
            virtCandidate.append(lower.data() + sp.size(), lower.size() - sp.size());
          }
          while (virtCandidate.size() > 3 && virtCandidate.back() == '\\') {
            virtCandidate.pop_back();
          }
          invalidateVirtNode(virtCandidate);
        } else {
          if (sp.size() < 3 || lowerWithSlash.size() < 3 || sp[0] != lowerWithSlash[0]) {
            break;
          }
          const std::size_t slash1 = lowerWithSlash.find('\\', 3);
          if (slash1 != std::string::npos && sp.size() > slash1 &&
              std::memcmp(sp.data(), lowerWithSlash.data(), slash1) != 0) {
            break;
          }
        }
      }
    }
    return true;
  }

private:
  struct RecentPair
  {
    std::string rawSrcPref;   // exact-case raw prefix ending with '\'
    std::string rawVirtPref;  // exact-case virtual prefix ending with '\'
  };

  struct RecentCache
  {
    static constexpr std::size_t kSlots = 4;
    RecentPair slots[kSlots];
    std::size_t count = 0;
    std::size_t next  = 0;

    bool matches(std::string_view virtPath, std::string_view srcRaw) const noexcept
    {
      std::size_t sLen = srcRaw.size();
      while (sLen > 3 && srcRaw[sLen - 1] == '\\') {
        --sLen;
      }
      std::size_t vLen = virtPath.size();
      while (vLen > 3 && virtPath[vLen - 1] == '\\') {
        --vLen;
      }
      for (std::size_t i = 0; i < count; ++i) {
        const auto& r       = slots[i];
        const std::size_t sp = r.rawSrcPref.size();
        const std::size_t vp = r.rawVirtPref.size();
        if (sLen > sp && vLen > vp && (sLen - sp) == (vLen - vp) &&
            std::memcmp(srcRaw.data(), r.rawSrcPref.data(), sp) == 0 &&
            std::memcmp(virtPath.data(), r.rawVirtPref.data(), vp) == 0 &&
            std::memcmp(srcRaw.data() + sp, virtPath.data() + vp, sLen - sp) == 0) {
          return true;
        }
      }
      return false;
    }

    void record(std::string_view rawSrcPref, std::string_view rawVirtPref)
    {
      RecentPair& dst = slots[next];
      dst.rawSrcPref.assign(rawSrcPref.data(), rawSrcPref.size());
      dst.rawVirtPref.assign(rawVirtPref.data(), rawVirtPref.size());
      next = (next + 1) % kSlots;
      if (count < kSlots) {
        ++count;
      }
    }
  };

  static bool eqAsciiCI(std::string_view a, std::string_view b) noexcept
  {
    if (a.size() != b.size()) {
      return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
      if (toLowerAsciiByte(static_cast<unsigned char>(a[i])) !=
          toLowerAsciiByte(static_cast<unsigned char>(b[i]))) {
        return false;
      }
    }
    return true;
  }

  static void recordNodeMapping(std::string_view virtPath, std::string_view srcRaw,
                                Snapshot& out, TransparentStringSet& seenPairs,
                                RecentCache& recent)
  {
    if (recent.matches(virtPath, srcRaw)) {
      return;
    }
    const std::string_view origSrcRaw = srcRaw;
    bool cleanRaw                     = true;
    if (srcRaw.size() >= 4 &&
        ((srcRaw[0] == '\\' && srcRaw[1] == '?' && srcRaw[2] == '?' &&
          srcRaw[3] == '\\') ||
         (srcRaw[0] == '\\' && srcRaw[1] == '\\' && srcRaw[2] == '?' &&
          srcRaw[3] == '\\'))) {
      srcRaw.remove_prefix(4);
      cleanRaw = false;
    }
    if (srcRaw.size() < 3 || virtPath.size() < 3) {
      return;
    }

    char srcStack[1024];
    std::string srcHeap;
    std::string_view sView;
    if (srcRaw.size() + 2 < sizeof(srcStack)) {
      std::size_t sLen = 0;
      for (char ch : srcRaw) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c == '/') {
          c        = '\\';
          cleanRaw = false;
        }
        if (c == '\\' && sLen > 0 && srcStack[sLen - 1] == '\\') {
          cleanRaw = false;
          continue;
        }
        srcStack[sLen++] = static_cast<char>(toLowerAsciiByte(c));
      }
      while (sLen > 3 && srcStack[sLen - 1] == '\\') {
        --sLen;
      }
      sView = std::string_view(srcStack, sLen);
    } else {
      srcHeap.reserve(srcRaw.size());
      for (char ch : srcRaw) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c == '/') {
          c        = '\\';
          cleanRaw = false;
        }
        if (c == '\\' && !srcHeap.empty() && srcHeap.back() == '\\') {
          cleanRaw = false;
          continue;
        }
        srcHeap.push_back(static_cast<char>(toLowerAsciiByte(c)));
      }
      while (srcHeap.size() > 3 && srcHeap.back() == '\\') {
        srcHeap.pop_back();
      }
      sView = srcHeap;
    }

    if (sView.size() < 3 || sView[1] != ':') {
      if (sView.size() >= 2 && sView[0] == '\\' && sView[1] == '\\') {
        out.hasNonDriveRoot = true;
      }
      return;
    }
    const unsigned char d = static_cast<unsigned char>(sView[0]);
    if (d >= 'a' && d <= 'z') {
      out.driveMask |= (1u << static_cast<unsigned>(d - 'a'));
    } else {
      out.hasNonDriveRoot = true;
      return;
    }

    std::string_view vView = virtPath;
    while (vView.size() > 3 && vView.back() == '\\') {
      vView.remove_suffix(1);
    }

    // Strip matching trailing path components to collapse per-file mod entries into
    // one (srcModRoot\ -> virtDataRoot\) mapping per mod.
    std::size_t sEnd = sView.size();
    std::size_t vEnd = vView.size();
    bool strippedAny = false;
    for (;;) {
      const std::size_t sSlash = sView.rfind('\\', sEnd - 1);
      const std::size_t vSlash = vView.rfind('\\', vEnd - 1);
      if (sSlash == std::string_view::npos || vSlash == std::string_view::npos ||
          sSlash < 2 || vSlash < 2) {
        break;
      }
      const std::string_view sComp = sView.substr(sSlash + 1, sEnd - (sSlash + 1));
      const std::string_view vComp = vView.substr(vSlash + 1, vEnd - (vSlash + 1));
      if (!eqAsciiCI(sComp, vComp)) {
        break;
      }
      sEnd        = sSlash;
      vEnd        = vSlash;
      strippedAny = true;
    }

    if (!strippedAny) {
      auto& vec = out.exactFileMap[std::string(sView)];
      std::string vStr(vView);
      if (std::find(vec.begin(), vec.end(), vStr) == vec.end()) {
        vec.push_back(std::move(vStr));
      }
      return;
    }

    if (cleanRaw && sEnd + 1 <= origSrcRaw.size() && vEnd + 1 <= virtPath.size() &&
        origSrcRaw[sEnd] == '\\' && virtPath[vEnd] == '\\') {
      recent.record(origSrcRaw.substr(0, sEnd + 1), virtPath.substr(0, vEnd + 1));
    }

    // Build pairKey on stack and probe transparent seenPairs BEFORE any heap allocation!
    const std::size_t needPair = sEnd + 1 + 1 + vEnd + 1;
    char pairStack[2048];
    if (needPair <= sizeof(pairStack)) {
      std::memcpy(pairStack, sView.data(), sEnd);
      pairStack[sEnd]     = '\\';
      pairStack[sEnd + 1] = '|';
      for (std::size_t i = 0; i < vEnd; ++i) {
        pairStack[sEnd + 2 + i] =
            static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(vView[i])));
      }
      pairStack[sEnd + 2 + vEnd] = '\\';
      const std::string_view pairView(pairStack, needPair);
      if (seenPairs.find(pairView) != seenPairs.end()) {
        return;  // already recorded -> ZERO heap allocations!
      }
      seenPairs.emplace(pairView);
      out.prefixMappings.push_back(
          {std::string(pairStack, sEnd + 1), std::string(pairStack + sEnd + 2, vEnd + 1)});
      return;
    }

    std::string srcPref(sView.substr(0, sEnd));
    srcPref.push_back('\\');
    std::string virtPref;
    virtPref.reserve(vEnd + 1);
    for (std::size_t i = 0; i < vEnd; ++i) {
      virtPref.push_back(
          static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(vView[i]))));
    }
    virtPref.push_back('\\');

    std::string pairKey;
    pairKey.reserve(srcPref.size() + 1 + virtPref.size());
    pairKey.append(srcPref);
    pairKey.push_back('|');
    pairKey.append(virtPref);
    if (seenPairs.insert(std::move(pairKey)).second) {
      out.prefixMappings.push_back({std::move(srcPref), std::move(virtPref)});
    }
  }

  static void collectMappings(const RedirectionTree::NodeT* node, std::string& virtBuf,
                              Snapshot& out, TransparentStringSet& seenPairs,
                              RecentCache& recent)
  {
    if (!node) {
      return;
    }
    const auto& lt = node->data().linkTarget;
    if (!lt.empty() && !virtBuf.empty()) {
      recordNodeMapping(virtBuf, std::string_view(lt.c_str(), lt.size()), out, seenPairs,
                        recent);
    }
    for (auto it = node->filesBegin(); it != node->filesEnd(); ++it) {
      const RedirectionTree::NodeT* child = it->second.get().get();
      if (!child) {
        continue;
      }
      const std::size_t prevLen = virtBuf.size();
      if (!virtBuf.empty()) {
        virtBuf.push_back('\\');
      }
      virtBuf.append(child->name());
      collectMappings(child, virtBuf, out, seenPairs, recent);
      virtBuf.resize(prevLen);
    }
  }

  static void finalizeMappings(Snapshot& out)
  {
    if (out.prefixMappings.empty()) {
      return;
    }
    std::sort(out.prefixMappings.begin(), out.prefixMappings.end(),
              [](const PrefixMapping& a, const PrefixMapping& b) {
                if (a.srcPrefixLower != b.srcPrefixLower) {
                  return a.srcPrefixLower < b.srcPrefixLower;
                }
                return a.virtPrefixUtf8 < b.virtPrefixUtf8;
              });
  }

  std::atomic<const Snapshot*> m_current{nullptr};
  mutable std::mutex m_buildMutex;
  std::vector<std::unique_ptr<Snapshot>> m_history;
};

inline bool isUnlikelyIniExtAscii(std::string_view p) noexcept
{
  const std::size_t dot = p.rfind('.');
  if (dot == std::string_view::npos) {
    return false;
  }
  const std::size_t slash = p.find_last_of("\\/");
  if (slash != std::string_view::npos && dot < slash) {
    return false;
  }
  const std::string_view ext = p.substr(dot + 1);
  if (ext.empty() || ext.size() > 8) {
    return false;
  }
  char low[8];
  for (std::size_t i = 0; i < ext.size(); ++i) {
    low[i] = static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(ext[i])));
  }
  const std::string_view e(low, ext.size());
  return e == "log" || e == "ess" || e == "skse" || e == "bin" || e == "cache" ||
         e == "tmp" || e == "dmp" || e == "db" || e == "sqlite" || e == "hkx" ||
         e == "nif" || e == "dds" || e == "bsa" || e == "esp" || e == "esm" ||
         e == "esl" || e == "dll" || e == "exe" || e == "pdb" || e == "toc" ||
         e == "nvph" || e == "lock" || e == "pid";
}

inline bool isUnlikelyIniPath(std::string_view u8, const wchar_t* w) noexcept
{
  if (!u8.empty()) {
    return isUnlikelyIniExtAscii(u8);
  }
  if (!w || !w[0]) {
    return false;
  }
  const std::size_t len = ::wcslen(w);
  std::size_t dot       = len;
  for (std::size_t i = len; i > 0; --i) {
    const wchar_t c = w[i - 1];
    if (c == L'\\' || c == L'/') {
      break;
    }
    if (c == L'.') {
      dot = i - 1;
      break;
    }
  }
  if (dot >= len || len - dot - 1 > 8) {
    return false;
  }
  char fake[10];
  fake[0]                  = '.';
  const std::size_t extLen = len - dot - 1;
  for (std::size_t i = 0; i < extLen; ++i) {
    const wchar_t c = w[dot + 1 + i];
    if (c > 0x7F) {
      return false;
    }
    fake[1 + i] = static_cast<char>(toLowerAsciiByte(static_cast<unsigned char>(c)));
  }
  return isUnlikelyIniExtAscii(std::string_view(fake, extLen + 1));
}

// Cross-process + process-local cache invalidation helper for any mutating file/dir operation.
inline void notifyPathMutated(const HookContext* ctx,
                              std::string_view virtualPathUtf8,
                              const wchar_t* physicalPathW, bool wasRerouted,
                              bool invalidateIni = true, bool forceIniEpoch = false,
                              bool mayChangeExistence = true)
{
  bool invalidatedVfsNode = wasRerouted;
  if (!virtualPathUtf8.empty()) {
    StatDirtyCache::instance().markDirtyUtf8(virtualPathUtf8);
    if (ctx) {
      if (auto node = ctx->redirectionTable()->findNodeView(virtualPathUtf8)) {
        node->mutableData().stat.invalidate();
        invalidatedVfsNode = true;
      }
    }
  }
  bool evictedLocalIni = false;
  if (physicalPathW && physicalPathW[0] && invalidateIni) {
    evictedLocalIni = FastIniCache::instance().invalidatePath(physicalPathW);
  }
  if (ctx) {
    if (invalidateIni &&
        (forceIniEpoch || evictedLocalIni ||
         !isUnlikelyIniPath(virtualPathUtf8, physicalPathW))) {
      const std::uint64_t prevIniEpoch = ctx->redirectionTable().iniEpoch();
      ctx->redirectionTable().bumpIniEpoch();
      // A file that was created, moved or deleted may resolve to another physical path
      // now, which invalidatePath cannot tell from the new one: drop the whole cache then.
      if (!mayChangeExistence) {
        FastIniCache::instance().advanceEpochIfMatching(prevIniEpoch, prevIniEpoch + 1);
      }
    }
    if (!wasRerouted) {
      if (mayChangeExistence) {
        PhysicalRootCache::instance().handlePhysicalWrite(ctx, virtualPathUtf8,
                                                          physicalPathW);
      }
      if (physicalPathW && physicalPathW[0]) {
        bool matchedMappedNode = false;
        if (!MappedSourceRootFilter::instance().invalidateMatchingNodes(
                ctx, physicalPathW, matchedMappedNode)) {
          invalidatedVfsNode = true;
          const bool wasZero = (ctx->redirectionTable().physicalWriteStatEpoch() == 0);
          ctx->redirectionTable().bumpPhysicalWriteStatEpoch();
          if (wasZero) {
            if (auto log = spdlog::get("usvfs")) {
              log->warn("fast runtime: physicalWriteStatEpoch bumped on fallback path '{}'",
                        wideToUtf8FastRuntime(physicalPathW, ::wcslen(physicalPathW)));
            }
          }
        } else if (matchedMappedNode) {
          invalidatedVfsNode = true;
        }
      }
    }
    if (invalidatedVfsNode) {
      if (physicalPathW && physicalPathW[0]) {
        StatDirtyCache::instance().markDirtyW(physicalPathW);
      }
      ctx->redirectionTable().bumpStatDirtyEpoch();
    }
  } else {
    if (physicalPathW && physicalPathW[0]) {
      StatDirtyCache::instance().markDirtyW(physicalPathW);
      if (!wasRerouted && mayChangeExistence) {
        PhysicalRootCache::instance().invalidateIfUnder(physicalPathW);
      }
    }
  }
}

inline void fillFileBasicInfo(const CachedFileStat& st,
                              FILE_BASIC_INFORMATION& out) noexcept
{
  out.CreationTime.QuadPart   = static_cast<LONGLONG>(st.creationTime);
  out.LastAccessTime.QuadPart = static_cast<LONGLONG>(st.lastAccessTime);
  out.LastWriteTime.QuadPart  = static_cast<LONGLONG>(st.lastWriteTime);
  out.ChangeTime.QuadPart     = static_cast<LONGLONG>(st.lastWriteTime);
  out.FileAttributes          = st.attributes;
}

inline void fillFileNetworkOpenInfo(const CachedFileStat& st,
                                    FILE_NETWORK_OPEN_INFORMATION& out) noexcept
{
  out.CreationTime.QuadPart   = static_cast<LONGLONG>(st.creationTime);
  out.LastAccessTime.QuadPart = static_cast<LONGLONG>(st.lastAccessTime);
  out.LastWriteTime.QuadPart  = static_cast<LONGLONG>(st.lastWriteTime);
  out.ChangeTime.QuadPart     = static_cast<LONGLONG>(st.lastWriteTime);
  const bool isDir            = (st.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  out.EndOfFile.QuadPart      = isDir ? 0 : static_cast<LONGLONG>(st.endOfFile);
  out.AllocationSize.QuadPart =
      isDir ? 0 : static_cast<LONGLONG>((st.endOfFile + 4095ull) & ~4095ull);
  out.FileAttributes = st.attributes;
}

inline void fillWin32FileAttrData(const CachedFileStat& st,
                                  WIN32_FILE_ATTRIBUTE_DATA& out) noexcept
{
  out.dwFileAttributes              = st.attributes;
  out.ftCreationTime.dwLowDateTime  = static_cast<DWORD>(st.creationTime & 0xFFFFFFFFull);
  out.ftCreationTime.dwHighDateTime = static_cast<DWORD>(st.creationTime >> 32);
  out.ftLastAccessTime.dwLowDateTime =
      static_cast<DWORD>(st.lastAccessTime & 0xFFFFFFFFull);
  out.ftLastAccessTime.dwHighDateTime = static_cast<DWORD>(st.lastAccessTime >> 32);
  out.ftLastWriteTime.dwLowDateTime =
      static_cast<DWORD>(st.lastWriteTime & 0xFFFFFFFFull);
  out.ftLastWriteTime.dwHighDateTime = static_cast<DWORD>(st.lastWriteTime >> 32);
  const bool isDir                   = (st.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  out.nFileSizeHigh = isDir ? 0 : static_cast<DWORD>(st.endOfFile >> 32);
  out.nFileSizeLow  = isDir ? 0 : static_cast<DWORD>(st.endOfFile & 0xFFFFFFFFull);
}

}  // namespace usvfs
