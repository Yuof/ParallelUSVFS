/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.
Modified by FastUSVFS contributors (2026): cross-process SHM RW locking in read/write access.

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
#include "hookcontext.h"
#include "exceptionex.h"
#include "hookcallcontext.h"
#include "loghelpers.h"
#include "usvfs.h"
#include <shared_memory.h>
#include <sharedparameters.h>
#include <usvfsparameters.h>
#include <winapi.h>

namespace bi = boost::interprocess;
using usvfs::shared::SharedMemoryT;
using usvfs::shared::VoidAllocatorT;

using namespace usvfs;
namespace ush = usvfs::shared;

HookContext* HookContext::s_Instance = nullptr;
std::atomic<std::uint64_t> HookContext::s_Generation{0};

namespace
{
// Per-thread HookContext lock state packed into a Win32 TLS slot (safe on all threads
// without implicit C++ thread_local loader-lock initialization).
// Layout (fits in 32-bit uintptr_t for both x86 and x64):
//   bits  0..14: readDepth  (0..32767)
//   bits 15..29: writeDepth (0..32767)
//   bit  30    : heldShmRead (1 if this thread acquired m_Tree.lockShared())
constexpr std::uintptr_t kReadMask     = 0x7FFFu;
constexpr unsigned kWriteShift         = 15u;
constexpr std::uintptr_t kWriteMask    = 0x7FFFu;
constexpr std::uintptr_t kHeldShmRead  = static_cast<std::uintptr_t>(1u) << 30;

const DWORD g_hookCtxLockTls = ::TlsAlloc();

inline std::uintptr_t getLockState() noexcept
{
  if (g_hookCtxLockTls == TLS_OUT_OF_INDEXES) {
    return 0;
  }
  const DWORD err = ::GetLastError();
  const auto val =
      reinterpret_cast<std::uintptr_t>(::TlsGetValue(g_hookCtxLockTls));
  ::SetLastError(err);
  return val;
}

inline void setLockState(std::uintptr_t state) noexcept
{
  if (g_hookCtxLockTls == TLS_OUT_OF_INDEXES) {
    return;
  }
  const DWORD err = ::GetLastError();
  ::TlsSetValue(g_hookCtxLockTls, reinterpret_cast<LPVOID>(state));
  ::SetLastError(err);
}

inline std::uintptr_t packLockState(std::uint32_t readDepth, std::uint32_t writeDepth,
                                    bool heldShmRead) noexcept
{
  return (static_cast<std::uintptr_t>(readDepth) & kReadMask) |
         ((static_cast<std::uintptr_t>(writeDepth) & kWriteMask) << kWriteShift) |
         (heldShmRead ? kHeldShmRead : 0);
}
}  // namespace

void printBuffer(const char* buffer, size_t size)
{
  static const int bufferSize = 16 * 3;
  char temp[bufferSize + 1];
  temp[bufferSize] = '\0';

  for (size_t i = 0; i < size; ++i) {
    size_t offset = i % 16;
    _snprintf(&temp[offset * 3], 3, "%02x ", (unsigned char)buffer[i]);
    if (offset == 15) {
      spdlog::get("hooks")->info("{0:x} - {1}", i - offset, temp);
    }
  }

  spdlog::get("hooks")->info(temp);
}

HookContext::HookContext(const usvfsParameters& params, HMODULE module)
    : m_ConfigurationSHM(bi::open_or_create, params.instanceName, 64 * 1024),
      m_Parameters(retrieveParameters(params)),
      m_Tree(m_Parameters->currentSHMName(),
             4 * 1024 * 1024)  // 4 MiB empirically covers most small setups without
                               // need to resize
      ,
      m_InverseTree(
          m_Parameters->currentInverseSHMName(),
          128 * 1024)  // 128 KiB should cover reverse tree for even larger setups
      ,
      m_DLLModule(module)
{
  if (s_Instance != nullptr) {
    throw std::runtime_error("singleton duplicate instantiation (HookContext)");
  }

  const auto userCount = m_Parameters->userConnected();

  spdlog::get("usvfs")->debug("context current shm: {0} (now {1} connections)",
                              m_Parameters->currentSHMName(), userCount);

  s_Instance = this;
  ++s_Generation;

  if (m_Tree.get() == nullptr) {
    USVFS_THROW_EXCEPTION(usage_error()
                          << ex_msg("shm not found") << ex_msg(params.instanceName));
  }
}

void HookContext::remove(const char* instanceName)
{
  bi::shared_memory_object::remove(instanceName);
}

HookContext::~HookContext()
{
  spdlog::get("usvfs")->info("releasing hook context");

  s_Instance           = nullptr;
  const auto userCount = m_Parameters->userDisconnected();

  if (userCount == 0) {
    spdlog::get("usvfs")->info("removing tree {}", m_Parameters->instanceName());
    bi::shared_memory_object::remove(m_Parameters->instanceName().c_str());
  } else {
    spdlog::get("usvfs")->info("{} users left", userCount);
  }
}

SharedParameters* HookContext::retrieveParameters(const usvfsParameters& params)
{
  std::pair<SharedParameters*, SharedMemoryT::size_type> res =
      m_ConfigurationSHM.find<SharedParameters>("parameters");

  if (res.first == nullptr) {
    // not configured yet
    spdlog::get("usvfs")->info("create config in {}", ::GetCurrentProcessId());

    res.first = m_ConfigurationSHM.construct<SharedParameters>("parameters")(
        params, VoidAllocatorT(m_ConfigurationSHM.get_segment_manager()));

    if (res.first == nullptr) {
      USVFS_THROW_EXCEPTION(bi::bad_alloc());
    }
  } else {
    spdlog::get("usvfs")->info("access existing config in {}", ::GetCurrentProcessId());
  }

  spdlog::get("usvfs")->info("{} processes", res.first->registeredProcessCount());

  return res.first;
}

HookContext::ConstPtr HookContext::readAccess(const char*)
{
  BOOST_ASSERT(s_Instance != nullptr);

  const std::uintptr_t st    = getLockState();
  const std::uint32_t rDepth = static_cast<std::uint32_t>(st & kReadMask);
  const std::uint32_t wDepth =
      static_cast<std::uint32_t>((st >> kWriteShift) & kWriteMask);
  const bool heldShmRead = (st & kHeldShmRead) != 0;

  if (wDepth > 0 || rDepth > 0) {
    setLockState(packLockState(rDepth + 1, wDepth, heldShmRead));
    return ConstPtr(s_Instance, unlockShared);
  }

  // Outer read acquisition: take shared SRWLOCK + cross-process SHM shared lock.
  // If another process marked either tree outdated, temporarily take exclusive SRWLOCK
  // to run ensureCurrent() safely without racing with other readers.
  bool gotShmRead = false;
  for (;;) {
    ::AcquireSRWLockShared(&s_Instance->m_Lock);
    gotShmRead = s_Instance->m_Tree.lockShared(100);
    if (!s_Instance->m_Tree.isOutdated() && !s_Instance->m_InverseTree.isOutdated()) {
      break;
    }
    if (gotShmRead) {
      s_Instance->m_Tree.unlockShared();
      gotShmRead = false;
    }
    ::ReleaseSRWLockShared(&s_Instance->m_Lock);

    ::AcquireSRWLockExclusive(&s_Instance->m_Lock);
    s_Instance->m_Tree.ensureCurrent();
    s_Instance->m_InverseTree.ensureCurrent();
    ::ReleaseSRWLockExclusive(&s_Instance->m_Lock);
  }

  setLockState(packLockState(1, 0, gotShmRead));
  return ConstPtr(s_Instance, unlockShared);
}

HookContext::Ptr HookContext::writeAccess(const char*)
{
  BOOST_ASSERT(s_Instance != nullptr);

  const std::uintptr_t st    = getLockState();
  const std::uint32_t rDepth = static_cast<std::uint32_t>(st & kReadMask);
  const std::uint32_t wDepth =
      static_cast<std::uint32_t>((st >> kWriteShift) & kWriteMask);
  const bool heldShmRead = (st & kHeldShmRead) != 0;

  if (wDepth > 0) {
    setLockState(packLockState(rDepth, wDepth + 1, heldShmRead));
    return Ptr(s_Instance, unlock);
  }

  if (rDepth > 0) {
    // Re-entrant upgrade from read -> write on the same thread: release shared first.
    if (heldShmRead) {
      s_Instance->m_Tree.unlockShared();
    }
    ::ReleaseSRWLockShared(&s_Instance->m_Lock);
  }

  ::AcquireSRWLockExclusive(&s_Instance->m_Lock);
  s_Instance->m_Tree.enterWrite(100);
  s_Instance->m_Tree.ensureCurrent();
  s_Instance->m_InverseTree.ensureCurrent();
  setLockState(packLockState(rDepth, 1, false));
  return Ptr(s_Instance, unlock);
}

std::uint64_t HookContext::generation()
{
  return s_Generation.load();
}

void HookContext::setDebugParameters(LogLevel level, CrashDumpsType dumpType,
                                     const std::string& dumpPath,
                                     std::chrono::milliseconds delayProcess)
{
  m_Parameters->setDebugParameters(level, dumpType, dumpPath, delayProcess);
}

void HookContext::updateParameters() const
{
  m_Parameters->setSHMNames(m_Tree.shmName(), m_InverseTree.shmName());
}

usvfsParameters HookContext::callParameters() const
{
  updateParameters();
  return m_Parameters->makeLocal();
}

std::wstring HookContext::dllPath() const
{
  std::wstring path = winapi::wide::getModuleFileName(m_DLLModule);
  return boost::filesystem::path(path).parent_path().make_preferred().wstring();
}

void HookContext::registerProcess(DWORD pid)
{
  m_Parameters->registerProcess(pid);
}

void HookContext::unregisterCurrentProcess()
{
  m_Parameters->unregisterProcess(::GetCurrentProcessId());
}

std::vector<DWORD> HookContext::registeredProcesses() const
{
  return m_Parameters->registeredProcesses();
}

void HookContext::blacklistExecutable(const std::wstring& wexe)
{
  const auto exe = shared::string_cast<std::string>(wexe, shared::CodePage::UTF8);

  spdlog::get("usvfs")->debug("blacklisting '{}'", exe);
  m_Parameters->blacklistExecutable(exe);
}

void HookContext::clearExecutableBlacklist()
{
  spdlog::get("usvfs")->debug("clearing blacklist");
  m_Parameters->clearExecutableBlacklist();
}

BOOL HookContext::executableBlacklisted(LPCWSTR wapp, LPCWSTR wcmd) const
{
  std::string app;
  if (wapp) {
    app = ush::string_cast<std::string>(wapp, ush::CodePage::UTF8);
  }

  std::string cmd;
  if (wcmd) {
    cmd = ush::string_cast<std::string>(wcmd, ush::CodePage::UTF8);
  }

  return m_Parameters->executableBlacklisted(app, cmd);
}

void usvfs::HookContext::addSkipFileSuffix(const std::wstring& fileSuffix)
{
  const auto fsuffix =
      shared::string_cast<std::string>(fileSuffix, shared::CodePage::UTF8);

  if (fsuffix.empty()) {
    return;
  }

  spdlog::get("usvfs")->debug("added skip file suffix '{}'", fsuffix);
  m_Parameters->addSkipFileSuffix(fsuffix);
}

void usvfs::HookContext::clearSkipFileSuffixes()
{
  spdlog::get("usvfs")->debug("clearing skip file suffixes");
  m_Parameters->clearSkipFileSuffixes();
}

std::vector<std::string> usvfs::HookContext::skipFileSuffixes() const
{
  return m_Parameters->skipFileSuffixes();
}

void usvfs::HookContext::addSkipDirectory(const std::wstring& directory)
{
  const auto dir = shared::string_cast<std::string>(directory, shared::CodePage::UTF8);

  if (dir.empty()) {
    return;
  }

  spdlog::get("usvfs")->debug("added skip directory '{}'", dir);
  m_Parameters->addSkipDirectory(dir);
}

void usvfs::HookContext::clearSkipDirectories()
{
  spdlog::get("usvfs")->debug("clearing skip directories");
  m_Parameters->clearSkipDirectories();
}

std::vector<std::string> usvfs::HookContext::skipDirectories() const
{
  return m_Parameters->skipDirectories();
}

void HookContext::forceLoadLibrary(const std::wstring& wprocess,
                                   const std::wstring& wpath)
{
  const auto process =
      shared::string_cast<std::string>(wprocess, shared::CodePage::UTF8);

  const auto path = shared::string_cast<std::string>(wpath, shared::CodePage::UTF8);

  spdlog::get("usvfs")->debug("adding forced library '{}' for process '{}'", path,
                              process);

  m_Parameters->addForcedLibrary(process, path);
}

void HookContext::clearLibraryForceLoads()
{
  spdlog::get("usvfs")->debug("clearing forced libraries");
  m_Parameters->clearForcedLibraries();
}

std::vector<std::wstring>
HookContext::librariesToForceLoad(const std::wstring& processName)
{
  const auto v = m_Parameters->forcedLibraries(
      shared::string_cast<std::string>(processName, shared::CodePage::UTF8));

  std::vector<std::wstring> wv;
  for (const auto& s : v) {
    wv.push_back(shared::string_cast<std::wstring>(s, shared::CodePage::UTF8));
  }

  return wv;
}

void HookContext::registerDelayed(std::future<int> delayed)
{
  m_Futures.push_back(std::move(delayed));
}

std::vector<std::future<int>>& HookContext::delayed()
{
  return m_Futures;
}

void HookContext::unlock(HookContext* instance)
{
  const std::uintptr_t st    = getLockState();
  const std::uint32_t rDepth = static_cast<std::uint32_t>(st & kReadMask);
  const std::uint32_t wDepth =
      static_cast<std::uint32_t>((st >> kWriteShift) & kWriteMask);

  if (wDepth > 1) {
    setLockState(packLockState(rDepth, wDepth - 1, false));
    return;
  }

  instance->m_Tree.leaveWrite(100);
  ::ReleaseSRWLockExclusive(&instance->m_Lock);

  if (rDepth > 0) {
    // Restore shared lock for outer readAccess scopes on this thread.
    bool gotShmRead = false;
    for (;;) {
      ::AcquireSRWLockShared(&instance->m_Lock);
      gotShmRead = instance->m_Tree.lockShared(100);
      if (!instance->m_Tree.isOutdated() && !instance->m_InverseTree.isOutdated()) {
        break;
      }
      if (gotShmRead) {
        instance->m_Tree.unlockShared();
        gotShmRead = false;
      }
      ::ReleaseSRWLockShared(&instance->m_Lock);

      ::AcquireSRWLockExclusive(&instance->m_Lock);
      instance->m_Tree.ensureCurrent();
      instance->m_InverseTree.ensureCurrent();
      ::ReleaseSRWLockExclusive(&instance->m_Lock);
    }
    setLockState(packLockState(rDepth, 0, gotShmRead));
  } else {
    setLockState(0);
  }
}

void HookContext::unlockShared(const HookContext* instance)
{
  const std::uintptr_t st    = getLockState();
  const std::uint32_t rDepth = static_cast<std::uint32_t>(st & kReadMask);
  const std::uint32_t wDepth =
      static_cast<std::uint32_t>((st >> kWriteShift) & kWriteMask);
  const bool heldShmRead = (st & kHeldShmRead) != 0;

  const std::uint32_t nextR = (rDepth > 0) ? (rDepth - 1) : 0;
  if (wDepth > 0 || nextR > 0) {
    setLockState(packLockState(nextR, wDepth, heldShmRead));
    return;
  }

  setLockState(0);
  if (heldShmRead) {
    instance->m_Tree.unlockShared();
  }
  ::ReleaseSRWLockShared(&instance->m_Lock);
}

// deprecated
//
extern "C" DLLEXPORT HookContext* __cdecl
CreateHookContext(const USVFSParameters& oldParams, HMODULE module)
{
  const usvfsParameters p(oldParams);
  return usvfsCreateHookContext(p, module);
}

extern "C" DLLEXPORT usvfs::HookContext* WINAPI
usvfsCreateHookContext(const usvfsParameters& params, HMODULE module)
{
  return new HookContext(params, module);
}
