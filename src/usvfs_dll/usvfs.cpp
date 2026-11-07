/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.
Modified by FastUSVFS contributors (2026): deferred parallel bulk linking, sharded
merge/sort, 3-slab SHM emission, and safe clear/teardown.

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
#include "usvfs.h"
#include "bulk_scan.h"
#include "hookcallcontext.h"
#include "hookmanager.h"
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
#include "mo2_252_accel.h"
#endif
#include "loghelpers.h"
#include "redirectiontree.h"
#include "usvfs_version.h"
#include "usvfsparametersprivate.h"
#include <inject.h>
#include <shmlogger.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <stringcast.h>
#include <ttrampolinepool.h>
#include <winapi.h>

// note that there's a mix of boost and std filesystem stuff in this file and
// that they're not completely compatible
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace bfs = boost::filesystem;
namespace ush = usvfs::shared;
namespace bip = boost::interprocess;
namespace ba  = boost::algorithm;

using usvfs::log::ConvertLogLevel;

usvfs::HookManager* manager    = nullptr;
usvfs::HookContext* context    = nullptr;
HMODULE dllModule              = nullptr;
PVOID exceptionHandler         = nullptr;
CrashDumpsType usvfs_dump_type = CrashDumpsType::None;
std::wstring usvfs_dump_path;

// this is called for every single file, so it's a bit long winded, but it's
// as fast as it gets, probably
//
template <std::size_t LongestExtension, std::size_t ExtensionsCount>
bool extensionMatchesCI(
    std::string_view name,
    const std::array<std::string_view, ExtensionsCount>& extensionsLC,
    const std::array<std::string_view, ExtensionsCount>& extensionsUC)
{
  constexpr std::size_t longestExtensionWithDot = LongestExtension + 1;

  // quick check
  if (name.size() < longestExtensionWithDot) {
    return false;
  }

  // for each extension
  for (std::size_t i = 0; i < ExtensionsCount; ++i) {
    const std::size_t extensionLength        = extensionsLC[i].size();
    const std::size_t extensionLengthWithDot = extensionLength + 1;

    // check size
    if (name.size() < extensionLengthWithDot) {
      continue;
    }

    // check dot
    if (name[name.size() - extensionLengthWithDot] != '.') {
      continue;
    }

    // starts at one past the dot
    const auto* p = name.data() + name.size() - extensionLength;

    // set to false as soon as a character doesn't match
    bool found = true;

    // for each character in extension
    for (std::size_t c = 0; c < extensionLength; ++c) {
      // checking both lowercase and uppercase
      if (*p != extensionsLC[i][c] && *p != extensionsUC[i][c]) {
        // neither
        found = false;
        break;
      }

      // matches, check next
      ++p;
    }

    if (found) {
      return true;
    }
  }

  return false;
}

bool shouldAddToInverseTree(std::string_view name)
{
  static std::array<std::string_view, 3> extensionsLC{"exe", "dll"};
  static std::array<std::string_view, 3> extensionsUC{"EXE", "DLL"};

  // must be changed if any extension longer than 3 letters is added
  constexpr std::size_t longestExtension = 3;

  return extensionMatchesCI<longestExtension>(name, extensionsLC, extensionsUC);
}

//
// Logging
//

void InitLoggingInternal(bool toConsole, bool connectExistingSHM)
{
  try {
    if (!toConsole && !SHMLogger::isInstantiated()) {
      if (connectExistingSHM) {
        SHMLogger::open("usvfs");
      } else {
        SHMLogger::create("usvfs");
      }
    }

    // a temporary logger was created in DllMain
    spdlog::drop("usvfs");
#pragma message("need a customized name for the shm")
    auto logger = spdlog::get("usvfs");
    if (logger.get() == nullptr) {
      logger = toConsole ? spdlog::create<spdlog::sinks::stdout_sink_mt>("usvfs")
                         : spdlog::create<usvfs::sinks::shm_sink>("usvfs", "usvfs");
      logger->set_pattern("%H:%M:%S.%e [%L] %v");
    }
    logger->set_level(spdlog::level::debug);

    spdlog::drop("hooks");
    logger = spdlog::get("hooks");
    if (logger.get() == nullptr) {
      logger = toConsole ? spdlog::create<spdlog::sinks::stdout_sink_mt>("hooks")
                         : spdlog::create<usvfs::sinks::shm_sink>("hooks", "usvfs");
      logger->set_pattern("%H:%M:%S.%e <%P:%t> [%L] %v");
    }
    logger->set_level(spdlog::level::debug);
  } catch (const std::exception&) {
    // TODO should really report this
    // OutputDebugStringA((boost::format("init exception: %1%\n") %
    // e.what()).str().c_str());
    if (spdlog::get("usvfs").get() == nullptr) {
      spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
    }
    if (spdlog::get("hooks").get() == nullptr) {
      spdlog::create<spdlog::sinks::null_sink_mt>("hooks");
    }
  }

  spdlog::get("usvfs")->info("usvfs dll {} initialized in process {}",
                             USVFS_VERSION_STRING, GetCurrentProcessId());
}

void WINAPI usvfsInitLogging(bool toConsole)
{
  InitLoggingInternal(toConsole, false);
}

extern "C" DLLEXPORT bool WINAPI usvfsGetLogMessages(LPSTR buffer, size_t size,
                                                     bool blocking)
{
  buffer[0] = '\0';
  try {
    if (blocking) {
      SHMLogger::instance().get(buffer, size);
      return true;
    } else {
      return SHMLogger::instance().tryGet(buffer, size);
    }
  } catch (const std::exception& e) {
    _snprintf_s(buffer, size, _TRUNCATE, "Failed to retrieve log messages: %s",
                e.what());
    return false;
  }
}

void SetLogLevel(LogLevel level)
{
  spdlog::get("usvfs")->set_level(ConvertLogLevel(level));
  spdlog::get("hooks")->set_level(ConvertLogLevel(level));
}

void WINAPI usvfsUpdateParameters(usvfsParameters* p)
{
  spdlog::get("usvfs")->info("updating parameters:\n"
                             " . debugMode: {}\n"
                             " . log level: {}\n"
                             " . dump type: {}\n"
                             " . dump path: {}\n"
                             " . delay process: {}ms",
                             p->debugMode, usvfsLogLevelToString(p->logLevel),
                             usvfsCrashDumpTypeToString(p->crashDumpsType),
                             p->crashDumpsPath, p->delayProcessMs);

  // update actual values used:
  usvfs_dump_type = p->crashDumpsType;
  usvfs_dump_path =
      ush::string_cast<std::wstring>(p->crashDumpsPath, ush::CodePage::UTF8);
  SetLogLevel(p->logLevel);

  // update parameters in context so spawned process will inherit changes:
  context->setDebugParameters(p->logLevel, p->crashDumpsType, p->crashDumpsPath,
                              std::chrono::milliseconds(p->delayProcessMs));
}

//
// Structured Exception handling
//

std::wstring generate_minidump_name(const wchar_t* dumpPath)
{
  DWORD pid = GetCurrentProcessId();
  wchar_t pname[100];
  if (GetModuleBaseName(GetCurrentProcess(), NULL, pname, _countof(pname)) == 0)
    return std::wstring();

  // find an available name:
  wchar_t dmpFile[MAX_PATH];
  int count = 0;
  _snwprintf_s(dmpFile, _TRUNCATE, L"%s\\%s-%lu.dmp", dumpPath, pname, pid);
  while (winapi::ex::wide::fileExists(dmpFile)) {
    if (++count > 99)
      return std::wstring();
    _snwprintf_s(dmpFile, _TRUNCATE, L"%s\\%s-%lu_%02d.dmp", dumpPath, pname, pid,
                 count);
  }
  return dmpFile;
}

int createMiniDumpImpl(PEXCEPTION_POINTERS exceptionPtrs, CrashDumpsType type,
                       const wchar_t* dumpPath, HMODULE dbgDLL)
{
  typedef BOOL(WINAPI * FuncMiniDumpWriteDump)(
      HANDLE process, DWORD pid, HANDLE file, MINIDUMP_TYPE dumpType,
      const PMINIDUMP_EXCEPTION_INFORMATION exceptionParam,
      const PMINIDUMP_USER_STREAM_INFORMATION userStreamParam,
      const PMINIDUMP_CALLBACK_INFORMATION callbackParam);

  // notice we avoid logging here on purpose because this is called from the VEHandler
  // and the logger can crash it in extreme cases.
  // additionally it is also called for MO crashes which use it's own logging.
  winapi::ex::wide::createPath(dumpPath);

  auto dmpName = generate_minidump_name(dumpPath);
  if (dmpName.empty())
    return 4;

  FuncMiniDumpWriteDump funcDump = reinterpret_cast<FuncMiniDumpWriteDump>(
      GetProcAddress(dbgDLL, "MiniDumpWriteDump"));
  if (!funcDump)
    return 5;

  HANDLE dumpFile = winapi::wide::createFile(dmpName)
                        .createAlways()
                        .access(GENERIC_WRITE)
                        .share(FILE_SHARE_WRITE)();
  if (dumpFile != INVALID_HANDLE_VALUE) {
    DWORD dumpType = MiniDumpNormal | MiniDumpWithHandleData |
                     MiniDumpWithUnloadedModules | MiniDumpWithProcessThreadData;
    if (type == CrashDumpsType::Data)
      dumpType |= MiniDumpWithDataSegs;
    if (type == CrashDumpsType::Full)
      dumpType |= MiniDumpWithFullMemory;

    _MINIDUMP_EXCEPTION_INFORMATION exceptionInfo;
    exceptionInfo.ThreadId          = GetCurrentThreadId();
    exceptionInfo.ExceptionPointers = exceptionPtrs;
    exceptionInfo.ClientPointers    = FALSE;

    BOOL success = funcDump(GetCurrentProcess(), GetCurrentProcessId(), dumpFile,
                            static_cast<MINIDUMP_TYPE>(dumpType), &exceptionInfo,
                            nullptr, nullptr);

    CloseHandle(dumpFile);

    return success ? 0 : 7;
  } else
    return 6;
}

int WINAPI usvfsCreateMiniDump(PEXCEPTION_POINTERS exceptionPtrs, CrashDumpsType type,
                               const wchar_t* dumpPath)
{
  if (type == CrashDumpsType::None)
    return 0;

  int res = 1;
  if (HMODULE dbgDLL = LoadLibraryW(L"dbghelp.dll")) {
    try {
      res = createMiniDumpImpl(exceptionPtrs, type, dumpPath, dbgDLL);
    } catch (...) {
      res = 2;
    }
    FreeLibrary(dbgDLL);
  }
  return res;
}

static bool exceptionInUSVFS(PEXCEPTION_POINTERS exceptionPtrs)
{
  if (!dllModule)  // shouldn't happen, check just in case
    return true;   // create dump to better understand how this could happen

  std::pair<uintptr_t, uintptr_t> range = winapi::ex::getSectionRange(dllModule);

  uintptr_t exceptionAddress =
      reinterpret_cast<uintptr_t>(exceptionPtrs->ExceptionRecord->ExceptionAddress);

  return range.first <= exceptionAddress && exceptionAddress < range.second;
}

LONG WINAPI VEHandler(PEXCEPTION_POINTERS exceptionPtrs)
{
  // NOTICE: don't use logger in VEHandler as it can cause another fault causing
  // VEHandler to be called again and so on.

  if ((exceptionPtrs->ExceptionRecord->ExceptionCode < 0x80000000)  // non-critical
      ||
      (exceptionPtrs->ExceptionRecord->ExceptionCode == 0xe06d7363)) {  // cpp exception
    // don't report non-critical exceptions
    return EXCEPTION_CONTINUE_SEARCH;
  }
  /*
  if (((exceptionPtrs->ExceptionRecord->ExceptionFlags & EXCEPTION_NONCONTINUABLE) != 0)
  || (exceptionPtrs->ExceptionRecord->ExceptionCode == 0xe06d7363)) {
    // don't want to break on non-critical exceptions. 0xe06d7363 indicates a C++
  exception. why are those marked non-continuable? return EXCEPTION_CONTINUE_SEARCH;
  }
  */

  // VEHandler is called on "first-chance" exceptions which might be caught and handled.
  // Ideally we would like to use an UnhandledExceptionFilter but that fails to catch
  // crashes inside our hooks at least on x64, which is the main reason why want a crash
  // collection from usvfs. As a workaround/compromise we catch vectored exception but
  // only ones that originate directly within the usvfs code:
  if (!exceptionInUSVFS(exceptionPtrs))
    return EXCEPTION_CONTINUE_SEARCH;

  // disable our hooking mechanism to increase chances the dump writing won't crash
  HookLib::TrampolinePool& trampPool = HookLib::TrampolinePool::instance();
  if (&trampPool) {  // need to test this in case of crash before TrampolinePool
                     // initialized
    trampPool.forceUnlockBarrier();
    trampPool.setBlock(true);
  }

  usvfsCreateMiniDump(exceptionPtrs, usvfs_dump_type, usvfs_dump_path.c_str());

  return EXCEPTION_CONTINUE_SEARCH;
}

//
// Exported functions
//

void __cdecl InitHooks(LPVOID parameters, size_t)
{
  InitLoggingInternal(false, true);

  const usvfsParameters* params = reinterpret_cast<usvfsParameters*>(parameters);

  // there is already a wait in the constructor of HookManager, but this one is useful
  // to debug code here (from experience... ), should not wait twice since the second
  // will return true immediately
  if (params->debugMode) {
    while (!::IsDebuggerPresent()) {
      // wait for debugger to attach
      ::Sleep(100);
    }
  }

  usvfs_dump_type = params->crashDumpsType;
  usvfs_dump_path =
      ush::string_cast<std::wstring>(params->crashDumpsPath, ush::CodePage::UTF8);

  if (params->delayProcessMs > 0) {
    ::Sleep(static_cast<unsigned long>(params->delayProcessMs));
  }

  SetLogLevel(params->logLevel);

  if (exceptionHandler == nullptr) {
    if (usvfs_dump_type != CrashDumpsType::None)
      exceptionHandler = ::AddVectoredExceptionHandler(0, VEHandler);
  } else {
    spdlog::get("usvfs")->info("vectored exception handler already active");
    // how did this happen??
  }

  spdlog::get("usvfs")->info(
      "inithooks called {0} in process {1}:{2} (log level {3}, dump type {4}, dump "
      "path {5})",
      params->instanceName, winapi::ansi::getModuleFileName(nullptr),
      ::GetCurrentProcessId(), static_cast<int>(params->logLevel),
      static_cast<int>(params->crashDumpsType), params->crashDumpsPath);

  try {
    manager = new usvfs::HookManager(*params, dllModule);

    auto context   = manager->context();
    auto exePath   = boost::dll::program_location();
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
    usvfs::mo2accel::onGameInitHooks(context, exePath);
#endif
    auto libraries = context->librariesToForceLoad(exePath.filename().c_str());
    for (auto library : libraries) {
      if (std::filesystem::exists(library)) {
        const auto ret = LoadLibraryExW(library.c_str(), NULL, 0);
        if (ret) {
          spdlog::get("usvfs")->info("inithooks succeeded to force load {0}",
                                     ush::string_cast<std::string>(library).c_str());
        } else {
          spdlog::get("usvfs")->critical(
              "inithooks failed to force load {0}",
              ush::string_cast<std::string>(library).c_str());
        }
      }
    }

    spdlog::get("usvfs")->info("inithooks in process {0} successful",
                               ::GetCurrentProcessId());

  } catch (const std::exception& e) {
    spdlog::get("usvfs")->debug("failed to initialise hooks: {0}", e.what());
  }
}

void WINAPI usvfsGetCurrentVFSName(char* buffer, size_t size)
{
  ush::strncpy_sz(buffer, context->callParameters().currentSHMName, size);
}

BOOL WINAPI usvfsCreateVFS(const usvfsParameters* p)
{
  usvfs::HookContext::remove(p->instanceName);
  return usvfsConnectVFS(p);
}

BOOL WINAPI usvfsConnectVFS(const usvfsParameters* params)
{
  if (spdlog::get("usvfs").get() == nullptr) {
    // create temporary logger so we don't get null-pointer exceptions
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  try {
    usvfsDisconnectVFS();
    context = new usvfs::HookContext(*params, dllModule);

    return TRUE;
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->debug("failed to connect to vfs: {}", e.what());
    return FALSE;
  }
}

static void flushPendingLinks();
static void clearPendingLinks();

void WINAPI usvfsDisconnectVFS()
{
  clearPendingLinks();
  if (spdlog::get("usvfs").get() == nullptr) {
    // create temporary logger so we don't get null-pointer exceptions
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  spdlog::get("usvfs")->debug("remove from process {}", GetCurrentProcessId());

  if (manager != nullptr) {
    delete manager;
    manager = nullptr;
  }

  if (context != nullptr) {
    delete context;
    context = nullptr;
    spdlog::get("usvfs")->debug("vfs unloaded");
  }
}

bool processStillActive(DWORD pid)
{
  HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

  if (proc == nullptr) {
    return false;
  }

  ON_BLOCK_EXIT([&]() {
    if (proc != INVALID_HANDLE_VALUE)
      ::CloseHandle(proc);
  });

  DWORD exitCode;
  if (!GetExitCodeProcess(proc, &exitCode)) {
    spdlog::get("usvfs")->warn("failed to query exit code on process {}: {}", pid,
                               ::GetLastError());
    return false;
  } else {
    return exitCode == STILL_ACTIVE;
  }
}

BOOL WINAPI usvfsGetVFSProcessList(size_t* count, LPDWORD processIDs)
{
  if (count == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  if (context == nullptr) {
    *count = 0;
  } else {
    std::vector<DWORD> pids = context->registeredProcesses();
    size_t realCount        = 0;
    for (DWORD pid : pids) {
      if (processStillActive(pid)) {
        if ((realCount < *count) && (processIDs != nullptr)) {
          processIDs[realCount] = pid;
        }

        ++realCount;
      }  // else the process has already ended
    }
    *count = realCount;
  }
  return TRUE;
}

BOOL WINAPI usvfsGetVFSProcessList2(size_t* count, DWORD** buffer)
{
  if (!count || !buffer) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  *count  = 0;
  *buffer = nullptr;

  std::vector<DWORD> pids = context->registeredProcesses();
  auto last               = std::remove_if(pids.begin(), pids.end(), [](DWORD id) {
    return !processStillActive(id);
  });

  pids.erase(last, pids.end());

  if (pids.empty()) {
    return TRUE;
  }

  *count  = pids.size();
  *buffer = static_cast<DWORD*>(std::calloc(pids.size(), sizeof(DWORD)));

  std::copy(pids.begin(), pids.end(), *buffer);

  return TRUE;
}

void WINAPI usvfsClearVirtualMappings()
{
  clearPendingLinks();
  context->redirectionTable().clear();
  context->inverseTable().clear();
}

/// ensure the specified path exists. If a physical path of the same name
/// exists, it is inserted into the virtual directory as an empty reference. If
/// the path doesn't exist virtually and can't be cloned from a physical
/// directory, this returns false
/// \todo if this fails (i.e. not all intermediate directories exists) any
/// intermediate directories already created aren't removed
bool assertPathExists(usvfs::RedirectionTreeContainer& table, LPCWSTR path)
{
  bfs::path p(path);
  p = p.parent_path();

  usvfs::RedirectionTree::NodeT* current = table.get();

  for (auto iter = p.begin(); iter != p.end(); iter = ush::nextIter(iter, p.end())) {
    if (current->exists(iter->string().c_str())) {
      // subdirectory exists virtually, all good
      usvfs::RedirectionTree::NodePtrT found = current->node(iter->string().c_str());
      current                                = found.get().get();
    } else {
      // targetPath is relative to the last rerouted "real" path. This means
      // that if virtual c:/foo maps to real c:/windows then creating virtual
      // c:/foo/bar will map to real c:/windows/bar
      bfs::path targetPath = current->data().linkTarget.size() > 0
                                 ? bfs::path(current->data().linkTarget.c_str()) / *iter
                                 : *iter / "\\";

      // is_directory returns false for symlinks and reparse points,
      // which causes this function to fail if the target path contains
      // either of those. paths containing reparse points is a common
      // scenario when running under Wine, so check for those explicitly.
      // this check could have a false positive if the path contains a
      // symlink to a file, but such a scenario is extremely unlikely.
      if (is_directory(targetPath) || is_symlink(targetPath) ||
          status(targetPath).type() == bfs::file_type::reparse_file) {
        usvfs::RedirectionTree::NodePtrT newNode =
            table.addDirectory(current->path() / *iter, targetPath.string().c_str(),
                               ush::FLAG_DUMMY, false);
        current = newNode.get().get();
      } else {
        spdlog::get("usvfs")->info("{} doesn't exist", targetPath.c_str());
        return false;
      }
    }
  }

  return true;
}

static bool fileNameInSkipSuffixes(const std::string& fileNameUtf8,
                                   const std::vector<std::string>& skipFileSuffixes)
{
  for (const auto& skipFileSuffix : skipFileSuffixes) {
    if (boost::algorithm::iends_with(fileNameUtf8, skipFileSuffix)) {
      spdlog::get("usvfs")->debug(
          "file '{}' should be skipped, matches file suffix '{}'", fileNameUtf8,
          skipFileSuffix);
      return true;
    }
  }
  return false;
}

static bool fileNameInSkipDirectories(const std::string& directoryNameUtf8,
                                      const std::vector<std::string>& skipDirectories)
{
  for (const auto& skipDir : skipDirectories) {
    if (boost::algorithm::iequals(directoryNameUtf8, skipDir)) {
      spdlog::get("usvfs")->debug("directory '{}' should be skipped",
                                  directoryNameUtf8);
      return true;
    }
  }
  return false;
}

static BOOL virtualLinkFileSync(LPCWSTR source, LPCWSTR destination, unsigned int flags)
{
  // TODO difference between winapi and ntdll api regarding system32 vs syswow64
  // (and other windows links?)
  try {
    if (!assertPathExists(context->redirectionTable(), destination)) {
      SetLastError(ERROR_PATH_NOT_FOUND);
      return FALSE;
    }

    const auto skipFileSuffixes = context->skipFileSuffixes();

    std::string sourceU8 = ush::string_cast<std::string>(source, ush::CodePage::UTF8);

    // Check if the file should be skipped
    if (fileNameInSkipSuffixes(sourceU8, skipFileSuffixes)) {
      // return false when we want to fail when the file is skipped
      return (flags & LINKFLAG_FAILIFSKIPPED) ? FALSE : TRUE;
    }

    auto res = context->redirectionTable().addFile(
        bfs::path(destination), usvfs::RedirectionDataLocal(sourceU8),
        !(flags & LINKFLAG_FAILIFEXISTS));

    if (shouldAddToInverseTree(sourceU8)) {
      std::string destinationU8 =
          ush::string_cast<std::string>(destination, ush::CodePage::UTF8);

      context->inverseTable().addFile(bfs::path(source),
                                      usvfs::RedirectionDataLocal(destinationU8), true);
    }

    context->updateParameters();

    if (res.get() == nullptr) {
      // the tree structure currently doesn't provide useful error codes but
      // this is currently the only reason
      // we would return a nullptr.
      SetLastError(ERROR_FILE_EXISTS);
      return FALSE;
    } else {
      return TRUE;
    }
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("failed to copy file {}", e.what());
    // TODO: no clue what's wrong
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
  }
}


/**
 * @brief extract the flags relevant to redirection
 */
static usvfs::shared::TreeFlags convertRedirectionFlags(unsigned int flags)
{
  usvfs::shared::TreeFlags result = 0;
  if (flags & LINKFLAG_CREATETARGET) {
    result |= usvfs::shared::FLAG_CREATETARGET;
  }
  return result;
}

static BOOL virtualLinkDirectoryStaticSync(LPCWSTR source, LPCWSTR destination,
                                           unsigned int flags)
{
  // TODO change notification not yet implemented
  try {
    if ((flags & LINKFLAG_FAILIFEXISTS) && winapi::ex::wide::fileExists(destination)) {
      SetLastError(ERROR_FILE_EXISTS);
      return FALSE;
    }

    if (!assertPathExists(context->redirectionTable(), destination)) {
      SetLastError(ERROR_PATH_NOT_FOUND);
      return FALSE;
    }

    std::string sourceU8 =
        ush::string_cast<std::string>(source, ush::CodePage::UTF8) + "\\";

    context->redirectionTable().addDirectory(
        destination, usvfs::RedirectionDataLocal(sourceU8),
        usvfs::shared::FLAG_DIRECTORY | convertRedirectionFlags(flags),
        (flags & LINKFLAG_CREATETARGET) != 0);

    const auto skipDirectories  = context->skipDirectories();
    const auto skipFileSuffixes = context->skipFileSuffixes();

    if ((flags & LINKFLAG_RECURSIVE) != 0) {
      std::wstring sourceP(source);
      std::wstring sourceW      = sourceP + L"\\";
      std::wstring destinationW = std::wstring(destination) + L"\\";
      if (sourceP.length() >= MAX_PATH && !ush::startswith(sourceP.c_str(), LR"(\\?\)"))
        sourceP = LR"(\\?\)" + sourceP;

      for (winapi::ex::wide::FileResult file :
           winapi::ex::wide::quickFindFiles(sourceP.c_str(), L"*")) {
        if (file.attributes & FILE_ATTRIBUTE_DIRECTORY) {
          if ((file.fileName != L".") && (file.fileName != L"..")) {

            const auto nameU8 = ush::string_cast<std::string>(file.fileName.c_str(),
                                                              ush::CodePage::UTF8);
            // Check if the directory should be skipped
            if (fileNameInSkipDirectories(nameU8, skipDirectories)) {
              // Fail if we desire to fail when a dir/file is skipped
              if (flags & LINKFLAG_FAILIFSKIPPED) {
                spdlog::get("usvfs")->debug(
                    "directory '{}' skipped, failing as defined by link flags", nameU8);
                return FALSE;
              }

              continue;
            }

            virtualLinkDirectoryStaticSync((sourceW + file.fileName).c_str(),
                                           (destinationW + file.fileName).c_str(),
                                           flags);
          }
        } else {
          const auto nameU8 =
              ush::string_cast<std::string>(file.fileName.c_str(), ush::CodePage::UTF8);

          // Check if the file should be skipped
          if (fileNameInSkipSuffixes(nameU8, skipFileSuffixes)) {
            // Fail if we desire to fail when a dir/file is skipped
            if (flags & LINKFLAG_FAILIFSKIPPED) {
              spdlog::get("usvfs")->debug(
                  "file '{}' skipped, failing as defined by link flags", nameU8);
              return FALSE;
            }

            continue;
          }

          // TODO could save memory here by storing only the file name for the
          // source and constructing the full name using the parent directory
          context->redirectionTable().addFile(
              bfs::path(destination) / nameU8,
              usvfs::RedirectionDataLocal(sourceU8 + nameU8), true);

          if (shouldAddToInverseTree(nameU8)) {
            std::string destinationU8 =
                ush::string_cast<std::string>(destination, ush::CodePage::UTF8) + "\\";

            context->inverseTable().addFile(
                bfs::path(source) / nameU8,
                usvfs::RedirectionDataLocal(destinationU8 + nameU8), true);
          }
        }
      }
    }

    context->updateParameters();

    return TRUE;
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("failed to copy file {}", e.what());
    // TODO: no clue what's wrong
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
  }
}

namespace
{

using usvfs::bulk::iequalsFast;
using usvfs::bulk::ScannedDir;
using usvfs::bulk::ScannedFile;
using usvfs::bulk::ScannedRoot;
using usvfs::bulk::scanDirectoryTree;
using usvfs::bulk::skipDirFast;
using usvfs::bulk::skipSuffixFast;
using usvfs::bulk::toLowerAscii;
using usvfs::bulk::wideToUtf8Fast;

struct PendingLinkOp
{
  bool isDir;
  std::wstring source;
  std::wstring destination;
  unsigned int flags;
};

std::mutex g_pendingMutex;
std::vector<PendingLinkOp> g_pendingLinks;

bool isParallelLinkDisabled()
{
  static const bool disabled = []() {
    wchar_t buf[8]{};
    DWORD n = ::GetEnvironmentVariableW(L"USVFS_NO_PARALLEL_LINK", buf, 8);
    return n > 0 && buf[0] == L'1';
  }();
  return disabled;
}

void insertScannedDirIntoTree(usvfs::RedirectionTreeContainer& table,
                              usvfs::RedirectionTreeContainer& invTable,
                              usvfs::RedirectionTree::NodeT* parentNode,
                              const std::string& destPrefixU8, const ScannedDir& dir,
                              usvfs::shared::TreeFlags dirFlags, bool overwriteDir,
                              std::string& tmpTarget, bool filterSkips,
                              const std::vector<std::string>& skipDirs,
                              const std::vector<std::string>& skipSuffixes)
{
  const bool checkInv = dir.hasInverseFiles;
  for (const ScannedFile& sf : dir.files) {
    if (filterSkips && skipSuffixFast(sf.nameU8, skipSuffixes)) {
      continue;
    }
    tmpTarget.clear();
    tmpTarget.append(dir.sourcePrefixU8);
    tmpTarget.append(sf.nameU8);
    auto* fnode = table.addDirectFile(parentNode, sf.nameU8, tmpTarget, 0, true);
    if (fnode) {
      fnode->mutableData().stat = sf.stat;
    }

    if (checkInv && shouldAddToInverseTree(sf.nameU8)) {
      invTable.addFile(bfs::path(tmpTarget),
                       usvfs::RedirectionDataLocal(destPrefixU8 + sf.nameU8), true);
    }
  }

  for (const ScannedDir& sub : dir.subdirs) {
    if (filterSkips && skipDirFast(sub.nameU8, skipDirs)) {
      continue;
    }
    usvfs::RedirectionTree::NodeT* childNode = table.addOrGetDirectDirectory(
        parentNode, sub.nameU8, sub.sourcePrefixU8, dirFlags, overwriteDir);
    if (childNode && (overwriteDir || !childNode->data().stat.isValid())) {
      childNode->mutableData().stat = sub.stat;
    }
    if (sub.hasInverseFiles) {
      std::string subDestPrefixU8;
      subDestPrefixU8.reserve(destPrefixU8.size() + sub.nameU8.size() + 1);
      subDestPrefixU8.append(destPrefixU8);
      subDestPrefixU8.append(sub.nameU8);
      subDestPrefixU8.push_back('\\');
      insertScannedDirIntoTree(table, invTable, childNode, subDestPrefixU8, sub,
                               dirFlags, overwriteDir, tmpTarget, filterSkips, skipDirs,
                               skipSuffixes);
    } else {
      insertScannedDirIntoTree(table, invTable, childNode, destPrefixU8, sub, dirFlags,
                               overwriteDir, tmpTarget, filterSkips, skipDirs,
                               skipSuffixes);
    }
  }
}

// Fast RAM pre-merge for consecutive same-destination mod directory links:
// deduplicates overwrites and sorts children in exact CILess order before touching SHM,
// so SHM population uses O(1) sorted append with zero lower_bound searches or overwrite churn.
struct FastCIHash
{
  std::size_t operator()(std::string_view s) const noexcept
  {
    std::size_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
      h ^= toLowerAscii(c);
      h *= 1099511628211ULL;
    }
    return h;
  }
};

struct FastCIEq
{
  bool operator()(std::string_view a, std::string_view b) const noexcept
  {
    return iequalsFast(a, b);
  }
};

struct FastCILess
{
  bool operator()(std::string_view a, std::string_view b) const noexcept
  {
    const std::size_t n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
      const unsigned char ca = static_cast<unsigned char>(a[i]);
      const unsigned char cb = static_cast<unsigned char>(b[i]);
      if (ca == cb)
        continue;
      if ((ca | cb) >= 0x80) {
        const int r = _strnicmp(a.data() + i, b.data() + i, n - i);
        if (r != 0)
          return r < 0;
        return a.size() < b.size();
      }
      const unsigned char la = toLowerAscii(ca);
      const unsigned char lb = toLowerAscii(cb);
      if (la != lb)
        return la < lb;
    }
    return a.size() < b.size();
  }
};

struct MergedDir;
struct MergedChild
{
  std::string_view name;
  std::string_view targetName;
  const std::string* srcPrefix   = nullptr;
  usvfs::shared::TreeFlags flags = 0;
  usvfs::CachedFileStat stat{};
  bool isDir        = false;
  bool overwriteDir = false;
  bool isInverse    = false;
  std::unique_ptr<MergedDir> sub;
};

struct MergedDir
{
  struct ExtraInverse
  {
    const std::string* srcPrefix = nullptr;
    std::string_view targetName;
  };

  std::unordered_map<std::string_view, MergedChild, FastCIHash, FastCIEq> map;
  std::vector<MergedChild*> sorted;
  std::vector<ExtraInverse> extraInverse;
  bool hasInverseFiles = false;
};

struct ThreadJoinGuard
{
  std::vector<std::thread>& threads;
  ~ThreadJoinGuard()
  {
    for (auto& th : threads) {
      if (th.joinable()) {
        th.join();
      }
    }
  }
};

void mergeScannedDir(MergedDir& dst, const ScannedDir& src,
                     usvfs::shared::TreeFlags dirFlags, bool overwriteDir,
                     bool filterSkips, const std::vector<std::string>& skipDirs,
                     const std::vector<std::string>& skipSuffixes)
{
  const bool checkInv = src.hasInverseFiles;
  for (const ScannedFile& sf : src.files) {
    const std::string_view nv(sf.nameU8);
    if (filterSkips && skipSuffixFast(nv, skipSuffixes)) {
      continue;
    }
    const bool inv = checkInv && shouldAddToInverseTree(nv);
    if (inv) {
      dst.hasInverseFiles = true;
    }
    auto [it, inserted] = dst.map.try_emplace(nv);
    MergedChild& c      = it->second;
    if (inserted) {
      c.name = nv;
    } else if (c.isInverse && c.srcPrefix) {
      dst.extraInverse.push_back({c.srcPrefix, c.targetName});
      dst.hasInverseFiles = true;
    }
    // Exact addDirectFile(..., overwrite=true) semantics: keeps first map key case,
    // overwrites target (with winning file's exact case), stat, and flags.
    c.targetName = nv;
    c.srcPrefix  = &src.sourcePrefixU8;
    c.flags      = 0;
    c.stat       = sf.stat;
    c.isDir      = false;
    c.isInverse  = inv;
  }
  for (const ScannedDir& sub : src.subdirs) {
    const std::string_view nv(sub.nameU8);
    if (filterSkips && skipDirFast(nv, skipDirs)) {
      continue;
    }
    auto [it, inserted] = dst.map.try_emplace(nv);
    MergedChild& c      = it->second;
    if (inserted) {
      c.name         = nv;
      c.srcPrefix    = &sub.sourcePrefixU8;
      c.flags        = static_cast<usvfs::shared::TreeFlags>(dirFlags | ush::FLAG_DIRECTORY);
      c.stat         = sub.stat;
      c.isDir        = true;
      c.overwriteDir = overwriteDir;
      c.sub          = std::make_unique<MergedDir>();
    } else {
      if (overwriteDir) {
        if (c.isInverse && c.srcPrefix) {
          dst.extraInverse.push_back({c.srcPrefix, c.targetName});
          dst.hasInverseFiles = true;
        }
        c.srcPrefix    = &sub.sourcePrefixU8;
        c.flags        = static_cast<usvfs::shared::TreeFlags>(dirFlags | ush::FLAG_DIRECTORY);
        c.stat         = sub.stat;
        c.isDir        = true;
        c.isInverse    = false;
        c.overwriteDir = true;
      }
      if (!c.sub) {
        c.sub = std::make_unique<MergedDir>();
      }
    }
    mergeScannedDir(*c.sub, sub, dirFlags, overwriteDir, filterSkips, skipDirs,
                    skipSuffixes);
    if (c.sub->hasInverseFiles) {
      dst.hasInverseFiles = true;
    }
  }
}

struct DirMergeSource
{
  const ScannedDir* src             = nullptr;
  usvfs::shared::TreeFlags dirFlags = 0;
  bool overwriteDir                 = false;
  bool filterSkips                  = false;
};

void sortMergedDir(MergedDir& dir)
{
  dir.sorted.clear();
  dir.sorted.reserve(dir.map.size());
  for (auto& kv : dir.map) {
    dir.sorted.push_back(&kv.second);
  }
  std::sort(dir.sorted.begin(), dir.sorted.end(),
            [](const MergedChild* a, const MergedChild* b) {
              return FastCILess{}(a->name, b->name);
            });
  for (MergedChild* c : dir.sorted) {
    if (c->sub) {
      sortMergedDir(*c->sub);
    }
  }
}

void countMergedDirStats(const MergedDir& dir, std::size_t& nodes,
                         std::size_t& strBytes, std::size_t& entries) noexcept
{
  entries += dir.sorted.size();
  nodes += dir.sorted.size();
  for (const MergedChild* c : dir.sorted) {
    if (c->sub) {
      strBytes +=
          (c->name.size() + 1) + (c->srcPrefix ? (c->srcPrefix->size() + 1) : 0);
      if (!c->isDir && c->srcPrefix) {
        strBytes += c->srcPrefix->size() + c->targetName.size() + 1;
      }
      countMergedDirStats(*c->sub, nodes, strBytes, entries);
    } else {
      strBytes += (c->name.size() + 1) +
                  (c->srcPrefix ? (c->srcPrefix->size() + c->targetName.size() + 1) : 0);
    }
  }
}

void emitMergedDirToShm(usvfs::RedirectionTreeContainer& table,
                        usvfs::RedirectionTreeContainer& invTable,
                        usvfs::RedirectionTree::NodeT* parentNode,
                        const std::string& destPrefixU8, const MergedDir& dir,
                        bool parentIsEmpty, std::string& tmpTarget)
{
  if (parentIsEmpty && !dir.sorted.empty()) {
    table.reserveBulkChildren(parentNode, dir.sorted.size());
  }
  for (const MergedChild* c : dir.sorted) {
    if (c->sub) {
      usvfs::RedirectionTree::NodeT* childNode = nullptr;
      if (parentIsEmpty) {
        childNode =
            table.appendDirectDirectory(parentNode, c->name, *c->srcPrefix, c->flags);
      } else {
        childNode = table.addOrGetDirectDirectory(parentNode, c->name, *c->srcPrefix,
                                                  c->flags, c->overwriteDir);
      }
      if (childNode && (parentIsEmpty || c->overwriteDir || !childNode->data().stat.isValid())) {
        childNode->mutableData().stat = c->stat;
      }
      if (!c->isDir) {
        // File overwrote an earlier directory of the same name; preserve exact file target/flags
        tmpTarget.clear();
        tmpTarget.append(*c->srcPrefix);
        tmpTarget.append(c->targetName);
        auto* fnode = table.addDirectFile(parentNode, c->name, tmpTarget, c->flags, true);
        if (fnode) {
          fnode->mutableData().stat = c->stat;
        }
      }
      if (c->sub->hasInverseFiles) {
        std::string subDest;
        subDest.reserve(destPrefixU8.size() + c->name.size() + 1);
        subDest.append(destPrefixU8);
        subDest.append(c->name);
        subDest.push_back('\\');
        emitMergedDirToShm(table, invTable, childNode, subDest, *c->sub,
                           parentIsEmpty || childNode->numNodes() == 0, tmpTarget);
      } else {
        emitMergedDirToShm(table, invTable, childNode, destPrefixU8, *c->sub,
                           parentIsEmpty || childNode->numNodes() == 0, tmpTarget);
      }
    } else {
      tmpTarget.clear();
      tmpTarget.append(*c->srcPrefix);
      tmpTarget.append(c->targetName);
      usvfs::RedirectionTree::NodeT* fnode = nullptr;
      if (parentIsEmpty) {
        fnode = table.appendDirectFile(parentNode, c->name, tmpTarget, c->flags);
      } else {
        fnode = table.addDirectFile(parentNode, c->name, tmpTarget, c->flags, true);
      }
      if (fnode) {
        fnode->mutableData().stat = c->stat;
      }
      if (c->isInverse) {
        invTable.addFile(
            bfs::path(tmpTarget),
            usvfs::RedirectionDataLocal(destPrefixU8 + std::string(c->targetName)),
            true);
      }
    }
  }
  for (const auto& ex : dir.extraInverse) {
    if (ex.srcPrefix) {
      tmpTarget.clear();
      tmpTarget.append(*ex.srcPrefix);
      tmpTarget.append(ex.targetName);
      invTable.addFile(
          bfs::path(tmpTarget),
          usvfs::RedirectionDataLocal(destPrefixU8 + std::string(ex.targetName)),
          true);
    }
  }
}

struct AsyncFreeBag
{
  HMODULE pinnedDll = nullptr;
  std::vector<std::unique_ptr<MergedDir>> merged;
  std::vector<ScannedRoot> scanned;
  std::vector<PendingLinkOp> ops;
};

DWORD WINAPI asyncFreeThreadProc(LPVOID param)
{
  std::unique_ptr<AsyncFreeBag> bag(static_cast<AsyncFreeBag*>(param));
  HMODULE mod = bag->pinnedDll;
  bag.reset();
  if (mod) {
    ::FreeLibraryAndExitThread(mod, 0);
  }
  return 0;
}

void deferFreeOffCriticalPath(std::vector<std::unique_ptr<MergedDir>>& merged,
                              std::vector<ScannedRoot>& scanned,
                              std::vector<PendingLinkOp>& ops)
{
  HMODULE selfMod = nullptr;
  if (!::GetModuleHandleExW(
          GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
          reinterpret_cast<LPCWSTR>(&asyncFreeThreadProc), &selfMod)) {
    return;
  }
  auto* bag      = new AsyncFreeBag();
  bag->pinnedDll = selfMod;
  bag->merged    = std::move(merged);
  bag->scanned   = std::move(scanned);
  bag->ops       = std::move(ops);
  HANDLE hTh     = ::CreateThread(nullptr, 0, asyncFreeThreadProc, bag, 0, nullptr);
  if (hTh) {
    ::CloseHandle(hTh);
  } else {
    delete bag;
    ::FreeLibrary(selfMod);
  }
}

}  // namespace

static void clearPendingLinks()
{
  std::scoped_lock lk(g_pendingMutex);
  g_pendingLinks.clear();
}

static void flushPendingLinks()
{
  std::vector<PendingLinkOp> ops;
  {
    std::scoped_lock lk(g_pendingMutex);
    if (g_pendingLinks.empty()) {
      return;
    }
    ops.swap(g_pendingLinks);
  }
  if (!context) {
    if (auto log = spdlog::get("usvfs")) {
      log->warn("flushPendingLinks dropped {} pending link(s): hook context is null",
                ops.size());
    }
    return;
  }

  const auto t0           = std::chrono::steady_clock::now();
  const auto skipDirs     = context->skipDirectories();
  const auto skipSuffixes = context->skipFileSuffixes();

  std::vector<std::size_t> dirIndices;
  dirIndices.reserve(ops.size());
  for (std::size_t i = 0; i < ops.size(); ++i) {
    if (ops[i].isDir) {
      dirIndices.push_back(i);
    }
  }

  std::vector<ScannedRoot> scanned(ops.size());
  std::vector<std::size_t> missIndices;
  missIndices.reserve(dirIndices.size());
  std::uint64_t preScanHits   = 0;
  std::uint64_t preScanMisses = 0;
  long long preScanBgMs       = 0;
  if (!dirIndices.empty()) {
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
    std::unordered_map<std::wstring, ScannedRoot> preScanned;
    usvfs::mo2accel::takePreScannedMods(preScanned, preScanBgMs);
    if (!preScanned.empty()) {
      for (std::size_t idx : dirIndices) {
        const auto& op         = ops[idx];
        const std::wstring key = usvfs::bulk::normalizeLowerPathW(op.source);
        auto it                = preScanned.find(key);
        if (it != preScanned.end() && it->second.valid) {
          std::string expectedPref =
              wideToUtf8Fast(op.source.c_str(), static_cast<int>(op.source.size()));
          expectedPref.push_back('\\');
          if (it->second.root.sourcePrefixU8 == expectedPref) {
            scanned[idx] = std::move(it->second);
            ++preScanHits;
            continue;
          }
        }
        ++preScanMisses;
        missIndices.push_back(idx);
      }
      // Leftover preScanned entries are freed naturally when scope ends (or moved into async bag)
    } else {
      missIndices = dirIndices;
    }
#else
    missIndices = dirIndices;
#endif

    if (!missIndices.empty()) {
      const unsigned int hw = std::thread::hardware_concurrency();
      const std::size_t numThreads = std::min<std::size_t>(
          missIndices.size(), std::clamp<std::size_t>(hw ? hw : 8, 4, 16));
      std::atomic<std::size_t> nextWork{0};
      auto worker = [&]() {
        for (;;) {
          const std::size_t slot = nextWork.fetch_add(1, std::memory_order_relaxed);
          if (slot >= missIndices.size()) {
            break;
          }
          const std::size_t idx = missIndices[slot];
          const auto& op        = ops[idx];
          ScannedRoot sr;
          try {
            std::string srcPrefixU8 =
                wideToUtf8Fast(op.source.c_str(), static_cast<int>(op.source.size()));
            srcPrefixU8.push_back('\\');
            sr.valid = scanDirectoryTree(
                op.source, srcPrefixU8, skipDirs, skipSuffixes,
                [](std::string_view name) { return shouldAddToInverseTree(name); },
                sr.root, sr.nodeCount, sr.stringBytes);
          } catch (...) {
            sr.valid = false;
          }
          scanned[idx] = std::move(sr);
        }
      };

      if (numThreads <= 1) {
        worker();
      } else {
        std::vector<std::thread> threads;
        threads.reserve(numThreads);
        ThreadJoinGuard joinGuard{threads};
        for (std::size_t t = 0; t < numThreads; ++t) {
          threads.emplace_back(worker);
        }
      }
    }
  }
  const auto tScan = std::chrono::steady_clock::now();

  std::size_t totalNodes    = 0;
  std::size_t totalStrBytes = 0;
  for (std::size_t idx : dirIndices) {
    totalNodes += scanned[idx].nodeCount;
    totalStrBytes += scanned[idx].stringBytes;
  }

  auto& table    = context->redirectionTable();
  auto& invTable = context->inverseTable();
  if (totalNodes > 256) {
    const std::size_t headroom = std::clamp<std::size_t>(
        totalNodes * 16, static_cast<std::size_t>(4) << 20,
        static_cast<std::size_t>(32) << 20);
    const std::size_t estBytes = totalNodes * 140 + totalStrBytes + headroom;
    table.ensureMinSize(estBytes);
    invTable.ensureMinSize(static_cast<std::size_t>(1024) * 1024);
  }
  const auto tPrefault = std::chrono::steady_clock::now();
  long long mergeMs = 0, emitMs = 0;

  std::unordered_map<std::wstring, usvfs::RedirectionTree::NodeT*> destNodeCache;
  std::unordered_map<std::wstring, std::string> destPrefixCache;
  std::string tmpTarget;
  tmpTarget.reserve(512);
  const usvfs::RedirectionTree::NodeT* cachedRoot = table.get();
  std::vector<std::unique_ptr<MergedDir>> keepMergedForAsyncFree;

  for (std::size_t i = 0; i < ops.size(); ++i) {
    const auto& op = ops[i];
    if (!op.isDir) {
      virtualLinkFileSync(op.source.c_str(), op.destination.c_str(), op.flags);
      if (table.get() != cachedRoot) {
        destNodeCache.clear();
        cachedRoot = table.get();
      }
      continue;
    }

    // Group consecutive isDir ops targeting the same destination and pre-merge + sort
    // in parallel across sharded subtrees before touching SHM.
    std::size_t runEnd = i + 1;
    while (runEnd < ops.size() && ops[runEnd].isDir &&
           ops[runEnd].destination == op.destination) {
      ++runEnd;
    }
    if (runEnd - i >= 4) {
      auto mergedPtr                         = std::make_unique<MergedDir>();
      MergedDir& merged                      = *mergedPtr;
      bool anyValid                          = false;
      const std::string* lastDestSrc         = nullptr;
      usvfs::shared::TreeFlags lastDestFlags = 0;
      bool anyOverwriteDest                  = false;
      const auto tm0                         = std::chrono::steady_clock::now();

      std::unordered_map<MergedDir*, std::vector<DirMergeSource>> topWork;
      for (std::size_t j = i; j < runEnd; ++j) {
        const auto& srj = scanned[j];
        if (!srj.valid)
          continue;
        const usvfs::shared::TreeFlags dfj =
            ush::FLAG_DIRECTORY | convertRedirectionFlags(ops[j].flags);
        const bool owj = (ops[j].flags & LINKFLAG_CREATETARGET) != 0;
        const bool flt = srj.fromPreScan;
        if (!anyValid || owj) {
          lastDestSrc   = &srj.root.sourcePrefixU8;
          lastDestFlags = dfj;
        }
        if (owj)
          anyOverwriteDest = true;
        anyValid = true;

        const bool checkInv = srj.root.hasInverseFiles;
        for (const ScannedFile& sf : srj.root.files) {
          const std::string_view nv(sf.nameU8);
          if (flt && skipSuffixFast(nv, skipSuffixes))
            continue;
          const bool inv = checkInv && shouldAddToInverseTree(nv);
          if (inv)
            merged.hasInverseFiles = true;
          auto [it, inserted] = merged.map.try_emplace(nv);
          MergedChild& c      = it->second;
          if (inserted) {
            c.name = nv;
          } else if (c.isInverse && c.srcPrefix) {
            merged.extraInverse.push_back({c.srcPrefix, c.targetName});
            merged.hasInverseFiles = true;
          }
          c.targetName = nv;
          c.srcPrefix  = &srj.root.sourcePrefixU8;
          c.flags      = 0;
          c.stat       = sf.stat;
          c.isDir      = false;
          c.isInverse  = inv;
        }
        for (const ScannedDir& sub : srj.root.subdirs) {
          const std::string_view nv(sub.nameU8);
          if (flt && skipDirFast(nv, skipDirs))
            continue;
          auto [it, inserted] = merged.map.try_emplace(nv);
          MergedChild& c      = it->second;
          if (inserted) {
            c.name         = nv;
            c.srcPrefix    = &sub.sourcePrefixU8;
            c.flags        = static_cast<usvfs::shared::TreeFlags>(dfj | ush::FLAG_DIRECTORY);
            c.stat         = sub.stat;
            c.isDir        = true;
            c.overwriteDir = owj;
            c.sub          = std::make_unique<MergedDir>();
          } else {
            if (owj) {
              if (c.isInverse && c.srcPrefix) {
                merged.extraInverse.push_back({c.srcPrefix, c.targetName});
                merged.hasInverseFiles = true;
              }
              c.srcPrefix    = &sub.sourcePrefixU8;
              c.flags        = static_cast<usvfs::shared::TreeFlags>(dfj | ush::FLAG_DIRECTORY);
              c.stat         = sub.stat;
              c.isDir        = true;
              c.isInverse    = false;
              c.overwriteDir = true;
            }
            if (!c.sub)
              c.sub = std::make_unique<MergedDir>();
          }
          topWork[c.sub.get()].push_back(DirMergeSource{&sub, dfj, owj, flt});
        }
      }

      if (anyValid) {
        struct ShardJob
        {
          MergedDir* dst = nullptr;
          std::vector<DirMergeSource> srcs;
        };
        std::vector<ShardJob> jobs;
        jobs.reserve(topWork.size() + 256);
        std::vector<MergedDir*> shardedParents;

        for (auto& kv : topWork) {
          MergedDir* topDst = kv.first;
          auto& srcs        = kv.second;
          if (srcs.size() >= 32) {
            shardedParents.push_back(topDst);
            std::unordered_map<MergedDir*, std::vector<DirMergeSource>> lvl1Work;
            for (const auto& s : srcs) {
              const bool checkInv = s.src->hasInverseFiles;
              for (const ScannedFile& sf : s.src->files) {
                const std::string_view nv(sf.nameU8);
                if (s.filterSkips && skipSuffixFast(nv, skipSuffixes))
                  continue;
                const bool inv = checkInv && shouldAddToInverseTree(nv);
                if (inv)
                  topDst->hasInverseFiles = true;
                auto [it, inserted] = topDst->map.try_emplace(nv);
                MergedChild& c      = it->second;
                if (inserted) {
                  c.name = nv;
                } else if (c.isInverse && c.srcPrefix) {
                  topDst->extraInverse.push_back({c.srcPrefix, c.targetName});
                  topDst->hasInverseFiles = true;
                }
                c.targetName = nv;
                c.srcPrefix  = &s.src->sourcePrefixU8;
                c.flags      = 0;
                c.stat       = sf.stat;
                c.isDir      = false;
                c.isInverse  = inv;
              }
              for (const ScannedDir& sub : s.src->subdirs) {
                const std::string_view nv(sub.nameU8);
                if (s.filterSkips && skipDirFast(nv, skipDirs))
                  continue;
                auto [it, inserted] = topDst->map.try_emplace(nv);
                MergedChild& c      = it->second;
                if (inserted) {
                  c.name         = nv;
                  c.srcPrefix    = &sub.sourcePrefixU8;
                  c.flags        = static_cast<usvfs::shared::TreeFlags>(s.dirFlags | ush::FLAG_DIRECTORY);
                  c.stat         = sub.stat;
                  c.isDir        = true;
                  c.overwriteDir = s.overwriteDir;
                  c.sub          = std::make_unique<MergedDir>();
                } else {
                  if (s.overwriteDir) {
                    if (c.isInverse && c.srcPrefix) {
                      topDst->extraInverse.push_back({c.srcPrefix, c.targetName});
                      topDst->hasInverseFiles = true;
                    }
                    c.srcPrefix    = &sub.sourcePrefixU8;
                    c.flags        = static_cast<usvfs::shared::TreeFlags>(s.dirFlags | ush::FLAG_DIRECTORY);
                    c.stat         = sub.stat;
                    c.isDir        = true;
                    c.isInverse    = false;
                    c.overwriteDir = true;
                  }
                  if (!c.sub)
                    c.sub = std::make_unique<MergedDir>();
                }
                lvl1Work[c.sub.get()].push_back(
                    DirMergeSource{&sub, s.dirFlags, s.overwriteDir, s.filterSkips});
              }
            }
            for (auto& lkv : lvl1Work) {
              jobs.push_back(ShardJob{lkv.first, std::move(lkv.second)});
            }
          } else {
            jobs.push_back(ShardJob{topDst, std::move(srcs)});
          }
        }

        std::sort(jobs.begin(), jobs.end(), [](const ShardJob& a, const ShardJob& b) {
          return a.srcs.size() > b.srcs.size();
        });

        const std::size_t nWorkers = std::min<std::size_t>(jobs.size(), 8);
        std::atomic<std::size_t> nextJob{0};
        auto runJobs = [&]() {
          for (;;) {
            const std::size_t k = nextJob.fetch_add(1, std::memory_order_relaxed);
            if (k >= jobs.size())
              break;
            auto& job = jobs[k];
            for (const auto& s : job.srcs) {
              mergeScannedDir(*job.dst, *s.src, s.dirFlags, s.overwriteDir,
                              s.filterSkips, skipDirs, skipSuffixes);
            }
            sortMergedDir(*job.dst);
          }
        };
        if (nWorkers <= 1) {
          runJobs();
        } else {
          std::vector<std::thread> wth;
          wth.reserve(nWorkers);
          ThreadJoinGuard mergeJoinGuard{wth};
          for (std::size_t t = 0; t < nWorkers; ++t)
            wth.emplace_back(runJobs);
        }

        for (MergedDir* pd : shardedParents) {
          pd->sorted.reserve(pd->map.size());
          for (auto& kv : pd->map) {
            if (kv.second.sub && kv.second.sub->hasInverseFiles) {
              pd->hasInverseFiles = true;
            }
            pd->sorted.push_back(&kv.second);
          }
          std::sort(pd->sorted.begin(), pd->sorted.end(),
                    [](const MergedChild* a, const MergedChild* b) {
                      return FastCILess{}(a->name, b->name);
                    });
        }
        merged.sorted.reserve(merged.map.size());
        for (auto& kv : merged.map) {
          if (kv.second.sub && kv.second.sub->hasInverseFiles) {
            merged.hasInverseFiles = true;
          }
          merged.sorted.push_back(&kv.second);
        }
        std::sort(merged.sorted.begin(), merged.sorted.end(),
                  [](const MergedChild* a, const MergedChild* b) {
                    return FastCILess{}(a->name, b->name);
                  });

        const auto ts1 = std::chrono::steady_clock::now();
        mergeMs += std::chrono::duration_cast<std::chrono::milliseconds>(ts1 - tm0).count();

        std::size_t mergedNodeCount = 0;
        std::size_t mergedStrBytes  = 0;
        std::size_t mergedEntries   = 0;
        countMergedDirStats(merged, mergedNodeCount, mergedStrBytes, mergedEntries);

        for (;;) {
          try {
            if (table.get() != cachedRoot) {
              destNodeCache.clear();
              cachedRoot = table.get();
            }
            if (!assertPathExists(table, op.destination.c_str())) {
              break;
            }
            auto added = table.addDirectory(
                op.destination, usvfs::RedirectionDataLocal(*lastDestSrc), lastDestFlags,
                anyOverwriteDest);
            if (table.get() != cachedRoot) {
              destNodeCache.clear();
              cachedRoot = table.get();
            }
            usvfs::RedirectionTree::NodeT* destNode = added.get().get();
            if (!destNode) {
              destNode = table->findNode(bfs::path(op.destination)).get().get();
            }
            if (!destNode) {
              break;
            }
            destNodeCache[op.destination] = destNode;
            auto itPref                   = destPrefixCache.find(op.destination);
            if (itPref == destPrefixCache.end()) {
              std::string dp = wideToUtf8Fast(op.destination.c_str(),
                                              static_cast<int>(op.destination.size()));
              dp.push_back('\\');
              itPref = destPrefixCache.emplace(op.destination, std::move(dp)).first;
            }
            const bool emptyDest = (destNode->numNodes() == 0);
            if (emptyDest) {
              table.beginBulkNodes(mergedNodeCount, mergedStrBytes + 4096, mergedEntries);
            }
            emitMergedDirToShm(table, invTable, destNode, itPref->second, merged,
                               emptyDest, tmpTarget);
            table.endBulkNodes();
            break;
          } catch (const bip::bad_alloc&) {
            table.endBulkNodes();
            table.grow();
            destNodeCache.clear();
            cachedRoot = table.get();
          }
        }
        const auto te1 = std::chrono::steady_clock::now();
        emitMs += std::chrono::duration_cast<std::chrono::milliseconds>(te1 - ts1).count();
      }
      keepMergedForAsyncFree.push_back(std::move(mergedPtr));
      i = runEnd - 1;
      continue;
    }

    const auto& sr = scanned[i];
    if (!sr.valid) {
      continue;
    }

    const usvfs::shared::TreeFlags dirFlags =
        ush::FLAG_DIRECTORY | convertRedirectionFlags(op.flags);
    const bool overwriteDir = (op.flags & LINKFLAG_CREATETARGET) != 0;

    for (;;) {
      try {
        if (table.get() != cachedRoot) {
          destNodeCache.clear();
          cachedRoot = table.get();
        }

        usvfs::RedirectionTree::NodeT* destNode = nullptr;
        auto itNode                             = destNodeCache.find(op.destination);
        if (itNode != destNodeCache.end()) {
          destNode = itNode->second;
          if (overwriteDir) {
            table.addDirectory(op.destination,
                               usvfs::RedirectionDataLocal(sr.root.sourcePrefixU8),
                               dirFlags, true);
            if (table.get() != cachedRoot) {
              destNodeCache.clear();
              cachedRoot = table.get();
              destNode   = table->findNode(bfs::path(op.destination)).get().get();
              if (destNode) {
                destNodeCache.emplace(op.destination, destNode);
              }
            }
          }
        } else {
          if (!assertPathExists(table, op.destination.c_str())) {
            break;
          }
          auto added = table.addDirectory(
              op.destination, usvfs::RedirectionDataLocal(sr.root.sourcePrefixU8),
              dirFlags, overwriteDir);
          if (table.get() != cachedRoot) {
            destNodeCache.clear();
            cachedRoot = table.get();
          }
          destNode = added.get().get();
          if (!destNode) {
            destNode = table->findNode(bfs::path(op.destination)).get().get();
          }
          if (!destNode) {
            break;
          }
          destNodeCache.emplace(op.destination, destNode);
        }

        auto itPref = destPrefixCache.find(op.destination);
        if (itPref == destPrefixCache.end()) {
          std::string dp = wideToUtf8Fast(op.destination.c_str(),
                                          static_cast<int>(op.destination.size()));
          dp.push_back('\\');
          itPref = destPrefixCache.emplace(op.destination, std::move(dp)).first;
        }

        insertScannedDirIntoTree(table, invTable, destNode, itPref->second, sr.root,
                                 dirFlags, overwriteDir, tmpTarget, sr.fromPreScan,
                                 skipDirs, skipSuffixes);
        break;
      } catch (const bip::bad_alloc&) {
        table.grow();
        destNodeCache.clear();
        cachedRoot = table.get();
      }
    }
  }

  context->updateParameters();

  const auto tEnd = std::chrono::steady_clock::now();
  const auto scanMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(tScan - t0).count();
  const auto prefMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(tPrefault - tScan).count();
  const auto insertMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(tEnd - tScan).count();
  const auto [shmTotal, shmFree] = table.shmStats();
  if (auto log = spdlog::get("usvfs")) {
    log->info(
        "parallel bulk link: {} dirs ({} total ops, {} scanned nodes): scan={} ms, "
        "insert={} ms (prefault={} merge+sort={} emit={}), shmUsed={}/{} MiB",
        dirIndices.size(), ops.size(), totalNodes, scanMs, insertMs, prefMs, mergeMs,
        emitMs, (shmTotal - shmFree) / (1024 * 1024), shmTotal / (1024 * 1024));
  }

  if (dirIndices.size() >= 64) {
    deferFreeOffCriticalPath(keepMergedForAsyncFree, scanned, ops);
  }
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
  usvfs::mo2accel::onBulkLinkFinished(preScanHits, preScanMisses, preScanBgMs);
#else
  (void)preScanHits;
  (void)preScanMisses;
  (void)preScanBgMs;
#endif
}

BOOL WINAPI usvfsVirtualLinkFile(LPCWSTR source, LPCWSTR destination,
                                 unsigned int flags)
{
  if (!isParallelLinkDisabled() &&
      (flags & (LINKFLAG_FAILIFEXISTS | LINKFLAG_FAILIFSKIPPED)) == 0) {
    std::scoped_lock lk(g_pendingMutex);
    if (!g_pendingLinks.empty()) {
      g_pendingLinks.push_back(
          {false, source ? source : L"", destination ? destination : L"", flags});
      return TRUE;
    }
  }
  flushPendingLinks();
  return virtualLinkFileSync(source, destination, flags);
}

BOOL WINAPI usvfsVirtualLinkDirectoryStatic(LPCWSTR source, LPCWSTR destination,
                                            unsigned int flags)
{
  if (!isParallelLinkDisabled() && (flags & LINKFLAG_RECURSIVE) != 0 &&
      (flags & (LINKFLAG_FAILIFEXISTS | LINKFLAG_FAILIFSKIPPED)) == 0 && source &&
      destination) {
    std::scoped_lock lk(g_pendingMutex);
    if (g_pendingLinks.empty() && context) {
      if (!assertPathExists(context->redirectionTable(), destination)) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return FALSE;
      }
    }
    g_pendingLinks.push_back({true, source, destination, flags});
    return TRUE;
  }
  flushPendingLinks();
  return virtualLinkDirectoryStaticSync(source, destination, flags);
}

BOOL WINAPI usvfsCreateProcessHooked(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                     LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                     LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                     BOOL bInheritHandles, DWORD dwCreationFlags,
                                     LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
                                     LPSTARTUPINFOW lpStartupInfo,
                                     LPPROCESS_INFORMATION lpProcessInformation)
{
  flushPendingLinks();
  BOOL susp   = dwCreationFlags & CREATE_SUSPENDED;
  DWORD flags = dwCreationFlags | CREATE_SUSPENDED;

  BOOL blacklisted = context->executableBlacklisted(lpApplicationName, lpCommandLine);

  BOOL res = CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                            lpThreadAttributes, bInheritHandles, flags, lpEnvironment,
                            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
  if (!res) {
    spdlog::get("usvfs")->error("failed to spawn {}",
                                ush::string_cast<std::string>(lpCommandLine));
    return FALSE;
  }

  if (!blacklisted) {
    std::wstring applicationDirPath = winapi::wide::getModuleFileName(dllModule);
    boost::filesystem::path p(applicationDirPath);
    try {
      usvfs::injectProcess(p.parent_path().wstring(), context->callParameters(),
                           *lpProcessInformation);
    } catch (const std::exception& e) {
      spdlog::get("usvfs")->error("failed to inject: {}", e.what());
      logExtInfo(e, LogLevel::Error);
      ::TerminateProcess(lpProcessInformation->hProcess, 1);
      ::SetLastError(ERROR_INVALID_PARAMETER);
      return FALSE;
    }
  }

  if (!susp) {
    ResumeThread(lpProcessInformation->hThread);
  }

  return TRUE;
}

BOOL WINAPI usvfsCreateVFSDump(LPSTR buffer, size_t* size)
{
  flushPendingLinks();
  assert(size != nullptr);
  std::ostringstream output;
  usvfs::shared::dumpTree(output, *context->redirectionTable().get());
  std::string str = output.str();
  if ((buffer != NULL) && (*size > 0)) {
    strncpy_s(buffer, *size, str.c_str(), _TRUNCATE);
  }
  bool success = *size >= str.length();
  *size        = str.length();
  return success ? TRUE : FALSE;
}

VOID WINAPI usvfsBlacklistExecutable(LPCWSTR executableName)
{
  context->blacklistExecutable(executableName);
}

VOID WINAPI usvfsClearExecutableBlacklist()
{
  context->clearExecutableBlacklist();
}

VOID WINAPI usvfsAddSkipFileSuffix(LPCWSTR fileSuffix)
{
  flushPendingLinks();
  context->addSkipFileSuffix(fileSuffix);
}

VOID WINAPI usvfsClearSkipFileSuffixes()
{
  flushPendingLinks();
  context->clearSkipFileSuffixes();
}

VOID WINAPI usvfsAddSkipDirectory(LPCWSTR directory)
{
  flushPendingLinks();
  context->addSkipDirectory(directory);
}

VOID WINAPI usvfsClearSkipDirectories()
{
  flushPendingLinks();
  context->clearSkipDirectories();
}

VOID WINAPI usvfsForceLoadLibrary(LPCWSTR processName, LPCWSTR libraryPath)
{
  context->forceLoadLibrary(processName, libraryPath);
}

VOID WINAPI usvfsClearLibraryForceLoads()
{
  context->clearLibraryForceLoads();
}

VOID WINAPI usvfsPrintDebugInfo()
{
  flushPendingLinks();
  spdlog::get("usvfs")->warn("===== debug {} =====",
                             context->redirectionTable().shmName());
  void* buffer      = nullptr;
  size_t bufferSize = 0;
  context->redirectionTable().getBuffer(buffer, bufferSize);
  std::ostringstream temp;
  for (size_t i = 0; i < bufferSize; ++i) {
    temp << std::hex << std::setfill('0') << std::setw(2)
         << (unsigned)reinterpret_cast<char*>(buffer)[i] << " ";
    if ((i % 16) == 15) {
      spdlog::get("usvfs")->info("{}", temp.str());
      temp.str("");
      temp.clear();
    }
  }
  if (!temp.str().empty()) {
    spdlog::get("usvfs")->info("{}", temp.str());
  }
  spdlog::get("usvfs")->warn("===== / debug {} =====",
                             context->redirectionTable().shmName());
}

const char* WINAPI usvfsVersionString()
{
  return USVFS_VERSION_STRING;
}

//
// DllMain
//

BOOL APIENTRY DllMain(HMODULE module, DWORD reasonForCall, LPVOID)
{
  switch (reasonForCall) {
  case DLL_PROCESS_ATTACH: {
    dllModule = module;
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
    usvfs::mo2accel::onDllProcessAttach();
#endif
  } break;
  case DLL_PROCESS_DETACH: {
#if defined(USVFS_ENABLE_MO2_252_ACCEL) && (defined(_M_X64) || defined(__x86_64__))
    usvfs::mo2accel::onDllProcessDetach();
#endif
    if (exceptionHandler)
      ::RemoveVectoredExceptionHandler(exceptionHandler);
  } break;
  case DLL_THREAD_ATTACH: {
  } break;
  case DLL_THREAD_DETACH: {
    HookLib::TrampolinePool::releaseThreadState();
  } break;
  }

  return TRUE;
}
