# Parallel USVFS

Parallel USVFS is my performance fork of [ModOrganizer2/usvfs](https://github.com/ModOrganizer2/usvfs), built on top of upstream PR #99 at commit `bd4bfc6`. It cuts VFS link time, Mod Organizer 2 startup time, and runtime hook overhead on huge modlists without changing how the virtual filesystem behaves.

Stock USVFS works fine on a 100-mod load order. On a 3,792-mod Skyrim SE list like Nolvus Awakening 6.0.22, with 569,628 virtual entries, it spends 11 to 14 seconds just building the VFS tree and another 6 to 8 seconds of CPU inside `SkyrimSE.exe` walking red-black trees and calling the kernel for loose files that do not exist. Parallel USVFS brings the offline 3,792-mod link down to 0.90 seconds with a byte-for-byte identical VFS dump, drops pure USVFS CPU inside `SkyrimSE.exe` under 1 second, and cuts MO2 2.5.2 startup plus linking from 22 to 24 seconds down to 5.8 to 6.5 seconds. On LoreRim AE 1.6.1170, direct back-to-back testing against stock USVFS 0.5.6.1 cut click-to-main-menu from 82.0 seconds down to 54.9 seconds.

## Branches

I kept the portable USVFS changes completely separate from the MO2 2.5.2 binary patches so the core work can go straight upstream.

- `upstream/parallel-usvfs` holds the portable USVFS rewrite. No MO2 binary patches, no ReShade hooks, no Skyrim code. It builds for both x64 and x86.
- `parallel-usvfs-mo2-2.5.2` sits on top of `upstream/parallel-usvfs` and adds `src/usvfs_dll/mo2_252_accel.h` and `src/usvfs_dll/mo2_252_accel.cpp`. That module stays compiled out unless you pass `-DUSVFS_ENABLE_MO2_252_ACCEL=ON` on an x64 build, and every feature inside it has an environment-variable kill switch.
- `upstream-pr99` points at the exact `bd4bfc6` base commit so diffs stay easy to inspect.

## What changed

### Compact shared-memory tree

Stock USVFS stores every virtual node in Boost `interprocess::map` red-black trees with per-node `shared_ptr` control blocks. Linking half a million files triggers millions of small `rbtree_best_fit` shared-memory allocations and scatters pointer chases across memory.

Parallel USVFS replaces those maps in `src/shared/directory_tree.h`, `src/shared/tree_container.h`, and `src/usvfs_dll/redirectiontree.h` with sorted contiguous vectors, 8-byte intrusive pointers, compact 24-byte shared-memory strings, and an embedded 40-byte `CachedFileStat` protected by a 3-state seqlock. Before bulk linking starts, `ensureMinSize()` pre-sizes and prefaults shared memory across worker threads, then carves nodes, child arrays, and strings out of three contiguous slabs.

Because the internal shared-memory layout changed, the metadata block is versioned as `FastMeta_v1` with magic `0x46555356` and `layoutVersion = 1`. Mixing Parallel USVFS with a stock DLL fails cleanly instead of reading garbage. Cross-process tree mutations run under a bounded reader-writer spinlock in `TreeMeta` wired into `HookContext::readAccess` and `HookContext::writeAccess`, and `TreeContainer::clear()` migrates to a fresh shared-memory segment whenever other hooked processes still hold references to existing slabs.

### Parallel bulk linking

In `src/usvfs_dll/usvfs.cpp` and `src/usvfs_dll/bulk_scan.h`, consecutive `usvfsVirtualLinkDirectoryStatic` calls queue up and flush automatically when a process launches or when a caller asks for a dump or VFS metadata. Worker threads scan mod folders in parallel using `FindFirstFileExW` with `FindExInfoBasic` and `FIND_FIRST_EX_LARGE_FETCH`, tracking reparse-point file IDs so directory junction loops cannot trap the scanner.

When four or more consecutive directory links target the same destination, Parallel USVFS merges and sorts them in RAM across sharded worker threads before writing the final sorted arrays into shared memory in a single pass. Overridden `.dll` and `.exe` entries still go into the inverse tree, and file-overwrites-directory collisions match synchronous linking. Temporary merge buffers free on a pinned background thread after linking finishes.

### Runtime hook caches

Most of the runtime speed comes from `src/usvfs_dll/fast_runtime.h`, `src/usvfs_dll/hookcallcontext.cpp`, and the hooks in `ntdll.cpp`, `kernel32.cpp`, and `directory_scan.cpp`.

First, the hook re-entrancy stack is now a 32-bit bitmask in an explicit Win32 `TlsAlloc()` slot that preserves `GetLastError()`. Unlike C++ `thread_local`, a Win32 TLS slot works safely on threads that already existed before injection. `HookContext::readAccess` uses a shared Windows `SRWLOCK` with per-thread TLS re-entrancy tracking instead of an exclusive mutex, so concurrent file hooks across game and engine worker threads no longer serialize on each other.

Second, read-only `NtOpenFile`, `NtCreateFile`, `NtQueryAttributesFile`, and `NtQueryFullAttributesFile` calls hit a zero-allocation stack path. A lock-free atomic `VfsRootFilter` skips shared-memory lookups for paths outside every mapped subtree, and `PhysicalRootCache` snapshots mapped destination roots so probes for missing loose files and virtual-only directories return `NOT_FOUND` or redirect directly without extra kernel calls. Any root containing a reparse point or junction is skipped automatically so tools like RootBuilder keep working, and bounded auto-rescanning refreshes tiny physical roots cleanly if another process creates or deletes a file inside them.

Third, `GetFileAttributesW`, `GetFileAttributesExW`, `NtQueryAttributesFile`, `NtQueryFullAttributesFile`, and `NtQueryDirectoryFile` read file sizes, timestamps, and attributes straight from `CachedFileStat` while nothing has mutated the VFS, including synthesized `.` and `..` entries for purely virtual directories. `StatDirtyCache` uses a lock-free 2,048-bit basename Bloom filter to skip hash-set lookups on clean files. Writes, moves, copies, attribute changes, and deletions invalidate matching entries across processes via shared-memory epochs. Direct physical writes into a mapped mod folder, the pattern used by BodySlide or Synthesis, are caught by a UTF-8 `MappedSourceRootFilter` that invalidates the matching shared-memory nodes in place instead of turning off `CachedFileStat` for the whole VFS.

Finally, `FastIniCache` caches `GetPrivateProfileStringA` and `GetPrivateProfileStringW` reads for both absolute and relative paths (including UTF-8 BOM files) using exact Win32 parsing quirks, including first-section-wins and first-key-wins rules, with per-file local eviction and cross-process `iniEpoch` invalidation on INI writes.

### Optional MO2 2.5.2 and launch accelerators

When built with `-DUSVFS_ENABLE_MO2_252_ACCEL=ON`, `src/usvfs_dll/mo2_252_accel.cpp` targets a few stubborn bottlenecks outside USVFS itself. I am not crazy about runtime binary patches in general, so every patch here checks exact PE `TimeDateStamp`, `SizeOfImage`, and prologue bytes before touching anything, pins the DLL in memory, switches its trampoline to `PAGE_EXECUTE_READ`, and runs live parity checks that disable the optimization on any mismatch.

On `ModOrganizer.exe` 2.5.2, timestamp `0x66af392b` and image size `0x4d0000`, it fixes four startup stalls. `Mo2PollYield` replaces the 1 ms `sleep_for` spin-poll in `DirectoryRefresher` with `SwitchToThread` and a short `NtDelayExecution` wait. `Mo2FastMeta` scans `meta.ini` files in parallel at startup for both `[INI Tweaks]` and Qt6-escaped `[INI%20Tweaks]` so mods without tweaks skip repeated `QSettings` opens. `PreScan` and `Mo2FastDirRefresh` scan mod folders once in the background and replay that tree into MO2's first refresh pass, then reuse it for linking only if it is under 15 seconds old, has zero parity mismatches, and every mod folder's `LastWriteTime` is unchanged. `Mo2FastVersion` hooks `uibase.dll` `MOBase::VersionInfo::parse` (timestamp `0x66af3880`, image size `0x10a000`) to parse plain dotted version strings directly without regex overhead, falling back to the original parser on complex formats and checking live parity.

On `SkyrimSE.exe`, `ReShadePebFastCheck` checks ReShade `dxgi.dll` at timestamp `0x66e5a620` and image size `0x493000` by inspecting the PEB loader list instead of repeating full-path checks on every DLL load, falling back on non-ASCII names, 8.3 short names, or `..` segments. `SkseDllPrefetch` warms SKSE plugin DLLs, plugin configs, `Skyrim - Shaders.bsa` resolved through the VFS, and `enbcache` on background threads.

All of the MO2 2.5.2 patches belong in MO2 itself as regular C++. [UPSTREAM_PR_PLAN.md](UPSTREAM_PR_PLAN.md) lays out how to retire them cleanly.

## Benchmarks

Measured with warm OS cache against stock USVFS 0.5.6.1 on Windows 11 26300.

| Metric | Stock USVFS 0.5.6.1 | Parallel USVFS | Notes |
|---|---:|---:|---|
| LoreRim AE click to main menu | 82.0 s | 54.9 s | Direct A/B, 3,971 linked dirs, RootBuilder active, 27.1 s saved |
| LoreRim AE MO2 phase | 21.0 s | 11.4 s | VFS link and spawn alone dropped from 8.79 s to 0.45 s |
| Nolvus offline 3,792-mod VFS link | 11 to 14 s | 0.90 s | Exact dump match, 569,628 lines, 102,965,095 bytes, SHA-256 `2a888662da44c6c5431eeb6e07a8f11ef0a024a3767a353eafdbbfdb85fc930c` |
| Nolvus MO2 startup and VFS link, warm | 22.1 to 24.5 s | 5.8 to 6.5 s | Measured on MO2 2.5.2 with `USVFS_ENABLE_MO2_252_ACCEL=ON` |
| Pure USVFS CPU inside `SkyrimSE.exe` | 6 to 8 s | 0.75 to 0.97 s | 10 ms stack sampler across full Nolvus launch to main menu |

In v1.1.0, measured back-to-back against v1.0.0 on LoreRim 5.0.4.3 (MO2 2.5.2, `log_level=1`), total `usvfs_x64.dll` busy time across `SkyrimSE.exe` dropped from 12.25 s to 10.05 s (`hook_NtCreateFile` 3.15 s to 2.51 s, `hook_FindFirstFileExW` 1.85 s to 1.07 s, `hook_GetFileAttributesExW` 0.79 s to 0.10 s, OAR directory cache 3.02 s to 2.44 s), and `Mo2FastVersion` cut another ~0.5 s from MO2 startup (`mo2_game_plugin` to RootBuilder).

## Installation and rollback

Install both `usvfs_x64.dll` and `usvfs_x86.dll` together. Because the shared-memory tree layout changed to `FastMeta_v1`, leaving a stock `usvfs_x86.dll` next to Parallel USVFS `usvfs_x64.dll` breaks 32-bit executables launched through MO2.

1. Close Mod Organizer 2 and any running games or modding tools.
2. Open the folder containing `ModOrganizer.exe`.
3. Back up the four stock files: `usvfs_x64.dll`, `usvfs_x86.dll`, `usvfs_proxy_x64.exe`, and `usvfs_proxy_x86.exe`.
4. Copy the four replacement files from the release archive into that folder.
5. To roll back, close MO2, delete those four files, and restore your backups.

## Environment variable switches

Set any of these to `1` to turn off a single optimization without uninstalling.

| Variable | Effect |
|---|---|
| `USVFS_NO_PARALLEL_LINK=1` | Disables parallel bulk linking and uses synchronous linking |
| `USVFS_NO_FAST_RUNTIME=1` | Disables all runtime hook caches |
| `USVFS_NO_STAT_CACHE=1` | Disables `CachedFileStat` shortcuts only |
| `USVFS_NO_MO2_ACCEL=1` | Disables all MO2 2.5.2, ReShade, and Skyrim accelerators |
| `USVFS_NO_MO2_POLL_YIELD=1` | Disables the MO2 2.5.2 1 ms spin-poll patch |
| `USVFS_NO_MO2_FAST_META=1` | Disables parallel `meta.ini` and INI-tweak skipping |
| `USVFS_NO_MO2_FAST_DIR=1` | Disables startup `DirectoryRefresher` replay |
| `USVFS_NO_MO2_FAST_VERSION=1` | Disables fast `uibase.dll` `VersionInfo::parse` |
| `USVFS_NO_MO2_PRESCAN=1` | Disables background mod pre-scanning |
| `USVFS_NO_RESHADE_FASTCHECK=1` | Disables ReShade PEB fast check |
| `USVFS_NO_SKSE_PREFETCH=1` | Disables SkyrimSE SKSE DLL and config prefetch |

## Building from source

You need Visual Studio 2022 with MSVC v143, CMake 3.20 or newer, and vcpkg with `VCPKG_ROOT` set.

Portable x64 and x86 build without MO2 binary patches:

```powershell
cmake -S . -B build64 -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static-md `
  -DBUILD_TESTING=ON
cmake --build build64 --config Release --parallel

cmake -S . -B build32 -G "Visual Studio 17 2022" -A Win32 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x86-windows-static-md `
  -DBUILD_TESTING=ON
cmake --build build32 --config Release --parallel
```

MO2 2.5.2 accelerated x64 build from branch `parallel-usvfs-mo2-2.5.2`:

```powershell
cmake -S . -B build64 -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static-md `
  -DUSVFS_ENABLE_MO2_252_ACCEL=ON `
  -DBUILD_TESTING=ON
cmake --build build64 --config Release --parallel
```

Compiled binaries land in `lib/usvfs_x64.dll`, `lib/usvfs_x86.dll`, `bin/usvfs_proxy_x64.exe`, and `bin/usvfs_proxy_x86.exe`.

## Verification

Run the upstream suites and the regression script after building both architectures:

```powershell
.\test\bin\shared_test_x64.exe
.\test\bin\shared_test_x86.exe
.\test\bin\thooklib_test_x64.exe
.\test\bin\tinjectlib_test_x64.exe
.\test\bin\usvfs_global_test_runner_x64.exe
.\test\bin\usvfs_global_test_runner_x86.exe
.\test\bin\usvfs_test_runner_x64.exe
python scripts\test_fastusvfs_regression.py
```

One known quirk on Windows 11 build 26300: `tvfs_test_x64.exe` passes 181 of 182 tests. The lone failure, `NtQueryDirectoryFileMatchesVirtualEntriesLikeNtdll` matching pattern `<` against `.hidden`, is a pre-existing upstream PR #99 mismatch on Win11 26300 and reproduces identically with `USVFS_NO_FAST_RUNTIME=1`.

## License and source

Parallel USVFS is derived from [ModOrganizer2/usvfs](https://github.com/ModOrganizer2/usvfs), originally written by Sebastian Herbord and maintained by the Mod Organizer 2 Team, including the directory enumeration rewrite in PR #99 commit `bd4bfc6`.

Source code lives at [https://github.com/theosw/ParallelUSVFS](https://github.com/theosw/ParallelUSVFS). Everything is licensed under the GNU General Public License v3.0 or later with the GPLv3 Section 7 linking exception preserved verbatim from upstream. See `LICENSE` and `licenses/` for the full terms.
