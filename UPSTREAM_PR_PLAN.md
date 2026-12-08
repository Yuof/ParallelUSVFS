# Upstream PR plan

The point of keeping `upstream/parallel-usvfs` clean is to get the portable fixes merged into `ModOrganizer2/usvfs`, and to replace the temporary MO2 2.5.2 binary patches with normal C++ in `ModOrganizer2/modorganizer`. Dropping one giant 2,000-line diff on maintainers rarely goes well, so this splits the work into small, reviewable PRs that each pay for themselves with a clear benchmark or bugfix.

## Part 1: `ModOrganizer2/usvfs` PRs from `upstream/parallel-usvfs`

Branch `upstream/parallel-usvfs` sits directly on upstream PR #99 commit `bd4bfc6`. It has no MO2 binary patches and no game-specific code. Four focused PRs cover the whole branch.

### 1. Compact shared-memory tree and cross-process locking

Touches `src/shared/shared_memory.h`, `src/shared/directory_tree.h`, `src/shared/tree_container.h`, `src/usvfs_dll/redirectiontree.h`, `src/usvfs_dll/hookcontext.cpp`, and `src/usvfs_dll/maptracker.h`.

This PR swaps per-node Boost `interprocess::map` red-black trees and `shared_ptr` control blocks for `SortedNodeVec`, 8-byte `IntrusiveNodePtr`, 24-byte `ShmStr`, and a 40-byte seqlock-protected `CachedFileStat`. All struct sizes and alignments are pinned by `static_assert` on both x86 and x64. It also versions the SHM header as `FastMeta_v1` with `magic` and `layoutVersion`, adds a bounded cross-process RW spinlock wired into `HookContext::readAccess` and `HookContext::writeAccess` with `WRITE_CONTEXT()` on `removeMapping()`, adds 3-slab bulk allocation with parallel `ensureMinSize()` prefaulting, and makes `TreeContainer::clear()` migrate to a fresh segment when `referenceCount > 1` so live slabs are never freed under another hooked process.

Verify with `shared_test_x64`, `shared_test_x86`, `usvfs_test_runner_x64` covering all four x64 and x86 cross-bitness scenarios, and repeated `clear()` plus rebuild cycles.

### 2. Deferred parallel bulk directory linking

Touches `src/usvfs_dll/bulk_scan.h` and `src/usvfs_dll/usvfs.cpp`.

This PR queues consecutive `usvfsVirtualLinkDirectoryStatic` calls and flushes them automatically before launching a process or producing a VFS dump. Mod directories scan in parallel via `FindFirstFileExW` with `FindExInfoBasic` and `FIND_FIRST_EX_LARGE_FETCH`, including reparse-point cycle detection and error propagation. Consecutive directory links to the same destination pre-merge and sort in RAM across sharded threads before emitting into shared memory in sorted order, keeping all overridden `.dll` and `.exe` inverse mappings and exact file-overwrites-directory behavior. `USVFS_NO_PARALLEL_LINK=1` turns it off at runtime.

Verify by diffing `usvfsCreateVFSDump` byte-for-byte against `USVFS_NO_PARALLEL_LINK=1` on both synthetic fixtures and a 3,792-mod real list.

### 3. Win32 TLS hook stack and runtime hook caches

Touches `src/usvfs_dll/hookcallcontext.cpp`, `src/usvfs_dll/fast_runtime.h`, `src/usvfs_dll/hooks/ntdll.cpp`, `src/usvfs_dll/hooks/kernel32.cpp`, and `src/usvfs_dll/hooks/directory_scan.cpp`.

This PR replaces the hook re-entrancy stack with a 32-bit bitmask in a Win32 `TlsAlloc()` slot that preserves `GetLastError()`, safe even on threads created before injection. On top of that, it adds `VfsRootFilter` synced via `structureEpoch`, `PhysicalRootCache` with automatic bypass on roots containing junctions or symlinks, `StatDirtyCache` plus `MappedSourceRootFilter` for direct physical writes into mapped mod roots, `CachedFileStat` synthesis inside `VirtualEntryReader::fill`, and `FastIniCache` for absolute drive-letter `GetPrivateProfileStringA` and `GetPrivateProfileStringW` calls. `USVFS_NO_FAST_RUNTIME=1` and `USVFS_NO_STAT_CACHE=1` opt out cleanly.

Verify with `usvfs_test_runner_x64`, `usvfs_global_test_runner_x64`, `usvfs_global_test_runner_x86`, `tvfs_test_x64`, and `scripts/test_fastusvfs_regression.py`.

### 4. Packaging and multi-process regression tests

Touches `CMakeLists.txt` and `scripts/test_fastusvfs_regression.py`.

Installs `LICENSE` and `licenses/` during CMake install and adds the automated multi-process regression script covering dump parity, slab reclamation, write-heavy tool patterns, direct physical mod writes, Win32 INI edge cases, `\\?\UNC\` paths, junctions, and PE export plus Release CRT verification.

## Part 2: `ModOrganizer2/modorganizer` PRs to retire `mo2_252_accel.cpp`

Every MO2 patch in `src/usvfs_dll/mo2_252_accel.cpp` exists only because MO2 2.5.2 is already compiled and shipped. Replacing them in MO2's own C++ source is much cleaner and takes surprisingly little code.

### 1. Replace `DirectoryRefresher` 1 ms spin-polls with a condition variable

Replaces `Mo2PollYield` at `ModOrganizer.exe+0x5DFA0`.

In MO2 2.5.2, `DirectoryRefresher` worker threads call `std::this_thread::sleep_for(1ms)` in a loop when waiting for a free buffer or handle from the pool. Under Windows' default 15.6 ms timer resolution, every 1 ms sleep stretches to roughly 15.6 ms, burning 3.5 to 5.0 seconds of wall time across 16 workers at startup. Replacing those retry loops with a `std::mutex` and `std::condition_variable`, or a C++20 `std::counting_semaphore`, signaled when a buffer returns to the pool eliminates the stall without touching `timeBeginPeriod(1)`.

### 2. Read `meta.ini` in parallel and stop reopening it in `ModInfoRegular::iniTweaks()`

Replaces `Mo2FastMeta` at `ModOrganizer.exe+0x16F360`.

During startup, MO2 opens `meta.ini` synchronously via `QSettings` on the main thread for every installed mod, and opens it again inside `iniTweaks()`. Across 3,792 mods, that costs 2 to 3 seconds of UI stall. Reading `meta.ini` files on a worker pool during mod-list load, and caching whether `[INI%20Tweaks]` or `[INI Tweaks]` is present during `readMeta()`, removes the duplicate opens completely.

### 3. Hand `DirectoryRefresher`'s scan directly into USVFS linking

Replaces `PreScan` and `Mo2FastDirRefresh` at `ModOrganizer.exe+0x9F820`.

Right now MO2 walks every enabled mod folder once in `DirectoryRefresher` to build its `DirectoryEntry` tree, then throws that work away when launching a program so USVFS has to walk all 3,792 folders a second time. Adding an optional batch-link API in USVFS that accepts an already-refreshed tree from MO2, paired with a directory-change watcher token so modified mods rescan cleanly, avoids the duplicate disk walk without any pre-scan staleness window.

### 4. Fast path for dotted version strings in `uibase!VersionInfo::parse`

Replaces `Mo2FastVersion` in `uibase.dll`.

MO2 parses tens of thousands of mod and plugin version strings on startup via `QRegularExpression` inside `MOBase::VersionInfo::parse`. Handling simple dotted numeric versions (like `1.2.3` or `1.0.0.4`) with a small manual scan before falling back to the regex saves ~0.5 s on a ~4,000-mod list.

## What should stay out of MO2 and USVFS

`ReShadePebFastCheck` belongs as a fix in [crosire/reshade](https://github.com/crosire/reshade) so ReShade checks loaded modules directly without repeated path normalization on every DLL load. `SkseDllPrefetch` is Skyrim SE specific I/O warm-up and belongs in an SKSE plugin or launcher helper, not in a general virtual filesystem library.
