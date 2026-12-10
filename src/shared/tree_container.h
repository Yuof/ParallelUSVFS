/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.
Modified by FastUSVFS contributors (2026): SHM pre-sizing, 3-slab bulk arena,
versioned FastMeta_v1 header, cross-process RW lock, and invalidation epochs.

This file is part of usvfs.
*/
#pragma once

#include "directory_tree.h"
#include "shared_memory.h"
#include <atomic>
#include <limits>
#include <thread>
#include <windows.h>

namespace usvfs::shared
{

// smart pointer to DirectoryTrees (only intended for top-level nodes). This
// will transparently switch to new shared memory regions in case they get
// reallocated
//
//
// reassign() is called from a variety of places when the current chunk of
// shared memory is full or is marked as being outdated; its job is to either
// find another chunk that may have been created by another process or to create
// a brand new one
//
//
// if there is only a single process hooked, it will slowly fill up the shared
// memory when adding files, eventually throw a bi::bad_alloc and end up in
// reassign(); a new block will be allocated, the data copied over, and the old
// block will be deallocated
//
//
// when multiple processes are involved, things are more complicated
//
// two processes A and B will start by using the same shared memory, but they
// have their own pointer to it that's local to the process (the `m_TreeMeta`
// member variable)
//
// so when process A fills up the shared memory and reallocates it, process B
// is still pointing to the old shared memory; only when process B does some
// operation that accesses the file tree will the pointer be checked and
// adjusted to point to the new shared memory
//
// in this example, when process A ran out of memory, it set `outdated` to
// `true` in the shared memory block, allocated a new one and copied the data
// over, but it did not deallocate the block because process B is still
// pointing to it
//
// when process B tries to access the block, it checks `outdated` (see get());
// if it's true, it means that it's pointing to an outdated shared memory block
// and must find the new one that process A created
//
// the new block is not necessarily the very next name, it is possible for
// process A to burn through a series of blocks quickly when adding a bunch of
// new files, and these blocks will all have been deallocated by the time
// process B tries to find the newest one
//
// so when a process sees its block as outdated, it will try to open a bunch of
// names until one exists that is not outdated; if it can't find the block
// (shouldn't happen), it will just create a new one
//
template <typename TreeT>
class TreeContainer
{
public:
  /**
   * @brief Constructor
   * @param SHMName name of the shared memory holding the tree. This should contain the
   * running number
   * @param size initial size in bytes of the container. since the tree is resized by
   * doubling this should be a power of two. 64k is supposed to be the page size on
   * windows so smaller allocations make little sense
   * @note size can't be too small. If initial allocations fail automatic growing won't
   * work
   */
  TreeContainer(const std::string& SHMName, size_t size = 64 * 1024)
      : m_TreeMeta(nullptr), m_SHMName(SHMName)
  {
    std::locale global_loc = std::locale();
    std::locale loc(global_loc, new fs::detail::utf8_codecvt_facet);
    fs::path::imbue(loc);

    // append _1 to the name if it doesn't end with _N already
    std::regex pattern(R"exp((.*_)(\d+))exp");
    std::smatch match;
    std::string shmName(m_SHMName.c_str());
    regex_match(shmName, match, pattern);

    if (match.size() != 3) {
      m_SHMName += "_1";
    }

    // creates a new memory block if this is the first process to run or attach
    // to an already existing one
    createOrOpen(m_SHMName, size);

    spdlog::get("usvfs")->info("attached to {0} with {1} nodes, size {2}", m_SHMName,
                               m_TreeMeta->tree->numNodesRecursive(),
                               byte_string(m_SHM->get_size()));
  }

  TreeContainer(const TreeContainer&)            = delete;
  TreeContainer& operator=(const TreeContainer&) = delete;

  ~TreeContainer()
  {
    if (unassign(m_SHM, m_TreeMeta)) {
      bi::shared_memory_object::remove(m_SHMName.c_str());
    }
  }

  /**
   * @return retrieve an allocator that can be used to create objects in this tree
   */
  VoidAllocatorT allocator() { return VoidAllocatorT(m_SHM->get_segment_manager()); }

  template <typename... Arguments>
  typename TreeT::DataT create(Arguments&&... args)
  {
    return typename TreeT::DataT(std::forward<Arguments>(args)..., allocator());
  }

  TreeT* operator->() { return get(); }

  /**
   * @return raw pointer to the managed tree
   */
  TreeT* get()
  {
    if (m_TreeMeta->outdated) {
      reassign();
    }

    return m_TreeMeta->tree.get();
  }

  /**
   * @return raw const pointer to the managed tree
   */
  const TreeT* get() const
  {
    if (m_TreeMeta->outdated) {
      // safe const_cast, TreeContainer are never created const
      const_cast<TreeContainer<TreeT>*>(this)->reassign();
    }

    return m_TreeMeta->tree.get();
  }

  bool isOutdated() const noexcept { return m_TreeMeta && m_TreeMeta->outdated; }

  void ensureCurrent()
  {
    if (m_TreeMeta && m_TreeMeta->outdated) {
      reassign();
    }
  }

  const TreeT* operator->() const { return get(); }

  /**
   * @return current name of the managed shared memory
   */
  std::string shmName() const { return m_SHMName; }

  void clear()
  {
    endBulkNodes();
    if (!m_TreeMeta->bulkSlabs.empty()) {
      bool soleUser = false;
      {
        bi::scoped_lock<bi::interprocess_mutex> lock(m_TreeMeta->mutex);
        soleUser = (m_TreeMeta->referenceCount <= 1);
      }
      if (!soleUser) {
        // Other hooked processes may still hold NodePtrT references into bulk slabs.
        // Migrate to a fresh empty SHM block so the old segment & slabs remain valid
        // until the last subscriber disconnects.
        createEmptyFreshBlock();
        return;
      }
    }
    m_TreeMeta->tree->clear();
    if (auto* mgr = m_SHM ? m_SHM->get_segment_manager() : nullptr) {
      for (const auto& slab : m_TreeMeta->bulkSlabs) {
        if (slab) {
          mgr->deallocate(slab.get());
        }
      }
    }
    m_TreeMeta->bulkSlabs.clear();
    bumpIniEpoch();
    bumpPhysRootEpoch();
    bumpStatDirtyEpoch();
    m_TreeMeta->physicalWriteStatEpoch.store(0, std::memory_order_release);
    bumpStructureEpoch();
  }

  // Bounded cross-process RW spinlock on TreeMeta for SortedNodeVec mutation safety.
  bool lockShared(DWORD timeoutMs = 100) const noexcept
  {
    if (!m_TreeMeta) {
      return false;
    }
    constexpr std::uint32_t kWriterBit = 0x80000000u;
    const ULONGLONG deadline           = ::GetTickCount64() + timeoutMs;
    for (;;) {
      std::uint32_t cur = m_TreeMeta->rwLock.load(std::memory_order_acquire);
      if ((cur & kWriterBit) == 0 && cur < (kWriterBit - 1)) {
        if (m_TreeMeta->rwLock.compare_exchange_weak(
                cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
          return true;
        }
        continue;
      }
      if (::GetTickCount64() >= deadline) {
        return false;
      }
      ::SwitchToThread();
    }
  }

  void unlockShared() const noexcept
  {
    unlockSharedMeta(m_TreeMeta);
  }

  bool lockExclusive(DWORD timeoutMs = 100) const noexcept
  {
    if (!m_TreeMeta) {
      return false;
    }
    constexpr std::uint32_t kWriterBit = 0x80000000u;
    const ULONGLONG deadline           = ::GetTickCount64() + timeoutMs;
    for (;;) {
      std::uint32_t expected = 0;
      if (m_TreeMeta->rwLock.compare_exchange_weak(
              expected, kWriterBit, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        return true;
      }
      if (::GetTickCount64() >= deadline) {
        return false;
      }
      ::SwitchToThread();
    }
  }

  void unlockExclusive() const noexcept
  {
    unlockExclusiveMeta(m_TreeMeta);
  }

  // Re-entrant per-process cross-process RW lock helpers (called under HookContext::m_Mutex).
  void enterRead(DWORD timeoutMs = 100) const noexcept
  {
    if (m_rwWriteDepth == 0 && m_rwReadDepth == 0) {
      if (lockShared(timeoutMs)) {
        m_rwHeldMode = 1;
      }
    }
    ++m_rwReadDepth;
  }

  void leaveRead() const noexcept
  {
    if (m_rwReadDepth > 0) {
      --m_rwReadDepth;
    }
    if (m_rwReadDepth == 0 && m_rwWriteDepth == 0 && m_rwHeldMode == 1) {
      unlockSharedMeta(m_TreeMeta);
      m_rwHeldMode = 0;
    }
  }

  void enterWrite(DWORD timeoutMs = 100) const noexcept
  {
    if (m_rwWriteDepth == 0) {
      if (m_rwHeldMode == 1) {
        unlockSharedMeta(m_TreeMeta);
        m_rwHeldMode = 0;
      }
      if (lockExclusive(timeoutMs)) {
        m_rwHeldMode = 2;
      }
    }
    ++m_rwWriteDepth;
  }

  void leaveWrite(DWORD timeoutMs = 100) const noexcept
  {
    if (m_rwWriteDepth > 0) {
      --m_rwWriteDepth;
    }
    if (m_rwWriteDepth == 0) {
      if (m_rwHeldMode == 2) {
        if (m_rwReadDepth > 0) {
          if (m_TreeMeta) {
            m_TreeMeta->rwLock.store(1u, std::memory_order_release);
          }
          m_rwHeldMode = 1;
        } else {
          unlockExclusiveMeta(m_TreeMeta);
          m_rwHeldMode = 0;
        }
      } else if (m_rwReadDepth > 0 && m_rwHeldMode == 0) {
        if (lockShared(timeoutMs)) {
          m_rwHeldMode = 1;
        }
      }
    }
  }

  std::uint64_t physicalWriteStatEpoch() const noexcept
  {
    return m_TreeMeta
               ? m_TreeMeta->physicalWriteStatEpoch.load(std::memory_order_acquire)
               : 0;
  }

  void bumpPhysicalWriteStatEpoch() const noexcept
  {
    if (m_TreeMeta) {
      m_TreeMeta->physicalWriteStatEpoch.fetch_add(1, std::memory_order_release);
    }
  }

  std::uint64_t structureEpoch() const noexcept
  {
    return m_TreeMeta ? m_TreeMeta->structureEpoch.load(std::memory_order_acquire) : 0;
  }

  void bumpStructureEpoch() const noexcept
  {
    if (m_TreeMeta) {
      m_TreeMeta->structureEpoch.fetch_add(1, std::memory_order_release);
    }
  }

  std::uint64_t iniEpoch() const noexcept
  {
    return m_TreeMeta ? m_TreeMeta->iniEpoch.load(std::memory_order_acquire) : 0;
  }

  std::uint64_t physRootEpoch() const noexcept
  {
    return m_TreeMeta ? m_TreeMeta->physRootEpoch.load(std::memory_order_acquire) : 0;
  }

  std::uint64_t statDirtyEpoch() const noexcept
  {
    return m_TreeMeta ? m_TreeMeta->statDirtyEpoch.load(std::memory_order_acquire) : 0;
  }

  void bumpIniEpoch() const noexcept
  {
    if (m_TreeMeta) {
      m_TreeMeta->iniEpoch.fetch_add(1, std::memory_order_release);
    }
  }

  void bumpPhysRootEpoch() const noexcept
  {
    if (m_TreeMeta) {
      m_TreeMeta->physRootEpoch.fetch_add(1, std::memory_order_release);
    }
  }

  void bumpStatDirtyEpoch() const noexcept
  {
    if (m_TreeMeta) {
      m_TreeMeta->statDirtyEpoch.fetch_add(1, std::memory_order_release);
    }
  }

  /**
   * @brief add a new file to the tree
   *
   * @param name name of the file, expected to be relative to this directory
   * @param data the file data to attach
   * @param flags flags for this files
   * @param overwrite if true, the new leaf will overwrite an existing one that compares
   *as "equal"
   * @return pointer to the new node or a null ptr
   **/
  template <typename T>
  typename TreeT::NodePtrT addFile(const fs::path& name, const T& data,
                                   TreeFlags flags = 0, bool overwrite = true,
                                   bool bumpEpoch = true)
  {
    for (;;) {
      DecomposablePath dp(name.string());

      try {
        auto r = addNode(m_TreeMeta->tree.get(), dp, data, overwrite, flags, allocator());
        if (bumpEpoch) {
          bumpStructureEpoch();
        }
        return r;
      } catch (const bi::bad_alloc&) {
      }

      reassign();
    }
  }

  /**
   * @brief add a new directory to the tree
   *
   * @param name name of the file, expected to be relative to this directory
   * @param data the file data to attach
   * @param flags flags for this files
   * @param overwrite if true, the new leaf will overwrite an existing one that compares
   *as "equal"
   * @return pointer to the new node or a null ptr
   **/
  template <typename T>
  typename TreeT::NodePtrT addDirectory(const fs::path& name, const T& data,
                                        TreeFlags flags = 0, bool overwrite = true,
                                        bool bumpEpoch = true)
  {
    for (;;) {
      DecomposablePath dp(name.string());

      try {
        auto r = addNode(m_TreeMeta->tree.get(), dp, data, overwrite,
                         flags | FLAG_DIRECTORY, allocator());
        if (bumpEpoch) {
          bumpStructureEpoch();
        }
        return r;
      } catch (const bi::bad_alloc&) {
      }

      reassign();
    }
  }

  void getBuffer(void*& buffer, size_t& bufferSize) const
  {
    buffer     = m_SHM->get_address();
    bufferSize = m_SHM->get_size();
  }

  // Pre-grow shared memory to at least minBytes in a single allocation to avoid repeated
  // power-of-two deep copies when bulk-loading large modlists.
  void ensureMinSize(size_t minBytes)
  {
    if (m_TreeMeta->outdated) {
      reassign();
    }
    if (m_SHM->get_size() >= minBytes) {
      return;
    }
    size_t newSize = m_SHM->get_size();
    // Cap at 1 GiB so all signed 32-bit offsets in OffsetPtrT stay well within range.
    constexpr size_t kMaxPrealloc = static_cast<size_t>(1024) * 1024 * 1024;
    while (newSize < minBytes && newSize < kMaxPrealloc) {
      newSize *= 2;
    }
    if (newSize <= m_SHM->get_size()) {
      return;
    }
    std::vector<std::string> deadSHMNames;
    const std::string nextName = followupName(m_SHMName);
    SharedMemoryT* shm         = createSHM(nextName, newSize);
    while (!shm && newSize > m_SHM->get_size() * 2) {
      newSize /= 2;
      shm = createSHM(nextName, newSize);
    }
    if (!shm) {
      return;
    }
    // Pre-fault SHM pages in parallel across worker threads BEFORE publishing the
    // successor so other processes never attach to an uninitialized segment.
    const size_t freeNow = shm->get_free_memory();
    const size_t touchBytes =
        std::min(minBytes, freeNow > (4u << 20) ? (freeNow - (4u << 20)) : 0);
    if (touchBytes >= (4u << 20)) {
      if (void* raw = shm->allocate(
              static_cast<SegmentManagerT::size_type>(touchBytes), std::nothrow)) {
        auto* p                      = static_cast<volatile char*>(raw);
        constexpr size_t kNumThreads = 8;
        const size_t chunk = (touchBytes / kNumThreads) & ~static_cast<size_t>(4095);
        std::vector<std::thread> ths;
        ths.reserve(kNumThreads);
        struct JoinGuard
        {
          std::vector<std::thread>& v;
          ~JoinGuard()
          {
            for (auto& t : v) {
              if (t.joinable())
                t.join();
            }
          }
        } guard{ths};
        try {
          for (size_t t = 0; t < kNumThreads; ++t) {
            const size_t start = t * chunk;
            const size_t end   = (t + 1 == kNumThreads) ? touchBytes : (start + chunk);
            ths.emplace_back([p, start, end]() noexcept {
              for (size_t off = start; off < end; off += 4096) {
                p[off] = 0;
              }
            });
          }
        } catch (...) {
          // JoinGuard joins already-started threads cleanly; partial prefault is harmless
        }
        for (auto& th : ths) {
          if (th.joinable())
            th.join();
        }
        shm->deallocate(raw);
      }
    }
    // Copy tree into new SHM and publish outdated flag only after copyTree succeeds.
    const auto deadSHMName = activateSHM(shm, nextName, true);
    if (deadSHMName) {
      deadSHMNames.push_back(*deadSHMName);
    }
    for (const std::string& name : deadSHMNames) {
      bi::shared_memory_object::remove(name.c_str());
    }
  }

  // Direct-parent insertion helpers (avoid root-to-leaf path parsing during bulk directory
  // linking). Caller must catch bi::bad_alloc, call grow(), and retry from a fresh parent ptr.
  void grow() { reassign(); }

  std::pair<size_t, size_t> shmStats() const
  {
    return {m_SHM->get_size(), m_SHM->get_free_memory()};
  }

  TreeT* addOrGetDirectDirectory(TreeT* parent, std::string_view name,
                                 std::string_view target, TreeFlags flags,
                                 bool overwrite)
  {
    const auto alloc = allocator();
    const typename TreeT::CILess cmp{};
    auto& nodes                        = parent->m_Nodes;
    typename TreeT::file_iterator hint = nodes.end();
    if (!nodes.empty()) {
      auto last = std::prev(nodes.end());
      if (!cmp(last->nameKey(), name)) {
        auto it = nodes.lower_bound(name);
        if (it != nodes.end() && !cmp(name, it->nameKey())) {
          TreeT* existing = it->second.get().get();
          if (overwrite) {
            dataAssignView(existing->m_Data, target);
            const TreeFlags bulkBit = existing->m_Flags & FLAG_BULK_OWNED;
            existing->m_Flags =
                static_cast<usvfs::shared::TreeFlags>(flags | FLAG_DIRECTORY | bulkBit);
          }
          return existing;
        }
        hint = it;
      }
    }
    TreeT* node       = createSubNode(alloc, name, flags | FLAG_DIRECTORY, target);
    auto newNode      = createSubPtr(node);
    newNode->m_Self   = typename TreeT::WeakPtrT(newNode);
    newNode->m_Parent = parent->m_Self;
    nodes.emplace_hint(hint, std::move(newNode));
    return node;
  }

  TreeT* addDirectFile(TreeT* parent, std::string_view name, std::string_view target,
                       TreeFlags flags, bool overwrite)
  {
    const auto alloc = allocator();
    const typename TreeT::CILess cmp{};
    auto& nodes                        = parent->m_Nodes;
    typename TreeT::file_iterator hint = nodes.end();
    if (!nodes.empty()) {
      auto last = std::prev(nodes.end());
      if (!cmp(last->nameKey(), name)) {
        auto it = nodes.lower_bound(name);
        if (it != nodes.end() && !cmp(name, it->nameKey())) {
          TreeT* existing = it->second.get().get();
          if (overwrite) {
            dataAssignView(existing->m_Data, target);
            const TreeFlags bulkBit = existing->m_Flags & FLAG_BULK_OWNED;
            existing->m_Flags = static_cast<usvfs::shared::TreeFlags>(flags | bulkBit);
          }
          return existing;
        }
        hint = it;
      }
    }
    TreeT* node       = createSubNode(alloc, name, flags, target);
    auto newNode      = createSubPtr(node);
    newNode->m_Self   = typename TreeT::WeakPtrT(newNode);
    newNode->m_Parent = parent->m_Self;
    nodes.emplace_hint(hint, std::move(newNode));
    return node;
  }

  // Pre-allocate 3 contiguous SHM slabs for bulk placement-new (nodes, strings, child arrays):
  // reduces hundreds of thousands of rbtree_best_fit SHM allocations to 3, tracked in TreeMeta
  // so clear() and SHM teardown deallocate them cleanly. Guards against 32-bit size_type truncation.
  void beginBulkNodes(size_t count, size_t strBytes = 0, size_t entryCount = 0)
  {
    m_BulkCur      = nullptr;
    m_BulkRem      = 0;
    m_BulkStrCur   = nullptr;
    m_BulkStrRem   = 0;
    m_BulkEntryCur = nullptr;
    m_BulkEntryRem = 0;
    constexpr size_t kMaxSlabBytes = static_cast<size_t>(1) << 30;  // 1 GiB (< uint32_t max)
    const size_t freeMem           = m_SHM ? m_SHM->get_free_memory() : 0;
    if (count > 0 && count <= kMaxSlabBytes / sizeof(TreeT)) {
      const size_t bytes = count * sizeof(TreeT);
      if (bytes <= freeMem) {
        if (void* raw = m_SHM->allocate(
                static_cast<SegmentManagerT::size_type>(bytes), std::nothrow)) {
          if (registerBulkSlab(raw)) {
            m_BulkCur = static_cast<TreeT*>(raw);
            m_BulkRem = count;
          }
        }
      }
    }
    if (strBytes > 0 && strBytes <= kMaxSlabBytes && strBytes <= m_SHM->get_free_memory()) {
      if (void* raw = m_SHM->allocate(
              static_cast<SegmentManagerT::size_type>(strBytes), std::nothrow)) {
        if (registerBulkSlab(raw)) {
          m_BulkStrCur = static_cast<char*>(raw);
          m_BulkStrRem = strBytes;
        }
      }
    }
    using EntryT = typename TreeT::NodeEntry;
    if (entryCount > 0 && entryCount <= kMaxSlabBytes / sizeof(EntryT)) {
      const size_t bytes = entryCount * sizeof(EntryT);
      if (bytes <= m_SHM->get_free_memory()) {
        if (void* raw = m_SHM->allocate(
                static_cast<SegmentManagerT::size_type>(bytes), std::nothrow)) {
          if (registerBulkSlab(raw)) {
            m_BulkEntryCur = static_cast<EntryT*>(raw);
            m_BulkEntryRem = entryCount;
          }
        }
      }
    }
  }

  void endBulkNodes() noexcept
  {
    m_BulkCur      = nullptr;
    m_BulkRem      = 0;
    m_BulkStrCur   = nullptr;
    m_BulkStrRem   = 0;
    m_BulkEntryCur = nullptr;
    m_BulkEntryRem = 0;
  }

  void reserveBulkChildren(TreeT* parent, size_t n)
  {
    if (n == 0)
      return;
    if (m_BulkEntryCur && m_BulkEntryRem >= n) {
      auto* ptr = m_BulkEntryCur;
      m_BulkEntryCur += n;
      m_BulkEntryRem -= n;
      parent->reserveNodesBulk(ptr, n);
    } else {
      parent->reserveNodes(n);
    }
  }

  // O(1) sorted-append variants for pre-merged, pre-sorted trees inserted into an empty parent.
  TreeT* appendDirectDirectory(TreeT* parent, std::string_view name,
                               std::string_view target, TreeFlags flags)
  {
    const auto alloc  = allocator();
    TreeT* node       = createBulkSubNode(alloc, name, flags | FLAG_DIRECTORY, target);
    auto newNode      = createSubPtr(node);
    newNode->m_Self   = typename TreeT::WeakPtrT(newNode);
    newNode->m_Parent = parent->m_Self;
    parent->m_Nodes.appendSorted(std::move(newNode));
    return node;
  }

  TreeT* appendDirectFile(TreeT* parent, std::string_view name, std::string_view target,
                          TreeFlags flags)
  {
    const auto alloc  = allocator();
    TreeT* node       = createBulkSubNode(alloc, name, flags, target);
    auto newNode      = createSubPtr(node);
    newNode->m_Self   = typename TreeT::WeakPtrT(newNode);
    newNode->m_Parent = parent->m_Self;
    parent->m_Nodes.appendSorted(std::move(newNode));
    return node;
  }

private:
  struct TreeMeta
  {
    using SlabVecT =
        bc::vector<VoidPointerT, bi::allocator<VoidPointerT, SegmentManagerT>>;

    TreeMeta(const typename TreeT::DataT& data, SegmentManagerT* segmentManager)
        : tree(segmentManager->construct<TreeT>(bi::anonymous_instance)(
              "", true, typename TreeT::NodePtrT(), data,
              VoidAllocatorT(segmentManager))),
          referenceCount(0),  // reference count only set on top level node
          outdated(false),
          bulkSlabs(bi::allocator<VoidPointerT, SegmentManagerT>(segmentManager))
    {
      if (tree.get()) {
        tree->addRef();  // Keep root alive across temporary WeakPtrT::lock() calls
      }
    }

    ~TreeMeta()
    {
      SegmentManagerT* mgr = nullptr;
      if (tree.get()) {
        mgr = tree->segmentManager();
        tree->releaseRef();
        tree = nullptr;
      }
      if (mgr) {
        for (const auto& slab : bulkSlabs) {
          if (slab) {
            mgr->deallocate(slab.get());
          }
        }
      }
      bulkSlabs.clear();
    }

    static constexpr std::uint32_t kMagic         = 0x46555356u;  // "FUSV"
    static constexpr std::uint32_t kLayoutVersion = 1u;

    std::uint32_t magic{kMagic};
    std::uint32_t layoutVersion{kLayoutVersion};
    OffsetPtrT<TreeT> tree;
    long referenceCount;
    bool outdated;
    bi::interprocess_mutex mutex;
    std::atomic<std::uint32_t> rwLock{0};
    std::atomic<std::uint64_t> iniEpoch{1};
    std::atomic<std::uint64_t> physRootEpoch{1};
    std::atomic<std::uint64_t> statDirtyEpoch{1};
    std::atomic<std::uint64_t> physicalWriteStatEpoch{0};
    std::atomic<std::uint64_t> structureEpoch{1};
    SlabVecT bulkSlabs;
  };

  std::string m_SHMName;
  std::shared_ptr<SharedMemoryT> m_SHM;
  TreeMeta* m_TreeMeta;
  TreeT* m_BulkCur                           = nullptr;
  size_t m_BulkRem                           = 0;
  char* m_BulkStrCur                         = nullptr;
  size_t m_BulkStrRem                        = 0;
  typename TreeT::NodeEntry* m_BulkEntryCur  = nullptr;
  size_t m_BulkEntryRem                      = 0;
  mutable int m_rwReadDepth                  = 0;
  mutable int m_rwWriteDepth                 = 0;
  mutable int m_rwHeldMode                   = 0;  // 0=none, 1=shared, 2=exclusive

  static void unlockSharedMeta(TreeMeta* meta) noexcept
  {
    if (!meta) {
      return;
    }
    std::uint32_t cur = meta->rwLock.load(std::memory_order_relaxed);
    while ((cur & 0x7FFFFFFFu) > 0) {
      if (meta->rwLock.compare_exchange_weak(
              cur, cur - 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return;
      }
    }
  }

  static void unlockExclusiveMeta(TreeMeta* meta) noexcept
  {
    if (!meta) {
      return;
    }
    constexpr std::uint32_t kWriterBit = 0x80000000u;
    meta->rwLock.fetch_and(~kWriterBit, std::memory_order_release);
  }

  bool registerBulkSlab(void* raw) noexcept
  {
    try {
      m_TreeMeta->bulkSlabs.push_back(VoidPointerT(raw));
      return true;
    } catch (...) {
      m_SHM->deallocate(raw);
      return false;
    }
  }

  typename TreeT::DataT createEmpty()
  {
    return createDataEmpty<typename TreeT::DataT>(allocator());
  }

  char* allocBulkStr(size_t len) noexcept
  {
    if (len == 0)
      return nullptr;
    const size_t need = len + 1;
    if (m_BulkStrCur && m_BulkStrRem >= need) {
      char* p = m_BulkStrCur;
      m_BulkStrCur += need;
      m_BulkStrRem -= need;
      return p;
    }
    return nullptr;
  }

  TreeT* createBulkSubNode(const VoidAllocatorT& alloc, std::string_view name,
                           unsigned long flags, std::string_view target)
  {
    if (m_BulkCur && m_BulkRem > 0) {
      TreeT* slot = m_BulkCur++;
      --m_BulkRem;
      auto* mgr     = alloc.get_segment_manager();
      char* nameBuf = allocBulkStr(name.size());
      char* tgtBuf  = allocBulkStr(target.size());
      if (nameBuf && (target.empty() || tgtBuf)) {
        return ::new (slot) TreeT(
            nameBuf, name, static_cast<TreeFlags>(flags | FLAG_BULK_OWNED),
            typename TreeT::NodePtrT(), typename TreeT::DataT(tgtBuf, target, mgr),
            alloc);
      }
      return ::new (slot) TreeT(
          name, static_cast<TreeFlags>(flags | FLAG_BULK_OWNED),
          typename TreeT::NodePtrT(),
          createData<typename TreeT::DataT, std::string_view>(target, alloc), alloc);
    }
    return createSubNode(alloc, name, flags, target);
  }

  template <typename T>
  TreeT* createSubNode(const VoidAllocatorT& allocator, std::string_view name,
                       unsigned long flags, const T& data)
  {
    auto* manager = allocator.get_segment_manager();

    return manager->construct<TreeT>(bi::anonymous_instance)(
        name, flags, typename TreeT::NodePtrT(),
        createData<typename TreeT::DataT, T>(data, allocator), manager);
  }

  typename TreeT::NodePtrT createSubPtr(TreeT* subNode)
  {
    return typename TreeT::NodePtrT(subNode);
  }

  template <typename T>
  typename TreeT::NodePtrT addNode(TreeT* base, DecomposablePath& path, const T& data,
                                   bool overwrite, unsigned int flags,
                                   const VoidAllocatorT& allocator)
  {
    if (!path.peekNext()) {
      typename TreeT::NodePtrT newNode = base->node(path.current());

      if (!newNode) {
        // last name component, should be the filename
        TreeT* node       = createSubNode(allocator, path.current(), flags, data);
        newNode           = createSubPtr(node);
        newNode->m_Self   = typename TreeT::WeakPtrT(newNode);
        newNode->m_Parent = base->m_Self;
        base->set(StringT(path.current(), allocator), newNode);
        return newNode;
      } else if (overwrite) {
        newNode->m_Data         = createData<typename TreeT::DataT, T>(data, allocator);
        const TreeFlags bulkBit = newNode->m_Flags & FLAG_BULK_OWNED;
        newNode->m_Flags        = static_cast<usvfs::shared::TreeFlags>(flags | bulkBit);
        return newNode;
      } else {
        // the node is already in the tree, overwrite is false, nothing to do
        return {};
      }
    } else {
      // not last component, continue search in child node
      auto subNode = base->m_Nodes.find(path.current());

      if (subNode == base->m_Nodes.end()) {
        typename TreeT::NodePtrT newNode = createSubPtr(createSubNode(
            allocator, path.current(), FLAG_DIRECTORY | FLAG_DUMMY, createEmpty()));

        subNode =
            base->m_Nodes.emplace(StringT(path.current(), allocator), newNode).first;
        subNode->second->m_Self   = typename TreeT::WeakPtrT(subNode->second);
        subNode->second->m_Parent = base->m_Self;
      }

      path.next();

      return addNode(subNode->second.get().get(), path, data, overwrite, flags,
                     allocator);
    }
  }

  /**
   * @brief copy content of one tree to a different tree (in a different shared memory
   * segment
   * @param destination
   * @param reference
   * @note at the time this is called, destination needs to refer to the shm of
   * "destination" so that objects can be allocated in the new tree
   */
  void copyTree(TreeT* destination, const TreeT* reference)
  {
    copyTreeInto(m_SHM->get_segment_manager(), destination, reference);
  }

  void copyTreeInto(SegmentManagerT* segMgr, TreeT* destination, const TreeT* reference)
  {
    VoidAllocatorT allocator(segMgr);
    const TreeFlags dstBulk = destination->m_Flags & FLAG_BULK_OWNED;
    destination->m_Flags =
        static_cast<TreeFlags>((reference->m_Flags & ~FLAG_BULK_OWNED) | dstBulk);
    dataAssign(destination->m_Data, reference->m_Data);
    destination->m_Name.assign(reference->m_Name.c_str());

    for (const auto& kv : reference->m_Nodes) {
      TreeT* newNode                      = createSubNode(allocator, "", true, createDataEmpty<typename TreeT::DataT>(allocator));
      typename TreeT::NodePtrT newNodePtr = createSubPtr(newNode);

      newNode->m_Self = newNodePtr;

      TreeT* source = reinterpret_cast<TreeT*>(kv.second.get().get());
      copyTreeInto(segMgr, newNode, source);
      destination->set(newNode->m_Name, newNodePtr);
      newNode->m_Parent = destination->m_Self;
    }
  }

  int increaseRefCount(TreeMeta* treeMeta)
  {
    bi::scoped_lock<bi::interprocess_mutex> lock(treeMeta->mutex);
    return ++treeMeta->referenceCount;
  }

  int decreaseRefCount(TreeMeta* treeMeta)
  {
    bi::scoped_lock<bi::interprocess_mutex> lock(treeMeta->mutex);
    return --treeMeta->referenceCount;
  }

  // see activateSHM() for return value
  //
  std::optional<std::string> createOrOpen(const std::string& SHMName, size_t size)
  {
    SharedMemoryT* newSHM = openSHM(SHMName);

    if (newSHM) {
      spdlog::get("usvfs")->info("{} opened in process {}", SHMName,
                                 ::GetCurrentProcessId());
    } else {
      newSHM = createSHM(SHMName, size);

      if (newSHM) {
        spdlog::get("usvfs")->info("{} created in process {}", SHMName,
                                   ::GetCurrentProcessId());
      }
    }

    if (!newSHM) {
      spdlog::get("usvfs")->error("failed to create or open {} in process {}", SHMName,
                                  ::GetCurrentProcessId());

      throw std::exception("no shm instance");
    }

    return activateSHM(newSHM, SHMName);
  }

  // see activateSHM() for return value
  //
  SharedMemoryT* createSHM(const std::string& SHMName, size_t size)
  {
    try {
      return new SharedMemoryT(bi::create_only, SHMName.c_str(),
                               static_cast<unsigned int>(size));
    } catch (const bi::interprocess_exception&) {
    }

    return nullptr;
  }

  // see activateSHM() for return value
  //
  SharedMemoryT* openSHM(const std::string& SHMName)
  {
    try {
      return new SharedMemoryT(bi::open_only, SHMName.c_str());
    } catch (const bi::interprocess_exception&) {
    }

    return nullptr;
  }

  // makes the given shm current, returns the name of the previous shm block
  // if it is now unused and must be destroyed; if the block is still used by
  // another process, returns empty
  //
  // see reassign()
  //
  std::optional<std::string> activateSHM(SharedMemoryT* shm, const std::string& SHMName,
                                         bool markOldOutdated = false,
                                         bool copyExisting    = true)
  {
    std::shared_ptr<SharedMemoryT> nextSHM(shm);
    std::pair<TreeMeta*, SharedMemoryT::size_type> res =
        nextSHM->find<TreeMeta>("FastMeta_v1");

    if (res.first != nullptr) {
      if (res.first->magic != TreeMeta::kMagic ||
          res.first->layoutVersion != TreeMeta::kLayoutVersion) {
        USVFS_THROW_EXCEPTION(usage_error()
                              << ex_msg("incompatible FastUSVFS SHM layout version"));
      }
    } else {
      VoidAllocatorT nextAlloc(nextSHM->get_segment_manager());
      res.first = nextSHM->construct<TreeMeta>("FastMeta_v1")(
          createDataEmpty<typename TreeT::DataT>(nextAlloc),
          nextSHM->get_segment_manager());
      if (res.first == nullptr) {
        USVFS_THROW_EXCEPTION(bi::bad_alloc());
      }
      if (m_TreeMeta != nullptr) {
        if (copyExisting) {
          copyTreeInto(nextSHM->get_segment_manager(), res.first->tree.get(),
                       m_TreeMeta->tree.get());
        }
        res.first->iniEpoch.store(
            m_TreeMeta->iniEpoch.load(std::memory_order_acquire) + 1,
            std::memory_order_release);
        res.first->physRootEpoch.store(
            m_TreeMeta->physRootEpoch.load(std::memory_order_acquire) + 1,
            std::memory_order_release);
        res.first->statDirtyEpoch.store(
            m_TreeMeta->statDirtyEpoch.load(std::memory_order_acquire) + 1,
            std::memory_order_release);
        res.first->physicalWriteStatEpoch.store(
            copyExisting
                ? m_TreeMeta->physicalWriteStatEpoch.load(std::memory_order_acquire)
                : 0,
            std::memory_order_release);
        res.first->structureEpoch.store(
            m_TreeMeta->structureEpoch.load(std::memory_order_acquire) + 1,
            std::memory_order_release);
      }
    }

    // Publish the new segment as current only after construction + copyTree succeed.
    if (markOldOutdated && m_TreeMeta != nullptr) {
      m_TreeMeta->outdated = true;
    }

    increaseRefCount(res.first);

    const int prevHeldMode                = m_rwHeldMode;
    std::shared_ptr<SharedMemoryT> oldSHM = std::move(m_SHM);
    TreeMeta* oldMeta                     = m_TreeMeta;
    std::string oldName                   = m_SHMName;

    if (oldMeta != nullptr) {
      if (prevHeldMode == 1) {
        unlockSharedMeta(oldMeta);
      } else if (prevHeldMode == 2) {
        unlockExclusiveMeta(oldMeta);
      }
      m_rwHeldMode = 0;
    }

    m_SHM      = std::move(nextSHM);
    m_TreeMeta = res.first;
    m_SHMName  = SHMName;

    if (prevHeldMode == 2) {
      if (lockExclusive(100)) {
        m_rwHeldMode = 2;
      }
    } else if (prevHeldMode == 1) {
      if (lockShared(100)) {
        m_rwHeldMode = 1;
      }
    }

    std::optional<std::string> deadSHMName;
    if (oldSHM.get() != nullptr) {
      const bool lastUser = unassign(oldSHM, oldMeta);
      if (lastUser) {
        deadSHMName = oldName;
      }
    }

    return deadSHMName;
  }

  void createEmptyFreshBlock()
  {
    const std::string nextName = followupName(m_SHMName);
    SharedMemoryT* shm         = createSHM(nextName, m_SHM->get_size());
    if (!shm) {
      return;
    }
    const auto deadSHMName = activateSHM(shm, nextName, true, false);
    if (deadSHMName) {
      bi::shared_memory_object::remove(deadSHMName->c_str());
    }
  }

  static std::string followupName(const std::string& currentName)
  {
    std::regex pattern(R"exp((.*_)(\d+))exp");
    std::smatch match;
    regex_match(currentName, match, pattern);

    if (match.size() != 3) {
      USVFS_THROW_EXCEPTION(usage_error() << ex_msg("shared memory name invalid"));
    }

    const int count = boost::lexical_cast<int>(match[2]);
    return match[1].str() + std::to_string(count + 1);
  }

  bool unassign(const std::shared_ptr<SharedMemoryT>& shm, TreeMeta* tree)
  {
    if (tree == nullptr) {
      return true;
    }

    if (decreaseRefCount(tree) == 0) {
      shm->get_segment_manager()->destroy_ptr(tree);
      return true;
    } else {
      return false;
    }
  }

  // re-entrancy: every time a process switches to a new shared memory block, it
  // will know whether it was the last process to have a handle to it; when that
  // happens, the block will be destroyed to avoid leaking it
  //
  // destroying these blocks is somewhat dangerous: it ends up in boost, which
  // will try to access the filesystem to see if the name of the shared memory
  // corresponds to a file on the drive, which can call hooked functions and end
  // up right back here
  //
  // (note that in usvfs, only the shared memory for the log file uses a real
  // file on the filesystem, see shmlogger.cpp; all the tree stuff uses
  // anonymous, memory mapped files that live in the Windows pagefile)
  //
  // so the old blocks can be destroyed, but only after all the shenanigans with
  // finding the correct shared memory block are over and `m_TreeMeta` points to
  // a valid block, so all the names of the dead shared memory blocks are kept
  // in a vector and deallocated at the very end
  //
  void reassign()
  {
    // list of all the shared memory blocks that are now unused and can be
    // destroyed
    std::vector<std::string> deadSHMNames;

    if (m_TreeMeta->outdated) {
      // this block was marked as outdated, which should only happen when
      // another process has ran out of memory and started allocating blocks
      // with higher numbers

      spdlog::get("usvfs")->info("tree {0} is outdated, looking for another one",
                                 m_SHMName);

      if (findNewerBlock(deadSHMNames)) {
        // the new block was found and activated
        return;
      }
    } else {
      // this block isn't outdated, so reassign() was called because a bad_alloc
      // exception was thrown
      spdlog::get("usvfs")->info(
          "ran out of memory in tree {0}, will create another one", m_SHMName);
    }

    // either the block is full or it's outdated, but no higher block was found;
    // just create a new one

    createNewBlock(deadSHMNames);

    // remove the old shared memory blocks; this can be recursive and call
    // reassign() again, but it's safe at this point
    for (const std::string& name : deadSHMNames) {
      spdlog::get("usvfs")->info("destroying {0}", name);
      bi::shared_memory_object::remove(name.c_str());
    }
  }

  // tries a series of shm names above the current one in the hope of finding
  // the most recent one
  //
  // if the new block was found and activated correctly, returns true
  //
  // when findNewerBlock() returns false, this container will either still be
  // pointing to the same, outdated block as it started with, or it might have
  // moved up to another outdated block, but it will always be pointing to
  // a valid block in memory
  //
  bool findNewerBlock(std::vector<std::string>& deadSHMNames)
  {
    // how many blocks are checked above the current one; it's unlikely there
    // will ever be more than 15 to 20 blocks allocated, but this is high
    // because it's really the only way to keep processes connected to the same
    // shm block, so processes must not fail to find the next one
    constexpr int Tries = 100;

    std::string nextName = m_SHMName;

    for (int i = 0; i < Tries; ++i) {
      // the shm name is something like "mod_organizer_3", which becomes
      // "mod_organizer_4"
      nextName = followupName(nextName);
      spdlog::get("usvfs")->info("opening {0}", nextName);

      // open the shm, see if it exists
      SharedMemoryT* shm = openSHM(nextName);

      if (!shm) {
        // this is not necessarily an error, another process might have created
        // a bunch of blocks and destroyed them before this process had a chance
        // to see them, so just keep going
        spdlog::get("usvfs")->info("{0} doesn't exist", nextName);
        continue;
      }

      spdlog::get("usvfs")->info("{0} exists, activating", nextName);
      const auto deadSHMName = activateSHM(shm, nextName);

      // if this process was the last user of the previous block, it must be
      // deallocated, but only after this whole thing is finished, because it
      // can end up calling reassign() again
      if (deadSHMName) {
        spdlog::get("usvfs")->info("will destroy {0}", *deadSHMName);
        deadSHMNames.push_back(*deadSHMName);
      }

      // another process might have already created this block, run out of
      // memory and created more, so make sure to only stop when finding a block
      // that's not outdated
      if (m_TreeMeta->outdated) {
        spdlog::get("usvfs")->info("{0} is also outdated", nextName);
      } else {
        // shm opened correctly, activated and not outdated, done
        spdlog::get("usvfs")->info("{0} not outdated, taking it, size now {1}",
                                   nextName, byte_string(m_SHM->get_size()));

        return true;
      }
    }

    // this block is outdated, but no other valid block was found above; this
    // shouldn't happen, but just create a new block to make sure programs can
    // still run

    spdlog::get("usvfs")->error(
        "found no existing tree above {0}, will create a new one", m_SHMName);

    return false;
  }

  // creates a new block and activates it, throws on failure
  //
  void createNewBlock(std::vector<std::string>& deadSHMNames)
  {
    // the shm name is something like "mod_organizer_3", which becomes
    // "mod_organizer_4"
    const std::string nextName = followupName(m_SHMName);
    spdlog::get("usvfs")->info("creating {0}", nextName);

    SharedMemoryT* shm = createSHM(nextName, m_SHM->get_size() * 2);

    if (!shm) {
      // this shouldn't happen
      spdlog::get("usvfs")->error("failed to create {0}", nextName);
      throw std::exception("cannot create block");
    }

    spdlog::get("usvfs")->info("{0} created, activating", nextName);
    const auto deadSHMName = activateSHM(shm, nextName, true, true);

    // if this process was the last user of the previous block, it must be
    // deallocated, but only after this whole thing is finished, because it
    // can end up calling reassign() again
    if (deadSHMName) {
      spdlog::get("usvfs")->info("will destroy {0}", *deadSHMName);
      deadSHMNames.push_back(*deadSHMName);
    }

    spdlog::get("usvfs")->info("tree {0} size now {1}", m_SHMName,
                               byte_string(m_SHM->get_size()));
  }
};

}  // namespace usvfs::shared
