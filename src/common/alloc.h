/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file alloc.h
 * Arena allocator for variable-sized data, e.g. statement names and queries.
 * Any process may allocate; only the daemon frees. Blocks are offsets from
 * the arena base; 0 is no block.
 */

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#ifdef __cplusplus
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#elif !defined(__VMLINUX_H__)
#include <stdint.h>
#endif

#include "common/bncl_utils.h"

/** Offset of an object from its arena's base; 0 is none. */
typedef uint32_t bncl_arptr;

#define BNCL_ALLOC_ALIGN 32u
#define BNCL_ALLOC_CLASSES 8 /* 32 .. 4096 */
#define BNCL_ALLOC_SMALL_MAX (BNCL_ALLOC_ALIGN << (BNCL_ALLOC_CLASSES - 1))
#define BNCL_ALLOC_PAGE 4096u
#define BNCL_ALLOC_EXTENTS 256

/** Allocator state; lives in the arena. */
struct bncl_alloc {
    /** Per size class free list: low 32 bits head offset, high 32 bits tag. */
    BNCL_ATOMIC(uint64_t) heads[BNCL_ALLOC_CLASSES];
    /** Free ranges: low 32 bits offset, high 32 bits length; 0 is unused. */
    BNCL_ATOMIC(uint64_t) extents[BNCL_ALLOC_EXTENTS];
};

#ifdef __cplusplus
/** Base addresses of the mapped arenas. */
struct bncl_arenas {
    void* main_arena;
};
extern bncl_arenas bncl_arenas_g;

namespace bncl::arena {

/** A type whose static `base()` is the address an arena is mapped at. */
template <typename A>
concept Arena = requires {
    { A::base() } -> std::convertible_to<void*>;
};

namespace traits {

/** The `bncl_arena` arena. */
struct MainArena {
    static void*
    base() {
        return bncl_arenas_g.main_arena;
    }

    /** @return the arena's allocator state */
    static bncl_alloc*
    state();
};

} // namespace traits

using traits::MainArena;

/** A `T` in arena `A`, held as its offset from `A::base()`. */
template <typename T, Arena A>
class ArenaPtr {
public:
    using Type = T;
    using Arena = A;

    ArenaPtr() = default;
    ArenaPtr(uint32_t addr) : addr(addr) {
    }

    /** @param p an object inside arena `A` */
    static ArenaPtr
    from(const T* p) {
        auto* base = static_cast<const char*>(A::base());
        return ArenaPtr(static_cast<uint32_t>(reinterpret_cast<const char*>(p) - base));
    }
    ArenaPtr&
    operator=(const ArenaPtr& other) = default;

    operator const T*() const
        requires(!std::is_const_v<T>)
    {
        return reinterpret_cast<const T*>(static_cast<char*>(A::base()) + addr);
    }

    operator T*() const {
        return reinterpret_cast<T*>(static_cast<char*>(A::base()) + addr);
    }

    T*
    operator->() const {
        return reinterpret_cast<T*>(static_cast<char*>(A::base()) + addr);
    }

    /** @return false if this points at nothing (offset 0) */
    explicit
    operator bool() const {
        return addr != 0;
    }

    /** @return the offset from `A::base()` */
    uint32_t
    offset() const {
        return addr;
    }

private:
    uint32_t addr;
};

/**
 * Give the range [start, end) to the allocator. Daemon only, before any use.
 * @param start offset from the arena base; > 0
 * @param end offset from the arena base
 */
void
alloc_init(bncl_alloc& a, uint32_t start, uint32_t end);

/**
 * @param base arena base
 * @param len bytes wanted
 * @return offset of a block of at least `len` bytes, or 0
 */
bncl_arptr
alloc_new(bncl_alloc& a, char* base, unsigned len);

/**
 * Return a block. Daemon only.
 * @param base arena base
 * @param off offset returned by alloc_new
 * @param len the `len` passed to alloc_new
 * @return false if there was no free extent slot; the block is lost
 */
bool
alloc_free(bncl_alloc& a, char* base, bncl_arptr off, unsigned len);

/** Allocates from arena `ArenaTraits`, whose `state()` is its `bncl_alloc`. */
template <Arena ArenaTraits>
class Allocator {
public:
    template <typename T>
    using Ptr = ArenaPtr<T, ArenaTraits>;

    /**
     * @param n number of `T`s
     * @return the block, or 0 if the arena is full
     */
    template <typename T>
    static Ptr<T>
    alloc(size_t n = 1) {
        return alloc_new(*ArenaTraits::state(), static_cast<char*>(ArenaTraits::base()),
                         static_cast<unsigned>(sizeof(T) * n));
    }

    /**
     * Daemon only.
     * @param ptr a block from `alloc`
     * @param n the `n` passed to `alloc`
     * @return false if the block could not be returned and is lost
     */
    template <typename T>
    static bool
    release(Ptr<T> ptr, size_t n = 1) {
        return alloc_free(*ArenaTraits::state(), static_cast<char*>(ArenaTraits::base()),
                          ptr.offset(), static_cast<unsigned>(sizeof(T) * n));
    }
};

using DefaultAllocator = Allocator<MainArena>;

/** @see Allocator::alloc */
template <typename T>
DefaultAllocator::Ptr<T>
alloc(size_t n = 1) {
    return DefaultAllocator::alloc<T>(n);
}

/** @see Allocator::release */
template <typename T>
bool
release(DefaultAllocator::Ptr<T> ptr, size_t n = 1) {
    return DefaultAllocator::release<T>(ptr, n);
}

} // namespace bncl::arena
#endif

/** Field type for a `T` in arena `arname`: `bncl::arena::ArenaPtr` in C++, else `bncl_arptr`. */
#ifdef __cplusplus
#define BNCL_ARENA_PTR(T, arname) bncl::arena::ArenaPtr<T, bncl::arena::traits::arname>
#else
#define BNCL_ARENA_PTR(T, arname) bncl_arptr
#endif
