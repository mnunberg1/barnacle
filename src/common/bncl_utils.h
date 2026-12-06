/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file bncl_utils.h
 * Helper types common to Barnacle; see doc/MISCTYPES.md.
 */

/**
 * A field of type `T` that is accessed atomically: `std::atomic<T>` in C++,
 * `_Atomic(T)` in C, and plain `T` in BPF programs, which use `__sync_*`.
 */
#if defined(__BPF__)
#define BNCL_ATOMIC(T) T
#elif defined(__cplusplus)
#include <atomic>
#include <cstddef>

/** Checks that `std::atomic<T>` has `T`'s layout, so C, C++ and BPF agree. */
template <typename T>
struct bncl_atomic_check {
    static_assert(std::atomic<T>::is_always_lock_free, "Must be lock-free");
    static_assert(sizeof(std::atomic<T>) == sizeof(T), "Size mismatch");
    static_assert(alignof(std::atomic<T>) == alignof(T), "Alignment mismatch");
    using type = std::atomic<T>;
};
#define BNCL_ATOMIC(T) typename bncl_atomic_check<T>::type
#else
#include <stdatomic.h>
#define BNCL_ATOMIC(T) _Atomic(T)
#endif

#if defined(__cplusplus) && !defined(__BPF__)
#include <cstdint>

namespace bncl {

/**
 * [AISLOP]: Lock-free stack of free indexes, with a tagged head against ABA.
 * `FList` describes one freelist's layout:
 * - `Type`: the struct holding the freelist
 * - `Idx`: the index type
 * - `NONE`: an `Idx` that is never an index; pop() returns it when empty
 * - `static BNCL_ATOMIC(uint64_t)& head(Type&)`: low 32 bits the top index or
 *   `NONE`, high 32 bits a tag bumped on every change
 * - `static BNCL_ATOMIC(Idx)* next(Type&)`: by index, the index below it
 * - `static BNCL_ATOMIC(Idx)& count(Type&)`: number of free indexes
 */
template <typename FList>
class Freelist {
public:
    using Type = typename FList::Type;
    using Idx = typename FList::Idx;

    /** Make `t` empty. Before any concurrent use. */
    static void
    init(Type& t) {
        FList::head(t).store(FList::NONE, std::memory_order_relaxed);
        FList::count(t).store(0, std::memory_order_relaxed);
    }

    /**
     * @param tries compare-and-swap attempts before giving up
     * @return a free index, or `FList::NONE` if the list is empty or every
     * attempt lost a race
     */
    static Idx
    pop(Type& t, size_t tries = 100) {
        auto& h = FList::head(t);
        uint64_t v = h.load(std::memory_order_acquire);
        for (size_t ii = 0; ii < tries; ii++) {
            auto top = static_cast<Idx>(v);
            if (top == FList::NONE) {
                return FList::NONE;
            }
            Idx below = FList::next(t)[top].load(std::memory_order_relaxed);
            if (h.compare_exchange_weak(v, tagged(v, below), std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
                FList::count(t).fetch_sub(1, std::memory_order_relaxed);
                return top;
            }
        }
        return FList::NONE;
    }

    /** Return `index` to the list. It must not already be on it. */
    static void
    push(Type& t, Idx index) {
        auto& h = FList::head(t);
        FList::count(t).fetch_add(1, std::memory_order_relaxed);
        uint64_t v = h.load(std::memory_order_relaxed);
        do {
            FList::next(t)[index].store(static_cast<Idx>(v), std::memory_order_relaxed);
        } while (!h.compare_exchange_weak(v, tagged(v, index), std::memory_order_release,
                                          std::memory_order_relaxed));
    }

    /** @return number of free indexes; approximate while others push or pop */
    static size_t
    size(Type& t) {
        return FList::count(t).load(std::memory_order_relaxed);
    }

private:
    /** @return a head of `top` whose tag follows `old`'s */
    static uint64_t
    tagged(uint64_t old, Idx top) {
        return (((old >> 32) + 1) << 32) | static_cast<uint32_t>(top);
    }
};

} // namespace bncl
#endif
