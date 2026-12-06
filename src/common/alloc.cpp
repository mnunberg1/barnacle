// SPDX-License-Identifier: GPL-2.0
#include "common/alloc.h"

#include <atomic>
#include <cstring>
#include <limits>

bncl_arenas bncl_arenas_g;

namespace bncl::arena {

namespace {

uint64_t
pack(uint32_t hi, uint32_t lo) {
    return (static_cast<uint64_t>(hi) << 32) | lo;
}

uint32_t
lo32(uint64_t v) {
    return static_cast<uint32_t>(v);
}

uint32_t
hi32(uint64_t v) {
    return static_cast<uint32_t>(v >> 32);
}

unsigned
round_up(unsigned len, unsigned to) {
    return (len + to - 1) / to * to;
}

/** @return size class of `len`; `len` is at most BNCL_ALLOC_SMALL_MAX */
unsigned
cls(unsigned len) {
    unsigned c = 0;
    while ((BNCL_ALLOC_ALIGN << c) < len) {
        c++;
    }
    return c;
}

/** The free list link, kept in the first word of a free block. */
std::atomic_ref<uint32_t>
link(char* base, uint32_t off) {
    return std::atomic_ref(*reinterpret_cast<uint32_t*>(base + off));
}

/** Cut `len` bytes off the front of the first extent that has them. */
uint32_t
carve(bncl_alloc& a, unsigned len) {
    for (auto& e : a.extents) {
        uint64_t v = e.load(std::memory_order_acquire);
        while (hi32(v) >= len) {
            uint64_t nv = 0;
            if (hi32(v) > len) {
                nv = pack(hi32(v) - len, lo32(v) + len);
            }
            if (e.compare_exchange_weak(v, nv, std::memory_order_acq_rel)) {
                return lo32(v);
            }
        }
    }
    return 0;
}

uint32_t
pop(bncl_alloc& a, char* base, unsigned c) {
    auto& h = a.heads[c];
    uint64_t v = h.load(std::memory_order_acquire);
    while (lo32(v) != 0) {
        uint32_t nx = link(base, lo32(v)).load(std::memory_order_relaxed);
        if (h.compare_exchange_weak(v, pack(hi32(v) + 1, nx), std::memory_order_acq_rel)) {
            return lo32(v);
        }
    }
    return 0;
}

void
push(bncl_alloc& a, char* base, unsigned c, uint32_t off) {
    auto& h = a.heads[c];
    uint64_t v = h.load(std::memory_order_relaxed);
    do {
        link(base, off).store(lo32(v), std::memory_order_relaxed);
    } while (!h.compare_exchange_weak(v, pack(hi32(v) + 1, off), std::memory_order_release,
                                      std::memory_order_relaxed));
}

/** Remove the extent starting at `off`. @return its length, or 0 */
unsigned
take_at(bncl_alloc& a, uint32_t off) {
    for (auto& e : a.extents) {
        uint64_t v = e.load(std::memory_order_acquire);
        if (hi32(v) != 0 && lo32(v) == off &&
            e.compare_exchange_strong(v, 0, std::memory_order_acq_rel)) {
            return hi32(v);
        }
    }
    return 0;
}

/** Extend the extent ending at `off` by `len`. */
bool
grow_to(bncl_alloc& a, uint32_t off, unsigned len) {
    for (auto& e : a.extents) {
        uint64_t v = e.load(std::memory_order_acquire);
        while (hi32(v) != 0 && lo32(v) + hi32(v) == off) {
            if (e.compare_exchange_weak(v, pack(hi32(v) + len, lo32(v)),
                                        std::memory_order_acq_rel)) {
                return true;
            }
        }
    }
    return false;
}

bool
insert(bncl_alloc& a, uint32_t off, unsigned len) {
    for (auto& slot : a.extents) {
        uint64_t v = 0;
        if (slot.compare_exchange_strong(v, pack(len, off), std::memory_order_release,
                                         std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

} // namespace

void
alloc_init(bncl_alloc& a, uint32_t start, uint32_t end) {
    for (auto& h : a.heads) {
        h.store(0, std::memory_order_relaxed);
    }
    for (auto& e : a.extents) {
        e.store(0, std::memory_order_relaxed);
    }
    start = round_up(start, BNCL_ALLOC_ALIGN);
    if (start < end) {
        a.extents[0].store(pack(end - start, start), std::memory_order_relaxed);
    }
}

bncl_arptr
alloc_new(bncl_alloc& a, char* base, unsigned len) {
    if (len == 0) {
        return 0;
    }
    if (len <= BNCL_ALLOC_SMALL_MAX) {
        unsigned c = cls(len);
        uint32_t off = pop(a, base, c);
        if (off == 0) {
            off = carve(a, BNCL_ALLOC_ALIGN << c);
        }
        return off;
    }
    if (len > std::numeric_limits<unsigned>::max() - BNCL_ALLOC_PAGE) {
        return 0;
    }
    return carve(a, round_up(len, BNCL_ALLOC_PAGE));
}

bool
alloc_free(bncl_alloc& a, char* base, bncl_arptr off, unsigned len) {
    if (off == 0 || len == 0) {
        return true;
    }
    if (len <= BNCL_ALLOC_SMALL_MAX) {
        push(a, base, cls(len), off);
        return true;
    }
    unsigned n = round_up(len, BNCL_ALLOC_PAGE);
    n += take_at(a, off + n);
    if (grow_to(a, off, n)) {
        return true;
    }
    return insert(a, off, n);
}

} // namespace bncl::arena
