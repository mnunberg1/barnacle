// SPDX-License-Identifier: GPL-2.0
#include "common/defs.h"

#include <atomic>

extern "C" int
bncl_stmt_elect(struct bncl_stmt* st, unsigned now, unsigned tmo) {
    uint32_t cur = BNCL_STMT_UNCACHED;
    if (st->state.compare_exchange_strong(cur, BNCL_STMT_PENDING, std::memory_order_acq_rel)) {
        st->mtime.store(now, std::memory_order_release);
        return 1;
    }
    if (cur != BNCL_STMT_PENDING) {
        return 0;
    }
    uint32_t mt = st->mtime.load(std::memory_order_acquire);
    if (now - mt <= tmo) {
        return 0;
    }
    if (st->mtime.compare_exchange_strong(mt, now, std::memory_order_acq_rel)) {
        return 1;
    }
    return 0;
}
