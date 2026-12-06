// SPDX-License-Identifier: GPL-2.0
#include "common/alloc.h"

#include <gtest/gtest.h>

#include <vector>

namespace bncl::arena {

namespace {

constexpr uint32_t START = 64;
constexpr uint32_t PAGES = 64;
constexpr uint32_t END = START + PAGES * BNCL_ALLOC_PAGE;

class Alloc : public ::testing::Test {
protected:
    void
    SetUp() override {
        mem.assign(END, 0);
        base = mem.data();
        alloc_init(a, START, END);
    }

    std::vector<char> mem;
    char* base = nullptr;
    bncl_alloc a{};
};

} // namespace

TEST_F(Alloc, ZeroLength) {
    EXPECT_EQ(alloc_new(a, base, 0), 0u);
}

TEST_F(Alloc, SmallInRangeAndAligned) {
    uint32_t off = alloc_new(a, base, 10);
    ASSERT_NE(off, 0u);
    EXPECT_GE(off, START);
    EXPECT_LT(off + 10, END);
    EXPECT_EQ(off % BNCL_ALLOC_ALIGN, 0u);
}

TEST_F(Alloc, SmallDistinct) {
    uint32_t p = alloc_new(a, base, 32);
    uint32_t q = alloc_new(a, base, 32);
    ASSERT_NE(p, 0u);
    ASSERT_NE(q, 0u);
    if (q > p) {
        EXPECT_GE(q - p, 32u);
    } else {
        EXPECT_GE(p - q, 32u);
    }
}

TEST_F(Alloc, SmallRoundsToClass) {
    uint32_t p = alloc_new(a, base, 33);
    uint32_t q = alloc_new(a, base, 1);
    EXPECT_EQ(q - p, 64u);
}

TEST_F(Alloc, SmallReuse) {
    uint32_t p = alloc_new(a, base, 100);
    ASSERT_TRUE(alloc_free(a, base, p, 100));
    EXPECT_EQ(alloc_new(a, base, 100), p);
}

TEST_F(Alloc, SmallReuseLifo) {
    uint32_t p = alloc_new(a, base, 100);
    uint32_t q = alloc_new(a, base, 100);
    ASSERT_TRUE(alloc_free(a, base, p, 100));
    ASSERT_TRUE(alloc_free(a, base, q, 100));
    EXPECT_EQ(alloc_new(a, base, 100), q);
    EXPECT_EQ(alloc_new(a, base, 100), p);
}

TEST_F(Alloc, SmallClassesSeparate) {
    uint32_t p = alloc_new(a, base, 32);
    ASSERT_TRUE(alloc_free(a, base, p, 32));
    EXPECT_NE(alloc_new(a, base, 64), p);
    EXPECT_EQ(alloc_new(a, base, 32), p);
}

TEST_F(Alloc, SmallMax) {
    uint32_t p = alloc_new(a, base, BNCL_ALLOC_SMALL_MAX);
    uint32_t q = alloc_new(a, base, 1);
    EXPECT_EQ(q - p, static_cast<uint32_t>(BNCL_ALLOC_SMALL_MAX));
}

TEST_F(Alloc, LargeRoundsToPage) {
    uint32_t p = alloc_new(a, base, BNCL_ALLOC_SMALL_MAX + 1);
    uint32_t q = alloc_new(a, base, 1);
    EXPECT_EQ(q - p, 2u * BNCL_ALLOC_PAGE);
}

TEST_F(Alloc, LargeReuse) {
    unsigned len = 3 * BNCL_ALLOC_PAGE;
    uint32_t p = alloc_new(a, base, len);
    ASSERT_NE(alloc_new(a, base, END - START - len), 0u);
    ASSERT_TRUE(alloc_free(a, base, p, len));
    EXPECT_EQ(alloc_new(a, base, len), p);
}

TEST_F(Alloc, Exhaust) {
    EXPECT_NE(alloc_new(a, base, (PAGES - 1) * BNCL_ALLOC_PAGE), 0u);
    EXPECT_EQ(alloc_new(a, base, 2 * BNCL_ALLOC_PAGE), 0u);
}

TEST_F(Alloc, ExhaustWithFreeSmall) {
    alloc_init(a, START, START + 64);
    uint32_t p = alloc_new(a, base, 32);
    ASSERT_NE(alloc_new(a, base, 32), 0u);
    ASSERT_EQ(alloc_new(a, base, 32), 0u);
    ASSERT_TRUE(alloc_free(a, base, p, 32));
    EXPECT_EQ(alloc_new(a, base, 64), 0u);
    EXPECT_EQ(alloc_new(a, base, 32), p);
}

TEST_F(Alloc, LargeMergesWithNext) {
    unsigned len = 2 * BNCL_ALLOC_PAGE;
    uint32_t p = alloc_new(a, base, len);
    ASSERT_TRUE(alloc_free(a, base, p, len));
    EXPECT_EQ(alloc_new(a, base, END - START), p);
}

TEST_F(Alloc, LargeMergesWithPrev) {
    unsigned len = 2 * BNCL_ALLOC_PAGE;
    uint32_t p = alloc_new(a, base, len);
    uint32_t q = alloc_new(a, base, len);
    uint32_t r = alloc_new(a, base, END - START - 2 * len);
    ASSERT_NE(r, 0u);
    ASSERT_TRUE(alloc_free(a, base, p, len));
    ASSERT_TRUE(alloc_free(a, base, q, len));
    EXPECT_EQ(alloc_new(a, base, 2 * len), p);
}

TEST_F(Alloc, LargeMergesBoth) {
    unsigned len = 2 * BNCL_ALLOC_PAGE;
    uint32_t p = alloc_new(a, base, len);
    uint32_t q = alloc_new(a, base, len);
    uint32_t r = alloc_new(a, base, len);
    ASSERT_NE(alloc_new(a, base, END - START - 3 * len), 0u);
    ASSERT_TRUE(alloc_free(a, base, p, len));
    ASSERT_TRUE(alloc_free(a, base, r, len));
    ASSERT_TRUE(alloc_free(a, base, q, len));
    EXPECT_EQ(alloc_new(a, base, 3 * len), p);
}

TEST_F(Alloc, LargeFreeFeedsSmall) {
    unsigned len = 2 * BNCL_ALLOC_PAGE;
    uint32_t p = alloc_new(a, base, len);
    ASSERT_NE(alloc_new(a, base, END - START - len), 0u);
    ASSERT_TRUE(alloc_free(a, base, p, len));
    EXPECT_EQ(alloc_new(a, base, 32), p);
}

TEST(AllocExtents, Full) {
    constexpr unsigned N = BNCL_ALLOC_EXTENTS + 1;
    constexpr unsigned LEN = 2 * BNCL_ALLOC_PAGE;
    constexpr uint32_t end = START + 2 * N * LEN;
    std::vector<char> mem(end, 0);
    bncl_alloc a{};
    alloc_init(a, START, end);

    std::vector<uint32_t> offs;
    for (unsigned ii = 0; ii < 2 * N; ii++) {
        uint32_t off = alloc_new(a, mem.data(), LEN);
        ASSERT_NE(off, 0u);
        offs.push_back(off);
    }
    for (unsigned ii = 0; ii < BNCL_ALLOC_EXTENTS; ii++) {
        ASSERT_TRUE(alloc_free(a, mem.data(), offs[2 * ii], LEN));
    }
    EXPECT_FALSE(alloc_free(a, mem.data(), offs[2 * BNCL_ALLOC_EXTENTS], LEN));
}

} // namespace bncl::arena
