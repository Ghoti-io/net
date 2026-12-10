/**
 * @file
 *
 * Result strings.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <set>
#include <string>

TEST(ResultString, EveryResultHasItsOwnDescription) {
  std::set<std::string> seen;
  const std::string unknown = gnio_result_string(GNIO_RESULT_COUNT);
  for (int i = GNIO_OK; i < GNIO_RESULT_COUNT; i++) {
    const char * text = gnio_result_string((GNIO_Result)i);
    ASSERT_NE(text, nullptr) << i;
    EXPECT_STRNE(text, "") << i;
    EXPECT_NE(text, unknown) << i;
    EXPECT_TRUE(seen.insert(text).second) << i << " repeats " << text;
  }
}

TEST(ResultString, ValuesOutsideTheEnumAreDescribedAsUnknown) {
  EXPECT_STREQ(
      gnio_result_string(GNIO_RESULT_COUNT), "Unknown error");
  EXPECT_STREQ(
      gnio_result_string((GNIO_Result)(GNIO_RESULT_COUNT + 1)),
      "Unknown error");
}

TEST(ResultString, SuccessIsZero) {
  EXPECT_EQ(GNIO_OK, 0);
}

// The vocabulary is the one every Ghoti.io library shares, in the same order,
// so that a value means the same thing whichever library returned it.
TEST(Result, VocabularyIsTheSuitesInItsOrder) {
  EXPECT_EQ(GNIO_ERR_IO, 1);
  EXPECT_EQ(GNIO_ERR_FORMAT, 2);
  EXPECT_EQ(GNIO_ERR_UNSUPPORTED, 3);
  EXPECT_EQ(GNIO_ERR_LIMIT, 4);
  EXPECT_EQ(GNIO_ERR_CORRUPT, 5);
  EXPECT_EQ(GNIO_ERR_OOM, 6);
  EXPECT_EQ(GNIO_ERR_INVALID, 7);
  EXPECT_EQ(GNIO_ERR_INTERNAL, 8);
}

// The optional pair comes after the shared nine, REFUSED then CANCELLED, with
// the numbers they have in every Ghoti.io library that uses them, and
// RESULT_COUNT still closes the enum.
TEST(Result, TheOptionalPairFollowsTheSharedVocabularyInOrder) {
  EXPECT_EQ(GNIO_ERR_REFUSED, 9);
  EXPECT_EQ(GNIO_ERR_CANCELLED, 10);
  EXPECT_EQ(GNIO_RESULT_COUNT, 11);
  EXPECT_STREQ(gnio_result_string(GNIO_ERR_REFUSED), "Refused");
  EXPECT_STREQ(gnio_result_string(GNIO_ERR_CANCELLED), "Canceled");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
