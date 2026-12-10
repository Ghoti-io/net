/**
 * @file
 *
 * The version the library reports.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <string>

TEST(Version, LinkedLibraryMatchesTheHeaders) {
  EXPECT_STREQ(gnio_version_string(), GNIO_VERSION_STRING);
  EXPECT_EQ(gnio_version_number(), GNIO_VERSION_NUMBER);
}

TEST(Version, NumberPacksOneBytePerComponent) {
  EXPECT_EQ(GNIO_MAKE_VERSION(1, 2, 3), 0x010203u);
  EXPECT_EQ(gnio_version_number(),
      GNIO_MAKE_VERSION(GNIO_VERSION_MAJOR, GNIO_VERSION_MINOR,
          GNIO_VERSION_PATCH));
}

TEST(Version, StringBeginsWithTheNumericComponents) {
  const std::string numbers = std::to_string(GNIO_VERSION_MAJOR) + "." +
      std::to_string(GNIO_VERSION_MINOR) + "." +
      std::to_string(GNIO_VERSION_PATCH);
  EXPECT_EQ(std::string(gnio_version_string()).rfind(numbers, 0), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
