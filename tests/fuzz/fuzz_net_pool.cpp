/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Net.
 *
 * Ghoti.io Net is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3 as published by
 * the Free Software Foundation.
 *
 * Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * libFuzzer harness for the connection pool (pool.h): each input is a walk over two
 * pools that share a total, checked against the model in tests/pool_walk.h, which
 * lists the invariants. One that fails is printed as
 * "fuzz_net_pool: invariant: <name>" before the harness aborts.
 */

#include "pool_walk.h"

#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  poolwalk::walk(data, size < 4096 ? size : 4096, [](const char * invariant) {
    std::fprintf(stderr, "fuzz_net_pool: invariant: %s\n", invariant);
    std::abort();
  });
  return 0;
}
