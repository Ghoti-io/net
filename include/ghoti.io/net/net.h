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
 * @file net.h
 *
 * Everything the Ghoti.io Net library declares, in one include.
 */

#ifndef GHOTI_IO_GNIO_NET_H
#define GHOTI_IO_GNIO_NET_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/address.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/fiber.h>
#include <ghoti.io/net/inherit.h>
#include <ghoti.io/net/libver.h>
#include <ghoti.io/net/observe.h>
#include <ghoti.io/net/pool.h>
#include <ghoti.io/net/proxy.h>
#include <ghoti.io/net/resolve.h>
#include <ghoti.io/net/route.h>
#include <ghoti.io/net/script.h>
#include <ghoti.io/net/server.h>
#include <ghoti.io/net/tls.h>

#endif // GHOTI_IO_GNIO_NET_H
