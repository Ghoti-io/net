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
 * @file inherit.h
 *
 * Listening sockets a service manager passed to this process: systemd's
 * socket activation, read from `LISTEN_PID`, `LISTEN_PIDFDID`, `LISTEN_FDS`
 * and `LISTEN_FDNAMES` as sd_listen_fds(3) describes them. Each one found is
 * then given to gnio_server_adopt_listener(), which checks that it is a
 * listening TCP socket before taking it.
 */

#ifndef GHOTI_IO_GNIO_INHERIT_H
#define GHOTI_IO_GNIO_INHERIT_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief One descriptor a service manager passed. */
typedef struct GNIO_InheritedSocket {
  GCU_Socket_Native native; ///< The descriptor: 3, 4, 5, ...
  /** Its name from `LISTEN_FDNAMES`, or "unknown" when none was given (as
   *  sd_listen_fds(3) reports it). */
  const char * name;
} GNIO_InheritedSocket;

/** @brief The descriptors found; free with gnio_inherited_free(). */
typedef struct GNIO_InheritedSockets {
  GNIO_InheritedSocket * sockets; ///< `count` of them, in the order passed.
  size_t count;                   ///< How many.
  /// @cond HIDDEN_SYMBOLS
  char * priv_names;
  const GNIO_Allocator * priv_alloc;
  /// @endcond
} GNIO_InheritedSockets;

/**
 * @brief Read the descriptors a service manager passed to this process.
 *
 * Nothing was passed to this process (count 0, ::GNIO_OK) when `LISTEN_FDS`
 * or `LISTEN_PID` is not set, when `LISTEN_PID` is not this process's ID, or,
 * where the system gives a process a pidfd, when `LISTEN_PIDFDID` is set and
 * is not the inode of this process's pidfd: the variables were meant for
 * another process (a parent that did not unset them before starting this
 * one), and nothing else in them is read, however malformed. Otherwise the
 * descriptors are 3 onward; every one is checked open before any is
 * changed, each is then set close-on-exec so that it is not passed on
 * again, and each is given its name. A failure leaves every descriptor as it
 * was.
 *
 * The descriptors are only found here, not checked: pass each to
 * gnio_server_adopt_listener(), which refuses one that is not a listening
 * TCP socket of the family asked for. One this process will not use is the
 * caller's to close.
 *
 * Reading the environment is not safe while another thread changes it; call
 * this early, before threads that might.
 *
 * @param allocator For the result; NULL is gnio_allocator_default().
 * @param unset_environment Remove the four variables before returning,
 *        whatever the result, so that a child process does not see them.
 * @param out Receives the descriptors; set to none on any failure.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p out;
 *         ::GNIO_ERR_FORMAT for a `LISTEN_PID` that is not a number (whose
 *         the variables are cannot be told), or, in variables that are this
 *         process's, a `LISTEN_PIDFDID` or `LISTEN_FDS` that is not a
 *         number, a count that runs past the largest descriptor the process
 *         may hold (`RLIMIT_NOFILE`'s hard limit), or a `LISTEN_FDNAMES`
 *         whose names are not one per descriptor; ::GNIO_ERR_IO when a
 *         descriptor is not open or could not be set close-on-exec, or when
 *         a pidfd could not be made to check `LISTEN_PIDFDID` for a reason
 *         other than the system having none (out of descriptors, say);
 *         ::GNIO_ERR_OOM; ::GNIO_ERR_UNSUPPORTED on Windows, where a service
 *         is not passed sockets this way.
 */
GNIO_API GNIO_Result gnio_inherited_from_environment(
    const GNIO_Allocator * allocator, bool unset_environment,
    GNIO_InheritedSockets * out);

/**
 * @brief Free what gnio_inherited_from_environment() returned. The
 *        descriptors are not closed.
 *
 * @param sockets The result; NULL does nothing. Left empty.
 */
GNIO_API void gnio_inherited_free(GNIO_InheritedSockets * sockets);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_INHERIT_H
