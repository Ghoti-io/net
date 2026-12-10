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
 * @file proxy.h
 *
 * The PROXY protocol header, versions 1 and 2: what a proxy in front of a
 * server sends first on each connection to say whose connection it is.
 *
 * The specification is HAProxy's `proxy-protocol.txt` (the text served
 * with HAProxy 3.0): version 1 is one line of text, version 2 a binary block
 * with optional type-length-value fields after the addresses. This parser
 * takes the bytes a connection has received so far and says whether they
 * begin with a complete, valid header, with an invalid one, or with too
 * little to tell yet. It never guesses: bytes that are not a header are an
 * error, never a connection without one (the specification: the receiver
 * "MUST not try to guess whether the protocol header is present or not").
 * A listener that takes the header (`server.h`) reads it under a deadline,
 * from listed sources only.
 */

#ifndef GHOTI_IO_GNIO_PROXY_H
#define GHOTI_IO_GNIO_PROXY_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest version 1 header, its CRLF included (the specification's
 *  "PROXY UNKNOWN" worst case). */
#define GNIO_PROXY_V1_MAX 107

/** The longest version 2 header: the 16-byte fixed part and the largest
 *  length its 16-bit field can state. */
#define GNIO_PROXY_V2_MAX (16 + 65535)

/** @brief A parsed PROXY header. */
typedef struct GNIO_ProxyHeader {
  /** 1 or 2. */
  unsigned version;
  /**
   * True when the header gives no addresses to use, and the connection's
   * own endpoints stand: a version 2 `LOCAL` command (a proxy's own health
   * check), a version 1 `UNKNOWN` line, or a version 2 `PROXY` command for a
   * family or transport the specification lets a receiver treat as
   * unspecified (`UNSPEC`, UDP, Unix sockets).
   */
  bool local;
  /** The original client: the connection's peer. Set when not `local`. */
  GCU_Socket_Address source;
  /** The address the client connected to: the connection's local address.
   *  Set when not `local`. */
  GCU_Socket_Address destination;
} GNIO_ProxyHeader;

/**
 * @brief Parse a PROXY header from the first bytes of a connection.
 *
 * The version is told by the first bytes, as the specification describes:
 * `PROXY` for version 1, the 12-byte signature followed by version 2 for
 * version 2. Every field is checked against the specification's bounds:
 *
 * - **Version 1** is one line ending in CRLF within its first 107 bytes; a
 *   CR or LF alone ends nothing. `TCP4` and `TCP6` carry exactly two
 *   addresses of that family and two ports, each separated by one space:
 *   dotted-quad IPv4 with no leading zeros, IPv6 in the text forms of RFC
 *   4291 section 2.2, ports 0 to 65535 with no leading zeros. `UNKNOWN` may
 *   be followed by anything up to the CRLF, which is ignored.
 * - **Version 2**: the version must be 2 and the command `LOCAL` or
 *   `PROXY`; under `PROXY` the family and transport nibbles must be ones
 *   the specification defines. `LOCAL` discards the address block, family
 *   included. `PROXY` with a defined family and transport needs a length
 *   that holds its addresses (12, 36 or 216 bytes); TCP over IPv4 or IPv6
 *   gives the addresses, and the others are taken as unspecified, as the
 *   specification allows. The type-length-value fields start after the
 *   family's address block (at once, for the `UNSPEC` family, which has
 *   none). Under `PROXY` with a defined transport, or the `UNSPEC` family,
 *   they must each fit in the header; under `LOCAL`, or an `UNSPEC`
 *   transport, bytes there that are not fields are discarded with the
 *   block. Wherever fields are found, a `PP2_TYPE_CRC32C` field must be 4
 *   bytes, appear once, and match the CRC32c (RFC 4960, appendix B) of the
 *   header with its value zeroed, read most significant byte first; a
 *   `PP2_TYPE_UNIQUE_ID` field is at most 128 bytes. Every other field is
 *   skipped.
 *
 * A header is decided as early as the bytes allow: input that cannot begin
 * a valid header is refused at the first byte that no valid header could
 * have there (a signature byte, a version 1 protocol name, a character no
 * address or port could continue with, a version 2 version, command,
 * family or transport, or a length too short for the addresses), and one
 * that could still be valid waits for more. More input never changes a
 * decision already made.
 *
 * @param data The bytes received so far; may be NULL when @p len is 0.
 * @param len How many.
 * @param out_header Receives the header when one is complete.
 * @param out_used Receives the header's length in bytes when one is
 *        complete, and 0 when more bytes are needed to tell (then
 *        @p out_header is not written). The bytes after the header are the
 *        connection's own.
 * @return ::GNIO_OK (see @p out_used); ::GNIO_ERR_FORMAT for bytes that are
 *         not a valid header; ::GNIO_ERR_CORRUPT for a version 2 header
 *         whose CRC32c does not match; ::GNIO_ERR_INVALID for a NULL
 *         @p out_header or @p out_used, or a NULL @p data with a nonzero
 *         @p len.
 */
GNIO_API GNIO_Result gnio_proxy_parse(const uint8_t * data, size_t len,
    GNIO_ProxyHeader * out_header, size_t * out_used);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_PROXY_H
