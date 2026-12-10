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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GNIO_NAMESPACE_H
#define GHOTI_IO_GNIO_NAMESPACE_H

#include <ghoti.io/net/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GNIO_Allocator GHOTIIO_NET(GNIO_Allocator)
#define GNIO_Budget GHOTIIO_NET(GNIO_Budget)
#define GNIO_Clock GHOTIIO_NET(GNIO_Clock)
#define GNIO_Conn GHOTIIO_NET(GNIO_Conn)
#define GNIO_ConnHandler GHOTIIO_NET(GNIO_ConnHandler)
#define GNIO_EndReason GHOTIIO_NET(GNIO_EndReason)
#define GNIO_IoStatus GHOTIIO_NET(GNIO_IoStatus)
#define GNIO_Limits GHOTIIO_NET(GNIO_Limits)
#define GNIO_Progress GHOTIIO_NET(GNIO_Progress)
#define GNIO_ProxyHeader GHOTIIO_NET(GNIO_ProxyHeader)
#define GNIO_Result GHOTIIO_NET(GNIO_Result)
#define GNIO_Script GHOTIIO_NET(GNIO_Script)
#define GNIO_ScriptCall GHOTIIO_NET(GNIO_ScriptCall)
#define GNIO_Timeout GHOTIIO_NET(GNIO_Timeout)
#define GNIO_Timeouts GHOTIIO_NET(GNIO_Timeouts)
#define GNIO_Transport GHOTIIO_NET(GNIO_Transport)
#define GNIO_VirtualClock GHOTIIO_NET(GNIO_VirtualClock)
#define gnio_conn_deadline GHOTIIO_NET(gnio_conn_deadline)
#define gnio_conn_next_wakeup GHOTIIO_NET(gnio_conn_next_wakeup)
#define gnio_conn_now_ms GHOTIIO_NET(gnio_conn_now_ms)
#define gnio_conn_set_deadline GHOTIIO_NET(gnio_conn_set_deadline)
#define gnio_conn_set_read_progress GHOTIIO_NET(gnio_conn_set_read_progress)
#define gnio_conn_set_write_progress GHOTIIO_NET(gnio_conn_set_write_progress)
#define gnio_conn_tick GHOTIIO_NET(gnio_conn_tick)
#define gnio_timeout_string GHOTIIO_NET(gnio_timeout_string)

/* Public functions. */
#define gnio_allocator_default GHOTIIO_NET(gnio_allocator_default)
#define gnio_budget_allocator GHOTIIO_NET(gnio_budget_allocator)
#define gnio_budget_create GHOTIIO_NET(gnio_budget_create)
#define gnio_budget_destroy GHOTIIO_NET(gnio_budget_destroy)
#define gnio_budget_in_use GHOTIIO_NET(gnio_budget_in_use)
#define gnio_budget_limit GHOTIIO_NET(gnio_budget_limit)
#define gnio_budget_overhead GHOTIIO_NET(gnio_budget_overhead)
#define gnio_budget_peak GHOTIIO_NET(gnio_budget_peak)
#define gnio_budget_refused GHOTIIO_NET(gnio_budget_refused)
#define gnio_budget_set_limit GHOTIIO_NET(gnio_budget_set_limit)
#define gnio_clock_monotonic_ms GHOTIIO_NET(gnio_clock_monotonic_ms)
#define gnio_clock_system GHOTIIO_NET(gnio_clock_system)
#define gnio_clock_unix_s GHOTIIO_NET(gnio_clock_unix_s)
#define gnio_conn_close GHOTIIO_NET(gnio_conn_close)
#define gnio_conn_close_staged GHOTIIO_NET(gnio_conn_close_staged)
#define gnio_conn_create GHOTIIO_NET(gnio_conn_create)
#define gnio_conn_destroy GHOTIIO_NET(gnio_conn_destroy)
#define gnio_conn_end_reason GHOTIIO_NET(gnio_conn_end_reason)
#define gnio_conn_held GHOTIIO_NET(gnio_conn_held)
#define gnio_conn_is_paused GHOTIIO_NET(gnio_conn_is_paused)
#define gnio_conn_output_buffered GHOTIIO_NET(gnio_conn_output_buffered)
#define gnio_conn_output_room GHOTIIO_NET(gnio_conn_output_room)
#define gnio_conn_pause_read GHOTIIO_NET(gnio_conn_pause_read)
#define gnio_conn_readable GHOTIIO_NET(gnio_conn_readable)
#define gnio_conn_resume_read GHOTIIO_NET(gnio_conn_resume_read)
#define gnio_conn_shutdown_write GHOTIIO_NET(gnio_conn_shutdown_write)
#define gnio_conn_start GHOTIIO_NET(gnio_conn_start)
#define gnio_conn_writable GHOTIIO_NET(gnio_conn_writable)
#define gnio_conn_write GHOTIIO_NET(gnio_conn_write)
#define gnio_end_reason_string GHOTIIO_NET(gnio_end_reason_string)
#define gnio_limits_default GHOTIIO_NET(gnio_limits_default)
#define gnio_proxy_parse GHOTIIO_NET(gnio_proxy_parse)
#define gnio_result_string GHOTIIO_NET(gnio_result_string)
#define gnio_script_advance GHOTIIO_NET(gnio_script_advance)
#define gnio_script_call GHOTIIO_NET(gnio_script_call)
#define gnio_script_closed GHOTIIO_NET(gnio_script_closed)
#define gnio_script_closed_abortively GHOTIIO_NET(gnio_script_closed_abortively)
#define gnio_script_create GHOTIIO_NET(gnio_script_create)
#define gnio_script_destroy GHOTIIO_NET(gnio_script_destroy)
#define gnio_script_fin GHOTIIO_NET(gnio_script_fin)
#define gnio_script_peer_read GHOTIIO_NET(gnio_script_peer_read)
#define gnio_script_peer_saw_fin GHOTIIO_NET(gnio_script_peer_saw_fin)
#define gnio_script_read_error GHOTIIO_NET(gnio_script_read_error)
#define gnio_script_received GHOTIIO_NET(gnio_script_received)
#define gnio_script_reset GHOTIIO_NET(gnio_script_reset)
#define gnio_script_run GHOTIIO_NET(gnio_script_run)
#define gnio_script_run_many GHOTIIO_NET(gnio_script_run_many)
#define gnio_script_send GHOTIIO_NET(gnio_script_send)
#define gnio_script_send_cuts GHOTIIO_NET(gnio_script_send_cuts)
#define gnio_script_transport GHOTIIO_NET(gnio_script_transport)
#define gnio_script_write_error GHOTIIO_NET(gnio_script_write_error)
#define gnio_timeouts_default GHOTIIO_NET(gnio_timeouts_default)
#define gnio_version_number GHOTIIO_NET(gnio_version_number)
#define gnio_version_string GHOTIIO_NET(gnio_version_string)
#define gnio_virtual_clock_advance GHOTIIO_NET(gnio_virtual_clock_advance)
#define gnio_virtual_clock_advance_to GHOTIIO_NET(gnio_virtual_clock_advance_to)
#define gnio_virtual_clock_clock GHOTIIO_NET(gnio_virtual_clock_clock)
#define gnio_virtual_clock_create GHOTIIO_NET(gnio_virtual_clock_create)
#define gnio_virtual_clock_destroy GHOTIIO_NET(gnio_virtual_clock_destroy)
#define gnio_virtual_clock_set_unix GHOTIIO_NET(gnio_virtual_clock_set_unix)

/* Internal names: hidden from the shared library, renamed all the same. */
#define GNIO_CapNode GHOTIIO_NET(GNIO_CapNode)
#define GNIO_CapTable GHOTIIO_NET(GNIO_CapTable)
#define GNIO_ClientKey GHOTIIO_NET(GNIO_ClientKey)
#define gnio_cap_table_clear GHOTIIO_NET(gnio_cap_table_clear)
#define gnio_cap_table_count GHOTIIO_NET(gnio_cap_table_count)
#define gnio_cap_table_give GHOTIIO_NET(gnio_cap_table_give)
#define gnio_cap_table_init GHOTIIO_NET(gnio_cap_table_init)
#define gnio_cap_table_take GHOTIIO_NET(gnio_cap_table_take)
#define gnio_cap_table_valid GHOTIIO_NET(gnio_cap_table_valid)
#define gnio_client_key GHOTIIO_NET(gnio_client_key)

/// @endcond

#endif // GHOTI_IO_GNIO_NAMESPACE_H
