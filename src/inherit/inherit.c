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
 * Descriptors a service manager passed: sd_listen_fds(3).
 */

#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE // syscall(), for pidfd_open
#endif

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/env.h>
#include <ghoti.io/net/inherit.h>

#include <limits.h>
#include <stdint.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#endif

#define FDS_START 3 // SD_LISTEN_FDS_START

static void clear(GNIO_InheritedSockets * out) {
  memset(out, 0, sizeof *out);
}

void gnio_inherited_free(GNIO_InheritedSockets * s) {
  if (!s) {
    return;
  }
  if (s->priv_alloc) {
    if (s->sockets) {
      s->priv_alloc->free_fn(s->priv_alloc->ctx, s->sockets);
    }
    if (s->priv_names) {
      s->priv_alloc->free_fn(s->priv_alloc->ctx, s->priv_names);
    }
  }
  clear(s);
}

#ifdef _WIN32

GNIO_Result gnio_inherited_from_environment(const GNIO_Allocator * allocator,
    bool unset_environment, GNIO_InheritedSockets * out) {
  (void)allocator;
  (void)unset_environment;
  if (!out) {
    return GNIO_ERR_INVALID;
  }
  clear(out);
  // A Windows service is not passed listening sockets through its
  // environment; a parent passes one with gcu_socket_share().
  return GNIO_ERR_UNSUPPORTED;
}

#else

/* A variable's value, allocated; NULL when it is not set (or on OOM, which
 * *oom says). */
static char * env_copy(const GNIO_Allocator * a, const char * name, bool * oom) {
  *oom = false;
  size_t n = gcu_env_get(name, NULL, 0);
  if (n == 0) {
    return NULL;
  }
  char * v = a->malloc_fn(a->ctx, n);
  if (!v) {
    *oom = true;
    return NULL;
  }
  if (gcu_env_get(name, v, n) != n) {
    // Changed between the two reads: another thread is changing the
    // environment, which the caller was asked not to do.
    a->free_fn(a->ctx, v);
    return NULL;
  }
  return v;
}

/* A decimal number with no sign, spaces or leading text, below @p max. */
static bool parse_number(const char * text, uint64_t max, uint64_t * out) {
  if (!text || !*text) {
    return false;
  }
  uint64_t v = 0;
  for (const char * p = text; *p; p++) {
    if (*p < '0' || *p > '9') {
      return false;
    }
    unsigned d = (unsigned)(*p - '0');
    if (v > (max - d) / 10) {
      return false;
    }
    v = v * 10 + d;
  }
  *out = v;
  return true;
}

/*
 * Whether LISTEN_PIDFDID names this process: the inode of a pidfd for it.
 * Where the system has no pidfd, the variable cannot be checked and the
 * process ID, already checked, is what there is.
 */
static bool pidfd_matches(uint64_t want) {
#if defined(__linux__) && defined(SYS_pidfd_open)
  long fd = syscall(SYS_pidfd_open, (long)getpid(), 0L);
  if (fd < 0) {
    return true; // a kernel without pidfds: the PID check stands alone
  }
  struct stat st;
  bool ok = fstat((int)fd, &st) == 0 && (uint64_t)st.st_ino == want;
  close((int)fd);
  return ok;
#else
  (void)want;
  return true;
#endif
}

static GNIO_Result read_environment(const GNIO_Allocator * a,
    GNIO_InheritedSockets * out) {
  bool oom = false;
  char * pid_text = env_copy(a, "LISTEN_PID", &oom);
  char * fds_text = oom ? NULL : env_copy(a, "LISTEN_FDS", &oom);
  char * pidfd_text = oom ? NULL : env_copy(a, "LISTEN_PIDFDID", &oom);
  char * names = oom ? NULL : env_copy(a, "LISTEN_FDNAMES", &oom);
  GNIO_Result r = GNIO_OK;
  uint64_t pid = 0;
  uint64_t count = 0;
  uint64_t pidfd = 0;
  if (oom) {
    r = GNIO_ERR_OOM;
  } else if (!pid_text || !fds_text) {
    r = GNIO_OK; // nothing passed
  } else if (!parse_number(pid_text, UINT64_MAX, &pid)
      || !parse_number(fds_text, (uint64_t)INT_MAX - FDS_START + 1, &count)
      || (pidfd_text && !parse_number(pidfd_text, UINT64_MAX, &pidfd))) {
    r = GNIO_ERR_FORMAT;
  } else if (pid != (uint64_t)getpid()
      || (pidfd_text && !pidfd_matches(pidfd))) {
    count = 0; // meant for another process
  } else if (count > SIZE_MAX / sizeof(GNIO_InheritedSocket)) {
    r = GNIO_ERR_FORMAT;
  }
  if (r == GNIO_OK && pid_text && fds_text && count > 0) {
    // One name per descriptor, colon-separated; "unknown" for each when
    // none were given.
    size_t fields = 1;
    if (names) {
      for (const char * p = names; *p; p++) {
        fields += *p == ':';
      }
    }
    if (names && fields != count) {
      r = GNIO_ERR_FORMAT;
    }
    if (r == GNIO_OK) {
      out->sockets = a->malloc_fn(a->ctx, (size_t)count * sizeof *out->sockets);
      if (!out->sockets) {
        r = GNIO_ERR_OOM;
      }
    }
    if (r == GNIO_OK) {
      out->priv_alloc = a;
      char * next = names;
      for (uint64_t i = 0; i < count; i++) {
        int fd = (int)(FDS_START + i);
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) {
          r = GNIO_ERR_IO;
          break;
        }
        out->sockets[i].native = fd;
        if (next) {
          out->sockets[i].name = next;
          char * colon = strchr(next, ':');
          if (colon) {
            *colon = '\0';
            next = colon + 1;
          }
        } else {
          out->sockets[i].name = "unknown";
        }
      }
      out->count = (size_t)count;
      out->priv_names = names;
      names = NULL;
    }
  }
  if (pid_text) {
    a->free_fn(a->ctx, pid_text);
  }
  if (fds_text) {
    a->free_fn(a->ctx, fds_text);
  }
  if (pidfd_text) {
    a->free_fn(a->ctx, pidfd_text);
  }
  if (names) {
    a->free_fn(a->ctx, names);
  }
  if (r != GNIO_OK) {
    gnio_inherited_free(out);
  }
  return r;
}

GNIO_Result gnio_inherited_from_environment(const GNIO_Allocator * allocator,
    bool unset_environment, GNIO_InheritedSockets * out) {
  if (!out) {
    return GNIO_ERR_INVALID;
  }
  clear(out);
  const GNIO_Allocator * a =
      allocator ? allocator : gnio_allocator_default();
  GNIO_Result r = read_environment(a, out);
  if (unset_environment) {
    (void)gcu_env_unset("LISTEN_PID");
    (void)gcu_env_unset("LISTEN_PIDFDID");
    (void)gcu_env_unset("LISTEN_FDS");
    (void)gcu_env_unset("LISTEN_FDNAMES");
  }
  return r;
}

#endif
