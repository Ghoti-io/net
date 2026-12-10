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
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64 // a 64-bit st_ino on 32-bit systems too
#endif

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/env.h>
#include <ghoti.io/net/inherit.h>

#include <limits.h>
#include <stdint.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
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

typedef enum {
  PIDFD_THIS,        // the inode of this process's pidfd
  PIDFD_OTHER,       // some other inode: another process's
  PIDFD_UNSUPPORTED, // the system gives no pidfd: the PID is the whole check
  PIDFD_ERROR,       // a pidfd could not be made for a reason of its own
} PidfdMatch;

#ifdef __linux__
// A pidfd's inode is 64 bits, as LISTEN_PIDFDID is: compared in full.
_Static_assert(sizeof(((struct stat *)0)->st_ino) >= 8,
    "st_ino must hold a 64-bit inode");
#endif

/*
 * Whether LISTEN_PIDFDID names this process: the inode of a pidfd for it.
 * Only a system without pidfds (pidfd_open unknown, ENOSYS, or refusing its
 * arguments, EINVAL) falls back on the process ID; any other failure (out of
 * descriptors or memory, a policy refusing the call) is an error, never a
 * match.
 */
static PidfdMatch pidfd_matches(uint64_t want) {
#if defined(__linux__) && defined(SYS_pidfd_open)
  long fd = syscall(SYS_pidfd_open, (long)getpid(), 0L);
  if (fd < 0) {
    return errno == ENOSYS || errno == EINVAL ? PIDFD_UNSUPPORTED
                                              : PIDFD_ERROR;
  }
  struct stat st;
  int r = fstat((int)fd, &st);
  close((int)fd);
  if (r != 0) {
    return PIDFD_ERROR;
  }
  return (uint64_t)st.st_ino == want ? PIDFD_THIS : PIDFD_OTHER;
#else
  (void)want;
  return PIDFD_UNSUPPORTED;
#endif
}

/* The largest descriptor this process may hold, plus one: RLIMIT_NOFILE's
 * hard limit (or the most a descriptor can be, when that is unlimited). */
static uint64_t descriptor_bound(void) {
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY
      && (uint64_t)rl.rlim_max < (uint64_t)INT_MAX) {
    return (uint64_t)rl.rlim_max;
  }
  return (uint64_t)INT_MAX;
}

/*
 * Whether the variables are this process's, before anything else in them is
 * read: GNIO_OK with *mine set or cleared, ::GNIO_ERR_FORMAT for a
 * LISTEN_PID (or, when it is this process's, a LISTEN_PIDFDID) that is not
 * a number, ::GNIO_ERR_IO when the pidfd could not be checked.
 */
static GNIO_Result for_this_process(const char * pid_text,
    const char * pidfd_text, bool * mine) {
  uint64_t pid = 0;
  uint64_t pidfd = 0;
  *mine = false;
  if (!parse_number(pid_text, UINT64_MAX, &pid)) {
    return GNIO_ERR_FORMAT; // whose they are cannot be told
  }
  if (pid != (uint64_t)getpid()) {
    return GNIO_OK; // meant for another process: nothing else is read
  }
  if (pidfd_text) {
    if (!parse_number(pidfd_text, UINT64_MAX, &pidfd)) {
      return GNIO_ERR_FORMAT;
    }
    switch (pidfd_matches(pidfd)) {
    case PIDFD_OTHER:
      return GNIO_OK;
    case PIDFD_ERROR:
      return GNIO_ERR_IO;
    case PIDFD_THIS:
    case PIDFD_UNSUPPORTED:
      break;
    }
  }
  *mine = true;
  return GNIO_OK;
}

/*
 * Every descriptor is checked open before any is changed, and if setting
 * close-on-exec fails part way, those already set are put back: a failure
 * leaves the descriptors as they were.
 */
static GNIO_Result take_descriptors(const GNIO_Allocator * a, uint64_t count,
    char * names, GNIO_InheritedSockets * out) {
  for (uint64_t i = 0; i < count; i++) {
    if (fcntl((int)(FDS_START + i), F_GETFD) < 0) {
      return GNIO_ERR_IO; // not open
    }
  }
  out->sockets = a->malloc_fn(a->ctx, (size_t)count * sizeof *out->sockets);
  int * before = a->malloc_fn(a->ctx, (size_t)count * sizeof *before);
  if (!out->sockets || !before) {
    if (before) {
      a->free_fn(a->ctx, before);
    }
    return GNIO_ERR_OOM; // freed by the caller's gnio_inherited_free
  }
  out->priv_alloc = a;
  GNIO_Result r = GNIO_OK;
  uint64_t set = 0;
  for (; set < count; set++) {
    int fd = (int)(FDS_START + set);
    before[set] = fcntl(fd, F_GETFD);
    if (before[set] < 0
        || fcntl(fd, F_SETFD, before[set] | FD_CLOEXEC) != 0) {
      r = GNIO_ERR_IO;
      break;
    }
  }
  if (r != GNIO_OK) {
    for (uint64_t i = 0; i < set; i++) {
      (void)fcntl((int)(FDS_START + i), F_SETFD, before[i]);
    }
    a->free_fn(a->ctx, before);
    return r;
  }
  a->free_fn(a->ctx, before);
  char * next = names;
  for (uint64_t i = 0; i < count; i++) {
    out->sockets[i].native = (int)(FDS_START + i);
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
  return GNIO_OK;
}

static GNIO_Result read_environment(const GNIO_Allocator * a,
    GNIO_InheritedSockets * out) {
  bool oom = false;
  char * pid_text = env_copy(a, "LISTEN_PID", &oom);
  char * fds_text = oom ? NULL : env_copy(a, "LISTEN_FDS", &oom);
  char * pidfd_text = oom ? NULL : env_copy(a, "LISTEN_PIDFDID", &oom);
  char * names = oom ? NULL : env_copy(a, "LISTEN_FDNAMES", &oom);
  GNIO_Result r = GNIO_OK;
  bool mine = false;
  uint64_t count = 0;
  if (oom) {
    r = GNIO_ERR_OOM;
  } else if (pid_text && fds_text) {
    r = for_this_process(pid_text, pidfd_text, &mine);
  }
  if (r == GNIO_OK && mine) {
    uint64_t bound = descriptor_bound();
    if (!parse_number(fds_text, (uint64_t)INT_MAX, &count)
        || count > bound - FDS_START) {
      r = GNIO_ERR_FORMAT; // runs past the largest descriptor
    } else if (count > SIZE_MAX / sizeof(GNIO_InheritedSocket)) {
      r = GNIO_ERR_FORMAT;
    }
  }
  if (r == GNIO_OK && mine && count > 0) {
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
    } else {
      r = take_descriptors(a, count, names, out);
      if (r == GNIO_OK) {
        out->priv_names = names;
        names = NULL;
      }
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
    if (!out->priv_alloc && out->sockets) {
      a->free_fn(a->ctx, out->sockets); // allocated before the allocator
      out->sockets = NULL;              // was recorded
    }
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
