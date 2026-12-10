/**
 * @file
 *
 * Descriptors a service manager passed (sd_listen_fds(3)): found in the
 * environment, named, set close-on-exec, and refused when meant for another
 * process. Each case that passes descriptors runs in a child process, so
 * that descriptors 3 onward and the environment are its own.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/cutil/env.h>
#include <ghoti.io/net/net.h>

#include <cstring>
#include <string>

#ifndef _WIN32
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#endif

#ifdef _WIN32

TEST(Inherited, IsUnsupportedOnWindows) {
  GNIO_InheritedSockets s;
  EXPECT_EQ(gnio_inherited_from_environment(nullptr, false, &s),
      GNIO_ERR_UNSUPPORTED);
  EXPECT_EQ(s.count, 0u);
  gnio_inherited_free(&s);
}

#else

namespace {

void clear_environment() {
  gcu_env_unset("LISTEN_PID");
  gcu_env_unset("LISTEN_PIDFDID");
  gcu_env_unset("LISTEN_FDS");
  gcu_env_unset("LISTEN_FDNAMES");
}

bool environment_clear() {
  return !gcu_env_has("LISTEN_PID") && !gcu_env_has("LISTEN_PIDFDID")
      && !gcu_env_has("LISTEN_FDS") && !gcu_env_has("LISTEN_FDNAMES");
}

int tcp_socket(bool listening) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  struct sockaddr_in sin;
  std::memset(&sin, 0, sizeof sin);
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin) != 0
      || (listening && listen(fd, 8) != 0)) {
    close(fd);
    return -1;
  }
  return fd;
}

// Put a listening socket at 3 and a bound, not listening one at 4, neither
// close-on-exec, as a service manager would pass them.
bool place_descriptors() {
  int a = tcp_socket(true);
  int b = tcp_socket(false);
  if (a < 0 || b < 0 || dup2(a, 3) != 3 || dup2(b, 4) != 4) {
    return false;
  }
  if (a != 3) {
    close(a);
  }
  if (b != 4) {
    close(b);
  }
  return fcntl(3, F_SETFD, 0) == 0 && fcntl(4, F_SETFD, 0) == 0;
}

bool cloexec(int fd) {
  int f = fcntl(fd, F_GETFD);
  return f >= 0 && (f & FD_CLOEXEC);
}

// Run @p body in a child; it returns 0 for a pass, or the number of the
// check that failed.
int in_child(int (*body)()) {
  fflush(nullptr);
  pid_t pid = fork();
  if (pid == 0) {
    _exit(body());
  }
  int status = 0;
  if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
    return -1;
  }
  return WEXITSTATUS(status);
}

std::string own_pid() {
  return std::to_string(static_cast<long>(getpid()));
}

bool have_pidfd(uint64_t * inode) {
#if defined(__linux__) && defined(SYS_pidfd_open)
  long fd = syscall(SYS_pidfd_open, static_cast<long>(getpid()), 0L);
  if (fd < 0) {
    return false;
  }
  struct stat st;
  bool ok = fstat(static_cast<int>(fd), &st) == 0;
  close(static_cast<int>(fd));
  *inode = static_cast<uint64_t>(st.st_ino);
  return ok;
#else
  (void)inode;
  return false;
#endif
}

} // namespace

TEST(Inherited, NothingPassedIsNone) {
  clear_environment();
  GNIO_InheritedSockets s;
  ASSERT_EQ(gnio_inherited_from_environment(nullptr, true, &s), GNIO_OK);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(s.sockets, nullptr);
  gnio_inherited_free(&s);
  gnio_inherited_free(nullptr);
  EXPECT_EQ(gnio_inherited_from_environment(nullptr, false, nullptr),
      GNIO_ERR_INVALID);
}

TEST(Inherited, DescriptorsAreFoundNamedAndCloseOnExec) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "2");
    gcu_env_set("LISTEN_FDNAMES", "web:admin");
    uint64_t inode = 0;
    if (have_pidfd(&inode)) {
      gcu_env_set("LISTEN_PIDFDID", std::to_string(inode).c_str());
    }
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) {
      return 2;
    }
    if (s.count != 2 || s.sockets[0].native != 3 || s.sockets[1].native != 4) {
      return 3;
    }
    if (std::strcmp(s.sockets[0].name, "web") != 0
        || std::strcmp(s.sockets[1].name, "admin") != 0) {
      return 4;
    }
    if (!cloexec(3) || !cloexec(4)) {
      return 5;
    }
    if (!environment_clear()) {
      return 6;
    }
    gnio_inherited_free(&s);
    return 0;
  }), 0);
}

TEST(Inherited, WithoutNamesEachIsUnknown) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "2");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, false, &s) != GNIO_OK
        || s.count != 2) {
      return 2;
    }
    if (std::strcmp(s.sockets[0].name, "unknown") != 0
        || std::strcmp(s.sockets[1].name, "unknown") != 0) {
      return 3;
    }
    if (!gcu_env_has("LISTEN_FDS")) {
      return 4; // not asked to unset
    }
    gnio_inherited_free(&s);
    return 0;
  }), 0);
}

// Variables a parent left set are meant for it, not for this process: no
// descriptor is taken, and none is changed.
TEST(Inherited, MeantForAnotherProcessIsNone) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    gcu_env_set("LISTEN_PID",
        std::to_string(static_cast<long>(getppid())).c_str());
    gcu_env_set("LISTEN_FDS", "2");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) {
      return 2;
    }
    if (s.count != 0 || cloexec(3)) {
      return 3;
    }
    if (!environment_clear()) {
      return 4;
    }
    return 0;
  }), 0);
}

TEST(Inherited, AnotherProcessesPidfdIsNone) {
  uint64_t inode = 0;
  if (!have_pidfd(&inode)) {
    GTEST_SKIP() << "no pidfd here: the process ID is the whole check";
  }
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    uint64_t own = 0;
    have_pidfd(&own);
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_PIDFDID", std::to_string(own + 1).c_str());
    gcu_env_set("LISTEN_FDS", "2");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, false, &s) != GNIO_OK) {
      return 2;
    }
    return s.count == 0 ? 0 : 3;
  }), 0);
}

TEST(Inherited, MalformedVariablesAreRefusedAndStillUnset) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    struct Case {
      const char * fds;
      const char * names;
    } cases[] = {
        {"2x", nullptr},
        {"-1", nullptr},
        {"", nullptr},
        {"99999999999999999999", nullptr},
        {"2147483647", nullptr}, // runs past the largest descriptor
        {"2", "web"},            // one name for two
        {"2", "a:b:c"},
    };
    int n = 10;
    for (const Case & c : cases) {
      gcu_env_set("LISTEN_PID", own_pid().c_str());
      gcu_env_set("LISTEN_FDS", c.fds);
      if (c.names) {
        gcu_env_set("LISTEN_FDNAMES", c.names);
      }
      GNIO_InheritedSockets s;
      if (gnio_inherited_from_environment(nullptr, true, &s)
          != GNIO_ERR_FORMAT) {
        return n;
      }
      if (s.count != 0 || s.sockets != nullptr || !environment_clear()) {
        return n + 1;
      }
      n += 2;
    }
    return 0;
  }), 0);
}

TEST(Inherited, ADescriptorNotOpenIsAnError) {
  EXPECT_EQ(in_child([]() -> int {
    close(3);
    close(4);
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "1");
    GNIO_InheritedSockets s;
    return gnio_inherited_from_environment(nullptr, true, &s) == GNIO_ERR_IO
            && s.count == 0
        ? 0
        : 1;
  }), 0);
}

// What is found is then checked by the adoption: the listening socket is
// taken, and the one that is not listening is refused and left open.
TEST(Inherited, TheAdoptionChecksWhatWasFound) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "2");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK
        || s.count != 2) {
      return 2;
    }
    GNIO_Server * server = nullptr;
    if (gnio_server_create(nullptr, &server) != GNIO_OK
        || gnio_server_run_threads(server, 1) != GNIO_OK) {
      return 3;
    }
    GNIO_ListenerConfig lc;
    std::memset(&lc, 0, sizeof lc);
    lc.name = s.sockets[0].name;
    lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                       void **) -> GNIO_Result { return GNIO_ERR_REFUSED; };
    int rc = 0;
    if (gnio_server_adopt_listener(server, s.sockets[0].native,
            GCU_SOCKET_IPV4, &lc, nullptr)
        != GNIO_OK) {
      rc = 4;
    } else if (gnio_server_adopt_listener(server, s.sockets[1].native,
                   GCU_SOCKET_IPV4, &lc, nullptr)
        != GNIO_ERR_INVALID) {
      rc = 5;
    } else if (fcntl(4, F_GETFD) < 0) {
      rc = 6;
    }
    gnio_server_stop(server, 0);
    gnio_server_join(server);
    if (gnio_server_destroy(server, nullptr) != GNIO_OK && rc == 0) {
      rc = 7;
    }
    gnio_inherited_free(&s);
    return rc;
  }), 0);
}

#endif

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
