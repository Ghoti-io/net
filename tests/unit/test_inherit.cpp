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

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/resource.h>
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

// Variables meant for another process are not read past the process ID:
// however malformed the rest, nothing is taken, nothing changed, no error.
TEST(Inherited, MeantForAnotherProcessIsNoneEvenWhenMalformed) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    gcu_env_set("LISTEN_PID",
        std::to_string(static_cast<long>(getppid())).c_str());
    gcu_env_set("LISTEN_FDS", "2x");
    gcu_env_set("LISTEN_FDNAMES", "one");
    gcu_env_set("LISTEN_PIDFDID", "not a number");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) {
      return 2;
    }
    return s.count == 0 && !cloexec(3) && environment_clear() ? 0 : 3;
  }), 0);
}

// A LISTEN_PID that is not a number cannot be told to be another's: it is
// a broken environment, reported. So is this process's own LISTEN_PIDFDID
// when it is not a number.
TEST(Inherited, AMalformedPidOrPidfdIdIsRefused) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    GNIO_InheritedSockets s;
    gcu_env_set("LISTEN_PID", "12x");
    gcu_env_set("LISTEN_FDS", "2");
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_FORMAT
        || s.count != 0 || cloexec(3)) {
      return 2;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "2");
    gcu_env_set("LISTEN_PIDFDID", "-5");
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_FORMAT
        || s.count != 0 || cloexec(3)) {
      return 3;
    }
    return 0;
  }), 0);
}

// Valgrind keeps the limit on descriptors itself and refuses to have it
// changed, so a test that lowers it cannot run there.
bool under_valgrind() {
  const char * preload = std::getenv("LD_PRELOAD");
  return preload != nullptr && std::strstr(preload, "vgpreload") != nullptr;
}

// A count running past the largest descriptor the process may hold
// (RLIMIT_NOFILE's hard limit) is refused before anything is allocated.
TEST(Inherited, ACountPastTheDescriptorLimitIsRefused) {
  if (under_valgrind()) {
    GTEST_SKIP() << "Valgrind does not let the descriptor limit be lowered";
  }
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    struct rlimit rl;
    rl.rlim_cur = 64;
    rl.rlim_max = 64;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
      return 2;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "62"); // 3 to 64: one past
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_FORMAT
        || s.count != 0) {
      return 3;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "61"); // 3 to 63: within, but not open
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_IO
        || s.count != 0) {
      return 4;
    }
    return 0;
  }), 0);
}

// Every descriptor is checked before any is changed: one not open, after
// two that are, leaves those two as they were.
TEST(Inherited, ADescriptorNotOpenChangesNone) {
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    close(5);
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_FDS", "3");
    GNIO_InheritedSockets s;
    if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_IO
        || s.count != 0) {
      return 2;
    }
    return !cloexec(3) && !cloexec(4) ? 0 : 3;
  }), 0);
}

// A pidfd that cannot be made for a reason of its own (here, no descriptor
// left for it) is an error, not a match: only a system without pidfds falls
// back on the process ID.
TEST(Inherited, APidfdThatCannotBeMadeIsAnError) {
  if (under_valgrind()) {
    GTEST_SKIP() << "Valgrind does not let the descriptor limit be lowered";
  }
  uint64_t inode = 0;
  if (!have_pidfd(&inode)) {
    GTEST_SKIP() << "no pidfd here: the process ID is the whole check";
  }
  EXPECT_EQ(in_child([]() -> int {
    if (!place_descriptors()) {
      return 1;
    }
    uint64_t own = 0;
    if (!have_pidfd(&own)) {
      return 2;
    }
    gcu_env_set("LISTEN_PID", own_pid().c_str());
    gcu_env_set("LISTEN_PIDFDID", std::to_string(own).c_str());
    gcu_env_set("LISTEN_FDS", "2");
    struct rlimit rl;
    rl.rlim_cur = 32;
    rl.rlim_max = 32;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
      return 3;
    }
    while (dup(0) >= 0) {
    }
    GNIO_InheritedSockets s;
    GNIO_Result r = gnio_inherited_from_environment(nullptr, true, &s);
    if (r != GNIO_ERR_IO || s.count != 0) {
      return 4;
    }
    return !cloexec(3) ? 0 : 5;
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

/* ---- Across exec, as a service manager starts a service -------------------------- */

namespace {

const char * self_path = nullptr;
const char * const CHILD_FLAG = "--inherit-exec-child";

// The program run by exec: take what the environment names, adopt it, and
// echo one connection. Exit 0 when that worked.
int exec_child_main() {
  GNIO_InheritedSockets s;
  if (gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK
      || s.count != 1 || s.sockets[0].native != 3
      || std::strcmp(s.sockets[0].name, "web") != 0) {
    return 10;
  }
  if (!cloexec(3) || !environment_clear()) {
    return 11;
  }
  static std::atomic<bool> served{false};
  GNIO_Server * server = nullptr;
  if (gnio_server_create(nullptr, &server) != GNIO_OK
      || gnio_server_run_threads(server, 1) != GNIO_OK) {
    return 12;
  }
  GNIO_ListenerConfig lc;
  std::memset(&lc, 0, sizeof lc);
  lc.name = s.sockets[0].name;
  lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                     void **) -> GNIO_Result {
    std::memset(h, 0, sizeof *h);
    h->on_data = [](GNIO_Conn * c, void *, const uint8_t * d, size_t n) {
      (void)gnio_conn_write(c, d, n);
      (void)gnio_conn_close_staged(c, 1000, 1024);
      served = true;
    };
    return GNIO_OK;
  };
  int rc = 0;
  if (gnio_server_adopt_listener(server, s.sockets[0].native, GCU_SOCKET_IPV4,
          &lc, nullptr)
      != GNIO_OK) {
    rc = 13;
  }
  auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (rc == 0 && !served && std::chrono::steady_clock::now() < until) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  if (rc == 0 && !served) {
    rc = 14;
  }
  gnio_server_stop(server, 2000);
  gnio_server_join(server);
  if (gnio_server_destroy(server, nullptr) != GNIO_OK && rc == 0) {
    rc = 15;
  }
  gnio_inherited_free(&s);
  return rc;
}

} // namespace

// The whole path: a parent binds and listens, places the socket at 3 with
// the variables set, and execs; the new program finds it, adopts it and
// serves a connection the parent makes.
TEST(Inherited, AProgramStartedByExecServesWhatItInherits) {
  ASSERT_NE(self_path, nullptr);
  int lfd = tcp_socket(true);
  ASSERT_GE(lfd, 0);
  struct sockaddr_in sin;
  socklen_t len = sizeof sin;
  ASSERT_EQ(getsockname(lfd, reinterpret_cast<struct sockaddr *>(&sin), &len),
      0);
  fflush(nullptr);
  pid_t pid = fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    if (dup2(lfd, 3) != 3) {
      _exit(2);
    }
    if (lfd != 3) {
      close(lfd);
    }
    (void)fcntl(3, F_SETFD, 0); // passed on across exec
    gcu_env_set("LISTEN_PID", own_pid().c_str()); // exec keeps the PID
    gcu_env_set("LISTEN_FDS", "1");
    gcu_env_set("LISTEN_FDNAMES", "web");
    gcu_env_unset("LISTEN_PIDFDID");
    char * argv[] = {const_cast<char *>(self_path),
        const_cast<char *>(CHILD_FLAG), nullptr};
    execv(self_path, argv);
    _exit(3);
  }
  close(lfd);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(c, 0);
  ASSERT_EQ(connect(c, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin),
      0);
  ASSERT_EQ(send(c, "inherited", 9, 0), 9);
  std::string got;
  char buf[64];
  struct pollfd p;
  p.fd = c;
  p.events = POLLIN;
  while (got.size() < 9 && poll(&p, 1, 5000) > 0) {
    ssize_t n = recv(c, buf, sizeof buf, 0);
    if (n <= 0) {
      break;
    }
    got.append(buf, static_cast<size_t>(n));
  }
  close(c);
  EXPECT_EQ(got, "inherited");
  int status = 0;
  ASSERT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

#endif

int main(int argc, char ** argv) {
#ifndef _WIN32
  self_path = argv[0];
  if (argc > 1 && std::strcmp(argv[1], CHILD_FLAG) == 0) {
    return exec_child_main();
  }
#endif
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
