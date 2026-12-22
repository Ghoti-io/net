/**
 * @file
 *
 * The endpoint: contexts counted by the connections that use them, swaps
 * that never free a context in use, the stores every context shares, borrowed
 * objects released once, and destruction refused while anything holds it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <memory>
#include <thread>

using namespace tlsfx;

namespace {

size_t released_count;
void count_release(void *, void *) {
  released_count++;
}

// A connection that has completed its handshake under the endpoint's
// current context, and holds that context until it is destroyed.
struct Live {
  Recorder r;
  Net n;
  Client c;
  explicit Live(Endpoint & e) {
    EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    c.step(n);
    EXPECT_EQ(start_tls(n, e), GNIO_OK);
    exchange(n, c);
    EXPECT_TRUE(c.connected());
  }
  // Still served: a byte each way.
  bool echoes() {
    size_t before = r.data.size();
    c.write("x");
    c.step(n);
    n.run();
    if (r.data.size() != before + 1) {
      return false;
    }
    size_t had = c.plain.size();
    EXPECT_EQ(gnio_conn_write(n.conn, u8("y"), 1), GNIO_OK);
    n.run();
    c.step(n);
    return c.plain.size() == had + 1;
  }
};

} // namespace

// The endpoint's allocator carries all of TLS's state: its contexts, and
// each connection's handshake and record state, which is charged while the
// connection lives and given back when it ends.
TEST(TlsEndpoint, TlsStateIsChargedToTheEndpointsAllocator) {
  GNIO_Budget * b = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 1 << 24, &b), GNIO_OK);
  {
    Endpoint e(true, 0, false);
    ASSERT_EQ(e.make(gnio_budget_allocator(b)), GNIO_OK);
    size_t base = gnio_budget_in_use(b);
    EXPECT_GT(base, 0u) << "the context is not charged";
    {
      Recorder r;
      Net n;
      Client c;
      ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
      c.step(n);
      ASSERT_EQ(start_tls(n, e), GNIO_OK);
      size_t started = gnio_budget_in_use(b);
      EXPECT_GT(started, base) << "the connection's tls state is not charged";
      exchange(n, c);
      ASSERT_TRUE(c.connected());
      EXPECT_GT(gnio_budget_in_use(b), base);
    }
    EXPECT_EQ(gnio_budget_in_use(b), base) << "the connection's state stayed";
  }
  EXPECT_EQ(gnio_budget_in_use(b), 0u);
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
}

TEST(TlsEndpoint, OldContextLivesUntilItsLastConnectionEnds) {
  Quarantine q;
  {
    Endpoint e(true, 0, false);
    ASSERT_EQ(e.make(&q.a), GNIO_OK);
    ASSERT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 1u);
    std::unique_ptr<Live> a(new Live(e));
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 2u);
    std::unique_ptr<Live> b(new Live(e));
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 3u);
    std::unique_ptr<Live> c(new Live(e));
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 4u);
    EXPECT_TRUE(a->echoes());
    EXPECT_TRUE(b->echoes());
    EXPECT_TRUE(c->echoes());
    b.reset();
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 3u);
    EXPECT_TRUE(a->echoes());
    a.reset();
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 2u);
    EXPECT_TRUE(c->echoes());
    c.reset();
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 1u);
  }
  EXPECT_EQ(q.double_frees, 0u);
  EXPECT_TRUE(q.live.empty()) << q.live.size() << " blocks never freed";
}

// The same contexts, through an allocator that overwrites every block as it
// is freed: a context freed while a connection still uses it is then read as
// garbage, not as what it held. The connections run in a child process (a
// death test), so that a crash from that garbage is this test's failure
// rather than the end of the program. The child exits 0 only when every
// connection was still served.
namespace poisoned {
void * m(void *, size_t n) {
  size_t * h = static_cast<size_t *>(std::malloc(sizeof(max_align_t) + n));
  if (!h) {
    return nullptr;
  }
  *h = n;
  return reinterpret_cast<char *>(h) + sizeof(max_align_t);
}
void f(void *, void * p) {
  if (!p) {
    return;
  }
  size_t * h = reinterpret_cast<size_t *>(
      static_cast<char *>(p) - sizeof(max_align_t));
  std::memset(h, 0xDD, sizeof(max_align_t) + *h);
  std::free(h);
}
void * c(void * ctx, size_t n, size_t z) {
  void * p = m(ctx, n * z);
  if (p) {
    std::memset(p, 0, n * z);
  }
  return p;
}
void * r(void * ctx, void * p, size_t n) {
  if (!p) {
    return m(ctx, n);
  }
  size_t old = *reinterpret_cast<size_t *>(
      static_cast<char *>(p) - sizeof(max_align_t));
  void * q = m(ctx, n);
  if (q) {
    std::memcpy(q, p, old < n ? old : n);
    f(ctx, p);
  }
  return q;
}
// Three connections, each on a context swapped out under it; true when
// each is still served after every swap and after the others end.
bool old_contexts_served() {
  GNIO_Allocator a{nullptr, m, c, r, f};
  bool ok = true;
  Endpoint e(true, 0, false);
  if (e.make(&a) != GNIO_OK) {
    return false;
  }
  std::unique_ptr<Live> x(new Live(e));
  ok = ok && gnio_tls_endpoint_swap(e.ep, &e.settings) == GNIO_OK;
  std::unique_ptr<Live> y(new Live(e));
  ok = ok && gnio_tls_endpoint_swap(e.ep, &e.settings) == GNIO_OK;
  ok = ok && x->echoes() && y->echoes();
  y.reset();
  ok = ok && x->echoes();
  x.reset();
  return ok;
}
} // namespace poisoned

TEST(TlsEndpoint, OldContextsServeThroughAPoisoningAllocator) {
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(std::exit(poisoned::old_contexts_served() ? 0 : 1),
      ::testing::ExitedWithCode(0), "");
}

// The stores' release callbacks count; the test frees the stores once the
// endpoint is gone, so a release run too early or twice is a wrong count,
// not a store freed under a context.
static size_t status_released = 0;
static size_t revocation_released = 0;

TEST(TlsEndpoint, StoresAreTheSameAcrossSwaps) {
  status_released = 0;
  revocation_released = 0;
  GTLS_StatusStore * status = nullptr;
  GCERT_RevocationStore * revocation = nullptr;
  ASSERT_EQ(gtls_status_store_new(nullptr, &status), GTLS_OK);
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &revocation), GCERT_OK);
  GNIO_TlsRef * sref = nullptr;
  GNIO_TlsRef * rref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, status,
      [](void *, void *) { status_released++; }, nullptr, &sref), GNIO_OK);
  ASSERT_EQ(gnio_tls_ref_create(nullptr, revocation,
      [](void *, void *) { revocation_released++; }, nullptr, &rref),
      GNIO_OK);
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  // Freed blocks are parked: a context freed under its connection stays
  // readable, where a block used again could hold a lock that never opens.
  Quarantine q;
  {
    Endpoint e(true, 0, false);
    e.ec.status_store = sref;
    e.ec.revocation_store = rref;
    e.settings.trust = trust;
    e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    ASSERT_EQ(e.make(&q.a), GNIO_OK);
    // The endpoint holds its own references.
    ASSERT_EQ(gnio_tls_ref_release(sref), GNIO_OK);
    ASSERT_EQ(gnio_tls_ref_release(rref), GNIO_OK);
    ASSERT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    for (int round = 0; round < 3; round++) {
      SCOPED_TRACE(round);
      const void * s = nullptr;
      const void * r = nullptr;
      gnio_tls_endpoint_built_stores(e.ep, &s, &r);
      EXPECT_EQ(s, status);
      EXPECT_EQ(r, revocation);
      Live l(e);
      ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    }
    // A swap to settings that check no client: the status store still, and
    // no revocation store, which tls would refuse there.
    ServerConfig plain;
    GNIO_TlsSettings s = e.settings;
    s.config = &plain.cfg;
    s.trust = nullptr;
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_OK);
    const void * bs = nullptr;
    const void * br = nullptr;
    gnio_tls_endpoint_built_stores(e.ep, &bs, &br);
    EXPECT_EQ(bs, status);
    EXPECT_EQ(br, nullptr);
    Live l(e);
    EXPECT_EQ(status_released, 0u);
    EXPECT_EQ(revocation_released, 0u);
  }
  EXPECT_EQ(status_released, 1u);
  EXPECT_EQ(revocation_released, 1u);
  gtls_status_store_free(status);
  gcert_revstore_free(revocation);
}

TEST(TlsEndpoint, SwapNamingAStoreIsRefused) {
  GTLS_StatusStore * status = nullptr;
  ASSERT_EQ(gtls_status_store_new(nullptr, &status), GTLS_OK);
  GCERT_RevocationStore * revocation = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &revocation), GCERT_OK);
  {
    Endpoint e;
    ServerConfig other;
    GNIO_TlsSettings s = e.settings;
    s.config = &other.cfg;
    other.cfg.status_store = status;
    EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_ERR_INVALID);
    other.cfg.status_store = nullptr;
    other.cfg.revocation_store = revocation;
    EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_ERR_INVALID);
    EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 1u);
    const void * bs = nullptr;
    const void * br = nullptr;
    gnio_tls_endpoint_built_stores(e.ep, &bs, &br);
    EXPECT_EQ(bs, nullptr);
    EXPECT_EQ(br, nullptr);
    // Refused at creation too.
    Endpoint f(true, 0, false);
    f.sc->cfg.status_store = status;
    EXPECT_EQ(f.make(), GNIO_ERR_INVALID);
    f.sc->cfg.status_store = nullptr;
    ASSERT_EQ(f.make(), GNIO_OK);
  }
  gtls_status_store_free(status);
  gcert_revstore_free(revocation);
}

TEST(TlsEndpoint, DestroyIsRefusedWhileAConnectionHoldsAContext) {
  Quarantine q;
  Endpoint e(true, 0, false);
  ASSERT_EQ(e.make(&q.a), GNIO_OK);
  std::unique_ptr<Live> l(new Live(e));
  ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
  size_t out = 99;
  GNIO_Result r = gnio_tls_endpoint_destroy(e.ep, &out);
  EXPECT_EQ(r, GNIO_ERR_REFUSED);
  EXPECT_EQ(out, 1u);
  if (r == GNIO_OK) {
    e.ep = nullptr; // freed after all: never touched again
    l.release();
    return;
  }
  EXPECT_TRUE(l->echoes());
  l.reset();
  // A listener's hold refuses it the same way.
  gnio_tls_endpoint_hold(e.ep);
  EXPECT_EQ(gnio_tls_endpoint_destroy(e.ep, &out), GNIO_ERR_REFUSED);
  EXPECT_EQ(out, 1u);
  gnio_tls_endpoint_unhold(e.ep);
  // The fixture destroys it now, and expects GNIO_OK.
}

TEST(TlsEndpoint, SwapRefusalsChangeNothing) {
  Endpoint e(true, 1);
  GNIO_TlsSettings s = e.settings;
  EXPECT_EQ(gnio_tls_endpoint_swap(nullptr, &s), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, nullptr), GNIO_ERR_INVALID);
  s.strict_server_name = GNIO_SNI_STRICT_OFF;
  ServerConfig unnamed(false);
  GNIO_TlsSettings bad = s;
  bad.config = &unnamed.cfg;
  bad.strict_server_name = GNIO_SNI_STRICT_ON;
  EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, &bad), GNIO_ERR_INVALID);
  EXPECT_TRUE(gnio_tls_strict_in_effect(e.ep));
  ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_OK);
  EXPECT_FALSE(gnio_tls_strict_in_effect(e.ep));
  EXPECT_EQ(gnio_tls_endpoint_live_contexts(e.ep), 1u);
  // The new settings apply to the next connection: an unknown name is
  // served (with the default identity, which the client then finds does not
  // name the host) rather than refused with unrecognized_name.
  Recorder r;
  Net n;
  Client c("unknown.test", {"toyline"});
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  EXPECT_EQ(gtls_conn_failure(c.conn), GTLS_ERR_CERT_HOST);
  EXPECT_NE(gtls_conn_peer_alert(c.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
}

TEST(TlsRef, ReleaseCallbackRunsOnceAtTheLastRelease) {
  Quarantine q;
  released_count = 0;
  int object = 0;
  GNIO_TlsRef * ref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(&q.a, &object, count_release, nullptr, &ref),
      GNIO_OK);
  {
    Endpoint e(true, 0, false);
    e.settings.user_data = ref;
    ASSERT_EQ(e.make(&q.a), GNIO_OK);
    ASSERT_EQ(gnio_tls_ref_release(ref), GNIO_OK);
    std::unique_ptr<Live> a(new Live(e));
    // Two swaps: the middle context is freed by the second, unused.
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
    EXPECT_EQ(released_count, 0u);
    a.reset();
    EXPECT_EQ(released_count, 0u) << "released while a context holds it";
  }
  EXPECT_EQ(released_count, 1u);
}

// A release callback that blocks until the test lets it go.
// A release callback that holds the thread it runs on until the test opens
// the gate. It holds only the thread that ends the connection, never the
// test's own, and never for more than ten seconds: a release in the wrong
// place fails the test rather than hanging it.
namespace gate {
std::atomic<bool> entered{false};
std::atomic<bool> open{false};
std::thread::id test_thread;
void blocking_release(void *, void *) {
  if (std::this_thread::get_id() == test_thread) {
    ADD_FAILURE() << "the release callback ran on the test's thread";
    return;
  }
  entered = true;
  auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (!open && std::chrono::steady_clock::now() < until) {
    std::this_thread::yield();
  }
}
} // namespace gate

// The last connection on an old context ends on another thread, and the
// context's last ref is released there: until the release callback has
// returned and the context is freed, the endpoint counts it as outstanding,
// and its destruction is refused.
TEST(TlsEndpoint, DestroyIsRefusedUntilAContextHasBeenFreed) {
  Quarantine q;
  gate::entered = false;
  gate::open = false;
  gate::test_thread = std::this_thread::get_id();
  int object = 0;
  GNIO_TlsRef * ref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(&q.a, &object, gate::blocking_release,
      nullptr, &ref), GNIO_OK);
  Endpoint e(true, 0, false);
  e.settings.user_data = ref;
  ASSERT_EQ(e.make(&q.a), GNIO_OK);
  ASSERT_EQ(gnio_tls_ref_release(ref), GNIO_OK); // the context holds it
  std::unique_ptr<Live> l(new Live(e));
  e.settings.user_data = nullptr;
  ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
  // Only the old context, held by the connection, holds the ref now.
  GNIO_Conn * conn = l->n.conn;
  l->n.conn = nullptr;
  std::thread ender([conn] { gnio_conn_destroy(conn); });
  auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (!gate::entered && std::chrono::steady_clock::now() < until) {
    std::this_thread::yield();
  }
  EXPECT_TRUE(gate::entered) << "the release callback never ran";
  size_t out = 99;
  GNIO_Result r = gnio_tls_endpoint_destroy(e.ep, &out);
  EXPECT_EQ(r, GNIO_ERR_REFUSED) << "destroyed under the release callback";
  EXPECT_EQ(out, 1u);
  if (r == GNIO_OK) {
    e.ep = nullptr; // freed: never touched again
  }
  gate::open = true;
  ender.join();
  if (e.ep) {
    EXPECT_EQ(gnio_tls_endpoint_destroy(e.ep, &out), GNIO_OK) << out;
    e.ep = nullptr;
  }
  l.reset();
  EXPECT_EQ(q.double_frees, 0u);
}

TEST(TlsRef, ReleasePastZeroIsRefused) {
  Quarantine q;
  released_count = 0;
  int object = 0;
  EXPECT_EQ(gnio_tls_ref_release(nullptr), GNIO_ERR_INVALID);
  GNIO_TlsRef * ref = nullptr;
  EXPECT_EQ(gnio_tls_ref_create(&q.a, nullptr, nullptr, nullptr, &ref),
      GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_tls_ref_create(&q.a, &object, count_release, nullptr, &ref),
      GNIO_OK);
  {
    Endpoint e(true, 0, false);
    e.settings.user_data = ref;
    ASSERT_EQ(e.make(&q.a), GNIO_OK);
    EXPECT_EQ(gnio_tls_ref_release(ref), GNIO_OK);
    EXPECT_EQ(gnio_tls_ref_release(ref), GNIO_ERR_INVALID);
    EXPECT_EQ(released_count, 0u);
  }
  EXPECT_EQ(released_count, 1u);
  // With nothing else holding it, the one release frees it.
  ASSERT_EQ(gnio_tls_ref_create(&q.a, &object, count_release, nullptr, &ref),
      GNIO_OK);
  EXPECT_EQ(gnio_tls_ref_release(ref), GNIO_OK);
  EXPECT_EQ(released_count, 2u);
  EXPECT_EQ(q.double_frees, 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
