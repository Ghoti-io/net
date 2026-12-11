/**
 * @file
 *
 * Ticket-key rotation (RFC 9325 section 3.4): the new key seals, the old ones
 * keep opening for exactly the lifetime of a ticket they sealed, expired keys
 * leave the keyring wiped, and the keyring's bound.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <cstdlib>
#include <map>
#include <memory>

using namespace tlsfx;

namespace {

const int64_t B = 1700000000; // the virtual clock's Unix second at start
const int64_t L = GTLS_TICKET_LIFETIME_DEFAULT;

GTLS_TicketKey make_key(char name, int64_t not_before, int64_t not_after) {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, name, sizeof k.name);
  std::memset(k.key, name ^ 0x5a, sizeof k.key);
  k.not_before = not_before;
  k.not_after = not_after;
  return k;
}

// A handshake at Unix second @p when, offering @p offer; whether it resumed,
// and the first ticket it was sent (which the caller frees).
struct Visit {
  bool offered = false; // the client offered the ticket (inside its lifetime)
  bool resumed = false;
  bool connected = false;
  GTLS_Session * ticket = nullptr;
};

// The client's clock may be set apart (@p client_when): it offers a ticket
// only inside the lifetime by its own clock, so a server's own refusal is
// reached by a client whose clock is behind.
Visit visit(Endpoint & e, int64_t when, const GTLS_Session * offer,
    int64_t client_when = 0) {
  Visit v;
  Recorder r;
  Net n;
  EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  // The clock first, so that the handshake runs at @p when.
  EXPECT_EQ(gnio_script_advance(n.script, uint64_t(when - B) * 1000), GNIO_OK);
  n.run();
  Client c("toy.test", {}, nullptr, false, offer,
      client_when ? client_when : when);
  c.step(n);
  EXPECT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  v.connected = c.connected();
  v.offered = offer && c.session_result == GTLS_OK;
  if (!v.connected) {
    ADD_FAILURE() << "at " << when - B << ": client " << gtls_result_string(
        gtls_conn_failure(c.conn)) << " alert " << gtls_conn_peer_alert(c.conn)
        << ", server end " << gnio_end_reason_string(r.end_reason);
  }
  v.resumed = gtls_conn_resumed(c.conn) != 0;
  if (gtls_conn_session_count(c.conn) > 0) {
    EXPECT_EQ(gtls_conn_session(c.conn, 0, &v.ticket), GTLS_OK);
  }
  return v;
}

std::vector<char> names(Endpoint & e) {
  size_t count = 0;
  const GTLS_TicketKey * ring = gnio_tls_endpoint_keyring(e.ep, &count);
  std::vector<char> out;
  for (size_t i = 0; i < count; i++) {
    out.push_back(static_cast<char>(ring[i].name[0]));
  }
  return out;
}

} // namespace

TEST(TicketRotation, NoKeysMeansNoTickets) {
  Endpoint e;
  Visit v = visit(e, B, nullptr);
  EXPECT_TRUE(v.connected);
  EXPECT_EQ(v.ticket, nullptr);
}

TEST(TicketRotation, OldTicketOpensInsideTheOverlap) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  Visit first = visit(e, B + 100, nullptr);
  ASSERT_NE(first.ticket, nullptr);
  GTLS_TicketKey b = make_key('B', B + 101, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &b, B + 100), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'B', 'A'}));
  Visit inside = visit(e, B + 101 + 3600, first.ticket);
  EXPECT_TRUE(inside.connected);
  EXPECT_TRUE(inside.offered);
  EXPECT_TRUE(inside.resumed) << "the ticket under the old key was refused";
  Visit after = visit(e, B + 100 + L + 1, first.ticket);
  EXPECT_TRUE(after.connected);
  EXPECT_FALSE(after.resumed);
  gtls_session_free(first.ticket);
  gtls_session_free(inside.ticket);
  gtls_session_free(after.ticket);
}

// The overlap's edge, against tls's own age rule: a ticket sealed under the
// old key one second before the new key starts sealing (s - 1) opens until
// its age reaches the lifetime, and the old key's not_after is cut at s + L,
// which is past that.
TEST(TicketRotation, ATicketSealedJustBeforeTheSwitchOpensForItsLifetime) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  const int64_t s = B + 5000;
  Visit sealed = visit(e, s - 1, nullptr);
  ASSERT_NE(sealed.ticket, nullptr);
  GTLS_TicketKey b = make_key('B', s, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &b, s - 10), GNIO_OK);
  size_t count = 0;
  const GTLS_TicketKey * ring = gnio_tls_endpoint_keyring(e.ep, &count);
  ASSERT_EQ(count, 2u);
  EXPECT_EQ(ring[1].not_after, s + L);
  EXPECT_EQ(ring[0].not_after, B + 864000);
  Visit last = visit(e, s - 1 + L - 1, sealed.ticket);
  EXPECT_TRUE(last.offered);
  EXPECT_TRUE(last.resumed) << "refused inside its lifetime";
  // The server's own rule, with a client one second behind it, which
  // still offers: at an age of exactly the lifetime, and one past it.
  Visit lag = visit(e, s - 1 + L - 1, sealed.ticket, s - 1 + L - 2);
  EXPECT_TRUE(lag.resumed) << "the one-second lag alone refused it";
  gtls_session_free(lag.ticket);
  // tls resumes nothing at an age equal to the lifetime, so the last second
  // a ticket sealed at s - 1 opens is s - 2 + L, inside the cut at s + L:
  // the cut needs no extra second.
  Visit edge = visit(e, s - 1 + L, sealed.ticket, s - 1 + L - 1);
  EXPECT_TRUE(edge.offered);
  EXPECT_FALSE(edge.resumed);
  Visit over = visit(e, s + L, sealed.ticket, s - 1 + L - 1);
  EXPECT_TRUE(over.offered);
  EXPECT_FALSE(over.resumed) << "opened past its lifetime";
  gtls_session_free(edge.ticket);
  gtls_session_free(over.ticket);
  // Past the lifetime the client offers it no more (tls's own rule), and
  // the server would not open it: its key's cut is s + L.
  Visit past = visit(e, s - 1 + L + 1, sealed.ticket);
  EXPECT_FALSE(past.offered);
  EXPECT_FALSE(past.resumed);
  gtls_session_free(sealed.ticket);
  gtls_session_free(last.ticket);
  gtls_session_free(past.ticket);
}

TEST(TicketRotation, ExpiredKeyIsDroppedAndWiped) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 1000);
  GTLS_TicketKey b = make_key('B', B + 10, B + 2000);
  GTLS_TicketKey c = make_key('C', B + 20, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  Visit under_a = visit(e, B + 5, nullptr);
  ASSERT_NE(under_a.ticket, nullptr);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &b, B + 10), GNIO_OK);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &c, B + 20), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'C', 'B', 'A'}));
  Visit inside = visit(e, B + 500, under_a.ticket);
  EXPECT_TRUE(inside.resumed);
  // A and B are past their not_after when D comes.
  GTLS_TicketKey d = make_key('D', B + 3000, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &d, B + 3000), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'D', 'C'}));
  size_t count = 0;
  const GTLS_TicketKey * ring = gnio_tls_endpoint_keyring(e.ep, &count);
  const unsigned char * bytes = reinterpret_cast<const unsigned char *>(ring);
  for (size_t i = count * sizeof *ring;
       i < GTLS_TICKET_KEYS_MAX * sizeof *ring; i++) {
    ASSERT_EQ(bytes[i], 0) << "byte " << i << " of a dropped key";
  }
  Visit after = visit(e, B + 3000, under_a.ticket);
  EXPECT_TRUE(after.connected);
  EXPECT_FALSE(after.resumed);
  gtls_session_free(under_a.ticket);
  gtls_session_free(inside.ticket);
  gtls_session_free(after.ticket);
}

// The boundaries, by the keyring alone: a key whose not_after is the
// rotation's second is expired (tls opens with a key only before its
// not_after); and a new key valid since before the rotation starts sealing
// at the rotation, so the older keys are cut to the rotation plus a
// lifetime, not to its not_before plus one.
TEST(TicketRotation, TheBoundariesAreTheRotationsSecond) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 100);
  GTLS_TicketKey b = make_key('B', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &b, B), GNIO_OK);
  // C at A's not_after exactly: A is dropped; and C, valid since B, starts
  // sealing at B + 100, so B is cut to B + 100 + L.
  GTLS_TicketKey c = make_key('C', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &c, B + 100), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'C', 'B'}))
      << "a key at its not_after was kept";
  size_t count = 0;
  const GTLS_TicketKey * ring = gnio_tls_endpoint_keyring(e.ep, &count);
  ASSERT_EQ(count, 2u);
  EXPECT_EQ(ring[1].not_after, B + 100 + L)
      << "the cut ran from the new key's not_before";
}

// The keyring a rotation builds is key material: it comes from the
// endpoint's allocator and is wiped before it is given back. An allocator
// that reads each block of that size as it is freed sees only zeros.
namespace wipe {
const size_t kRing = GTLS_TICKET_KEYS_MAX * sizeof(GTLS_TicketKey);
std::map<void *, size_t> sizes;
size_t rings_freed = 0;
size_t rings_unwiped = 0;
GNIO_Allocator make() {
  GNIO_Allocator a = *gnio_allocator_default();
  a.ctx = nullptr;
  a.malloc_fn = [](void *, size_t n) -> void * {
    void * p = std::malloc(n ? n : 1);
    sizes[p] = n;
    return p;
  };
  a.calloc_fn = [](void *, size_t c, size_t n) -> void * {
    void * p = std::calloc(c ? c : 1, n ? n : 1);
    sizes[p] = c * n;
    return p;
  };
  a.realloc_fn = [](void *, void * p, size_t n) -> void * {
    sizes.erase(p);
    void * q = std::realloc(p, n ? n : 1);
    sizes[q] = n;
    return q;
  };
  a.free_fn = [](void *, void * p) {
    if (!p) {
      return;
    }
    auto it = sizes.find(p);
    if (it != sizes.end() && it->second == kRing) {
      rings_freed++;
      const unsigned char * b = static_cast<const unsigned char *>(p);
      for (size_t i = 0; i < kRing; i++) {
        if (b[i] != 0) {
          rings_unwiped++;
          break;
        }
      }
    }
    sizes.erase(p);
    std::free(p);
  };
  return a;
}
} // namespace wipe

TEST(TicketRotation, TheKeyringBuiltIsWipedBeforeItIsFreed) {
  wipe::sizes.clear();
  wipe::rings_freed = 0;
  wipe::rings_unwiped = 0;
  GNIO_Allocator a = wipe::make();
  {
    Endpoint e(true, 0, false);
    ASSERT_EQ(e.make(&a), GNIO_OK);
    GTLS_TicketKey k = make_key('A', B, B + 1000);
    ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &k, B), GNIO_OK);
    GTLS_TicketKey m = make_key('M', B, B + 1000);
    ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &m, B), GNIO_OK);
  }
  EXPECT_EQ(wipe::rings_freed, 2u) << "the keyring was not on the allocator";
  EXPECT_EQ(wipe::rings_unwiped, 0u) << "key bytes were freed unwiped";
}

TEST(TicketRotation, PastEightKeysIsRefusedAndChangesNothing) {
  Endpoint e;
  for (unsigned i = 0; i < GTLS_TICKET_KEYS_MAX; i++) {
    GTLS_TicketKey k = make_key(char('a' + i), B + i, B + 864000);
    ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &k, B + i), GNIO_OK);
  }
  std::vector<char> before = names(e);
  ASSERT_EQ(before.size(), size_t(GTLS_TICKET_KEYS_MAX));
  GTLS_TicketKey ninth = make_key('z', B + 100, B + 864000);
  EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &ninth, B + 100),
      GNIO_ERR_LIMIT);
  EXPECT_EQ(names(e), before);
  Visit v = visit(e, B + 100, nullptr);
  EXPECT_TRUE(v.connected);
  gtls_session_free(v.ticket);
}

TEST(TicketRotation, ADuplicateNameIsRefused) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  GTLS_TicketKey again = make_key('A', B + 5, B + 864000);
  EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &again, B + 5),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(nullptr, &a, B),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, nullptr, B),
      GNIO_ERR_INVALID);
  EXPECT_EQ(names(e), std::vector<char>{'A'});
}

TEST(TicketRotation, ASwapNamingKeysReplacesTheKeyringAndOneNamingNoneKeepsIt) {
  Endpoint e;
  GTLS_TicketKey a = make_key('A', B, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &a, B), GNIO_OK);
  ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &e.settings), GNIO_OK);
  EXPECT_EQ(names(e), std::vector<char>{'A'});
  ServerConfig other;
  GTLS_TicketKey keys[2] = {make_key('X', B, B + 864000),
      make_key('Y', B, B + 864000)};
  other.cfg.ticket_keys = keys;
  other.cfg.ticket_key_count = 2;
  GNIO_TlsSettings s = e.settings;
  s.config = &other.cfg;
  ASSERT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'X', 'Y'}));
  size_t count = 0;
  const GTLS_TicketKey * ring = gnio_tls_endpoint_keyring(e.ep, &count);
  const unsigned char * bytes = reinterpret_cast<const unsigned char *>(ring);
  for (size_t i = count * sizeof *ring;
       i < GTLS_TICKET_KEYS_MAX * sizeof *ring; i++) {
    ASSERT_EQ(bytes[i], 0) << "byte " << i;
  }
  // The rotation rebuilds from these settings, which stay valid here.
  GTLS_TicketKey z = make_key('Z', B + 1, B + 864000);
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &z, B + 1), GNIO_OK);
  EXPECT_EQ(names(e), (std::vector<char>{'Z', 'X', 'Y'}));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
