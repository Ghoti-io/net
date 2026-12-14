/**
 * @file
 *
 * TLS settings: what the listener decides and the configuration may not
 * (ALPN, strict SNI, the stores), the NIST preset, and the refusals.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <algorithm>
#include <cstring>
#include <string>

using namespace tlsfx;

namespace {

// A handshake against @p e from a client dialing @p host; the server's
// recorder and the client are returned for the test to read.
struct Try {
  Recorder r;
  Net n;
  Client c;
  Try(Endpoint & e, const char * host,
      void (*tweak)(GTLS_ContextConfig *) = nullptr,
      std::vector<const char *> offer = {})
      : c(host, offer, tweak) {
    EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    c.step(n);
    EXPECT_EQ(start_tls(n, e), GNIO_OK);
    exchange(n, c);
  }
};

bool contains(const char * s, const char * part) {
  return s && std::string(s).find(part) != std::string::npos;
}

} // namespace

TEST(TlsSettings, DefaultsAreAutoAndServeAbsentName) {
  GNIO_TlsSettings s;
  std::memset(&s, 0x5a, sizeof s);
  gnio_tls_settings_default(&s);
  EXPECT_EQ(s.strict_server_name, GNIO_SNI_STRICT_AUTO);
  EXPECT_TRUE(s.serve_absent_name);
  EXPECT_EQ(s.config, nullptr);
  EXPECT_EQ(s.alpn, nullptr);
  EXPECT_EQ(s.alpn_count, 0u);
  EXPECT_EQ(s.trust, nullptr);
  EXPECT_EQ(s.fetcher, nullptr);
  gnio_tls_settings_default(nullptr);
}

TEST(TlsSettings, AlpnSetByHandIsRefused) {
  Endpoint e(true, 0, false);
  const char * protos[1] = {"h2"};
  e.sc->cfg.alpn = protos;
  e.sc->cfg.alpn_count = 1;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "ALPN"));
  e.sc->cfg.alpn = nullptr;
  e.sc->cfg.alpn_count = 0;
  ASSERT_EQ(e.make(), GNIO_OK);
  GNIO_TlsSettings again = e.settings;
  ServerConfig other;
  other.cfg.alpn = protos;
  other.cfg.alpn_count = 1;
  again.config = &other.cfg;
  EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, &again), GNIO_ERR_INVALID);
}

TEST(TlsSettings, TlsOwnSniFieldsAreRefused) {
  for (int field = 0; field < 2; field++) {
    Endpoint e(true, 0, false);
    if (field == 0) {
      e.sc->cfg.strict_server_name = 1;
    } else {
      e.sc->cfg.require_server_name = 1;
    }
    EXPECT_EQ(e.make(), GNIO_ERR_INVALID) << field;
    EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
        GTLS_ROLE_SERVER), "strict_server_name")) << field;
    e.sc->cfg.strict_server_name = 0;
    e.sc->cfg.require_server_name = 0;
    ASSERT_EQ(e.make(), GNIO_OK);
  }
}

TEST(TlsSettings, StrictWithNoNamedIdentityIsRefused) {
  Endpoint e(false, 0, false);
  e.settings.strict_server_name = GNIO_SNI_STRICT_ON;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "no identity has a name"));
  e.settings.strict_server_name = static_cast<GNIO_SniStrict>(3);
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.settings.strict_server_name = GNIO_SNI_STRICT_OFF;
  ASSERT_EQ(e.make(), GNIO_OK);
  EXPECT_FALSE(gnio_tls_strict_in_effect(e.ep));
}

// AUTO with no named identity: strict is off, and a server with one
// certificate and no names serves whatever name a client sends.
TEST(TlsSettings, AutoWithUnnamedIdentityServesEveryName) {
  Endpoint e(false);
  EXPECT_FALSE(gnio_tls_strict_in_effect(e.ep));
  Try t(e, "plain.test");
  EXPECT_TRUE(t.c.connected()) << gtls_result_string(t.c.last);
  EXPECT_EQ(t.r.events, std::vector<std::string>{"open"});
}

TEST(TlsSettings, StrictSniIsOnByDefault) {
  Endpoint e;
  EXPECT_TRUE(gnio_tls_strict_in_effect(e.ep));
  EXPECT_FALSE(gnio_tls_strict_in_effect(nullptr));
  Try named(e, "www.toy.test");
  EXPECT_TRUE(named.c.connected());
  Try other(e, "other.test");
  EXPECT_TRUE(other.c.connected());
  size_t id = 9;
  EXPECT_EQ(gnio_conn_tls_identity(other.n.conn, &id), GTLS_OK);
  EXPECT_EQ(id, 1u);
}

// RFC 9325 section 3.7, RFC 6066 section 3.
TEST(TlsSettings, UnknownNameGetsUnrecognizedName) {
  Endpoint e;
  Try t(e, "unknown.test");
  EXPECT_FALSE(t.c.connected());
  EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
  EXPECT_EQ(t.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_TRUE(t.r.events == std::vector<std::string>{"end:TLS failed"});
}

TEST(TlsSettings, AnAbsentNameIsServedByTheDefaultIdentity) {
  Endpoint e(true, 0, false);
  e.sc->cfg.default_identity = 2; // the plain identity, naming 127.0.0.1
  ASSERT_EQ(e.make(), GNIO_OK);
  Try t(e, "127.0.0.1"); // an IP literal is never sent as a name
  EXPECT_TRUE(t.c.connected()) << gtls_result_string(t.c.last);
  const unsigned char * name = nullptr;
  size_t len = 9;
  EXPECT_EQ(gnio_conn_tls_server_name(t.n.conn, &name, &len), GTLS_OK);
  EXPECT_EQ(len, 0u);
  size_t id = 9;
  EXPECT_EQ(gnio_conn_tls_identity(t.n.conn, &id), GTLS_OK);
  EXPECT_EQ(id, 2u);
}

TEST(TlsSettings, AnAbsentNameIsRefusedWhenNotServed) {
  Endpoint e(true, 0, false);
  e.sc->cfg.default_identity = 2;
  e.settings.serve_absent_name = false;
  ASSERT_EQ(e.make(), GNIO_OK);
  Try t(e, "127.0.0.1");
  EXPECT_FALSE(t.c.connected());
  EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), GTLS_ALERT_MISSING_EXTENSION);
  EXPECT_EQ(t.r.end_reason, GNIO_END_TLS_FAILED);
}

TEST(TlsSettings, NistPresetHasNoChaChaAndNoX25519) {
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  const void * identities = cfg.identities;
  // The bytes before, padding and all (every copy is of this object, and
  // the preset writes fields, never the whole struct).
  GTLS_ContextConfig first;
  std::memcpy(&first, &cfg, sizeof cfg);
  gnio_tls_nist_preset(&cfg);
  EXPECT_EQ(cfg.tls12_suite_count, 0u) << "a TLS 1.2 list on TLS 1.3 alone";
  // Nothing but the suites and groups changed (TLS 1.3 alone: no 1.2 list).
  {
    GTLS_ContextConfig after;
    std::memcpy(&after, &cfg, sizeof cfg);
    after.suites = first.suites;
    after.suite_count = first.suite_count;
    after.groups = first.groups;
    after.group_count = first.group_count;
    EXPECT_EQ(std::memcmp(&after, &first, sizeof first), 0)
        << "the preset changed a field it does not own";
  }
  cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  GTLS_ContextConfig before;
  std::memcpy(&before, &cfg, sizeof cfg);
  gnio_tls_nist_preset(&cfg);
  ASSERT_EQ(cfg.suite_count, 2u);
  EXPECT_EQ(cfg.suites[0], GTLS_SUITE_AES_128_GCM_SHA256);
  EXPECT_EQ(cfg.suites[1], GTLS_SUITE_AES_256_GCM_SHA384);
  ASSERT_EQ(cfg.tls12_suite_count, 4u);
  std::vector<GTLS_Tls12Suite> t12(cfg.tls12_suites, cfg.tls12_suites + 4);
  std::vector<GTLS_Tls12Suite> want = {
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384};
  EXPECT_EQ(t12, want);
  ASSERT_EQ(cfg.group_count, 2u);
  EXPECT_EQ(cfg.groups[0], GTLS_GROUP_SECP256R1);
  EXPECT_EQ(cfg.groups[1], GTLS_GROUP_SECP384R1);
  for (size_t i = 0; i < cfg.suite_count; i++) {
    EXPECT_NE(cfg.suites[i], GTLS_SUITE_CHACHA20_POLY1305_SHA256);
  }
  for (size_t i = 0; i < cfg.tls12_suite_count; i++) {
    EXPECT_NE(cfg.tls12_suites[i],
        GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
    EXPECT_NE(cfg.tls12_suites[i],
        GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
  }
  for (size_t i = 0; i < cfg.group_count; i++) {
    EXPECT_NE(cfg.groups[i], GTLS_GROUP_X25519);
  }
  // Nothing else is touched: the whole struct, with the six fields the
  // preset sets put back, is as it was.
  EXPECT_EQ(cfg.identities, identities);
  GTLS_ContextConfig after;
  std::memcpy(&after, &cfg, sizeof cfg);
  after.suites = before.suites;
  after.suite_count = before.suite_count;
  after.tls12_suites = before.tls12_suites;
  after.tls12_suite_count = before.tls12_suite_count;
  after.groups = before.groups;
  after.group_count = before.group_count;
  EXPECT_EQ(std::memcmp(&after, &before, sizeof before), 0)
      << "the preset changed a field it does not own";
  gnio_tls_nist_preset(nullptr);
}

TEST(TlsSettings, NistPresetRefusesAChaChaOnlyClient) {
  Endpoint e(true, 0, false);
  gnio_tls_nist_preset(&e.sc->cfg);
  ASSERT_EQ(e.make(), GNIO_OK);
  static const GTLS_Suite chacha[1] = {GTLS_SUITE_CHACHA20_POLY1305_SHA256};
  Try refused(e, "toy.test", [](GTLS_ContextConfig * c) {
    c->suites = chacha;
    c->suite_count = 1;
  });
  EXPECT_FALSE(refused.c.connected());
  EXPECT_EQ(gtls_conn_peer_alert(refused.c.conn),
      GTLS_ALERT_HANDSHAKE_FAILURE);
  Try served(e, "toy.test");
  EXPECT_TRUE(served.c.connected());
  EXPECT_EQ(gnio_conn_tls_suite(served.n.conn), GTLS_SUITE_AES_128_GCM_SHA256);
}

// A TLS 1.2 client that offers only ChaCha20-Poly1305, and one that offers
// only AES-GCM.
static void chacha12(GTLS_ContextConfig * c) {
  static const GTLS_Tls12Suite only[2] = {
      GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256};
  c->versions = GTLS_VERSION_TLS12;
  c->tls12_suites = only;
  c->tls12_suite_count = 2;
}
static void aes12(GTLS_ContextConfig * c) {
  static const GTLS_Tls12Suite only[2] = {
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
  c->versions = GTLS_VERSION_TLS12;
  c->tls12_suites = only;
  c->tls12_suite_count = 2;
}

// The preset holds over TLS 1.2 whichever order it and the versions were
// set in: a ChaCha-only TLS 1.2 client is refused both ways.
TEST(TlsSettings, NistPresetHoldsOverTls12InEitherOrder) {
  for (bool preset_first : {false, true}) {
    SCOPED_TRACE(preset_first ? "preset, then TLS 1.2" : "TLS 1.2, then preset");
    Endpoint e(true, 0, false);
    if (preset_first) {
      gnio_tls_nist_preset(&e.sc->cfg);
      e.sc->cfg.versions |= GTLS_VERSION_TLS12;
    } else {
      e.sc->cfg.versions |= GTLS_VERSION_TLS12;
      gnio_tls_nist_preset(&e.sc->cfg);
    }
    ASSERT_EQ(e.make(), GNIO_OK);
    Try refused(e, "toy.test", chacha12);
    EXPECT_FALSE(refused.c.connected());
    EXPECT_EQ(gtls_conn_peer_alert(refused.c.conn),
        GTLS_ALERT_HANDSHAKE_FAILURE);
    Try served(e, "toy.test", aes12);
    ASSERT_TRUE(served.c.connected());
    EXPECT_EQ(gnio_conn_tls_version(served.n.conn), 0x0303);
  }
}

// Applied with TLS 1.2 and then TLS 1.2 disabled: the TLS 1.2 list goes
// with it rather than being refused by tls.
TEST(TlsSettings, NistPresetThenTls12DisabledIsServed) {
  Endpoint e(true, 0, false);
  e.sc->cfg.versions |= GTLS_VERSION_TLS12;
  gnio_tls_nist_preset(&e.sc->cfg);
  e.sc->cfg.versions = GTLS_VERSION_TLS13;
  EXPECT_EQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), nullptr);
  ASSERT_EQ(e.make(), GNIO_OK);
  Try served(e, "toy.test");
  EXPECT_TRUE(served.c.connected());
}

// A TLS 1.2 list of the caller's own that names a suite the preset excludes
// cannot be honored, and is refused rather than served.
TEST(TlsSettings, NistPresetWithAChaChaTls12ListIsRefused) {
  Endpoint e(true, 0, false);
  gnio_tls_nist_preset(&e.sc->cfg);
  chacha12(&e.sc->cfg);
  e.sc->cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "NIST"));
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  aes12(&e.sc->cfg);
  e.sc->cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), nullptr)
      << "a narrower NIST list is the caller's to choose";
}

// The fetcher is copied by the call that takes the settings: a context
// built later, at a key rotation, has the fetcher given then, whatever
// became of the caller's struct.
namespace fetchcopy {
void start(void *, GNIO_Conn *, GTLS_Conn *) {}
}
TEST(TlsSettings, TheFetcherIsCopiedForLaterContexts) {
  Endpoint e(true, 0, false);
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  e.settings.trust = trust;
  e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  int user = 0;
  GNIO_TlsFetcher f{&user, fetchcopy::start, nullptr};
  e.settings.fetcher = &f;
  ASSERT_EQ(e.make(), GNIO_OK);
  // The caller's struct is reused for something else.
  std::memset(&f, 0, sizeof f);
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, 'k', sizeof k.name);
  std::memset(k.key, 0x33, sizeof k.key);
  k.not_before = 1700000000;
  k.not_after = 1700000000 + 86400;
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &k, 1700000000), GNIO_OK)
      << "the rotation read the caller's struct";
  GNIO_TlsCtx * t = gnio_tls_endpoint_acquire(e.ep);
  const GNIO_TlsFetcher * got = gnio_tls_ctx_fetcher(t);
  ASSERT_NE(got, nullptr);
  EXPECT_EQ(got->ctx, &user);
  EXPECT_EQ(got->start, fetchcopy::start);
  gnio_tls_ctx_release(t);
  EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
}

TEST(TlsSettings, FetchWithoutFetcherIsRefused) {
  Endpoint e(true, 0, false);
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  e.settings.trust = trust;
  e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "fetcher"));
  GNIO_TlsFetcher f{nullptr, [](void *, GNIO_Conn *, GTLS_Conn *) {},
      nullptr};
  e.settings.fetcher = &f;
  EXPECT_EQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), nullptr);
  ASSERT_EQ(e.make(), GNIO_OK);
  EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
}

TEST(TlsSettings, BorrowedObjectsSetByHandAreRefused) {
  Endpoint e(true, 0, false);
  e.sc->cfg.trust = pki().trust;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "trust"));
  e.sc->cfg.trust = nullptr;
  GCERT_OcspLocalResponder none[1];
  std::memset(none, 0, sizeof none);
  e.sc->cfg.revocation_responders = none;
  e.sc->cfg.revocation_responder_count = 1;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  EXPECT_TRUE(contains(gnio_tls_settings_problem(&e.settings,
      GTLS_ROLE_SERVER), "sets local responders"));
  e.sc->cfg.revocation_responders = nullptr;
  e.sc->cfg.revocation_responder_count = 0;
  ASSERT_EQ(e.make(), GNIO_OK);
}

TEST(TlsSettings, TlsOwnRefusalsAreDescribedAndRefused) {
  Endpoint e(true, 0, false);
  e.sc->cfg.identity_count = 0;
  e.sc->cfg.identities = nullptr; // a server with nothing to present
  const char * p = gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER);
  ASSERT_NE(p, nullptr);
  EXPECT_STREQ(p, gtls_result_string(GTLS_ERR_INVALID));
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.sc.reset(new ServerConfig());
  e.settings.config = &e.sc->cfg;
  EXPECT_EQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), nullptr);
  EXPECT_NE(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT), nullptr);
  EXPECT_NE(gnio_tls_settings_problem(nullptr, GTLS_ROLE_SERVER), nullptr);
  // A server's certificates are no client's.
  e.ec.role = GTLS_ROLE_CLIENT;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.ec.role = static_cast<GTLS_Role>(99);
  EXPECT_EQ(e.make(), GNIO_ERR_UNSUPPORTED);
  e.ec.role = GTLS_ROLE_SERVER;
  ASSERT_EQ(e.make(), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
