#include <gtest/gtest.h>

#include <string>

#include "../../examples/simple_repeater/PqPolicy.h"

namespace {

const uint32_t SEC = 1000;
const uint32_t MIN = 60 * SEC;
const uint32_t NOW_2026 = 1797000000UL;   // a set clock, December 2026

mesh::Packet packet(uint8_t route, uint8_t type, uint8_t hops = 0) {
  mesh::Packet p;
  memset(&p, 0, sizeof(p));
  p.header = (uint8_t)((type << PH_TYPE_SHIFT) | route);
  p.path_len = hops;   // 1-byte hashes
  for (int i = 0; i < hops; i++) p.path[i] = (uint8_t)(0xA0 + i);
  p.payload_len = 20;
  if (route == ROUTE_TYPE_TRANSPORT_FLOOD) p.transport_codes[0] = 0x1234;   // a real region
  return p;
}

mesh::Packet req(uint8_t dst, uint8_t src, uint8_t route = ROUTE_TYPE_FLOOD, uint8_t hops = 0) {
  mesh::Packet p = packet(route, PAYLOAD_TYPE_REQ, hops);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

mesh::Packet reply(uint8_t type, uint8_t dst, uint8_t src) {
  mesh::Packet p = packet(ROUTE_TYPE_DIRECT, type);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

void fillKey(uint8_t* k, uint8_t first) {
  for (int i = 0; i < PUB_KEY_SIZE; i++) k[i] = (uint8_t)(first + i);
}

mesh::Packet login(uint8_t dst, uint8_t key_first, uint8_t route = ROUTE_TYPE_FLOOD) {
  mesh::Packet p = packet(route, PAYLOAD_TYPE_ANON_REQ);
  p.payload[0] = dst;
  fillKey(&p.payload[1], key_first);
  p.payload_len = 1 + PUB_KEY_SIZE + 16;
  return p;
}

mesh::Packet advert(uint8_t key_first, uint32_t ts, uint8_t route = ROUTE_TYPE_FLOOD) {
  mesh::Packet p = packet(route, PAYLOAD_TYPE_ADVERT, 2);
  fillKey(&p.payload[0], key_first);
  memcpy(&p.payload[PUB_KEY_SIZE], &ts, 4);
  p.payload_len = PUB_KEY_SIZE + 4 + 64 + 8;
  return p;
}

}  // namespace

// ---- defaults ------------------------------------------------------------------

TEST(PqDefaults, EverythingIsOff) {
  PqPrefs p;
  for (int i = 0; i < PAYLOAD_TYPE_COUNT; i++) EXPECT_EQ(PQ_HOPS_SAME, p.hops_unscoped[i]);
  EXPECT_FALSE(p.multipart);
  for (int i = 0; i < PQ_KEY_COUNT; i++) EXPECT_EQ(0, p.keys[i].len);
  EXPECT_EQ(0, p.sweep_targets);
  EXPECT_EQ(0, p.dead_after);
  EXPECT_EQ(0, p.discover_max);
  EXPECT_FALSE(p.channel_only_on);
  EXPECT_EQ('\0', p.channel_rules[0].name[0]);
  EXPECT_FALSE(p.advert_time);
}

// ---- unscoped hop limits ---------------------------------------------------------

TEST(PqUnscopedHops, OnlyUnscopedFloodsAreLimited) {
  PqPrefs p;
  p.hops_unscoped[PAYLOAD_TYPE_REQ] = 1;
  mesh::Packet zero = req(1, 2, ROUTE_TYPE_FLOOD, 0);
  mesh::Packet one = req(1, 2, ROUTE_TYPE_FLOOD, 1);
  mesh::Packet scoped = req(1, 2, ROUTE_TYPE_TRANSPORT_FLOOD, 5);
  mesh::Packet direct = req(1, 2, ROUTE_TYPE_DIRECT, 5);
  EXPECT_FALSE(Pq::overUnscopedHops(p, &zero, PAYLOAD_TYPE_REQ));
  EXPECT_TRUE(Pq::overUnscopedHops(p, &one, PAYLOAD_TYPE_REQ));
  EXPECT_FALSE(Pq::overUnscopedHops(p, &scoped, PAYLOAD_TYPE_REQ));
  EXPECT_FALSE(Pq::overUnscopedHops(p, &direct, PAYLOAD_TYPE_REQ));
}

TEST(PqUnscopedHops, TransportCodeZeroCountsAsUnscoped) {
  PqPrefs p;
  p.hops_unscoped[PAYLOAD_TYPE_REQ] = 1;
  mesh::Packet zero_code = req(1, 2, ROUTE_TYPE_TRANSPORT_FLOOD, 2);
  zero_code.transport_codes[0] = 0;
  EXPECT_TRUE(Pq::overUnscopedHops(p, &zero_code, PAYLOAD_TYPE_REQ));
}

TEST(PqUnscopedHops, SameMeansNoExtraLimit) {
  PqPrefs p;
  mesh::Packet far = req(1, 2, ROUTE_TYPE_FLOOD, 60);
  EXPECT_FALSE(Pq::overUnscopedHops(p, &far, PAYLOAD_TYPE_REQ));
}

TEST(PqUnscopedHops, ZeroDropsEveryUnscopedFlood) {
  PqPrefs p;
  p.hops_unscoped[PAYLOAD_TYPE_ANON_REQ] = 0;
  mesh::Packet l = login(1, 0x29);
  EXPECT_TRUE(Pq::overUnscopedHops(p, &l, PAYLOAD_TYPE_ANON_REQ));
}

TEST(PqMultipart, InnerTypeIsTheLowNibble) {
  mesh::Packet m = packet(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_MULTIPART);
  m.payload[0] = (2 << 4) | PAYLOAD_TYPE_GRP_DATA;
  EXPECT_EQ(PAYLOAD_TYPE_GRP_DATA, Pq::multipartInner(&m));
  mesh::Packet not_multi = req(1, 2);
  EXPECT_EQ(0xFF, Pq::multipartInner(&not_multi));
  m.payload[0] = 0x0F;   // no such payload type
  EXPECT_EQ(0xFF, Pq::multipartInner(&m));
}

// ---- full keys -------------------------------------------------------------------

TEST(PqKeys, ParsesHexPrefixesAndKeepsEightBytes) {
  uint8_t out[PQ_KEY_PREFIX];
  uint8_t len = 0;
  EXPECT_TRUE(Pq::parseKeyPrefix("0bbd84b0", out, &len));
  EXPECT_EQ(4, len);
  EXPECT_EQ(0x0B, out[0]);
  EXPECT_EQ(0xB0, out[3]);
  EXPECT_TRUE(Pq::parseKeyPrefix("0bbd84b028bdf755edd8f30c6f67839c3f81846c9f0079f377ea32a1e93410f3", out, &len));
  EXPECT_EQ(PQ_KEY_PREFIX, len);
  EXPECT_FALSE(Pq::parseKeyPrefix("0bbd84", out, &len)) << "fewer than 4 bytes";
  EXPECT_FALSE(Pq::parseKeyPrefix("0bbd84b", out, &len)) << "odd digit count";
  EXPECT_FALSE(Pq::parseKeyPrefix("0bbd84bx", out, &len));
}

TEST(PqKeys, MatchesAdvertOriginAndLoginSender) {
  PqKeyRule rules[PQ_KEY_COUNT] = {};
  uint8_t pre[4] = { 0x0B, 0x0C, 0x0D, 0x0E };
  ASSERT_EQ(0, Pq::addKeyRule(rules, pre, 4, 0));
  mesh::Packet a = advert(0x0B, NOW_2026);
  mesh::Packet l = login(0x50, 0x0B);
  mesh::Packet other = login(0x50, 0x29);
  mesh::Packet r = req(0x0B, 0x0B);
  EXPECT_EQ(0, Pq::matchKeyRule(rules, &a));
  EXPECT_EQ(0, Pq::matchKeyRule(rules, &l));
  EXPECT_EQ(-1, Pq::matchKeyRule(rules, &other));
  EXPECT_EQ(-1, Pq::matchKeyRule(rules, &r)) << "a request carries one byte only";
}

TEST(PqKeys, AddUpdatesRemoveFrees) {
  PqKeyRule rules[PQ_KEY_COUNT] = {};
  uint8_t pre[4] = { 1, 2, 3, 4 };
  EXPECT_EQ(0, Pq::addKeyRule(rules, pre, 4, 0));
  EXPECT_EQ(0, Pq::addKeyRule(rules, pre, 4, 3600));
  EXPECT_EQ(3600, rules[0].secs);
  EXPECT_TRUE(Pq::removeKeyRule(rules, pre, 4));
  EXPECT_FALSE(Pq::removeKeyRule(rules, pre, 4));
  EXPECT_EQ(0, rules[0].len);
}

TEST(PqKeys, TableFull) {
  PqKeyRule rules[PQ_KEY_COUNT] = {};
  for (int i = 0; i < PQ_KEY_COUNT; i++) {
    uint8_t pre[4] = { (uint8_t)i, 2, 3, 4 };
    ASSERT_EQ(i, Pq::addKeyRule(rules, pre, 4, 0));
  }
  uint8_t extra[4] = { 0xEE, 2, 3, 4 };
  EXPECT_EQ(-1, Pq::addKeyRule(rules, extra, 4, 0));
}

TEST(PqKeys, BlockOrOnePerWindow) {
  PqKeyRule block = {};
  block.len = 4;
  uint32_t last = 0;
  EXPECT_FALSE(Pq::keyAllows(block, &last, 1000));

  PqKeyRule throttle = {};
  throttle.len = 4;
  throttle.secs = 3600;
  last = 0;
  EXPECT_TRUE(Pq::keyAllows(throttle, &last, 1000));
  EXPECT_FALSE(Pq::keyAllows(throttle, &last, 1000 + 59 * MIN));
  EXPECT_TRUE(Pq::keyAllows(throttle, &last, 1000 + 60 * MIN));
}

TEST(PqKeys, Format) {
  PqKeyRule r = {};
  r.len = 4;
  r.prefix[0] = 0x0B; r.prefix[1] = 0xBD; r.prefix[2] = 0x84; r.prefix[3] = 0xB0;
  char out[40];
  Pq::formatKeyRule(out, sizeof(out), r);
  EXPECT_STREQ("0BBD84B0 block", out);
  r.secs = 3600;
  Pq::formatKeyRule(out, sizeof(out), r);
  EXPECT_STREQ("0BBD84B0 1/3600s", out);
}

// ---- cross-target login budget -------------------------------------------------------

TEST(PqSweep, OffByDefault) {
  Pq::LoginSweep s;
  for (int t = 0; t < 50; t++) {
    mesh::Packet l = login((uint8_t)t, 0x0B);
    EXPECT_FALSE(s.over(&l, 0, 60, 1000 + t));
  }
}

TEST(PqSweep, NewTargetsBeyondTheBudgetAreDropped) {
  Pq::LoginSweep s;
  uint32_t now = 1000;
  int dropped = 0;
  for (int t = 0; t < 12; t++) {
    mesh::Packet l = login((uint8_t)(0x10 + t), 0x0B);
    if (s.over(&l, 5, 60, now)) dropped++;
    now += 20 * SEC;
  }
  EXPECT_EQ(7, dropped);
}

TEST(PqSweep, KnownTargetsStayAllowed) {
  Pq::LoginSweep s;
  uint32_t now = 1000;
  for (int t = 0; t < 3; t++) {
    mesh::Packet l = login((uint8_t)(0x10 + t), 0x0B);
    EXPECT_FALSE(s.over(&l, 3, 60, now));
  }
  mesh::Packet again = login(0x11, 0x0B);
  for (int i = 0; i < 10; i++) EXPECT_FALSE(s.over(&again, 3, 60, now + i * SEC));
  mesh::Packet fourth = login(0x99, 0x0B);
  EXPECT_TRUE(s.over(&fourth, 3, 60, now + 20 * SEC));
}

TEST(PqSweep, BudgetRefreshesAfterTheWindow) {
  Pq::LoginSweep s;
  for (int t = 0; t < 3; t++) {
    mesh::Packet l = login((uint8_t)(0x10 + t), 0x0B);
    s.over(&l, 3, 60, 1000);
  }
  mesh::Packet next = login(0x77, 0x0B);
  EXPECT_TRUE(s.over(&next, 3, 60, 1000 + 30 * MIN));
  EXPECT_FALSE(s.over(&next, 3, 60, 1000 + 61 * MIN));
}

TEST(PqSweep, KeysAreCountedApart) {
  Pq::LoginSweep s;
  for (int t = 0; t < 3; t++) {
    mesh::Packet a = login((uint8_t)t, 0x0B);
    mesh::Packet b = login((uint8_t)t, 0x29);
    EXPECT_FALSE(s.over(&a, 3, 60, 1000));
    EXPECT_FALSE(s.over(&b, 3, 60, 1000));
  }
  EXPECT_EQ(2, s.count());
}

TEST(PqSweep, ManyKeysEvictTheQuietest) {
  Pq::LoginSweep s;
  for (int k = 0; k < PQ_SWEEP_SLOTS + 5; k++) {
    mesh::Packet l = login(1, (uint8_t)(k * 3));
    s.over(&l, 3, 60, 1000 + k);
  }
  EXPECT_EQ(PQ_SWEEP_SLOTS, s.count());
}

// ---- dead targets ------------------------------------------------------------------

TEST(PqDead, OffByDefault) {
  Pq::DeadTargets d;
  mesh::Packet r = req(0x50, 0x47);
  for (int i = 0; i < 100; i++) EXPECT_FALSE(d.over(&r, 0, 60, 1000 + i * MIN));
}

TEST(PqDead, AfterNUnansweredOnePerWindow) {
  Pq::DeadTargets d;
  mesh::Packet r = req(0x50, 0x47);
  uint32_t now = 1000;
  for (int i = 0; i < 10; i++) {   // the 10 that make it dead all pass
    EXPECT_FALSE(d.over(&r, 10, 60, now)) << i;
    now += 10 * MIN;
  }
  EXPECT_EQ(1, d.dead(10));
  EXPECT_FALSE(d.over(&r, 10, 60, now)) << "first while dead: the probe";
  EXPECT_TRUE(d.over(&r, 10, 60, now + 30 * MIN));
  EXPECT_FALSE(d.over(&r, 10, 60, now + 61 * MIN)) << "next window";
}

TEST(PqDead, AReplyClearsTheFlow) {
  Pq::DeadTargets d;
  mesh::Packet r = req(0x50, 0x47);
  uint32_t now = 1000;
  for (int i = 0; i < 12; i++) d.over(&r, 10, 60, now += MIN);
  EXPECT_EQ(1, d.dead(10));
  mesh::Packet back = reply(PAYLOAD_TYPE_RESPONSE, 0x47, 0x50);
  d.observe(&back);
  EXPECT_EQ(0, d.dead(10));
  for (int i = 0; i < 5; i++) EXPECT_FALSE(d.over(&r, 10, 60, now += SEC));
}

TEST(PqDead, PathAndTextCountAsReplies) {
  for (uint8_t t : { (uint8_t)PAYLOAD_TYPE_PATH, (uint8_t)PAYLOAD_TYPE_TXT_MSG }) {
    Pq::DeadTargets d;
    mesh::Packet r = req(0x50, 0x47);
    uint32_t now = 1000;
    for (int i = 0; i < 12; i++) d.over(&r, 10, 60, now += MIN);
    mesh::Packet back = reply(t, 0x47, 0x50);
    d.observe(&back);
    EXPECT_EQ(0, d.dead(10)) << (int)t;
  }
}

TEST(PqDead, AReplyTheOtherWayDoesNotClear) {
  Pq::DeadTargets d;
  mesh::Packet r = req(0x50, 0x47);
  uint32_t now = 1000;
  for (int i = 0; i < 12; i++) d.over(&r, 10, 60, now += MIN);
  mesh::Packet wrong = reply(PAYLOAD_TYPE_RESPONSE, 0x50, 0x47);
  d.observe(&wrong);
  EXPECT_EQ(1, d.dead(10));
}

TEST(PqDead, LoginsCountByKeyByte) {
  Pq::DeadTargets d;
  mesh::Packet l = login(0x3B, 0x29);
  uint32_t now = 1000;
  for (int i = 0; i < 10; i++) EXPECT_FALSE(d.over(&l, 10, 60, now += 3 * MIN));
  EXPECT_FALSE(d.over(&l, 10, 60, now += SEC));
  EXPECT_TRUE(d.over(&l, 10, 60, now += SEC));
  mesh::Packet ok = reply(PAYLOAD_TYPE_RESPONSE, 0x29, 0x3B);
  d.observe(&ok);
  EXPECT_FALSE(d.over(&l, 10, 60, now += SEC));
}

TEST(PqDead, AQuietFlowStartsOver) {
  Pq::DeadTargets d;
  mesh::Packet r = req(0x50, 0x47);
  uint32_t now = 1000;
  for (int i = 0; i < 12; i++) d.over(&r, 10, 60, now += MIN);
  now += PQ_DEAD_FORGET_MS + MIN;
  for (int i = 0; i < 9; i++) EXPECT_FALSE(d.over(&r, 10, 60, now += SEC));
}

TEST(PqDead, ManyFlowsEvictTheQuietest) {
  Pq::DeadTargets d;
  for (int i = 0; i < PQ_DEAD_SLOTS + 10; i++) {
    mesh::Packet r = req((uint8_t)i, (uint8_t)(i * 7));
    d.over(&r, 3, 60, 1000 + i);
  }
  SUCCEED();
}

// ---- discovery replies --------------------------------------------------------------

TEST(PqDiscover, OffAllowsEverything) {
  Pq::DiscoverGate g;
  for (int i = 0; i < 100; i++) EXPECT_TRUE(g.allow(0, 60, 1000 + i));
}

TEST(PqDiscover, MaxPerWindow) {
  Pq::DiscoverGate g;
  EXPECT_TRUE(g.allow(2, 60, 1000));
  EXPECT_TRUE(g.allow(2, 60, 2000));
  EXPECT_FALSE(g.allow(2, 60, 3000));
  EXPECT_TRUE(g.allow(2, 60, 1000 + 60 * SEC));
}

// ---- advert clock ---------------------------------------------------------------------

TEST(PqAdvertClock, ReplayOfAnOlderAdvertIsCaught) {
  Pq::AdvertClock c;
  mesh::Packet fresh = advert(0x20, NOW_2026);
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&fresh, NOW_2026, 60, 1000));
  c.record(&fresh, 1000);
  mesh::Packet same = advert(0x20, NOW_2026);
  mesh::Packet older = advert(0x20, NOW_2026 - 3600);
  mesh::Packet newer = advert(0x20, NOW_2026 + 600);
  EXPECT_EQ(Pq::AdvertClock::REPLAY, c.judge(&same, NOW_2026 + 3600, 60, 5000));
  EXPECT_EQ(Pq::AdvertClock::REPLAY, c.judge(&older, NOW_2026 + 3600, 60, 5000));
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&newer, NOW_2026 + 3600, 60, 5000));
}

TEST(PqAdvertClock, FutureDatedBeyondTheSkew) {
  Pq::AdvertClock c;
  mesh::Packet ahead = advert(0x20, NOW_2026 + 2 * 3600);
  mesh::Packet near = advert(0x21, NOW_2026 + 30 * 60);
  EXPECT_EQ(Pq::AdvertClock::FUTURE, c.judge(&ahead, NOW_2026, 60, 1000));
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&near, NOW_2026, 60, 1000));
}

TEST(PqAdvertClock, OurUnsetClockSkipsTheFutureCheck) {
  Pq::AdvertClock c;
  mesh::Packet ahead = advert(0x20, NOW_2026);
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&ahead, 1000, 60, 1000));
}

TEST(PqAdvertClock, OriginsWithAnUnsetClockAreNeverReplays) {
  Pq::AdvertClock c;
  mesh::Packet boot1 = advert(0x20, 5000);
  c.record(&boot1, 1000);
  mesh::Packet boot2 = advert(0x20, 100);   // rebooted, clock from zero again
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&boot2, NOW_2026, 60, 2000));
}

TEST(PqAdvertClock, ForgetsAfterThreeDays) {
  Pq::AdvertClock c;
  mesh::Packet a = advert(0x20, NOW_2026);
  c.record(&a, 1000);
  EXPECT_EQ(Pq::AdvertClock::REPLAY, c.judge(&a, NOW_2026, 60, 2000));
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&a, NOW_2026, 60, 1000 + PQ_CLOCK_FORGET_MS + 1));
}

TEST(PqAdvertClock, OriginsAreApart) {
  Pq::AdvertClock c;
  mesh::Packet a = advert(0x20, NOW_2026);
  c.record(&a, 1000);
  mesh::Packet b = advert(0x40, NOW_2026 - 100);
  EXPECT_EQ(Pq::AdvertClock::OK, c.judge(&b, NOW_2026, 60, 2000));
}

TEST(PqAdvertClock, TableIsBounded) {
  Pq::AdvertClock c;
  for (int i = 0; i < PQ_CLOCK_SLOTS + 10; i++) {
    mesh::Packet a = advert((uint8_t)(i * 3), NOW_2026);
    c.record(&a, 1000 + i);
  }
  EXPECT_EQ(PQ_CLOCK_SLOTS, c.count());
}

// ---- channel scope lists ---------------------------------------------------------------

TEST(PqScope, ListMatching) {
  EXPECT_TRUE(Pq::scopeAllowed("lt,vno", "lt"));
  EXPECT_TRUE(Pq::scopeAllowed("lt,vno", "vno"));
  EXPECT_FALSE(Pq::scopeAllowed("lt,vno", "eu"));
  EXPECT_FALSE(Pq::scopeAllowed("lt,vno", "*"));
  EXPECT_TRUE(Pq::scopeAllowed("lt,*", "*"));
  EXPECT_FALSE(Pq::scopeAllowed("none", "lt"));
  EXPECT_FALSE(Pq::scopeAllowed("lt", "l"));
  EXPECT_FALSE(Pq::scopeAllowed("lt", nullptr)) << "direct: no region";
}

TEST(PqScope, ListSyntax) {
  EXPECT_TRUE(Pq::validScopeList("lt"));
  EXPECT_TRUE(Pq::validScopeList("lt,vno,*"));
  EXPECT_TRUE(Pq::validScopeList("none"));
  EXPECT_FALSE(Pq::validScopeList(""));
  EXPECT_FALSE(Pq::validScopeList("lt,"));
  EXPECT_FALSE(Pq::validScopeList(",lt"));
  EXPECT_FALSE(Pq::validScopeList("lt vno"));
  EXPECT_FALSE(Pq::validScopeList("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

TEST(PqScope, OnlyListParsing) {
  char out[PQ_CHANNEL_ONLY][PQ_CHANNEL_NAME];
  EXPECT_TRUE(Pq::parseOnlyList("Public,#lt,club", out));
  EXPECT_STREQ("Public", out[0]);
  EXPECT_STREQ("#lt", out[1]);
  EXPECT_STREQ("club", out[2]);
  EXPECT_STREQ("", out[3]);
  EXPECT_FALSE(Pq::parseOnlyList("a,,b", out));
  EXPECT_FALSE(Pq::parseOnlyList("a,b,c,d,e,f,g,h,i", out));
  EXPECT_FALSE(Pq::parseOnlyList("", out));
}

// ---- prefs ------------------------------------------------------------------------------

TEST(PqPrefsTest, SanitizeClampsOutOfRange) {
  PqPrefs p;
  p.hops_unscoped[0] = 99;
  p.multipart = 7;
  p.keys[0].len = 2;
  p.sweep_targets = 200;
  p.sweep_mins = 0;
  p.dead_mins = 9999;
  p.discover_max = 200;
  p.discover_secs = 0;
  p.advert_skew_mins = 0;
  Pq::sanitize(p);
  EXPECT_EQ(PQ_HOPS_SAME, p.hops_unscoped[0]);
  EXPECT_EQ(1, p.multipart);
  EXPECT_EQ(0, p.keys[0].len);
  EXPECT_EQ(PQ_SWEEP_MAX_TARGETS, p.sweep_targets);
  EXPECT_EQ(60, p.sweep_mins);
  EXPECT_EQ(60, p.dead_mins);
  EXPECT_EQ(60, p.discover_max);
  EXPECT_EQ(60, p.discover_secs);
  EXPECT_EQ(60, p.advert_skew_mins);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
