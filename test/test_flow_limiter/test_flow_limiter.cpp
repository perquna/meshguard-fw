#include <gtest/gtest.h>

#include <string>

// Per-flow limiter of the repeater packet filter. Header-only and free of
// firmware dependencies beyond Packet.h, so it runs on `native`.
#include "../../examples/simple_repeater/FlowLimiter.h"

namespace {

const uint32_t SEC = 1000;

mesh::Packet packet(uint8_t route, uint8_t type, uint8_t hops = 0, uint8_t hash_size = 1) {
  mesh::Packet p;
  p.header = route | (type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(hash_size, hops);
  memset(p.path, 0, sizeof(p.path));
  memset(p.payload, 0, sizeof(p.payload));
  p.payload_len = 20;
  return p;
}

mesh::Packet req(uint8_t dst, uint8_t src, uint8_t route = ROUTE_TYPE_DIRECT) {
  mesh::Packet p = packet(route, PAYLOAD_TYPE_REQ);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

mesh::Packet group(uint8_t channel, uint8_t hops, uint8_t first_hop = 0xA1, uint8_t hash_size = 1) {
  mesh::Packet p = packet(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, hops, hash_size);
  p.payload[0] = channel;
  for (int i = 0; i < hops * hash_size; i++) p.path[i] = (uint8_t)(first_hop + i);
  return p;
}

// Sends `n` packets `gap_ms` apart starting at *now; returns how many passed.
int send(FlowLimiter& lim, const mesh::Packet& p, int n, uint32_t gap_ms, uint32_t* now) {
  int passed = 0;
  for (int i = 0; i < n; i++) {
    FlowResult r = lim.check(&p, *now);
    if (r.allowed) passed++;
    *now += gap_ms;
  }
  return passed;
}

}  // namespace

// ---- classification ---------------------------------------------------------

TEST(FlowClassify, RequestKeyIsTheDestinationAndSourcePair) {
  mesh::Packet p = req(0x64, 0x82);
  uint8_t cls, key[FLOW_KEY_LEN];
  ASSERT_TRUE(FlowLimiter::classify(&p, &cls, key));
  EXPECT_EQ(FLOW_REQ, cls);
  EXPECT_EQ(0x64, key[1]);
  EXPECT_EQ(0x82, key[2]);
}

TEST(FlowClassify, ResponseTextAndPathShareTheConversationClass) {
  uint8_t cls, key[FLOW_KEY_LEN];
  for (uint8_t type : {PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH}) {
    mesh::Packet p = packet(ROUTE_TYPE_DIRECT, type);
    ASSERT_TRUE(FlowLimiter::classify(&p, &cls, key)) << (int)type;
    EXPECT_EQ(FLOW_CONV, cls) << (int)type;
  }
}

TEST(FlowClassify, PacketsWithoutAnIdentityAreNotTracked) {
  uint8_t cls, key[FLOW_KEY_LEN];
  for (uint8_t type : {PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_TRACE, PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_CONTROL,
                       PAYLOAD_TYPE_MULTIPART}) {
    mesh::Packet p = packet(ROUTE_TYPE_FLOOD, type);
    EXPECT_FALSE(FlowLimiter::classify(&p, &cls, key)) << (int)type;
  }
}

TEST(FlowClassify, TooShortPayloadIsNotTracked) {
  mesh::Packet p = req(1, 2);
  p.payload_len = 1;
  uint8_t cls, key[FLOW_KEY_LEN];
  EXPECT_FALSE(FlowLimiter::classify(&p, &cls, key));
}

TEST(FlowClassify, GroupFlowIsTheChannelAndTheFirstRelay) {
  uint8_t cls, a[FLOW_KEY_LEN], b[FLOW_KEY_LEN], c[FLOW_KEY_LEN];
  mesh::Packet p1 = group(0x11, 3, 0xA1);
  mesh::Packet p2 = group(0x11, 5, 0xA1);   // same first relay, further along
  mesh::Packet p3 = group(0x11, 3, 0xB7);   // entered through another repeater
  ASSERT_TRUE(FlowLimiter::classify(&p1, &cls, a));
  EXPECT_EQ(FLOW_GROUP, cls);
  ASSERT_TRUE(FlowLimiter::classify(&p2, &cls, b));
  ASSERT_TRUE(FlowLimiter::classify(&p3, &cls, c));
  EXPECT_EQ(0, memcmp(a, b, FLOW_KEY_LEN)) << "hop count must not split one flow";
  EXPECT_NE(0, memcmp(a, c, FLOW_KEY_LEN));
}

TEST(FlowClassify, ZeroHopGroupIsItsOwnFlow) {
  uint8_t cls, a[FLOW_KEY_LEN], b[FLOW_KEY_LEN];
  mesh::Packet near = group(0x11, 0);
  mesh::Packet far = group(0x11, 1, 0x00);   // first relay hash happens to be 00
  ASSERT_TRUE(FlowLimiter::classify(&near, &cls, a));
  ASSERT_TRUE(FlowLimiter::classify(&far, &cls, b));
  EXPECT_NE(0, memcmp(a, b, FLOW_KEY_LEN));
}

TEST(FlowClassify, GroupKeyUsesTheWholeFirstRelayHash) {
  uint8_t cls, a[FLOW_KEY_LEN], b[FLOW_KEY_LEN];
  mesh::Packet p1 = group(0x11, 2, 0xA1, 2);   // path A1 A2 | A3 A4
  mesh::Packet p2 = group(0x11, 2, 0xA1, 2);
  p2.path[1] = 0x55;                           // same first byte, other second byte
  ASSERT_TRUE(FlowLimiter::classify(&p1, &cls, a));
  ASSERT_TRUE(FlowLimiter::classify(&p2, &cls, b));
  EXPECT_NE(0, memcmp(a, b, FLOW_KEY_LEN));
}

TEST(FlowClassify, AnonRequestKeyIsTheClaimedSenderKey) {
  mesh::Packet p = packet(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ANON_REQ, 2);
  p.payload[0] = 0x64;
  for (int i = 0; i < 32; i++) p.payload[1 + i] = (uint8_t)(0x90 + i);
  p.payload_len = 50;
  uint8_t cls, key[FLOW_KEY_LEN];
  ASSERT_TRUE(FlowLimiter::classify(&p, &cls, key));
  EXPECT_EQ(FLOW_ANON, cls);
  EXPECT_EQ(0x90, key[2]);
  EXPECT_EQ(0x95, key[7]);
}

// ---- token bucket -----------------------------------------------------------

TEST(FlowBucket, BurstPassesThenTheRestIsHeldToTheRate) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 3, 60);
  mesh::Packet p = req(0x64, 0x82);
  uint32_t now = 1000;
  EXPECT_EQ(3, send(lim, p, 10, 1 * SEC, &now)) << "burst of 3 inside a minute";
}

TEST(FlowBucket, OnePacketPerPeriodAfterTheBurst) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 60);
  mesh::Packet p = req(0x64, 0x82);
  // two packets per minute, 20 s then 40 s apart (too irregular to be flagged
  // as a machine): one per minute gets through
  uint32_t now = 0;
  int passed = 0;
  for (int i = 0; i < 10; i++) {
    if (lim.check(&p, now).allowed) passed++;
    now += (i % 2 == 0 ? 20 : 40) * SEC;
  }
  EXPECT_EQ(5, passed);
}

TEST(FlowBucket, DroppedPacketsDoNotUseUpTheBudget) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 60);
  mesh::Packet p = req(0x64, 0x82);
  ASSERT_TRUE(lim.check(&p, 0).allowed);
  for (uint32_t t = 1; t < 59; t++) EXPECT_FALSE(lim.check(&p, t * SEC).allowed);
  EXPECT_TRUE(lim.check(&p, 60 * SEC).allowed) << "refused packets must not push the next pass out";
}

TEST(FlowBucket, FlowsAreIndependent) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 2, 60);
  mesh::Packet poller = req(0x64, 0x82);
  mesh::Packet other = req(0x64, 0x13);
  uint32_t now = 0;
  send(lim, poller, 20, 1 * SEC, &now);
  EXPECT_TRUE(lim.check(&other, now).allowed) << "one flooder must not starve another source";
}

TEST(FlowBucket, BurstZeroTurnsTheClassOff) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 0, 60);
  mesh::Packet p = req(0x64, 0x82);
  uint32_t now = 0;
  EXPECT_EQ(50, send(lim, p, 50, 10, &now));
  EXPECT_EQ(0, lim.count()) << "an untracked class takes no table slot";
  EXPECT_FALSE(lim.check(&p, now).tracked);
}

TEST(FlowBucket, ClassesHaveTheirOwnSettings) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 60);
  lim.configure(FLOW_CONV, 5, 60);
  mesh::Packet r = req(0x64, 0x82);
  mesh::Packet t = packet(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TXT_MSG);
  t.payload[0] = 0x64;
  t.payload[1] = 0x82;
  uint32_t now = 0;
  EXPECT_EQ(1, send(lim, r, 5, 1 * SEC, &now));
  EXPECT_EQ(5, send(lim, t, 5, 1 * SEC, &now));
}

TEST(FlowBucket, LongIdleFlowStartsFresh) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 2, 60);
  mesh::Packet p = req(0x64, 0x82);
  uint32_t now = 0;
  send(lim, p, 10, 1 * SEC, &now);
  now += 30u * 24 * 3600 * SEC;   // a month later: older than the signed-difference range
  EXPECT_EQ(2, send(lim, p, 5, 1 * SEC, &now));
}

TEST(FlowBucket, SurvivesMillisWrapAround) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 60);
  mesh::Packet p = req(0x64, 0x82);
  uint32_t now = 0xFFFFFFFFu - 30 * SEC;
  ASSERT_TRUE(lim.check(&p, now).allowed);
  EXPECT_FALSE(lim.check(&p, now + 20 * SEC).allowed);
  EXPECT_FALSE(lim.check(&p, now + 50 * SEC).allowed) << "just past the wrap, still inside the period";
  EXPECT_TRUE(lim.check(&p, now + 61 * SEC).allowed);
}

TEST(FlowBucket, ReconfigureTakesEffectAtOnce) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 60);
  mesh::Packet p = req(0x64, 0x82);
  ASSERT_TRUE(lim.check(&p, 0).allowed);
  ASSERT_FALSE(lim.check(&p, SEC).allowed);
  lim.configure(FLOW_REQ, 0, 60);
  EXPECT_TRUE(lim.check(&p, 2 * SEC).allowed);
  EXPECT_EQ(0, lim.burst(FLOW_REQ));
  EXPECT_EQ(60, lim.secs(FLOW_REQ));
}

// ---- machine timing ---------------------------------------------------------

TEST(FlowTiming, ARegularPollerIsFlaggedAndSlowedDown) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 3, 60);
  mesh::Packet p = req(0x64, 0x82);
  uint32_t now = 0;
  // the 0x82 poller from the MeshGuard report: one request every 19 s
  send(lim, p, 12, 19 * SEC, &now);
  FlowResult r = lim.check(&p, now);
  EXPECT_TRUE(r.machine);

  // over the next hour a machine-flagged flow gets one per 2 periods
  int passed = send(lim, p, 190, 19 * SEC, &now);
  EXPECT_GE(passed, 28);
  EXPECT_LE(passed, 32);
}

TEST(FlowTiming, IrregularHumanTimingIsNotFlagged) {
  FlowLimiter lim;
  lim.configure(FLOW_CONV, 10, 10);
  mesh::Packet p = packet(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TXT_MSG);
  p.payload[0] = 1;
  p.payload[1] = 2;
  const uint32_t gaps[] = {4, 40, 9, 120, 15, 3, 70, 22, 300, 11, 6, 45};
  uint32_t now = 0;
  FlowResult r{};
  for (uint32_t g : gaps) {
    r = lim.check(&p, now);
    now += g * SEC;
  }
  EXPECT_FALSE(r.machine);
}

TEST(FlowTiming, FewSamplesAreNeverEnoughToFlag) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 10, 60);
  mesh::Packet p = req(1, 2);
  uint32_t now = 0;
  FlowResult r{};
  for (int i = 0; i < 5; i++) {
    r = lim.check(&p, now);
    now += 30 * SEC;
  }
  EXPECT_FALSE(r.machine);
}

// ---- table ------------------------------------------------------------------

TEST(FlowTable, EvictsTheLeastRecentlySeenFlow) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  uint32_t now = 0;
  mesh::Packet first = req(0xFF, 0xFF);
  ASSERT_TRUE(lim.check(&first, now).allowed);
  for (int i = 0; i < FLOW_TABLE_SIZE; i++) {
    mesh::Packet p = req((uint8_t)i, (uint8_t)(i >> 8));
    now += 10;
    lim.check(&p, now);
  }
  EXPECT_EQ(FLOW_TABLE_SIZE, lim.count());
  EXPECT_TRUE(lim.check(&first, now + 10).allowed) << "the oldest flow was evicted and starts fresh";
}

TEST(FlowTable, AnOffenderOutlivesQuietFlowsUnderChurn) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  mesh::Packet flooder = req(0x64, 0x82);
  uint32_t now = 0;
  send(lim, flooder, 5, 10, &now);   // 1 pass, 4 drops

  // the flooder pauses while a burst of new pairs fills the table
  for (int i = 0; i < FLOW_TABLE_SIZE - 1 + FLOW_TABLE_SIZE / 2; i++) {
    mesh::Packet p = req((uint8_t)i, (uint8_t)(0x10 + (i >> 8)));
    now += 10;
    lim.check(&p, now);
  }
  EXPECT_FALSE(lim.check(&flooder, now + 10).allowed) << "an entry with drops is evicted last";
}

TEST(FlowTable, ClearForgetsEverything) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  mesh::Packet p = req(1, 2);
  ASSERT_TRUE(lim.check(&p, 0).allowed);
  ASSERT_FALSE(lim.check(&p, 1).allowed);
  lim.clear();
  EXPECT_EQ(0, lim.count());
  EXPECT_TRUE(lim.check(&p, 2).allowed);
}

TEST(FlowTable, TopListsOffendersByDrops) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  mesh::Packet a = req(0x64, 0x82), b = req(0x90, 0x0D), quiet = req(1, 2);
  uint32_t now = 0;
  send(lim, a, 8, 10, &now);
  send(lim, b, 3, 10, &now);
  send(lim, quiet, 1, 10, &now);

  const FlowEntry* top[4];
  int n = lim.top(top, 4);
  ASSERT_EQ(2, n) << "flows without drops are not offenders";
  EXPECT_EQ(7, top[0]->drops);
  EXPECT_EQ(2, top[1]->drops);
}

// ---- formatting -------------------------------------------------------------

TEST(FlowFormat, KeysReadAsTheyAppearOnAir) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  lim.configure(FLOW_GROUP, 1, 600);
  mesh::Packet r = req(0x64, 0x82);
  mesh::Packet g = group(0x11, 2, 0xA1);
  mesh::Packet z = group(0x2C, 0);
  uint32_t now = 0;
  send(lim, r, 2, 10, &now);
  send(lim, g, 3, 10, &now);
  send(lim, z, 4, 10, &now);

  const FlowEntry* top[4];
  ASSERT_EQ(3, lim.top(top, 4));
  char buf[32];
  FlowLimiter::formatKey(buf, sizeof(buf), *top[0]);
  EXPECT_STREQ("GRP 2C@0hop", buf);
  FlowLimiter::formatKey(buf, sizeof(buf), *top[1]);
  EXPECT_STREQ("GRP 11@A1", buf);
  FlowLimiter::formatKey(buf, sizeof(buf), *top[2]);
  EXPECT_STREQ("REQ 82>64", buf);
}

TEST(FlowFormat, StatsReplyFitsTheBufferAndMarksTruncation) {
  FlowLimiter lim;
  lim.configure(FLOW_REQ, 1, 600);
  uint32_t now = 0;
  for (int i = 0; i < 40; i++) {
    mesh::Packet p = req((uint8_t)i, 0x82);
    send(lim, p, 3 + i, 10, &now);
  }
  uint32_t drops[FLOW_CLASS_COUNT] = {4000000000u, 1, 2, 3};
  char out[160];
  FlowLimiter::formatStats(out, sizeof(out), lim, true, true, drops, 5, 6);
  EXPECT_LT(strlen(out), sizeof(out));
  EXPECT_NE(std::string(out).find("req 4000000000"), std::string::npos) << out;
  EXPECT_NE(std::string(out).find("REQ 82>27"), std::string::npos) << "worst offender listed first: " << out;
}

TEST(FlowFormat, StatsReplyWhenNothingWasDropped) {
  FlowLimiter lim;
  uint32_t drops[FLOW_CLASS_COUNT] = {};
  char out[160];
  FlowLimiter::formatStats(out, sizeof(out), lim, false, false, drops, 0, 0);
  EXPECT_STREQ("> Flow off, direct off, 0/128 flows. Drops req 0, conv 0, group 0, anon 0 (direct 0, machine 0)", out);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
