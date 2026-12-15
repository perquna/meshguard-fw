#include <gtest/gtest.h>

#include <memory>
#include <string>

// The PQ-mesh policies wired into the repeater filter: commands, persistence
// in their own prefs file, and where each check sits in allowPacketForward().
#include <helpers/ChannelDetails.h>
#include "../../examples/simple_repeater/Filter.h"

mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }

namespace {

const uint32_t NOW_2026 = 1797000000UL;

class FixedClock : public mesh::RTCClock {
  uint32_t _now = NOW_2026;
public:
  uint32_t getCurrentTime() override { return _now; }
  void setCurrentTime(uint32_t time) override { _now = time; }
};

mesh::Packet make(uint8_t route, uint8_t type, uint8_t hops = 0) {
  mesh::Packet p;
  p.header = route | (type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, hops);
  memset(p.path, 0, sizeof(p.path));
  for (int i = 0; i < hops; i++) p.path[i] = (uint8_t)(0xA0 + i);
  memset(p.payload, 0, sizeof(p.payload));
  memset(p.transport_codes, 0, sizeof(p.transport_codes));
  p.payload_len = 20;
  p._snr = 40;
  if (route == ROUTE_TYPE_TRANSPORT_FLOOD) p.transport_codes[0] = 0x1234;   // a real region
  return p;
}

mesh::Packet req(uint8_t dst, uint8_t src, uint8_t route, uint8_t hops = 0) {
  mesh::Packet p = make(route, PAYLOAD_TYPE_REQ, hops);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

mesh::Packet reply(uint8_t dst, uint8_t src) {
  mesh::Packet p = make(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_RESPONSE);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

mesh::Packet login(uint8_t dst, uint8_t key_first, uint8_t route = ROUTE_TYPE_FLOOD, uint8_t hops = 0) {
  mesh::Packet p = make(route, PAYLOAD_TYPE_ANON_REQ, hops);
  p.payload[0] = dst;
  for (int i = 0; i < PUB_KEY_SIZE; i++) p.payload[1 + i] = (uint8_t)(key_first + i);
  p.payload_len = 1 + PUB_KEY_SIZE + 16;
  return p;
}

mesh::Packet advert(uint8_t key_first, uint32_t ts, uint8_t hops = 1) {
  mesh::Packet p = make(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, hops);
  for (int i = 0; i < PUB_KEY_SIZE; i++) p.payload[i] = (uint8_t)(key_first + i);
  memcpy(&p.payload[PUB_KEY_SIZE], &ts, 4);
  p.payload_len = PUB_KEY_SIZE + 4 + 64 + 6;
  return p;
}

// A real group text on `channel` (Public or #name), so the MAC checks out.
mesh::Packet groupText(const char* channel, uint8_t route = ROUTE_TYPE_FLOOD, uint8_t type = PAYLOAD_TYPE_GRP_TXT) {
  mesh::GroupChannel gc;
  Filter::getChannelHash(channel, &gc);
  mesh::Packet p = make(route, type, 2);
  uint8_t plain[32] = {};
  uint32_t ts = NOW_2026;
  memcpy(plain, &ts, 4);
  const char* text = "Bob: hello";
  memcpy(&plain[5], text, strlen(text));
  p.payload[0] = gc.hash[0];
  int len = mesh::Utils::encryptThenMAC(gc.secret, &p.payload[1], plain, 5 + (int)strlen(text));
  p.payload_len = 1 + len;
  if (route == ROUTE_TYPE_TRANSPORT_FLOOD) p.transport_codes[0] = 0x1234;
  return p;
}

struct AclMirror {
  FILESYSTEM* fs;
  ClientInfo clients[MAX_CLIENTS];
  int num_clients;
};
static_assert(sizeof(AclMirror) == sizeof(ClientACL), "ClientACL layout changed: update AclMirror");

void addClient(ClientACL& acl, uint8_t first_byte, uint8_t perms) {
  AclMirror* m = reinterpret_cast<AclMirror*>(&acl);
  ClientInfo& c = m->clients[m->num_clients++];
  memset(&c, 0, sizeof(c));
  for (int i = 0; i < PUB_KEY_SIZE; i++) c.id.pub_key[i] = (uint8_t)(first_byte + i);
  c.permissions = perms;
}

class PqFilterTest : public ::testing::Test {
protected:
  ClientACL acl;
  FixedClock clock;
  FsMock fs{true};
  std::unique_ptr<Filter> filter;

  void SetUp() override {
    g_mock_millis = 1000;
    filter.reset(new Filter(acl, clock));
    ASSERT_TRUE(filter->load(&fs));
    run("filter on");
  }

  std::string run(const char* cmd) {
    char buf[128];
    char out[FILTER_REPLY_SIZE] = "";
    strncpy(buf, cmd, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    filter->handleCommand(&fs, buf, out);
    return out;
  }

  bool pass(const mesh::Packet& p) { return filter->allowPacketForward(&p); }

  int forward(const mesh::Packet& p, int n, uint32_t gap_ms) {
    int ok = 0;
    for (int i = 0; i < n; i++) {
      if (pass(p)) ok++;
      g_mock_millis += gap_ms;
    }
    return ok;
  }

  void reload() {
    filter.reset(new Filter(acl, clock));
    ASSERT_TRUE(filter->load(&fs));
  }
};

bool contains(const std::string& s, const char* part) { return s.find(part) != std::string::npos; }

}  // namespace

// ---- nothing changes until a policy is switched on ------------------------------------

TEST_F(PqFilterTest, DefaultsChangeNothing) {
  run("filter rate 0 0 60");
  run("filter rate 7 0 60");
  run("filter rate 4 0 60");
  run("filter rate 5 0 60");
  EXPECT_EQ(30, forward(req(0x50, 0x47, ROUTE_TYPE_FLOOD, 1), 30, 60000));
  EXPECT_EQ(30, forward(login(0x3B, 0x29), 30, 30000));
  EXPECT_EQ(5, forward(advert(0x20, NOW_2026), 5, 1000));
  EXPECT_EQ(5, forward(groupText("#lt"), 5, 1000));
  EXPECT_TRUE(filter->allowDiscoverReply());
  EXPECT_EQ("> PQ drops: unscoped 0, multipart 0, key 0, sweep 0, dead 0, discover 0, scope 0, only 0, replay 0, future 0",
            run("filter stats pq"));
}

TEST_F(PqFilterTest, FilterOffBypassesEverything) {
  run("filter key add 0b0c0d0e");
  run("filter off");
  EXPECT_TRUE(pass(login(0x50, 0x0B)));
}

// ---- unscoped hop limits -------------------------------------------------------------

TEST_F(PqFilterTest, UnscopedHopsLimitOnlyUnscopedFloods) {
  EXPECT_EQ("> Filter: OK", run("filter hops unscoped 0 1"));
  run("filter rate 0 0 60");
  EXPECT_TRUE(pass(req(0x50, 0x47, ROUTE_TYPE_FLOOD, 0)));
  EXPECT_FALSE(pass(req(0x50, 0x48, ROUTE_TYPE_FLOOD, 1)));
  EXPECT_TRUE(pass(req(0x50, 0x49, ROUTE_TYPE_TRANSPORT_FLOOD, 4)));
  EXPECT_TRUE(pass(req(0x50, 0x4A, ROUTE_TYPE_DIRECT, 4)));
  EXPECT_TRUE(contains(run("filter hops unscoped"), "00: 1 drops 1"));
}

TEST_F(PqFilterTest, UnscopedHopsOffAndErrors) {
  run("filter hops unscoped 7 0");
  EXPECT_EQ("> Filter: OK", run("filter hops unscoped 7 off"));
  EXPECT_TRUE(contains(run("filter hops unscoped"), "none (same as filter hops)"));
  EXPECT_EQ("> Filter: error <type> range is 0-11", run("filter hops unscoped 12 1"));
  EXPECT_EQ("> Filter: error <max_hops> range is 0-64, or off", run("filter hops unscoped 0 65"));
  EXPECT_EQ("> Filter: syntax error 'filter hops unscoped [<type> <max_hops|off>]'", run("filter hops unscoped 0"));
}

TEST_F(PqFilterTest, PlainHopsCommandIsUnchanged) {
  EXPECT_EQ("> Filter: OK", run("filter hops 0 3"));
  EXPECT_EQ("> Filter: syntax error 'filter hops <type> <max_hops>'", run("filter hops 0"));
}

// ---- multipart -----------------------------------------------------------------------

TEST_F(PqFilterTest, MultipartCheckAppliesTheWrappedTypesHopLimit) {
  run("filter hops 6 0");
  run("filter rate 10 0 60");
  mesh::Packet m = make(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_MULTIPART, 1);
  m.payload[0] = (1 << 4) | PAYLOAD_TYPE_GRP_DATA;
  EXPECT_TRUE(pass(m)) << "off by default";
  EXPECT_EQ("> Filter: multipart check on", run("filter multipart on"));
  EXPECT_FALSE(pass(m));
  mesh::Packet ack = make(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_MULTIPART, 1);
  ack.payload[0] = (1 << 4) | PAYLOAD_TYPE_ACK;
  EXPECT_TRUE(pass(ack));
  EXPECT_EQ("> Filter: multipart check on, drops 1", run("filter multipart"));
}

// ---- full keys -------------------------------------------------------------------------

TEST_F(PqFilterTest, KeyBlockDropsAdvertsAndLoginsFloodAndDirect) {
  EXPECT_EQ("> Filter: OK", run("filter key add 0b0c0d0e"));
  EXPECT_FALSE(pass(advert(0x0B, NOW_2026)));
  EXPECT_FALSE(pass(login(0x50, 0x0B)));
  EXPECT_FALSE(pass(login(0x50, 0x0B, ROUTE_TYPE_DIRECT)));
  EXPECT_TRUE(pass(login(0x50, 0x29)));
  EXPECT_TRUE(contains(run("filter key list"), "0B0C0D0E block x3"));
}

TEST_F(PqFilterTest, KeyThrottleOnePerWindow) {
  run("filter key add 0b0c0d0e 3600");
  EXPECT_EQ(1, forward(login(0x50, 0x0B, ROUTE_TYPE_DIRECT), 10, 60000));
  g_mock_millis += 3600 * 1000;
  EXPECT_TRUE(pass(login(0x50, 0x0B, ROUTE_TYPE_DIRECT)));
}

TEST_F(PqFilterTest, KeyRuleBeatsTheAccessList) {
  addClient(acl, 0x0B, PERM_ACL_ADMIN);
  run("filter key add 0b0c0d0e");
  EXPECT_FALSE(pass(login(0x50, 0x0B)));
}

TEST_F(PqFilterTest, KeyCommands) {
  EXPECT_EQ("> filter key [ list | clear | add <hex 8-64> [secs 0-65535] | remove <hex> ]", run("filter key"));
  EXPECT_EQ("> Filter: error <hex> is 8-64 hex digits", run("filter key add 0b0c"));
  EXPECT_EQ("> Filter: error <secs> range is 0-65535", run("filter key add 0b0c0d0e 70000"));
  EXPECT_EQ("> Filter: error no such key", run("filter key remove 0b0c0d0e"));
  run("filter key add 0b0c0d0e");
  EXPECT_EQ("> Filter: OK", run("filter key remove 0B0C0D0E"));
  run("filter key add 0b0c0d0e");
  EXPECT_EQ("> Filter: keys cleared", run("filter key clear"));
  EXPECT_EQ("> Keys 0/16", run("filter key list"));
  EXPECT_EQ("> Keys 0/16", run("filter stats key"));
}

// ---- cross-target login budget -----------------------------------------------------------

TEST_F(PqFilterTest, SweepBudgetHoldsNewTargets) {
  run("filter rate 7 0 60");
  EXPECT_EQ("> Filter: OK", run("filter flow sweep 3 60"));
  int ok = 0;
  for (int t = 0; t < 10; t++) {
    if (pass(login((uint8_t)(0x10 + t), 0x0B, ROUTE_TYPE_DIRECT))) ok++;
    g_mock_millis += 20000;
  }
  EXPECT_EQ(3, ok);
  EXPECT_TRUE(contains(run("filter flow sweep"), "3 targets per 60 min, drops 7, keys 1"));
}

TEST_F(PqFilterTest, SweepSparesTheAccessList) {
  addClient(acl, 0x0B, PERM_ACL_ADMIN);
  run("filter rate 7 0 60");
  run("filter flow sweep 2 60");
  int ok = 0;
  for (int t = 0; t < 6; t++) ok += pass(login((uint8_t)(0x10 + t), 0x0B, ROUTE_TYPE_DIRECT)) ? 1 : 0;
  EXPECT_EQ(6, ok);
}

TEST_F(PqFilterTest, SweepCommands) {
  EXPECT_TRUE(contains(run("filter flow sweep"), "(off)"));
  EXPECT_EQ("> Filter: error <targets> range is 0-16", run("filter flow sweep 17 60"));
  EXPECT_EQ("> Filter: error <minutes> range is 1-1440", run("filter flow sweep 3 0"));
  run("filter flow sweep 3 60");
  EXPECT_EQ("> Filter: OK", run("filter flow sweep off"));
  EXPECT_TRUE(contains(run("filter flow sweep"), "(off)"));
  EXPECT_EQ("> Filter: syntax error 'filter flow sweep [<targets> <minutes> | off]'", run("filter flow sweep 3"));
}

TEST_F(PqFilterTest, FlowStatusAndOtherFlowCommandsAreUnchanged) {
  EXPECT_EQ("> Filter: flow off, direct off, req 3/60s, conv 6/20s, group 10/12s, anon 4/150s, 0/128 flows",
            run("filter flow"));
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", run("filter flow acl"));
}

// ---- dead targets ------------------------------------------------------------------------

TEST_F(PqFilterTest, DeadTargetHeldToOnePerWindowUntilAReply) {
  run("filter rate 0 0 60");
  EXPECT_EQ("> Filter: OK", run("filter flow dead 5 60"));
  mesh::Packet poll = req(0x50, 0x47, ROUTE_TYPE_FLOOD, 1);
  EXPECT_EQ(5, forward(poll, 5, 10 * 60000)) << "not dead yet";
  EXPECT_TRUE(pass(poll)) << "the hourly probe";
  g_mock_millis += 10 * 60000;
  EXPECT_FALSE(pass(poll));
  EXPECT_TRUE(contains(run("filter flow dead"), "drops 1, dead 1"));
  EXPECT_TRUE(pass(reply(0x47, 0x50))) << "the reply itself passes";
  EXPECT_TRUE(pass(poll)) << "and clears the flow";
}

TEST_F(PqFilterTest, DeadTargetAlsoDirect) {
  run("filter flow dead 3 60");
  mesh::Packet poll = req(0x50, 0x47, ROUTE_TYPE_DIRECT);
  EXPECT_EQ(4, forward(poll, 10, 60000));
}

TEST_F(PqFilterTest, DeadTargetCommands) {
  EXPECT_TRUE(contains(run("filter flow dead"), "(off)"));
  EXPECT_EQ("> Filter: error <requests> range is 0-255", run("filter flow dead 300 60"));
  EXPECT_EQ("> Filter: OK", run("filter flow dead off"));
}

// ---- discovery replies -------------------------------------------------------------------

TEST_F(PqFilterTest, DiscoverReplyLimit) {
  EXPECT_EQ("> Filter: OK", run("filter discover 1 60"));
  EXPECT_TRUE(filter->allowDiscoverReply());
  EXPECT_FALSE(filter->allowDiscoverReply());
  g_mock_millis += 60000;
  EXPECT_TRUE(filter->allowDiscoverReply());
  EXPECT_EQ("> Filter: discover replies 1 per 60s, held 1", run("filter discover"));
  run("filter dryrun on");
  EXPECT_TRUE(filter->allowDiscoverReply()) << "dry-run counts but replies";
  EXPECT_EQ("> Filter: error <max> range is 0-60", run("filter discover 61 60"));
  EXPECT_EQ("> Filter: error <secs> range is 1-3600", run("filter discover 1 0"));
  EXPECT_EQ("> Filter: OK", run("filter discover off"));
  EXPECT_TRUE(contains(run("filter discover"), "(off)"));
}

// ---- channel scope rules and the allowlist -----------------------------------------------

TEST_F(PqFilterTest, ScopeRuleKeepsAChannelInItsRegions) {
  run("filter rate 5 0 60");
  EXPECT_EQ("> Filter: OK", run("filter channel scope #lt lt,vno"));
  filter->setPacketRegion("lt");
  EXPECT_TRUE(pass(groupText("#lt", ROUTE_TYPE_TRANSPORT_FLOOD)));
  filter->setPacketRegion("eu");
  EXPECT_FALSE(pass(groupText("#lt", ROUTE_TYPE_TRANSPORT_FLOOD)));
  filter->setPacketRegion("*");
  EXPECT_FALSE(pass(groupText("#lt"))) << "unscoped is not listed";
  filter->setPacketRegion("eu");
  EXPECT_TRUE(pass(groupText("#other", ROUTE_TYPE_TRANSPORT_FLOOD))) << "other channels untouched";
  EXPECT_TRUE(contains(run("filter channel scope"), "#lt: lt,vno"));
}

TEST_F(PqFilterTest, ScopeRuleAppliesToGroupDataToo) {
  run("filter rate 6 0 60");
  run("filter channel scope Public lt");
  filter->setPacketRegion("eu");
  EXPECT_FALSE(pass(groupText("Public", ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_GRP_DATA)));
}

TEST_F(PqFilterTest, ScopeNoneBlocksAChannelAndStarMeansUnscoped) {
  run("filter rate 5 0 60");
  run("filter channel scope #bots none");
  filter->setPacketRegion("*");
  EXPECT_FALSE(pass(groupText("#bots")));
  run("filter channel scope #bots *");
  EXPECT_TRUE(pass(groupText("#bots")));
  filter->setPacketRegion("lt");
  EXPECT_FALSE(pass(groupText("#bots", ROUTE_TYPE_TRANSPORT_FLOOD)));
}

TEST_F(PqFilterTest, ScopeRuleOnAPrivateChannelByItsWatchLabel) {
  run("filter rate 5 0 60");
  ASSERT_TRUE(contains(run("filter watch add club 000102030405060708090a0b0c0d0e0f"), "added"));
  EXPECT_EQ("> Filter: OK", run("filter channel scope club lt"));
  mesh::GroupChannel gc;
  memset(&gc, 0, sizeof(gc));
  for (int i = 0; i < 16; i++) gc.secret[i] = (uint8_t)i;
  mesh::Utils::sha256(gc.hash, sizeof(gc.hash), gc.secret, 16);
  mesh::Packet p = make(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_GRP_TXT, 2);
  uint8_t plain[16] = { 1, 2, 3, 4, 0, 'A', ':', ' ', 'h', 'i' };
  p.payload[0] = gc.hash[0];
  p.payload_len = 1 + mesh::Utils::encryptThenMAC(gc.secret, &p.payload[1], plain, 10);
  filter->setPacketRegion("eu");
  EXPECT_FALSE(pass(p));
  filter->setPacketRegion("lt");
  EXPECT_TRUE(pass(p));
  EXPECT_FALSE(contains(run("filter channel scope"), "000102")) << "never the key";
}

TEST_F(PqFilterTest, ScopeCommands) {
  EXPECT_EQ("> Filter: error channel is Public, #name or a watch label", run("filter channel scope club lt"));
  EXPECT_EQ("> Filter: error <regions> is a comma list of region names or *, or none",
            run("filter channel scope #lt lt,"));
  EXPECT_EQ("> Filter: error no such scope rule", run("filter channel scope #lt off"));
  run("filter channel scope #lt lt");
  EXPECT_EQ("> Filter: OK", run("filter channel scope #lt off"));
  EXPECT_TRUE(contains(run("filter channel scope"), "none"));
  EXPECT_EQ("> filter channel scope [ <channel> <region,...|*|none> | <channel> off ]", run("filter channel scope #lt"));
}

TEST_F(PqFilterTest, ChannelAllowlistDropsEveryOtherChannel) {
  run("filter rate 5 0 60");
  EXPECT_EQ("> Filter: channel only on", run("filter channel only Public,#lt"));
  EXPECT_TRUE(pass(groupText("Public")));
  EXPECT_TRUE(pass(groupText("#lt")));
  EXPECT_FALSE(pass(groupText("#random")));
  EXPECT_TRUE(contains(run("filter channel only"), "on, drops 1: Public,#lt"));
  EXPECT_EQ("> Filter: channel only off", run("filter channel only off"));
  EXPECT_TRUE(pass(groupText("#random")));
}

TEST_F(PqFilterTest, ChannelAllowlistErrors) {
  EXPECT_EQ("> Filter: error unknown channel club", run("filter channel only Public,club"));
  EXPECT_EQ("> Filter: error <channels> is a comma list of up to 8 channels", run("filter channel only a,,b"));
}

TEST_F(PqFilterTest, ChannelBlockCommandsAreUnchanged) {
  EXPECT_EQ("> Filter: channel #bots added", run("filter channel add #bots"));
  EXPECT_FALSE(pass(groupText("#bots")));
}

// ---- advert clock -----------------------------------------------------------------------

TEST_F(PqFilterTest, AdvertReplayAndFutureDates) {
  run("filter rate 4 0 60");
  EXPECT_EQ("> Filter: advert time check on", run("filter advert time on"));
  EXPECT_TRUE(pass(advert(0x20, NOW_2026)));
  EXPECT_FALSE(pass(advert(0x20, NOW_2026))) << "the same advert again: a replay";
  EXPECT_FALSE(pass(advert(0x20, NOW_2026 - 600)));
  EXPECT_TRUE(pass(advert(0x20, NOW_2026 + 600)));
  EXPECT_FALSE(pass(advert(0x30, NOW_2026 + 3 * 3600))) << "future-dated";
  EXPECT_EQ("> Filter: advert time check on, skew 60 min, replays 2, future 1", run("filter advert time"));
}

TEST_F(PqFilterTest, AdvertTimeCommands) {
  EXPECT_EQ("> Filter: OK", run("filter advert time 120"));
  EXPECT_EQ("> Filter: error <skew minutes> range is 1-1440", run("filter advert time 0"));
  EXPECT_EQ("> Filter: advert time check off", run("filter advert time off"));
  EXPECT_EQ("> Filter: OK", run("filter advert 40")) << "the DMC window is unchanged";
}

// ---- persistence ---------------------------------------------------------------------------

TEST_F(PqFilterTest, SettingsSurviveAReload) {
  run("filter hops unscoped 0 1");
  run("filter multipart on");
  run("filter key add 0b0c0d0e 3600");
  run("filter flow sweep 5 30");
  run("filter flow dead 7 90");
  run("filter discover 2 120");
  run("filter channel scope #lt lt");
  run("filter channel only Public,#lt");
  run("filter advert time on");
  reload();
  EXPECT_TRUE(contains(run("filter hops unscoped"), "00: 1"));
  EXPECT_EQ("> Filter: multipart check on, drops 0", run("filter multipart"));
  EXPECT_TRUE(contains(run("filter key list"), "0B0C0D0E 1/3600s"));
  EXPECT_TRUE(contains(run("filter flow sweep"), "5 targets per 30 min"));
  EXPECT_TRUE(contains(run("filter flow dead"), "after 7 unanswered, 1 per 90 min"));
  EXPECT_TRUE(contains(run("filter discover"), "2 per 120s"));
  EXPECT_TRUE(contains(run("filter channel scope"), "#lt: lt"));
  EXPECT_TRUE(contains(run("filter channel only"), "on"));
  EXPECT_TRUE(contains(run("filter advert time"), "check on"));
}

TEST_F(PqFilterTest, ScopeRulesOnWatchLabelsResolveAfterAReload) {
  run("filter watch add club 000102030405060708090a0b0c0d0e0f");
  run("filter channel scope club lt");
  reload();
  EXPECT_TRUE(contains(run("filter channel scope"), "club: lt"));
  EXPECT_FALSE(contains(run("filter channel scope"), "unknown"));
}

TEST_F(PqFilterTest, ResetRestoresTheDefaults) {
  run("filter key add 0b0c0d0e");
  run("filter flow sweep 5 30");
  run("filter reset");
  EXPECT_EQ("> Keys 0/16", run("filter key list"));
  EXPECT_TRUE(contains(run("filter flow sweep"), "(off)"));
  reload();
  EXPECT_EQ("> Keys 0/16", run("filter key list"));
}

TEST_F(PqFilterTest, AShortOrMissingFileLoadsDefaults) {
  run("filter flow dead 9 30");
  std::vector<uint8_t>& raw = fs.raw(PQ_PREFS_FILE);
  raw.resize(offsetof(PqPrefs, dead_after));
  reload();
  EXPECT_TRUE(contains(run("filter flow dead"), "(off)"));
}

TEST_F(PqFilterTest, AnOlderFilterPrefsFileStillLoadsThePqFile) {
  run("filter key add 0b0c0d0e");
  fs.raw(FILTER_PREFS_FILE).clear();
  reload();
  EXPECT_TRUE(contains(run("filter key list"), "0B0C0D0E"));
}

TEST_F(PqFilterTest, StatsClearClearsPqCounters) {
  run("filter key add 0b0c0d0e");
  pass(login(0x50, 0x0B));
  filter->resetStats();
  EXPECT_TRUE(contains(run("filter stats pq"), "key 0"));
}

TEST_F(PqFilterTest, DryRunCountsButForwards) {
  run("filter dryrun on");
  run("filter key add 0b0c0d0e");
  EXPECT_TRUE(pass(login(0x50, 0x0B)));
  EXPECT_TRUE(contains(run("filter stats pq"), "key 1"));
}

TEST_F(PqFilterTest, HelpTextsFitAndListTheNewCommands) {
  std::string h = run("filter help");
  EXPECT_TRUE(contains(h, "|key|multipart|discover]"));
  EXPECT_LE(h.size(), (size_t)FILTER_REPLY_SIZE - 1);
  EXPECT_TRUE(contains(run("filter stats"), "| key | pq ]"));
}

TEST_F(PqFilterTest, EveryReplyFitsTheBuffer) {
  for (int i = 0; i < PQ_KEY_COUNT; i++) {
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "filter key add %02x0c0d0e0f101112 65535", i);
    run(cmd);
  }
  std::string keys = run("filter key list");
  EXPECT_LE(keys.size(), (size_t)FILTER_REPLY_SIZE - 1);
  EXPECT_TRUE(contains(keys, "..")) << "a cut list says so";
  EXPECT_LE(run("filter stats pq").size(), (size_t)FILTER_REPLY_SIZE - 1);
}

// ---- recommended profile -------------------------------------------------------------

namespace {

std::string cmd(Filter& f, FsMock& fs, const char* c) {
  char buf[128];
  char out[FILTER_REPLY_SIZE] = "";
  strncpy(buf, c, sizeof(buf) - 1);
  buf[sizeof(buf) - 1] = '\0';
  f.handleCommand(&fs, buf, out);
  return out;
}

void expectProfile(Filter& f, FsMock& fs) {
  EXPECT_TRUE(contains(cmd(f, fs, "filter"), "Filter on"));
  EXPECT_EQ("> Filter: dry-run off", cmd(f, fs, "filter dryrun"));
  std::string hops = cmd(f, fs, "filter hops");
  EXPECT_TRUE(contains(hops, "00: 12")) << hops;
  EXPECT_TRUE(contains(hops, "01: 12")) << hops;
  EXPECT_TRUE(contains(hops, "06: 0")) << hops;
  EXPECT_TRUE(contains(hops, "07: 12")) << hops;
  EXPECT_TRUE(contains(hops, "08: 12")) << hops;
  EXPECT_TRUE(contains(hops, "05: 32")) << hops;
  EXPECT_TRUE(contains(hops, "02: 8")) << hops;
  std::string rate = cmd(f, fs, "filter rate");
  EXPECT_TRUE(contains(rate, "08: 5,60,0")) << "rate limits stay at the defaults";
  std::string un = cmd(f, fs, "filter hops unscoped");
  EXPECT_TRUE(contains(un, "00: 2")) << un;
  EXPECT_TRUE(contains(un, "07: 2")) << un;
  EXPECT_EQ("> Filter: flow on, direct on, req 3/60s, conv 6/20s, group 10/12s, anon 4/150s, 0/128 flows",
            cmd(f, fs, "filter flow"));
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", cmd(f, fs, "filter flow acl"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter flow sweep"), "10 targets per 60 min"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter flow dead"), "(off)"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter advert"), "window 40h"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter advert time"), "check off"));
  EXPECT_EQ("> Filter: malformed text scan on", cmd(f, fs, "filter malformed"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter age"), "60"));
  EXPECT_EQ("> Filter: multipart check on, drops 0", cmd(f, fs, "filter multipart"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter discover"), "(off)"));
  EXPECT_EQ("> Keys 0/16", cmd(f, fs, "filter key list"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter channel only"), "off"));
  EXPECT_EQ("> Filter: minimal 1 bytes path hash size", cmd(f, fs, "filter hash"));
}

}  // namespace

TEST(PqProfile, StockBuildsStartStock) {
  ClientACL acl;
  FixedClock clock;
  FsMock fs{true};
  Filter f(acl, clock);
  ASSERT_TRUE(f.load(&fs));
  EXPECT_TRUE(contains(cmd(f, fs, "filter"), "Filter off"));
}

TEST(PqProfile, AFreshInstallStartsWithTheProfile) {
  ClientACL acl;
  FixedClock clock;
  FsMock fs{true};
  Filter f(acl, clock);
  f.setFreshProfile(true);
  ASSERT_TRUE(f.load(&fs));
  expectProfile(f, fs);

  Filter again(acl, clock);   // and it is saved, so the next boot keeps it
  again.setFreshProfile(true);
  ASSERT_TRUE(again.load(&fs));
  expectProfile(again, fs);
}

TEST(PqProfile, ExistingSettingsAreNeverReplaced) {
  ClientACL acl;
  FixedClock clock;
  FsMock fs{true};
  {
    Filter old(acl, clock);
    ASSERT_TRUE(old.load(&fs));
    cmd(old, fs, "filter hops 0 1");   // an upgraded node, settings saved
  }
  Filter f(acl, clock);
  f.setFreshProfile(true);
  ASSERT_TRUE(f.load(&fs));
  EXPECT_TRUE(contains(cmd(f, fs, "filter"), "Filter off"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter hops"), "00: 1"));
  EXPECT_TRUE(contains(cmd(f, fs, "filter flow sweep"), "(off)"));
}

TEST(PqProfile, OnlyPqSettingsAlsoCountAsConfigured) {
  ClientACL acl;
  FixedClock clock;
  FsMock fs{true};
  {
    Filter f(acl, clock);
    ASSERT_TRUE(f.load(&fs));
    cmd(f, fs, "filter key add 0b0c0d0e");
  }
  fs.raw(FILTER_PREFS_FILE).clear();
  fs.remove(FILTER_PREFS_FILE);
  Filter f(acl, clock);
  f.setFreshProfile(true);
  ASSERT_TRUE(f.load(&fs));
  EXPECT_TRUE(contains(cmd(f, fs, "filter"), "Filter off"));
}

TEST_F(PqFilterTest, ProfileCommands) {
  EXPECT_EQ("> Profile: filter on, hops 00/01/07/08 12, 06 0, unscoped 00/07 2, flow on + direct, sweep 10/60, "
            "advert 40h, malformed on, age 60, multipart on",
            run("filter profile"));
  run("filter key add 0b0c0d0e");
  EXPECT_EQ("> Filter: recommended profile applied", run("filter profile apply"));
  expectProfile(*filter, fs);
  reload();
  expectProfile(*filter, fs);
  EXPECT_EQ("> Filter: syntax error 'filter profile [apply]'", run("filter profile now"));
}

TEST_F(PqFilterTest, ResetAfterTheProfileGoesBackToStock) {
  run("filter profile apply");
  run("filter reset");
  EXPECT_TRUE(contains(run("filter"), "Filter off"));
  EXPECT_TRUE(contains(run("filter hops unscoped"), "none"));
}

TEST_F(PqFilterTest, ProfileStopsWhatItShould) {
  run("filter profile apply");
  EXPECT_FALSE(pass(groupText("Public", ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA))) << "GRP_DATA beyond 0 hops";
  EXPECT_FALSE(pass(req(0x50, 0x47, ROUTE_TYPE_FLOOD, 2))) << "unscoped request at 2 hops";
  EXPECT_TRUE(pass(req(0x50, 0x48, ROUTE_TYPE_FLOOD, 1)));
  EXPECT_TRUE(pass(req(0x50, 0x49, ROUTE_TYPE_TRANSPORT_FLOOD, 11))) << "scoped reaches 12";
  EXPECT_FALSE(pass(req(0x50, 0x4A, ROUTE_TYPE_TRANSPORT_FLOOD, 12)));
  EXPECT_TRUE(pass(groupText("Public"))) << "ordinary chat passes";
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
