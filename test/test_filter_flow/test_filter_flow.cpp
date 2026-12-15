#include <gtest/gtest.h>

#include <memory>
#include <string>

// The per-flow limiter wired into the repeater filter: `filter flow ...`
// commands, persistence, and the order of checks in allowPacketForward().
#include <helpers/ChannelDetails.h>
#include "../../examples/simple_repeater/Filter.h"

// src/Identity.cpp needs the ed25519 library, which the native env does not
// build. ClientACL only needs the default constructor.
mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }

namespace {

class FixedClock : public mesh::RTCClock {
  uint32_t _now = 1700000000;
public:
  uint32_t getCurrentTime() override { return _now; }
  void setCurrentTime(uint32_t time) override { _now = time; }
};

mesh::Packet make(uint8_t route, uint8_t type, uint8_t hops = 0) {
  mesh::Packet p;
  p.header = route | (type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, hops);
  memset(p.path, 0, sizeof(p.path));
  memset(p.payload, 0, sizeof(p.payload));
  p.payload_len = 20;
  p._snr = 40;
  return p;
}

mesh::Packet req(uint8_t dst, uint8_t src, uint8_t route) {
  mesh::Packet p = make(route, PAYLOAD_TYPE_REQ);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

mesh::Packet directReq(uint8_t dst, uint8_t src) { return req(dst, src, ROUTE_TYPE_DIRECT); }
mesh::Packet floodReq(uint8_t dst, uint8_t src) { return req(dst, src, ROUTE_TYPE_FLOOD); }

// A group text that no key opens (17 ciphertext bytes are not block-aligned),
// relayed first by `first_hop`.
mesh::Packet groupText(uint8_t channel_hash, uint8_t first_hop) {
  mesh::Packet p = make(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 2);
  p.payload[0] = channel_hash;
  p.path[0] = first_hop;
  p.path[1] = 0x33;
  p.payload_len = PATH_HASH_SIZE + CIPHER_MAC_SIZE + 17;
  return p;
}

class FlowFilterTest : public ::testing::Test {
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
    char buf[96];
    char reply[FILTER_REPLY_SIZE] = "";
    strncpy(buf, cmd, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    filter->handleCommand(&fs, buf, reply);
    return reply;
  }

  // Forwards `n` copies `gap_ms` apart; returns how many were allowed.
  int forward(const mesh::Packet& p, int n, uint32_t gap_ms = 1000) {
    int ok = 0;
    for (int i = 0; i < n; i++) {
      if (filter->allowPacketForward(&p)) ok++;
      g_mock_millis += gap_ms;
    }
    return ok;
  }

  // Like forward(), with the irregular gaps of a person rather than a timer,
  // so the machine-timing check stays out of the count.
  int burst(const mesh::Packet& p, int n) {
    int ok = 0;
    for (int i = 0; i < n; i++) {
      if (filter->allowPacketForward(&p)) ok++;
      g_mock_millis += (i & 1) ? 250 : 100;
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

// ---- default behaviour is unchanged ----------------------------------------

TEST_F(FlowFilterTest, OffByDefaultSoDirectRequestsStayUnfiltered) {
  EXPECT_EQ(50, forward(directReq(0x64, 0x82), 50));
}

TEST_F(FlowFilterTest, OffByDefaultSoFloodRequestsOnlyMeetTheTypeLimit) {
  run("filter rate 0 0 60");   // no per-type limit either
  EXPECT_EQ(50, forward(floodReq(0x64, 0x82), 50));
}

// ---- flood and direct ---------------------------------------------------------

TEST_F(FlowFilterTest, FlowOnLimitsFloodButLeavesDirectAloneUntilAskedTo) {
  run("filter rate 0 0 60");
  ASSERT_TRUE(contains(run("filter flow on"), "OK"));
  EXPECT_EQ(3, forward(floodReq(0x64, 0x82), 10)) << "default req burst is 3";
  EXPECT_EQ(10, forward(directReq(0x64, 0x13), 10)) << "direct needs 'filter flow direct on'";
}

TEST_F(FlowFilterTest, DirectPollingIsLimitedPerPair) {
  run("filter flow on");
  ASSERT_TRUE(contains(run("filter flow direct on"), "OK"));
  EXPECT_EQ(3, forward(directReq(0x64, 0x82), 10));
  EXPECT_EQ(3, forward(directReq(0x90, 0x0D), 10)) << "another pair has its own bucket";
}

TEST_F(FlowFilterTest, DirectSwitchAloneDoesNothingWhileFlowIsOff) {
  run("filter flow direct on");
  EXPECT_EQ(10, forward(directReq(0x64, 0x82), 10));
}

TEST_F(FlowFilterTest, DirectAcksAndTracesAreNeverLimited) {
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(20, forward(make(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_ACK), 20, 10));
  EXPECT_EQ(20, forward(make(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TRACE), 20, 10));
}

TEST_F(FlowFilterTest, DirectPollingStillMeetsTheFilterMasterSwitch) {
  run("filter flow on");
  run("filter flow direct on");
  run("filter off");
  EXPECT_EQ(10, forward(directReq(0x64, 0x82), 10));
}

// ---- the shared per-type budget (R1) ----------------------------------------

TEST_F(FlowFilterTest, WithoutFlowsOneFlooderStarvesEveryoneOfThatType) {
  run("filter rate 0 5 60");
  forward(floodReq(0x64, 0x82), 20);
  EXPECT_EQ(0, forward(floodReq(0x64, 0x13), 2)) << "the shared budget is gone (the problem being fixed)";
}

TEST_F(FlowFilterTest, WithFlowsTheFlooderOnlyUsesItsOwnBurstOfTheTypeBudget) {
  run("filter rate 0 5 60");
  run("filter flow on");
  EXPECT_EQ(3, forward(floodReq(0x64, 0x82), 20));
  EXPECT_EQ(2, forward(floodReq(0x64, 0x13), 2)) << "packets the flow limit dropped must not use the type budget";
}

TEST_F(FlowFilterTest, GroupFlowIsChannelPlusFirstRelay) {
  run("filter rate 5 0 60");
  run("filter flow on");
  run("filter flow group 2 600");
  EXPECT_EQ(2, forward(groupText(0x2C, 0xA1), 6));
  EXPECT_EQ(2, forward(groupText(0x2C, 0xB7), 6)) << "same channel through another repeater";
  EXPECT_EQ(2, forward(groupText(0x40, 0xA1), 6)) << "another channel through the same repeater";
}

// ---- dry-run and statistics ---------------------------------------------------

TEST_F(FlowFilterTest, DryRunCountsFlowDropsButForwards) {
  run("filter flow on");
  run("filter flow direct on");
  run("filter dryrun on");
  EXPECT_EQ(10, forward(directReq(0x64, 0x82), 10));
  std::string stats = run("filter stats flow");
  EXPECT_TRUE(contains(stats, "req 7,")) << stats;
  EXPECT_TRUE(contains(stats, "direct 7,")) << stats;
  EXPECT_TRUE(contains(stats, "REQ 82>64 x7")) << stats;
}

TEST_F(FlowFilterTest, ARegularPollerIsCountedAsAMachine) {
  run("filter flow on");
  run("filter flow direct on");
  forward(directReq(0x64, 0x82), 40, 19000);
  std::string stats = run("filter stats flow");
  EXPECT_FALSE(contains(stats, "machine 0)")) << stats;
  EXPECT_TRUE(contains(stats, " M")) << stats;
}

TEST_F(FlowFilterTest, StatsTopicIsListedInTheStatsHelp) {
  EXPECT_TRUE(contains(run("filter stats"), "flow")) << run("filter stats");
  EXPECT_TRUE(contains(run("filter help"), "flow")) << run("filter help");
}

TEST_F(FlowFilterTest, ExistingSummaryReplyKeepsItsShape) {
  run("filter flow on");
  forward(floodReq(0x64, 0x82), 10);
  std::string s = run("filter");
  EXPECT_EQ(0u, s.find("> Filter on: Blocked [ Hops: 0 | Rate: 0 | Channel: 0 | Hash: 0 | Malformed: 0 ]")) << s;
}

// ---- commands ----------------------------------------------------------------

TEST_F(FlowFilterTest, StatusShowsSwitchesAndEveryClass) {
  std::string s = run("filter flow");
  EXPECT_TRUE(contains(s, "flow off")) << s;
  EXPECT_TRUE(contains(s, "direct off")) << s;
  EXPECT_TRUE(contains(s, "req 3/60s")) << s;
  EXPECT_TRUE(contains(s, "conv 6/20s")) << s;
  EXPECT_TRUE(contains(s, "group 10/12s")) << s;
  EXPECT_TRUE(contains(s, "anon 4/150s")) << s;
}

TEST_F(FlowFilterTest, SetAClass) {
  EXPECT_TRUE(contains(run("filter flow req 1 30"), "OK"));
  EXPECT_TRUE(contains(run("filter flow"), "req 1/30s"));
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(1, forward(directReq(0x64, 0x82), 5));
}

TEST_F(FlowFilterTest, BurstZeroTurnsAClassOff) {
  run("filter flow on");
  run("filter flow direct on");
  run("filter flow req 0 60");
  EXPECT_EQ(20, forward(directReq(0x64, 0x82), 20));
}

TEST_F(FlowFilterTest, RejectsBadArguments) {
  EXPECT_TRUE(contains(run("filter flow bogus 1 30"), "error")) << run("filter flow bogus 1 30");
  EXPECT_TRUE(contains(run("filter flow req 256 30"), "error"));
  EXPECT_TRUE(contains(run("filter flow req 1 0"), "error"));
  EXPECT_TRUE(contains(run("filter flow req 1 3601"), "error"));
  EXPECT_TRUE(contains(run("filter flow req x 30"), "error"));
  EXPECT_TRUE(contains(run("filter flow req 1"), "syntax error"));
  EXPECT_TRUE(contains(run("filter flow direct maybe"), "syntax error"));
  EXPECT_TRUE(contains(run("filter flow maybe"), "syntax error"));
  EXPECT_TRUE(contains(run("filter flow"), "req 3/60s")) << "a refused command changes nothing";
}

TEST_F(FlowFilterTest, ClearForgetsEveryFlow) {
  run("filter flow on");
  run("filter flow direct on");
  forward(directReq(0x64, 0x82), 5);
  EXPECT_TRUE(contains(run("filter flow clear"), "cleared"));
  EXPECT_EQ(3, forward(directReq(0x64, 0x82), 5));
}

TEST_F(FlowFilterTest, ResetRestoresDefaults) {
  run("filter flow on");
  run("filter flow direct on");
  run("filter flow req 1 30");
  run("filter reset");
  std::string s = run("filter flow");
  EXPECT_TRUE(contains(s, "flow off")) << s;
  EXPECT_TRUE(contains(s, "direct off")) << s;
  EXPECT_TRUE(contains(s, "req 3/60s")) << s;
}

TEST_F(FlowFilterTest, RepliesFitTheBuffer) {
  for (const char* cmd : {"filter flow", "filter stats flow", "filter help", "filter stats"}) {
    EXPECT_LT(run(cmd).size(), (size_t)FILTER_REPLY_SIZE) << cmd;
  }
}

// ---- persistence --------------------------------------------------------------

TEST_F(FlowFilterTest, SettingsSurviveARestart) {
  run("filter flow on");
  run("filter flow direct on");
  run("filter flow req 2 45");
  run("filter flow anon 1 300");
  reload();
  std::string s = run("filter flow");
  EXPECT_TRUE(contains(s, "flow on")) << s;
  EXPECT_TRUE(contains(s, "direct on")) << s;
  EXPECT_TRUE(contains(s, "req 2/45s")) << s;
  EXPECT_TRUE(contains(s, "anon 1/300s")) << s;
}

TEST_F(FlowFilterTest, AnOlderPrefsFileLoadsTheFlowDefaults) {
  run("filter flow on");
  run("filter flow req 1 30");
  // cut the file where firmware without the flow limiter would have ended it
  std::vector<uint8_t>& raw = fs.raw(FILTER_PREFS_FILE);
  raw.resize(offsetof(FilterPrefs, flow_enabled));
  reload();
  std::string s = run("filter flow");
  EXPECT_TRUE(contains(s, "flow off")) << s;
  EXPECT_TRUE(contains(s, "req 3/60s")) << s;
}

TEST_F(FlowFilterTest, OutOfRangeStoredValuesAreClamped) {
  run("filter flow on");
  std::vector<uint8_t>& raw = fs.raw(FILTER_PREFS_FILE);
  FilterPrefs* p = reinterpret_cast<FilterPrefs*>(raw.data());
  p->flow_enabled = 7;
  p->flow_secs[FLOW_REQ] = 0;
  p->flow_secs[FLOW_CONV] = 60000;
  reload();
  std::string s = run("filter flow");
  EXPECT_TRUE(contains(s, "flow on")) << s;
  EXPECT_TRUE(contains(s, "req 3/1s")) << s;
  EXPECT_TRUE(contains(s, "conv 6/3600s")) << s;
}

// ---- trusted senders: the repeater's access list ------------------------------

namespace {

// ClientACL keeps its table private and its loader needs the filesystem and
// ed25519; a mirror of its layout lets the tests fill the table directly.
struct AclMirror {
  FILESYSTEM* fs;
  ClientInfo clients[MAX_CLIENTS];
  int num_clients;
};
static_assert(sizeof(AclMirror) == sizeof(ClientACL), "ClientACL layout changed: update AclMirror");

void addClient(ClientACL& acl, uint8_t first_byte, uint8_t perms, bool shared_login = false) {
  AclMirror* m = reinterpret_cast<AclMirror*>(&acl);
  ClientInfo& c = m->clients[m->num_clients++];
  memset(&c, 0, sizeof(c));
  for (int i = 0; i < PUB_KEY_SIZE; i++) c.id.pub_key[i] = (uint8_t)(first_byte + i);
  c.permissions = perms;
  c.shared_login = shared_login;
}

mesh::Packet anonFrom(uint8_t first_byte, uint8_t route, bool spoof_tail = false) {
  mesh::Packet p = make(route, PAYLOAD_TYPE_ANON_REQ);
  p.payload[0] = 0x64;
  for (int i = 0; i < PUB_KEY_SIZE; i++) p.payload[1 + i] = (uint8_t)(first_byte + i);
  if (spoof_tail) p.payload[PUB_KEY_SIZE] ^= 0x01;
  p.payload_len = 1 + PUB_KEY_SIZE + 18;
  return p;
}

}  // namespace

TEST_F(FlowFilterTest, AdminGetsFourTimesTheBurstOnDirectRoutes) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(12, burst(directReq(0x64, 0x82), 30)) << "req burst 3 x 4";
  EXPECT_EQ(3, burst(directReq(0x64, 0x13), 30)) << "strangers keep the normal burst";
}

TEST_F(FlowFilterTest, AdminFloodTrafficIsNoLongerUnlimited) {
  // Before: a flood packet matching the access list skipped every check,
  // the flow limiter included. Now it gets the wider burst, not a free pass.
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter rate 0 0 60");
  run("filter flow on");
  EXPECT_EQ(12, burst(floodReq(0x64, 0x82), 30));
}

TEST_F(FlowFilterTest, AdminFloodTrafficStillSkipsTheOtherChecks) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter hops 0 0");   // drops every flood request
  run("filter flow on");
  EXPECT_EQ(12, burst(floodReq(0x64, 0x82), 30)) << "only the flow limit applies to it";
  EXPECT_EQ(0, burst(floodReq(0x64, 0x13), 5)) << "everyone else meets the hop limit";
}

TEST_F(FlowFilterTest, GuestsAndSharedLoginsAreNotTrusted) {
  addClient(acl, 0x82, PERM_ACL_GUEST);
  addClient(acl, 0x90, PERM_ACL_READ_WRITE, true);
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(3, burst(directReq(0x64, 0x82), 30));
  EXPECT_EQ(3, burst(directReq(0x64, 0x90), 30));
}

TEST_F(FlowFilterTest, ReadOnlyAndReadWriteEntriesAreTrusted) {
  addClient(acl, 0x82, PERM_ACL_READ_ONLY);
  addClient(acl, 0x90, PERM_ACL_READ_WRITE);
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(12, burst(directReq(0x64, 0x82), 30));
  EXPECT_EQ(12, burst(directReq(0x64, 0x90), 30));
}

TEST_F(FlowFilterTest, LoginWithTheAdminKeyGetsTheWiderBurst) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter rate 7 0 60");
  run("filter flow on");
  EXPECT_EQ(16, burst(anonFrom(0x82, ROUTE_TYPE_FLOOD), 40)) << "anon burst 4 x 4";
}

TEST_F(FlowFilterTest, LoginThatOnlyCopiesTheFirstByteIsHeldToTheNormalLimit) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter rate 7 0 60");
  run("filter flow on");
  EXPECT_EQ(4, burst(anonFrom(0x82, ROUTE_TYPE_FLOOD, true), 40));
}

TEST_F(FlowFilterTest, AclMultiplierIsFourByDefault) {
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", run("filter flow acl"));
}

TEST_F(FlowFilterTest, AclMultiplierCanBeSetAndPersists) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  EXPECT_EQ("> Filter: OK", run("filter flow acl 2"));
  reload();
  EXPECT_EQ("> Filter: flow acl x2, trusted drops 0", run("filter flow acl"));
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(6, burst(directReq(0x64, 0x82), 30));
}

TEST_F(FlowFilterTest, AclMultiplierOneTreatsTheAccessListLikeEveryoneElse) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter flow acl 1");
  run("filter flow on");
  run("filter flow direct on");
  EXPECT_EQ(3, burst(directReq(0x64, 0x82), 30));
}

TEST_F(FlowFilterTest, AclMultiplierRejectsValuesOutOfRange) {
  EXPECT_EQ("> Filter: error <mult> range is 1-16", run("filter flow acl 0"));
  EXPECT_EQ("> Filter: error <mult> range is 1-16", run("filter flow acl 17"));
  EXPECT_EQ("> Filter: error <mult> range is 1-16", run("filter flow acl x"));
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", run("filter flow acl"));
}

TEST_F(FlowFilterTest, TrustedDropsAreCounted) {
  addClient(acl, 0x82, PERM_ACL_ADMIN);
  run("filter flow on");
  run("filter flow direct on");
  burst(directReq(0x64, 0x82), 15);   // 12 pass, 3 dropped
  burst(directReq(0x64, 0x13), 5);    // 3 pass, 2 dropped, not trusted
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 3", run("filter flow acl"));
}

TEST_F(FlowFilterTest, AnOlderPrefsFileLoadsTheAclDefault) {
  run("filter flow acl 9");
  std::vector<uint8_t>& raw = fs.raw(FILTER_PREFS_FILE);
  raw.resize(offsetof(FilterPrefs, flow_acl));
  reload();
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", run("filter flow acl"));
}

TEST_F(FlowFilterTest, OutOfRangeStoredAclMultiplierIsClamped) {
  run("filter flow acl 3");
  std::vector<uint8_t>& raw = fs.raw(FILTER_PREFS_FILE);
  reinterpret_cast<FilterPrefs*>(raw.data())->flow_acl = 0;
  reload();
  EXPECT_EQ("> Filter: flow acl x1, trusted drops 0", run("filter flow acl"));
  reinterpret_cast<FilterPrefs*>(fs.raw(FILTER_PREFS_FILE).data())->flow_acl = 99;
  reload();
  EXPECT_EQ("> Filter: flow acl x16, trusted drops 0", run("filter flow acl"));
}

TEST_F(FlowFilterTest, ResetRestoresTheAclDefault) {
  run("filter flow acl 7");
  run("filter reset");
  EXPECT_EQ("> Filter: flow acl x4, trusted drops 0", run("filter flow acl"));
}

TEST_F(FlowFilterTest, StatusAndStatsRepliesAreUnchanged) {
  // existing replies are a consumed interface: the multiplier has its own command
  std::string s = run("filter flow");
  EXPECT_FALSE(contains(s, "acl")) << s;
  EXPECT_EQ("> Flow off, direct off, 0/128 flows. Drops req 0, conv 0, group 0, anon 0 (direct 0, machine 0)",
            run("filter stats flow"));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
