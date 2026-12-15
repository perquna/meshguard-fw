#pragma once

#include "Mesh.h"

#include <helpers/AdvertDataHelpers.h>
#include <helpers/ClientACL.h>
#include <helpers/TxtDataHelpers.h>

#include "AdvertLimiter.h"
#include "ChannelKey.h"
#include "FilterStats.h"
#include "FlowLimiter.h"
#include "Limiter.h"
#include "MessageAge.h"
#include "MessageContent.h"
#include "PathBlock.h"
#include "PqPolicy.h"
#include "SenderRules.h"

#define FILTER_PREFS_FILE    "/filter_prefs"

// Size of the `reply` buffer every CLI command writes into, both over serial
// (main.cpp) and over the mesh (MyMesh.cpp).
#define FILTER_REPLY_SIZE    160

static const uint8_t PUBLIC_CHANNEL_SECRET[PUB_KEY_SIZE] = { 0x8B, 0x33, 0x87, 0xE9, 0xC5, 0xCD, 0xEA, 0x6A,
                                                             0xC9, 0xE5, 0xED, 0xBA, 0xA1, 0x15, 0xCD, 0x72,
                                                             0,    0,    0,    0,    0,    0,    0,    0,
                                                             0,    0,    0,    0,    0,    0,    0,    0 };
static const uint8_t PUBLIC_CHANNEL_HASH = 0x11;

struct FilterChannel {
  mesh::GroupChannel channel;
  char name[32];

  FilterChannel() {
    name[0] = '\0';
    memset(channel.hash, 0, sizeof(channel.hash));
    memset(channel.secret, 0, sizeof(channel.secret));
  }
};

struct FilterPrefs {
  uint8_t filter_enabled = false;
  PayloadPrefs payload_prefs[PAYLOAD_TYPE_COUNT] = {
    [PAYLOAD_TYPE_REQ] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_RESPONSE] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_TXT_MSG] = { .hops_max = 8, .rate_limit = 20, .rate_secs = 60 },
    [PAYLOAD_TYPE_ACK] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_ADVERT] = { .hops_max = 8, .rate_limit = 10, .rate_secs = 60 },
    [PAYLOAD_TYPE_GRP_TXT] = { .hops_max = 32, .rate_limit = 20, .rate_secs = 60 },
    [PAYLOAD_TYPE_GRP_DATA] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_ANON_REQ] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_PATH] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_TRACE] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_MULTIPART] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
    [PAYLOAD_TYPE_CONTROL] = { .hops_max = 8, .rate_limit = 5, .rate_secs = 60 },
  };
  FilterChannel filter_channels[FILTER_CHANNEL_COUNT];
  uint8_t minimal_hash_bytes = 1;
  uint8_t filter_malformed = false;
  // Appended at the end of the struct so older /filter_prefs files (which lack
  // these bytes) still load: a short read leaves them at 0 = soft cutoff off.
  uint16_t soft_limit[PAYLOAD_TYPE_COUNT] = {};
  // Likewise appended, in this order; load() defaults each one a shorter file
  // did not cover.
  uint16_t advert_hours = 0;                       // per-origin advert window, 0 = off
  uint8_t dryrun = false;                          // count drops but still forward
  PathPrefix path_block[FILTER_PATH_COUNT] = {};   // blocked path-ID prefixes
  SenderRule sender_rules[FILTER_RULE_COUNT] = {};  // group-text sender rules (ordered)
  TextRule text_rules[FILTER_RULE_COUNT] = {};      // group-text text rules (ordered)
  FilterChannel watch_channels[FILTER_WATCH_COUNT]; // channels decrypted for the rules, besides Public
  uint16_t age_mins = 0;                           // drop group text older than this, 0 = off
  // Per filter_channels slot: 1 = match on the channel hash byte alone, 0 = the
  // MAC must also check out under the channel's key. Files without this field
  // load as 0, so existing entries no longer drop the ~1 in 256 other channels
  // that share their hash byte.
  uint8_t channel_hash_only[FILTER_CHANNEL_COUNT] = {};
  // Per watch_channels slot: 0 = the key is derived from the #name, 16 or 32 =
  // a private channel whose PSK of that length is kept in channel.secret.
  uint8_t watch_keylen[FILTER_WATCH_COUNT] = {};
  AllowRule allow_rules[FILTER_ALLOW_COUNT] = {};   // senders the sender/text rules let through
  int8_t snr_min = FILTER_SNR_OFF;                  // quarter dB; flood packets heard below are not relayed
  // Per-flow limiter (FlowLimiter.h), appended in this order. load() puts the
  // defaults back for a file that ends before any of them.
  uint8_t flow_enabled = false;                     // per-flow buckets ahead of the per-type limiter
  uint8_t flow_direct = false;                      // also on direct-routed packets (polling)
  uint8_t flow_burst[FLOW_CLASS_COUNT] = { FLOW_DEFAULT_BURST[0], FLOW_DEFAULT_BURST[1],
                                           FLOW_DEFAULT_BURST[2], FLOW_DEFAULT_BURST[3] };
  uint16_t flow_secs[FLOW_CLASS_COUNT] = { FLOW_DEFAULT_SECS[0], FLOW_DEFAULT_SECS[1],
                                           FLOW_DEFAULT_SECS[2], FLOW_DEFAULT_SECS[3] };
  // Burst multiplier for the access list (saved, non-guest contacts), 1-16.
  uint8_t flow_acl = FLOW_TRUST_DEFAULT;
};

class Filter {
  ClientACL *_acl;
  mesh::RTCClock *_rtc;
  FilterPrefs _prefs;
  Limiter _limiters[PAYLOAD_TYPE_COUNT];
  AdvertLimiter _advert;
  FlowLimiter _flow;
  uint32_t _sender_last[FILTER_RULE_COUNT];   // throttle state per sender rule (millis, 0 = never)
  uint32_t _text_last[FILTER_RULE_COUNT];     // throttle state per text rule
  mesh::Radio *_radio;   // optional: airtime estimate for the saved-airtime stat
  Counters _cnt;
  uint32_t _rng_state;

  // PQ-mesh policies (FilterPq.cpp, PqPolicy.h): their own prefs file and
  // counters, all off by default.
  PqPrefs _pq;
  PqCounters _pqc;
  Pq::LoginSweep _sweep;
  Pq::DeadTargets _dead;
  Pq::AdvertClock _aclock;
  Pq::DiscoverGate _discover;
  uint32_t _key_last[PQ_KEY_COUNT];
  const char *_region = nullptr;   // the packet's region name, set per packet by MyMesh
  mesh::GroupChannel _pq_rule_ch[PQ_CHANNEL_RULES];
  uint8_t _pq_rule_ok[PQ_CHANNEL_RULES];
  mesh::GroupChannel _pq_only_ch[PQ_CHANNEL_ONLY];
  uint8_t _pq_only_ok[PQ_CHANNEL_ONLY];
  bool _pq_stale = false;   // a watch-list change: resolve the channel rules again
  bool _fresh_profile = PQ_PROFILE != 0;   // apply the recommended profile on a fresh install

  bool pqTrusted(const mesh::Packet *packet);
  bool pqEarly(const mesh::Packet *packet);
  bool pqFlood(const mesh::Packet *packet, uint8_t type);
  void pqRelayed(const mesh::Packet *packet, uint8_t type);
  bool resolveChannelKey(const char *name, mesh::GroupChannel *gc) const;
  void resolvePqChannels();
  void resetPq();
  void loadPq(FILESYSTEM *fs);
  bool savePq(FILESYSTEM *fs) const;
  bool handlePqCommand(FILESYSTEM *fs, const char **parts, int n, char *reply);
  void formatUnscopedHops(char *reply) const;
  void formatKeys(char *reply) const;
  void formatScopes(char *reply) const;
  void formatOnly(char *reply) const;

  // Every drop funnels through here so dry-run and the airtime estimate apply
  // to every reason alike. Returns the forwarding verdict.
  bool drop(const mesh::Packet *packet);

  // Consumes one slot of this payload type's rate budget; true when over it.
  bool overRateLimit(uint8_t type);

  // Checks the packet's own flow bucket (when `filter flow on`) and counts a
  // refusal; true when the packet is over its flow's rate.
  bool overFlowLimit(const mesh::Packet *packet);
  // Fills `keys` with the public keys of the saved, non-guest access-list
  // contacts (the senders the flow limiter trusts); returns how many.
  int trustedKeys(const uint8_t **keys, int max);

  // Push the per-flow settings from _prefs into the limiter. Like
  // initLimiters(), every path that replaces the prefs must end here.
  void initFlow() {
    for (uint8_t i = 0; i < FLOW_CLASS_COUNT; ++i) _flow.configure(i, _prefs.flow_burst[i], _prefs.flow_secs[i]);
    _flow.setTrust(_prefs.flow_acl);
  }

  void handleFlowCommand(FILESYSTEM *fs, const char **parts, int n, char *reply);

  // Rebuild the per-type rate limiters from _prefs. Every path that replaces
  // the prefs (defaults, reset, load) must end here, or the limiters keep
  // enforcing whatever they held before (all-zero = no limit at all).
  void initLimiters() {
    for (uint8_t i = 0; i < PAYLOAD_TYPE_COUNT; ++i) {
      _limiters[i].init(_prefs.payload_prefs[i].rate_limit, _prefs.payload_prefs[i].rate_secs, _prefs.soft_limit[i]);
    }
  }

  // xorshift32: cheap, dependency-free source of a random byte for the soft
  // cutoff. State is never allowed to reach 0 (that would freeze the sequence).
  uint8_t nextRandom() {
    uint32_t x = _rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    _rng_state = x ? x : 0xA5A5F00D;
    return (uint8_t)(_rng_state >> 24);
  }

public:
  enum ResponseType {
      HOPS,
      RATE
  };

  Filter(ClientACL &acl, mesh::RTCClock &rtc) : _acl(&acl), _rtc(&rtc), _radio(nullptr), _rng_state(0xA5A5F00D) {
    memset(_sender_last, 0, sizeof(_sender_last));
    memset(_text_last, 0, sizeof(_text_last));
    initLimiters();
    initFlow();
    resetPq();
  }
  void setRadio(mesh::Radio *radio) { _radio = radio; }
  void resetPrefs(void) {
    _prefs = FilterPrefs();
    _advert.setWindowHours(0);
    _advert.clear();
    _flow.clear();
    memset(_sender_last, 0, sizeof(_sender_last));
    memset(_text_last, 0, sizeof(_text_last));
    initLimiters();
    initFlow();
    resetPq();
  }
  void resetStats(void) {
    _cnt.reset();
    _pqc = PqCounters();
  }
  // The region the packet about to be checked arrived in ("*" for an
  // unscoped flood), or nullptr; MyMesh sets it just before allowPacketForward.
  void setPacketRegion(const char *name) { _region = name; }
  // False when the PQ discovery-reply limit holds this reply back.
  bool allowDiscoverReply();
  // The PQ-mesh recommended profile (FilterPq.cpp): applied by load() on a
  // fresh install when enabled, or by `filter profile apply`.
  void applyProfile();
  void setFreshProfile(bool on) { _fresh_profile = on; }
  bool allowPacketForward(const mesh::Packet *packet);
  bool hasPriority(const mesh::Packet *packet);
  static bool srcHash(const mesh::Packet *packet, uint8_t *out);
  static bool channelKeyMatch(const mesh::Packet *packet, const uint8_t *secret);
  void handleCommand(FILESYSTEM *fs, char *command, char *reply);
  void formatResponse(char *reply, ResponseType rtype);
  bool addChannel(const char *name, bool hash_only = false);
  bool removeChannel(const char *name);
  static bool getChannelHash(const char *name, mesh::GroupChannel *gc);
  static bool validChannelName(const char *name);
  void listChannelNames(char *out_buf, size_t out_size, bool with_counts = false);
  bool addPath(const char *hex, char *formatted);
  bool removePath(const char *hex, char *formatted);
  bool addSenderRule(const char *name, uint16_t secs, uint8_t prob);
  bool removeSenderRule(const char *name);
  bool addTextRule(const char *text, uint16_t secs, uint8_t prob);
  bool removeTextRule(const char *text);
  bool addWatch(const char *name, const uint8_t *key = nullptr, int key_len = 0);
  bool removeWatch(const char *name);
  void listWatchNames(char *out_buf, size_t out_size);
  bool resolveChannel(const char *name, uint8_t *hash) const;
  bool addAllow(const char *sender, const char *channel);
  bool removeAllow(const char *sender, const char *channel);
  void listAllow(char *out_buf, size_t out_size, bool with_counts);
  bool hasContentRules(void) const;
  int decryptWatched(const mesh::Packet *packet, uint8_t channel_hash, uint8_t *data) const;
  bool validMessageContent(const uint8_t *data, uint8_t len, uint8_t *reason);
  static bool isValidUTF8(const uint8_t *data, uint8_t len);
  bool load(FILESYSTEM *fs);
  bool save(FILESYSTEM *fs) const;
};