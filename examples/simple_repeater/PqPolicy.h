#pragma once

// PQ-mesh repeater policies, added on top of the DMC packet filter.
//
// Header-only and free of firmware dependencies (only Packet.h), so every
// decision here runs in the `native` unit tests. Filter.cpp wires them in and
// keeps the parts that need firmware (the RTC, the ACL, the channel MAC check).
//
// Every policy is off by default: a repeater flashed with this firmware
// behaves like before until a policy is switched on.

#include <Packet.h>
#include <helpers/RoutingPolicy.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "FilterStats.h"

#define PQ_PREFS_FILE          "/pq_prefs"

// Release builds set PQ_PROFILE=1 so a fresh install starts with the
// recommended profile; other builds (and the unit tests) start stock.
#ifndef PQ_PROFILE
  #define PQ_PROFILE 0
#endif

#define PQ_HOPS_SAME           0xFF   // unscoped hop limit: same as `filter hops`
#define PQ_KEY_COUNT           16     // full-key rules
#define PQ_KEY_PREFIX          8      // bytes of a key a rule stores and compares
#define PQ_KEY_MIN_PREFIX      4
#define PQ_CHANNEL_RULES       8      // per-channel scope rules
#define PQ_CHANNEL_ONLY        8      // channels the allowlist keeps
#define PQ_CHANNEL_NAME        24
#define PQ_SCOPE_LIST          32

#if defined(STM32_PLATFORM)
  #define PQ_SWEEP_SLOTS       8
  #define PQ_SWEEP_TARGETS     8
  #define PQ_DEAD_SLOTS        16
  #define PQ_CLOCK_SLOTS       16
#else
  #define PQ_SWEEP_SLOTS       32
  #define PQ_SWEEP_TARGETS     16
  #define PQ_DEAD_SLOTS        64
  #define PQ_CLOCK_SLOTS       64
#endif

#define PQ_SWEEP_MAX_TARGETS   PQ_SWEEP_TARGETS
#define PQ_MAX_MINUTES         1440
#define PQ_DEAD_FORGET_MS      (24UL * 3600UL * 1000UL)   // a quiet flow starts over
#define PQ_CLOCK_FORGET_MS     (72UL * 3600UL * 1000UL)
#define PQ_CLOCK_VALID         1735689600UL               // 2025-01-01: older is an unset clock

// One full-key rule: a key prefix, and 0 = block or N = one packet per N s.
struct PqKeyRule {
  uint8_t prefix[PQ_KEY_PREFIX];
  uint8_t len;        // bytes of prefix in use, 0 = empty slot
  uint16_t secs;
};

// One per-channel scope rule. `scopes` is a comma list of region names; "*"
// stands for unscoped floods, "none" for no scope at all (channel blocked).
struct PqChannelRule {
  char name[PQ_CHANNEL_NAME];   // Public, #name or a watch-list label
  char scopes[PQ_SCOPE_LIST];
};

// Persisted on its own in PQ_PREFS_FILE as a raw blob, like FilterPrefs:
// fields are never reordered, resized or removed, new ones go at the end.
struct PqPrefs {
  uint8_t hops_unscoped[PAYLOAD_TYPE_COUNT] = { PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME,
                                                PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME,
                                                PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME, PQ_HOPS_SAME };
  uint8_t multipart = false;            // apply hop limits to the wrapped type too
  PqKeyRule keys[PQ_KEY_COUNT] = {};
  uint8_t sweep_targets = 0;            // logins: distinct targets per key per window, 0 = off
  uint16_t sweep_mins = 60;
  uint8_t dead_after = 0;               // requests without a reply before a flow counts as dead, 0 = off
  uint16_t dead_mins = 60;              // a dead flow passes one request per this many minutes
  uint8_t discover_max = 0;             // discovery replies per window, 0 = off (upstream limit only)
  uint16_t discover_secs = 60;
  PqChannelRule channel_rules[PQ_CHANNEL_RULES] = {};
  uint8_t channel_only_on = false;      // incident mode: only the listed channels
  char channel_only[PQ_CHANNEL_ONLY][PQ_CHANNEL_NAME] = {};
  uint8_t advert_time = false;          // drop replayed and future-dated adverts
  uint16_t advert_skew_mins = 60;
};

// Counters, kept apart from FilterStat::Counters; reset with the others.
struct PqCounters {
  uint32_t unscoped[PAYLOAD_TYPE_COUNT] = {};
  uint32_t multipart = 0;
  uint32_t key[PQ_KEY_COUNT] = {};
  uint32_t sweep = 0;
  uint32_t dead = 0;
  uint32_t discover = 0;
  uint32_t channel_scope = 0;
  uint32_t channel_only = 0;
  uint32_t advert_replay = 0;
  uint32_t advert_future = 0;
};

namespace Pq {

  inline void bump(uint32_t& c) { if (c != UINT32_MAX) c++; }

  // Unscoped as MeshCore counts it: a plain FLOOD, or a TRANSPORT_FLOOD with
  // transport code 0, which regions treat the same way.
  inline bool pqUnscopedFlood(const mesh::Packet* p) { return mesh::isUnscopedFlood(p); }

  // ---- unscoped hop limits --------------------------------------------------

  // True when an unscoped flood of `type` has made at least the hops allowed.
  inline bool overUnscopedHops(const PqPrefs& prefs, const mesh::Packet* p, uint8_t type) {
    if (!pqUnscopedFlood(p) || type >= PAYLOAD_TYPE_COUNT) return false;
    uint8_t max = prefs.hops_unscoped[type];
    return max != PQ_HOPS_SAME && p->getPathHashCount() >= max;
  }

  // The payload type a MULTIPART packet wraps, or 0xFF when it has none.
  inline uint8_t multipartInner(const mesh::Packet* p) {
    if (p->getPayloadType() != PAYLOAD_TYPE_MULTIPART || p->payload_len < 1) return 0xFF;
    uint8_t inner = p->payload[0] & 0x0F;
    return inner < PAYLOAD_TYPE_COUNT ? inner : 0xFF;
  }

  // ---- full keys -------------------------------------------------------------

  // The full public key a packet carries in the clear: the origin of an advert,
  // the claimed sender of a login. Other types carry one byte at most.
  inline const uint8_t* fullKey(const mesh::Packet* p) {
    uint8_t t = p->getPayloadType();
    if (t == PAYLOAD_TYPE_ADVERT && p->payload_len >= PUB_KEY_SIZE) return &p->payload[0];
    if (t == PAYLOAD_TYPE_ANON_REQ && p->payload_len >= 1 + PUB_KEY_SIZE) return &p->payload[1];
    return nullptr;
  }

  // 8-64 hex digits, an even count; keeps the first PQ_KEY_PREFIX bytes.
  inline bool parseKeyPrefix(const char* s, uint8_t* out, uint8_t* len) {
    if (s == nullptr) return false;
    size_t n = strlen(s);
    if (n < 2 * PQ_KEY_MIN_PREFIX || n > 2 * PUB_KEY_SIZE || (n & 1)) return false;
    uint8_t buf[PUB_KEY_SIZE];
    for (size_t i = 0; i < n / 2; i++) {
      int hi = -1, lo = -1;
      char a = s[2 * i], b = s[2 * i + 1];
      hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
      lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
      if (hi < 0 || lo < 0) return false;
      buf[i] = (uint8_t)((hi << 4) | lo);
    }
    uint8_t l = (uint8_t)(n / 2);
    if (l > PQ_KEY_PREFIX) l = PQ_KEY_PREFIX;
    memcpy(out, buf, l);
    *len = l;
    return true;
  }

  inline int findKeyRule(const PqKeyRule* rules, const uint8_t* prefix, uint8_t len) {
    for (int i = 0; i < PQ_KEY_COUNT; i++) {
      if (rules[i].len == len && memcmp(rules[i].prefix, prefix, len) == 0) return i;
    }
    return -1;
  }

  // Adds or updates a rule; -1 when the table is full.
  inline int addKeyRule(PqKeyRule* rules, const uint8_t* prefix, uint8_t len, uint16_t secs) {
    int i = findKeyRule(rules, prefix, len);
    if (i < 0) {
      for (int j = 0; j < PQ_KEY_COUNT; j++) {
        if (rules[j].len == 0) { i = j; break; }
      }
    }
    if (i < 0) return -1;
    memset(&rules[i], 0, sizeof(rules[i]));
    memcpy(rules[i].prefix, prefix, len);
    rules[i].len = len;
    rules[i].secs = secs;
    return i;
  }

  inline bool removeKeyRule(PqKeyRule* rules, const uint8_t* prefix, uint8_t len) {
    int i = findKeyRule(rules, prefix, len);
    if (i < 0) return false;
    memset(&rules[i], 0, sizeof(rules[i]));
    return true;
  }

  // The rule a packet's full key matches, or -1.
  inline int matchKeyRule(const PqKeyRule* rules, const mesh::Packet* p) {
    const uint8_t* key = fullKey(p);
    if (key == nullptr) return -1;
    for (int i = 0; i < PQ_KEY_COUNT; i++) {
      if (rules[i].len > 0 && memcmp(rules[i].prefix, key, rules[i].len) == 0) return i;
    }
    return -1;
  }

  // Block (secs 0), or one packet per `secs`. `last` is per-rule RAM state,
  // 0 = nothing passed yet.
  inline bool keyAllows(const PqKeyRule& r, uint32_t* last, uint32_t now) {
    if (r.secs == 0) return false;
    if (*last != 0 && (uint32_t)(now - *last) < (uint32_t)r.secs * 1000UL) return false;
    *last = now ? now : 1;
    return true;
  }

  inline void formatKeyRule(char* out, size_t cap, const PqKeyRule& r) {
    char hex[2 * PQ_KEY_PREFIX + 1];
    for (int i = 0; i < r.len; i++) snprintf(&hex[2 * i], 3, "%02X", r.prefix[i]);
    hex[2 * r.len] = '\0';
    if (r.secs == 0) snprintf(out, cap, "%s block", hex);
    else snprintf(out, cap, "%s 1/%us", hex, (unsigned)r.secs);
  }

  // ---- cross-target login budget ---------------------------------------------

  // Remembers, per claimed login key, which nodes it logged in to and when. A
  // key may log in to `limit` distinct nodes per window; logins to a node it
  // already used in the window always count as known.
  class LoginSweep {
    struct Slot {
      uint8_t key[6];
      uint8_t used;
      uint32_t last;
      uint8_t dst[PQ_SWEEP_TARGETS];
      uint32_t at[PQ_SWEEP_TARGETS];
    };
    Slot _s[PQ_SWEEP_SLOTS];

  public:
    LoginSweep() { clear(); }
    void clear() { memset(_s, 0, sizeof(_s)); }

    int count() const {
      int n = 0;
      for (int i = 0; i < PQ_SWEEP_SLOTS; i++) n += _s[i].used ? 1 : 0;
      return n;
    }

    // True = this login goes to one target too many in the window.
    bool over(const mesh::Packet* p, uint8_t limit, uint16_t mins, uint32_t now) {
      if (limit == 0 || p->getPayloadType() != PAYLOAD_TYPE_ANON_REQ || p->payload_len < 7) return false;
      const uint8_t* key = &p->payload[1];
      uint8_t dst = p->payload[0];
      uint32_t window = (uint32_t)mins * 60000UL;

      Slot* s = nullptr;
      int pick = -1;   // a free slot, else the one quiet the longest
      for (int i = 0; i < PQ_SWEEP_SLOTS; i++) {
        if (_s[i].used && memcmp(_s[i].key, key, 6) == 0) { s = &_s[i]; break; }
        if (!_s[i].used) { if (pick < 0 || _s[pick].used) pick = i; continue; }
        if (pick < 0 || (_s[pick].used && (uint32_t)(now - _s[i].last) > (uint32_t)(now - _s[pick].last))) pick = i;
      }
      if (s == nullptr) {
        s = &_s[pick];
        memset(s, 0, sizeof(*s));
        memcpy(s->key, key, 6);
        s->used = 1;
      }
      s->last = now;

      int distinct = 0, free_i = -1, same = -1, stale = -1;
      for (int i = 0; i < PQ_SWEEP_TARGETS; i++) {
        bool live = s->at[i] != 0 && (uint32_t)(now - s->at[i]) < window;
        if (!live) {
          if (free_i < 0) free_i = i;
          continue;
        }
        distinct++;
        if (s->dst[i] == dst) same = i;
        if (stale < 0 || (uint32_t)(now - s->at[i]) > (uint32_t)(now - s->at[stale])) stale = i;
      }
      if (same >= 0) {
        s->at[same] = now ? now : 1;
        return false;
      }
      if (distinct >= limit) return true;
      int put = free_i >= 0 ? free_i : stale;
      s->dst[put] = dst;
      s->at[put] = now ? now : 1;
      return false;
    }
  };

  // ---- dead-target suppression -------------------------------------------------

  // Counts requests that see no reply. A request or login flow A->B whose last
  // `after` requests saw nothing come back from B to A is held to one request
  // per `mins`; any reply heard from B to A clears it at once.
  class DeadTargets {
    struct Slot {
      uint8_t src, dst, used, unanswered;
      uint32_t last_req;     // last request seen, for forgetting quiet flows
      uint32_t last_pass;    // last request let through while dead
    };
    Slot _s[PQ_DEAD_SLOTS];

    static bool requestIds(const mesh::Packet* p, uint8_t* src, uint8_t* dst) {
      uint8_t t = p->getPayloadType();
      if (t == PAYLOAD_TYPE_REQ && p->payload_len >= 2) { *dst = p->payload[0]; *src = p->payload[1]; return true; }
      if (t == PAYLOAD_TYPE_ANON_REQ && p->payload_len >= 2) { *dst = p->payload[0]; *src = p->payload[1]; return true; }
      return false;
    }

    Slot* find(uint8_t src, uint8_t dst) {
      for (int i = 0; i < PQ_DEAD_SLOTS; i++) {
        if (_s[i].used && _s[i].src == src && _s[i].dst == dst) return &_s[i];
      }
      return nullptr;
    }

  public:
    DeadTargets() { clear(); }
    void clear() { memset(_s, 0, sizeof(_s)); }

    int dead(uint8_t after) const {
      int n = 0;
      for (int i = 0; i < PQ_DEAD_SLOTS; i++) n += (_s[i].used && after > 0 && _s[i].unanswered >= after) ? 1 : 0;
      return n;
    }

    // A reply travelling B->A (RESPONSE, PATH or TXT_MSG: dst byte, src byte)
    // clears the flow A->B.
    void observe(const mesh::Packet* p) {
      uint8_t t = p->getPayloadType();
      if ((t != PAYLOAD_TYPE_RESPONSE && t != PAYLOAD_TYPE_PATH && t != PAYLOAD_TYPE_TXT_MSG) || p->payload_len < 2) return;
      Slot* s = find(p->payload[0], p->payload[1]);   // reply dst = requester, src = target
      if (s) s->unanswered = 0;
    }

    // True = drop this request: its flow is dead and already had its one
    // request this window.
    bool over(const mesh::Packet* p, uint8_t after, uint16_t mins, uint32_t now) {
      uint8_t src, dst;
      if (after == 0 || !requestIds(p, &src, &dst)) return false;
      Slot* s = find(src, dst);
      if (s && (uint32_t)(now - s->last_req) > PQ_DEAD_FORGET_MS) {
        s->unanswered = 0;
        s->last_pass = 0;
      }
      if (s == nullptr) {
        int pick = -1;
        for (int i = 0; i < PQ_DEAD_SLOTS; i++) {
          if (!_s[i].used) { pick = i; break; }
          if (pick < 0 || (uint32_t)(now - _s[i].last_req) > (uint32_t)(now - _s[pick].last_req)) pick = i;
        }
        s = &_s[pick];
        memset(s, 0, sizeof(*s));
        s->src = src;
        s->dst = dst;
        s->used = 1;
      }
      s->last_req = now;
      if (s->unanswered >= after) {
        uint32_t window = (uint32_t)mins * 60000UL;
        if (s->last_pass != 0 && (uint32_t)(now - s->last_pass) < window) return true;
        s->last_pass = now ? now : 1;
      }
      if (s->unanswered < 255) s->unanswered++;
      return false;
    }
  };

  // ---- discovery replies --------------------------------------------------------

  // At most `max` discovery replies per `secs`, on top of the upstream limit.
  class DiscoverGate {
    uint32_t _start = 0;
    uint8_t _used = 0;
  public:
    bool allow(uint8_t max, uint16_t secs, uint32_t now) {
      if (max == 0) return true;
      if (_start == 0 || (uint32_t)(now - _start) >= (uint32_t)secs * 1000UL) {
        _start = now ? now : 1;
        _used = 0;
      }
      if (_used >= max) return false;
      _used++;
      return true;
    }
  };

  // ---- advert clock (replays and future dates) ----------------------------------

  // Per origin, the newest advert timestamp relayed. An advert whose timestamp
  // is not newer is a replay; one dated more than `skew` past our clock is
  // future-dated. Origins with an unset clock (before 2025) are never judged
  // as replays, and our own unset clock disables the future check.
  class AdvertClock {
    struct Slot {
      uint8_t key[6];
      uint8_t used;
      uint32_t ts;
      uint32_t seen;
    };
    Slot _s[PQ_CLOCK_SLOTS];

    Slot* find(const uint8_t* key) {
      for (int i = 0; i < PQ_CLOCK_SLOTS; i++) {
        if (_s[i].used && memcmp(_s[i].key, key, 6) == 0) return &_s[i];
      }
      return nullptr;
    }

  public:
    enum { OK = 0, REPLAY = 1, FUTURE = 2 };

    AdvertClock() { clear(); }
    void clear() { memset(_s, 0, sizeof(_s)); }

    static bool timestamp(const mesh::Packet* p, uint32_t* ts) {
      if (p->getPayloadType() != PAYLOAD_TYPE_ADVERT || p->payload_len < PUB_KEY_SIZE + 4) return false;
      memcpy(ts, &p->payload[PUB_KEY_SIZE], 4);
      return true;
    }

    int judge(const mesh::Packet* p, uint32_t rtc_now, uint16_t skew_mins, uint32_t now) {
      uint32_t ts;
      if (!timestamp(p, &ts)) return OK;
      if (rtc_now >= PQ_CLOCK_VALID && ts > rtc_now + (uint32_t)skew_mins * 60UL) return FUTURE;
      Slot* s = find(&p->payload[0]);
      if (s && (uint32_t)(now - s->seen) > PQ_CLOCK_FORGET_MS) {
        s->used = 0;
        s = nullptr;
      }
      if (s && ts >= PQ_CLOCK_VALID && s->ts >= PQ_CLOCK_VALID && ts <= s->ts) return REPLAY;
      return OK;
    }

    // Records an advert that is really relayed.
    void record(const mesh::Packet* p, uint32_t now) {
      uint32_t ts;
      if (!timestamp(p, &ts)) return;
      Slot* s = find(&p->payload[0]);
      if (s == nullptr) {
        int pick = -1;
        for (int i = 0; i < PQ_CLOCK_SLOTS; i++) {
          if (!_s[i].used) { pick = i; break; }
          if (pick < 0 || (uint32_t)(now - _s[i].seen) > (uint32_t)(now - _s[pick].seen)) pick = i;
        }
        s = &_s[pick];
        memcpy(s->key, &p->payload[0], 6);
        s->used = 1;
        s->ts = 0;
      }
      if (ts > s->ts || ts < PQ_CLOCK_VALID) s->ts = ts;
      s->seen = now;
    }

    int count() const {
      int n = 0;
      for (int i = 0; i < PQ_CLOCK_SLOTS; i++) n += _s[i].used ? 1 : 0;
      return n;
    }
  };

  // ---- channel scope lists -------------------------------------------------------

  // `list`: comma list of region names; "*" = unscoped; "none" = nothing.
  // `region`: the packet's region name ("*" for an unscoped flood).
  inline bool scopeAllowed(const char* list, const char* region) {
    if (list == nullptr || list[0] == '\0') return true;   // no rule
    if (strcmp(list, "none") == 0 || region == nullptr) return false;
    size_t rl = strlen(region);
    const char* p = list;
    while (*p) {
      const char* e = strchr(p, ',');
      size_t l = e ? (size_t)(e - p) : strlen(p);
      if (l == rl && strncmp(p, region, l) == 0) return true;
      if (!e) break;
      p = e + 1;
    }
    return false;
  }

  // A scope list as typed: region names of letters, digits, '-', '_' and '.',
  // or "*", comma-separated without spaces; or "none".
  inline bool validScopeList(const char* s) {
    if (s == nullptr || s[0] == '\0' || strlen(s) >= PQ_SCOPE_LIST) return false;
    if (strcmp(s, "none") == 0) return true;
    bool empty_item = true;
    for (const char* p = s; ; p++) {
      char c = *p;
      if (c == ',' || c == '\0') {
        if (empty_item) return false;
        if (c == '\0') return true;
        empty_item = true;
        continue;
      }
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                c == '-' || c == '_' || c == '.' || c == '*';
      if (!ok) return false;
      empty_item = false;
    }
  }

  inline int findChannelRule(const PqChannelRule* rules, const char* name) {
    for (int i = 0; i < PQ_CHANNEL_RULES; i++) {
      if (rules[i].name[0] != '\0' && strcmp(rules[i].name, name) == 0) return i;
    }
    return -1;
  }

  // Splits a comma list of channel names into the allowlist; false when a name
  // is too long or there are too many.
  inline bool parseOnlyList(const char* s, char (*out)[PQ_CHANNEL_NAME]) {
    char tmp[PQ_CHANNEL_ONLY][PQ_CHANNEL_NAME];
    memset(tmp, 0, sizeof(tmp));
    int n = 0;
    const char* p = s;
    while (p && *p) {
      const char* e = strchr(p, ',');
      size_t l = e ? (size_t)(e - p) : strlen(p);
      if (l == 0 || l >= PQ_CHANNEL_NAME || n >= PQ_CHANNEL_ONLY) return false;
      memcpy(tmp[n++], p, l);
      p = e ? e + 1 : nullptr;
    }
    if (n == 0) return false;
    memcpy(out, tmp, sizeof(tmp));
    return true;
  }

  // Clamps values read from an older or edited prefs file.
  inline void sanitize(PqPrefs& p) {
    for (int i = 0; i < PAYLOAD_TYPE_COUNT; i++) {
      if (p.hops_unscoped[i] != PQ_HOPS_SAME && p.hops_unscoped[i] > 64) p.hops_unscoped[i] = PQ_HOPS_SAME;
    }
    p.multipart = p.multipart ? 1 : 0;
    for (int i = 0; i < PQ_KEY_COUNT; i++) {
      if (p.keys[i].len > PQ_KEY_PREFIX || (p.keys[i].len > 0 && p.keys[i].len < PQ_KEY_MIN_PREFIX)) {
        memset(&p.keys[i], 0, sizeof(p.keys[i]));
      }
    }
    if (p.sweep_targets > PQ_SWEEP_MAX_TARGETS) p.sweep_targets = PQ_SWEEP_MAX_TARGETS;
    if (p.sweep_mins < 1 || p.sweep_mins > PQ_MAX_MINUTES) p.sweep_mins = 60;
    if (p.dead_mins < 1 || p.dead_mins > PQ_MAX_MINUTES) p.dead_mins = 60;
    if (p.discover_max > 60) p.discover_max = 60;
    if (p.discover_secs < 1 || p.discover_secs > 3600) p.discover_secs = 60;
    for (int i = 0; i < PQ_CHANNEL_RULES; i++) {
      p.channel_rules[i].name[PQ_CHANNEL_NAME - 1] = '\0';
      p.channel_rules[i].scopes[PQ_SCOPE_LIST - 1] = '\0';
    }
    p.channel_only_on = p.channel_only_on ? 1 : 0;
    for (int i = 0; i < PQ_CHANNEL_ONLY; i++) p.channel_only[i][PQ_CHANNEL_NAME - 1] = '\0';
    p.advert_time = p.advert_time ? 1 : 0;
    if (p.advert_skew_mins < 1 || p.advert_skew_mins > PQ_MAX_MINUTES) p.advert_skew_mins = 60;
  }
}
