#pragma once

#include <stdint.h>
#include <string.h>

// Only Packet.h (through FilterStats.h, for the bounded reply appender): this
// header stays compilable on the `native` env so its logic is unit-tested.
#include "FilterStats.h"

// Per-flow rate limiting for the repeater packet filter.
//
// The per-type limiters share one budget between every sender of a payload
// type, so a single flooder uses up the budget and everyone else's packets of
// that type are dropped with it. This limiter gives each flow its own token
// bucket, checked ahead of the per-type one, so a flooder is held back on its
// own and the shared budget stays available to the rest of the mesh.
//
// A flow is the closest thing to a sender a repeater can see in the clear:
//   REQ                 destination hash + source hash
//   RESPONSE/TXT/PATH   destination hash + source hash
//   GRP_TXT/GRP_DATA    channel hash + first relay hash in the flood path
//                       (or "0 hops" when heard straight from the sender)
//   ANON_REQ            destination hash + first 6 bytes of the sender key
// ACK, TRACE, ADVERT and the rest carry no usable identity and are not tracked
// (adverts have their own per-origin window).
//
// Unlike the per-type limiters this one also runs on direct-routed packets
// when enabled: steady polling of a repeater over a learned route never floods.
//
// Packets to or from a contact on the repeater's access list (a trusted
// sender, see isTrusted()) get the class burst times a multiplier, so an
// admin session relayed through this repeater has room; the refill rate is
// the same as everyone else's, so a sender spoofing an admin is still capped.
//
// A flow whose packets arrive like clockwork (at least FLOW_MACHINE_SAMPLES
// intervals, jitter under 15 % of the mean) is a machine: its refill period is
// doubled. People do not type on a timer.

// 28 bytes per flow: 3.5 KB at 128. STM32 repeaters (64 KB RAM) get 32.
#ifndef FLOW_TABLE_SIZE
  #if defined(STM32_PLATFORM)
    #define FLOW_TABLE_SIZE     32
  #else
    #define FLOW_TABLE_SIZE     128
  #endif
#endif
#define FLOW_KEY_LEN          8
#define FLOW_MACHINE_SAMPLES  6
#define FLOW_MAX_BURST        255
#define FLOW_MAX_SECS         3600
#define FLOW_TRUST_DEFAULT    4
#define FLOW_TRUST_MAX        16
// Burst tolerance ceiling, ms (~12 days): keeps the bucket arithmetic inside
// the signed 32-bit range however large burst x multiplier x period gets.
#define FLOW_MAX_TOLERANCE    0x3FFFFFFFu

enum FlowClass : uint8_t {
  FLOW_REQ = 0,
  FLOW_CONV = 1,
  FLOW_GROUP = 2,
  FLOW_ANON = 3,
  FLOW_CLASS_COUNT = 4
};

static_assert(FLOW_CLASS_COUNT == FILTER_FLOW_CLASS_COUNT, "Counters keep one drop total per flow class");

static const uint8_t FLOW_DEFAULT_BURST[FLOW_CLASS_COUNT] = { 3, 6, 10, 4 };
static const uint16_t FLOW_DEFAULT_SECS[FLOW_CLASS_COUNT] = { 60, 20, 12, 150 };
static const char* const FLOW_CLASS_NAMES[FLOW_CLASS_COUNT] = { "req", "conv", "group", "anon" };

// GRP key byte 2: how the first relay is known
#define FLOW_HINT_ZERO_HOP  0x00   // heard from the sender itself
#define FLOW_HINT_NONE      0xFF   // direct-routed group packet: the path is not the origin

struct FlowEntry {
  uint8_t key[FLOW_KEY_LEN];   // key[0] = FlowClass
  uint32_t tat;                // GCRA theoretical arrival time, millis
  uint32_t last;               // last packet seen, millis
  uint32_t iv;                 // EWMA of the interval, ms
  uint32_t dev;                // EWMA of |interval - iv|, ms
  uint16_t drops;              // saturating
  uint8_t samples;             // intervals seen, saturating
  uint8_t used;
};

struct FlowResult {
  bool tracked;   // the packet belongs to a flow of an enabled class
  bool allowed;
  uint8_t cls;
  bool machine;
  bool trusted;   // checked with the access-list multiplier
};

class FlowLimiter {
  FlowEntry _e[FLOW_TABLE_SIZE];
  uint8_t _burst[FLOW_CLASS_COUNT];
  uint16_t _secs[FLOW_CLASS_COUNT];
  uint8_t _trust;
  int _count;

  static bool isMachine(const FlowEntry& e) {
    return e.samples >= FLOW_MACHINE_SAMPLES && e.iv > 0 && (uint64_t)e.dev * 20 < (uint64_t)e.iv * 3;
  }

  void reset(FlowEntry& e, const uint8_t* key, uint32_t now) {
    memcpy(e.key, key, FLOW_KEY_LEN);
    e.tat = now;
    e.last = now;
    e.iv = 0;
    e.dev = 0;
    e.drops = 0;
    e.samples = 0;
    e.used = 1;
  }

  // Eviction weight: how long since the flow was seen, with known offenders
  // aged four times slower so new pairs cannot flush a flooder's state.
  static uint32_t evictionAge(const FlowEntry& e, uint32_t now) {
    uint32_t age = now - e.last;
    return (e.drops > 0 || isMachine(e)) ? age / 4 : age;
  }

  FlowEntry& find(const uint8_t* key, uint32_t now) {
    int free_slot = -1, victim = -1;
    uint32_t victim_age = 0;
    for (int i = 0; i < FLOW_TABLE_SIZE; i++) {
      FlowEntry& e = _e[i];
      if (!e.used) {
        if (free_slot < 0) free_slot = i;
        continue;
      }
      if (memcmp(e.key, key, FLOW_KEY_LEN) == 0) return e;
      uint32_t age = evictionAge(e, now);
      if (victim < 0 || age > victim_age) {
        victim = i;
        victim_age = age;
      }
    }
    int slot = free_slot >= 0 ? free_slot : victim;
    if (free_slot >= 0) _count++;
    reset(_e[slot], key, now);
    return _e[slot];
  }

  static void updateTiming(FlowEntry& e, uint32_t now) {
    uint32_t x = now - e.last;
    if (e.samples == 0) {
      e.iv = x;
      e.dev = x / 2;   // start uncertain, so a handful of samples cannot flag
    } else {
      int64_t diff = (int64_t)x - (int64_t)e.iv;
      e.iv = (uint32_t)((int64_t)e.iv + diff / 4);
      uint32_t adiff = (uint32_t)(diff < 0 ? -diff : diff);
      e.dev = (uint32_t)((int64_t)e.dev + ((int64_t)adiff - (int64_t)e.dev) / 4);
    }
    if (e.samples < 0xFF) e.samples++;
  }

public:
  FlowLimiter() { clear(); defaults(); }

  void defaults() {
    for (int i = 0; i < FLOW_CLASS_COUNT; i++) {
      _burst[i] = FLOW_DEFAULT_BURST[i];
      _secs[i] = FLOW_DEFAULT_SECS[i];
    }
    _trust = FLOW_TRUST_DEFAULT;
  }

  // Burst multiplier for trusted senders, 1 (no special treatment) to 16.
  void setTrust(uint8_t mult) {
    if (mult < 1) mult = 1;
    if (mult > FLOW_TRUST_MAX) mult = FLOW_TRUST_MAX;
    _trust = mult;
  }
  uint8_t trust() const { return _trust; }

  // Whether a packet comes from or goes to one of `keys` (full public keys of
  // the access list). A login (ANON_REQ) carries the sender's whole key, so it
  // must match it whole; requests and conversation carry one byte of each
  // end, as the filter's existing access-list exemption matches them. Group
  // traffic has no sender in the clear and is never trusted.
  static bool isTrusted(const mesh::Packet* p, const uint8_t* const* keys, int n) {
    switch (p->getPayloadType()) {
      case PAYLOAD_TYPE_ANON_REQ:
        if (p->payload_len < 1 + PUB_KEY_SIZE) return false;
        for (int i = 0; i < n; i++) {
          if (memcmp(&p->payload[1], keys[i], PUB_KEY_SIZE) == 0) return true;
        }
        return false;

      case PAYLOAD_TYPE_REQ:
      case PAYLOAD_TYPE_RESPONSE:
      case PAYLOAD_TYPE_TXT_MSG:
      case PAYLOAD_TYPE_PATH:
        if (p->payload_len < 2) return false;
        for (int i = 0; i < n; i++) {
          if (keys[i][0] == p->payload[0] || keys[i][0] == p->payload[1]) return true;
        }
        return false;

      default:
        return false;
    }
  }

  void configure(uint8_t cls, uint8_t burst, uint16_t secs) {
    if (cls >= FLOW_CLASS_COUNT) return;
    if (secs == 0) secs = 1;
    if (secs > FLOW_MAX_SECS) secs = FLOW_MAX_SECS;
    _burst[cls] = burst;
    _secs[cls] = secs;
  }

  uint8_t burst(uint8_t cls) const { return cls < FLOW_CLASS_COUNT ? _burst[cls] : 0; }
  uint16_t secs(uint8_t cls) const { return cls < FLOW_CLASS_COUNT ? _secs[cls] : 0; }
  int count() const { return _count; }
  int capacity() const { return FLOW_TABLE_SIZE; }

  void clear() {
    memset(_e, 0, sizeof(_e));
    _count = 0;
  }

  // Derives the flow of a packet; false when the packet has no usable identity.
  static bool classify(const mesh::Packet* p, uint8_t* cls, uint8_t* key) {
    memset(key, 0, FLOW_KEY_LEN);
    switch (p->getPayloadType()) {
      case PAYLOAD_TYPE_REQ:
      case PAYLOAD_TYPE_RESPONSE:
      case PAYLOAD_TYPE_TXT_MSG:
      case PAYLOAD_TYPE_PATH:
        if (p->payload_len < 2) return false;
        *cls = p->getPayloadType() == PAYLOAD_TYPE_REQ ? FLOW_REQ : FLOW_CONV;
        key[1] = p->payload[0];   // destination
        key[2] = p->payload[1];   // source
        break;

      case PAYLOAD_TYPE_GRP_TXT:
      case PAYLOAD_TYPE_GRP_DATA: {
        if (p->payload_len < 1) return false;
        *cls = FLOW_GROUP;
        key[1] = p->payload[0];   // channel hash
        if (p->isRouteDirect()) {
          key[2] = FLOW_HINT_NONE;
        } else if (p->getPathHashCount() == 0) {
          key[2] = FLOW_HINT_ZERO_HOP;
        } else {
          uint8_t sz = p->getPathHashSize();
          if (sz > 3) sz = 3;
          key[2] = sz;
          memcpy(&key[3], p->path, sz);
        }
        break;
      }

      case PAYLOAD_TYPE_ANON_REQ:
        if (p->payload_len < 7) return false;
        *cls = FLOW_ANON;
        key[1] = p->payload[0];                // destination
        memcpy(&key[2], &p->payload[1], 6);    // claimed sender key prefix
        break;

      default:
        return false;
    }
    key[0] = *cls;
    return true;
  }

  FlowResult check(const mesh::Packet* p, uint32_t now, bool trusted = false) {
    FlowResult r = { false, true, 0, false, trusted };
    uint8_t key[FLOW_KEY_LEN];
    if (!classify(p, &r.cls, key)) return r;
    uint32_t b = _burst[r.cls];
    if (b == 0) return r;   // class off
    if (trusted) b *= _trust;
    r.tracked = true;

    FlowEntry& e = find(key, now);
    // older than the signed-difference range: start this flow afresh
    if (now - e.last > 0x40000000u) reset(e, key, now);
    if (now != e.last || e.samples > 0) updateTiming(e, now);
    e.last = now;

    r.machine = isMachine(e);
    // the burst allowance stays at the configured period; a machine only
    // refills at half the rate
    uint32_t period = (uint32_t)_secs[r.cls] * 1000u;
    uint32_t step = r.machine ? period * 2u : period;

    int32_t ahead = (int32_t)(e.tat - now);
    if (ahead < 0) {
      e.tat = now;
      ahead = 0;
    }
    uint64_t tolerance = (uint64_t)(b - 1) * period;
    if (tolerance > FLOW_MAX_TOLERANCE) tolerance = FLOW_MAX_TOLERANCE;
    if ((uint64_t)(uint32_t)ahead > tolerance) {
      if (e.drops < 0xFFFF) e.drops++;
      r.allowed = false;
    } else {
      e.tat += step;
    }
    return r;
  }

  // Flows with drops, worst first (ties by table order). Returns how many.
  int top(const FlowEntry** out, int max) const {
    int n = 0;
    uint32_t prev = 0xFFFFFFFFu;
    int prev_idx = -1;
    while (n < max) {
      int best = -1;
      for (int i = 0; i < FLOW_TABLE_SIZE; i++) {
        const FlowEntry& e = _e[i];
        if (!e.used || e.drops == 0) continue;
        if (e.drops > prev || (e.drops == prev && i <= prev_idx)) continue;
        if (best < 0 || e.drops > _e[best].drops) best = i;
      }
      if (best < 0) break;
      out[n++] = &_e[best];
      prev = _e[best].drops;
      prev_idx = best;
    }
    return n;
  }

  // As the flow appears on air: "REQ 82>64" (source > destination),
  // "GRP 11@A1" (channel @ first relay), "ANON 9F3A12>64".
  static void formatKey(char* out, size_t cap, const FlowEntry& e) {
    const uint8_t* k = e.key;
    switch (k[0]) {
      case FLOW_REQ:
      case FLOW_CONV:
        snprintf(out, cap, "%s %02X>%02X", k[0] == FLOW_REQ ? "REQ" : "CNV", k[2], k[1]);
        break;
      case FLOW_GROUP:
        if (k[2] == FLOW_HINT_ZERO_HOP) {
          snprintf(out, cap, "GRP %02X@0hop", k[1]);
        } else if (k[2] == FLOW_HINT_NONE) {
          snprintf(out, cap, "GRP %02X@direct", k[1]);
        } else if (k[2] == 1) {
          snprintf(out, cap, "GRP %02X@%02X", k[1], k[3]);
        } else if (k[2] == 2) {
          snprintf(out, cap, "GRP %02X@%02X%02X", k[1], k[3], k[4]);
        } else {
          snprintf(out, cap, "GRP %02X@%02X%02X%02X", k[1], k[3], k[4], k[5]);
        }
        break;
      case FLOW_ANON:
        snprintf(out, cap, "ANON %02X%02X%02X>%02X", k[2], k[3], k[4], k[1]);
        break;
      default:
        snprintf(out, cap, "?");
    }
  }

  // `filter stats flow`: settings, drops per class, then the worst offenders,
  // one per line: "REQ 82>64 x41 19s M" (drops, mean interval, M = machine).
  static void formatStats(char* out, size_t cap, const FlowLimiter& lim, bool enabled, bool direct,
                          const uint32_t* drops, uint32_t direct_drops, uint32_t machine_drops) {
    FilterStat::Buf b(out, cap);
    b.add("> Flow %s, direct %s, %d/%d flows. Drops req %lu, conv %lu, group %lu, anon %lu (direct %lu, machine %lu)",
          enabled ? "on" : "off", direct ? "on" : "off", lim.count(), lim.capacity(),
          (unsigned long)drops[FLOW_REQ], (unsigned long)drops[FLOW_CONV], (unsigned long)drops[FLOW_GROUP],
          (unsigned long)drops[FLOW_ANON], (unsigned long)direct_drops, (unsigned long)machine_drops);

    const FlowEntry* top_list[8];
    int n = lim.top(top_list, 8);
    char key[24];
    for (int i = 0; i < n; i++) {
      const FlowEntry& e = *top_list[i];
      formatKey(key, sizeof(key), e);
      if (!b.add("\n%s x%u %lus%s", key, (unsigned)e.drops, (unsigned long)(e.iv / 1000), isMachine(e) ? " M" : "")) break;
    }
    b.markTruncated("..");
  }
};
