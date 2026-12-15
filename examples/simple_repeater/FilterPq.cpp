// PQ-mesh additions to the repeater packet filter: the Filter members that
// wire the policies of PqPolicy.h into forwarding, their CLI and their prefs
// file. Kept out of Filter.cpp so a DMC sync touches as little of ours as
// possible. Every policy is off until switched on.

#include "Filter.h"

#include <climits>

static const char PQ_KEY_HELP[] =
    "> filter key [ list | clear | add <hex 8-64> [secs 0-65535] | remove <hex> ]";
static const char PQ_CHANNEL_SCOPE_HELP[] =
    "> filter channel scope [ <channel> <region,...|*|none> | <channel> off ]";
static const char PQ_CHANNEL_ONLY_HELP[] =
    "> filter channel only [ <channel,...> | off ]";
static const char PQ_CHANNEL_UNKNOWN[] =
    "> Filter: error channel is Public, #name or a watch label";

static const char PQ_PROFILE_TEXT[] =
    "> Profile: filter on, hops 00/01/07/08 12, 06 0, unscoped 00/07 2, flow on + direct, sweep 10/60, "
    "advert 40h, malformed on, age 60, multipart on";

static_assert(sizeof(PQ_PROFILE_TEXT) <= FILTER_REPLY_SIZE, "profile text no longer fits the reply buffer");
static_assert(sizeof(PQ_KEY_HELP) <= FILTER_REPLY_SIZE, "key help no longer fits the reply buffer");
static_assert(sizeof(PQ_CHANNEL_SCOPE_HELP) <= FILTER_REPLY_SIZE, "scope help no longer fits the reply buffer");

static long pqNumber(const char* s, long bad = -1) {
  long v;
  return FilterRules::parseLong(s, &v) ? v : bad;
}

// ---- forwarding ---------------------------------------------------------------

bool Filter::pqTrusted(const mesh::Packet* packet) {
  const uint8_t* keys[MAX_CLIENTS];
  int n = trustedKeys(keys, MAX_CLIENTS);
  return n > 0 && FlowLimiter::isTrusted(packet, keys, n);
}

// Ahead of every other check, for flood and direct alike: full-key rules (they
// beat the access list), the cross-target login budget and dead targets.
bool Filter::pqEarly(const mesh::Packet* packet) {
  _dead.observe(packet);   // a reply clears its flow, whatever happens to it next

  int k = Pq::matchKeyRule(_pq.keys, packet);
  if (k >= 0 && !Pq::keyAllows(_pq.keys[k], &_key_last[k], millis())) {
    Pq::bump(_pqc.key[k]);
    return true;
  }

  uint8_t type = packet->getPayloadType();
  if (type != PAYLOAD_TYPE_REQ && type != PAYLOAD_TYPE_ANON_REQ) return false;
  if (_pq.sweep_targets == 0 && _pq.dead_after == 0) return false;
  if (pqTrusted(packet)) return false;   // the operators' own sessions

  uint32_t now = millis();
  if (_sweep.over(packet, _pq.sweep_targets, _pq.sweep_mins, now)) {
    Pq::bump(_pqc.sweep);
    return true;
  }
  if (_dead.over(packet, _pq.dead_after, _pq.dead_mins, now)) {
    Pq::bump(_pqc.dead);
    return true;
  }
  return false;
}

// The packet's channel, among the resolved entries in `chans`, by hash byte
// and then MAC.
static bool pqChannelIs(const mesh::Packet* packet, const mesh::GroupChannel& ch, uint8_t ok) {
  return ok && packet->payload[0] == ch.hash[0] && Filter::channelKeyMatch(packet, ch.secret);
}

// Flood checks after the DMC hop limit: unscoped hop limits, the wrapped type
// of MULTIPART, channel scope rules and the allowlist, and the advert clock.
bool Filter::pqFlood(const mesh::Packet* packet, uint8_t type) {
  if (Pq::overUnscopedHops(_pq, packet, type)) {
    Pq::bump(_pqc.unscoped[type]);
    return true;
  }

  if (_pq.multipart) {
    uint8_t inner = Pq::multipartInner(packet);
    if (inner != 0xFF && (packet->getPathHashCount() >= _prefs.payload_prefs[inner].hops_max ||
                          Pq::overUnscopedHops(_pq, packet, inner))) {
      Pq::bump(_pqc.multipart);
      return true;
    }
  }

  if ((type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA) &&
      packet->payload_len > PATH_HASH_SIZE + CIPHER_MAC_SIZE) {
    if (_pq_stale) {
      resolvePqChannels();
      _pq_stale = false;
    }
    if (_pq.channel_only_on) {
      bool listed = false;
      for (int i = 0; i < PQ_CHANNEL_ONLY && !listed; i++) listed = pqChannelIs(packet, _pq_only_ch[i], _pq_only_ok[i]);
      if (!listed) {
        Pq::bump(_pqc.channel_only);
        return true;
      }
    }
    const char* region = _region;
    if (region == nullptr) region = Pq::pqUnscopedFlood(packet) ? "*" : nullptr;
    for (int i = 0; i < PQ_CHANNEL_RULES; i++) {
      if (_pq.channel_rules[i].name[0] == '\0') continue;
      if (!pqChannelIs(packet, _pq_rule_ch[i], _pq_rule_ok[i])) continue;
      if (!Pq::scopeAllowed(_pq.channel_rules[i].scopes, region)) {
        Pq::bump(_pqc.channel_scope);
        return true;
      }
      break;
    }
  }

  if (type == PAYLOAD_TYPE_ADVERT && _pq.advert_time) {
    int v = _aclock.judge(packet, _rtc->getCurrentTime(), _pq.advert_skew_mins, millis());
    if (v == Pq::AdvertClock::REPLAY) {
      Pq::bump(_pqc.advert_replay);
      return true;
    }
    if (v == Pq::AdvertClock::FUTURE) {
      Pq::bump(_pqc.advert_future);
      return true;
    }
  }
  return false;
}

// An advert that passed every check: its timestamp becomes the one to beat.
void Filter::pqRelayed(const mesh::Packet* packet, uint8_t type) {
  if (type == PAYLOAD_TYPE_ADVERT && _pq.advert_time) _aclock.record(packet, millis());
}

bool Filter::allowDiscoverReply() {
  if (!_prefs.filter_enabled) return true;
  if (_discover.allow(_pq.discover_max, _pq.discover_secs, millis())) return true;
  Pq::bump(_pqc.discover);
  return _prefs.dryrun;
}

// ---- channels ----------------------------------------------------------------------

// The key of a channel named on the CLI: Public, a watch-list label (which
// covers private channels by their key) or any #name.
bool Filter::resolveChannelKey(const char* name, mesh::GroupChannel* gc) const {
  if (name == nullptr || name[0] == '\0') return false;
  if (strcmp(name, "Public") == 0 || name[0] == '#') return getChannelHash(name, gc);
  for (int i = 0; i < FILTER_WATCH_COUNT; i++) {
    const FilterChannel& ch = _prefs.watch_channels[i];
    if (ch.name[0] != '\0' && strcmp(ch.name, name) == 0) {
      *gc = ch.channel;
      return true;
    }
  }
  return false;
}

void Filter::resolvePqChannels() {
  for (int i = 0; i < PQ_CHANNEL_RULES; i++) {
    _pq_rule_ok[i] = _pq.channel_rules[i].name[0] != '\0' && resolveChannelKey(_pq.channel_rules[i].name, &_pq_rule_ch[i]);
  }
  for (int i = 0; i < PQ_CHANNEL_ONLY; i++) {
    _pq_only_ok[i] = _pq.channel_only[i][0] != '\0' && resolveChannelKey(_pq.channel_only[i], &_pq_only_ch[i]);
  }
}

// ---- recommended profile ----------------------------------------------------------

// Safe enough to flash and forget, effective against the floods seen in the
// field: GRP_DATA stays local, unscoped requests and logins stay within two
// hops while scoped ones (and their replies) reach 12, flows are limited one
// by one, login sweeps are capped, advert loops are slowed down. The shared
// per-type rate limits stay at their defaults. Everything else stays stock.
void Filter::applyProfile() {
  resetPrefs();
  _prefs.filter_enabled = true;
  _prefs.dryrun = false;
  _prefs.payload_prefs[PAYLOAD_TYPE_REQ].hops_max = 12;
  _prefs.payload_prefs[PAYLOAD_TYPE_RESPONSE].hops_max = 12;
  _prefs.payload_prefs[PAYLOAD_TYPE_ANON_REQ].hops_max = 12;
  _prefs.payload_prefs[PAYLOAD_TYPE_PATH].hops_max = 12;
  _prefs.payload_prefs[PAYLOAD_TYPE_GRP_DATA].hops_max = 0;
  _prefs.flow_enabled = true;
  _prefs.flow_direct = true;
  _prefs.advert_hours = 40;
  _advert.setWindowHours(_prefs.advert_hours);
  _prefs.filter_malformed = true;
  _prefs.age_mins = 60;
  initLimiters();
  initFlow();

  _pq.hops_unscoped[PAYLOAD_TYPE_REQ] = 2;
  _pq.hops_unscoped[PAYLOAD_TYPE_ANON_REQ] = 2;
  _pq.multipart = true;
  _pq.sweep_targets = 10;
  _pq.sweep_mins = 60;
}

// ---- prefs ------------------------------------------------------------------------

void Filter::resetPq() {
  _pq = PqPrefs();
  _pqc = PqCounters();
  _sweep.clear();
  _dead.clear();
  _aclock.clear();
  memset(_key_last, 0, sizeof(_key_last));
  resolvePqChannels();
}

void Filter::loadPq(FILESYSTEM* fs) {
  _pq = PqPrefs();
  if (fs != nullptr && fs->exists(PQ_PREFS_FILE)) {
#if defined(RP2040_PLATFORM)
    File file = fs->open(PQ_PREFS_FILE, "r");
#else
    File file = fs->open(PQ_PREFS_FILE);
#endif
    if (file) {
      size_t got = file.read(reinterpret_cast<uint8_t*>(&_pq), sizeof(_pq));
      file.close();
      // a file from older firmware is shorter: what it did not cover keeps
      // the defaults
      if (got < sizeof(_pq)) {
        PqPrefs def;
        memcpy(reinterpret_cast<uint8_t*>(&_pq) + got, reinterpret_cast<const uint8_t*>(&def) + got, sizeof(_pq) - got);
      }
    }
  }
  Pq::sanitize(_pq);
  resolvePqChannels();
}

bool Filter::savePq(FILESYSTEM* fs) const {
  if (fs == nullptr) return false;
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  fs->remove(PQ_PREFS_FILE);
  File file = fs->open(PQ_PREFS_FILE, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  File file = fs->open(PQ_PREFS_FILE, "w");
#else
  File file = fs->open(PQ_PREFS_FILE, "w", true);
#endif
  if (!file) return false;
  file.write(reinterpret_cast<const uint8_t*>(&_pq), sizeof(_pq));
  file.close();
  return true;
}

// ---- CLI ---------------------------------------------------------------------------

static void onOff(char* reply, const char* what, bool on) {
  snprintf(reply, FILTER_REPLY_SIZE, "> Filter: %s %s", what, on ? "on" : "off");
}

void Filter::formatUnscopedHops(char* reply) const {
  FilterStat::Buf b(reply, FILTER_REPLY_SIZE);
  b.add("[UNSCOPED MAX_HOPS]");
  bool any = false;
  for (int i = 0; i < PAYLOAD_TYPE_COUNT; i++) {
    if (_pq.hops_unscoped[i] == PQ_HOPS_SAME) continue;
    b.add("\n%02d: %u drops %lu", i, (unsigned)_pq.hops_unscoped[i], (unsigned long)_pqc.unscoped[i]);
    any = true;
  }
  if (!any) b.add("\nnone (same as filter hops)");
  b.markTruncated("..");
}

void Filter::formatKeys(char* reply) const {
  FilterStat::Buf b(reply, FILTER_REPLY_SIZE);
  int n = 0;
  for (int i = 0; i < PQ_KEY_COUNT; i++) n += _pq.keys[i].len ? 1 : 0;
  b.add("> Keys %d/%d", n, PQ_KEY_COUNT);
  for (int i = 0; i < PQ_KEY_COUNT; i++) {
    if (_pq.keys[i].len == 0) continue;
    char rule[32];
    Pq::formatKeyRule(rule, sizeof(rule), _pq.keys[i]);
    b.add("\n%s x%lu", rule, (unsigned long)_pqc.key[i]);
  }
  b.markTruncated("..");
}

void Filter::formatScopes(char* reply) const {
  FilterStat::Buf b(reply, FILTER_REPLY_SIZE);
  b.add("> Scope rules, drops %lu", (unsigned long)_pqc.channel_scope);
  bool any = false;
  for (int i = 0; i < PQ_CHANNEL_RULES; i++) {
    if (_pq.channel_rules[i].name[0] == '\0') continue;
    b.add("\n%s: %s%s", _pq.channel_rules[i].name, _pq.channel_rules[i].scopes, _pq_rule_ok[i] ? "" : " (unknown)");
    any = true;
  }
  if (!any) b.add("\nnone");
  b.markTruncated("..");
}

void Filter::formatOnly(char* reply) const {
  FilterStat::Buf b(reply, FILTER_REPLY_SIZE);
  b.add("> Channel only %s, drops %lu", _pq.channel_only_on ? "on" : "off", (unsigned long)_pqc.channel_only);
  for (int i = 0; i < PQ_CHANNEL_ONLY; i++) {
    if (_pq.channel_only[i][0] == '\0') continue;
    b.add("%s%s%s", i == 0 ? ": " : ",", _pq.channel_only[i], _pq_only_ok[i] ? "" : " (unknown)");
  }
  b.markTruncated("..");
}

// Handles the PQ-mesh commands; false leaves the command to the DMC filter.
bool Filter::handlePqCommand(FILESYSTEM* fs, const char** parts, int n, char* reply) {
  if (n < 2) return false;
  const char* a = parts[1];
  const char* b = n >= 3 ? parts[2] : "";

  // a watch-list change may rename or re-key a channel the PQ rules name;
  // the DMC filter handles the command itself
  if (strcmp(a, "watch") == 0) {
    _pq_stale = true;
    return false;
  }

  // filter profile [apply]
  if (strcmp(a, "profile") == 0) {
    if (n == 2) {
      strcpy(reply, PQ_PROFILE_TEXT);
    } else if (n == 3 && strcmp(b, "apply") == 0) {
      applyProfile();
      save(fs);
      strcpy(reply, "> Filter: recommended profile applied");
    } else {
      strcpy(reply, "> Filter: syntax error 'filter profile [apply]'");
    }
    return true;
  }

  // filter hops unscoped [<type> <max|off>]
  if (strcmp(a, "hops") == 0 && strcmp(b, "unscoped") == 0) {
    if (n == 3) {
      formatUnscopedHops(reply);
    } else if (n == 5) {
      long type = pqNumber(parts[3]);
      long max = strcmp(parts[4], "off") == 0 ? PQ_HOPS_SAME : pqNumber(parts[4]);
      if (type < 0 || type >= PAYLOAD_TYPE_COUNT) {
        strcpy(reply, "> Filter: error <type> range is 0-11");
      } else if (max != PQ_HOPS_SAME && (max < 0 || max > 64)) {
        strcpy(reply, "> Filter: error <max_hops> range is 0-64, or off");
      } else {
        _pq.hops_unscoped[type] = (uint8_t)max;
        savePq(fs);
        strcpy(reply, "> Filter: OK");
      }
    } else {
      strcpy(reply, "> Filter: syntax error 'filter hops unscoped [<type> <max_hops|off>]'");
    }
    return true;
  }

  // filter multipart [on|off]
  if (strcmp(a, "multipart") == 0) {
    if (n == 2) {
      snprintf(reply, FILTER_REPLY_SIZE, "> Filter: multipart check %s, drops %lu", _pq.multipart ? "on" : "off",
               (unsigned long)_pqc.multipart);
    } else if (n == 3 && (strcmp(b, "on") == 0 || strcmp(b, "off") == 0)) {
      _pq.multipart = strcmp(b, "on") == 0;
      savePq(fs);
      onOff(reply, "multipart check", _pq.multipart);
    } else {
      strcpy(reply, "> Filter: syntax error 'filter multipart [on | off]'");
    }
    return true;
  }

  // filter key ...
  if (strcmp(a, "key") == 0) {
    if (n == 2) {
      strcpy(reply, PQ_KEY_HELP);
    } else if (n == 3 && strcmp(b, "list") == 0) {
      formatKeys(reply);
    } else if (n == 3 && strcmp(b, "clear") == 0) {
      memset(_pq.keys, 0, sizeof(_pq.keys));
      memset(_key_last, 0, sizeof(_key_last));
      savePq(fs);
      strcpy(reply, "> Filter: keys cleared");
    } else if ((n == 4 || n == 5) && strcmp(b, "add") == 0) {
      uint8_t pre[PQ_KEY_PREFIX];
      uint8_t len = 0;
      long secs = n == 5 ? pqNumber(parts[4]) : 0;
      if (!Pq::parseKeyPrefix(parts[3], pre, &len)) {
        strcpy(reply, "> Filter: error <hex> is 8-64 hex digits");
      } else if (secs < 0 || secs > 65535) {
        strcpy(reply, "> Filter: error <secs> range is 0-65535");
      } else {
        int i = Pq::addKeyRule(_pq.keys, pre, len, (uint16_t)secs);
        if (i < 0) {
          strcpy(reply, "> Filter: error key list full");
        } else {
          _key_last[i] = 0;
          savePq(fs);
          strcpy(reply, "> Filter: OK");
        }
      }
    } else if (n == 4 && strcmp(b, "remove") == 0) {
      uint8_t pre[PQ_KEY_PREFIX];
      uint8_t len = 0;
      if (Pq::parseKeyPrefix(parts[3], pre, &len) && Pq::removeKeyRule(_pq.keys, pre, len)) {
        savePq(fs);
        strcpy(reply, "> Filter: OK");
      } else {
        strcpy(reply, "> Filter: error no such key");
      }
    } else {
      strcpy(reply, PQ_KEY_HELP);
    }
    return true;
  }

  // filter stats key | pq
  if (strcmp(a, "stats") == 0 && n == 3 && strcmp(b, "key") == 0) {
    formatKeys(reply);
    return true;
  }
  if (strcmp(a, "stats") == 0 && n == 3 && strcmp(b, "pq") == 0) {
    uint32_t unscoped = 0, keys = 0;
    for (int i = 0; i < PAYLOAD_TYPE_COUNT; i++) unscoped += _pqc.unscoped[i];
    for (int i = 0; i < PQ_KEY_COUNT; i++) keys += _pqc.key[i];
    FilterStat::Buf out(reply, FILTER_REPLY_SIZE);
    out.add("> PQ drops: unscoped %lu", (unsigned long)unscoped);
    out.add(", multipart %lu", (unsigned long)_pqc.multipart);
    out.add(", key %lu", (unsigned long)keys);
    out.add(", sweep %lu", (unsigned long)_pqc.sweep);
    out.add(", dead %lu", (unsigned long)_pqc.dead);
    out.add(", discover %lu", (unsigned long)_pqc.discover);
    out.add(", scope %lu", (unsigned long)_pqc.channel_scope);
    out.add(", only %lu", (unsigned long)_pqc.channel_only);
    out.add(", replay %lu", (unsigned long)_pqc.advert_replay);
    out.add(", future %lu", (unsigned long)_pqc.advert_future);
    out.markTruncated("..");
    return true;
  }

  // filter flow sweep | dead
  if (strcmp(a, "flow") == 0 && (strcmp(b, "sweep") == 0 || strcmp(b, "dead") == 0)) {
    bool sweep = strcmp(b, "sweep") == 0;
    uint8_t& count = sweep ? _pq.sweep_targets : _pq.dead_after;
    uint16_t& mins = sweep ? _pq.sweep_mins : _pq.dead_mins;
    if (n == 3) {
      if (sweep) {
        snprintf(reply, FILTER_REPLY_SIZE, "> Filter: flow sweep %u targets per %u min%s, drops %lu, keys %d",
                 (unsigned)count, (unsigned)mins, count ? "" : " (off)", (unsigned long)_pqc.sweep, _sweep.count());
      } else {
        snprintf(reply, FILTER_REPLY_SIZE, "> Filter: flow dead after %u unanswered, 1 per %u min%s, drops %lu, dead %d",
                 (unsigned)count, (unsigned)mins, count ? "" : " (off)", (unsigned long)_pqc.dead, _dead.dead(count));
      }
    } else if (n == 4 && strcmp(parts[3], "off") == 0) {
      count = 0;
      savePq(fs);
      strcpy(reply, "> Filter: OK");
    } else if (n == 5) {
      long c = pqNumber(parts[3]);
      long m = pqNumber(parts[4]);
      long cmax = sweep ? PQ_SWEEP_MAX_TARGETS : 255;
      if (c < 0 || c > cmax) {
        snprintf(reply, FILTER_REPLY_SIZE, "> Filter: error <%s> range is 0-%ld", sweep ? "targets" : "requests", cmax);
      } else if (m < 1 || m > PQ_MAX_MINUTES) {
        strcpy(reply, "> Filter: error <minutes> range is 1-1440");
      } else {
        count = (uint8_t)c;
        mins = (uint16_t)m;
        if (sweep) _sweep.clear(); else _dead.clear();
        savePq(fs);
        strcpy(reply, "> Filter: OK");
      }
    } else {
      snprintf(reply, FILTER_REPLY_SIZE, "> Filter: syntax error 'filter flow %s [<%s> <minutes> | off]'", b,
               sweep ? "targets" : "requests");
    }
    return true;
  }

  // filter discover [<max> <secs> | off]
  if (strcmp(a, "discover") == 0) {
    if (n == 2) {
      snprintf(reply, FILTER_REPLY_SIZE, "> Filter: discover replies %u per %us%s, held %lu", (unsigned)_pq.discover_max,
               (unsigned)_pq.discover_secs, _pq.discover_max ? "" : " (off)", (unsigned long)_pqc.discover);
    } else if (n == 3 && strcmp(b, "off") == 0) {
      _pq.discover_max = 0;
      savePq(fs);
      strcpy(reply, "> Filter: OK");
    } else if (n == 4) {
      long m = pqNumber(parts[2]);
      long s = pqNumber(parts[3]);
      if (m < 0 || m > 60) {
        strcpy(reply, "> Filter: error <max> range is 0-60");
      } else if (s < 1 || s > 3600) {
        strcpy(reply, "> Filter: error <secs> range is 1-3600");
      } else {
        _pq.discover_max = (uint8_t)m;
        _pq.discover_secs = (uint16_t)s;
        savePq(fs);
        strcpy(reply, "> Filter: OK");
      }
    } else {
      strcpy(reply, "> Filter: syntax error 'filter discover [<max> <secs> | off]'");
    }
    return true;
  }

  // filter channel scope ...
  if (strcmp(a, "channel") == 0 && strcmp(b, "scope") == 0) {
    if (n == 3) {
      formatScopes(reply);
    } else if (n == 5) {
      const char* ch = parts[3];
      const char* list = parts[4];
      mesh::GroupChannel gc;
      int i = Pq::findChannelRule(_pq.channel_rules, ch);
      if (strcmp(list, "off") == 0) {
        if (i < 0) {
          strcpy(reply, "> Filter: error no such scope rule");
        } else {
          memset(&_pq.channel_rules[i], 0, sizeof(_pq.channel_rules[i]));
          resolvePqChannels();
          savePq(fs);
          strcpy(reply, "> Filter: OK");
        }
      } else if (strlen(ch) >= PQ_CHANNEL_NAME || !resolveChannelKey(ch, &gc)) {
        strcpy(reply, PQ_CHANNEL_UNKNOWN);
      } else if (!Pq::validScopeList(list)) {
        strcpy(reply, "> Filter: error <regions> is a comma list of region names or *, or none");
      } else {
        if (i < 0) {
          for (int j = 0; j < PQ_CHANNEL_RULES; j++) {
            if (_pq.channel_rules[j].name[0] == '\0') { i = j; break; }
          }
        }
        if (i < 0) {
          strcpy(reply, "> Filter: error scope rules full");
        } else {
          memset(&_pq.channel_rules[i], 0, sizeof(_pq.channel_rules[i]));
          strcpy(_pq.channel_rules[i].name, ch);
          strcpy(_pq.channel_rules[i].scopes, list);
          resolvePqChannels();
          savePq(fs);
          strcpy(reply, "> Filter: OK");
        }
      }
    } else {
      strcpy(reply, PQ_CHANNEL_SCOPE_HELP);
    }
    return true;
  }

  // filter channel only ...
  if (strcmp(a, "channel") == 0 && strcmp(b, "only") == 0) {
    if (n == 3) {
      formatOnly(reply);
    } else if (n == 4 && strcmp(parts[3], "off") == 0) {
      _pq.channel_only_on = false;
      savePq(fs);
      strcpy(reply, "> Filter: channel only off");
    } else if (n == 4) {
      char list[PQ_CHANNEL_ONLY][PQ_CHANNEL_NAME];
      if (!Pq::parseOnlyList(parts[3], list)) {
        strcpy(reply, "> Filter: error <channels> is a comma list of up to 8 channels");
        return true;
      }
      for (int i = 0; i < PQ_CHANNEL_ONLY; i++) {
        mesh::GroupChannel gc;
        if (list[i][0] != '\0' && !resolveChannelKey(list[i], &gc)) {
          snprintf(reply, FILTER_REPLY_SIZE, "> Filter: error unknown channel %s", list[i]);
          return true;
        }
      }
      memcpy(_pq.channel_only, list, sizeof(list));
      _pq.channel_only_on = true;
      resolvePqChannels();
      savePq(fs);
      strcpy(reply, "> Filter: channel only on");
    } else {
      strcpy(reply, PQ_CHANNEL_ONLY_HELP);
    }
    return true;
  }

  // filter advert time [on | off | <skew minutes>]
  if (strcmp(a, "advert") == 0 && strcmp(b, "time") == 0) {
    if (n == 3) {
      snprintf(reply, FILTER_REPLY_SIZE, "> Filter: advert time check %s, skew %u min, replays %lu, future %lu",
               _pq.advert_time ? "on" : "off", (unsigned)_pq.advert_skew_mins, (unsigned long)_pqc.advert_replay,
               (unsigned long)_pqc.advert_future);
    } else if (n == 4 && (strcmp(parts[3], "on") == 0 || strcmp(parts[3], "off") == 0)) {
      _pq.advert_time = strcmp(parts[3], "on") == 0;
      if (!_pq.advert_time) _aclock.clear();
      savePq(fs);
      onOff(reply, "advert time check", _pq.advert_time);
    } else if (n == 4) {
      long m = pqNumber(parts[3]);
      if (m < 1 || m > PQ_MAX_MINUTES) {
        strcpy(reply, "> Filter: error <skew minutes> range is 1-1440");
      } else {
        _pq.advert_skew_mins = (uint16_t)m;
        savePq(fs);
        strcpy(reply, "> Filter: OK");
      }
    } else {
      strcpy(reply, "> Filter: syntax error 'filter advert time [on | off | <skew minutes>]'");
    }
    return true;
  }

  return false;
}
