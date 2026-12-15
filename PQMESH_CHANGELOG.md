# PQ-mesh changelog

Changes PQ-mesh adds on top of the Dutch-MeshCore (DMC) repeater firmware.
DMC's own changes are in its release notes; this file lists only ours.
PQ-mesh was called MeshGuard up to version mg2.

Versions are named `pqN` and sit on top of a DMC base version. A repeater
reports them in `ver`, e.g. `v1.19.0-pq3-dutchmeshcore.nl-<commit>`.
`PQMESH_VERSION` holds the version being built; every build ships the
matching section of this file as `RELEASE_NOTES.md` next to the firmware.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each entry
says what changed for someone running the repeater, which commands are new,
and whether anything existing behaves differently.

## [pq3.1] - 2026-12-15

Same firmware as pq3, built for more boards. No filter or command changes;
a node on pq3 does not need this update.

### Added

- Repeater builds for Xiao S3, Xiao S3 WIO, Xiao nRF52840, SenseCAP Solar,
  Heltec T096, Heltec V3 and Heltec V4, next to RAK 4631 and RAK 3401.
  All fit comfortably: RAM use is 23–25 % on nRF52 and ESP32-S3 boards
  (4 % on Heltec V4), flash at most 71 % (RAK 4631).

### Changed

- The DMC docs site workflow skips publishing on forks without GitHub
  Pages (set the repository variable `DMC_DOCS_PAGES=true` to publish).

## [pq3] - 2026-12-15

Base: DMC `dmc-dev` at 0ecf6d4c (v1.19.0 plus the unreleased changes listed
under DMC below). Requires pq2.

**A fresh install starts with the recommended profile** (release builds):
filter on; GRP_DATA not relayed past the first hop; unscoped requests and
logins at most 2 hops, scoped ones and their replies up to 12; per-flow limits
on, routed traffic included; login sweeps capped at 10 nodes per hour; advert
window 40 h; malformed scan, 60-minute message age and the multipart check on.
**A repeater that already has filter settings keeps them**: on an upgrade
every new policy is off until switched on (`filter profile apply` takes the
whole profile). The PQ-mesh settings live in their own file, `/pq_prefs`.

### Added
- **Recommended profile:** `filter profile` shows it, `filter profile apply`
  applies it; release builds (`-DPQ_PROFILE=1`) apply it on a fresh install.
  `filter reset` still goes back to stock DMC defaults. Owner guide:
  `docs/pqmesh_owner_guide.md`.
- **Separate hop limits for unscoped floods:** `filter hops unscoped <type>
  <max|off>`, and `filter hops unscoped` to list them. Unscoped floods of that
  type (FLOOD, or TRANSPORT_FLOOD with code 0) stop after `max` hops; scoped
  floods with a real region and direct packets keep
  the normal `filter hops` limit. Use it to keep unscoped requests and logins
  local while scoped ones travel further.
- **Full-key rules:** `filter key add <hex> [secs]`, `filter key remove
  <hex>`, `filter key list`, `filter key clear`, `filter stats key`. Matches
  the full public key that adverts (origin) and logins (claimed sender) carry,
  by a prefix of 4-8 bytes. `secs` 0 blocks; otherwise one packet per `secs`.
  Applies to flood and direct packets, and before the access-list exemption.
  Up to 16 rules.
- **Multipart check:** `filter multipart on|off`. A MULTIPART packet also has
  to pass the hop limits of the type it wraps, so wrapping can't carry a
  blocked type past them.
- **Cross-target login budget:** `filter flow sweep <targets> <minutes>`, `off`.
  A login key may log in to at most `targets` different nodes per window
  through this repeater; logins to a node it already used pass. Catches
  sweeps over many nodes that stay under every per-target limit. Access-list
  contacts are exempt.
- **Dead-target suppression:** `filter flow dead <requests> <minutes>`, `off`.
  A request or login flow A→B whose last `requests` requests saw no reply
  from B to A here is held to one request per `minutes`. Any reply (RESPONSE,
  PATH, TXT_MSG) from B to A clears it; a flow quiet for 24 h starts over.
  Access-list contacts are exempt.
- **Discovery reply limit:** `filter discover <max> <secs>`, `off`. This
  repeater answers at most `max` "who is near me" requests per `secs`, on top
  of MeshCore's own limit (4 per 2 minutes).
- **Per-channel scope rules:** `filter channel scope <channel> <regions>`,
  `<channel> off`, and `filter channel scope` to list them. Group messages
  (text and data) on that channel are relayed only with one of the listed
  regions; `*` stands for unscoped, `none` blocks the channel. Channels are
  Public, a #name, or a watch-list label (a private channel by its key).
  Up to 8 rules.
- **Channel allowlist (incident mode):** `filter channel only <channel,...>`,
  `filter channel only off`, and `filter channel only` to show it. While on,
  only group messages on the listed channels (up to 8) are relayed.
- **Advert time check:** `filter advert time on|off`, `filter advert time
  <skew minutes>`. Drops an advert whose timestamp is not newer than the last
  one relayed from that origin (a replay), or more than `skew` (default 60)
  minutes ahead of this repeater's clock. Origins with an unset clock are
  never judged as replays; the future check needs this repeater's clock set.
- `filter stats pq`: drop counts of every PQ-mesh policy in one line.
- Private channels: every new channel rule accepts watch-list labels, so a
  private channel added with `filter watch add <label> <hex key>` can be
  scoped, blocked (`scope ... none`) or allowlisted. Keys are never shown.

### Changed
- `filter help` lists `key`, `multipart` and `discover`; `filter stats` help
  lists `key` and `pq`. All other replies are unchanged.

### From DMC dmc-dev (unreleased upstream)
- A longer `filter path add` prefix no longer matches 1-byte path entries on
  their single byte (it hit about 1 in 256 unrelated repeaters). On 1-byte
  traffic use the 2-digit form.
- `\s` in sender and text patterns matches any whitespace, line breaks
  included.
- `dc.gate` default threshold 5 % with hysteresis 2 (was 35 %). Only matters
  with duty-cycle gating on; stored values are kept.

### Upgrade notes
- Settings are kept, and the profile is not applied over them. The new
  `/pq_prefs` file is created on the first change; without it every PQ-mesh
  policy is off.
- A downgrade to pq2 ignores `/pq_prefs`.
- Renamed from MeshGuard: the version file is `PQMESH_VERSION`, release tags
  are `pqmesh-pqN`, and builds report `-pqN-` in `ver`.

## [pq2] - 2026-12-07

Released as MeshGuard mg2 (the earlier project name); builds report
`v1.19.0-mg2-dutchmeshcore.nl-<commit>` in `ver`.

Base: DMC v1.19.0 (`dmc-dev`). Requires pq1.

### Added
- `filter flow acl` shows, and `filter flow acl <1-16>` sets, a burst
  multiplier for packets to or from the repeater's access list (default 4).
  Admin sessions relayed through the repeater get room: with the default, a
  login burst of 16 instead of 4, 24 CLI messages instead of 6, 12 requests
  instead of 3. The refill rate is unchanged. `1` turns the special treatment
  off.
- Only saved access-list entries with the Read only, Read / write or Admin
  role count. Guests and guest / read-only password sessions do not.
- Logins (ANON_REQ) match on the whole 32-byte sender key. Requests,
  responses, text messages and paths match on the 1-byte source or
  destination hash.
- The reply of `filter flow acl` includes `trusted drops`: flow drops of
  access-list packets.
- Docs: a recommended anti-flood setup in `packet_filter_reference.md`.

### Changed
- **Flood packets of access-list contacts now go through the per-flow
  limiter.** They still skip every other filter check, as before, but get the
  multiplied burst instead of no limit at all. Before, anyone copying an
  admin's 1-byte hash could flood without limit. Only matters with
  `filter flow on`.
- Direct-routed access-list packets get the multiplied burst too (with
  `filter flow direct on`). Before, they got the normal limit.
- `filter flow` help text lists `acl <1-16>`. The `filter flow` and
  `filter stats flow` replies are unchanged.

### Fixed
- A burst x multiplier x period that would not fit the 32-bit bucket is now
  capped at about 12 days of tolerance instead of wrapping around.

### Upgrade notes
- Settings are kept. The new setting is appended to `/filter_prefs`; a file
  from pq1 loads it at the default 4.
- Logging in to the repeater itself was never limited by its own filter (it is
  handled before the filter) and still is not.

## [pq1] - 2026-12-07

Released as MeshGuard mg1 (the earlier project name). Base: DMC v1.19.0
(`dmc-dev`). Builds report `v1.19.0-meshguard-dutchmeshcore.nl-<commit>` in
`ver` (before the version file existed).

### Added
- Per-flow limiting: `filter flow on|off`, `filter flow clear`,
  `filter flow <req|conv|group|anon> <burst> <secs>`, `filter stats flow`.
  Each flow (REQ/RESPONSE/TXT/PATH: destination + source hash; group: channel
  + first relay; login: destination + sender key prefix) gets its own token
  bucket, checked before DMC's shared per-type limit. Defaults: req 3/60 s,
  conv 6/20 s, group 10/12 s, anon 4/150 s.
- `filter flow direct on|off`: also limit direct-routed packets, such as
  polling over a learned route, which DMC never filters.
- Flows timed like a machine (6+ intervals, jitter under 15 %) refill at half
  the rate.
- CI: native unit tests and RAK 3401 / RAK 4631 repeater builds on every push
  to a project branch.

### Changed
- Nothing for existing settings: per-flow limiting is off by default.
