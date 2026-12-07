# MeshGuard changelog

Changes MeshGuard adds on top of the Dutch-MeshCore (DMC) repeater firmware.
DMC's own changes are in its release notes; this file lists only ours.

Versions are named `mgN` and sit on top of a DMC base version. A repeater
reports them in `ver`, e.g. `v1.19.0-mg2-dutchmeshcore.nl-<commit>`.
`MESHGUARD_VERSION` holds the version being built; every build ships the
matching section of this file as `RELEASE_NOTES.md` next to the firmware.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each entry
says what changed for someone running the repeater, which commands are new,
and whether anything existing behaves differently.

## [mg2] - unreleased

Base: DMC v1.19.0 (`dmc-dev`). Requires mg1.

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
- Docs: a "MeshGuard Repeater" recommended setup in
  `packet_filter_reference.md`, the settings E5 runs, for new repeaters.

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
  from mg1 loads it at the default 4.
- Logging in to the repeater itself was never limited by its own filter (it is
  handled before the filter) and still is not.

## [mg1] - 2026-12-07

Base: DMC v1.19.0 (`dmc-dev`). In production on E5 since 2026-12-07.
Builds of this version report `v1.19.0-meshguard-dutchmeshcore.nl-<commit>`
in `ver` (before `MESHGUARD_VERSION` existed).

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
  to a `meshguard/*` branch.

### Changed
- Nothing for existing settings: per-flow limiting is off by default.
