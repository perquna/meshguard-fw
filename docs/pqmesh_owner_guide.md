# PQ-mesh repeater: flash and run

PQ-mesh is repeater firmware based on Dutch-MeshCore (DMC), itself based on
MeshCore. It adds filters that keep floods, automated polling and third-party
data traffic from eating the mesh's airtime. Normal chat, direct messages and
your own repeater admin work as before.

## 1. Flash

Download the file for your board from the release (for example
`RAK_3401_repeater-…` or `RAK_4631_repeater-…`) and flash it the way you
normally update your repeater. `RELEASE_NOTES.md` next to the firmware says
what changed.

Check the version:

```text
ver
> v1.19.0-pq3-dutchmeshcore.nl-…
```

## 2. That's it: the recommended profile is on

On a **fresh install** (a repeater with no filter settings saved yet), the
recommended profile switches on by itself:

| What | Setting | Effect |
| --- | --- | --- |
| Filter | on | The filter is active (not dry-run) |
| Group data (GRP_DATA) | not relayed past the first hop | Third-party apps can't use the mesh as their data network |
| Unscoped requests and logins | at most 2 hops | Requests without a region stay local |
| Scoped requests, logins and their replies | up to 12 hops | Requests with a region reach further |
| Per-flow limits | on, also for routed traffic | One sender can't flood one target |
| Login sweeps | at most 10 different nodes per hour per key | Bots that log in to every repeater are slowed down |
| Advert window | 40 h per node | Bootlooping or chatty nodes can't flood adverts |
| Malformed group text, old messages | dropped (older than 60 min) | Broken and replayed messages stop here |
| Multipart check | on | Wrapped packets follow the same hop limits |

Everything else is as DMC ships it. Show the profile on the device:

```text
filter profile
```

A repeater that **already had filter settings** (an upgrade) keeps them; the
profile is not forced on it. To use it there too:

```text
filter profile apply
```

## 3. Recommended: put yourself on the access list

Add your own companion to the repeater's access list as Admin (MeshCore web
configurator: Access control). Your admin sessions relayed through PQ-mesh
repeaters then get extra room in the per-flow limits. Logging in to the
repeater itself is never filtered, so you can't lock yourself out.

## 4. If something seems off

| Check | Command |
| --- | --- |
| Totals per reason | `filter` |
| Drops per packet type | `filter count` |
| Per-flow drops and the worst flows | `filter stats flow` |
| PQ-mesh drops | `filter stats pq` |

To see what the filter would drop without dropping anything:

```text
filter dryrun on
```

`filter dryrun off` ends the dry-run. To go back to plain DMC behaviour
(every filter off):

```text
filter reset
```

`filter profile apply` turns the recommended profile back on.

## More

* Every filter command: `docs/packet_filter_reference.md`.
* Command reference: `docs/cli_commands.md`.
* What changed per version: `PQMESH_CHANGELOG.md`.
