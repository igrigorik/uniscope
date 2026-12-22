# WAN Health Rules

Users never experience an 802.11 link in isolation — they experience end-to-end latency and packet delivery all the way to an internet origin, so upstream ISP packet loss, DOCSIS bufferbloat, or a dying fiber ONT is almost always reported as "the Wi-Fi is slow." Separating gateway WAN health and controller echo-probe quirks from local RF performance keeps you from retuning clean channels to fix an upstream outage.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `wan.health_degraded`

**Upstream ISP packet loss and gateway echo-probe stalls look identical to "bad Wi-Fi" from a client's browser — yet retuning AP channels cannot fix a saturated modem or a rate-limited ping target.**

### What's going on

Every HTTPS handshake, DNS lookup, and video chunk traverses both the local wireless cell and the WAN uplink. When a cable modem suffers upstream uncorrectables, a PPPoE session flaps, or bufferbloat spikes WAN RTT past 100 ms, wireless clients stall while local MCS rates and airtime remain spotless. Conversely, UniFi gateways populate `stat_health` (`wan` and `www` subsystems) and WAN outage events by sending periodic echo probes to configured verification servers (such as `ping.ui.com`): if that external echo target drops ICMP or experiences transit congestion, the controller reports WAN degradation even while ordinary wired and wireless internet traffic flows normally.

### What `uniscope` checks

- **Surfaces & fields:** `stat_health` (`wan.status`, WAN availability/uptime %, `www.latency`, `www.drops`, and `wan`/`lan`/`wlan` `num_disconnected`) across the newest snapshot and clocked history, plus `events/all.jsonl` (`NETWORK_WAN_FAILED*`, `ISP_PACKET_LOSS*`).
- **Predicates, thresholds & severities:** Snapshot check requires usable `stat_health` on the *newest* snapshot (never substituting stale snapshots as current) and emits `Warn` (`High` confidence) if: (a) newest `wan.status != "ok"`, (b) newest WAN availability `< 99.9%`, (c) `www.latency >= thresholds.wan_latency_ms` (default `50.0` ms) across the `3` newest consecutive clocked observations OR `>= 2x` (`100.0` ms) on the newest snapshot, (d) positive `www.drops` delta sums to `>= +3` across clocked pairs, or (e) newest `wan`, `lan`, or `wlan` `num_disconnected > 0` (`null` is never coalesced to `0`). Event check scans `events/all.jsonl` and emits `Warn` (`High` confidence, capped at `Info` / `Medium` when stream gaps or malformed lines exist) on `>= 1` `NETWORK_WAN_FAILED*` or `>= 2` `ISP_PACKET_LOSS*` events.
- **When `INDET`:** No snapshots exist, the newest snapshot lacks usable `stat_health`, or `events/all.jsonl` is absent/unreadable.

### Best practice & how to reason about it

- **Test from a wired LAN host to multiple independent targets first:** Run parallel pings or traceroutes to distinct anycast resolvers (`1.1.1.1`, `8.8.8.8`) and inspect ISP modem/ONT signal levels; if wired internet is clean while `www.latency` or `ISP_PACKET_LOSS` fires, only the gateway's echo-probe target path is degraded.
- **When NOT to treat high latency as a fault:** Satellite, 5G/LTE cellular backup, or long-haul VPN uplinks routinely sit above `50 ms` RTT by physics; raise `wan_latency_ms` in `config.toml` to match your link's normal baseline before grading:

```toml
[thresholds]
wan_latency_ms = 120.0
```
