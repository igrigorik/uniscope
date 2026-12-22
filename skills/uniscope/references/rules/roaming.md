# Roaming Rules

In 802.11 networks, the client station — not the access point — owns every roaming decision based on downlink beacons it hears, while the controller only observes uplink frames at each AP receiver and discrete transition events after the fact (IEEE 802.11; Reasoned). These three rules surface historical uplink signal spread across APs, rapid cross-AP oscillation, and late or signal-degrading transitions without mistaking AP-side telemetry for a client-side verdict.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `roaming.client_alternate_ap_observed`

**Narrows a walk-test review list of wireless clients whose historical uplink medians span both a weak AP and a much stronger AP (`Info` / `Low`).**

### What's going on

Wi-Fi roaming suffers from a fundamental link asymmetry: the client decides when to roam from **downlink** beacon RSSI, whereas `stat_sta` measures **uplink** RSSI at the AP receiver. When an AP transmits at 20 dBm EIRP and a handheld client replies at 12 dBm, the client hears booming downlink beacons long after its uplink has faded at the AP — the classic sticky-client trap. Multi-snapshot history adds a location confound: two APs that heard `aa:bb:cc:dd:ee:01` at different medians observed it at different timestamps, so the client may simply have walked between rooms.

### What `uniscope` checks

Across clocked `stat_sta` snapshots (excluding wired-only clients), `uniscope` groups each client's uplink samples by observer AP (`ap_mac`) and takes each observer's exact median. Clients observed by two or more APs fire when the weakest median is `<= roaming_weak_signal_dbm` (`-72.0 dBm`) and the strongest-to-weakest spread is `>= roaming_signal_delta_db` (`6.0 dB`), deliberately ignoring strong pairs like `-65 dBm` vs `-45 dBm`. Failed, missing, empty, wired-only, or single-observer histories emit `INDET` rather than assuming clean roaming.

```toml
[thresholds]
roaming_weak_signal_dbm = -72.0
roaming_signal_delta_db = 6.0
```

### Best practice & how to reason about it

- Treat this finding as a candidate generator, not a sticky-client verdict.
- Falsify movement first: hold `aa:bb:cc:dd:ee:01` stationary at one spot and run `uniscope collect` while associated to each AP; if the `>= 6.0 dB` uplink gap disappears, walking caused the spread.
- If the stationary gap holds, inspect `stat_device` TX power before changing cell size — raising `roaming_weak_signal_dbm` (less negative) widens the review list, while raising `roaming_signal_delta_db` narrows it.

## `roaming.client_ping_pong`

**Detects clients rapidly alternating between the same two APs within a one-hour sliding window (`Warn` / `High`, or `Info` / `Medium` on gapped streams).**

### What's going on

Repeated A-to-B-to-A handoffs stall packet queues during scanning and key negotiation, fracturing voice and video sessions. Four mechanisms produce identical alternation sequences in `events/all`: high AP TX power creating **hot-cell overlap** where two APs look nearly equal to the client, a **weak cell-edge boundary** where neither AP sustains clean margin, aggressive minimum-RSSI disassociations or Roaming Assistant `BTM` kicks bouncing a client off the AP it prefers, or a person physically walking back and forth between rooms.

### What `uniscope` checks

`uniscope` walks each client's ordered cross-AP `CLIENT_ROAMED_2` events in `events/all` (ignoring same-AP band shifts): an alternation on `{A, B}` counts only when `A -> B` is immediately followed by `B -> A` within one hour, with no third AP `C` between them. It fires at `roam_ping_pong_count` (`4` alternations in 1 hour) and classifies the peak episode's median uplink RSSI as `hot-cell overlap oscillation` (both `>= -68.0 dBm`), `weak cell-edge flap` (both `<= -75.0 dBm`), or `mixed-signal boundary oscillation`. Missing logs or millisecond timestamp ties that could cross the threshold emit `INDET`; stream gaps downgrade severity to `Info` / `Medium`.

```toml
[thresholds]
roam_ping_pong_count = 4
```

### Best practice & how to reason about it

- Verify whether `aa:bb:cc:dd:ee:01` was stationary during the peak 1-hour window before changing RF config.
- Read the episode RSSI regime first: `hot-cell overlap oscillation` (`>= -68.0 dBm`) favors lowering TX power on `stat_device`, whereas `weak cell-edge flap` (`<= -75.0 dBm`) signals a coverage gap that power cuts will worsen.
- Inspect `rest_wlanconf` for minimum-RSSI or Roaming Assistant kicks fighting the client's downlink preference, and confirm 1-hour alternations drop below `roam_ping_pong_count`.

## `roaming.client_roam_sticky_or_degraded`

**Surfaces clients that consistently wait until deep signal fade to roam or repeatedly land on a weaker AP (`Info` / `Medium`).**

### What's going on

Wi-Fi roaming amendments solve different problems despite being grouped as `802.11k/v/r`: `802.11k` delivers neighbor reports for targeted channel scanning, `802.11v` BSS Transition Management (`BTM`) sends advisory candidate hints that clients remain free to ignore, and `802.11r` Fast BSS Transition speeds up handshake latency *during* a handoff without making a client roam earlier (IEEE 802.11k/v/r). Because `CLIENT_ROAMED_2` records AP-side uplink RSSI rather than client downlink beacons, late or degrading roams fit three undistinguished causes: a sticky client holding loud AP beacons, a physical coverage gap between APs, or an AP-side `BTM` / minimum-RSSI kick onto a weaker neighbor.

### What `uniscope` checks

Across cross-AP `CLIENT_ROAMED_2` events in `events/all` carrying both `PREVIOUS_SIGNAL_STRENGTH` and `SIGNAL_STRENGTH`, `uniscope` evaluates clients with at least `3` paired roams. It fires when median pre-roam uplink RSSI is `<= -78.0 dBm` (deep sticky entry) or when at least `3` roams and `>= 60%` drop by `>= 5.0 dB` across the handoff. Missing logs or zero signal-paired cross-AP roams site-wide emit `INDET` because empty telemetry is not clean roaming.

```sh
uniscope check
```

### Best practice & how to reason about it

- Walk-test the path for `aa:bb:cc:dd:ee:01` or check client roam logs first: if no neighbor exceeds `-75 dBm` midway, you have a coverage hole rather than a sticky client.
- Where strong overlap exists, trim excessive `stat_device` TX power and enable `802.11k` / `802.11v` in `rest_wlanconf` — do not expect `802.11r` to trigger earlier roams.
- Grade the change on future transitions: cell-edge tuning worked if median pre-roam RSSI rises above `-78.0 dBm` and `>= 5.0 dB` drops fall below `60%`.
