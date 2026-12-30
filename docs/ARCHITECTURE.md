# Architecture

How `uniscope` is put together, and the rules its code is held to. Code comments cite those rules by number (`I13`, `T4`); the numbered list is [below](#invariants).

## The whole system

```
                        ┌─────────────────────────────────────────────┐
                        │                UniFi controller             │
                        └───────▲──────────────────────────┬──────────┘
                                │ writes: a person, or     │ reads: closed (method, path)
                                │ another tool — never us  │ registry, X-API-KEY
                        ┌───────┴────────┐        ┌────────▼──────────┐
                        │  L3 judgment   │        │  collect          │   the only verb
                        │  a person or   │        │  --snapshot       │   that reads the
                        │  an agent with │        │  --events         │   controller on
                        │  SKILL.md      │        │  --backfill       │   every run
                        │                │        │  --client-events  │
                        └───────▲────────┘        └────────┬──────────┘
                                │ reads findings           │ site lock, atomic write, append-only
                        ┌───────┴────────┐        ┌────────▼──────────────────────────┐
                        │  L2 findings   │        │  THE LOG  (~/.local/share/…)      │
                        │ check · diff   │◄───────│  snapshots/*.json.zst   ← state   │
                        │history · series│  pure  │  snapshots/index.json   ← cache   │
                        │inspect · grade │  fns   │  events/*.jsonl + archive/*.zst   │
                        └────────────────┘        │  collector_runs.jsonl   ← health  │
                                                  │  ledger.jsonl ← predictions       │
                                                  └───────────────────────────────────┘
```

Data flows up; trust flows down. The raw log is the most trusted layer and judgment the least.

- **Network:** `collect` reads the controller. `doctor` (only when `--controller` or `UNIFI_CONTROLLER` is set) checks site discovery — plus one lightweight `stat/sysinfo` probe when site discovery fell back to `integration/v1/sites` — to verify reachability and classic read access. Nothing else opens a connection, and no command sends a request that changes controller state.
- **Local writes:** `collect` appends scrubbed snapshots (`SCHEMA = 6`), events, `collector_runs.jsonl`, and closed monthly event archives (`events/archive/YYYY-MM.jsonl.zst`); `predict` appends to the ledger (`--dry-run` writes nothing); `migrate` reprojects existing snapshots and event streams in a verified staged copy to the current schema and `[capture]` scrub policy (`--dry-run` writes nothing); `prune --apply` removes local snapshots and closed event archives past the retention horizon and refreshes `snapshots/index.json`; `config init` writes a starter `config.toml`; `skills add` installs the bundled skill. `check`, `diff`, `history`, `inspect`, `series`, `grade`, offline `doctor`, `config path|defaults`, `skills list|show`, `migrate --dry-run`, and bare `prune` (dry run) are read-only functions of the log, config, and embedded bundle.
- **Scheduling is not in the diagram because it is not ours.** `collect` is one-shot. Cron, launchd, systemd or a person can run it; a missed run widens the bracket around a change, and a change that was made and reverted between two runs is not seen at all.

## Dependencies

Nine direct dependencies, no async runtime, no database, no daemon.

| Crate | Used for |
|---|---|
| `ureq`, `rustls`, `http` | Synchronous HTTP/1.1 client, confined to `src/transport.rs`. TLS is rustls (`aws-lc-rs`) against the system trust store (`rustls-platform-verifier`); there is no OpenSSL, HTTP/2, or async runtime in the tree. |
| `serde`, `serde_json` | The artifact schema, and storage of retained responses (key order preserved; `get/setting` projected per I21 and credentials omitted per I21a). |
| `toml` | Parse-only ruleset and overlay loader. |
| `sha2`, `zstd` | Content hashes and snapshot / monthly event-archive compression (standard frames only; legacy decoders and dictionary training disabled). |
| `clap` | The command line (plain text; ANSI color crates omitted). |

The API key comes from `UNIFI_API_KEY` or, on macOS, a Keychain entry. It is never read from a config file.

## Modules

| Module | Owns | Must not |
|---|---|---|
| `types` | Units (`Dbm − Dbm = Db`), `Window`, `Site`, `Mac` | Know about HTTP or rules |
| `fields` | Typed decode of controller JSON into `Option`-valued fields | Fill in an absent value |
| `registry`, `transport` | The closed list of `(method, path)` reads; the HTTP session, with bounded response bodies and error text that carries the HTTP status and nothing from the body | Admit a write method |
| `collect` | Site resolution (`I12`), the snapshot fetch plan (injecting discovered AP MACs into `report/hourly.ap`), bounded 4-worker parallel fetching, `I21` `get/setting` projection, and `I21a` capture scrubbing | Mutate controller state or bypass `registry` |
| `scrub`, `migrate` | Three-layer UniFi credential omission (`x_*`, tokenized secret qualifiers, secret content shapes) plus additive `[capture].scrub` rules (`I21a`); staged idempotent store convergence across snapshots and event streams | Weaken built-in credential rules or strip row-join identity keys |
| `log` | The snapshot store (schema 6) with optional surface-filtered loading, site-level `store.json` floor stamp, site locking, the disposable index, the integrity and drift hashes, the config projection | Interpret |
| `events` | Cursor-and-gap sync of the event feed (`I21a` scrubbed), monthly `.jsonl.zst` archive rollover/verification, field-detail sidecars, per-client history, the collector run record | Merge surfaces by id |
| `ruleset`, `quiet` | The embedded default ruleset and its overlay: classification, `[controller]`, `[retention]`, `[capture]`, thresholds, redaction, `[[quiet]]` and rule-scoped `[[context]]` | Ignore an unknown key |
| `diff`, `history`, `attribute` | Net difference between two snapshots; every observed transition across the log; attribution to predictions and corroboration against events | Change a snapshot |
| `series` | The registered metrics, each with its window, vantage, source kind, and quartile summary | Mix instants with vendor buckets |
| `check` | The rules. Each produces findings with evidence and a falsifier, or says it could not decide | Do I/O or read the clock |
| `grade` | Arithmetic over a recorded prediction, a series, `history`-backed claim verification, and the log's own clock | Edit a prediction |
| `cli` | One module per command (plus shared bounded-batch streaming `corpus` loader and static TTY `progress`), exit-code contracts | Write to `stderr` outside `diag!` and `cli::progress` |

## The network surface

```
GET   api/self/sites                                    primary site resolution (siteless)
GET   integration/v1/sites?limit=200                    fallback site resolution on HTTP 401/403 (siteless)
GET   api/s/{site}/stat/device · stat/sta · stat/health · stat/rogueap
GET   api/s/{site}/rest/wlanconf · rest/networkconf
GET   api/s/{site}/get/setting                          stored only as a declared projection (I21)
GET   api/s/{site}/stat/sysinfo                         the controller's own version
POST  api/s/{site}/stat/report/hourly.ap                a POST that reads: the body is a query
POST  api/s/{site}/stat/report/hourly.user
POST  v2/api/site/{site}/system-log/all                 the event feed, one cursor
POST  v2/api/site/{site}/system-log/admin-activity · device-alert
GET   v2/api/site/{site}/system-log/client-connection/{mac}
```

On UniFi OS consoles every path sits behind `/proxy/network`; `--platform classic` uses the paths as written.

These sixteen endpoints are the `Endpoint` enum in `src/registry.rs`, and `transport` can send nothing else. The five POSTs carry a read query in their body: a time range for the two hourly reports, a page request for the three system-log feeds. `tests/read_only_guard.rs` scans `src/` to keep it that way; it is a source scan, not a proof, and says what it cannot see.

The `{site}` segment comes from the controller's own site list and is validated to a single safe path segment before it reaches a URL or the filesystem.

The same event can appear on more than one surface under different ids (Measured), so surfaces are stored separately and ids are deduplicated within one surface only.

## Four workflows

1. **Recording.** `collect --events` walks the feed newest-first until it reaches its cursor, and writes a `Gap` record if the controller's retention has passed it. `collect --snapshot` captures state. Both store what the controller returned, plus a record of which endpoints answered.
2. **Change detection.** `diff` compares the fields the ruleset classifies as configuration between two snapshots, attributes each change to a recorded prediction or to nobody, and checks the event log for a matching admin record. A change with no matching record across a gap-free window is reported as unlogged. `history` is the separate view that keeps changes which were later reverted.
3. **Diagnosis.** `check` emits findings with evidence and falsifiers (`--explain <RULE>` prints any rule's explainer), and `Indeterminate` where inputs are missing. `series` gives subject summary tables and the per-subject time axis, and `inspect` shows current state. A person or an agent reasons over them.
4. **Experiment.** `predict` records zero or more config claims (optional, repeatable per I18, with optional `--control-of` linking) and one measurable expectation. Someone makes the change elsewhere. `diff` and `history` show whether it landed, and after the deadline `grade` returns `Pending`, `Confirmed`, `Refuted` or `Indeterminate` alongside claim verification.

## What the tool decides and what it leaves alone

If being wrong can be caught by a fixture test, the binary computes it. If being wrong can only be caught by an argument, it is left to whoever reads the output. The binary never applies a change. A falsifier may name an experiment that would refute its finding; whether to run it is the reader's decision. The agent skill ([`skills/uniscope/`](../skills/uniscope/SKILL.md)) is embedded in the binary and installed as a directory: `SKILL.md` holds the judgement, and its `references/` pages describe what the commands print and explain all 36 rules (`references/rules/`). Those pages are also the user documentation. None of it contains query mechanics: no controller endpoint paths and no `jq`, which `tests/skill_bundle.rs` enforces.

The prediction is the one object both sides touch. Its hypothesis is written by the reader; `predict` validates any claimed paths, the expectation, the sample floor and the deadline, and the command line has no way to revise a record afterwards.

## Invariants

Numbers are identifiers that code and tests cite. They are not a sequence, and some are unused.

### Tenets

- **T1 — The log is the product, and it is two things.** Snapshots record state; the event log records transitions. Neither reconstructs the other. Every analysis command is a function of the log and the ruleset.
- **T2 — The tool does not interpret, and the skill does not query.** The binary emits measurements and deterministic findings: a threshold crossed, with the explanations it cannot tell apart. Choosing among them happens elsewhere.
- **T3 — Absence is a value.** Not measured, not supported, endpoint failed, and measured zero are four different facts.
- **T4 — No claim without evidence, no finding without a falsifier.**
- **T4a — A snapshot delta is evidence; a vendor event is a claim.** Two snapshots that differ prove something changed, whatever the controller logged. An empty event list does not prove nothing happened.
- **T5 — No change without a prediction.** This binds whoever changes the network; the binary cannot enforce it. A change nobody predicted can be described but not graded. A prediction recorded after the change does not count.
- **T6 — Read-only.** There is no write path to the controller, no flag that enables one, and no second credential.
- **T8 — One vendor, done properly.** UniFi only.

### Data

- **I1 — Immutability.** Normal collection and analysis never modify stored artifacts in place; explicit `migrate` (staged, verified replacement swap under site lock) and explicit `prune --apply` (I31) are the only paths that rewrite or remove existing store data.
- **I2 — Absence is typed at three levels.** A field is `Option<T>`; an endpoint's failure lives in the snapshot's reachability record; and structured absence (a wired client has no signal) is read by rules from context.
- **I3 — Units are types where confusing them has a cost.** Absolute power is `Dbm`, a ratio is `Db`, and subtracting two `Dbm` gives a `Db`. Other quantities carry their unit in the field name.
- **I4 — Windows are declared, and "unknown" is a legal window.** A reading says what interval it covers: one instant, a vendor-bucketed span, or unknown. The controller's per-radio airtime and retry share, per-client retry percentage and per-VAP anomaly charts are trailing values over an interval it does not document, and each rule that uses one says so in its evidence. A finding that such a value is high is fixed at Info severity and low confidence when the value is per radio or per VAP. Two things go further. `throughput.client_tx_retry_sustained` reaches Warn on the per-client percentage, on the median of at least eight snapshots. The two channel-overlap rules read per-radio airtime and retry share from the newest snapshot as corroboration: `capacity.own_site_channel_overlap` goes from Info to Warn when both overlapping radios show either value at or above its threshold, and `capacity.neighbor_cci_strong` when the hearing radio does.
- **I5 — Vantage is mandatory for RF observations.** A neighbor reading says which radio heard it.
- **I6 — Derived values are reproducible from the log.** Snapshots keep the raw inputs.
- **I6a — Impossible arithmetic yields `None`, never a clamp.** A negative airtime residual is absent, and the finding that wanted it carries the raw inputs.
- **I7 — Dependence is declared.** Metrics that share inputs are marked as dependent, and a finding built on one names the others it overlaps with.
- **I8 — The schema is versioned.** Normal readers require the current `SCHEMA` (6) in `store.json` and each snapshot, refusing both newer schemas and pre-v6 unscrubbed stores (while permitting same-schema `ScrubOutdated` stores with a `doctor` warning); `uniscope migrate` loads historical schemas `1..=6` and reprojects them to the current schema and `[capture]` scrub policy.
- **I9 — Completeness is data.** Per-endpoint outcome, row count, latency and time are stored inside the snapshot. A snapshot with failed endpoints is valid and says so.
- **I10 — Zero rows is a recorded fact**, distinct from failure and from health.
- **I11 — Staleness is stamped.** Where the controller timestamps an observation, that timestamp is kept beside the collection time.
- **I12 — Identity is resolved, never assumed.** The site name comes from the controller; none is a literal in a request path.
- **I31 — Retention is explicit, log-anchored, and preserves commitments.** `collect` never deletes data; `collect --events` losslessly compresses closed UTC event months (once 48 hours past month-end) into `events/archive/YYYY-MM.jsonl.zst` while keeping `Gap` and crash-evidence lines in `events/all.jsonl`. `prune` defaults to a dry run and deletes only when `--apply` is passed, anchors its cutoffs on the newest readable clocked snapshot rather than the host wall clock, always retains at least two readable clocked snapshots, verifies candidate archives on disk so corrupt/clockless/temp-file evidence stays untouched, removes only monthly event archives whose entire UTC month precedes the cutoff, and protects snapshots needed by `ledger.jsonl` predictions unless `--allow-ledger-loss` is given.

### Findings

- **I13 — Findings are structured, evidenced and falsifiable.** A finding cannot be constructed without evidence and a non-blank falsifier.
- **I14 — Rules are pure.** They read in-memory snapshots, series, pre-scanned event streams, and collector-run records. They do no I/O and read no clock.
- **I15 — Rules degrade explicitly.** Missing input produces `Indeterminate` with a reason. A rule that reports neither a finding nor an `Indeterminate` checked its input and found nothing to report.
- **I26 — A threshold that decides whether something is bad is configuration**, shipped in the ruleset with its source or an explicit "assumed" grade. A constant that only makes a mechanism work is code.
- **I27 — A measurement rule reads a series, never a raw response.** The series carries the window, vantage and corpus. Predicates over configuration read the newest snapshot. *(Current implementation note: five longitudinal rules read `Series` directly; the remaining longitudinal rules resolve typed multi-snapshot `fields::*` records or pre-filtered event streams with explicit window, vantage, and corpus provenance rather than raw JSON.)*
- **I30 — A historical alternate-AP signal is a candidate, never a sticky-client verdict.** Different access points heard the client at different times, and the client's own view is not in the data.

### Change and attribution

- **I18 — One experiment per prediction, not one edit.** A coherent plan touching several fields is one hypothesis.
- **I18a — Field paths use the vendor's spelling**, so no translation table exists between ours and theirs.
- **I19 — Grading is pre-committed.** A prediction is compared with samples after it was recorded and up to its deadline. The command line has no revision path; the ledger is append-only by convention, not by enforcement.
- **I19a — A gap in the event stream is a record.** No rule treats an interval that overlaps a gap as observed.
- **I20 — Every change has an attribution.** It is attributed to a prediction or to nobody. A third state, attribution to a device-plane event, is defined and not yet produced.
- **I21 — Secret-dense objects are collected as declared projections.** `get/setting` is reduced to an allow-list before it reaches disk, and the snapshot records that it was.
- **I21a — Credentials are omitted before persistence, with recorded provenance.** `scrub` omits non-boolean `x_*` fields (excluding public `*_fingerprint` strings), tokenized credential/qualified-key names, known VPN inline configuration blobs (`openvpn_configuration`, `wireguard_*_configuration_file`), and secret content shapes (PEM private keys, WireGuard key assignments, URL `userinfo@`, compact JWTs), plus additive operator `[capture].scrub` patterns, before snapshot hashing or event writing (`SCHEMA = 6`). Structured PPSK/SAE row lists keep their non-secret network/VLAN mappings while omitting `.password`/`.psk` leaves. Each snapshot records deduplicated per-surface omitted paths in `withheld` (T3), while event `updates[]` keep `property_path` and non-secret RF values (`"auto"`, string channel widths) verbatim, omitting only secret `old_value`/`new_value` pairs (`uniscope_value_withheld: true`) so withheld values never upgrade corroboration. `config_projection` re-applies active `[capture]` scrub rules idempotently on read so newly added `[capture].scrub` entries take effect immediately before `uniscope migrate` rewrites historical files.
- **I22 — Classification is data.** What counts as configuration is declared in the ruleset. On mixed endpoints an unlisted field is treated as configuration, so ignorance costs noise and never silence.
- **I22a — Classification recurses.** Telemetry patterns name nested paths, and the same failure direction applies at every depth.
- **I23 — One command syncs every surface a claim depends on.** `collect --events` refreshes the feed and the sidecars attribution reads.
- **I23a — "We could not see it" and "it did not happen" are different findings**, and so are "our coverage is stale" and "the vendor did not log it".
- **I24 — The drift hash and the diff never disagree.** A moved hash implies a nameable change, and a nameable change implies a moved hash.
- **I25 — Whether an unknown field is a setting is a hypothesis.** The tool treats it as configuration and reports how many fields are unclassified.
- **I28 — History compares consecutive comparable observations of one address.** A coverage gap widens the bracket and never becomes a value. Without a row identity, only whole-row additions and removals are observable. Individual fields on those rows cannot be claimed or reported as stable.
- **I29 — `diff` and `history` are different measurements.** One is the net difference between two snapshots; the other is every observed transition.

## Testing

`tests/fixtures/` is a capture from one real deployment, rewritten by `tools/redact-fixtures.py` and guarded by `tests/test_fixtures_redacted.py`. Telemetry values are untouched; identifiers are synthetic.

Rules are tested against it and against synthetic inputs, including the cases where a rule must stay quiet and where it must say `Indeterminate`. `tools/mutate.sh` breaks a line of code and reports whether a test notices; a rule is not finished until one does.

The `console` blocks in `README.md` and in the skill's reference pages are generated. `tests/doc_transcripts.rs` builds a small log from a made-up controller, through the same collection and event-sync code `collect` uses, runs the documented commands over it, and fails when a transcript differs from what the binary prints. Nothing in that log was captured from a network.

Checks that scan or enumerate ship with a control that must come back negative. A probe that cannot fail has not been run.
