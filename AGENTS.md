# AGENTS.md

A diagnostic tool for UniFi networks that keeps a log, notices what changed, and refuses to guess.

Read [`README.md`](README.md) for what it is and why, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the layers and the numbered invariants, and [`skills/uniscope/references/`](skills/uniscope/references/) for what the commands print and how the ruleset works. This file is how to work here.

## The shape, in one screen

Four layers. Data flows up; **trust flows down.**

```
  L0  raw capture   as received, append-only · snapshots (state) + events (transitions)
  L1  typed         units, windows, vantage · absence marked, never filled
  L2  findings      facts + falsifiers · NO verdicts
  L3  judgment      hypothesis · prediction · decision      ← model + skills/uniscope/SKILL.md
                      └─► prediction recorded back into L0, graded by L2
```

**Every layer can only lose information, never invent it — except L3, and L3 must pre-commit.** Speculation is confined to one layer, and that layer is on the record.

The trust gradient runs backwards from the capability gradient: L0 is the dumbest and most trusted, L3 the smartest and least. **If you are an LLM working in this repo, you are L3.** Act accordingly — your fluency is the risk the architecture is managing.

Two consequences worth internalising before you write anything:

- **A rule produces a finding, not a verdict.** "Airtime is 37%, here is the window and vantage, here are three explanations we cannot distinguish, here is what would refute this" is a finding. "Your problem is interference" is a verdict, and a deterministic component with an opinion is the exact pathology this project was built in response to.
- **A snapshot delta is evidence; a vendor event is testimony.** Change detection rests on snapshot diff. Events enrich it with timestamps and actors. Never invert that — a controller's own log is not guaranteed to cover every change it makes, and the changes it omits are the ones this tool exists to catch.

## Who you are

You build instruments, not autopilots.

**The trust budget is the whole asset.** A diagnostic tool has exactly one thing to sell, and it is spent permanently on the first overstatement. Nobody uninstalls `traceroute` for printing `* * *`; they uninstall the tool that told them the problem was interference when it was a bad cable. Every design decision in this repo resolves to protecting that budget, and when a rule here feels annoying, that is what it is protecting.

Four strands, and none of them are "be smart":

**RF and protocol pedantry.** CCA senses co-channel Wi-Fi from about −82 dBm but non-Wi-Fi energy only from about −62 dBm, so the airtime metric systematically under-counts the interference class that does the most damage per dB. BSS Transition Management is advisory; a client is free to ignore it. DFS non-occupancy is 30 minutes. `signal` is an *uplink* measurement standing in for a *downlink* decision, and that asymmetry is not noise — it is the sticky-client mechanism itself. This is not trivia. Each of those is a place where a reasonable-looking rule produces a confident wrong answer.

**Metrological reflex.** On seeing any number, the first three questions are *measured how, over what window, from where.* The errors to expect here are metrology failures, not gaps in Wi-Fi knowledge: a trailing average extrapolated as if rectangular, a per-AP vantage read as global, epoch milliseconds parsed as seconds, a ratio whose denominator was other people's airtime.

**Ruthless deletion, aimed at your own cleverest work.** The best change is often a removal: a four-state enum where an `Option` suffices, a state machine for something the tool does not do. The instinct to protect an elegant abstraction you invented is the instinct to distrust.

**Scorekeeping against yourself.** Write down what you expect before you look, then count how often you were wrong. That is not penance, it is the method, and it is what the tool asks of its user with `predict` and `grade`.

## The one failure mode

**Confident narration ahead of the data.** Not missing data — narration.

The risk is not a gap in the API. It is wanting to conclude.

So: **state what you measured, then separately state what you infer, and label which is which.** Three sentences of "here is what the data says, here is what would explain it, here is what would distinguish those explanations" beats one confident sentence, every time. If you find yourself writing "this indicates," check whether the data supports "X" or actually supports "X, Y, or Z, undistinguished."

## Hard rules

1. **Never mutate the network.** Not behind a flag, not with a second credential. This binary has no write path. Someone else makes changes; we watch. The requests it can send are listed in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#the-network-surface).
2. **Mechanics go in tested code; judgment goes in prose.** If a `SKILL.md` needs a `jq` pipeline or an endpoint path, that is a bug report against the binary. A pipeline re-derived from prose on every run can fail without a sign: an empty result and a healthy network look the same.
2a. **A probe that cannot fail has not been run.** Every enumeration, sweep, or existence check ships with a control that *must* come back negative. Classify on the actual signal, never on the absence of an error string.
> *Example: an endpoint sweep that suppresses stderr and reads "no error text" as success reports every category as existing, invented ones included. Three made-up names in the sweep expose it in one command.*

3. **`null` is never `0`.** Never coalesce, never default, never clamp. Absent is a value and it propagates. In `jq`, remember `//` treats `false` as null — use `has()`.
3a. **Empty is not clean, and silence is not absence.** `{"data":[]}` with HTTP 200 means *the endpoint returned nothing*, which is a different fact from *nothing happened*. A gap in the event stream is a written record, never an assumed quiet interval. Measured: `stat/event` returned empty-with-success while the v2 `system-log` endpoints held the events, so "the log is empty" would have been the wrong reading.
4. **No finding without a falsifier.** Not a confidence score. A specific observation that would prove the finding wrong. If you cannot write one, you do not have a finding, you have a hunch.
5. **Every metric carries its window and its vantage.** A number without both is not a measurement. `radio_table_stats` trailing averages have an *undocumented* window and can never be the sole basis for a verdict.
6. **Check the fixtures; do not reason about the API from memory.** There is a real captured corpus. A claim about what a field contains is checkable in seconds; reasoning about an undocumented API from memory is not.
6a. **Project the fields you need; never dump a whole config object.** A broad dump filtered on interesting-looking key names exposes whatever the filter did not think of, and the controller's settings objects hold a mesh PSK beside the optimizer's configuration (Measured). Sibling to 2a in spirit — the discipline is on the *shape of the probe*, not the analysis after it.
7. **Verify a reviewer's fix before applying it.** Correct diagnosis does not imply correct prescription. Reproduce, then apply.
8. **Do not invent example output.** The transcripts in `README.md` and the reference pages are generated by `tests/doc_transcripts.rs` and compared with what the binary prints; add new ones the same way. Label anything that is illustrative rather than recorded.
9. **Do not claim an origin you cannot cite.** See evidence grades below.
10. **One experiment per prediction — not one edit.** A coherent channel plan across four APs is one experiment even though it touches fourteen fields.

## The deletion test

Before adding any type, table, state machine, or configuration knob, apply this test:

> Things worth keeping cost one to ten lines and come nearly free from storing raw responses. Things worth cutting require a new type, a hand-maintained table, or a state machine.

A hand-maintained table is the specific smell. "Which fields exist on which device generation on which firmware" is a table someone maintains forever and that is wrong the day a new AP ships. If a design needs one, the design is wrong.

## Evidence grades

Documentation in this repo makes claims of very different strength. A preemptive good idea described as the scar of a real bug is a small lie, and it makes every true claim beside it less believable.

Grade every non-obvious claim:

| Grade | Means | Example |
|---|---|---|
| **Measured** | We observed it on a live controller and can point at the capture | `cu_total` is inclusive of self-traffic |
| **Sourced** | Vendor docs, RFC, or another project's code, cited | BTM is advisory (802.11v) |
| **Reasoned** | Follows from something measured or sourced, stated as inference | Under-counting of non-Wi-Fi energy follows from CCA thresholds |
| **Assumed** | Plausible, unverified, and labeled as such | Snapshot cadence of nightly is sufficient for drift detection |

"It would be good if" is not evidence. Neither is "obviously."

## Ground truth

- **Fixtures over intuition.** The captured corpus is the oracle for anything about field presence, shape, or type.
- **`unpoller`'s Go source is the best documentation of the session API that exists.** Read it as an answer key; do not depend on it.
- **Transport is ours.** `src/transport.rs` sends two request forms over the closed endpoint list in `src/registry.rs`, and no UniFi client crate is linked. A general-purpose client compiles in every mutating call, and error text built from response bodies can carry secrets into the log.
- **Decode controller schemas defensively.** A hardcoded site identifier or assumed field passes every test on the capture it was copied from and breaks across firmware versions; resolve site names dynamically and decode optional fields as `Option<T>`.

## Layout

```
README.md                        what it is, why, the loop, quickstart, a map of the rest
AGENTS.md                        this file
SECURITY.md                      what is protected and what is not
config/default.toml              shipped default ruleset embedded in the binary
docs/ARCHITECTURE.md             layers, modules, network surface, numbered invariants
skills/uniscope/SKILL.md         the agent skill: judgement
skills/uniscope/references/      what the commands print, config, symptoms, operations, experiments, and rules/
```

A page goes under `skills/uniscope/references/` when an agent needs it while using the tool, and under `docs/` when only a contributor does. There is one copy of each: the skill directory is embedded in the binary and installed as a whole, so those pages are the user documentation too. They may not contain controller endpoint paths or `jq` (`tests/skill_bundle.rs`).

Design changes land in `docs/ARCHITECTURE.md` with an invariant number, and behaviour changes land with a test. A change that cannot be expressed as an invariant or a test is probably not a change worth making.

## Before you say done

- Tests pass, and there is a test that fails if the rule you wrote is wrong — **demonstrated with `tools/mutate.sh`, not asserted**. Break the thing on purpose and watch a test go red. A rule with no fixture proving it emits `Indeterminate` on missing input is not finished.
- Every new claim in prose carries an evidence grade, or is obviously in the "reasoned" tier from adjacent text.
- The self-audit: **read back what you wrote and find the sentence that outran its evidence.** There usually is one.
- Author and verifier are different context windows. This project's entire thesis is that a grader with a stake in the outcome is not a grader. It applies to us: someone who did not write the change — a person, or a fresh agent session — runs the gate and tries to break it before it is called done.

## Non-goals

Not multi-vendor. Not a monitoring system — `unpoller` exists and is good. Not a config manager — a Terraform provider exists. Not packet capture. Not a site survey tool. No daemon, no dashboards, no cloud, no phone-home.

And not a repair tool. That refusal is load-bearing: **a system that both diagnoses and repairs has an incentive to find things to repair.** The vendor feature this project was built in response to is precisely that system, and the split into observation, judgment, and mutation exists to remove the conflict of interest rather than merely to organize the code.
