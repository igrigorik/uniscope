# Experiments: predicting a change and grading it

How to turn "I think this will help" into something that can be wrong, and how to read what came of it. The commands and their output are described in [`commands.md`](commands.md#predict-and-grade-record-an-expectation-then-score-it); `predict --help` is the authority on flags.

## The order

`collect`, `predict`, make the change somewhere else, `collect`, `diff`, `grade`.

The first step is the one that gets skipped. A prediction is dated from the newest snapshot in the log, so one written against a stale log is back-dated to it, and its deadline runs from there. It also only attributes changes in windows that begin after it was written.

`uniscope` owns observation and grading, not actuation. Apply the change outside `uniscope` — either manually in the UniFi Console UI, or via [`unifi-mcp`](https://github.com/sirkirby/unifi-mcp) (recommended for an automated agent loop because Ubiquiti's official Integration API leaves per-AP radio settings read-only, whereas `unifi-mcp` safely read-modify-writes the private Session API behind preview confirmation; Terraform or staged browser UI also work) — then wait ~60s for reprovisioning (longer on DFS channels) and run `collect` + `diff` to confirm only the claimed path moved.

## What counts as a prediction

Three things, written down before the change:

- what is expected to move,
- by how much, and
- by when it will be known.

"Retries should improve" cannot be wrong, so it is not a prediction. "The median retry share on this access point should fall below X within a day, and if it has not, this diagnosis was wrong" is one.

Doing nothing needs the same commitment: "I expect this to stay between X and Y over the next N hours; if it moves outside that, my reading was wrong."

## Recording one

Always run `predict --dry-run` first and read every field. The ledger has no edit and no delete. A dry run records nothing: until the command has been run without `--dry-run`, say the prediction was previewed, not recorded.

**Use a metric the build has — and scan subjects in one call.** `--expect-metric` takes only names listed by `series --list-metrics` (never a `check` rule name; on UniFi Network 11.x where `ap.tx_retry_pct` returns zero rows, use `radio.tx_retry_pct` or `radio.airtime_not_self_pct` on `<mac>:<radio_name>`). Before picking `--expect-subject` or running `predict --dry-run`, run `uniscope series --metric <METRIC> --since 7d` (without `--subject`) to screen active subjects by usable sample count, `Q25`, `MEDIAN`, `Q75`, `P90`, `IQR`, and latest point timestamp (`LAST_POINT`) in one table — separating high-sample subjects from a client seen twice or a dead controller surface without per-client trial-and-error probes (inspect the full `series` when you need to distinguish even spacing from a short burst).

**Predict directional movement when the outcome is a metric; use an explicit guardrail when it is not.**
- When the expected improvement IS measured by a `series` metric (for example, moving off a contested channel to lower `client.tx_retry_pct`), set `--expect-*` **outside the baseline value of the chosen statistic** (whether `median`, `p90`, or `p10`) so an unchanged statistic misses the target rather than confirming on a no-op.
- When the primary outcome is NOT a `series` metric (for example, clearing `roaming.client_ping_pong` or `governance.tx_power_band_imbalance`, which are evaluated via `check` and `inspect`), **do not substitute a loosely related proxy metric and pretend it measures the fix** — instead, state the `check`/`inspect` outcome in `--hypothesis` and use `--expect-*` as an explicit non-regression guardrail on an at-risk subject (such as verifying the weakest 2.4 GHz edge client's retry rate or signal does not degrade after lowering 2.4 GHz TX power). Remember when grading a guardrail that `CONFIRMED` with `claim NOT observed` means the statistic met its bound, but the log did not establish that the intended setting was applied — so the guardrail has not been tested under the new setting.

**Pick the statistic that matches the claim.** `median` for typical behaviour. A tail statistic (`p90`, `max`) when the claim is that the bad moments improve and the typical case stays as it was.

**Size the bound against the metric's own spread.** `predict` prints the full-log baseline quartiles and — whenever the trailing `--by` window holds usable samples whose count differs from the full-log baseline — the trailing `--by` window's quartiles as well, warning if the subject had zero or too few samples in the trailing window. A target far outside anything the subject has done, or a band much wider than the metric's normal movement, gives a prediction that tells you little whichever way it lands. Look at what the subject has actually done before committing.

**Name the configuration you will change (when changing a controller setting).** `--claim-surface`, `--claim-entity` and `--claim-path` say which controller setting (`diff`-tracked configuration path) the record is about; `grade` later reports whether that setting was seen to move, distinguishing a wrong idea from a setting change that never ran. Telemetry fields (such as `uplink.type` or `uptime`) are not settings and are refused. For physical or external actions outside controller config (swapping a patch cable, relocating an AP, turning off a non-UniFi transmitter), control subjects, or do-nothing predictions, **omit `--claim-*`** and grade on `--expect-*`.

- The three parts are separate fields. `diff` prints `stat_device[Office AP].port_table[5].name` as one string, and that whole string is not a path. Take `surface`, `entity` and `path` from `diff --json`.
- For a setting that has not changed yet, and so has never appeared in `diff`, get the entity identifier from `inspect <view> --json` or from `history <surface>*`. Only paths already present in the newest snapshot are claimable (for example, a radio on `tx_power_mode = "auto"` may omit `tx_power` until `"custom"` mode is set, so claim `radio_table[wifi0].tx_power_mode`).

**Record a control — and never stretch its band post-hoc to hide fresh drift.** If the prediction is that a touched access point improves, record a second prediction that an untouched stationary subject does not move, linked with `--control-of <PREDICTION_ID>` and with no claim attached. The confound is then on the ledger: a shift that affected everything cannot be credited to the change. Set the control band from calm baseline dispersion before the experiment; if a prior control subject has recently drifted outside its band, treat that excursion as an active environmental confound and either choose a different stable control on structural criteria over a longer window (such as 7d, noting regression-to-the-mean risk if selected on short-term calm) or wait/re-baseline over a stated window rather than widening the gate to absorb the drift.

**One coherent change is one experiment.** A plan across several devices made for one reason is one experiment, even when it touches many fields, and its control belongs to it. Two unrelated changes at once are two experiments, and you will not be able to tell which one worked.

## Reading the result

`grade` settles predictions and is the only way to read the ledger. With no arguments it lists pending predictions, and settled ones that were recorded in the 30 days before the newest snapshot, with lifetime totals. An older record that has settled is not in that list: `--all` lists every one, and `--id` selects one.

**When someone returns about an earlier suggestion, open the ledger first.** Find out what was predicted and what came of it before anything else.

**`PENDING` is not `INDETERMINATE`.** The first says wait. The second says the evidence never arrived, and gives the reason.

**A refuted prediction has two possible causes, and they call for opposite responses.** Either the idea was wrong, or the experiment never ran. Read the `claim` line before treating a refutation as evidence against the idea:

- `claim observed`: the named setting changed after the record. `grade` does not check what it changed to, so confirm with `history` that it holds the value that was intended. If it does, the refutation is about the idea.
- `claim NOT observed in history`: the setting was never seen to change across the checked snapshots. A third variation on the same idea would be built on nothing — and any paired control's `CONFIRMED` result adds no evidence about the hypothesis either, showing only that the control stayed within its bound while the log did not establish that the intended setting was applied.
- No claim on the record: expected for do-nothing, control, and physical/external interventions (confirm externally whether a physical change was applied); for controller setting changes, always attach `--claim-*` so the log can verify the edit ran.

`diff` alone can miss a change that was later undone. `history` and the `claim` line do not.

**A confirmation is not proof of cause.** It says the metric did what was written down in advance. Whether the change caused it depends on the control, and on whether anything else changed in the same window. `diff` over the window shows that.

**Repeated refutations mean stepping back.** Revisit the idea, the bound, whether the change was applied as intended, and the confounds, before trying a similar change again.

**Read the track record before predicting again.** Look at the bounds and the mix of outcomes, not only the number confirmed. Easy predictions inflate a success count.

## A change that was already made

A change becomes gradeable when someone writes down, in advance, what they expect to move and by how much. If nobody did, it cannot be graded. It can only be described. Choosing a before and after window once the outcome is known fits a story to whichever number moved.

So: say that plainly, reconstruct what changed with `diff` and `history`, name the confounds, and record a prediction now so that the next change can be answered.

**Before and after needs more than two numbers.** A day has structure: traffic, occupancy, neighbors. An hour after a change compared with an hour before it measures the time of day at least as much as the change. Two things help:

- matched periods on each side, and
- a control subject the change did not touch. If untouched access points moved too, a shared cause is still possible, and so is spillover from the change itself. If only the touched one moved, that supports a local effect without establishing it.

Say which of those you have. `diff --with-metrics` shows before-and-after medians beside a change; its windows are not matched, and it says so.

## Costly or irreversible actions

Buying hardware, pulling cable or replacing a device is not a reversible experiment, and is held to a stricter bar. Name the measurement that justifies it and which of the possible causes it would address. If a finding lists five explanations and the purchase fixes one, say so in those terms.

When the question is what a fix costs, list the candidate actions from cheapest up, each with the cause it addresses and what would prove it wrong. The cheapest action with a live falsifier goes first. It is often not the one the loudest finding points at.
