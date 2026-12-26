//! `uniscope migrate`: idempotent store upgrade and `[capture]` scrub convergence.

use std::process::ExitCode;

use uniscope::log::SCHEMA;
use uniscope::migrate::{MIGRATE_SCHEMA, MigrateReport, migrate_site, resolve_sites_to_migrate};
use uniscope::quiet::sanitize_terminal;

use super::{GlobalArgs, MigrateArgs, default_data_dir, diag, load_ruleset};

pub(crate) fn run(args: MigrateArgs, global: GlobalArgs) -> ExitCode {
    let data_dir = match global
        .data_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_data_dir)
    {
        Ok(d) => d,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };

    let ruleset = match load_ruleset(args.cfg.config) {
        Ok(r) => r,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };

    // Explicit `--site <NAME>` scopes to one site; bare `uniscope migrate`
    // migrates every site directory under `<data_dir>/sites/` so multi-site
    // stores never leave cleartext credentials in a sibling site directory.
    let sites = match resolve_sites_to_migrate(&data_dir, global.site.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };

    let mut site_reports = Vec::with_capacity(sites.len());
    for site in &sites {
        match migrate_site(&data_dir, site, &ruleset, args.dry_run) {
            Ok(rep) => site_reports.push(rep),
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        }
    }

    let report = MigrateReport {
        schema: MIGRATE_SCHEMA,
        dry_run: args.dry_run,
        target_schema: SCHEMA,
        scrub_fingerprint: ruleset.scrub_fingerprint().to_string(),
        sites: site_reports,
    };

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                diag!("uniscope: json serialization failed: {e}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    let action = if report.dry_run {
        "migrate --dry-run (preview — no files modified)"
    } else {
        "migrated store"
    };
    println!(
        "{action}  ·  target schema {}  ·  scrub policy {}",
        report.target_schema,
        sanitize_terminal(&report.scrub_fingerprint)
    );

    let mut any_scrubbed = false;
    for s in &report.sites {
        let from_desc = match (&s.prior_schema, &s.prior_scrub_fingerprint) {
            (Some(ps), Some(fp)) => format!("from schema {ps} ({fp})"),
            (Some(ps), None) => format!("from schema {ps}"),
            (None, _) => "from legacy unstamped store".to_string(),
        };
        println!(
            "  site {} ({})  ·  {}ms",
            sanitize_terminal(&s.site),
            sanitize_terminal(&from_desc),
            s.duration_ms
        );
        println!(
            "    snapshots: {} of {} rewritten  ·  events: {} of {} record(s) scrubbed ({} of {} archive(s) rewritten)",
            s.snapshots_rewritten,
            s.snapshots_total,
            s.event_records_scrubbed,
            s.event_records_total,
            s.archives_rewritten,
            s.archives_total
        );
        if s.collector_runs_scrubbed > 0 || s.temp_files_cleaned > 0 {
            println!(
                "    hygiene: {} collector-run line(s) scrubbed, {} stale temp file(s) removed",
                s.collector_runs_scrubbed, s.temp_files_cleaned
            );
        }
        if !s.withheld_paths.is_empty() {
            let parts: Vec<String> = s
                .withheld_paths
                .iter()
                .map(|(surf, paths)| {
                    format!(
                        "{}: {}",
                        sanitize_terminal(surf),
                        paths
                            .iter()
                            .map(|p| sanitize_terminal(p))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
                .collect();
            println!("    withheld paths: {}", parts.join("  |  "));
        }
        if s.snapshots_rewritten > 0
            || s.event_records_scrubbed > 0
            || s.collector_runs_scrubbed > 0
        {
            any_scrubbed = true;
        }
    }

    if !report.dry_run && any_scrubbed {
        println!(
            "note: filesystem snapshots, backups, and external copies still hold prior bytes; \
             rotate any credential that left this machine."
        );
    }

    ExitCode::SUCCESS
}
