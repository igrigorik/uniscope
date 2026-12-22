//! `config`: discover, inspect defaults for, or initialize the user's
//! `config.toml` overlay (`[controller]` defaults and ruleset overrides).

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

use uniscope::ruleset::{EMBEDDED_DEFAULT, Ruleset};
use uniscope::transport::controller_base_url;

use super::diag;
use super::{
    ConfigArgs, ConfigCommand, ConfigInitArgs, ConfigPathArgs, GlobalArgs, resolve_config_path,
};

pub(crate) fn run(args: ConfigArgs, global: GlobalArgs) -> ExitCode {
    match args.command {
        ConfigCommand::Path(p) => run_path(p),
        ConfigCommand::Defaults(_) => run_defaults(),
        ConfigCommand::Init(init) => run_init(init, global),
    }
}

fn run_path(args: ConfigPathArgs) -> ExitCode {
    match resolve_config_path(args.config) {
        Ok(Some(path)) => {
            println!("{}", path.display());
            ExitCode::SUCCESS
        }
        Ok(None) => {
            diag!(
                "uniscope: could not determine default config path \
                 (no home/config directory environment variable is set); pass --config <PATH>"
            );
            ExitCode::from(2)
        }
        Err(e) => {
            diag!("uniscope: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_defaults() -> ExitCode {
    print!("{EMBEDDED_DEFAULT}");
    ExitCode::SUCCESS
}

fn run_init(args: ConfigInitArgs, global: GlobalArgs) -> ExitCode {
    let target = match resolve_config_path(args.config) {
        Ok(Some(p)) => p,
        Ok(None) => {
            diag!(
                "uniscope: could not determine default config path \
                 (no home/config directory environment variable is set); pass --config <PATH>"
            );
            return ExitCode::from(2);
        }
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };

    if target.exists() && !args.force {
        diag!(
            "uniscope: {} already exists (pass --force to overwrite)",
            target.display()
        );
        return ExitCode::from(2);
    }

    // Validate the controller URL eagerly before rendering so rejected URLs
    // (including `http://` or embedded credentials) never reach disk and
    // never echo credentials in errors.
    let controller_url = match args.controller.as_deref() {
        Some(raw) => match controller_base_url(raw, false) {
            Ok(uri) => Some(uri.to_string().trim_end_matches('/').to_string()),
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let content = render_starter_config(
        controller_url.as_deref(),
        args.platform.as_deref(),
        args.tls_insecure,
        args.timeout_secs,
        args.profile.as_deref(),
        global.site.as_deref(),
    );

    // Round-trip through the real ruleset parser+validator in memory so
    // `config init` can never write a file that `uniscope` itself would reject.
    if let Err(e) = Ruleset::parse_overlay_str(&content, &target.display().to_string()) {
        diag!("uniscope: {e}");
        return ExitCode::from(2);
    }

    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty())
        && let Err(e) = fs::create_dir_all(parent)
    {
        diag!("uniscope: could not create {}: {e}", parent.display());
        return ExitCode::FAILURE;
    }

    if let Err(e) = write_file_atomic(&target, content.as_bytes()) {
        diag!("uniscope: could not write {}: {e}", target.display());
        return ExitCode::FAILURE;
    }

    println!("wrote {}", target.display());
    if controller_url.is_some() {
        println!("next: run `uniscope doctor --controller` to verify credentials and connectivity");
    } else {
        println!("next: edit {} or run `uniscope doctor`", target.display());
    }
    ExitCode::SUCCESS
}

/// Render a commented starter `config.toml`. When any controller option is
/// given, an active `[controller]` table is emitted; otherwise a commented
/// template is written so the file is immediately valid.
fn render_starter_config(
    url: Option<&str>,
    platform: Option<&str>,
    tls_insecure: bool,
    timeout_secs: Option<u64>,
    profile: Option<&str>,
    site: Option<&str>,
) -> String {
    let mut out = String::from(
        "# uniscope configuration overlay.\n\
         # API keys are never stored here; set UNIFI_API_KEY or use the macOS Keychain.\n\
         # Inspect the embedded ruleset defaults with `uniscope config defaults`.\n\n",
    );

    let has_controller = url.is_some()
        || platform.is_some()
        || tls_insecure
        || timeout_secs.is_some()
        || profile.is_some()
        || site.is_some();

    if has_controller {
        out.push_str("[controller]\n");
        if let Some(u) = url {
            out.push_str(&format!("url = {}\n", toml_basic_string(u)));
        }
        if let Some(p) = platform {
            out.push_str(&format!("platform = {}\n", toml_basic_string(p)));
        }
        if tls_insecure {
            out.push_str("tls_insecure = true\n");
        }
        if let Some(t) = timeout_secs {
            out.push_str(&format!("timeout_secs = {t}\n"));
        }
        if let Some(p) = profile {
            out.push_str(&format!("profile = {}\n", toml_basic_string(p)));
        }
        if let Some(s) = site {
            out.push_str(&format!("site = {}\n", toml_basic_string(s)));
        }
    } else {
        out.push_str(
            "# [controller]\n\
             # url = \"https://192.168.1.1\"\n\
             # tls_insecure = true      # common for self-signed UniFi OS certs\n\
             # platform = \"unifi-os\"    # or \"classic\" for self-hosted controllers\n\
             # timeout_secs = 30\n\
             # profile = \"default\"      # macOS Keychain account prefix\n\
             # site = \"default\"         # optional default --site for multi-site controllers\n",
        );
    }

    out.push_str(
        "\n\
         # Local retention defaults used by `uniscope prune` (`collect` never deletes):\n\
         #\n\
         # [retention]\n\
         # snapshots = \"365d\"\n\
         # events = \"365d\"\n\
         \n\
         # Ruleset overrides (optional — deltas over `uniscope config defaults`):\n\
         #\n\
         # [[context]]\n\
         # match = \"02:00:00:00:00:04\"\n\
         # text = \"Mesh child, no ethernet available; wireless backhaul is deliberate.\"\n\
         # accepted = true\n\
         #\n\
         # [[quiet]]\n\
         # match = \"stat_device[*].led_override*\"\n\
         # why = \"LED fields churn when opening the device panel.\"\n\
         # expires = \"2027-01-01\"\n\
         #\n\
         # [thresholds]\n\
         # ap_retry_pct = 15.0\n\
         #\n\
         # [classify.stat_device]\n\
         # also_telemetry = [\"some_new_counter\"]\n",
    );
    out
}

/// Escape `s` as a TOML basic string (`"..."`).
fn toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_file_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let parent = dest.parent().ok_or_else(|| {
        std::io::Error::new(ErrorKind::InvalidInput, "destination has no parent dir")
    })?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_config_round_trips_both_empty_and_populated() {
        let empty = render_starter_config(None, None, false, None, None, None);
        let rs_empty = Ruleset::parse_overlay_str(&empty, "starter").unwrap();
        assert_eq!(rs_empty.controller, Default::default());
        assert_eq!(
            rs_empty.fingerprint(),
            Ruleset::embedded().unwrap().fingerprint()
        );

        let populated = render_starter_config(
            Some("https://192.168.1.1"),
            Some("classic"),
            true,
            Some(45),
            Some("lab"),
            Some("Home \"Main\""),
        );
        let rs_pop = Ruleset::parse_overlay_str(&populated, "starter").unwrap();
        assert_eq!(
            rs_pop.controller.url.as_deref(),
            Some("https://192.168.1.1")
        );
        assert_eq!(rs_pop.controller.platform.as_deref(), Some("classic"));
        assert_eq!(rs_pop.controller.tls_insecure, Some(true));
        assert_eq!(rs_pop.controller.timeout_secs, Some(45));
        assert_eq!(rs_pop.controller.profile.as_deref(), Some("lab"));
        assert_eq!(rs_pop.controller.site.as_deref(), Some("Home \"Main\""));
        assert_eq!(
            rs_pop.fingerprint(),
            Ruleset::embedded().unwrap().fingerprint(),
            "[controller] must not move the ruleset fingerprint"
        );
    }
}
