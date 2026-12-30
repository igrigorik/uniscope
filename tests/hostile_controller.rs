//! What a hostile or broken controller can make `uniscope` do.
//!
//! Every test here runs the real binary against a loopback server. The
//! controller is not trusted: it is the one input an attacker on the network
//! path controls when TLS verification is off, and the one a buggy firmware
//! controls always. Three promises are checked end to end:
//!
//!   - a site name from the controller cannot write outside the data root or
//!     alter a request path;
//!   - nothing the controller sends back in an error can put the API key into
//!     output or into a stored artifact, and a key sent back as ordinary data
//!     stays out of diagnostics, the run record and the `doctor` report; and
//!   - control characters from the controller do not reach the terminal.

use std::fs;
use std::path::Path;

use serde_json::json;

mod common;
use common::{SeenRequest, fake_controller, tree, unique_scratch};

// Letters and digits only, like a real key: such a value also fits the shape
// of a controller error code (`api.err.<name>`), a site name and a hostname.
const KEY: &str = "CANARYapikey0123456789";

fn ok(body: serde_json::Value) -> (u16, Vec<u8>) {
    (200, body.to_string().into_bytes())
}

fn sites(names: &[(&str, &str)]) -> serde_json::Value {
    let rows: Vec<_> = names
        .iter()
        .map(|(name, desc)| json!({"name": name, "desc": desc}))
        .collect();
    json!({"meta": {"rc": "ok"}, "data": rows})
}

struct Run {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run(base: &str, data_dir: &Path, args: &[&str]) -> Run {
    let mut full = vec![args[0], "--controller", base, "--allow-insecure-http"];
    full.extend_from_slice(&args[1..]);
    let out = common::uniscope()
        .args(full)
        .args(["--platform", "classic", "--timeout-secs", "5", "--data-dir"])
        .arg(data_dir)
        .env("UNIFI_API_KEY", KEY)
        .output()
        .expect("binary runs");
    Run {
        code: out.status.code(),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn a_site_name_from_the_controller_cannot_leave_the_data_root_or_reach_a_url() {
    let scratch = unique_scratch("hostile-site");
    let data_dir = scratch.join("data");
    let absolute = scratch.join("abs-escape").to_string_lossy().to_string();

    for name in [
        "../../escape",
        absolute.as_str(),
        "..",
        "a/b",
        "a\\b",
        "x?y=1",
        "x#frag",
        "x%2fy",
        ".hidden",
        "trailing.",
        "--tls-insecure",
        "NUL",
        "two words",
        "esc\u{1b}[31m",
        "",
    ] {
        let owned = name.to_string();
        let (base, seen) = fake_controller(move |req: &SeenRequest| {
            if req.path.ends_with("/api/self/sites") {
                ok(sites(&[(owned.as_str(), "x")]))
            } else {
                ok(json!({"meta": {"rc": "ok"}, "data": []}))
            }
        });
        let before = tree(&scratch);
        let result = run(&base, &data_dir, &["collect", "--snapshot", "--events"]);

        assert_eq!(result.code, Some(1), "site {name:?} was not refused");
        assert!(
            contains(&result.stderr, "invalid site name"),
            "site {name:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            tree(&scratch),
            before,
            "site {name:?} created something on disk"
        );
        let paths: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path.clone())
            .collect();
        assert_eq!(
            paths,
            ["/api/self/sites"],
            "site {name:?} reached a request path"
        );
    }

    // Control: an ordinary name is accepted by the same harness, writes only
    // under the data root, and is the name that appears in request paths.
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            ok(sites(&[("default", "Default")]))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    let result = run(&base, &data_dir, &["collect", "--snapshot"]);
    assert_eq!(
        result.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let written = tree(&scratch);
    assert!(
        written.iter().all(|p| p.starts_with("data/")),
        "wrote outside the data root: {written:?}"
    );
    assert!(
        written
            .iter()
            .any(|p| p.starts_with("data/sites/default/snapshots/") && p.ends_with(".json.zst")),
        "{written:?}"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|r| r.path == "/api/s/default/stat/device"),
        "the resolved site did not reach a request path"
    );
    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn an_api_key_sent_back_as_data_stays_out_of_the_error_and_the_run_record() {
    let scratch = unique_scratch("hostile-reflect");
    let data_dir = scratch.join("data");

    // One ordinary run first, so there is a logged site to record a failure in.
    let (base, _) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            ok(sites(&[("default", "Default")]))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    let first = run(&base, &data_dir, &["collect", "--snapshot"]);
    assert_eq!(
        first.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Now a well-formed, successful site list that carries the key as a site
    // description and as a site name. Two sites and no `--site` is an error
    // that lists them, so the key is on its way into the message.
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            ok(sites(&[("first", KEY), (KEY, "Second Site")]))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    let result = run(&base, &data_dir, &["collect", "--snapshot"]);
    assert!(
        seen.lock().unwrap().iter().any(|r| r.headers.contains(KEY)),
        "harness: the key never reached the controller"
    );
    assert_eq!(result.code, Some(1));
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    assert!(!contains(&result.stdout, KEY), "key on stdout");
    assert!(!stderr.contains(KEY), "key on stderr: {stderr}");
    // The message was produced, names what it could, and marks what it removed.
    assert!(stderr.contains("controller has 2 sites"), "{stderr}");
    assert!(stderr.contains("Second Site"), "{stderr}");
    assert!(stderr.contains("<api-key>"), "{stderr}");

    let runs = fs::read_to_string(data_dir.join("sites/default/collector_runs.jsonl")).unwrap();
    assert!(!runs.contains(KEY), "key in the run record: {runs}");
    let last: serde_json::Value = serde_json::from_str(runs.lines().last().unwrap()).unwrap();
    assert_eq!(last["ok"], false, "{runs}");
    assert!(
        last["error"].as_str().unwrap().contains("<api-key>"),
        "the failure was recorded without its text: {runs}"
    );

    // The key as the only site's name would become a directory and a request
    // path. It is refused before either exists.
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            ok(sites(&[(KEY, "Only Site")]))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    let fresh = scratch.join("fresh");
    for dir in [&data_dir, &fresh] {
        let before = tree(&scratch);
        let result = run(&base, dir, &["collect", "--snapshot", "--events"]);
        let stderr = String::from_utf8_lossy(&result.stderr).to_string();
        assert_eq!(result.code, Some(1), "{stderr}");
        assert!(
            !contains(&result.stdout, KEY) && !stderr.contains(KEY),
            "{stderr}"
        );
        assert!(stderr.contains("name contains this API key"), "{stderr}");
        let after = tree(&scratch);
        assert!(!after.iter().any(|p| p.contains(KEY)), "{after:?}");
        // Nothing new on disk at all in a fresh data directory; an existing
        // one gains only the run record's new line.
        assert_eq!(after, before, "{dir:?}");
    }
    assert!(
        !seen.lock().unwrap().iter().any(|r| r.path.contains(KEY)),
        "the key reached a request path"
    );
    let runs = fs::read_to_string(data_dir.join("sites/default/collector_runs.jsonl")).unwrap();
    assert!(!runs.contains(KEY), "{runs}");
    assert!(
        runs.lines()
            .last()
            .unwrap()
            .contains("name contains this API key"),
        "{runs}"
    );

    // `doctor` prints a report people paste into issues.
    let (base, _) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            ok(sites(&[("first", KEY), (KEY, "Second Site")]))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    for extra in [&["doctor"][..], &["doctor", "--json"][..]] {
        let result = run(&base, &data_dir, extra);
        let stdout = String::from_utf8_lossy(&result.stdout).to_string();
        assert!(!stdout.contains(KEY), "{stdout}");
        assert!(!contains(&result.stderr, KEY));
        assert!(stdout.contains("controller has 2 sites"), "{stdout}");
        assert!(stdout.contains("<api-key>"), "{stdout}");
    }
    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn an_api_key_echoed_in_an_error_response_reaches_no_output_and_no_file() {
    let scratch = unique_scratch("hostile-echo");
    let data_dir = scratch.join("data");
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            return ok(sites(&[("default", "Default")]));
        }
        // Reflect the request headers, API key included, four different
        // ways: inside a field shaped like the controller's own error code, a
        // server error, a client error, and a success that is not JSON.
        let echo = format!("upstream said: {}", req.headers).into_bytes();
        if req.path.ends_with("/stat/device") {
            let code = format!(r#"{{"meta":{{"rc":"error","msg":"api.err.{KEY}"}},"data":[]}}"#);
            (401, code.into_bytes())
        } else if req.path.contains("/stat/") {
            (500, echo)
        } else if req.path.contains("/rest/") {
            (403, echo)
        } else {
            (200, echo)
        }
    });
    let result = run(&base, &data_dir, &["collect", "--snapshot", "--events"]);

    // The controller did receive the key, so there was something to leak.
    assert!(
        seen.lock().unwrap().iter().any(|r| r.headers.contains(KEY)),
        "harness: the key never reached the controller"
    );
    assert!(!contains(&result.stdout, KEY), "key on stdout");
    assert!(!contains(&result.stderr, KEY), "key on stderr");

    let mut decoded_snapshots = 0;
    let mut saw_recorded_failure = false;
    for rel in tree(&data_dir) {
        if rel.ends_with('/') {
            continue;
        }
        let raw = fs::read(data_dir.join(&rel)).unwrap();
        let bytes = if rel.ends_with(".zst") {
            decoded_snapshots += 1;
            zstd::decode_all(raw.as_slice()).expect("snapshot decompresses")
        } else {
            raw
        };
        assert!(!contains(&bytes, KEY), "key stored in {rel}");
        saw_recorded_failure |= contains(&bytes, "HTTP 500 Internal Server Error");
    }
    // The search above must have been able to find something: a snapshot was
    // written, decoded, and holds the recorded failure text.
    assert_eq!(decoded_snapshots, 1, "{:?}", tree(&data_dir));
    assert!(
        saw_recorded_failure,
        "the failed fetches were not recorded in any artifact"
    );
    assert!(
        tree(&data_dir)
            .iter()
            .any(|p| p.ends_with("collector_runs.jsonl")),
        "{:?}",
        tree(&data_dir)
    );
    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn control_characters_from_the_controller_are_escaped_on_the_terminal() {
    let scratch = unique_scratch("hostile-escape");
    let data_dir = scratch.join("data");
    let hostile = "\u{1b}[31mRED\u{1b}[0m \u{202e}reversed\rover\u{7}";
    let (base, _) =
        fake_controller(move |_req: &SeenRequest| ok(sites(&[("a", hostile), ("b", "Second")])));

    // Two sites and no --site: both verbs list the options, descriptions included.
    for args in [vec!["collect", "--snapshot"], vec!["doctor"]] {
        let result = run(&base, &data_dir, &args);
        assert_eq!(result.code, Some(1), "{args:?}");
        for stream in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(
                !text.contains('\u{1b}')
                    && !text.contains('\u{202e}')
                    && !text.contains('\r')
                    && !text.contains('\u{7}'),
                "{args:?}: raw control character on the terminal: {text:?}"
            );
        }
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            shown.contains("\\x1b[31mRED") && shown.contains("\\u{202e}reversed"),
            "{args:?}: the description was dropped rather than escaped: {shown}"
        );
    }
    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn a_controller_url_with_credentials_is_refused_without_being_repeated() {
    let scratch = unique_scratch("hostile-userinfo");
    let url = "https://audituser:auditpass@127.0.0.1:9";
    for args in [
        vec!["collect", "--controller", url, "--snapshot"],
        vec!["doctor", "--controller", url],
        vec!["doctor", "--controller", url, "--json"],
    ] {
        let out = common::uniscope()
            .args(&args)
            .arg("--data-dir")
            .arg(scratch.join("data"))
            .env("UNIFI_API_KEY", KEY)
            .output()
            .expect("binary runs");
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert!(
            !shown.contains("auditpass") && !shown.contains("audituser"),
            "{args:?} repeated the credentials: {shown}"
        );
        assert!(
            shown.contains("credentials in the URL are not supported"),
            "{args:?}: {shown}"
        );
    }
    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn hostile_integration_sites_fallback_cannot_escape_or_echo_api_key() {
    let scratch = unique_scratch("hostile-integration-fallback");
    let data_dir = scratch.join("data");

    // 1. Path traversal in `internalReference` is refused before any sited request or write.
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            (401, Vec::new())
        } else if req.path.starts_with("/integration/v1/sites") {
            ok(json!({
                "offset": 0,
                "limit": 200,
                "count": 1,
                "totalCount": 1,
                "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": "../../escape", "name": "Default"}]
            }))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    let before = tree(&scratch);
    let result = run(&base, &data_dir, &["collect", "--snapshot"]);
    assert_eq!(result.code, Some(1));
    assert!(contains(&result.stderr, "invalid site name"));
    assert_eq!(tree(&scratch), before);
    let paths: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(
        paths,
        ["/api/self/sites", "/integration/v1/sites?limit=200"]
    );

    // 2. API key reflected as `internalReference` is refused in BOTH `collect` and
    //    `doctor --controller` before `stat/sysinfo` or any sited URL is ever requested.
    let (base, seen) = fake_controller(|req: &SeenRequest| {
        if req.path.ends_with("/api/self/sites") {
            (401, Vec::new())
        } else if req.path.starts_with("/integration/v1/sites") {
            ok(json!({
                "offset": 0,
                "limit": 200,
                "count": 1,
                "totalCount": 1,
                "data": [{"id": "88f7af54-98f8-306a-a1c7-c9349722b1f6", "internalReference": KEY, "name": "Only Site"}]
            }))
        } else {
            ok(json!({"meta": {"rc": "ok"}, "data": []}))
        }
    });
    for args in [
        vec!["collect", "--snapshot"],
        vec!["doctor"],
        vec!["doctor", "--json"],
    ] {
        let out = run(&base, &data_dir, &args);
        assert_eq!(out.code, Some(1), "{args:?}");
        assert!(
            !contains(&out.stdout, KEY),
            "key leaked on stdout for {args:?}"
        );
        assert!(
            !contains(&out.stderr, KEY),
            "key leaked on stderr for {args:?}"
        );
    }
    assert!(
        !seen.lock().unwrap().iter().any(|r| r.path.contains(KEY)),
        "API key reflected in integration/v1/sites reached a sited request path"
    );

    fs::remove_dir_all(&scratch).ok();
}
