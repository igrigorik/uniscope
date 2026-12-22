//! Shared test scaffolding. Lives in `tests/common/` so it is a module rather
//! than its own test binary.

#![allow(dead_code)] // each test crate uses a subset

use std::path::PathBuf;

/// A scratch directory unique within this process, keyed on an ATOMIC COUNTER
/// rather than a timestamp.
///
/// A nanosecond timestamp is not unique enough: two parallel tests can
/// receive the SAME value on macOS, whose clock granularity is coarser,
/// land in one directory, and interleave writes into a single file. The
/// bad outcome is not the parse error but the quiet one: a half-written
/// file read as complete, and a wrong verdict reported as success.
pub fn unique_scratch(label: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "uniscope-test-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    // Reuse across runs is possible when a pid recycles; start from a clean
    // slate so a stale artifact cannot make a test pass or fail spuriously.
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The `uniscope` binary with its environment pointed at an empty scratch
/// home. Without this a test run reads the developer's own ruleset and API
/// key, so the same test can pass on one machine and fail on another. A test
/// that needs a specific home or key sets it afterwards; later `.env` calls
/// win.
pub fn uniscope() -> std::process::Command {
    use std::sync::OnceLock;
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    let home = HOME.get_or_init(|| unique_scratch("isolated-home"));
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_uniscope"));
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("APPDATA", home.join("appdata"))
        .env("LOCALAPPDATA", home.join("localappdata"))
        .env_remove("UNIFI_API_KEY")
        .env_remove("UNIFI_CONTROLLER");
    cmd
}

/// One request as a fake controller saw it.
#[derive(Debug, Clone)]
pub struct SeenRequest {
    pub method: String,
    pub path: String,
    pub headers: String,
}

/// A loopback HTTP server standing in for a controller. `respond` maps each
/// request to a status code and body; every request is recorded. Returns the
/// base URL and the shared request log. The accept thread runs until the test
/// process exits.
pub fn fake_controller(
    respond: impl Fn(&SeenRequest) -> (u16, Vec<u8>) + Send + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<SeenRequest>>>) {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            // Read the header block, then as much body as Content-Length says.
            let header_end = loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let body_len = headers
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while raw.len() < header_end + body_len {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let mut request_line = headers.lines().next().unwrap_or("").split(' ');
            let request = SeenRequest {
                method: request_line.next().unwrap_or("").to_string(),
                path: request_line.next().unwrap_or("").to_string(),
                headers,
            };
            let (status, body) = respond(&request);
            log.lock().expect("request log").push(request);
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    (base, seen)
}

/// Every file under `dir`, as paths relative to it, sorted.
pub fn tree(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                out.push(format!("{rel}/"));
                stack.push(path);
            } else {
                out.push(rel);
            }
        }
    }
    out.sort();
    out
}
