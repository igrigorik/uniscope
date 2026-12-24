//! The only module that speaks HTTP.
//!
//! Read-only by construction. The session wraps a private synchronous HTTP/1.1
//! client (`ureq::Agent`) and its public surface can express exactly one thing:
//! "fetch a registered endpoint". Two request forms exist — a GET, and a POST
//! whose JSON body is a read query — and the `(method, path)` pairs that may be
//! sent are the closed `Endpoint` enum in `registry.rs`.
//! `tests/read_only_guard.rs` checks that HTTP capability is confined to this
//! file, that no other request builder or generic dispatcher is named anywhere
//! in `src/`, and that every use of the wrapped client is one of the two
//! allowed call forms.
//!
//! Two properties are enforced here rather than left to callers:
//!
//! - **Bounded bodies.** A response is checked against declared
//!   `Content-Length` first and read incrementally with a hard cap of
//!   [`MAX_RESPONSE_BYTES`], so a controller cannot make this process allocate
//!   without limit.
//! - **Body-free, URI-free errors.** A failed exchange is described by its HTTP
//!   status or a whitelisted transport diagnostic, never by response body text,
//!   request URI, or raw headers. Error strings are printed and stored in
//!   snapshots, and a controller or proxy can reflect request headers, the API
//!   key included, into an error body or header.

use std::fmt;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use http::{StatusCode, Uri};
use serde_json::Value;

use crate::registry::{Endpoint, EnvelopeShape, Method};
use crate::types::{Site, now_unix_millis as unix_millis};

/// Largest response body accepted, in bytes. A device row in the fixture
/// corpus is about 28 KB (Measured), so a few hundred devices is tens of
/// megabytes (Reasoned); this leaves headroom above that while keeping a
/// broken or hostile controller from exhausting memory.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum idle keep-alive connections cached per controller host. Matches
/// phase-2 snapshot fetch concurrency (`SNAPSHOT_FETCH_CONCURRENCY = 4`).
const MAX_IDLE_CONNECTIONS_PER_HOST: usize = 4;

/// TLS verification policy. There is deliberately no `Default` impl: every
/// construction site chooses, and the choice is printed on each run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Verify certificates against the system trust store.
    Verify,
    /// Accept invalid/self-signed certificates. The common posture for a
    /// LAN-local controller with a self-signed cert; loud by name on purpose.
    DangerAcceptInvalid,
}

impl fmt::Display for TlsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsPolicy::Verify => f.write_str("verify"),
            TlsPolicy::DangerAcceptInvalid => f.write_str("danger-accept-invalid"),
        }
    }
}

/// Controller platform, which decides the path prefix in front of every
/// registered endpoint: UniFi OS consoles serve the Network application under
/// `/proxy/network`, classic self-hosted controllers at the root. UniFi OS is
/// the tested platform (Measured, Network 10.5.67 through 11.1.61); the
/// classic mapping is Sourced and has not been run against a live controller.
/// Either way an unreachable endpoint is recorded in the snapshot's
/// reachability matrix (I9/I15) rather than assumed to work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    UnifiOs,
    Classic,
}

/// Maximum number of retries on transient transport/5xx errors in
/// [`ReadOnlySession::fetch`].
pub const MAX_TRANSIENT_RETRIES: usize = 2;

/// Bounded per-retry backoff delays (milliseconds) for transient failures.
const TRANSIENT_BACKOFF_MS: [u64; MAX_TRANSIENT_RETRIES] = [200, 600];

/// Everything needed to reach one controller, read-only.
pub struct ControllerAccess {
    pub base_url: Uri,
    pub api_key: String,
    pub tls: TlsPolicy,
    pub timeout: Duration,
    pub platform: Platform,
}

// Manual Debug: neither the API key nor credentials embedded in the URL may
// reach logs, panics, or error chains.
impl fmt::Debug for ControllerAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = strip_uri_userinfo(&self.base_url.to_string());
        f.debug_struct("ControllerAccess")
            .field("base_url", &shown)
            .field("api_key", &"<redacted>")
            .field("tls", &self.tls)
            .field("timeout", &self.timeout)
            .field("platform", &self.platform)
            .finish()
    }
}

/// Strip `userinfo@` from the authority of a URI string (including schemeless
/// authority-form URIs) without pulling a full WHATWG URL parser. Uses
/// `rfind('@')` within the authority so passwords containing `@` are removed
/// completely while `@` in the path, query, or fragment is untouched.
pub(crate) fn strip_uri_userinfo(raw: &str) -> String {
    let auth_start = match raw.find("://") {
        Some(scheme_end) => scheme_end + 3,
        None => 0,
    };
    let rest = &raw[auth_start..];
    let auth_end = rest
        .find(['/', '?', '#'])
        .map_or(raw.len(), |i| auth_start + i);
    let authority = &raw[auth_start..auth_end];
    let Some(at) = authority.rfind('@') else {
        return raw.to_string();
    };
    format!("{}{}", &raw[..auth_start], &raw[auth_start + at + 1..])
}

/// A completed HTTP exchange with a registered endpoint. `body` is the raw
/// response verbatim, envelope included — nothing upstream of the log is
/// allowed to reshape it.
#[derive(Debug)]
pub struct FetchOk {
    pub endpoint: &'static str,
    pub method: Method,
    pub path: String,
    pub envelope: EnvelopeShape,
    /// Row count derived per envelope shape. `Some(0)` is a recorded fact
    /// distinct from failure and from health (I10): `{"data":[]}` with HTTP
    /// 200 means "the endpoint returned nothing," never "nothing happened."
    /// `None` means the shape defied counting — also a fact, also recorded.
    pub rows: Option<u64>,
    /// `Some` for a real exchange; refusals that never touched the network
    /// carry `None` — a non-measurement is never coalesced to a plausible 0
    /// (rule 3).
    pub latency_ms: Option<u64>,
    /// Local wall-clock at fetch time. `None` ⇐ the clock predates the epoch —
    /// absurd, but rule 3 admits no exceptions: absent is a value and it
    /// propagates; it is never coalesced to 0 (which would stamp 1970).
    pub fetched_at_ms: Option<u64>,
    pub body: Value,
}

/// A failed exchange. Failure is data, not an exception path: `collect`
/// records this into the snapshot's reachability matrix (I9) and keeps going.
#[derive(Debug)]
pub struct FetchFailure {
    pub endpoint: &'static str,
    pub method: Method,
    pub path: String,
    /// See [`FetchOk::latency_ms`]: `None` ⇐ the exchange never happened.
    pub latency_ms: Option<u64>,
    /// See [`FetchOk::fetched_at_ms`]: `None` is a recorded absence, never 0.
    pub fetched_at_ms: Option<u64>,
    /// What went wrong, without any response text or request URI: the HTTP
    /// status (for example `HTTP 401 Unauthorized`), or a whitelisted
    /// transport, size, encoding or JSON-syntax error. See the module docs for
    /// why bodies and URIs are excluded.
    pub error: String,
}

pub type FetchResult = Result<Box<FetchOk>, Box<FetchFailure>>;

#[derive(Debug)]
pub enum ConnectError {
    InvalidApiKey(String),
    InvalidBaseUrl(String),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectError::InvalidApiKey(e) => write!(f, "API key not usable as a header: {e}"),
            ConnectError::InvalidBaseUrl(e) => write!(f, "controller URL: {e}"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Parse and vet a `--controller` value under a narrow ASCII URI grammar:
/// `https` (or `http` when `allow_insecure_http` is set), an ASCII DNS name,
/// IPv4 address, or bracketed IPv6 literal, an optional port and base path, and
/// no userinfo (`user:pass@`), query, or fragment. Non-ASCII hostnames are
/// refused with guidance to pass punycode (`xn--...`) rather than pulling an
/// IDNA/ICU stack into the binary.
///
/// Error messages never repeat the input: a rejected URL is exactly the one
/// most likely to contain a password.
pub fn controller_base_url(raw: &str, allow_insecure_http: bool) -> Result<Uri, String> {
    if !raw.is_ascii() {
        return Err(
            "invalid --controller URL: non-ASCII characters are not supported; \
             use an ASCII or punycode (xn--) hostname"
                .to_string(),
        );
    }
    // Check `#` before `Uri::parse` because RFC 3986 `http::Uri` rejects `#`
    // as an invalid character; surfacing the fragment rule directly keeps the
    // diagnostic clear without echoing the input.
    if raw.contains('#') {
        return Err("invalid --controller URL: a query string or fragment is not allowed".into());
    }
    let uri: Uri = raw
        .parse()
        .map_err(|_| "invalid --controller URL: malformed URI syntax".to_string())?;
    let Some(raw_scheme) = uri.scheme_str() else {
        return Err("invalid --controller URL: missing scheme; use https:// \
             (or http:// with --allow-insecure-http)"
            .to_string());
    };
    let scheme_lower = raw_scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(
                "refusing plaintext http:// --controller URL without --allow-insecure-http \
                 (X-API-KEY would be sent unencrypted)"
                    .to_string(),
            );
        }
        _ => {
            return Err("unsupported --controller URL scheme; use https:// \
                 (or http:// with --allow-insecure-http)"
                .to_string());
        }
    }
    vet_base_url(&uri).map_err(|e| format!("invalid --controller URL: {e}"))?;

    // Normalize scheme and host to lowercase so downstream `base_url.to_string()`
    // and scheme checks are canonical regardless of CLI capitalization.
    normalize_base_uri(&uri, &scheme_lower).map_err(|e| format!("invalid --controller URL: {e}"))
}

fn normalize_base_uri(uri: &Uri, scheme_lower: &str) -> Result<Uri, String> {
    let authority = uri.authority().ok_or_else(|| "no host".to_string())?;
    let authority_lower = authority.as_str().to_ascii_lowercase();
    let path = uri.path();
    let canonical = if path.is_empty() {
        format!("{scheme_lower}://{authority_lower}/")
    } else {
        format!("{scheme_lower}://{authority_lower}{path}")
    };
    canonical
        .parse()
        .map_err(|_| "malformed URI syntax".to_string())
}

/// The parts of a base URL that must be absent for request URLs built from it
/// to mean what the registry says, and for the URL to be safe to print.
fn vet_base_url(uri: &Uri) -> Result<(), String> {
    let Some(scheme) = uri.scheme_str() else {
        return Err("missing scheme".to_string());
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err("unsupported scheme".to_string());
    }
    let Some(authority) = uri.authority() else {
        return Err("no host".to_string());
    };
    if authority.as_str().contains('@') {
        return Err(
            "credentials in the URL are not supported; authentication is the API key".to_string(),
        );
    }
    let host = authority.host();
    if host.is_empty() {
        return Err("no host".to_string());
    }
    if uri.query().is_some() {
        return Err("a query string or fragment is not allowed".to_string());
    }
    Ok(())
}

/// Internal exchange failure carrying both the redacted operator-facing string
/// and a structured retryability classification derived directly from
/// [`ureq::Error`] or HTTP status rather than substring heuristics.
#[derive(Debug)]
struct ExchangeError {
    message: String,
    transient: bool,
}

/// A session that can only read registered endpoints. The wrapped client is
/// private and never escapes.
pub struct ReadOnlySession {
    client: ureq::Agent,
    api_key: HeaderValue,
    /// Base URL plus platform prefix, without a trailing slash.
    base: String,
    tls: TlsPolicy,
}

impl ReadOnlySession {
    pub fn connect(access: &ControllerAccess) -> Result<Self, ConnectError> {
        vet_base_url(&access.base_url).map_err(ConnectError::InvalidBaseUrl)?;

        let mut api_key = HeaderValue::from_str(&access.api_key)
            .map_err(|e| ConnectError::InvalidApiKey(e.to_string()))?;
        api_key.set_sensitive(true); // keeps it out of header Debug output

        // Preserve `TlsPolicy::Verify` against the system trust store via
        // `rustls-platform-verifier`, explicitly supplying the aws-lc-rs
        // provider so no process-global provider mutation is required.
        let tls_config = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .disable_verification(matches!(access.tls, TlsPolicy::DangerAcceptInvalid))
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();

        // Redirects are off so `X-API-KEY` is never replayed to another host;
        // HTTP status codes return as normal responses so error bodies are
        // never read; compression is unadvertised so unexpected compressed
        // responses surface cleanly via the `Content-Encoding` check.
        let config = ureq::Agent::config_builder()
            .tls_config(tls_config)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(access.timeout))
            .max_idle_connections_per_host(MAX_IDLE_CONNECTIONS_PER_HOST)
            .accept_encoding(ureq::config::AutoHeaderValue::None)
            .build();
        let client = ureq::Agent::new_with_config(config);

        let prefix = match access.platform {
            Platform::UnifiOs => "/proxy/network",
            Platform::Classic => "",
        };
        let base_str = access.base_url.to_string();
        let base = format!("{}{prefix}", base_str.trim_end_matches('/'));

        Ok(ReadOnlySession {
            client,
            api_key,
            base,
            tls: access.tls,
        })
    }

    /// The effective TLS policy, for operator-visible logging: someone pointing
    /// this at a controller across an untrusted network should be able to see
    /// whether verification is off.
    pub fn tls(&self) -> TlsPolicy {
        self.tls
    }

    /// Fetch one registered endpoint. Body presence must match the endpoint's
    /// declared method; a mismatch is recorded as a failure, never a panic —
    /// `collect` must survive anything and write down what happened (I9).
    pub fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
        let path = endpoint.path(site);
        let method = endpoint.method();
        let fetched_at_ms = unix_millis();
        let started = Instant::now();

        // Refusals below happen before any I/O, so nothing was measured and
        // `latency_ms` stays `None`.
        let refuse = |path: String, error: String| {
            Err(Box::new(FetchFailure {
                endpoint: endpoint.name(),
                method,
                path,
                latency_ms: None,
                fetched_at_ms,
                error,
            }))
        };
        if endpoint.wants_body() != body.is_some() {
            let expectation = if endpoint.wants_body() {
                "requires a"
            } else {
                "does not take a"
            };
            return refuse(
                path,
                format!("registry misuse: {} {expectation} body", endpoint.name()),
            );
        }
        let url_str = format!("{}/{path}", self.base);
        let uri: Uri = match url_str.parse() {
            Ok(uri) => uri,
            Err(_) => return refuse(path, "request URL: malformed URI".to_string()),
        };

        let mut attempt = 0usize;
        let result = loop {
            match self.exchange(method, &uri, body) {
                Ok(value) => break Ok(value),
                Err(err) if attempt < MAX_TRANSIENT_RETRIES && err.transient => {
                    let delay_ms = TRANSIENT_BACKOFF_MS[attempt];
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                Err(err) => break Err(err.message),
            }
        };
        let latency_ms = Some(started.elapsed().as_millis() as u64);

        match result {
            Ok(value) => {
                let rows = count_rows(endpoint.envelope(), &value);
                Ok(Box::new(FetchOk {
                    endpoint: endpoint.name(),
                    method,
                    path,
                    envelope: endpoint.envelope(),
                    rows,
                    latency_ms,
                    fetched_at_ms,
                    body: value,
                }))
            }
            Err(error) => Err(Box::new(FetchFailure {
                endpoint: endpoint.name(),
                method,
                path,
                latency_ms,
                fetched_at_ms,
                error,
            })),
        }
    }

    /// One request and its response. The only place a request is built.
    fn exchange(
        &self,
        method: Method,
        uri: &Uri,
        body: Option<&Value>,
    ) -> Result<Value, ExchangeError> {
        // Each use of the client is one of two call forms on one line; the
        // read-only guard matches on exactly these spellings.
        let mut response = match (method, body) {
            (Method::Get, _) => {
                let read_get = self.client.get(uri);
                read_get
                    .header("X-API-KEY", &self.api_key)
                    .call()
                    .map_err(classify_ureq_error)?
            }
            (Method::PostRead, Some(query)) => {
                let read_query = self.client.post(uri);
                read_query
                    .header("X-API-KEY", &self.api_key)
                    .header(CONTENT_TYPE, "application/json")
                    .send(query.to_string())
                    .map_err(classify_ureq_error)?
            }
            (Method::PostRead, None) => {
                return Err(ExchangeError {
                    message: "registry misuse: read query without a body".to_string(),
                    transient: false,
                });
            }
        };

        let status = response.status();
        if !status.is_success() {
            // Return without touching `response.body_mut()` so error bodies
            // are never read and cannot reflect secrets into diagnostics.
            return Err(ExchangeError {
                message: format!("HTTP {status}"),
                transient: status.is_server_error(),
            });
        }

        // This client neither advertises nor decodes compression. Check every
        // `Content-Encoding` header (not only the first) so duplicate headers
        // such as `identity` + `gzip` cannot slip past.
        if response
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(ExchangeError {
                message:
                    "response is compressed (Content-Encoding), which this build does not decode"
                        .to_string(),
                transient: false,
            });
        }

        let bytes = read_bounded(&mut response, MAX_RESPONSE_BYTES)?;
        // A JSON syntax error names a position and a token class, never the
        // text that failed to parse.
        serde_json::from_slice(&bytes).map_err(|e| ExchangeError {
            message: format!("response is not valid JSON: {e}"),
            transient: false,
        })
    }

    /// List controller sites — the one pre-resolution fetch (I12). The path
    /// carries no site; the placeholder below exists only to satisfy the
    /// signature and is provably absent from the request
    /// (`registry_contract::self_sites_path_is_siteless`).
    pub fn list_sites(&self) -> FetchResult {
        self.fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
    }
}

/// Row counting per envelope shape (Measured):
/// v1 and v2-paged wrap rows under `"data"`; v2-bare IS the array.
/// A shape that defies counting yields `None` — recorded, never guessed.
fn count_rows(envelope: EnvelopeShape, body: &Value) -> Option<u64> {
    let arr = match envelope {
        EnvelopeShape::V1MetaData | EnvelopeShape::V2Paged => body.get("data")?.as_array()?,
        EnvelopeShape::V2Bare => body.as_array()?,
    };
    Some(arr.len() as u64)
}

/// Read a response body, refusing anything past `limit` bytes. The declared
/// `Content-Length` is checked first so an oversized body is refused before
/// reading; `ureq`'s `limit()` reader enforces the same cap while streaming
/// when the length is absent or wrong.
fn read_bounded(
    response: &mut http::Response<ureq::Body>,
    limit: usize,
) -> Result<Vec<u8>, ExchangeError> {
    let too_large = || ExchangeError {
        message: format!("response body exceeds the {limit}-byte limit"),
        transient: false,
    };
    if let Some(declared) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && declared > limit as u64
    {
        return Err(too_large());
    }
    response
        .body_mut()
        .with_config()
        .limit(limit as u64)
        .read_to_vec()
        .map_err(|err| match err {
            ureq::Error::BodyExceedsLimit(_) => too_large(),
            other => classify_ureq_error(other),
        })
}

/// Whitelist-render a `ureq::Error` into a redacted message + structured
/// retryability flag. Variants that may carry a request URI, proxy response,
/// or raw server header (`BadUri`, `RequireHttpsOnly`, `ConnectProxyFailed`,
/// `Protocol`, `Other`) never forward their inner string so secrets or
/// attacker-controlled header bytes cannot reach diagnostics or snapshots.
fn classify_ureq_error(err: ureq::Error) -> ExchangeError {
    match err {
        ureq::Error::StatusCode(code) => {
            let status = StatusCode::from_u16(code).ok();
            let message = match status {
                Some(s) => format!("HTTP {s}"),
                None => format!("HTTP {code}"),
            };
            ExchangeError {
                message,
                transient: status.is_some_and(|s| s.is_server_error()),
            }
        }
        ureq::Error::Timeout(which) => ExchangeError {
            message: format!("timeout: {which}"),
            transient: true,
        },
        ureq::Error::Io(e) => {
            // `rustls` surfaces handshake and certificate errors through
            // `std::io::Error` with a `rustls::Error` inner payload during
            // stream I/O. Unwrap those first so TLS failures are always
            // labeled clearly and never retried regardless of `ErrorKind`.
            if let Some(tls_err) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
                return ExchangeError {
                    message: format!("TLS error: {tls_err}"),
                    transient: false,
                };
            }
            let transient = matches!(
                e.kind(),
                ErrorKind::TimedOut
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::WouldBlock
                    | ErrorKind::Interrupted
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
            );
            ExchangeError {
                // Preserves OS messages such as macOS "No route to host (os error 65)"
                // that `cli::local_network_hint` matches on.
                message: format!("I/O error: {e}"),
                transient,
            }
        }
        ureq::Error::ConnectionFailed => ExchangeError {
            message: "connection failed".to_string(),
            transient: true,
        },
        ureq::Error::BodyStalled => ExchangeError {
            message: "body data reading stalled".to_string(),
            transient: true,
        },
        ureq::Error::HostNotFound => ExchangeError {
            message: "host not found".to_string(),
            transient: false,
        },
        ureq::Error::Tls(msg) => ExchangeError {
            message: format!("TLS error: {msg}"),
            transient: false,
        },
        ureq::Error::Rustls(e) => ExchangeError {
            message: format!("TLS error: {e}"),
            transient: false,
        },
        ureq::Error::Pem(_) => ExchangeError {
            message: "TLS error: invalid PEM".to_string(),
            transient: false,
        },
        ureq::Error::TlsRequired => ExchangeError {
            message: "TLS error: TLS required on unsecured transport".to_string(),
            transient: false,
        },
        ureq::Error::BadUri(_) => ExchangeError {
            message: "request URL: invalid URI".to_string(),
            transient: false,
        },
        ureq::Error::RequireHttpsOnly(_) => ExchangeError {
            message: "request URL: HTTPS required".to_string(),
            transient: false,
        },
        ureq::Error::Http(_) => ExchangeError {
            message: "invalid HTTP request".to_string(),
            transient: false,
        },
        // `ureq_proto::Error::BadHeader` carries raw header text, so never
        // interpolate the inner protocol error string.
        ureq::Error::Protocol(_) => ExchangeError {
            message: "HTTP protocol error".to_string(),
            transient: false,
        },
        ureq::Error::RedirectFailed | ureq::Error::TooManyRedirects => ExchangeError {
            message: "redirect refused".to_string(),
            transient: false,
        },
        ureq::Error::InvalidProxyUrl => ExchangeError {
            message: "invalid proxy configuration".to_string(),
            transient: false,
        },
        ureq::Error::ConnectProxyFailed(_) => ExchangeError {
            message: "CONNECT proxy failed".to_string(),
            transient: false,
        },
        ureq::Error::BodyExceedsLimit(limit) => ExchangeError {
            message: format!("response body exceeds the {limit}-byte limit"),
            transient: false,
        },
        _ => ExchangeError {
            message: "transport error".to_string(),
            transient: false,
        },
    }
}

/// POST an OTLP/JSON payload to a telemetry collector (`uniscope otel push`).
///
/// This is NOT a controller path: it carries no API key, shares nothing with
/// [`ControllerAccess`], and the destination is the exporter endpoint the
/// operator named, never a URL from the controller or the log. The registry's
/// closed set of controller reads is unchanged.
pub fn post_otlp_json(url: &str, body: &[u8], headers: &[(&str, &str)]) -> Result<(), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let mut req = agent.post(url).header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.send(body).map(|_| ()).map_err(|e| {
        format!(
            "POST to the collector failed: {}",
            classify_ureq_error(e).message
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_zero_is_a_fact_not_a_failure() {
        // I10: `{"data":[]}` with success is Ok { rows: 0 }, distinct from
        // failure and from health. Zero rows is a fact to record, never an
        // interpretation to make: an empty result can be a quiet week, or an
        // error that something upstream swallowed.
        let body = json!({"meta": {"rc": "ok"}, "data": []});
        assert_eq!(count_rows(EnvelopeShape::V1MetaData, &body), Some(0));
    }

    #[test]
    fn rows_none_when_shape_defies_counting() {
        let body = json!({"unexpected": true});
        assert_eq!(count_rows(EnvelopeShape::V1MetaData, &body), None);
        assert_eq!(count_rows(EnvelopeShape::V2Bare, &body), None);
    }

    #[test]
    fn rows_counted_per_envelope() {
        let v1 = json!({"meta": {}, "data": [1, 2, 3]});
        let paged = json!({"data": [1], "totalElements": 41});
        let bare = json!([1, 2]);
        assert_eq!(count_rows(EnvelopeShape::V1MetaData, &v1), Some(3));
        assert_eq!(count_rows(EnvelopeShape::V2Paged, &paged), Some(1));
        assert_eq!(count_rows(EnvelopeShape::V2Bare, &bare), Some(2));
    }

    /// The registry-misuse arm must return a recorded failure before any
    /// network dispatch — testable offline, and the failure leg of the
    /// Ok/None/failure trichotomy the fetch record exists to carry.
    #[test]
    fn fetch_with_mismatched_body_is_a_recorded_failure_not_a_panic() {
        let access = ControllerAccess {
            base_url: "https://192.0.2.1".parse().unwrap(),
            api_key: "k".into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(1),
            platform: Platform::UnifiOs,
        };
        let session = ReadOnlySession::connect(&access).unwrap();
        let site = Site::resolved("s").unwrap();

        // GET endpoint given a body: refused as a failure record.
        let err = session
            .fetch(&Endpoint::StatDevice, &site, Some(&json!({})))
            .unwrap_err();
        assert!(err.error.contains("registry misuse"), "{}", err.error);
        assert_eq!(err.endpoint, "stat_device");

        // POST-read endpoint given no body: same, before any I/O.
        let err = session
            .fetch(&Endpoint::SystemLogAll, &site, None)
            .unwrap_err();
        assert!(err.error.contains("registry misuse"), "{}", err.error);
    }

    #[test]
    fn controller_access_debug_redacts_the_key() {
        for raw in [
            "https://admin:hunter2@192.0.2.1",
            "https://admin:p@ssword@192.0.2.1",
            "admin:hunter2@192.0.2.1:8443",
        ] {
            let access = ControllerAccess {
                base_url: raw.parse().unwrap(),
                api_key: "super-secret-key".into(),
                tls: TlsPolicy::Verify,
                timeout: Duration::from_secs(30),
                platform: Platform::UnifiOs,
            };
            let rendered = format!("{access:?}");
            assert!(
                !rendered.contains("super-secret-key"),
                "key leaked for {raw}: {rendered}"
            );
            assert!(rendered.contains("<redacted>"));
            assert!(
                !rendered.contains("hunter2")
                    && !rendered.contains("ssword")
                    && !rendered.contains("admin"),
                "URL credentials leaked for {raw}: {rendered}"
            );
            assert!(rendered.contains("192.0.2.1"), "{rendered}");
        }
        // Control: `@` in a URL path is not userinfo and is preserved.
        assert_eq!(
            strip_uri_userinfo("https://192.0.2.1/user@domain"),
            "https://192.0.2.1/user@domain"
        );
    }

    #[test]
    fn structured_ureq_error_classifier_redacts_uris_headers_and_proxy_details() {
        const SECRET: &str = "CANARY-secret-value-987654";

        // Variants that carry caller/remote strings must never echo them.
        for err in [
            ureq::Error::BadUri(format!("https://admin:{SECRET}@192.0.2.1/")),
            ureq::Error::RequireHttpsOnly(format!("http://192.0.2.1/{SECRET}")),
            ureq::Error::ConnectProxyFailed(format!("proxy echoed {SECRET}")),
            ureq::Error::Other(Box::new(std::io::Error::other(format!("leaked {SECRET}")))),
        ] {
            let classified = classify_ureq_error(err);
            assert!(
                !classified.message.contains(SECRET),
                "secret leaked in error message: {}",
                classified.message
            );
            assert!(!classified.transient);
        }

        // OS I/O error text (e.g. macOS "No route to host (os error 65)") must
        // survive so `cli::local_network_hint` can recognize Local Network denials.
        let host_unreach = classify_ureq_error(ureq::Error::Io(std::io::Error::new(
            ErrorKind::HostUnreachable,
            "No route to host (os error 65)",
        )));
        assert!(host_unreach.transient);
        assert!(
            host_unreach.message.contains("No route to host"),
            "OS message dropped from I/O error: {}",
            host_unreach.message
        );

        // Transient vs non-transient structured classification.
        assert!(classify_ureq_error(ureq::Error::Timeout(ureq::Timeout::Global)).transient);
        assert!(classify_ureq_error(ureq::Error::ConnectionFailed).transient);
        assert!(classify_ureq_error(ureq::Error::BodyStalled).transient);
        assert!(
            classify_ureq_error(ureq::Error::Io(std::io::Error::from(
                ErrorKind::ConnectionReset
            )))
            .transient
        );
        assert!(classify_ureq_error(ureq::Error::StatusCode(503)).transient);
        assert!(!classify_ureq_error(ureq::Error::StatusCode(404)).transient);
        assert!(!classify_ureq_error(ureq::Error::StatusCode(429)).transient);
        assert!(!classify_ureq_error(ureq::Error::HostNotFound).transient);
        assert!(!classify_ureq_error(ureq::Error::Tls("bad cert")).transient);
        assert!(!classify_ureq_error(ureq::Error::BodyExceedsLimit(1024)).transient);
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "CANARY-api-key-0123456789";

    fn response(status_line: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// Serve the given raw responses, one per connection, and record every
    /// request as received. Reads until headers (`\r\n\r\n`) and any declared
    /// `Content-Length` body have arrived, because clients may send headers and
    /// POST body in separate TCP writes.
    fn scripted(responses: Vec<Vec<u8>>) -> (Uri, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        std::thread::spawn(move || {
            for resp in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_len: usize = 0;
                loop {
                    let Ok(n) = stream.read(&mut tmp) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        header_end = Some(end);
                        let headers = String::from_utf8_lossy(&req[..end]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                                && let Ok(len) = v.trim().parse::<usize>()
                            {
                                content_len = len;
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && req.len() >= end + content_len
                    {
                        break;
                    }
                }
                seen_bg
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&req).to_string());
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}").parse().unwrap(), seen)
    }

    fn session(base_url: Uri, platform: Platform) -> ReadOnlySession {
        ReadOnlySession::connect(&ControllerAccess {
            base_url,
            api_key: KEY.into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(5),
            platform,
        })
        .unwrap()
    }

    const SITES_OK: &[u8] = br#"{"meta":{"rc":"ok"},"data":[{"name":"default"}]}"#;

    #[test]
    fn fetch_retries_transient_503_and_does_not_retry_404() {
        let (url, seen) = scripted(vec![
            response("503 Service Unavailable", b""),
            response("503 Service Unavailable", b""),
            response("200 OK", SITES_OK),
        ]);
        let fetched = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .expect("transient 503s must retry and succeed on attempt 3");
        assert_eq!(fetched.rows, Some(1));
        assert_eq!(seen.lock().unwrap().len(), 3, "1 initial + 2 retries");

        let (url, seen) = scripted(vec![
            response("404 Not Found", b""),
            response("200 OK", SITES_OK),
        ]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(failed.error, "HTTP 404 Not Found");
        assert_eq!(seen.lock().unwrap().len(), 1, "404 must not be retried");
    }

    #[test]
    fn fetch_does_not_follow_http_redirects() {
        // The second response is a 200, so a followed redirect would succeed
        // and show two requests rather than hang.
        let redirect = "HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, seen) = scripted(vec![
            redirect.as_bytes().to_vec(),
            response("200 OK", SITES_OK),
        ]);
        let result = session(url, Platform::Classic).fetch(
            &Endpoint::SelfSites,
            &Site::pre_resolution(),
            None,
        );
        assert_eq!(result.unwrap_err().error, "HTTP 302 Found");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "redirect followed or retried"
        );
    }

    /// The request on the wire is the registered path behind the platform
    /// prefix, with the API key header, NO `Accept-Encoding` header, and a
    /// POST-read carries its query as a JSON body.
    #[test]
    fn requests_carry_the_platform_prefix_key_and_query_without_accept_encoding() {
        let (url, seen) = scripted(vec![response("200 OK", SITES_OK)]);
        session(url, Platform::UnifiOs)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap();
        let request = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(
            request.starts_with("get /proxy/network/api/self/sites http/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains(&format!("x-api-key: {}\r\n", KEY.to_ascii_lowercase())),
            "{request}"
        );
        assert!(
            !request.contains("accept-encoding:"),
            "must not advertise Accept-Encoding on the wire: {request}"
        );

        let (url, seen) = scripted(vec![response("200 OK", SITES_OK)]);
        session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap();
        assert!(
            seen.lock().unwrap()[0].starts_with("GET /api/self/sites HTTP/1.1\r\n"),
            "classic controllers have no prefix"
        );

        let query = json!({"timestampFrom": 1, "pageSize": 100});
        let (url, seen) = scripted(vec![response("200 OK", br#"{"data":[]}"#)]);
        let site = Site::resolved("s1").unwrap();
        session(url, Platform::UnifiOs)
            .fetch(&Endpoint::SystemLogAll, &site, Some(&query))
            .unwrap();
        let request = seen.lock().unwrap()[0].clone();
        assert!(
            request.starts_with("POST /proxy/network/v2/api/site/s1/system-log/all HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json\r\n"),
            "{request}"
        );
        let sent_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        assert_eq!(
            serde_json::from_str::<Value>(sent_body).unwrap(),
            query,
            "the read query must arrive verbatim"
        );
    }

    /// A controller or proxy that reflects the request into an error body
    /// must not get the API key into an error string: those strings are
    /// printed and stored in snapshots.
    #[test]
    fn error_text_is_status_only_even_when_the_body_echoes_the_key() {
        let echo = format!("upstream said: {KEY}");
        let (url, _) = scripted(vec![
            response("500 Internal Server Error", echo.as_bytes()),
            response("500 Internal Server Error", echo.as_bytes()),
            response("500 Internal Server Error", echo.as_bytes()),
        ]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(failed.error, "HTTP 500 Internal Server Error");

        // Same for a 200 whose body is not JSON.
        let html = format!("<html>{KEY}</html>");
        let (url, _) = scripted(vec![response("200 OK", html.as_bytes())]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert!(
            failed.error.starts_with("response is not valid JSON: "),
            "{}",
            failed.error
        );
        assert!(!failed.error.contains(KEY), "{}", failed.error);
    }

    /// An error body that is not ASCII, at any length, is a recorded failure.
    /// (Truncating such a body at a byte offset would panic.)
    #[test]
    fn non_ascii_error_body_is_a_recorded_failure() {
        let body = format!("{}é", "a".repeat(199));
        let (url, _) = scripted(vec![response("400 Bad Request", body.as_bytes())]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(failed.error, "HTTP 400 Bad Request");
    }

    /// Nothing from an error body reaches the error text, including a field
    /// shaped like the controller's own error code: an API key made only of
    /// letters and digits fits that shape.
    #[test]
    fn an_error_code_field_cannot_carry_the_key_out() {
        const PLAIN_KEY: &str = "CANARY0123456789abcdef";
        let body = format!(r#"{{"meta":{{"rc":"error","msg":"api.err.{PLAIN_KEY}"}},"data":[]}}"#);
        let (url, seen) = scripted(vec![response("401 Unauthorized", body.as_bytes())]);
        let failed = ReadOnlySession::connect(&ControllerAccess {
            base_url: url,
            api_key: PLAIN_KEY.into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(5),
            platform: Platform::Classic,
        })
        .unwrap()
        .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
        .unwrap_err();
        assert!(
            seen.lock().unwrap()[0].contains(PLAIN_KEY),
            "the key must have been sent for this to test anything"
        );
        assert_eq!(failed.error, "HTTP 401 Unauthorized");
    }

    /// A compressed success body is named as such, without echoing the header.
    #[test]
    fn a_compressed_response_is_refused_with_a_clear_reason() {
        let gzip = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00";
        let (url, seen) = scripted(vec![gzip.to_vec()]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(
            failed.error,
            "response is compressed (Content-Encoding), which this build does not decode"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "not retried");

        // Duplicate Content-Encoding headers (identity followed by gzip) must
        // also be refused rather than trusting only the first header.
        let dup_gzip = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00";
        let (url, _) = scripted(vec![dup_gzip.to_vec()]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(
            failed.error,
            "response is compressed (Content-Encoding), which this build does not decode"
        );

        // Control: `identity` is not compression.
        let plain = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            SITES_OK.len()
        );
        let mut plain = plain.into_bytes();
        plain.extend_from_slice(SITES_OK);
        let (url, _) = scripted(vec![plain]);
        assert!(
            session(url, Platform::Classic)
                .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
                .is_ok()
        );
    }

    /// A body larger than the limit is refused: from the declared length
    /// when there is one, and from the running total when there is not.
    #[test]
    fn oversized_bodies_are_refused() {
        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{",
            MAX_RESPONSE_BYTES + 1
        );
        let (url, _) = scripted(vec![declared.into_bytes()]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(
            failed.error,
            format!("response body exceeds the {MAX_RESPONSE_BYTES}-byte limit")
        );

        // Streaming body with no Content-Length over real TCP: rejected when
        // exceeding limit, accepted at the exact limit.
        let mut undeclared = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        undeclared.extend_from_slice(&[b'x'; 4096]);
        let (url, _) = scripted(vec![undeclared.clone(), undeclared]);
        let agent = ureq::Agent::new_with_defaults();
        let mut small = agent.get(&url).call().unwrap();
        assert_eq!(
            read_bounded(&mut small, 1024).unwrap_err().message,
            "response body exceeds the 1024-byte limit"
        );
        let mut fits = agent.get(&url).call().unwrap();
        assert_eq!(read_bounded(&mut fits, 4096).unwrap().len(), 4096);
    }

    /// Slow headers/body are bounded by the configured global timeout.
    #[test]
    fn slow_response_is_bounded_by_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _bg = std::thread::spawn(move || {
            // Accept up to 3 attempts (initial + 2 retries) and stall each.
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                // Write headers with an incomplete body and hold the socket open.
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{",
                );
                let _ = stream.flush();
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        let sess = ReadOnlySession::connect(&ControllerAccess {
            base_url: format!("http://{addr}").parse().unwrap(),
            api_key: KEY.into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_millis(120),
            platform: Platform::Classic,
        })
        .unwrap();
        let started = Instant::now();
        let failed = sess
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert!(
            failed.error.to_ascii_lowercase().contains("timeout")
                || failed.error.to_ascii_lowercase().contains("timed out"),
            "expected timeout error, got: {}",
            failed.error
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout did not bound request+retries: {:?}",
            started.elapsed()
        );
    }

    /// A hostile controller emitting a malformed header carrying a secret must
    /// not get that header text into the rendered error, and protocol errors
    /// must not be retried.
    #[test]
    fn malformed_response_header_cannot_leak_into_error_and_is_not_retried() {
        let bad = format!(
            "HTTP/1.1 200 OK\r\nBad Header {KEY}: value\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (url, seen) = scripted(vec![bad.into_bytes(), response("200 OK", SITES_OK)]);
        let failed = session(url, Platform::Classic)
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert_eq!(failed.error, "HTTP protocol error");
        assert!(!failed.error.contains(KEY), "{}", failed.error);
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "protocol error must not retry"
        );
    }

    /// A TLS handshake alert on an https:// endpoint surfaces as a TLS error
    /// and is never retried.
    #[test]
    fn tls_handshake_failure_is_reported_and_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(Mutex::new(0usize));
        let attempts_bg = Arc::clone(&attempts);
        let _bg = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                *attempts_bg.lock().unwrap() += 1;
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                // TLS record: Alert (21), TLS 1.2 (3,3), length 2, Fatal (2), handshake_failure (40).
                let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                let _ = stream.flush();
            }
        });
        let sess = ReadOnlySession::connect(&ControllerAccess {
            base_url: format!("https://{addr}").parse().unwrap(),
            api_key: KEY.into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(5),
            platform: Platform::Classic,
        })
        .unwrap();
        let failed = sess
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert!(
            failed.error.starts_with("TLS error:"),
            "expected TLS error prefix, got: {}",
            failed.error
        );
        assert_eq!(
            *attempts.lock().unwrap(),
            1,
            "TLS handshake failure must not be retried"
        );
    }

    /// Real localhost HTTPS server presenting an untrusted self-signed cert
    /// for 127.0.0.1: `TlsPolicy::Verify` MUST reject it without retrying, and
    /// `TlsPolicy::DangerAcceptInvalid` MUST accept it and return the JSON.
    #[test]
    fn tls_verify_rejects_untrusted_cert_and_danger_accept_invalid_accepts_it() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        // Throwaway test-only self-signed ECDSA P-256 cert (SAN=IP:127.0.0.1,
        // valid 2020-01-01 to 2095-01-01) and matching PKCS#8 DER key.
        const CERT_DER: &[u8] = &[
            0x30, 0x82, 0x01, 0x3d, 0x30, 0x81, 0xe5, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
            0x74, 0x08, 0xff, 0x5b, 0xe5, 0x27, 0x54, 0xb4, 0xaa, 0xfc, 0x6a, 0x7d, 0xea, 0x3d,
            0xb1, 0xe2, 0x26, 0xa9, 0x76, 0x5b, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x04, 0x03, 0x02, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04,
            0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x31, 0x30, 0x20,
            0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
            0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
            0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04,
            0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x31, 0x30, 0x59,
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x09, 0x29, 0x7c,
            0x52, 0x52, 0xa5, 0x62, 0xad, 0xf4, 0xc5, 0x89, 0x7d, 0xf1, 0xf7, 0x35, 0x14, 0xe2,
            0xdb, 0x46, 0x3a, 0x29, 0xa3, 0xae, 0x3c, 0x15, 0x45, 0xc0, 0x3d, 0xcc, 0x02, 0x59,
            0xbb, 0x8e, 0x2a, 0x81, 0xd2, 0x85, 0xce, 0x7d, 0xcd, 0x2c, 0x43, 0x52, 0x3d, 0x2d,
            0x4b, 0x74, 0x03, 0x6e, 0x08, 0x7a, 0x0b, 0xb8, 0xf3, 0x35, 0xe1, 0xea, 0x41, 0xb7,
            0xd4, 0xd8, 0xc0, 0x20, 0xbb, 0xa3, 0x13, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55,
            0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x0a,
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30,
            0x44, 0x02, 0x20, 0x70, 0xcd, 0x29, 0x69, 0x3f, 0xa3, 0x0c, 0x34, 0x6e, 0x58, 0xe4,
            0x76, 0x59, 0xaa, 0x3c, 0x9d, 0xa6, 0x74, 0xdd, 0x73, 0x3c, 0xa5, 0x86, 0x65, 0x3c,
            0x4c, 0x3e, 0x6b, 0x76, 0xca, 0xf6, 0x7c, 0x02, 0x20, 0x19, 0x2a, 0x27, 0xe5, 0xe2,
            0x49, 0x68, 0x11, 0x0f, 0x57, 0x20, 0xb9, 0x7d, 0xfa, 0x36, 0x54, 0x13, 0x0d, 0x7c,
            0xe7, 0x89, 0x87, 0x44, 0x14, 0xae, 0x48, 0x8f, 0x74, 0x0a, 0xe2, 0x4e, 0x7a,
        ];
        const KEY_DER: &[u8] = &[
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
            0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0x56, 0x71, 0xc6, 0xa5, 0x8b, 0xbb,
            0x20, 0xec, 0x75, 0xf8, 0x18, 0x0f, 0xc0, 0xa5, 0x5a, 0xf9, 0xed, 0xc1, 0xf1, 0x5a,
            0xdc, 0xb1, 0x31, 0x7b, 0x76, 0x67, 0xc5, 0xb5, 0x4c, 0x59, 0x5a, 0x8f, 0xa1, 0x44,
            0x03, 0x42, 0x00, 0x04, 0x09, 0x29, 0x7c, 0x52, 0x52, 0xa5, 0x62, 0xad, 0xf4, 0xc5,
            0x89, 0x7d, 0xf1, 0xf7, 0x35, 0x14, 0xe2, 0xdb, 0x46, 0x3a, 0x29, 0xa3, 0xae, 0x3c,
            0x15, 0x45, 0xc0, 0x3d, 0xcc, 0x02, 0x59, 0xbb, 0x8e, 0x2a, 0x81, 0xd2, 0x85, 0xce,
            0x7d, 0xcd, 0x2c, 0x43, 0x52, 0x3d, 0x2d, 0x4b, 0x74, 0x03, 0x6e, 0x08, 0x7a, 0x0b,
            0xb8, 0xf3, 0x35, 0xe1, 0xea, 0x41, 0xb7, 0xd4, 0xd8, 0xc0, 0x20, 0xbb,
        ];

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT_DER.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY_DER.to_vec())),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(Mutex::new(0usize));
        let accepted_bg = Arc::clone(&accepted);
        let _bg = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut tcp, _)) = listener.accept() else {
                    break;
                };
                *accepted_bg.lock().unwrap() += 1;
                let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(&response("200 OK", SITES_OK));
                    let _ = tls.flush();
                }
            }
        });
        let base_url: Uri = format!("https://{addr}").parse().unwrap();

        // 1. TlsPolicy::Verify MUST reject the untrusted self-signed cert on 1 attempt.
        let verify_sess = ReadOnlySession::connect(&ControllerAccess {
            base_url: base_url.clone(),
            api_key: KEY.into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(5),
            platform: Platform::Classic,
        })
        .unwrap();
        let err = verify_sess
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .unwrap_err();
        assert!(
            err.error.starts_with("TLS error:"),
            "expected TLS verification error under TlsPolicy::Verify, got: {}",
            err.error
        );
        assert_eq!(
            *accepted.lock().unwrap(),
            1,
            "certificate verification failure must not be retried"
        );

        // 2. TlsPolicy::DangerAcceptInvalid MUST accept the same self-signed cert.
        let insecure_sess = ReadOnlySession::connect(&ControllerAccess {
            base_url,
            api_key: KEY.into(),
            tls: TlsPolicy::DangerAcceptInvalid,
            timeout: Duration::from_secs(5),
            platform: Platform::Classic,
        })
        .unwrap();
        let ok = insecure_sess
            .fetch(&Endpoint::SelfSites, &Site::pre_resolution(), None)
            .expect("DangerAcceptInvalid must accept self-signed localhost cert");
        assert_eq!(ok.rows, Some(1));
    }

    #[test]
    fn controller_urls_with_credentials_query_or_bad_scheme_are_refused() {
        let refused = |raw: &str, allow_http: bool| {
            let err = controller_base_url(raw, allow_http).unwrap_err();
            assert!(
                !err.contains("hunter2") && !err.contains("admin"),
                "refusal repeats the URL: {err}"
            );
            err
        };
        assert!(refused("https://admin:hunter2@192.0.2.1", false).contains("credentials"));
        assert!(refused("https://admin@192.0.2.1", false).contains("credentials"));
        // Neither bad-scheme nor malformed-URI refusals may repeat input tokens.
        assert!(refused("admin:hunter2@192.0.2.1", false).contains("invalid --controller URL"));
        assert!(refused("admin://192.0.2.1", false).contains("unsupported"));
        assert!(!refused("ftp://192.0.2.1", true).contains("ftp"));
        assert!(refused("https://192.0.2.1/?x=1", false).contains("query"));
        assert!(refused("https://192.0.2.1/#frag", false).contains("query"));
        assert!(refused("http://192.0.2.1", false).contains("--allow-insecure-http"));
        assert!(refused("ftp://192.0.2.1", true).contains("unsupported"));
        assert!(refused("not a url", false).contains("invalid --controller URL"));
        assert!(refused("https://bücher.example", false).contains("punycode"));
        assert!(refused("https://:8443", false).contains("no host"));

        // Controls: IPv4, hostname+port+slash, base path, bracketed IPv6,
        // uppercase scheme/host, and opt-in http are accepted and normalized.
        assert_eq!(
            controller_base_url("https://192.0.2.1", false)
                .unwrap()
                .to_string(),
            "https://192.0.2.1/"
        );
        assert_eq!(
            controller_base_url("HTTPS://UNIFI.EXAMPLE:8443/", false)
                .unwrap()
                .to_string(),
            "https://unifi.example:8443/"
        );
        assert_eq!(
            controller_base_url("https://[::1]:8443", false)
                .unwrap()
                .to_string(),
            "https://[::1]:8443/"
        );
        assert_eq!(
            controller_base_url("https://unifi.example:8443/prefix", false)
                .unwrap()
                .to_string(),
            "https://unifi.example:8443/prefix"
        );
        assert!(controller_base_url("http://192.0.2.1", true).is_ok());

        // The library entry point refuses credentials too, not only the CLI.
        let access = ControllerAccess {
            base_url: "https://admin:hunter2@192.0.2.1".parse().unwrap(),
            api_key: "k".into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(1),
            platform: Platform::UnifiOs,
        };
        assert!(matches!(
            ReadOnlySession::connect(&access),
            Err(ConnectError::InvalidBaseUrl(_))
        ));
    }
}
