//! The closed network surface.
//!
//! Anything not representable by [`Endpoint`] is unreachable by construction
//! (docs/ARCHITECTURE.md, "The network surface"). `PostRead`
//! means POST-with-body READ: UniFi's report and system-log surfaces take query
//! parameters in a JSON body, which is why the guard is a closed
//! `(method, path)` registry rather than "GET only"; a method whitelist would
//! have silently blocked the entire time axis.
//!
//! Evidence grades, per entry (AGENTS.md: a claim above its grade is a defect):
//!
//! | Endpoint | Existence | Envelope |
//! |---|---|---|
//! | `stat/device` | Measured — live probe + `raw.json` fixture | Measured (fixture carries `{meta,data}`) |
//! | `stat/sta` | Measured — `sta.json` fixture | Measured |
//! | `stat/health` | Measured — `health.json` fixture (data-only extract) | Reasoned — v1 family shape |
//! | `stat/rogueap` | Measured — `rogue.json` fixture | Measured |
//! | `rest/wlanconf` | Measured — `wlan.json` fixture | Measured |
//! | `rest/networkconf` | Measured — live collect 2026-08-29, rows=3 | Measured |
//! | `stat/report/hourly.ap` | Measured — live probe + `rpt.json` fixture | Measured |
//! | `system-log/all` | Measured — live paging capture, 2026-08-29: 4,225 rows over 44 pages to a ~13-week floor | Measured (paged `{data,…}`) |
//! | `system-log/admin-activity` | Measured — live probe | Measured |
//! | `system-log/device-alert` | Measured — live probe | Measured |
//! | `system-log/client-connection` | Measured — live probe (with query params) + `roams.json` | Measured (bare array) |
//! | `self/sites` | Measured — live collect 2026-08-29, rows=1 | Measured |
//! | `integration/v1/sites` | Measured — live probe 2026-12-29 (`?limit=200`), rows=1 | Measured (paged `{offset,limit,count,totalCount,data}`) |
//! | `get/setting` | Measured — read live (`radio_ai` row) | Reasoned — v1 family shape |

use crate::types::{Mac, Site};

/// The only two verbs this tool can speak. There is deliberately no way to
/// express PUT/PATCH/DELETE, and no way to POST to a path outside this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    /// POST whose semantics are a read: parameters travel in the body.
    PostRead,
}

impl Method {
    /// Wire spelling, used in fetch records (output contract).
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::PostRead => "POST",
        }
    }
}

/// Response envelope, per surface: v1 session paths wrap rows as
/// `{"meta":…,"data":[…]}`; v2 system-log POST categories return an object
/// with a `"data"` array plus pagination fields; the v2 client-connection GET
/// returns a bare JSON array; Integration API list endpoints return an
/// `offset`/`limit`/`count`/`totalCount`/`data` page object. Per-entry evidence
/// grades live in the module header table above — most are Measured (live
/// probe, fixture corpus), not all. Recorded per fetch because responses are
/// stored verbatim, so every shape is inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeShape {
    V1MetaData,
    V2Paged,
    V2Bare,
    IntegrationPaged,
}

impl EnvelopeShape {
    /// Stable artifact spelling (output contract).
    pub fn as_str(&self) -> &'static str {
        match self {
            EnvelopeShape::V1MetaData => "v1_meta_data",
            EnvelopeShape::V2Paged => "v2_paged",
            EnvelopeShape::V2Bare => "v2_bare",
            EnvelopeShape::IntegrationPaged => "integration_paged",
        }
    }
}

/// One reachable endpoint. The variant set IS the authorization model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Primary I12 site-resolution source; siteless.
    SelfSites,
    /// Fallback I12 site-resolution source when `api/self/sites` rejects a
    /// local `View Only` API key with HTTP 401/403 (Reported on Network 11.1.61;
    /// Measured `?limit=200` on Network 11.1.65). Siteless.
    IntegrationSites,
    StatDevice,
    StatSta,
    StatHealth,
    StatRogueAp,
    RestWlanConf,
    RestNetworkConf,
    /// The controller's OWN application version, plus `previous_version`.
    /// Registered because a controller upgrade changes which fields the
    /// controller serves: one upgrade (10.5.67 -> 10.6.101, Measured) produced
    /// presence flips that read as configuration changes with no cause visible
    /// anywhere else in the log.
    StatSysinfo,
    /// The per-AP time axis: hourly buckets, stored raw so history accrues
    /// from the first snapshot.
    ReportHourlyAp,
    /// The per-client time axis: `signal` per client per hour (Measured
    /// 2026-08-31, with a control endpoint that came back negative).
    /// `hourly.ap` cannot supply this; its rows are keyed by AP only.
    ReportHourlyUser,
    /// The event feed: one surface, one cursor.
    SystemLogAll,
    /// Field-detail sidecar, refreshed on every `collect --events` (I23): the
    /// ONLY source of `updates[]` field-level old→new diffs, and therefore of a
    /// change's actor. Syncing it less often than the feed would make
    /// attribution decay while every command reported success.
    SystemLogAdminActivity,
    /// Field-detail sidecar, refreshed on every `collect --events` (I23):
    /// device-plane alerts such as radar and channel changes.
    SystemLogDeviceAlert,
    /// The controller's settings objects — including `radio_ai`, the
    /// optimizer's own configuration. SECRET-DENSE: collected only as an
    /// I21 declared projection (allow-list + dropped-keys record); the raw
    /// body must never reach the log. `collect` enforces that; this entry
    /// documents it.
    GetSetting,
    /// On-demand per-client history. The registry closes the path surface;
    /// query parameters are not expressible. A live probe exercised this
    /// endpoint with query parameters; the bare path sent here has not been
    /// verified separately.
    SystemLogClientConnection {
        mac: Mac,
    },
}

impl Endpoint {
    pub fn method(&self) -> Method {
        match self {
            Endpoint::SelfSites
            | Endpoint::IntegrationSites
            | Endpoint::StatDevice
            | Endpoint::StatSta
            | Endpoint::StatHealth
            | Endpoint::StatRogueAp
            | Endpoint::RestWlanConf
            | Endpoint::RestNetworkConf
            | Endpoint::GetSetting
            | Endpoint::StatSysinfo
            | Endpoint::SystemLogClientConnection { .. } => Method::Get,
            Endpoint::ReportHourlyAp
            | Endpoint::ReportHourlyUser
            | Endpoint::SystemLogAll
            | Endpoint::SystemLogAdminActivity
            | Endpoint::SystemLogDeviceAlert => Method::PostRead,
        }
    }

    /// Request path relative to the platform prefix (`transport` prepends
    /// `/proxy/network` on UniFi OS consoles).
    pub fn path(&self, site: &Site) -> String {
        match self {
            Endpoint::SelfSites => "api/self/sites".to_string(),
            Endpoint::IntegrationSites => "integration/v1/sites?limit=200".to_string(),
            Endpoint::StatDevice => format!("api/s/{site}/stat/device"),
            Endpoint::StatSta => format!("api/s/{site}/stat/sta"),
            Endpoint::StatHealth => format!("api/s/{site}/stat/health"),
            Endpoint::StatRogueAp => format!("api/s/{site}/stat/rogueap"),
            Endpoint::RestWlanConf => format!("api/s/{site}/rest/wlanconf"),
            Endpoint::RestNetworkConf => format!("api/s/{site}/rest/networkconf"),
            Endpoint::GetSetting => format!("api/s/{site}/get/setting"),
            Endpoint::StatSysinfo => format!("api/s/{site}/stat/sysinfo"),
            Endpoint::ReportHourlyAp => format!("api/s/{site}/stat/report/hourly.ap"),
            Endpoint::ReportHourlyUser => format!("api/s/{site}/stat/report/hourly.user"),
            Endpoint::SystemLogAll => format!("v2/api/site/{site}/system-log/all"),
            Endpoint::SystemLogAdminActivity => {
                format!("v2/api/site/{site}/system-log/admin-activity")
            }
            Endpoint::SystemLogDeviceAlert => {
                format!("v2/api/site/{site}/system-log/device-alert")
            }
            Endpoint::SystemLogClientConnection { mac } => {
                format!("v2/api/site/{site}/system-log/client-connection/{mac}")
            }
        }
    }

    pub fn envelope(&self) -> EnvelopeShape {
        match self {
            Endpoint::SelfSites
            | Endpoint::StatDevice
            | Endpoint::StatSta
            | Endpoint::StatHealth
            | Endpoint::StatRogueAp
            | Endpoint::RestWlanConf
            | Endpoint::RestNetworkConf
            | Endpoint::GetSetting
            | Endpoint::StatSysinfo
            | Endpoint::ReportHourlyAp
            | Endpoint::ReportHourlyUser => EnvelopeShape::V1MetaData,
            Endpoint::SystemLogAll
            | Endpoint::SystemLogAdminActivity
            | Endpoint::SystemLogDeviceAlert => EnvelopeShape::V2Paged,
            Endpoint::SystemLogClientConnection { .. } => EnvelopeShape::V2Bare,
            Endpoint::IntegrationSites => EnvelopeShape::IntegrationPaged,
        }
    }

    /// Stable identifier used in fetch records and snapshot artifacts. Part of
    /// the output contract: renaming one is a schema change, not a refactor.
    pub fn name(&self) -> &'static str {
        match self {
            Endpoint::SelfSites => "self_sites",
            Endpoint::IntegrationSites => "integration_sites",
            Endpoint::StatDevice => "stat_device",
            Endpoint::StatSta => "stat_sta",
            Endpoint::StatHealth => "stat_health",
            Endpoint::StatRogueAp => "stat_rogueap",
            Endpoint::RestWlanConf => "rest_wlanconf",
            Endpoint::RestNetworkConf => "rest_networkconf",
            Endpoint::GetSetting => "get_setting",
            Endpoint::StatSysinfo => "stat_sysinfo",
            Endpoint::ReportHourlyAp => "report_hourly_ap",
            Endpoint::ReportHourlyUser => "report_hourly_user",
            Endpoint::SystemLogAll => "system_log_all",
            Endpoint::SystemLogAdminActivity => "system_log_admin_activity",
            Endpoint::SystemLogDeviceAlert => "system_log_device_alert",
            Endpoint::SystemLogClientConnection { .. } => "system_log_client_connection",
        }
    }

    /// Every registered endpoint identifier.
    pub fn all_names() -> &'static [&'static str] {
        &[
            "self_sites",
            "integration_sites",
            "stat_device",
            "stat_sta",
            "stat_health",
            "stat_rogueap",
            "rest_wlanconf",
            "rest_networkconf",
            "get_setting",
            "stat_sysinfo",
            "report_hourly_ap",
            "report_hourly_user",
            "system_log_all",
            "system_log_admin_activity",
            "system_log_device_alert",
            "system_log_client_connection",
        ]
    }

    /// Whether a JSON body is required (and permitted) for this endpoint.
    pub fn wants_body(&self) -> bool {
        self.method() == Method::PostRead
    }

    /// Whether this endpoint belongs to the ambient `collect --snapshot`
    /// plan. Same rot-proofing pattern as [`Endpoint::is_config`]: the match
    /// is EXHAUSTIVE with no wildcard, so a new registry variant does not
    /// compile until it decides whether ambient state capture includes it,
    /// and the plan-binding test then forces `snapshot_plan` coverage.
    ///
    /// `self_sites` and `integration_sites` are false: site resolution runs
    /// once per invocation (I12) and the winning exchange is recorded, not part
    /// of the sited plan. `system-log/*` are false: events belong to
    /// `collect --events` and its cursor discipline.
    pub fn in_snapshot_plan(&self) -> bool {
        match self {
            Endpoint::StatDevice
            | Endpoint::StatSta
            | Endpoint::StatHealth
            | Endpoint::StatRogueAp
            | Endpoint::RestWlanConf
            | Endpoint::RestNetworkConf
            | Endpoint::GetSetting
            | Endpoint::StatSysinfo
            | Endpoint::ReportHourlyAp
            | Endpoint::ReportHourlyUser => true,
            Endpoint::SelfSites
            | Endpoint::IntegrationSites
            | Endpoint::SystemLogAll
            | Endpoint::SystemLogAdminActivity
            | Endpoint::SystemLogDeviceAlert
            | Endpoint::SystemLogClientConnection { .. } => false,
        }
    }

    /// Whether historical (non-newest) snapshots need this endpoint during
    /// longitudinal `check` evaluation. Exhaustive match (same rot-proofing
    /// pattern as [`Endpoint::is_config`] and [`Endpoint::in_snapshot_plan`]):
    /// adding a registry variant fails to compile until its longitudinal
    /// requirement is declared, and [`Endpoint::is_check_history_surface`]
    /// exposes the name predicate for filtered snapshot loading.
    ///
    /// Predicate-only surfaces (`stat_rogueap`, `rest_wlanconf`,
    /// `rest_networkconf`, `get_setting`, `stat_sysinfo`) are still read in
    /// full on the newest snapshot and by `diff`/`history`/`inspect`.
    pub fn in_check_history(&self) -> bool {
        match self {
            Endpoint::StatDevice
            | Endpoint::StatSta
            | Endpoint::StatHealth
            | Endpoint::ReportHourlyAp
            | Endpoint::ReportHourlyUser => true,
            Endpoint::SelfSites
            | Endpoint::IntegrationSites
            | Endpoint::StatRogueAp
            | Endpoint::RestWlanConf
            | Endpoint::RestNetworkConf
            | Endpoint::GetSetting
            | Endpoint::StatSysinfo
            | Endpoint::SystemLogAll
            | Endpoint::SystemLogAdminActivity
            | Endpoint::SystemLogDeviceAlert
            | Endpoint::SystemLogClientConnection { .. } => false,
        }
    }

    /// Resolve a snapshot response surface name back to its [`Endpoint`], or
    /// `None` for non-snapshot or unknown names.
    pub fn from_snapshot_surface(surface_name: &str) -> Option<Endpoint> {
        match surface_name {
            "stat_device" => Some(Endpoint::StatDevice),
            "stat_sta" => Some(Endpoint::StatSta),
            "stat_health" => Some(Endpoint::StatHealth),
            "stat_rogueap" => Some(Endpoint::StatRogueAp),
            "rest_wlanconf" => Some(Endpoint::RestWlanConf),
            "rest_networkconf" => Some(Endpoint::RestNetworkConf),
            "get_setting" => Some(Endpoint::GetSetting),
            "stat_sysinfo" => Some(Endpoint::StatSysinfo),
            "report_hourly_ap" => Some(Endpoint::ReportHourlyAp),
            "report_hourly_user" => Some(Endpoint::ReportHourlyUser),
            _ => None,
        }
    }

    /// True when `surface_name` is a snapshot response key needed by
    /// longitudinal `check` rules (delegates to [`Endpoint::in_check_history`]).
    pub fn is_check_history_surface(surface_name: &str) -> bool {
        Self::from_snapshot_surface(surface_name).is_some_and(|ep| ep.in_check_history())
    }

    /// Whether this endpoint's payload is configuration wholesale — the
    /// vendor's `rest/*` family. The match is deliberately EXHAUSTIVE with no
    /// wildcard: adding a registry variant does not compile until it declares
    /// its classification here, and the projection-binding test then forces
    /// drift-hash coverage for anything declared config. That chain —
    /// compiler, then test — is what stops the config projection rotting
    /// silently when the registry grows.
    ///
    /// `stat/device` is deliberately `false`: it is a telemetry endpoint
    /// carrying a config subtree (`radio_table`), and the projection handles
    /// that split explicitly rather than wholesale.
    pub fn is_config(&self) -> bool {
        match self {
            Endpoint::RestWlanConf | Endpoint::RestNetworkConf | Endpoint::GetSetting => true,
            Endpoint::SelfSites
            | Endpoint::IntegrationSites
            | Endpoint::StatDevice
            | Endpoint::StatSta
            | Endpoint::StatHealth
            | Endpoint::StatRogueAp
            | Endpoint::StatSysinfo
            | Endpoint::ReportHourlyAp
            | Endpoint::ReportHourlyUser
            | Endpoint::SystemLogAll
            | Endpoint::SystemLogAdminActivity
            | Endpoint::SystemLogDeviceAlert
            | Endpoint::SystemLogClientConnection { .. } => false,
        }
    }
}
