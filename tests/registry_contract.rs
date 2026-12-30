//! The registry IS the network authorization model, so its contents are a
//! contract, not an implementation detail. This table is a hand-kept mirror of
//! the registry block in docs/ARCHITECTURE.md ("The network surface"): it
//! pins the CODE side, so any code change must touch this file too. It cannot
//! see the doc — keeping doc and table in agreement is a human obligation,
//! not a test guarantee.

use uniscope::registry::{Endpoint, EnvelopeShape, Method};
use uniscope::types::{Mac, Site};

/// A site name no vendor would ship as a default: if it appears in every
/// sited path, the path was built from the resolved site and not from a
/// literal (I12).
const CANARY_SITE: &str = "sitetest-canary-x7";

fn canary() -> Site {
    Site::resolved(CANARY_SITE).unwrap()
}

#[test]
fn registry_matches_the_architecture_doc() {
    let mac = Mac::parse("aa:bb:cc:dd:ee:0a").unwrap();
    let expected: Vec<(Endpoint, Method, String, EnvelopeShape)> = vec![
        (
            Endpoint::SelfSites,
            Method::Get,
            "api/self/sites".into(),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::IntegrationSites,
            Method::Get,
            "integration/v1/sites?limit=200".into(),
            EnvelopeShape::IntegrationPaged,
        ),
        (
            Endpoint::StatDevice,
            Method::Get,
            format!("api/s/{CANARY_SITE}/stat/device"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::StatSta,
            Method::Get,
            format!("api/s/{CANARY_SITE}/stat/sta"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::StatHealth,
            Method::Get,
            format!("api/s/{CANARY_SITE}/stat/health"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::StatRogueAp,
            Method::Get,
            format!("api/s/{CANARY_SITE}/stat/rogueap"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::RestWlanConf,
            Method::Get,
            format!("api/s/{CANARY_SITE}/rest/wlanconf"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::RestNetworkConf,
            Method::Get,
            format!("api/s/{CANARY_SITE}/rest/networkconf"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::GetSetting,
            Method::Get,
            format!("api/s/{CANARY_SITE}/get/setting"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::StatSysinfo,
            Method::Get,
            format!("api/s/{CANARY_SITE}/stat/sysinfo"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::ReportHourlyAp,
            Method::PostRead,
            format!("api/s/{CANARY_SITE}/stat/report/hourly.ap"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::ReportHourlyUser,
            Method::PostRead,
            format!("api/s/{CANARY_SITE}/stat/report/hourly.user"),
            EnvelopeShape::V1MetaData,
        ),
        (
            Endpoint::SystemLogAll,
            Method::PostRead,
            format!("v2/api/site/{CANARY_SITE}/system-log/all"),
            EnvelopeShape::V2Paged,
        ),
        (
            Endpoint::SystemLogAdminActivity,
            Method::PostRead,
            format!("v2/api/site/{CANARY_SITE}/system-log/admin-activity"),
            EnvelopeShape::V2Paged,
        ),
        (
            Endpoint::SystemLogDeviceAlert,
            Method::PostRead,
            format!("v2/api/site/{CANARY_SITE}/system-log/device-alert"),
            EnvelopeShape::V2Paged,
        ),
        (
            Endpoint::SystemLogClientConnection { mac: mac.clone() },
            Method::Get,
            format!("v2/api/site/{CANARY_SITE}/system-log/client-connection/aa:bb:cc:dd:ee:0a"),
            EnvelopeShape::V2Bare,
        ),
    ];

    let site = canary();
    for (endpoint, method, path, envelope) in &expected {
        assert_eq!(endpoint.method(), *method, "{}", endpoint.name());
        assert_eq!(&endpoint.path(&site), path, "{}", endpoint.name());
        assert_eq!(endpoint.envelope(), *envelope, "{}", endpoint.name());
    }

    // The registry is closed: this count is the whole network surface. A new
    // variant must be added to the ARCHITECTURE doc and to this table in the
    // same change, or this assertion goes stale and starts lying.
    assert_eq!(
        expected.len(),
        16,
        "registry size drifted from the contract table"
    );
}

#[test]
fn every_sited_path_carries_the_resolved_site() {
    // I12: the canary must appear in every path except the resolution source
    // itself. If any path lacks it, a literal crept in.
    let site = canary();
    let mac = Mac::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let all = [
        Endpoint::StatDevice,
        Endpoint::StatSta,
        Endpoint::StatHealth,
        Endpoint::StatRogueAp,
        Endpoint::RestWlanConf,
        Endpoint::RestNetworkConf,
        Endpoint::GetSetting,
        Endpoint::StatSysinfo,
        Endpoint::ReportHourlyAp,
        Endpoint::ReportHourlyUser,
        Endpoint::SystemLogAll,
        Endpoint::SystemLogAdminActivity,
        Endpoint::SystemLogDeviceAlert,
        Endpoint::SystemLogClientConnection { mac },
    ];
    for endpoint in &all {
        let path = endpoint.path(&site);
        assert!(
            path.contains(CANARY_SITE),
            "{} path {path:?} does not embed the resolved site",
            endpoint.name()
        );
        assert!(
            !path.contains("default"),
            "{} path {path:?} contains a suspicious literal",
            endpoint.name()
        );
    }
}

#[test]
fn self_sites_path_is_siteless() {
    // The pre-resolution endpoints: the placeholder Site must be inert.
    // This is the proof `Site::pre_resolution` cites in its contract.
    let self_path = Endpoint::SelfSites.path(&Site::pre_resolution());
    assert_eq!(self_path, "api/self/sites");
    assert!(!self_path.contains("pre-resolution"));

    let integration_path = Endpoint::IntegrationSites.path(&Site::pre_resolution());
    assert_eq!(integration_path, "integration/v1/sites?limit=200");
    assert!(!integration_path.contains("pre-resolution"));
}

#[test]
fn envelope_shape_is_consistent_with_api_generation() {
    // Structural self-check: v1 paths (api/...) are enveloped; v2 paths carry
    // either the paged object (POST categories) or a bare array (GET
    // client-connection); integration/v1 paths carry the offset/limit/totalCount
    // paged object. Measured against a live controller.
    let site = canary();
    let mac = Mac::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let all = [
        Endpoint::SelfSites,
        Endpoint::IntegrationSites,
        Endpoint::StatDevice,
        Endpoint::StatSta,
        Endpoint::StatHealth,
        Endpoint::StatRogueAp,
        Endpoint::RestWlanConf,
        Endpoint::RestNetworkConf,
        Endpoint::GetSetting,
        Endpoint::StatSysinfo,
        Endpoint::ReportHourlyAp,
        Endpoint::ReportHourlyUser,
        Endpoint::SystemLogAll,
        Endpoint::SystemLogAdminActivity,
        Endpoint::SystemLogDeviceAlert,
        Endpoint::SystemLogClientConnection { mac },
    ];
    for endpoint in &all {
        let path = endpoint.path(&site);
        let is_v2 = path.starts_with("v2/");
        let is_integration = path.starts_with("integration/v1/");
        match endpoint.envelope() {
            EnvelopeShape::V1MetaData => {
                assert!(
                    !is_v2 && !is_integration,
                    "{} claims v1 envelope on a non-v1 path ({path})",
                    endpoint.name()
                )
            }
            EnvelopeShape::V2Paged | EnvelopeShape::V2Bare => {
                assert!(is_v2, "{} claims v2 envelope on a v1 path", endpoint.name())
            }
            EnvelopeShape::IntegrationPaged => {
                assert!(
                    is_integration,
                    "{} claims integration envelope on a non-integration path ({path})",
                    endpoint.name()
                )
            }
        }
    }
}

#[test]
fn endpoint_names_are_unique_and_stable() {
    // Fetch-record identifiers are part of the output contract; a collision or
    // accidental rename would corrupt the reachability matrix silently.
    let mac = Mac::parse("aa:bb:cc:dd:ee:ff").unwrap();
    let expected = [
        (Endpoint::SelfSites.name(), "self_sites"),
        (Endpoint::IntegrationSites.name(), "integration_sites"),
        (Endpoint::StatDevice.name(), "stat_device"),
        (Endpoint::StatSta.name(), "stat_sta"),
        (Endpoint::StatHealth.name(), "stat_health"),
        (Endpoint::StatRogueAp.name(), "stat_rogueap"),
        (Endpoint::RestWlanConf.name(), "rest_wlanconf"),
        (Endpoint::RestNetworkConf.name(), "rest_networkconf"),
        (Endpoint::GetSetting.name(), "get_setting"),
        (Endpoint::StatSysinfo.name(), "stat_sysinfo"),
        (Endpoint::ReportHourlyAp.name(), "report_hourly_ap"),
        (Endpoint::ReportHourlyUser.name(), "report_hourly_user"),
        (Endpoint::SystemLogAll.name(), "system_log_all"),
        (
            Endpoint::SystemLogAdminActivity.name(),
            "system_log_admin_activity",
        ),
        (
            Endpoint::SystemLogDeviceAlert.name(),
            "system_log_device_alert",
        ),
        (
            Endpoint::SystemLogClientConnection { mac }.name(),
            "system_log_client_connection",
        ),
    ];
    assert_eq!(
        expected.len(),
        16,
        "endpoint name list drifted from registry size"
    );
    for (actual, stable) in expected {
        assert_eq!(actual, stable);
    }
    let unique: std::collections::HashSet<&str> = expected.iter().map(|(a, _)| *a).collect();
    assert_eq!(
        unique.len(),
        expected.len(),
        "duplicate endpoint names: {expected:?}"
    );
    let expected_names: Vec<&str> = expected.iter().map(|(_, s)| *s).collect();
    assert_eq!(
        Endpoint::all_names(),
        expected_names.as_slice(),
        "Endpoint::all_names() drifted from variant list"
    );
}

#[test]
fn check_history_surface_predicate_matches_endpoint_declaration() {
    for ep in [
        Endpoint::StatDevice,
        Endpoint::StatSta,
        Endpoint::StatHealth,
        Endpoint::ReportHourlyAp,
        Endpoint::ReportHourlyUser,
    ] {
        assert_eq!(Endpoint::from_snapshot_surface(ep.name()), Some(ep.clone()));
        assert!(
            ep.in_check_history(),
            "{} must be in check history",
            ep.name()
        );
        assert!(Endpoint::is_check_history_surface(ep.name()));
    }
    // Negative controls (Rule 2a): predicate-only & event endpoints stay out.
    for ep in [
        Endpoint::SelfSites,
        Endpoint::IntegrationSites,
        Endpoint::StatRogueAp,
        Endpoint::RestWlanConf,
        Endpoint::RestNetworkConf,
        Endpoint::GetSetting,
        Endpoint::StatSysinfo,
        Endpoint::SystemLogAll,
        Endpoint::SystemLogAdminActivity,
        Endpoint::SystemLogDeviceAlert,
    ] {
        assert_eq!(
            Endpoint::from_snapshot_surface(ep.name()).is_some(),
            ep.in_snapshot_plan(),
            "from_snapshot_surface must match in_snapshot_plan for {}",
            ep.name()
        );
        assert!(
            !ep.in_check_history(),
            "{} must NOT be in check history",
            ep.name()
        );
        assert!(!Endpoint::is_check_history_surface(ep.name()));
    }
    assert!(!Endpoint::is_check_history_surface("invented_surface"));
}
