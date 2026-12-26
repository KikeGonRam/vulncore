use crate::cve_matcher::{
    apply_cve_record, group_by_source, merge_duplicates, parse_score, to_vulnerabilities,
    CveMatcher, OsvVuln,
};
use crate::distro::Distro;
use crate::models::{
    Package, PackageManager, PortResult, PortState, ScanOutput, Severity, Vulnerability,
};
use crate::pkg_reader::{parse_apk_list_line, parse_dpkg_line};

#[test]
fn test_port_scanner_creates() {
    use crate::port_scanner::PortScanner;
    let scanner = PortScanner::new(100, 8);
    drop(scanner);
}

#[test]
fn test_severity_from_cvss() {
    assert_eq!(Severity::from_cvss(9.8), Severity::Critical);
    assert_eq!(Severity::from_cvss(7.5), Severity::High);
    assert_eq!(Severity::from_cvss(5.0), Severity::Medium);
    assert_eq!(Severity::from_cvss(2.0), Severity::Low);
}

#[test]
fn test_severity_ordering() {
    assert!(Severity::Critical > Severity::High);
    assert!(Severity::High > Severity::Medium);
    assert!(Severity::Medium > Severity::Low);
    assert!(Severity::Low > Severity::Unknown);
}

#[test]
fn test_scan_output_summary_ports() {
    let ports = vec![
        PortResult {
            port: 22,
            protocol: "tcp".into(),
            state: PortState::Open,
            service: Some("ssh".into()),
            banner: None,
            version: None,
        },
        PortResult {
            port: 80,
            protocol: "tcp".into(),
            state: PortState::Open,
            service: Some("http".into()),
            banner: None,
            version: None,
        },
        PortResult {
            port: 81,
            protocol: "tcp".into(),
            state: PortState::Closed,
            service: None,
            banner: None,
            version: None,
        },
        PortResult {
            port: 443,
            protocol: "tcp".into(),
            state: PortState::Filtered,
            service: Some("https".into()),
            banner: None,
            version: None,
        },
    ];
    let output = ScanOutput::ports(ports);
    assert_eq!(output.summary.total_ports_scanned, 4);
    assert_eq!(output.summary.open_ports, 2);
    assert_eq!(output.scan_type, "ports");
}

#[test]
fn test_scan_output_json_roundtrip() {
    let ports = vec![PortResult {
        port: 22,
        protocol: "tcp".into(),
        state: PortState::Open,
        service: Some("ssh".into()),
        banner: None,
        version: None,
    }];
    let output = ScanOutput::ports(ports);
    let json = serde_json::to_string(&output).unwrap();
    let parsed: ScanOutput = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.scan_type, "ports");
    assert_eq!(parsed.summary.open_ports, 1);
}

#[test]
fn test_package_manager_serialization() {
    let pkg = Package {
        name: "openssl".into(),
        version: "3.0.2".into(),
        arch: Some("amd64".into()),
        manager: PackageManager::Dpkg,
        source: None,
    };
    let json = serde_json::to_string(&pkg).unwrap();
    assert!(json.contains("\"dpkg\""));
    assert!(json.contains("openssl"));
}

#[test]
fn test_vulnerability_severity_json() {
    let v = Vulnerability {
        cve_id: "CVE-2024-1234".into(),
        package_name: "curl".into(),
        installed_version: "7.81.0".into(),
        fixed_version: Some("8.4.0".into()),
        severity: Severity::High,
        cvss_score: Some(7.5),
        is_exploited: true,
        exploit_score: Some(0.95),
        description: "Test vulnerability".into(),
        references: vec!["https://example.com".into()],
        published: None,
    };
    let json = serde_json::to_string(&v).unwrap();
    assert!(json.contains("\"HIGH\""));
    assert!(json.contains("CVE-2024-1234"));
    assert!(json.contains("\"is_exploited\":true"));
}

#[test]
fn test_port_state_serialization() {
    let p = PortResult {
        port: 443,
        protocol: "tcp".into(),
        state: PortState::Open,
        service: Some("https".into()),
        banner: None,
        version: None,
    };
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains("\"open\""));
    assert!(json.contains("443"));
}

const VECTOR_HIGH: &str = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H";

fn package(name: &str, version: &str) -> Package {
    Package {
        name: name.into(),
        version: version.into(),
        arch: None,
        manager: PackageManager::Dpkg,
        source: None,
    }
}

fn record(json: serde_json::Value) -> OsvVuln {
    serde_json::from_value(json).unwrap()
}

// Trimmed from the real OSV records of util-linux.
fn debian_cve() -> OsvVuln {
    record(serde_json::json!({
        "id": "DEBIAN-CVE-2024-28085",
        "details": "wall in util-linux allows escape sequences",
        "upstream": ["CVE-2024-28085"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"}],
        "affected": [
            {"package": {"name": "util-linux", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.39.3-11"}]}]},
            {"package": {"name": "util-linux", "ecosystem": "Debian:12"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u1"}]}]}
        ]
    }))
}

fn debian_advisory() -> OsvVuln {
    record(serde_json::json!({
        "id": "DSA-5055-1",
        "summary": "util-linux - security update",
        "upstream": ["CVE-2021-3995", "CVE-2021-3996", "DEBIAN-CVE-2021-3995", "DEBIAN-CVE-2021-3996"],
        "affected": [
            {"package": {"name": "util-linux", "ecosystem": "Debian:11"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.36.1-8+deb11u1"}]}]}
        ]
    }))
}

#[test]
fn test_parse_score_reads_cvss_vectors() {
    assert_eq!(
        parse_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        Some(9.8)
    );
    assert_eq!(parse_score(VECTOR_HIGH), Some(7.8));
    assert_eq!(
        parse_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:N"),
        Some(6.5)
    );
    assert_eq!(
        parse_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
        Some(9.3)
    );
    assert_eq!(parse_score("7.5"), Some(7.5));
    assert_eq!(parse_score("medium"), None);
}

#[test]
fn test_parse_score_reads_v4_with_undefined_metrics() {
    // Vector of DEBIAN-CVE-2026-76642, exactly as OSV returns it.
    let vector = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X";
    assert_eq!(parse_score(vector), Some(8.5));
}

#[test]
fn test_debian_cve_gets_severity_plain_id_and_release_fix() {
    let found = to_vulnerabilities(
        &debian_cve(),
        &package("util-linux", "2.38.1-5"),
        "Debian:12",
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].cve_id, "CVE-2024-28085");
    assert_eq!(found[0].severity, Severity::Low);
    assert_eq!(found[0].cvss_score, Some(3.3));
    assert_eq!(found[0].fixed_version.as_deref(), Some("2.38.1-5+deb12u1"));
}

#[test]
fn test_fixed_version_ignores_other_releases() {
    let found = to_vulnerabilities(
        &debian_cve(),
        &package("util-linux", "2.36.1-8"),
        "Debian:11",
    );
    assert_eq!(found[0].fixed_version, None);
}

#[test]
fn test_advisory_becomes_one_entry_per_cve() {
    let found = to_vulnerabilities(
        &debian_advisory(),
        &package("util-linux", "2.36.1-8"),
        "Debian:11",
    );
    let ids: Vec<&str> = found.iter().map(|v| v.cve_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2021-3995", "CVE-2021-3996"]);
    assert!(found
        .iter()
        .all(|v| v.fixed_version.as_deref() == Some("2.36.1-8+deb11u1")));
}

#[test]
fn test_grouped_score_is_not_copied_to_each_cve() {
    let mut grouped = serde_json::json!({
        "id": "RHSA-2025:0001",
        "upstream": ["CVE-2025-0001", "CVE-2025-0002"],
        "severity": [{"type": "CVSS_V3", "score": VECTOR_HIGH}]
    });
    let pkg = package("openssl", "3.0.7");
    let found = to_vulnerabilities(&record(grouped.clone()), &pkg, "Red Hat");
    assert!(found.iter().all(|v| v.cvss_score.is_none()));

    grouped["upstream"] = serde_json::json!(["CVE-2025-0001"]);
    let found = to_vulnerabilities(&record(grouped), &pkg, "Red Hat");
    assert_eq!(found[0].severity, Severity::High);
}

#[test]
fn test_advisory_without_cve_keeps_its_id() {
    let advisory = record(serde_json::json!({"id": "DSA-1-1", "summary": "tzdata - update"}));
    let found = to_vulnerabilities(&advisory, &package("tzdata", "1"), "Debian:12");
    assert_eq!(found[0].cve_id, "DSA-1-1");
    assert_eq!(found[0].severity, Severity::Unknown);
}

#[test]
fn test_merge_keeps_score_and_fixed_version() {
    let pkg = package("util-linux", "2.38.1-5");
    let advisory = record(serde_json::json!({
        "id": "DSA-5650-1",
        "upstream": ["CVE-2024-28085", "DEBIAN-CVE-2024-28085"],
        "affected": [{"package": {"name": "util-linux", "ecosystem": "Debian:12"},
                      "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u1"}]}]}]
    }));
    let mut all = to_vulnerabilities(&advisory, &pkg, "Debian:12");
    all.extend(to_vulnerabilities(&debian_advisory(), &pkg, "Debian:12"));
    all.extend(to_vulnerabilities(&debian_cve(), &pkg, "Debian:12"));

    let merged = merge_duplicates(all);
    assert_eq!(merged.len(), 3);
    let cve = merged
        .iter()
        .find(|v| v.cve_id == "CVE-2024-28085")
        .unwrap();
    assert_eq!(cve.severity, Severity::Low);
    assert!(cve.fixed_version.is_some());
}

#[test]
fn test_merge_keeps_same_cve_in_other_package() {
    let mut all = to_vulnerabilities(&debian_cve(), &package("util-linux", "1"), "Debian:12");
    all.extend(to_vulnerabilities(
        &debian_cve(),
        &package("bsdutils", "1"),
        "Debian:12",
    ));
    assert_eq!(merge_duplicates(all).len(), 2);
}

#[test]
fn test_cve_record_completes_advisory() {
    let pkg = package("util-linux", "2.36.1-8");
    let mut found = to_vulnerabilities(&debian_advisory(), &pkg, "Debian:11");
    let cve = record(serde_json::json!({
        "id": "CVE-2021-3995",
        "details": "A logic error was found in libmount",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"}]
    }));
    apply_cve_record(&mut found[0], &cve);
    assert_eq!(found[0].severity, Severity::Medium);
    assert_eq!(found[0].cvss_score, Some(5.5));
    assert_eq!(found[0].description, "A logic error was found in libmount");
}

#[test]
fn test_summary_counts_unknown() {
    let pkg = package("util-linux", "2.36.1-8");
    let found = to_vulnerabilities(&debian_advisory(), &pkg, "Debian:11");
    assert_eq!(ScanOutput::packages(vec![pkg], found).summary.unknown, 2);
}

#[test]
fn test_osv_ecosystem_includes_release() {
    let cases = [
        (
            "ID=debian\nVERSION_ID=\"11\"\nVERSION=\"11 (bullseye)\"",
            PackageManager::Dpkg,
            "Debian:11",
        ),
        (
            "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS\"",
            PackageManager::Dpkg,
            "Ubuntu:22.04:LTS",
        ),
        (
            "ID=ubuntu\nVERSION_ID=\"25.10\"\nVERSION=\"25.10\"",
            PackageManager::Dpkg,
            "Ubuntu:25.10",
        ),
        (
            "ID=alpine\nVERSION_ID=3.19.1",
            PackageManager::Apk,
            "Alpine:v3.19",
        ),
        (
            "ID=debian\nPRETTY_NAME=\"Debian sid\"",
            PackageManager::Dpkg,
            "Debian",
        ),
        ("", PackageManager::Rpm, "Red Hat"),
    ];
    for (os_release, manager, expected) in cases {
        assert_eq!(Distro::parse(os_release).osv_ecosystem(&manager), expected);
    }
}

#[test]
fn test_dpkg_line_reads_source_package() {
    let line = "libssl1.1\t1.1.1w-0+deb11u3\tamd64\topenssl\t1.1.1w-0+deb11u3";
    let pkg = parse_dpkg_line(line).unwrap();
    assert_eq!(pkg.name, "libssl1.1");
    assert_eq!(pkg.arch.as_deref(), Some("amd64"));
    assert_eq!(pkg.advisory_key().name, "openssl");
}

#[test]
fn test_dpkg_line_keeps_source_version() {
    // bsdutils has its own epoch, which its source does not.
    let line = "bsdutils\t1:2.36.1-8+deb11u2\tamd64\tutil-linux\t2.36.1-8+deb11u2";
    let pkg = parse_dpkg_line(line).unwrap();
    assert_eq!(pkg.version, "1:2.36.1-8+deb11u2");
    assert_eq!(pkg.advisory_key().version, "2.36.1-8+deb11u2");
}

#[test]
fn test_dpkg_line_without_source_uses_its_name() {
    let pkg = parse_dpkg_line("curl\t7.88.1-10\tamd64").unwrap();
    assert_eq!(pkg.source, None);
    assert_eq!(pkg.advisory_key().name, "curl");
    assert!(parse_dpkg_line("").is_none());
}

#[test]
fn test_apk_list_line_reads_origin() {
    let line = "libssl3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]";
    let pkg = parse_apk_list_line(line).unwrap();
    assert_eq!(pkg.name, "libssl3");
    assert_eq!(pkg.version, "3.5.10-r0");
    assert_eq!(pkg.advisory_key().name, "openssl");

    let line =
        "alpine-baselayout-data-3.8.0-r0 x86_64 {alpine-baselayout} (GPL-2.0-only) [installed]";
    assert_eq!(
        parse_apk_list_line(line).unwrap().name,
        "alpine-baselayout-data"
    );
}

#[test]
fn test_library_reports_the_advisories_of_its_source() {
    let line = "libssl1.1\t1.1.1w-0+deb11u3\tamd64\topenssl\t1.1.1w-0+deb11u3";
    let library = parse_dpkg_line(line).unwrap();
    let advisory = record(serde_json::json!({
        "id": "DLA-1-1",
        "upstream": ["CVE-2025-9230"],
        "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:11"},
                      "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1.1w-0+deb11u4"}]}]}]
    }));
    let found = to_vulnerabilities(&advisory, &library, "Debian:11");
    assert_eq!(found[0].package_name, "libssl1.1");
    assert_eq!(found[0].fixed_version.as_deref(), Some("1.1.1w-0+deb11u4"));
}

#[test]
fn test_packages_of_one_source_share_a_query() {
    let packages: Vec<Package> = [
        "libssl1.1\t1.1.1w\tamd64\topenssl\t1.1.1w",
        "curl\t7.88\tamd64\tcurl\t7.88",
        "openssl\t1.1.1w\tamd64\topenssl\t1.1.1w",
    ]
    .iter()
    .filter_map(|line| parse_dpkg_line(line))
    .collect();
    let groups = group_by_source(&packages);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].0.name, "openssl");
    assert_eq!(groups[0].1.len(), 2);
}

/// Local server that answers each connection with the next response, then closes.
async fn osv_server(responses: Vec<&'static str>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        for response in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    url
}

const OSV_BAD_REQUEST: &str =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 17\r\nConnection: close\r\n\r\ninvalid ecosystem";
const OSV_NO_RESULTS: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

#[tokio::test]
async fn test_unreachable_osv_is_an_error() {
    let matcher = CveMatcher::with_osv_url("http://127.0.0.1:1");
    let packages: Vec<Package> = (0..50).map(|i| package(&format!("p{i}"), "1")).collect();
    let started = std::time::Instant::now();
    let error = matcher.match_packages(&packages).await.unwrap_err();
    assert!(error.to_string().contains("packages were not checked"));
    // It gives up early instead of trying every package.
    assert!(started.elapsed().as_secs() < 20);
}

#[tokio::test]
async fn test_rejected_query_is_an_error_with_its_reason() {
    let matcher = CveMatcher::with_osv_url(&osv_server(vec![OSV_BAD_REQUEST]).await);
    let error = matcher.match_packages(&[package("bash", "5.2")]).await;
    assert!(error.unwrap_err().to_string().contains("invalid ecosystem"));
}

#[tokio::test]
async fn test_partial_failure_is_counted() {
    let url = osv_server(vec![OSV_NO_RESULTS, OSV_BAD_REQUEST]).await;
    let packages = [package("bash", "5.2"), package("curl", "8")];
    let report = CveMatcher::with_osv_url(&url)
        .match_packages(&packages)
        .await;
    assert_eq!(report.unwrap().failed_queries, 1);
}
