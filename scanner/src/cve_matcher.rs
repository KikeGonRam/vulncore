use crate::distro::Distro;
use crate::models::{Package, PackageManager, Severity, SourcePackage, Vulnerability};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tokio::task::JoinSet;
use tracing::{info, warn};

const OSV_API_BASE: &str = "https://api.osv.dev/v1/query";
const OSV_VULN_BASE: &str = "https://api.osv.dev/v1/vulns";
const OSV_LOOKUP_CONCURRENCY: usize = 10;
/// Without a single answer after these queries, OSV is considered unreachable.
const OSV_MAX_INITIAL_FAILURES: usize = 3;
const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_API_BASE: &str = "https://api.first.org/data/v1/epss";

pub struct CveMatcher {
    client: reqwest::Client,
    distro: Distro,
    osv_url: String,
}

/// Vulnerabilities found, and how many queries could not be answered.
#[derive(Debug, Default)]
pub struct MatchReport {
    pub vulnerabilities: Vec<Vulnerability>,
    pub failed_queries: usize,
}

// OSV API structures
#[derive(Serialize)]
struct OsvQuery {
    package: OsvPackage,
    version: String,
}

#[derive(Serialize)]
struct OsvPackage {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize, Debug)]
struct OsvResponse {
    vulns: Option<Vec<OsvVuln>>,
}

#[derive(Deserialize, Debug, Default)]
pub(crate) struct OsvVuln {
    id: String,
    summary: Option<String>,
    details: Option<String>,
    severity: Option<Vec<OsvSeverity>>,
    references: Option<Vec<OsvReference>>,
    affected: Option<Vec<OsvAffected>>,
    aliases: Option<Vec<String>>,
    upstream: Option<Vec<String>>,
}

#[derive(Deserialize, Debug)]
struct OsvSeverity {
    score: Option<String>,
}

#[derive(Deserialize, Debug)]
struct OsvReference {
    url: String,
}

#[derive(Deserialize, Debug)]
struct OsvAffected {
    package: Option<OsvAffectedPackage>,
    ranges: Option<Vec<OsvRange>>,
}

#[derive(Deserialize, Debug)]
struct OsvAffectedPackage {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize, Debug)]
struct OsvRange {
    events: Option<Vec<OsvEvent>>,
}

#[derive(Deserialize, Debug)]
struct OsvEvent {
    fixed: Option<String>,
}

// CISA KEV Structures
#[derive(Deserialize, Debug)]
struct CisaKevResponse {
    vulnerabilities: Vec<CisaKevVuln>,
}

#[derive(Deserialize, Debug)]
struct CisaKevVuln {
    #[serde(rename = "cveID")]
    cve_id: String,
}

// EPSS Structures
#[derive(Deserialize, Debug)]
struct EpssResponse {
    data: Vec<EpssData>,
}

#[derive(Deserialize, Debug)]
struct EpssData {
    cve: String,
    epss: String,
}

/// Matches packages against OSV, reporting setup and query failures alike.
pub async fn check(packages: &[Package]) -> Result<MatchReport> {
    CveMatcher::new()?.match_packages(packages).await
}

impl CveMatcher {
    /// Fails when the system has no CA certificates to verify OSV with.
    pub fn new() -> Result<Self> {
        Ok(CveMatcher {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .user_agent("VulnCore/0.1")
                .build()
                .context("could not prepare the OSV connection, packages were not checked")?,
            distro: Distro::detect(),
            osv_url: OSV_API_BASE.to_string(),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_osv_url(url: &str) -> Self {
        CveMatcher {
            osv_url: url.to_string(),
            ..Self::new().unwrap()
        }
    }

    /// Fails when OSV answers no query: an empty report would look like a clean system.
    pub async fn match_packages(&self, packages: &[Package]) -> Result<MatchReport> {
        let mut vulnerabilities = Vec::new();
        let mut answered = 0;
        let mut failed_queries = 0;

        if let Some(pkg) = packages.first() {
            let ecosystem = self.distro.osv_ecosystem(&pkg.manager);
            info!("Querying OSV ecosystem {}", ecosystem);
            if matches!(pkg.manager, PackageManager::Dpkg | PackageManager::Apk)
                && !ecosystem.contains(':')
            {
                warn!("Unknown distribution release: results may include advisories already fixed");
            }
        }

        let groups = group_by_source(packages);
        let max_failures = groups.len().min(OSV_MAX_INITIAL_FAILURES);
        for (source, built) in groups {
            let ecosystem = self.distro.osv_ecosystem(&built[0].manager);
            match self.query_osv(&source, &ecosystem).await {
                Ok(records) => {
                    answered += 1;
                    vulnerabilities.extend(records.iter().flat_map(|record| {
                        built
                            .iter()
                            .flat_map(|pkg| to_vulnerabilities(record, pkg, &ecosystem))
                    }));
                }
                Err(e) => {
                    failed_queries += 1;
                    if answered == 0 && failed_queries >= max_failures {
                        bail!("could not query OSV, packages were not checked: {e:#}");
                    }
                    warn!("OSV query failed for {}: {}", source.name, e);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }

        let mut vulnerabilities = merge_duplicates(vulnerabilities);
        self.fill_from_cve_records(&mut vulnerabilities).await;

        // Exploitation data only matters when there is something to flag.
        if !vulnerabilities.is_empty() {
            let exploited_cves = self.fetch_cisa_kev().await.unwrap_or_else(|e| {
                warn!(
                    "CISA KEV unavailable, exploited CVEs are not flagged: {}",
                    e
                );
                HashSet::new()
            });
            for v in &mut vulnerabilities {
                v.is_exploited = exploited_cves.contains(&v.cve_id);
            }

            let cve_ids: Vec<String> = vulnerabilities.iter().map(|v| v.cve_id.clone()).collect();
            if let Ok(epss_map) = self.fetch_epss_scores(&cve_ids).await {
                for v in &mut vulnerabilities {
                    if let Some(score) = epss_map.get(&v.cve_id) {
                        v.exploit_score = Some(*score);
                    }
                }
            }
        }

        vulnerabilities.sort_by(|a, b| b.severity.cmp(&a.severity));

        info!("Found {} vulnerabilities", vulnerabilities.len());
        Ok(MatchReport {
            vulnerabilities,
            failed_queries,
        })
    }

    async fn fetch_cisa_kev(&self) -> Result<HashSet<String>> {
        info!("Fetching CISA KEV catalog...");
        let response = self.client.get(CISA_KEV_URL).send().await?;
        if !response.status().is_success() {
            return Ok(HashSet::new());
        }

        let kev: CisaKevResponse = response.json().await?;
        let mut exploited = HashSet::new();
        for v in kev.vulnerabilities {
            exploited.insert(v.cve_id);
        }
        info!("Loaded {} known exploited vulnerabilities", exploited.len());
        Ok(exploited)
    }

    async fn fetch_epss_scores(&self, cve_ids: &[String]) -> Result<HashMap<String, f32>> {
        if cve_ids.is_empty() {
            return Ok(HashMap::new());
        }

        info!("Fetching EPSS scores for {} CVEs...", cve_ids.len());
        let mut map = HashMap::new();

        // EPSS API supports comma-separated CVEs
        let chunks = cve_ids.chunks(50); // Process in batches of 50
        for chunk in chunks {
            let cve_list = chunk.join(",");
            let url = format!("{}?cve={}", EPSS_API_BASE, cve_list);

            if let Ok(response) = self.client.get(url).send().await {
                if response.status().is_success() {
                    if let Ok(epss_res) = response.json::<EpssResponse>().await {
                        for data in epss_res.data {
                            if let Ok(score) = data.epss.parse::<f32>() {
                                map.insert(data.cve, score);
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        Ok(map)
    }

    /// Distribution advisories (DSA, DLA, USN...) carry no score of their own, so it is
    /// taken from the record of each CVE they fix.
    async fn fill_from_cve_records(&self, vulnerabilities: &mut [Vulnerability]) {
        let pending: HashSet<String> = vulnerabilities
            .iter()
            .filter(|v| needs_cve_record(v))
            .map(|v| v.cve_id.clone())
            .collect();
        if pending.is_empty() {
            return;
        }

        info!("Fetching {} CVE records from OSV...", pending.len());
        let mut queue = pending.into_iter();
        let mut tasks = JoinSet::new();
        let mut records = HashMap::new();
        loop {
            while tasks.len() < OSV_LOOKUP_CONCURRENCY {
                let Some(cve_id) = queue.next() else { break };
                let client = self.client.clone();
                tasks.spawn(async move {
                    let record = fetch_osv_record(&client, &cve_id).await;
                    (cve_id, record)
                });
            }
            match tasks.join_next().await {
                Some(Ok((cve_id, Ok(record)))) => {
                    records.insert(cve_id, record);
                }
                Some(Ok((cve_id, Err(e)))) => warn!("No severity for {}: {}", cve_id, e),
                Some(Err(e)) => warn!("CVE lookup failed: {}", e),
                None => break,
            }
        }

        for v in vulnerabilities.iter_mut().filter(|v| needs_cve_record(v)) {
            if let Some(record) = records.get(&v.cve_id) {
                apply_cve_record(v, record);
            }
        }
    }

    async fn query_osv(&self, source: &SourcePackage, ecosystem: &str) -> Result<Vec<OsvVuln>> {
        let body = OsvQuery {
            package: OsvPackage {
                name: source.name.clone(),
                ecosystem: ecosystem.to_string(),
            },
            version: source.version.clone(),
        };

        let response = self.client.post(&self.osv_url).json(&body).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let detail = response.text().await.unwrap_or_default();
            bail!("OSV answered {status} for {ecosystem}: {}", detail.trim());
        }

        let osv: OsvResponse = response.json().await?;
        Ok(osv.vulns.unwrap_or_default())
    }
}

/// Groups the installed packages built from the same source, in reading order.
/// One query per source covers all of them.
pub(crate) fn group_by_source(packages: &[Package]) -> Vec<(SourcePackage, Vec<&Package>)> {
    let mut positions: HashMap<SourcePackage, usize> = HashMap::new();
    let mut groups: Vec<(SourcePackage, Vec<&Package>)> = Vec::new();
    for pkg in packages {
        let key = pkg.advisory_key();
        match positions.get(&key) {
            Some(&position) => groups[position].1.push(pkg),
            None => {
                positions.insert(key.clone(), groups.len());
                groups.push((key, vec![pkg]));
            }
        }
    }
    groups
}

async fn fetch_osv_record(client: &reqwest::Client, id: &str) -> Result<OsvVuln> {
    let response = client.get(format!("{OSV_VULN_BASE}/{id}")).send().await?;
    Ok(response.error_for_status()?.json().await?)
}

/// Highest score among the CVSS vectors (v2, v3 or v4) of a record.
/// Vendor ratings such as Ubuntu's "medium" are not CVSS and are skipped.
fn cvss_score(severity: Option<&[OsvSeverity]>) -> Option<f32> {
    severity?
        .iter()
        .filter_map(|s| parse_score(s.score.as_deref()?))
        .reduce(f32::max)
}

pub(crate) fn parse_score(value: &str) -> Option<f32> {
    value
        .parse::<cvss::Cvss>()
        .map(|vector| vector.score() as f32)
        .or_else(|_| value.parse::<f32>())
        .ok()
}

/// Extracts "CVE-2024-1234" from ids such as "DEBIAN-CVE-2024-1234".
fn upstream_cve(id: &str) -> Option<&str> {
    id.find("CVE-").map(|start| &id[start..])
}

/// CVEs covered by a record, without repeats. Empty when it names none.
fn covered_cves(vuln: &OsvVuln) -> Vec<String> {
    if let Some(cve) = upstream_cve(&vuln.id) {
        return vec![cve.to_string()];
    }
    let mut cves: Vec<String> = [&vuln.upstream, &vuln.aliases]
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|id| upstream_cve(id))
        .map(str::to_string)
        .collect();
    cves.sort();
    cves.dedup();
    cves
}

/// Fixed version for the scanned release. Other releases use other version numbers.
fn fixed_version(vuln: &OsvVuln, pkg: &Package, ecosystem: &str) -> Option<String> {
    let source = pkg.advisory_key().name;
    vuln.affected
        .as_ref()?
        .iter()
        .filter(|affected| {
            affected.package.as_ref().is_some_and(|p| {
                p.name == source
                    && (p.ecosystem == ecosystem
                        || (!ecosystem.contains(':') && p.ecosystem.starts_with(ecosystem)))
            })
        })
        .flat_map(|affected| affected.ranges.iter().flatten())
        .flat_map(|range| range.events.iter().flatten())
        .find_map(|event| event.fixed.clone())
}

/// Turns an OSV record into one entry per CVE for an installed package.
pub(crate) fn to_vulnerabilities(
    vuln: &OsvVuln,
    pkg: &Package,
    ecosystem: &str,
) -> Vec<Vulnerability> {
    let mut ids = covered_cves(vuln);
    if ids.is_empty() {
        ids.push(vuln.id.clone());
    }

    // The score of an advisory that groups several CVEs does not describe each of them.
    let score = if ids.len() == 1 {
        cvss_score(vuln.severity.as_deref())
    } else {
        None
    };
    let fixed_version = fixed_version(vuln, pkg, ecosystem);
    let references: Vec<String> = vuln
        .references
        .iter()
        .flatten()
        .map(|r| r.url.clone())
        .take(5)
        .collect();
    let description = vuln
        .details
        .clone()
        .or_else(|| vuln.summary.clone())
        .unwrap_or_else(|| "No description available".to_string());

    ids.into_iter()
        .map(|cve_id| Vulnerability {
            cve_id,
            package_name: pkg.name.clone(),
            installed_version: pkg.version.clone(),
            fixed_version: fixed_version.clone(),
            severity: score.map(Severity::from_cvss).unwrap_or(Severity::Unknown),
            cvss_score: score,
            is_exploited: false, // Updated in match_packages
            exploit_score: None,
            description: description.clone(),
            references: references.clone(),
            published: None,
        })
        .collect()
}

/// Joins the entries that several records give for the same CVE and package.
/// The one with a score wins, and missing data is taken from the others.
pub(crate) fn merge_duplicates(vulnerabilities: Vec<Vulnerability>) -> Vec<Vulnerability> {
    let mut positions: HashMap<(String, String), usize> = HashMap::new();
    let mut merged: Vec<Vulnerability> = Vec::new();

    for mut vuln in vulnerabilities {
        let key = (vuln.cve_id.clone(), vuln.package_name.clone());
        let Some(&position) = positions.get(&key) else {
            positions.insert(key, merged.len());
            merged.push(vuln);
            continue;
        };
        let kept = &mut merged[position];
        if kept.cvss_score.is_none() && vuln.cvss_score.is_some() {
            std::mem::swap(kept, &mut vuln);
        }
        if kept.fixed_version.is_none() {
            kept.fixed_version = vuln.fixed_version;
        }
        if kept.references.is_empty() {
            kept.references = vuln.references;
        }
    }
    merged
}

fn needs_cve_record(vuln: &Vulnerability) -> bool {
    vuln.cvss_score.is_none() && vuln.cve_id.starts_with("CVE-")
}

pub(crate) fn apply_cve_record(vuln: &mut Vulnerability, record: &OsvVuln) {
    if let Some(score) = cvss_score(record.severity.as_deref()) {
        vuln.cvss_score = Some(score);
        vuln.severity = Severity::from_cvss(score);
    }
    if let Some(details) = &record.details {
        vuln.description = details.clone();
    }
}
