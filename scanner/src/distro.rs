use crate::models::PackageManager;
use std::collections::HashMap;

/// Distribution release, read from os-release. OSV needs it to know which fixes apply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Distro {
    pub id: String,
    pub version_id: String,
    pub lts: bool,
}

impl Distro {
    pub fn detect() -> Self {
        ["/etc/os-release", "/usr/lib/os-release"]
            .iter()
            .find_map(|path| std::fs::read_to_string(path).ok())
            .map(|content| Self::parse(&content))
            .unwrap_or_default()
    }

    pub fn parse(content: &str) -> Self {
        let fields: HashMap<&str, &str> = content
            .lines()
            .filter_map(|line| line.trim().split_once('='))
            .map(|(key, value)| (key, value.trim_matches(|c| c == '"' || c == '\'')))
            .collect();
        let get = |key: &str| fields.get(key).copied().unwrap_or_default();
        Distro {
            id: get("ID").to_lowercase(),
            version_id: get("VERSION_ID").to_string(),
            lts: get("VERSION").contains("LTS"),
        }
    }

    /// OSV ecosystem for a package manager, including the release when it is known.
    ///
    /// Without the release OSV compares against every release at once and reports
    /// advisories that the installed version already fixes.
    pub fn osv_ecosystem(&self, manager: &PackageManager) -> String {
        let version = self.version_id.as_str();
        match (manager, self.id.as_str()) {
            (PackageManager::Dpkg, "debian") if !version.is_empty() => {
                let major = version.split('.').next().unwrap_or(version);
                format!("Debian:{major}")
            }
            (PackageManager::Dpkg, "ubuntu") if !version.is_empty() => {
                let suffix = if self.lts { ":LTS" } else { "" };
                format!("Ubuntu:{version}{suffix}")
            }
            (PackageManager::Apk, "alpine") if version.contains('.') => {
                let branch: Vec<&str> = version.split('.').take(2).collect();
                format!("Alpine:v{}", branch.join("."))
            }
            (PackageManager::Dpkg, _) => "Debian".to_string(),
            (PackageManager::Rpm, _) => "Red Hat".to_string(),
            (PackageManager::Pacman, _) => "Arch Linux".to_string(),
            (PackageManager::Apk, _) => "Alpine".to_string(),
            _ => "Linux".to_string(),
        }
    }
}
