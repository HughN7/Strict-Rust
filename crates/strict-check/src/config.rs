use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{Glob, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::StrictCheckError;

#[derive(Debug, Clone, Deserialize)]
pub struct StrictRustConfig {
    pub schema: u32,
    pub assurance: String,
    pub min_publish_age_days: u64,
    pub mutation: MutationConfig,
    pub paths: PathsConfig,
    pub catalog: CatalogConfig,
    pub agents: AgentsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MutationConfig {
    pub unresolved_survivors_max: u64,
    pub score_soft_floor: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PathsConfig {
    pub builder_writable: Vec<String>,
    pub builder_never: Vec<String>,
    pub protected: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogConfig {
    #[serde(default)]
    pub runtime: Vec<String>,
    #[serde(default)]
    pub dev: Vec<String>,
    #[serde(default)]
    pub proc_macro: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentsConfig {
    #[serde(default)]
    pub enabled: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WaiversFile {
    #[serde(default)]
    pub waiver: Vec<Waiver>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Waiver {
    pub id: String,
    pub file: String,
    pub lint: String,
    pub reason: String,
    pub expires: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LockFile {
    pub schema: u32,
    pub strict_check_version: String,
    pub locked_at: String,
    pub review: String,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub tests: LockedTests,
    #[serde(default)]
    pub scenarios: LockedScenarios,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LockedTests {
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LockedScenarios {
    #[serde(default)]
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolchainFile {
    pub toolchain: ToolchainSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolchainSection {
    pub channel: String,
}

pub fn load_config(root: &Path) -> Result<StrictRustConfig, StrictCheckError> {
    let path = root.join("strict-rust.toml");
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read strict-rust.toml: {err}"))
    })?;
    toml::from_str(&content).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse strict-rust.toml: {err}"))
    })
}

pub fn load_lock(root: &Path) -> Result<LockFile, StrictCheckError> {
    let path = root.join("strict-rust.lock");
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read strict-rust.lock: {err}"))
    })?;
    toml::from_str(&content).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse strict-rust.lock: {err}"))
    })
}

pub fn load_toolchain_channel(root: &Path) -> Option<String> {
    let path = root.join("rust-toolchain.toml");
    let content = fs::read_to_string(path).ok()?;
    let parsed: ToolchainFile = toml::from_str(&content).ok()?;
    Some(parsed.toolchain.channel)
}

pub fn load_waivers(root: &Path) -> Result<Vec<Waiver>, StrictCheckError> {
    let path = root.join("strict-rust.waivers.toml");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&path)?;
    let parsed: WaiversFile = toml::from_str(&content).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse strict-rust.waivers.toml: {err}"))
    })?;
    Ok(parsed.waiver)
}

#[must_use]
pub fn normalize_rel_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let raw = rel.to_string_lossy().replace('\\', "/");
    Some(raw)
}

#[must_use]
pub fn normalize_line_endings(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied().peekable();
    while let Some(byte) = iter.next() {
        if byte == b'\r' && iter.peek() == Some(&b'\n') {
            continue;
        }
        out.push(byte);
    }
    out
}

pub fn sha256_file_normalized(path: &Path) -> Result<String, io::Error> {
    let bytes = fs::read(path)?;
    Ok(sha256_bytes_normalized(&bytes))
}

#[must_use]
pub fn sha256_bytes_normalized(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let normalized = normalize_line_endings(bytes);
    let digest = Sha256::digest(normalized);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for byte in digest {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(ch) = HEX.get(hi) {
            out.push(char::from(*ch));
        }
        if let Some(ch) = HEX.get(lo) {
            out.push(char::from(*ch));
        }
    }
    out
}

#[must_use]
pub fn today_utc_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_secs_to_ymd(secs)
}

#[must_use]
pub fn utc_iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ymd = unix_secs_to_ymd(secs);
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;
    format!("{ymd}T{hour:02}:{minute:02}:{second:02}Z")
}

#[must_use]
pub fn unix_secs_to_ymd(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    // Howard Hinnant's civil_from_days algorithm using checked integer math.
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[must_use]
pub fn is_valid_ymd(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return false;
    }
    if !year.bytes().all(|b| b.is_ascii_digit())
        || !month.bytes().all(|b| b.is_ascii_digit())
        || !day.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let Ok(m) = month.parse::<u32>() else {
        return false;
    };
    let Ok(d) = day.parse::<u32>() else {
        return false;
    };
    (1..=12).contains(&m) && (1..=31).contains(&d)
}

#[must_use]
pub fn is_unexpired(expires: &str, today: &str) -> bool {
    is_valid_ymd(expires) && is_valid_ymd(today) && today < expires
}

pub fn discover_workspace_members(root: &Path) -> Result<Vec<PathBuf>, StrictCheckError> {
    let manifest_path = root.join("Cargo.toml");
    let content = fs::read_to_string(&manifest_path)?;
    let value: toml::Value = toml::from_str(&content)
        .map_err(|err| StrictCheckError::Config(format!("failed to parse Cargo.toml: {err}")))?;

    let mut member_patterns = Vec::new();
    let mut exclude_patterns = Vec::new();

    if let Some(ws) = value.get("workspace").and_then(toml::Value::as_table) {
        if let Some(members) = ws.get("members").and_then(toml::Value::as_array) {
            for item in members {
                if let Some(pat) = item.as_str() {
                    member_patterns.push(pat.to_owned());
                }
            }
        }
        if let Some(excludes) = ws.get("exclude").and_then(toml::Value::as_array) {
            for item in excludes {
                if let Some(pat) = item.as_str() {
                    exclude_patterns.push(pat.to_owned());
                }
            }
        }
    }

    let mut result = BTreeSet::new();
    if member_patterns.is_empty() {
        if value.get("package").is_some() {
            result.insert(root.to_path_buf());
        }
        return Ok(result.into_iter().collect());
    }

    let mut inc_builder = GlobSetBuilder::new();
    for pat in &member_patterns {
        let glob = Glob::new(pat).map_err(|err| {
            StrictCheckError::Config(format!("invalid workspace member glob `{pat}`: {err}"))
        })?;
        let _ = inc_builder.add(glob);
    }
    let inc_set = inc_builder
        .build()
        .map_err(|err| StrictCheckError::Config(format!("invalid member globset: {err}")))?;

    let mut exc_builder = GlobSetBuilder::new();
    for pat in &exclude_patterns {
        let glob = Glob::new(pat).map_err(|err| {
            StrictCheckError::Config(format!("invalid workspace exclude glob `{pat}`: {err}"))
        })?;
        let _ = exc_builder.add(glob);
    }
    let exc_set = exc_builder
        .build()
        .map_err(|err| StrictCheckError::Config(format!("invalid exclude globset: {err}")))?;

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        if !path.join("Cargo.toml").is_file() {
            continue;
        }
        if path == root {
            if member_patterns.iter().any(|p| p == ".") {
                result.insert(path.to_path_buf());
            }
            continue;
        }
        if let Some(rel) = normalize_rel_path(root, path)
            && inc_set.is_match(&rel)
            && !exc_set.is_match(&rel)
        {
            result.insert(path.to_path_buf());
        }
    }

    Ok(result.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_secs_to_ymd_known_dates() {
        assert_eq!(unix_secs_to_ymd(0), "1970-01-01");
        assert_eq!(unix_secs_to_ymd(1_766_620_800), "2025-12-25");
        assert_eq!(unix_secs_to_ymd(1_798_156_800), "2026-12-25");
    }

    #[test]
    fn waiver_expiry_checks_strictly_before() {
        assert!(is_unexpired("2027-03-31", "2026-12-25"));
        assert!(!is_unexpired("2026-12-25", "2026-12-25"));
        assert!(!is_unexpired("2026-12-24", "2026-12-25"));
        assert!(!is_unexpired("not-a-date", "2026-12-25"));
    }

    #[test]
    fn sha256_normalizes_crlf_to_lf() {
        let lf = sha256_bytes_normalized(b"line1\nline2\n");
        let crlf = sha256_bytes_normalized(b"line1\r\nline2\r\n");
        assert_eq!(lf, crlf);
        assert!(lf.starts_with("sha256:"));
        assert_eq!(lf.len(), 71);
    }
}
