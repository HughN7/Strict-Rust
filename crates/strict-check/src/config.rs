use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::StrictCheckError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssuranceTier {
    Standard,
    Hardened,
    Critical,
}

impl AssuranceTier {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "standard" => Some(Self::Standard),
            "hardened" => Some(Self::Hardened),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofBackend {
    None,
    Kani,
    Verus,
}

impl ProofBackend {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "none" => Some(Self::None),
            "kani" => Some(Self::Kani),
            "verus" => Some(Self::Verus),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Kani => "kani",
            Self::Verus => "verus",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SpecConfig {
    #[serde(default)]
    pub require_review: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HardenedConfig {
    #[serde(default)]
    pub bolero_harnesses: Vec<String>,
    #[serde(default)]
    pub require_bolero: bool,
    #[serde(default)]
    pub no_panic_crates: Vec<String>,
    #[serde(default)]
    pub require_no_panic: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofConfig {
    #[serde(default = "default_proof_backend")]
    pub backend: String,
    #[serde(default)]
    pub core_crates: Vec<String>,
    #[serde(default)]
    pub allow_missing_tool: bool,
}

impl Default for ProofConfig {
    fn default() -> Self {
        Self {
            backend: String::from(ProofBackend::None.as_str()),
            core_crates: Vec::new(),
            allow_missing_tool: false,
        }
    }
}

pub fn default_proof_backend() -> String {
    String::from(ProofBackend::None.as_str())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrictRustConfig {
    pub schema: u32,
    pub assurance: String,
    pub min_publish_age_days: u64,
    pub mutation: MutationConfig,
    pub paths: PathsConfig,
    pub catalog: CatalogConfig,
    pub agents: AgentsConfig,
    #[serde(default)]
    pub spec: SpecConfig,
    #[serde(default)]
    pub hardened: HardenedConfig,
    #[serde(default)]
    pub proof: ProofConfig,
}

impl StrictRustConfig {
    #[must_use]
    pub fn assurance_tier(&self) -> Option<AssuranceTier> {
        AssuranceTier::parse(&self.assurance)
    }

    #[must_use]
    pub fn proof_backend(&self) -> Option<ProofBackend> {
        ProofBackend::parse(&self.proof.backend)
    }

    #[must_use]
    pub fn require_spec_review(&self) -> bool {
        let tier = self.assurance_tier().unwrap_or(AssuranceTier::Standard);
        self.spec
            .require_review
            .unwrap_or(tier != AssuranceTier::Standard)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationConfig {
    pub unresolved_survivors_max: u64,
    pub score_soft_floor: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsConfig {
    pub builder_writable: Vec<String>,
    pub builder_never: Vec<String>,
    pub protected: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    #[serde(default)]
    pub runtime: Vec<String>,
    #[serde(default)]
    pub dev: Vec<String>,
    #[serde(default)]
    pub proc_macro: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    #[serde(default)]
    pub enabled: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WaiversFile {
    #[serde(default)]
    pub waiver: Vec<Waiver>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

struct WorkspaceGlobs {
    member_patterns: Vec<String>,
    include_set: GlobSet,
    exclude_set: GlobSet,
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
    let mut seen_ids = BTreeSet::new();
    for waiver in &parsed.waiver {
        if !seen_ids.insert(waiver.id.as_str()) {
            return Err(StrictCheckError::Config(format!(
                "duplicate waiver id `{}` in strict-rust.waivers.toml",
                waiver.id
            )));
        }
    }
    Ok(parsed.waiver)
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

#[must_use]
pub fn today_utc_ymd() -> String {
    unix_secs_to_ymd(current_unix_secs())
}

#[must_use]
pub fn utc_iso8601_now() -> String {
    let secs = current_unix_secs();
    let ymd = unix_secs_to_ymd(secs);
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;
    format!("{ymd}T{hour:02}:{minute:02}:{second:02}Z")
}

fn current_unix_secs() -> u64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    duration.as_secs()
}

#[must_use]
pub fn unix_secs_to_ymd(secs: u64) -> String {
    let Ok(days) = i64::try_from(secs / 86_400) else {
        return String::from("1970-01-01");
    };
    // Howard Hinnant's civil_from_days algorithm using checked integer math.
    let shifted_days = days.saturating_add(719_468);
    let era = if shifted_days >= 0 {
        shifted_days
    } else {
        shifted_days.saturating_sub(146_096)
    } / 146_097;
    let doe = shifted_days.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let year_base = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let day = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if month <= 2 {
        year_base.saturating_add(1)
    } else {
        year_base
    };
    format!("{year:04}-{month:02}-{day:02}")
}

#[must_use]
pub fn is_unexpired(expires: &str, today: &str) -> bool {
    is_valid_ymd(expires) && is_valid_ymd(today) && today < expires
}

#[must_use]
pub fn is_valid_ymd(text: &str) -> bool {
    let mut parts = text.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return false;
    }
    if !year.bytes().all(|byte| byte.is_ascii_digit())
        || !month.bytes().all(|byte| byte.is_ascii_digit())
        || !day.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    let Ok(month_num) = month.parse::<u32>() else {
        return false;
    };
    let Ok(day_num) = day.parse::<u32>() else {
        return false;
    };
    (1..=12).contains(&month_num) && (1..=31).contains(&day_num)
}

pub fn discover_workspace_members(root: &Path) -> Result<Vec<PathBuf>, StrictCheckError> {
    let manifest_path = root.join("Cargo.toml");
    let content = fs::read_to_string(&manifest_path)?;
    let value: toml::Value = toml::from_str(&content)
        .map_err(|err| StrictCheckError::Config(format!("failed to parse Cargo.toml: {err}")))?;

    let member_patterns = parse_workspace_globs(&value, "members");
    if member_patterns.is_empty() {
        let mut single = Vec::new();
        if value.get("package").is_some() {
            single.push(root.to_path_buf());
        }
        return Ok(single);
    }

    let exclude_patterns = parse_workspace_globs(&value, "exclude");
    let include_set = compile_globset(&member_patterns, "member")?;
    let exclude_set = compile_globset(&exclude_patterns, "exclude")?;
    let globs = WorkspaceGlobs {
        member_patterns,
        include_set,
        exclude_set,
    };
    let mut members = collect_matching_members(root, &globs)?;
    if value.get("package").is_some() && !members.iter().any(|member| member == root) {
        members.insert(0, root.to_path_buf());
    }
    Ok(members)
}

fn parse_workspace_globs(value: &toml::Value, key: &str) -> Vec<String> {
    let Some(entries) = value
        .get("workspace")
        .and_then(|workspace| workspace.get(key))
        .and_then(toml::Value::as_array)
    else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn compile_globset(patterns: &[String], label: &str) -> Result<GlobSet, StrictCheckError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|err| {
            StrictCheckError::Config(format!("invalid workspace {label} glob `{pattern}`: {err}"))
        })?;
        let _ = builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| StrictCheckError::Config(format!("invalid {label} globset: {err}")))
}

fn collect_matching_members(
    root: &Path,
    globs: &WorkspaceGlobs,
) -> Result<Vec<PathBuf>, StrictCheckError> {
    let mut members = BTreeSet::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        });

    for entry_result in walker {
        let Ok(entry) = entry_result else {
            continue;
        };
        if let Some(member_path) = classify_member_entry(root, &entry, globs)? {
            members.insert(member_path);
        }
    }

    Ok(members.into_iter().collect())
}

fn classify_member_entry(
    root: &Path,
    entry: &walkdir::DirEntry,
    globs: &WorkspaceGlobs,
) -> Result<Option<PathBuf>, StrictCheckError> {
    let path = entry.path();
    let is_member_rel = |rel: &str| globs.include_set.is_match(rel) && !globs.exclude_set.is_match(rel);
    if entry.file_type().is_symlink() {
        let rel = normalize_rel_path(root, path);
        if let Some(rel_str) = rel
            && path.is_dir()
            && (is_member_rel(&rel_str)
                || globs
                    .member_patterns
                    .iter()
                    .any(|pat| crate::verify_mods::glob_matches_prefix(&rel_str, pat, true)))
        {
            return Err(StrictCheckError::Config(format!(
                "symlinked workspace member directory or ancestor `{rel_str}` is forbidden"
            )));
        }
        return Ok(None);
    }
    if !entry.file_type().is_dir() || !path.join("Cargo.toml").is_file() {
        return Ok(None);
    }
    if path == root {
        let include_root = globs.member_patterns.iter().any(|pattern| pattern == ".");
        return Ok(include_root.then(|| path.to_path_buf()));
    }
    let Some(rel) = normalize_rel_path(root, path) else {
        return Ok(None);
    };
    Ok(is_member_rel(&rel).then(|| path.to_path_buf()))
}

#[must_use]
pub fn normalize_rel_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let raw = rel.to_string_lossy().replace('\\', "/");
    Some(raw)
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
