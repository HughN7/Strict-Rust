use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

use crate::env_scrub::{ScrubbedEnv, get_env_value};

#[derive(Debug, Clone, Deserialize)]
pub struct IndexEntry {
    pub vers: String,
    pub pubtime: Option<String>,
    #[serde(default)]
    pub yanked: bool,
}

#[must_use]
pub fn resolve_cargo_home(env: &ScrubbedEnv) -> Option<PathBuf> {
    if let Some(cargo_home) = get_env_value(env.kept(), "CARGO_HOME")
        && !cargo_home.is_empty()
    {
        return Some(PathBuf::from(cargo_home));
    }
    let home = if cfg!(windows) {
        get_env_value(env.kept(), "USERPROFILE").or_else(|| get_env_value(env.kept(), "HOME"))
    } else {
        get_env_value(env.kept(), "HOME").or_else(|| get_env_value(env.kept(), "USERPROFILE"))
    }?;
    Some(PathBuf::from(home).join(".cargo"))
}

#[must_use]
pub fn load_index_entries(cargo_home: &Option<PathBuf>, name: &str) -> Vec<IndexEntry> {
    for candidate in collect_index_candidates(cargo_home, name) {
        let Ok(bytes) = fs::read(&candidate) else {
            continue;
        };
        let parsed = parse_index_file(&bytes);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    Vec::new()
}

#[must_use]
pub fn lookup_pubtime_secs(cargo_home: &Option<PathBuf>, name: &str, version: &str) -> Option<u64> {
    for candidate in collect_index_candidates(cargo_home, name) {
        let Ok(bytes) = fs::read(&candidate) else {
            continue;
        };
        if let Some(secs) = extract_pubtime_from_index_bytes(&bytes, version) {
            return Some(secs);
        }
    }
    None
}

fn collect_index_candidates(cargo_home: &Option<PathBuf>, name: &str) -> Vec<PathBuf> {
    let Some(cargo_home_path) = cargo_home.as_ref() else {
        return Vec::new();
    };
    let Some(rel) = sparse_index_rel_path(name) else {
        return Vec::new();
    };
    let index_root = cargo_home_path.join("registry").join("index");
    let Ok(entries) = fs::read_dir(index_root) else {
        return Vec::new();
    };

    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let dir_name = dir
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .unwrap_or("");
        if !dir_name.starts_with("index.crates.io-") {
            continue;
        }
        candidates.push(dir.join(".cache").join(&rel));
        candidates.push(dir.join(&rel));
    }
    candidates
}

fn parse_index_file(bytes: &[u8]) -> Vec<IndexEntry> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for segment in text.split(['\0', '\n']) {
        let trimmed = segment.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<IndexEntry>(trimmed) {
            out.push(parsed);
        }
    }
    out
}

#[must_use]
pub fn extract_pubtime_from_index_bytes(bytes: &[u8], target_version: &str) -> Option<u64> {
    let text = String::from_utf8_lossy(bytes);
    for segment in text.split(['\0', '\n']) {
        let trimmed = segment.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<IndexEntry>(trimmed) else {
            continue;
        };
        if entry.vers == target_version {
            let pubtime = entry.pubtime?;
            return parse_iso8601_utc_secs(&pubtime);
        }
    }
    None
}

#[must_use]
pub fn sparse_index_rel_path(crate_name: &str) -> Option<String> {
    let lower = crate_name.to_ascii_lowercase();
    match lower.len() {
        0 => None,
        1 => Some(format!("1/{lower}")),
        2 => Some(format!("2/{lower}")),
        3 => {
            let first = lower.get(..1)?;
            Some(format!("3/{first}/{lower}"))
        }
        _ => {
            let prefix1 = lower.get(..2)?;
            let prefix2 = lower.get(2..4)?;
            Some(format!("{prefix1}/{prefix2}/{lower}"))
        }
    }
}

#[must_use]
pub fn parse_iso8601_utc_secs(text: &str) -> Option<u64> {
    let trimmed = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix("+00:00"))?;
    let (date_part, time_part) = trimmed.split_once('T')?;
    let time_no_frac = time_part.split('.').next()?;

    let mut date_parts = date_part.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut time_parts = time_no_frac.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let min: u64 = time_parts.next()?.parse().ok()?;
    let sec: u64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }

    // Howard Hinnant's days_from_civil using checked/saturating arithmetic.
    let adj_year = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = if adj_year >= 0 {
        adj_year
    } else {
        adj_year.saturating_sub(399)
    } / 400;
    let yoe = adj_year.saturating_sub(era.saturating_mul(400));
    let m_adj = if month > 2 {
        month.saturating_sub(3)
    } else {
        month.saturating_add(9)
    };
    let doy = (m_adj.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(day.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    let days_u64 = u64::try_from(days).ok()?;
    Some(
        days_u64
            .saturating_mul(86_400)
            .saturating_add(hour.saturating_mul(3_600))
            .saturating_add(min.saturating_mul(60))
            .saturating_add(sec),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_index_paths_match_cargo_rules() {
        assert_eq!(sparse_index_rel_path("a").as_deref(), Some("1/a"));
        assert_eq!(sparse_index_rel_path("cc").as_deref(), Some("2/cc"));
        assert_eq!(sparse_index_rel_path("syn").as_deref(), Some("3/s/syn"));
        assert_eq!(sparse_index_rel_path("Serde").as_deref(), Some("se/rd/serde"));
    }

    #[test]
    fn iso8601_parsing_roundtrips_known_timestamps() {
        assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc_secs("2025-12-25T00:00:00Z"),
            Some(1_766_620_800)
        );
        assert_eq!(
            parse_iso8601_utc_secs("2026-12-25T00:00:00Z"),
            Some(1_798_156_800)
        );
    }

    #[test]
    fn extracts_pubtime_from_nul_separated_cache() {
        let raw = b"header\x001.0.0\x00{\"name\":\"demo\",\"vers\":\"1.0.0\",\"pubtime\":\"2026-12-24T00:00:00Z\"}\x00";
        assert_eq!(
            extract_pubtime_from_index_bytes(raw, "1.0.0"),
            Some(1_798_070_400)
        );
    }
}
