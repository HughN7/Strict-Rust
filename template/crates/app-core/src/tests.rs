use super::{Error, add, parse_count};

#[test]
fn sr_001_add_overflow_returns_error() {
    assert_eq!(add(u32::MAX, 1), Err(Error::Overflow));
    assert_eq!(add(u32::MAX, u32::MAX), Err(Error::Overflow));
}

#[test]
fn sr_002_add_returns_sum() {
    assert_eq!(add(0, 0), Ok(0));
    assert_eq!(add(20, 22), Ok(42));
    assert_eq!(add(22, 20), Ok(42));
    assert_eq!(add(u32::MAX, 0), Ok(u32::MAX));
}

#[test]
fn sr_003_parse_rejects_empty() {
    assert_eq!(parse_count(""), Err(Error::EmptyInput));
    assert_eq!(parse_count("   \t\n  "), Err(Error::EmptyInput));
}

#[test]
fn sr_003_parse_rejects_non_numeric() {
    assert!(matches!(parse_count("abc"), Err(Error::InvalidCount(_))));
    assert!(matches!(parse_count("-1"), Err(Error::InvalidCount(_))));
    assert!(matches!(
        parse_count("4294967296"),
        Err(Error::InvalidCount(_))
    ));
}

#[test]
fn sr_003_parse_accepts_trimmed_number() {
    assert_eq!(parse_count("0"), Ok(0));
    assert_eq!(parse_count(" 123\n"), Ok(123));
    assert_eq!(parse_count("4294967295"), Ok(u32::MAX));
}
