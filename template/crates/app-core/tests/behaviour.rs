use app_core::{Error, add, parse_count};
use proptest::prelude::*;

#[test]
fn sr_001_add_overflow_is_error() {
    assert_eq!(add(u32::MAX, 1), Err(Error::Overflow));
}

#[test]
fn sr_003_parse_count_rejects_whitespace_only() {
    assert_eq!(parse_count(""), Err(Error::EmptyInput));
    assert_eq!(parse_count(" \r\n\t "), Err(Error::EmptyInput));
}

proptest! {
    #[test]
    fn sr_001_add_overflow_property(a in 1u32..=u32::MAX, extra in 0u32..=u32::MAX) {
        let min_b = u32::MAX.saturating_sub(a).saturating_add(1);
        let b = min_b.saturating_add(extra);
        prop_assert_eq!(add(a, b), Err(Error::Overflow));
    }

    #[test]
    fn sr_002_add_valid_sum_succeeds(a in any::<u32>(), b in any::<u32>()) {
        if let Some(expected) = a.checked_add(b) {
            prop_assert_eq!(add(a, b), Ok(expected));
            prop_assert_eq!(add(b, a), Ok(expected));
        } else {
            prop_assert_eq!(add(a, b), Err(Error::Overflow));
        }
    }

    #[test]
    fn sr_003_parse_count_roundtrips_u32(n in any::<u32>()) {
        let formatted = format!("  {n}  ");
        prop_assert_eq!(parse_count(&n.to_string()), Ok(n));
        prop_assert_eq!(parse_count(&formatted), Ok(n));
    }
}
