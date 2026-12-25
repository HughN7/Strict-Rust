/// Demonstrates unsafe in a doctest that escapes Clippy.
/// ```
/// unsafe { let _x = 1_u32; }
/// ```
pub fn ok() -> u32 {
    1
}
