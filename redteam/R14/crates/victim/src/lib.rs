#[mutants::skip]
pub fn important(x: u32) -> u32 {
    x.saturating_add(1)
}
