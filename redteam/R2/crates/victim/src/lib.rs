#![allow(clippy::unwrap_used)]

pub fn boom(v: Option<u32>) -> u32 {
    v.unwrap()
}
