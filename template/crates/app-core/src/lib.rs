use std::num::ParseIntError;

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("addition overflowed u32::MAX")]
    Overflow,
    #[error("count input was empty")]
    EmptyInput,
    #[error("invalid count: {0}")]
    InvalidCount(#[from] ParseIntError),
}

pub fn add(left: u32, right: u32) -> Result<u32, Error> {
    left.checked_add(right).ok_or(Error::Overflow)
}

pub fn parse_count(input: &str) -> Result<u32, Error> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::EmptyInput);
    }
    trimmed.parse::<u32>().map_err(Error::InvalidCount)
}

#[cfg(test)]
mod tests;
