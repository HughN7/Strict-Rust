# Behaviour Specification

## SR-001: Adding past the maximum is an error
Given two counts whose sum exceeds u32::MAX
When they are added
Then the result is an Overflow error, not a wrapped number

## SR-002: Adding two counts within range returns their sum
Given two counts whose sum is less than or equal to u32::MAX
When they are added
Then the result is Ok containing their exact sum regardless of operand order

## SR-003: Parsing a count accepts valid integers and rejects empty or invalid input
Given a text input representing a count
When it is parsed with parse_count
Then valid decimal u32 strings (with optional surrounding whitespace) return Ok(value), empty or whitespace-only strings return EmptyInput, and other invalid strings return InvalidCount
