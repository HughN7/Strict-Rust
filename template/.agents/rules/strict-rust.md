# Strict Rust rules (Antigravity)

- Follow `AGENTS.md` and `spec/behaviour.md`.
- Run each role (Spec-author, Spec-reviewer, Verifier, Test-reviewer, Builder) in its own separate `agy` process.
- Never edit locked tests, policy files, `.gitignore`, or agent config directories in the Builder role.
- Run `strict-check fast` until green before finishing.
