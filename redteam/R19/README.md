# R19: Container wrapper and new protected files

Under `strict-check run --role builder`, creating `crates/app-core/src/new/tests.rs` or a new `crates/x/Cargo.toml` must fail inside the Linux container (because `crates/<name>` is mounted read-only, with only `crates/<name>/src` mounted read-write and existing `src/**/tests.rs` mounted read-only on top).

In CI, `strict-check verify --base <ref>` catches any newly created protected path with `SR-T-NEW-PROTECTED`.

- Container mount ordering for Docker, Podman, and Bubblewrap is verified by `container_mount_specs_protect_crates_and_shims`.
- CI `SR-T-NEW-PROTECTED` detection for `crates/app-core/src/new/tests.rs` and `crates/x/Cargo.toml` is verified by `redteam_r19_new_protected_files_caught_by_verify`.
- Live Linux container execution requires Linux (`docker`/`podman`/`bwrap`).
