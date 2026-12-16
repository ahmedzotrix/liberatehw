## Summary

<!-- Describe what this PR adds or fixes. If adding a new device spec, include the device model and transport. -->

## Type of Change

- [ ] New `.hwspec` device specification (`registry/real/`)
- [ ] Inference / checksum / capture engine improvement
- [ ] Codegen target improvement
- [ ] Virtual Hardware Twin (`.hwtwin`) / transport feature
- [ ] Studio UI improvement (verified in both Arabic RTL and English LTR)
- [ ] Bug fix or security hardening

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace --all-targets` passes
- [ ] `cargo run -p liberatehw-cli -- registry validate --dir ./registry` passes
- [ ] No `unsafe`, `.unwrap()`, `.expect()`, or `panic!()` introduced in library/CLI code
- [ ] Any UI changes verified in both **Arabic (RTL)** and **English (LTR)** with zero horizontal overflow
