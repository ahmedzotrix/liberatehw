# LiberateHW Architecture Guide

## Crate Dependency DAG

```mermaid
flowchart LR
    CHK["liberatehw-checksum"] --> SPEC["liberatehw-spec"]
    SPEC --> CAP["liberatehw-capture"]
    CHK --> INF["liberatehw-infer"]
    SPEC --> INF
    CAP --> INF
    SPEC --> TRN["liberatehw-transport"]
    CAP --> TRN
    SPEC --> SAF["liberatehw-safety"]
    CAP --> SAF
    TRN --> SAF
    CHK --> VIR["liberatehw-virtual"]
    SPEC --> VIR
    CAP --> VIR
    TRN --> VIR
    CHK --> GEN["liberatehw-codegen"]
    SPEC --> GEN
    SPEC --> REG["liberatehw-registry"]
    INF --> CLI["liberatehw-cli"]
    SAF --> CLI
    VIR --> CLI
    GEN --> CLI
    REG --> CLI
```

## Key Design Decisions

1. **Deterministic Core (Zero LLM Dependency):** Every protocol inference step uses mathematical sequence alignment, linear least-squares regression, bitmask analysis, wrapping-counter heuristics, and exhaustive CRC/checksum evaluation.
2. **Single-Binary Embedded Studio:** React + Vite builds into `ui/dist/` and embeds directly into the `liberatehw` Rust binary via `rust-embed`, served over local `Axum` HTTP/WebSocket. This guarantees clean compilation on Windows GNU/MSVC, Linux, and macOS while unlocking native browser WebUSB/WebBluetooth.
3. **End-to-End Black-Box Verification:** Four built-in simulators implement distinct closed protocols and are reversed, verified, compiled, and executed end-to-end inside `crates/liberatehw-cli/tests/e2e_roundtrip.rs`.
