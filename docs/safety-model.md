# LiberateHW Zero-Brick Safety Model

LiberateHW interacts with real physical hardware during active protocol verification.
Bricking a user's device is an unacceptable failure mode. This document defines the
non-negotiable safety invariants enforced by `liberatehw-safety`.

## Core Invariants

1. **Zero Blind Fuzzing:** LiberateHW NEVER sends random, mutated, or unobserved opcodes
   to physical hardware.
2. **Constant-Mask Lock:** Any byte offset classified as constant (header, framing,
   opcode, sub-command, footer) MUST match an exact byte sequence observed during the
   user's vendor-app capture session.
3. **Strict Interpolation Bounds:** Mutable payload fields (sliders, colors, temperatures,
   toggles, enums) may only be probed with values strictly within `[observed_min, observed_max]`
   (for numeric ranges) or strictly within the set of observed discrete values (for enums/toggles).
   Extrapolation outside observed bounds is rejected.
4. **Bootloader / DFU / Flash Blocklist:** Packets matching known firmware-update or
   non-volatile-memory-erase signatures are unconditionally blocked:
   - USB DFU class/request patterns (`0xFE`/`0x01`, `DFU_DNLOAD`, `DFU_DETACH`)
   - Common vendor bootloader magic sequences (`0xDEAD`, `0xBOOT`, `0x55AA55AA` flash erase)
   - Suspiciously large bulk writes (> 256 bytes) not seen in normal control captures
5. **Checksum Integrity Verification:** Every probe packet MUST pass its inferred checksum
   calculation before emission; malformed frames are rejected before touching the transport.
6. **Rate Limiting & Emergency Stop:** Probes are spaced by at least `min_probe_interval_ms`
   (default `150ms`) and immediately halt on unexpected transport disconnects or error responses.
7. **Encryption Honesty:** When Shannon entropy exceeds `7.2 bits/byte` across non-constant
   bytes, LiberateHW aborts inference and refuses to generate speculative probes.
