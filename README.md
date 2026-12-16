# LiberateHW

**Automated hardware protocol reverse-engineering, Zero-Brick verification, multi-target driver compiler, and Virtual Hardware Twin (`.hwtwin`) studio — in one standalone binary.**

Plug in a proprietary USB, Bluetooth LE, Serial/UART, or Local LAN device **once** while performing a few guided actions in its vendor app. LiberateHW automatically infers the wire framing, byte offsets, bitfields, endianness, scaling, sequence counters, handshakes, and checksum/CRC equations, verifies them safely against the hardware without risking a brick, and compiles a portable `.hwspec` v1 file into:

1. **Auto-Generated Cross-Platform Studio Controller** (Arabic RTL & English LTR)
2. **Zero-Dependency SDKs** (Python 3, TypeScript / WebBluetooth / WebUSB, Rust)
3. **100% Offline Home Assistant MQTT Auto-Discovery** bundles
4. **Wireshark Lua Dissectors** (`.lua`)
5. **Stateful Virtual Hardware Twins (`.hwtwin`)** with deterministic Chaos Injection for Docker / GitHub Actions CI

---

## Quick Start (30-Second Black-Box Demo)

No physical hardware required to see the full deterministic engine in action. LiberateHW ships 4 realistic closed-protocol virtual devices (`LuminaGlow BLE RGB Lamp`, `KryptonPad USB-HID Macro Keyboard`, `AuraScale BLE Smart Scale`, and `BreezeNet LAN Smart AC`) treated as 100% black boxes:

```bash
# Build UI + single binary
npm --prefix ui install && npm --prefix ui run build
cargo build --release

# Run the complete 4-device black-box pipeline (Capture -> Infer -> Verify -> Compile)
cargo run -p liberatehw-cli -- demo --device all

# Launch LiberateHW Studio (Arabic RTL & English LTR Web Workbench + WebUSB/WebBLE)
cargo run -p liberatehw-cli -- ui --port 7878 --registry ./registry
```

Open `http://127.0.0.1:7878` to use the interactive workbench.

---

## Architecture

LiberateHW is structured as a strict acyclic Rust workspace (`unsafe_code = "forbid"`, zero `unwrap()`/`expect()`/`panic!()` in library code):

| Crate | Responsibility |
| :--- | :--- |
| `liberatehw-checksum` | Bit-accurate evaluator & automatic solver for `XOR-8`, `Sum-8`, `Sum-8 TwosComp`, `Sum-16`, `Fletcher-16`, `CRC-8`, `CRC-16`, `CRC-32` with header-skip, trailer handling, and small-sample anti-overfitting. |
| `liberatehw-spec` | Canonical `.hwspec` v1 YAML/JSON AST, strict structural/overlap validator, JSON Schema (`docs/hwspec-v1.schema.json`), and bidirectional `FrameCodec`. |
| `liberatehw-capture` | Portable `.hwcap` session format, pure-Rust `USBPcap` / Linux `usbmon` / Ethernet UDP PCAP parser, Android `btsnoop_hci.log` ATT parser, `JSONL` parser, and Shannon entropy encryption detector. |
| `liberatehw-infer` | Deterministic differential inference: opcode discriminator clustering, sequence-counter separation, linear/monotonic 8-bit & 16-bit (BE/LE) slider correlation, RGB matching, shared bit-packed flag extraction, handshake extraction, telemetry inference, and byte-for-byte re-encode verification. |
| `liberatehw-safety` | Zero-Brick `SafetyGuard` (DFU/Bootloader/Flash signature blocklist, constant-mask lock, strict observed-bounds interpolation enforcement) and `ActiveVerifier`. |
| `liberatehw-transport` | Unified async `TransportAdapter` for LAN UDP/TCP, Serial/UART (`serial2`), pure-Rust USB (`nusb`), and Android `adb` `btsnoop` pulling. |
| `liberatehw-virtual` | 4 black-box proprietary device simulators + generic `.hwspec`-driven stateful `SpecTwinRuntime` (`.hwtwin`) UDP server with seeded `ChaosProfile` fault injection. |
| `liberatehw-codegen` | Injection-safe multi-target compiler (`Python`, `TypeScript`, `Rust`, `Home Assistant MQTT`, `Wireshark Lua`, plus 1-click ZIP bundle). |
| `liberatehw-registry` | Open community `.hwspec` catalog loader, batch validator, full-text search, and USB VID:PID / BLE Service UUID fingerprinter. |
| `liberatehw-cli` | Single binary (`liberatehw`) combining all CLI workflows and the embedded `Axum` REST/WebSocket Studio server (`rust-embed`). |

---

## Core CLI Commands

```bash
# Infer a .hwspec from a real capture (.pcap, btsnoop_hci.log, .hwcap, .jsonl)
liberatehw infer capture.pcap --device-id 7 --out device.hwspec

# Pull Bluetooth HCI snoop logs directly from a connected Android phone via adb
liberatehw pull-android-ble --out btsnoop_hci.log

# Safely verify an inferred .hwspec with Zero-Brick guardrails
liberatehw verify device.hwspec --udp 127.0.0.1:55443

# Compile a .hwspec into all SDKs + Home Assistant + Wireshark Lua
liberatehw compile device.hwspec --target all --out ./generated

# Spin up a CI-ready Virtual Hardware Twin with deterministic chaos injection
liberatehw twin device.hwspec --bind 127.0.0.1:55443 --latency-ms 25 --drop-rate 0.05 --seed 42

# Validate and search the community .hwspec registry
liberatehw registry validate --dir ./registry
liberatehw registry search "rgb" --dir ./registry

# Inspect connected physical USB / Serial devices and built-in simulators
liberatehw devices
```

---

## Zero-Brick Safety Guarantees

Hardware safety is non-negotiable. See [`docs/safety-model.md`](docs/safety-model.md) for the complete specification:

- **Zero blind fuzzing:** Never sends unobserved opcodes or random mutations.
- **Constant-mask lock:** Fixed header/opcode bytes are locked to observed vendor captures.
- **Strict interpolation:** Probed values stay strictly inside `[observed_min, observed_max]`.
- **Bootloader/DFU blocklist:** Known USB DFU, bootloader, and flash-erase signatures are unconditionally blocked.
- **Encryption honesty:** Captures exceeding `7.2 bits/byte` variable-column Shannon entropy trigger `EncryptionDetected` and immediately abort speculative inference.

---

## Contributing a Device (`.hwspec`)

Liberated a keyboard, smart lamp, scale, thermal printer, or IoT controller? Submit a 50-line `.hwspec` Pull Request to `registry/real/`! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/guides/capture-guide.md`](docs/guides/capture-guide.md).

## License

Dual-licensed under **MIT** ([`LICENSE-MIT`](LICENSE-MIT)) or **Apache-2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)).
