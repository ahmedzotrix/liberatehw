# LiberateHW

[![CI](https://github.com/zotrixhexawi-sudo/liberatehw/actions/workflows/ci.yml/badge.svg)](https://github.com/zotrixhexawi-sudo/liberatehw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zotrixhexawi-sudo/liberatehw?display_name=tag)](https://github.com/zotrixhexawi-sudo/liberatehw/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: unsafe forbidden](https://img.shields.io/badge/Rust-unsafe%20forbid-b84a14.svg)](Cargo.toml)

**Automated hardware protocol reverse-engineering, Zero-Brick safety verifier, bidirectional multi-target driver compiler, and USB/IP Virtual Hardware Twin (`.hwtwin`) studio — shipped in one standalone binary.**

Plug in a proprietary USB, Bluetooth LE, Serial/UART, or Local LAN device **once** while performing a few guided actions in its vendor app. LiberateHW deterministically infers the wire framing, variable-length TLV prefixes, byte offsets, bitfields, endianness, scaling, sequence counters, handshakes, and checksum/CRC equations, verifies them safely against the hardware without risking a brick, and compiles a portable `.hwspec` v1 specification into:

1. **Embedded Bilingual Studio Workbench** — 100% mirrored **English (LTR)** & **Arabic (RTL)** UI with live `/ws/stream` Wire Bus Feed, Byte-Diff Heatmap, and direct browser `WebUSB` / `WebBluetooth` probing
2. **Bidirectional Zero-Dependency SDKs** — **Python 3**, **TypeScript + WebBluetooth**, and **Rust** (verified with `rustc -D warnings`) including full telemetry `decode_*` parsers
3. **100% Offline Home Assistant MQTT Auto-Discovery** bundles
4. **Wireshark Lua Dissectors** (`.lua`)
5. **Multi-Protocol Virtual Hardware Twins (`.hwtwin`)** — stateful **UDP**, **TCP**, and standard **USB/IP v1.1.1** servers with deterministic seeded Chaos Injection for Docker & GitHub Actions CI

---

## LiberateHW Studio Preview

### Protocol Lab & Semantic Byte-Diff Heatmap (English LTR)
![LiberateHW Studio Protocol Lab — English LTR](docs/assets/studio-lab-en.png)

### Protocol Lab — 100% Mirrored Arabic RTL
![LiberateHW Studio Protocol Lab — Arabic RTL](docs/assets/studio-lab-ar.png)

### Auto-Generated Live Controller & Real-Time WebSocket Wire Bus (`/ws/stream`)
![LiberateHW Studio Live Controller](docs/assets/studio-controller-en.png)

### Multi-Protocol Virtual Hardware Twin (`UDP` / `TCP` / `USB/IP v1.1.1`) & 13-Device Registry
![LiberateHW Studio Virtual Twin and Registry](docs/assets/studio-twin-en.png)

---

## Quick Start (30-Second Black-Box Demo)

No physical hardware is required to test the full deterministic reverse-engineering pipeline. LiberateHW ships **5 realistic closed-protocol virtual devices** treated as 100% black boxes:

| Built-In Simulator | Transport | Closed Wire Features Automatically Inferred |
| :--- | :--- | :--- |
| **LuminaGlow Smart RGB Lamp** (`luminaglow-lamp`) | BLE GATT | 2-step handshake, power/brightness/RGB/`u16 BE` Kelvin, **`CRC-16/MODBUS`** |
| **KryptonPad Macro Keyboard** (`kryptonpad-kbd`) | USB HID | Unified 8-byte state frame, sequence counter, 3 packed bitflags, **`XOR-8`** |
| **AuraScale Smart Scale** (`aurascale-ble`) | BLE GATT | Command enum + RX telemetry (`u16 LE * 0.01 kg`, battery, stability bit), **`Sum-8`** |
| **BreezeNet Smart AC** (`breezenet-ac`) | LAN UDP | Offset temperature (`16..30 °C`), fan/mode enums, swing bitflag, **`Fletcher-16`** |
| **NovaRing Biometric Ring** (`novaring-tlv`) | BLE GATT | Variable-length **TLV `LengthField`**, haptic enum, `u16 LE` sample rate, RGB LED, RX telemetry, **`CRC-8/MAXIM-DOW`** |

```bash
# Build embedded Studio UI + single native binary
npm --prefix ui install && npm --prefix ui run build
cargo build --release -p liberatehw-cli

# Run the complete 5-device black-box pipeline (Capture -> Infer -> Verify -> Compile)
cargo run -p liberatehw-cli -- demo --device all

# Launch LiberateHW Studio (Arabic RTL & English LTR + WebUSB/WebBLE + /ws/stream)
cargo run -p liberatehw-cli -- ui --port 7878 --registry ./registry
```

Open `http://127.0.0.1:7878` (or `?lang=en` / `?lang=ar`) in Chrome or Edge.

---

## Architecture

LiberateHW is a strict 10-crate acyclic Rust workspace with `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"` enforced workspace-wide:

| Crate | Responsibility |
| :--- | :--- |
| `liberatehw-checksum` | Bit-accurate evaluator & automatic solver for `XOR-8`, `Sum-8`, `Sum-8 TwosComp`, `Sum-16`, `Fletcher-16`, `CRC-8` (SMBUS, MAXIM-DOW, ITU, ROHC), `CRC-16` (MODBUS, CCITT-FALSE, XMODEM, KERMIT, USB), and `CRC-32` with header-skip, trailer preservation, and small-sample anti-overfitting. |
| `liberatehw-spec` | Canonical `.hwspec` v1 YAML/JSON AST (`LengthField`, `UInt`/`Int`, `Bool`, `BitFlag`, `Enum`, `ColorRgb`, `SequenceCounter`), strict structural/overlap validator, JSON Schema ([`docs/hwspec-v1.schema.json`](docs/hwspec-v1.schema.json)), and bidirectional `FrameCodec`. |
| `liberatehw-capture` | Portable `.hwcap` session format, pure-Rust **USBPcap**, **Linux `usbmon`**, **Ethernet UDP PCAP**, **Android `btsnoop_hci.log` (ATT)**, and `JSONL` parsers, plus $O(N)$ Shannon entropy encryption detector. |
| `liberatehw-infer` | Deterministic differential inference: opcode discriminator clustering, **TLV `LengthField` detection**, sequence-counter separation, 8-bit/16-bit (BE/LE) slider regression, RGB matching, shared bit-packed flags, handshake extraction, telemetry inference, Byte-Diff Heatmap, and 100% byte-for-byte re-encode verification. |
| `liberatehw-safety` | Zero-Brick `SafetyGuard` (DFU/Bootloader/Flash signature blocklist, fail-closed `constant_mask` lock, strict observed-bounds interpolation, NaN/type-confusion guard, handshake validation) and rate-limited `ActiveVerifier`. |
| `liberatehw-transport` | Unified async `TransportAdapter` for LAN UDP/TCP, Serial/UART (`serial2`), pure-Rust native USB (`nusb` interrupt OUT/IN), Android `adb` `btsnoop` pulling, and host capture capability detection. |
| `liberatehw-virtual` | 5 black-box proprietary device simulators + generic `.hwspec`-driven stateful `SpecTwinRuntime` (`.hwtwin`) serving **UDP**, **TCP**, and standard **USB/IP v1.1.1** (`OP_REQ_DEVLIST`, `OP_REQ_IMPORT`, `USBIP_CMD_SUBMIT`) with deterministic seeded `ChaosProfile`. |
| `liberatehw-codegen` | Injection-safe bidirectional multi-target compiler (**Python 3**, **TypeScript + WebBluetooth**, **Rust**, **Home Assistant MQTT**, **Wireshark Lua**, plus 1-click ZIP bundle). |
| `liberatehw-registry` | Open community `.hwspec` catalog loader (symlink-safe, duplicate-ID rejecting), batch validator, full-text search, and USB VID:PID / BLE Service UUID fingerprinter. |
| `liberatehw-cli` | Single binary (`liberatehw`) combining all CLI workflows and the hardened `Axum` REST/WebSocket Studio server (`rust-embed`, loopback CORS/WS origin guard). |

---

## Core CLI Commands

```bash
# Infer a .hwspec from a real capture (.pcap, btsnoop_hci.log, .hwcap, .jsonl)
liberatehw infer capture.pcap --device-id 7 --out device.hwspec

# Pull Bluetooth HCI snoop logs directly from an Android phone via adb
liberatehw pull-android-ble --out btsnoop_hci.log

# Safely verify an inferred .hwspec over UDP, Serial/UART, Native USB, or Virtual device
liberatehw verify device.hwspec --udp 127.0.0.1:55443
liberatehw verify device.hwspec --serial COM4:115200
liberatehw verify device.hwspec --usb 046D:C08B:0:0x01

# Compile a .hwspec into Python, TypeScript/WebBLE, Rust, Home Assistant MQTT, and Wireshark Lua
liberatehw compile device.hwspec --target all --out ./generated

# Spin up a CI-ready Virtual Hardware Twin (UDP, TCP, or USB/IP v1.1.1) with seeded Chaos Injection
liberatehw twin device.hwspec --protocol udp --bind 127.0.0.1:55443 --latency-ms 25 --drop-rate 0.05 --seed 42
liberatehw twin device.hwspec --protocol tcp --bind 127.0.0.1:5577
liberatehw twin device.hwspec --protocol usbip --bind 127.0.0.1:3240
# Then attach on Linux / usbipd-win: usbip attach -r 127.0.0.1 -b 1-1

# Validate and search the open 13-device .hwspec registry
liberatehw registry validate --dir ./registry
liberatehw registry search "rgb" --dir ./registry

# Inspect connected USB/Serial devices, host capture capabilities (USBPcap/usbmon/ADB), and simulators
liberatehw devices
```

---

## Zero-Brick Safety Guarantees

Hardware safety is non-negotiable. See [`docs/safety-model.md`](docs/safety-model.md) for the complete formal specification:

- **Zero blind fuzzing:** Never sends unobserved opcodes, arbitrary frame lengths, or random bit mutations.
- **Fail-closed constant-mask lock:** Header/opcode bytes are locked to verified vendor captures; empty or mismatched masks are rejected unconditionally.
- **Strict observed-bounds interpolation:** Probed values stay strictly inside `[observed_min, observed_max]`, rejecting `NaN`, infinity, and field-type confusion.
- **Bootloader/DFU blocklist:** Known USB DFU, bootloader, and flash-erase signatures are blocked across both handshake steps and command probes.
- **Encryption honesty:** Captures exceeding `7.2 bits/byte` variable-column Shannon entropy trigger `EncryptionDetected` and immediately abort speculative inference instead of fabricating fake formulas.
- **Loopback-hardened Studio API:** `/api/verify` blocks non-loopback UDP targets by default unless explicitly opted in via `--allow-lan-verify`, with strict loopback CORS and WebSocket origin verification.

---

## Open `.hwspec` Device Registry (`13` Validated Specs)

Browse [`registry/real/`](registry/real/) (ELK-BLEDOM RGB Strip, Elgato Stream Deck Mini, ESC/POS Thermal Printer, OBD-II CAN Monitor, MagicHome Wi-Fi RGBW, Logitech HID++ 2.0 Mouse, Xiaomi Mi Scale 2, Local LAN Smart Power Relay) and [`registry/virtual/`](registry/virtual/) (all 5 black-box simulator specs).

Liberated a keyboard, smart lamp, scale, thermal printer, or IoT controller? Open a Pull Request or use our [Device Spec Issue Template](.github/ISSUE_TEMPLATE/new-device-spec.yml)! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/guides/capture-guide.md`](docs/guides/capture-guide.md).

## License

Dual-licensed under **MIT** ([`LICENSE-MIT`](LICENSE-MIT)) or **Apache-2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)).
