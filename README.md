# LiberateHW

[![CI](https://github.com/ahmedzotrix/liberatehw/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedzotrix/liberatehw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ahmedzotrix/liberatehw?display_name=tag)](https://github.com/ahmedzotrix/liberatehw/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: unsafe forbidden](https://img.shields.io/badge/Rust-unsafe%20forbid-b84a14.svg)](Cargo.toml)

**The complete, single-binary open-source hardware protocol reverse-engineering workbench, Zero-Brick safety verifier, 8-target driver/firmware compiler, and USB/IP Virtual Hardware Twin (`.hwtwin`) studio.**

Plug in a proprietary USB, Bluetooth LE, Serial/UART, or Local LAN device **once** while performing a few guided actions in its vendor app (or route traffic through LiberateHW's live MITM capture proxy). LiberateHW deterministically infers the wire framing, TLV length prefixes, byte offsets, bitfields, endianness, scaling, `IEEE-754 Float32`, `ASCII` strings, sequence counters, handshakes, and checksum/CRC equations (including **GF(2) algebraic discovery of unknown custom CRC-8/16 polynomials**), verifies them safely against hardware without risking a brick, and compiles a portable `.hwspec` v1 specification into:

1. **Embedded Bilingual Studio Workbench** — 100% mirrored **English (LTR)** & **Arabic (RTL)** UI with live `/ws/stream` WebSocket Wire Bus Feed, editable `.hwspec` YAML workbench, **Live Hex Frame Dissector**, **Interactive Packet Annotator**, and **live bidirectional `WebBluetooth` / `WebUSB` / `WebSerial`** hardware control
2. **8-Target SDK & Firmware Compiler (`10` artifacts per device):**
   - **Python 3 + auto-generated `unittest/pytest` suite**
   - **TypeScript + WebBluetooth**
   - **Rust** (verified with `rustc --edition=2024 -D warnings`)
   - **Embedded C / C++ Single-Header (`.h`)** for **ESP32 / Arduino / STM32 / RP2040** (zero-malloc, verified with `gcc -std=c99 -Wall -Wextra -Werror`)
   - **Go** zero-dependency driver package (`.go`)
   - **ESPHome** YAML integration package
   - **100% Offline Home Assistant MQTT Auto-Discovery** bundles
   - **Wireshark Lua Dissectors** (`.lua`)
3. **Multi-Protocol Virtual Hardware Twins (`.hwtwin`)** — stateful **UDP**, **TCP**, and standard **USB/IP v1.1.1** servers with deterministic seeded Chaos Injection + Docker/CI ready (`Dockerfile` & `docker-compose.yml`)
4. **Open Community `.hwspec` Registry (`20` Validated Specs)** with automatic host USB `VID:PID` matching (`liberatehw registry match`)

---

## LiberateHW Studio v2.0.0 Preview

### Protocol Lab, Byte-Diff Heatmap, Live Editable YAML, Hex Frame Dissector & Annotator (English LTR)
![LiberateHW Studio Protocol Lab — English LTR](docs/assets/studio-lab-en.png)

### Protocol Lab — 100% Mirrored Arabic RTL
![LiberateHW Studio Protocol Lab — Arabic RTL](docs/assets/studio-lab-ar.png)

### Auto-Generated Live Controller (`Float32` + `ASCII` + Live WebSocket `/ws/stream` Bus)
![LiberateHW Studio Live Controller](docs/assets/studio-controller-en.png)

### Multi-Protocol Virtual Hardware Twin (`UDP` / `TCP` / `USB/IP v1.1.1`) & 20-Device Registry
![LiberateHW Studio Virtual Twin and Registry](docs/assets/studio-twin-en.png)

---

## Quick Start (30-Second Black-Box Demo)

No physical hardware is required to experience the entire deterministic engine. LiberateHW ships **6 realistic closed-protocol virtual devices** treated as 100% black boxes:

| Built-In Simulator | Transport | Closed Wire Features Automatically Inferred |
| :--- | :--- | :--- |
| **LuminaGlow Smart RGB Lamp** (`luminaglow-lamp`) | BLE GATT | 2-step handshake, power/brightness/RGB/`u16 BE` Kelvin, **`CRC-16/MODBUS`** |
| **KryptonPad Macro Keyboard** (`kryptonpad-kbd`) | USB HID | Unified 8-byte state frame, sequence counter, 3 packed bitflags, **`XOR-8`** |
| **AuraScale Smart Scale** (`aurascale-ble`) | BLE GATT | Command enum + RX telemetry (`u16 LE * 0.01 kg`, battery, stability bit), **`Sum-8`** |
| **BreezeNet Smart AC** (`breezenet-ac`) | LAN UDP | Offset temperature (`16..30 °C`), fan/mode enums, swing bitflag, **`Fletcher-16`** |
| **NovaRing Biometric Ring** (`novaring-tlv`) | BLE GATT | Variable-length **TLV `LengthField`**, haptic enum, `u16 LE` sample rate, RGB LED, vitals telemetry, **`CRC-8/MAXIM-DOW`** |
| **VoltPulse UART Power Meter** (`voltpulse-uart`) | Serial UART | **`IEEE-754 Float32 (LE)`** voltage limit, **`AsciiString(4)`** channel tag, **`Float32 (LE)`** RX power telemetry, **`CRC-16/XMODEM`** |

```bash
# Build embedded Studio UI + single native binary
npm --prefix ui install && npm --prefix ui run build
cargo build --release -p liberatehw-cli

# Run the complete 6-device black-box pipeline (Capture -> Infer -> Verify -> Compile 10 artifacts each)
cargo run -p liberatehw-cli -- demo --device all

# Launch LiberateHW Studio (Arabic RTL & English LTR + WebBLE/WebUSB/WebSerial + /ws/stream)
cargo run -p liberatehw-cli -- ui --port 7878 --registry ./registry

# Or run with Docker Compose
docker compose up studio
```

Open `http://127.0.0.1:7878` (or `?lang=en` / `?lang=ar`) in Chrome or Edge.

---

## Architecture

LiberateHW is a strict 10-crate acyclic Rust workspace with `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"` enforced workspace-wide:

| Crate | Responsibility |
| :--- | :--- |
| `liberatehw-checksum` | Bit-accurate evaluator, standard catalog solver (`XOR-8`, `Sum-8/16`, `Fletcher-16`, `CRC-8/16/32`), AND **GF(2) algebraic custom CRC-8/16 polynomial recovery** (`discover_custom_crc`). |
| `liberatehw-spec` | Canonical `.hwspec` v1 YAML/JSON AST (`UInt`/`Int`, `Float32`, `AsciiString`, `LengthField`, `Bool`, `BitFlag`, `Enum`, `ColorRgb`, `SequenceCounter`), strict validator, `FrameCodec`, diagnostic **`decode_any_frame`**, and **`diff_specs`**. |
| `liberatehw-capture` | Portable `.hwcap` session model + pure-Rust **Wireshark `.pcapng`**, legacy **`.pcap`** (`USBPcap`, Linux `usbmon`, Ethernet **UDP & TCP**), **Android `btsnoop_hci.log` (ATT)**, **Saleae Logic / PulseView `.csv`**, `JSONL`, and $O(N)$ Shannon entropy encryption detector. |
| `liberatehw-infer` | Deterministic differential inference: opcode clustering, TLV `LengthField` detection, sequence-counter separation, `Float32` / `AsciiString` / `u16` / `u8` / `RGB` / shared bitflag extraction, handshake & telemetry inference, interactive packet annotation (`apply_packet_annotations`), and 100% byte-for-byte re-encode verification. |
| `liberatehw-safety` | Zero-Brick `SafetyGuard` (DFU/Bootloader/Flash signature blocklist, fail-closed `constant_mask` lock, strict observed-bounds interpolation, NaN/control-char/type-confusion guard, handshake validation) and rate-limited `ActiveVerifier`. |
| `liberatehw-transport` | Async `TransportAdapter` for LAN UDP/TCP, Serial/UART (`serial2`), pure-Rust native USB (`nusb` interrupt OUT/IN), Android `adb` `btsnoop` puller, and host capture capability detection. |
| `liberatehw-virtual` | 6 black-box proprietary device simulators + generic `.hwspec`-driven stateful `SpecTwinRuntime` (`.hwtwin`) serving **UDP**, **TCP**, and standard **USB/IP v1.1.1** (`OP_REQ_DEVLIST`, `OP_REQ_IMPORT`, `USBIP_CMD_SUBMIT`) with deterministic seeded `ChaosProfile`. |
| `liberatehw-codegen` | Injection-safe 8-target compiler (**Python 3 + pytest**, **TypeScript + WebBLE**, **Rust**, **C/C++ Embedded Header**, **Go**, **ESPHome**, **Home Assistant MQTT**, **Wireshark Lua**, plus 1-click ZIP bundle). |
| `liberatehw-registry` | Open community `.hwspec` catalog loader (symlink-safe, duplicate-ID rejecting), batch validator, full-text search, and USB `VID:PID` / BLE UUID fingerprinter. |
| `liberatehw-cli` | Single binary (`liberatehw`) unifying all CLI commands (`demo`, `capture`, `infer`, `decode`, `diff`, `verify`, `compile`, `twin`, `devices`, `pull-android-ble`, `registry`, `ui`) and the hardened `Axum` REST/WebSocket Studio server (`rust-embed`). |

---

## Core CLI Commands

```bash
# Record live LAN vendor traffic transparently via MITM proxy into .hwcap
liberatehw capture --protocol udp --listen 127.0.0.1:55443 --target 192.168.1.50:55443 --out lamp.hwcap

# Infer a .hwspec from Wireshark .pcapng, .pcap, Android btsnoop_hci.log, Saleae Logic .csv, .hwcap, or .jsonl
liberatehw infer capture.pcapng --device-id 7 --out device.hwspec

# Dissect any raw wire hex frame and diagnose checksum pass/mismatch
liberatehw decode device.hwspec "7E 01 00 00 A0 40 B7 29"

# Compare two firmware protocol revisions
liberatehw diff device-v1.hwspec device-v2.hwspec

# Pull Bluetooth HCI snoop logs directly from a connected Android phone via adb
liberatehw pull-android-ble --out btsnoop_hci.log

# Safely verify an inferred .hwspec over UDP, Serial/UART, Native USB, or Virtual device
liberatehw verify device.hwspec --udp 127.0.0.1:55443
liberatehw verify device.hwspec --serial COM4:115200
liberatehw verify device.hwspec --usb 046D:C08B:0:0x01

# Compile a .hwspec into all 8 targets (10 files: Python+pytest, TS/WebBLE, Rust, C/C++, Go, ESPHome, HA, Wireshark Lua)
liberatehw compile device.hwspec --target all --out ./generated

# Spin up a CI-ready Virtual Hardware Twin (UDP, TCP, or USB/IP v1.1.1) with seeded Chaos Injection
liberatehw twin device.hwspec --protocol usbip --bind 127.0.0.1:3240 --seed 42
# Attach on Linux / usbipd-win: usbip attach -r 127.0.0.1 -b 1-1

# Validate, search, or auto-match connected host USB devices against the 20-device open registry
liberatehw registry validate --dir ./registry
liberatehw registry search "rgb" --dir ./registry
liberatehw registry match --dir ./registry
```

---

## Zero-Brick Safety Guarantees

Hardware safety is non-negotiable. See [`docs/safety-model.md`](docs/safety-model.md) for the full specification:

- **Zero blind fuzzing:** Never sends unobserved opcodes, arbitrary frame lengths, or random bit mutations.
- **Fail-closed constant-mask lock:** Fixed header/opcode bytes stay locked to verified vendor captures; empty or mismatched masks are rejected unconditionally.
- **Strict observed-bounds interpolation:** Numeric and `Float32` probes stay strictly inside `[observed_min, observed_max]`, rejecting `NaN`, infinity, control-character string injections, and type confusion.
- **Bootloader/DFU blocklist:** Known USB DFU, bootloader, and flash-erase signatures are unconditionally blocked across both handshake steps and command probes (including browser `WebBluetooth`/`WebUSB`/`WebSerial` transmissions routed through `/api/control/encode`).
- **Encryption honesty:** Captures exceeding `7.2 bits/byte` variable-column Shannon entropy trigger `EncryptionDetected` and abort speculative inference cleanly.

---

## Open `.hwspec` Device Registry (`20` Validated Specs)

Browse [`registry/real/`](registry/real/) (14 real-world specs: ELK-BLEDOM, Govee H6159 BLE LED, Elgato Stream Deck Mini, Logitech HID++ 2.0 Mouse, ESC/POS Thermal Printer, OBD-II CAN Monitor, MagicHome Wi-Fi RGBW, Xiaomi Mi Scale 2, LCUS CH340 UART Relay, Modbus RTU Industrial Sensor, Sony VISCA PTZ Camera, Yeelight LAN TCP Bulb, Local LAN Smart Relay, Local LAN Smart Dimmer) and [`registry/virtual/`](registry/virtual/) (all 6 black-box simulator specs).

Liberated a device? Submit a `.hwspec` PR or open a [Device Spec Issue](.github/ISSUE_TEMPLATE/new-device-spec.yml)! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/guides/capture-guide.md`](docs/guides/capture-guide.md).

## License

Dual-licensed under **MIT** ([`LICENSE-MIT`](LICENSE-MIT)) or **Apache-2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)).
