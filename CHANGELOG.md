# Changelog

All notable changes to **LiberateHW** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-16

### Added
- **Deterministic Hardware Protocol Reverse-Engineering Engine (`liberatehw-infer`, `liberatehw-checksum`, `liberatehw-capture`):**
  - Automatic differential clustering, opcode discriminator discovery, sequence-counter separation (with enum-bijection guard), 8-bit/16-bit (BE/LE) linear & monotonic slider regression, RGB triad matching, shared bit-packed flags, handshake extraction, and RX telemetry inference.
  - Automatic **variable-length TLV `LengthField` detection** (`overhead_offset` solving across heterogeneous frame lengths).
  - Bit-accurate checksum solver for `XOR-8`, `Sum-8`, `Sum-8 TwosComp`, `Sum-16`, `Fletcher-16`, `CRC-8` (SMBUS, MAXIM-DOW, ITU, ROHC), `CRC-16` (MODBUS, CCITT-FALSE, XMODEM, KERMIT, USB), and `CRC-32` with header-skip, trailer-preservation, and anti-overfitting scoring.
  - Pure-Rust capture parsers for **Windows USBPcap**, **Linux `usbmon`**, **Ethernet UDP PCAP**, **Android `btsnoop_hci.log` (ATT)**, `.hwcap`, and `.jsonl`, plus $O(N)$ Shannon entropy encryption detection (`EncryptionDetected` fail-fast).
- **Zero-Brick Hardware Safety Engine (`liberatehw-safety`):**
  - `SafetyGuard` enforcing DFU/bootloader/flash blocklist, fail-closed `constant_mask` & `template_hex` invariants, strict observed-bounds interpolation (rejecting NaN/infinity and field-type confusion), checksum recomputation checks, and handshake step validation.
  - `ActiveVerifier` with inter-probe rate limiting and loopback-locked Studio verification by default (`--allow-lan-verify` opt-in).
- **5 Built-In Black-Box Proprietary Simulators (`liberatehw-virtual`):**
  - `LuminaGlow Smart RGB Lamp` (BLE GATT, 2-step handshake, `u16 BE`, `CRC-16/MODBUS`)
  - `KryptonPad Macro Keyboard` (USB HID, sequence counter, 3 packed bitflags, `XOR-8`)
  - `AuraScale Smart Scale` (BLE GATT, RX telemetry `0.01 kg` + stability flag, `Sum-8`)
  - `BreezeNet Smart AC` (LAN UDP, offset temperature `16..30 °C`, `Fletcher-16`)
  - `NovaRing Biometric Ring` (BLE GATT, variable-length TLV `LengthField`, `u16 LE` sample rate, RGB LED, biometric telemetry, `CRC-8/MAXIM-DOW`)
- **Multi-Protocol Virtual Hardware Twin (`.hwtwin`):**
  - Generic `.hwspec`-driven stateful simulator over **UDP**, **TCP**, and standard **USB/IP v1.1.1** (`OP_REQ_DEVLIST`, `OP_REQ_IMPORT`, `USBIP_CMD_SUBMIT` OUT/IN URBs) with deterministic seeded `ChaosProfile` (latency, packet drops, checksum corruption).
- **Bidirectional Multi-Target Driver Compiler (`liberatehw-codegen`):**
  - Generates injection-safe **Python 3**, **TypeScript + WebBluetooth**, **Rust** (verified with `rustc --edition=2024 -D warnings`), **Home Assistant MQTT Auto-Discovery**, and **Wireshark Lua** dissectors — including full `LengthField` encoding and bidirectional `decode_*` telemetry decoders in Python, TypeScript, and Rust — plus 1-click ZIP export.
- **Native Hardware Transports (`liberatehw-transport`):**
  - Async `LanUdpAdapter`, `LanTcpAdapter`, `SerialAdapter`, native `UsbAdapter` (`nusb` interrupt OUT/IN), Android `adb` `btsnoop` puller, and host capture capability detection (`USBPcap`, `usbmon`, `adb`).
- **Open Community `.hwspec` Registry (`registry/`):**
  - 13 schema-validated specs (5 virtual + 8 real-world devices: ELK-BLEDOM, Elgato Stream Deck Mini, ESC/POS Thermal Printer, OBD-II CAN Monitor, MagicHome Wi-Fi RGBW, Logitech HID++ 2.0 Mouse, Xiaomi Mi Scale 2, and Local LAN Smart Power Relay).
- **Embedded Bilingual Studio UI (`ui/` + `rust-embed`):**
  - Single-binary Daylight Precision Hardware Bench interface with 100% mirrored **Arabic (RTL)** and **English (LTR)** layouts, WCAG 2.2 AA contrast, live `/ws/stream` WebSocket Wire Bus Feed, Byte-Diff Heatmap (`LengthField` + all byte roles), WebUSB/WebBluetooth browser probes, and multi-protocol Twin launcher.
- **Security & Quality:**
  - Workspace-wide `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`.
  - Audited against command/code injection, WebSocket CSWSH/DoS, CORS SSRF, and path traversal, with 43 automated unit/integration/E2E/security tests.
