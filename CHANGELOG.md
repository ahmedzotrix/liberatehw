# Changelog

All notable changes to **LiberateHW** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-16

### Added
- **Modern Capture Format Support & Live Proxy (`liberatehw-capture`, `liberatehw-cli`):**
  - Pure-Rust **Wireshark `.pcapng`** parser (`SHB`, `IDB`, `EPB`, `SPB`) supporting `USBPcap`, Linux `usbmon`, Ethernet **UDP**, and Ethernet **TCP** (also added Ethernet TCP extraction to legacy `.pcap`).
  - Pure-Rust **Saleae Logic 2 / PulseView `.csv`** parser with automatic inter-byte frame coalescing (`> 5 ms` gap) for UART/SPI analyzer exports.
  - **`liberatehw capture`** live transparent LAN **UDP / TCP MITM proxy** forwarding traffic bidirectionally and recording timestamped `.hwcap` sessions.
- **Deep Protocol Inference & Algebraic Custom CRC Discovery (`liberatehw-checksum`, `liberatehw-spec`, `liberatehw-infer`, `liberatehw-virtual`):**
  - **GF(2) Algebraic Custom CRC-8 & CRC-16 Polynomial Discovery** (`discover_custom_crc`): recovers non-catalog custom polynomials, `init`, reflection, and arbitrary `xor_out` masks in milliseconds (with `>= 4` distinct-packet anti-overfitting guard).
  - Native **`IEEE-754 Float32` (BE/LE)** and fixed-width **`AsciiString`** protocol field kinds across schema validation, `FrameCodec`, differential inference, telemetry decoding, `SafetyGuard`, `ActiveVerifier`, `SpecTwinRuntime`, and all 8 codegen targets.
  - **6th Built-In Black-Box Simulator: `VoltPulse UART Bench Power Meter` (`voltpulse-uart`)** exercising `SerialUart`, `Float32 LE`, `AsciiString(4)`, `CRC-16/XMODEM`, and `Float32 LE` RX telemetry (`100.0%` re-encode & `VERIFIED`).
  - **Interactive Packet Annotator** (`apply_packet_annotations` + `POST /api/capture/annotate`) to label imported `.pcapng`/`.pcap`/`.csv` captures and re-run deterministic inference immediately.
- **8-Target SDK & Firmware Compiler (`liberatehw-codegen`):**
  - Added zero-malloc single-header **`C / C++` embedded driver (`c_cpp/*.h`)** for ESP32 / Arduino / STM32 / RP2040 (verified with `gcc -std=c99 -Wall -Wextra -Werror`).
  - Added idiomatic zero-dependency **`Go` driver package (`go/*.go`)**.
  - Added **`ESPHome` YAML integration (`esphome/*.yaml`)** paired cleanly with the C/C++ header.
  - Added auto-generated **`Python unittest / pytest` suite (`python/test_*_driver.py`)** alongside every Python driver (10 artifacts total per device).
- **Live Protocol Engineering Tools (`liberatehw-spec`, `liberatehw-cli`, Studio UI):**
  - **`liberatehw decode <spec> <hex>`** + `POST /api/decode` + Studio **Live Hex Frame Dissector** diagnosing bad checksums (`expected_hex` vs `actual_hex`) while still decoding fields.
  - **`liberatehw diff <old.hwspec> <new.hwspec>`** + `POST /api/diff` for structural firmware protocol revision comparison.
  - **Live Editable `.hwspec v1` YAML Workbench** (`POST /api/spec/validate`) inside Studio Protocol Lab.
  - **Real Bidirectional `WebBluetooth`, `WebUSB`, and `WebSerial`** browser hardware bridge (`ui/src/lib/webHardware.ts`) paired with Zero-Brick guarded `POST /api/control/encode`.
- **20-Device Open `.hwspec` Registry + Host USB Auto-Match + Docker:**
  - Expanded `registry/` to **20 validated `.hwspec` files** (6 virtual + 14 real-world devices including Govee H6159 BLE LED, LCUS CH340 UART Relay, Modbus RTU Sensor, Sony VISCA PTZ Camera, Yeelight LAN TCP Bulb, and Local LAN Smart Dimmer).
  - Added **`liberatehw registry match`** + `GET /api/registry/match` + Studio `Auto-Match Host USB` button.
  - Added multi-stage **`Dockerfile`**, **`docker-compose.yml`**, and **`.dockerignore`**.

## [1.0.0] - 2026-12-16

### Added
- Initial stable release: 10-crate acyclic Rust workspace (`unsafe_code = "forbid"`), TLV `LengthField` inference, 5 built-in simulators, UDP/TCP/USB-IP v1.1.1 Virtual Hardware Twin, 5-target bidirectional codegen, 13-device registry, and bilingual Arabic RTL / English LTR Studio UI.
