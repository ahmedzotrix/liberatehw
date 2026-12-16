# PRODUCT.md — LiberateHW Studio

## Purpose
LiberateHW Studio is the interactive hardware-protocol reverse-engineering workbench bundled inside the `liberatehw` single binary. It lets makers, Linux/macOS users, smart-home builders, and embedded engineers turn closed proprietary USB/BLE/Serial/LAN devices into validated `.hwspec` specifications, live local controllers, clean SDKs, Home Assistant integrations, and CI-ready Virtual Hardware Twins (`.hwtwin`).

## Surface Mode
**Operate** — Precision laboratory workbench. Users arrive to accomplish concrete technical tasks: capture packets, inspect byte-level diffs and checksums, verify safety probes, control liberated devices, export code, and launch virtual twins.

## Target Users & Languages
- **Bilingual first-class:** Arabic (`ar`, full mirrored `RTL`) and English (`en`, `LTR`).
- **Audience:** Hardware hackers, open-source maintainers, smart-home enthusiasts, embedded/mobile engineers.

## Core Views
1. Capture & Discover (Built-in simulators, PCAP/btsnoop/JSONL import, WebUSB/WebBluetooth, host USB/Serial scan)
2. Protocol Lab (Byte-Diff Heatmap, checksum/entropy diagnostics, Zero-Brick Active Verification, `.hwspec` YAML)
3. Live Controller (Dynamically generated from `.hwspec` with live TX/RX wire monitor and device register state)
4. Codegen & Export (Python, TypeScript, Rust, Home Assistant MQTT, Wireshark Lua + ZIP export)
5. Virtual Twin & Registry (Live UDP `.hwtwin` with deterministic Chaos Injection + open community `.hwspec` catalog)
