# Contributing to LiberateHW

Contributions are welcome across the Rust engine, bilingual Studio UI, codegen targets, and especially the **Open `.hwspec` Community Device Registry**!

## Contributing a New Device Spec (`.hwspec`)

1. Capture your device using `USBPcap`, Linux `usbmon`, Android `btsnoop_hci.log`, or LiberateHW Studio (see `docs/guides/capture-guide.md`).
2. Run inference:
   ```bash
   liberatehw infer my-capture.pcap --out registry/real/vendor-model.hwspec
   ```
3. Fill in `device.vendor`, `device.model`, `device.description`, and hardware `fingerprint` (`usb_vid`/`usb_pid` or `ble_service_uuids`).
4. Validate against the strict schema & safety rules:
   ```bash
   liberatehw registry validate --dir ./registry
   ```
5. Open a Pull Request — CI automatically validates every `.hwspec` file in `registry/`.

## Development Checks

Before opening any PR touching Rust or UI code, ensure all gates pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
npm --prefix ui run build
```
