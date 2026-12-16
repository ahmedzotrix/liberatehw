use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use liberatehw_capture::{CaptureSession, parse_btsnoop_hci, parse_jsonl, parse_pcap};
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_infer::infer_protocol;
use liberatehw_registry::Registry;
use liberatehw_safety::{ActiveVerifier, SafetyPolicy};
use liberatehw_spec::{HwSpec, TransportKind};
use liberatehw_transport::{
    LanUdpAdapter, SerialAdapter, UsbAdapter, detect_capture_capabilities, list_serial_ports,
    list_usb_devices, pull_android_btsnoop,
};
use liberatehw_virtual::{
    BoxedVirtualAdapter, ChaosProfile, builtin_device_catalog, create_builtin_device,
    spawn_tcp_twin, spawn_udp_twin, spawn_usbip_twin,
};

pub async fn run_demo(device: &str, out_dir: Option<&Path>) -> Result<()> {
    let target_ids: Vec<String> = if device == "all" {
        builtin_device_catalog().into_iter().map(|d| d.id).collect()
    } else {
        vec![device.to_string()]
    };

    for id in target_ids {
        let mut dev = create_builtin_device(&id)
            .with_context(|| format!("unknown built-in virtual device '{id}'"))?;
        println!("=== LiberateHW Demo: {} ({}) ===", dev.name(), dev.id());

        let session = dev.run_vendor_guided_capture();
        println!(
            "  [1/4] Guided Capture: {} packets recorded ({:?})",
            session.packets.len(),
            session.transport
        );

        let report = infer_protocol(&session)?;
        println!(
            "  [2/4] Inference: {} handshake step(s), {} command(s), {} telemetry stream(s) | re-encode match: {:.1}%",
            report.spec.handshake.len(),
            report.spec.commands.len(),
            report.spec.telemetry.len(),
            report.overall_reencode_ratio * 100.0
        );
        for cmd_sum in &report.commands {
            let chk = cmd_sum
                .checksum
                .as_ref()
                .map_or_else(|| "none".to_string(), |c| c.algorithm.display_name());
            println!(
                "        - cmd '{}' ({}B, checksum={chk}, re-encode={}/{})",
                cmd_sum.command_id,
                cmd_sum.frame_len,
                cmd_sum.reencode_matched,
                cmd_sum.reencode_total
            );
        }

        // Verify against a fresh instance of the proprietary simulator using Zero-Brick guard!
        let fresh_dev = create_builtin_device(&id)
            .with_context(|| format!("failed to create fresh virtual device '{id}'"))?;
        let mut adapter = BoxedVirtualAdapter::new(fresh_dev);
        let verifier = ActiveVerifier::new(SafetyPolicy::from_spec(&report.spec)).without_delays();
        let verify_report = verifier.verify(&mut adapter, &report.spec).await?;
        println!(
            "  [3/4] Zero-Brick Active Verification: handshake {}/{}, probes {}/{} -> {}",
            verify_report.handshake_steps_passed,
            verify_report.handshake_steps_total,
            verify_report.passed_count,
            verify_report.total_count,
            if verify_report.verified {
                "VERIFIED"
            } else {
                "PARTIAL"
            }
        );

        let bundle = compile_spec(&report.spec, CodegenTarget::All)?;
        println!(
            "  [4/4] Compiled {} artifacts (Python, TypeScript, Rust, Home Assistant MQTT, Wireshark Lua)",
            bundle.files.len()
        );

        if let Some(base) = out_dir {
            let dev_dir = base.join(&id);
            std::fs::create_dir_all(&dev_dir)?;
            std::fs::write(dev_dir.join(format!("{id}.hwspec")), report.spec.to_yaml()?)?;
            std::fs::write(
                dev_dir.join(format!("{id}.hwcap")),
                session.to_json_pretty()?,
            )?;
            for f in &bundle.files {
                let path = dev_dir.join(&f.path);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, &f.content)?;
            }
            println!("  [OUT] Saved spec + artifacts to {}", dev_dir.display());
        }
    }

    Ok(())
}

pub fn run_infer(
    input: &Path,
    format: &str,
    device_id: Option<u16>,
    out: Option<&Path>,
) -> Result<()> {
    let bytes = std::fs::read(input)
        .with_context(|| format!("failed to read capture '{}'", input.display()))?;
    let name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("capture");
    let session = load_capture_bytes_clean(&bytes, format, name, device_id)?;
    let report = infer_protocol(&session)?;
    let yaml = report.spec.to_yaml()?;

    if let Some(out_path) = out {
        std::fs::write(out_path, &yaml)?;
        println!(
            "Inferred {} command(s) & {} telemetry stream(s) -> {}",
            report.spec.commands.len(),
            report.spec.telemetry.len(),
            out_path.display()
        );
    } else {
        println!("{yaml}");
    }
    Ok(())
}

pub fn load_capture_bytes_clean(
    bytes: &[u8],
    format: &str,
    filename_hint: &str,
    filter_device: Option<u16>,
) -> Result<CaptureSession> {
    let detected = if format == "auto" {
        if bytes.starts_with(b"btsnoop\0") || filename_hint.ends_with(".log") {
            "btsnoop"
        } else if bytes.len() >= 4
            && matches!(
                &bytes[..4],
                [0xD4, 0xC3, 0xB2, 0xA1]
                    | [0xA1, 0xB2, 0xC3, 0xD4]
                    | [0x4D, 0x3C, 0xB2, 0xA1]
                    | [0xA1, 0xB2, 0x3C, 0x4D]
            )
            || filename_hint.ends_with(".pcap")
        {
            "pcap"
        } else if filename_hint.ends_with(".jsonl") {
            "jsonl"
        } else {
            "hwcap"
        }
    } else {
        format
    };

    match detected {
        "pcap" => Ok(parse_pcap(bytes, filter_device)?),
        "btsnoop" => Ok(parse_btsnoop_hci(bytes)?),
        "jsonl" => {
            let text = std::str::from_utf8(bytes).context("JSONL input is not valid UTF-8")?;
            Ok(parse_jsonl(text, filename_hint, TransportKind::Virtual)?)
        }
        "hwcap" => {
            let text = std::str::from_utf8(bytes).context(".hwcap input is not valid UTF-8")?;
            Ok(CaptureSession::from_json(text)?)
        }
        other => bail!("unsupported capture format '{other}'"),
    }
}

pub async fn run_verify(
    spec_path: &Path,
    virtual_device: Option<&str>,
    udp_addr: Option<SocketAddr>,
    serial_target: Option<&str>,
    usb_target: Option<&str>,
) -> Result<()> {
    let yaml = std::fs::read_to_string(spec_path)?;
    let spec = HwSpec::from_yaml_validated(&yaml)?;
    let policy = SafetyPolicy::try_from_spec(&spec)?;

    let report = if let Some(vid) = virtual_device {
        let dev = create_builtin_device(vid)
            .with_context(|| format!("unknown virtual device '{vid}'"))?;
        let mut adapter = BoxedVirtualAdapter::new(dev);
        // Delays skipped only for in-memory virtual simulators.
        let verifier = ActiveVerifier::new(policy).without_delays();
        verifier.verify(&mut adapter, &spec).await?
    } else if let Some(addr) = udp_addr {
        let mut adapter = LanUdpAdapter::connect(addr, Duration::from_secs(1)).await?;
        let verifier = ActiveVerifier::new(policy);
        verifier.verify(&mut adapter, &spec).await?
    } else if let Some(serial_spec) = serial_target {
        let (port, baud_str) = serial_spec
            .rsplit_once(':')
            .context("serial target must be formatted as PORT:BAUD (e.g. COM3:115200)")?;
        let baud: u32 = baud_str.parse().context("invalid serial baud rate")?;
        let mut adapter = SerialAdapter::open(port, baud, Duration::from_secs(1))?;
        let verifier = ActiveVerifier::new(policy);
        verifier.verify(&mut adapter, &spec).await?
    } else if let Some(usb_spec) = usb_target {
        let parts: Vec<&str> = usb_spec.split(':').collect();
        if parts.len() != 4 {
            bail!(
                "USB target must be formatted as VID:PID:IFACE:OUT_EP in hex (e.g. 0FD9:0063:0:02)"
            );
        }
        let vid = u16::from_str_radix(parts[0], 16).context("invalid hex VID")?;
        let pid = u16::from_str_radix(parts[1], 16).context("invalid hex PID")?;
        let iface = u8::from_str_radix(parts[2], 16).context("invalid hex interface")?;
        let out_ep = u8::from_str_radix(parts[3], 16).context("invalid hex OUT endpoint")?;
        let mut adapter = UsbAdapter::open(vid, pid, iface, out_ep, None, Duration::from_secs(1))?;
        let verifier = ActiveVerifier::new(policy);
        verifier.verify(&mut adapter, &spec).await?
    } else {
        bail!("provide --virtual-device, --udp, --serial, or --usb");
    };

    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.verified {
        bail!(
            "active verification failed ({}/{})",
            report.passed_count,
            report.total_count
        );
    }
    Ok(())
}

pub fn run_compile(spec_path: &Path, target: CodegenTarget, out_dir: &Path) -> Result<()> {
    let yaml = std::fs::read_to_string(spec_path)?;
    let spec = HwSpec::from_yaml_validated(&yaml)?;
    let bundle = compile_spec(&spec, target)?;

    std::fs::create_dir_all(out_dir)?;
    for f in &bundle.files {
        let dest = out_dir.join(&f.path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, &f.content)?;
        println!("  wrote {}", dest.display());
    }
    println!(
        "Compiled {} file(s) for '{}' -> {}",
        bundle.files.len(),
        spec.device.id,
        out_dir.display()
    );
    Ok(())
}

pub async fn run_twin(
    spec_path: &Path,
    protocol: &str,
    bind: SocketAddr,
    chaos: ChaosProfile,
) -> Result<()> {
    let yaml = std::fs::read_to_string(spec_path)?;
    let spec = HwSpec::from_yaml_validated(&yaml)?;
    let handle = match protocol {
        "tcp" => spawn_tcp_twin(bind, spec.clone(), chaos).await?,
        "usbip" => spawn_usbip_twin(bind, spec.clone(), chaos).await?,
        _ => spawn_udp_twin(bind, spec.clone(), chaos).await?,
    };
    println!(
        "Virtual Hardware Twin '{}' listening on {protocol}://{} (Ctrl+C to stop)",
        spec.device.name, handle.local_addr
    );
    if protocol == "usbip" {
        println!(
            "  Linux/Windows USB/IP attach: usbip attach -r {} -b 1-1",
            handle.local_addr.ip()
        );
    }
    tokio::signal::ctrl_c().await?;
    handle.stop();
    Ok(())
}

pub fn run_devices() -> Result<()> {
    let caps = detect_capture_capabilities();
    println!(
        "Host Capture Capabilities ({}): USBPcap={} | usbmon={} | adb={}\n",
        caps.os, caps.usbpcap_available, caps.usbmon_available, caps.adb_available
    );
    println!("Built-in Virtual Simulators:");
    for d in builtin_device_catalog() {
        println!("  - {:<18} [{:?}] {}", d.id, d.transport, d.name);
    }
    println!("\nHost USB Devices:");
    match list_usb_devices() {
        Ok(devs) if devs.is_empty() => println!("  (none detected)"),
        Ok(devs) => {
            for d in devs {
                println!(
                    "  - {:04X}:{:04X}  {} {}",
                    d.vendor_id,
                    d.product_id,
                    d.manufacturer.unwrap_or_default(),
                    d.product.unwrap_or_else(|| "(unnamed)".to_string())
                );
            }
        }
        Err(e) => println!("  (USB scan unavailable: {e})"),
    }
    println!("\nHost Serial Ports:");
    match list_serial_ports() {
        Ok(ports) if ports.is_empty() => println!("  (none detected)"),
        Ok(ports) => {
            for p in ports {
                println!("  - {p}");
            }
        }
        Err(e) => println!("  (Serial scan unavailable: {e})"),
    }
    Ok(())
}

pub fn run_pull_android_ble(out: &Path) -> Result<()> {
    let res = pull_android_btsnoop(out)?;
    println!(
        "Pulled {} bytes from {} -> {}",
        res.bytes_written, res.source_path, res.saved_to
    );
    Ok(())
}

pub fn run_registry_list(dir: &Path) -> Result<()> {
    let reg = Registry::load_dir(dir)?;
    for e in reg.entries() {
        println!(
            "  - {:<24} [{:?}] {} ({})",
            e.spec.device.id, e.spec.device.transport, e.spec.device.name, e.spec.device.vendor
        );
    }
    println!("Total: {} validated device spec(s)", reg.entries().len());
    Ok(())
}

pub fn run_registry_search(dir: &Path, query: &str) -> Result<()> {
    let reg = Registry::load_dir(dir)?;
    let matches = reg.search(query);
    for e in &matches {
        println!(
            "  - {:<24} [{:?}] {}",
            e.spec.device.id, e.spec.device.transport, e.spec.device.name
        );
    }
    println!("Matched {} device(s) for '{query}'", matches.len());
    Ok(())
}

pub fn run_registry_validate(dir: &Path) -> Result<()> {
    let report = Registry::validate_dir(dir);
    println!(
        "Registry validation: {}/{} valid",
        report.valid_count, report.total_files
    );
    for err in &report.errors {
        eprintln!("  ERROR: {err}");
    }
    if !report.errors.is_empty() {
        bail!(
            "registry validation failed with {} error(s)",
            report.errors.len()
        );
    }
    Ok(())
}
