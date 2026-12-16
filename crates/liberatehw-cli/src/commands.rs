use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use liberatehw_capture::{
    CaptureSession, Direction, parse_btsnoop_hci, parse_jsonl, parse_logic_csv, parse_pcap,
    parse_pcapng,
};
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_infer::infer_protocol;
use liberatehw_registry::Registry;
use liberatehw_safety::{ActiveVerifier, SafetyPolicy};
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{HwSpec, TransportKind, decode_any_frame, diff_specs};
use liberatehw_transport::{
    LanUdpAdapter, SerialAdapter, UsbAdapter, detect_capture_capabilities, list_serial_ports,
    list_usb_devices, pull_android_btsnoop,
};
use liberatehw_virtual::{
    BoxedVirtualAdapter, ChaosProfile, builtin_device_catalog, create_builtin_device,
    spawn_tcp_twin, spawn_udp_twin, spawn_usbip_twin,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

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
            "  [4/4] Compiled {} artifacts (Python+pytest, TS/WebBLE, Rust, C/C++, Go, ESPHome, Home Assistant, Wireshark Lua)",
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
        } else if (bytes.len() >= 4 && bytes[..4] == [0x0A, 0x0D, 0x0D, 0x0A])
            || filename_hint.ends_with(".pcapng")
        {
            "pcapng"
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
        } else if filename_hint.ends_with(".csv") {
            "csv"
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
        "pcapng" => Ok(parse_pcapng(bytes, filter_device)?),
        "btsnoop" => Ok(parse_btsnoop_hci(bytes)?),
        "csv" => {
            let text = std::str::from_utf8(bytes).context("CSV input is not valid UTF-8")?;
            Ok(parse_logic_csv(text)?)
        }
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

pub fn run_decode(spec_path: &Path, hex_str: &str) -> Result<()> {
    let yaml = std::fs::read_to_string(spec_path)?;
    let spec = HwSpec::from_yaml_validated(&yaml)?;
    let raw = decode_clean_hex(hex_str).context("invalid hex frame string")?;
    let Some(report) = decode_any_frame(&spec, &raw) else {
        bail!(
            "frame ({} B: {}) did not match any command or telemetry definition in '{}'",
            raw.len(),
            hex::encode_upper(&raw),
            spec.device.id
        );
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn run_diff(old_path: &Path, new_path: &Path, as_json: bool) -> Result<()> {
    let old = HwSpec::from_yaml_validated(&std::fs::read_to_string(old_path)?)?;
    let new = HwSpec::from_yaml_validated(&std::fs::read_to_string(new_path)?)?;
    let diff = diff_specs(&old, &new);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        println!("{}", diff.format_summary());
    }
    Ok(())
}

pub fn run_registry_match(dir: &Path) -> Result<()> {
    let reg = Registry::load_dir(dir)?;
    let usb_devs = list_usb_devices().unwrap_or_default();
    let mut matched_any = false;
    for dev in &usb_devs {
        let hits = reg.match_usb(dev.vendor_id, dev.product_id);
        for hit in hits {
            matched_any = true;
            println!(
                "  MATCH {:04X}:{:04X} -> {} ({})",
                dev.vendor_id, dev.product_id, hit.spec.device.id, hit.spec.device.name
            );
        }
    }
    if !matched_any {
        println!(
            "Scanned {} host USB device(s) against {} registry spec(s): no exact VID:PID match.",
            usb_devs.len(),
            reg.entries().len()
        );
    }
    Ok(())
}

/// Runs a transparent bidirectional LAN UDP or TCP MITM capture proxy, logging all
/// host-to-device and device-to-host packets cleanly into a `.hwcap` session file.
pub async fn run_capture_proxy(
    protocol: &str,
    listen: SocketAddr,
    target: SocketAddr,
    out_path: &Path,
    duration_secs: Option<u64>,
) -> Result<()> {
    let proto = protocol.to_ascii_lowercase();
    let transport = if proto == "tcp" {
        TransportKind::LanTcp
    } else {
        TransportKind::LanUdp
    };
    let endpoint = format!("{proto}:{}", target.port());
    let session = Arc::new(Mutex::new(CaptureSession::new(
        format!("proxy-{proto}-{}", target.port()),
        format!("Proxied {proto}://{target}"),
        transport,
    )));
    let start = Instant::now();

    println!(
        "LiberateHW Live Capture Proxy listening on {proto}://{listen} -> forwarding to {proto}://{target}"
    );
    if let Some(secs) = duration_secs {
        println!("Auto-stopping after {secs}s (or press Ctrl+C)...");
    } else {
        println!("Press Ctrl+C to stop and save {}...", out_path.display());
    }

    if proto == "tcp" {
        const MAX_PROXY_CONNS: usize = 64;
        let listener = TcpListener::bind(listen).await?;
        let permits = Arc::new(Semaphore::new(MAX_PROXY_CONNS));
        let mut tasks = JoinSet::new();
        let accept_loop = async {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                let s_conn = Arc::clone(&session);
                let ep_conn = endpoint.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(upstream)) =
                        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target))
                            .await
                    else {
                        return;
                    };
                    let (mut c_rd, mut c_wr) = client.into_split();
                    let (mut u_rd, mut u_wr) = upstream.into_split();
                    let s1 = Arc::clone(&s_conn);
                    let ep1 = ep_conn.clone();
                    let c2u = async move {
                        let mut buf = vec![0u8; 4096];
                        while let Ok(n) = c_rd.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            {
                                let mut guard = s1.lock().await;
                                if guard.packets.len()
                                    < liberatehw_capture::pcap_usb::MAX_CAPTURE_PACKETS
                                {
                                    guard.push_packet(
                                        start.elapsed().as_micros() as u64,
                                        Direction::HostToDevice,
                                        ep1.clone(),
                                        buf[..n].to_vec(),
                                        None,
                                    );
                                }
                            }
                            if u_wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = u_wr.shutdown().await;
                    };
                    let u2c = async move {
                        let mut buf = vec![0u8; 4096];
                        while let Ok(n) = u_rd.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            {
                                let mut guard = s_conn.lock().await;
                                if guard.packets.len()
                                    < liberatehw_capture::pcap_usb::MAX_CAPTURE_PACKETS
                                {
                                    guard.push_packet(
                                        start.elapsed().as_micros() as u64,
                                        Direction::DeviceToHost,
                                        ep_conn.clone(),
                                        buf[..n].to_vec(),
                                        None,
                                    );
                                }
                            }
                            if c_wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = c_wr.shutdown().await;
                    };
                    let _ = tokio::join!(c2u, u2c);
                });
            }
        };
        wait_proxy_stop(accept_loop, duration_secs).await;
        tasks.abort_all();
    } else {
        let down_sock = Arc::new(UdpSocket::bind(listen).await?);
        let up_bind = if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let up_sock = Arc::new(UdpSocket::bind(up_bind).await?);
        up_sock.connect(target).await?;
        let pinned_client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let ds1 = Arc::clone(&down_sock);
        let us1 = Arc::clone(&up_sock);
        let lc1 = Arc::clone(&pinned_client);
        let s1 = Arc::clone(&session);
        let ep1 = endpoint.clone();
        let h1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let (n, peer) = match ds1.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                {
                    let mut slot = lc1.lock().await;
                    if let Some(existing) = *slot {
                        if existing != peer {
                            // Ignore stray third-party LAN packets once a client peer is pinned.
                            continue;
                        }
                    } else {
                        *slot = Some(peer);
                    }
                }
                {
                    let mut guard = s1.lock().await;
                    if guard.packets.len() < liberatehw_capture::pcap_usb::MAX_CAPTURE_PACKETS {
                        guard.push_packet(
                            start.elapsed().as_micros() as u64,
                            Direction::HostToDevice,
                            ep1.clone(),
                            buf[..n].to_vec(),
                            None,
                        );
                    }
                }
                let _ = us1.send(&buf[..n]).await;
            }
        });

        let ds2 = Arc::clone(&down_sock);
        let us2 = Arc::clone(&up_sock);
        let lc2 = Arc::clone(&pinned_client);
        let s2 = Arc::clone(&session);
        let ep2 = endpoint.clone();
        let h2 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let n = match us2.recv(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                {
                    let mut guard = s2.lock().await;
                    if guard.packets.len() < liberatehw_capture::pcap_usb::MAX_CAPTURE_PACKETS {
                        guard.push_packet(
                            start.elapsed().as_micros() as u64,
                            Direction::DeviceToHost,
                            ep2.clone(),
                            buf[..n].to_vec(),
                            None,
                        );
                    }
                }
                if let Some(peer) = *lc2.lock().await {
                    let _ = ds2.send_to(&buf[..n], peer).await;
                }
            }
        });

        wait_proxy_stop(std::future::pending::<()>(), duration_secs).await;
        h1.abort();
        h2.abort();
    }

    let final_session = session.lock().await.clone();
    let count = final_session.packets.len();
    let out_owned = out_path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let serialized = final_session.to_json_pretty()?;
        std::fs::write(&out_owned, serialized)?;
        Ok(())
    })
    .await??;
    println!("Saved {count} captured packet(s) -> {}", out_path.display());
    Ok(())
}

async fn wait_proxy_stop<F: std::future::Future<Output = ()>>(fut: F, duration_secs: Option<u64>) {
    if let Some(secs) = duration_secs {
        tokio::select! {
            _ = fut => {}
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    } else {
        tokio::select! {
            _ = fut => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}
