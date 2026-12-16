//! Standard USB/IP v1.1.1 wire-protocol Virtual Hardware Twin server.
//!
//! Exposes any [`liberatehw_spec::HwSpec`] as an attachable virtual USB device
//! compatible with Linux `usbip attach -r 127.0.0.1 -b 1-1` and `usbip-win`:
//! - `OP_REQ_DEVLIST` (`0x8005`) -> `OP_REP_DEVLIST` (`0x0005`)
//! - `OP_REQ_IMPORT` (`0x8003`) -> `OP_REP_IMPORT` (`0x0003`)
//! - `USBIP_CMD_SUBMIT` (`0x00000001`) -> `USBIP_RET_SUBMIT` (`0x00000003`)
//!   routing OUT URB payloads straight into [`SpecTwinRuntime::handle_tx`] and
//!   serving standard USB `GET_DESCRIPTOR` replies + buffered device ACKs on IN URBs.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use liberatehw_spec::HwSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};

use crate::VirtualDevice;
use crate::chaos::ChaosProfile;
use crate::twin::{MAX_CHAOS_LATENCY_MS, SpecTwinRuntime, TwinServerHandle};

pub const USBIP_VERSION: u16 = 0x0111;
pub const OP_REQ_DEVLIST: u16 = 0x8005;
pub const OP_REP_DEVLIST: u16 = 0x0005;
pub const OP_REQ_IMPORT: u16 = 0x8003;
pub const OP_REP_IMPORT: u16 = 0x0003;
pub const USBIP_CMD_SUBMIT: u32 = 0x0000_0001;
pub const USBIP_CMD_UNLINK: u32 = 0x0000_0002;
pub const USBIP_RET_SUBMIT: u32 = 0x0000_0003;
pub const USBIP_RET_UNLINK: u32 = 0x0000_0004;

const DEFAULT_BUS_ID: &str = "1-1";

/// Spawns a standard USB/IP v1.1.1 TCP server exposing `spec` as a virtual USB device.
pub async fn spawn_usbip_twin(
    bind_addr: SocketAddr,
    spec: HwSpec,
    mut chaos: ChaosProfile,
) -> Result<TwinServerHandle, std::io::Error> {
    chaos.latency_ms = chaos.latency_ms.min(MAX_CHAOS_LATENCY_MS);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let runtime = Arc::new(Mutex::new(SpecTwinRuntime::from_spec(spec, chaos)));
    let rt_clone = Arc::clone(&runtime);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break; };
                    let rt = Arc::clone(&rt_clone);
                    tokio::spawn(async move {
                        let _ = handle_usbip_connection(stream, rt).await;
                    });
                }
            }
        }
    });

    Ok(TwinServerHandle::from_parts(
        local_addr,
        runtime,
        shutdown_tx,
        task,
    ))
}

async fn handle_usbip_connection(
    mut stream: TcpStream,
    runtime: Arc<Mutex<SpecTwinRuntime>>,
) -> Result<(), std::io::Error> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let version = u16::from_be_bytes([header[0], header[1]]);
    let code = u16::from_be_bytes([header[2], header[3]]);
    if version != USBIP_VERSION {
        return Ok(());
    }

    match code {
        OP_REQ_DEVLIST => {
            let (vid, pid) = {
                let guard = runtime.lock().await;
                let fp = &guard.spec().device.fingerprint;
                (fp.usb_vid.unwrap_or(0x1209), fp.usb_pid.unwrap_or(0x4C48))
            };
            let mut reply = Vec::with_capacity(332);
            reply.extend_from_slice(&USBIP_VERSION.to_be_bytes());
            reply.extend_from_slice(&OP_REP_DEVLIST.to_be_bytes());
            reply.extend_from_slice(&0u32.to_be_bytes()); // status OK
            reply.extend_from_slice(&1u32.to_be_bytes()); // 1 exported device
            write_usb_device_record(&mut reply, vid, pid);
            // 1 interface descriptor (4 bytes): HID class 0x03, subclass 0, protocol 0, padding 0
            reply.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
            stream.write_all(&reply).await?;
        }
        OP_REQ_IMPORT => {
            let mut busid_buf = [0u8; 32];
            stream.read_exact(&mut busid_buf).await?;
            let busid = std::str::from_utf8(&busid_buf)
                .unwrap_or("")
                .trim_end_matches('\0');
            let (vid, pid) = {
                let guard = runtime.lock().await;
                let fp = &guard.spec().device.fingerprint;
                (fp.usb_vid.unwrap_or(0x1209), fp.usb_pid.unwrap_or(0x4C48))
            };

            let mut reply = Vec::with_capacity(320);
            reply.extend_from_slice(&USBIP_VERSION.to_be_bytes());
            reply.extend_from_slice(&OP_REP_IMPORT.to_be_bytes());
            if busid != DEFAULT_BUS_ID {
                reply.extend_from_slice(&1u32.to_be_bytes()); // status error
                stream.write_all(&reply).await?;
                return Ok(());
            }
            reply.extend_from_slice(&0u32.to_be_bytes()); // status OK
            write_usb_device_record(&mut reply, vid, pid);
            stream.write_all(&reply).await?;

            // Enter attached URB submit/return loop!
            let mut rx_queue: VecDeque<Vec<u8>> = VecDeque::new();
            loop {
                let mut urb_hdr = [0u8; 48];
                if stream.read_exact(&mut urb_hdr).await.is_err() {
                    break;
                }
                let cmd = u32::from_be_bytes([urb_hdr[0], urb_hdr[1], urb_hdr[2], urb_hdr[3]]);
                let seqnum = u32::from_be_bytes([urb_hdr[4], urb_hdr[5], urb_hdr[6], urb_hdr[7]]);
                let direction =
                    u32::from_be_bytes([urb_hdr[12], urb_hdr[13], urb_hdr[14], urb_hdr[15]]);
                let ep = u32::from_be_bytes([urb_hdr[16], urb_hdr[17], urb_hdr[18], urb_hdr[19]]);
                let transfer_len =
                    u32::from_be_bytes([urb_hdr[24], urb_hdr[25], urb_hdr[26], urb_hdr[27]])
                        as usize;
                let setup = &urb_hdr[40..48];

                if cmd == USBIP_CMD_UNLINK {
                    let mut ret = vec![0u8; 48];
                    ret[0..4].copy_from_slice(&USBIP_RET_UNLINK.to_be_bytes());
                    ret[4..8].copy_from_slice(&seqnum.to_be_bytes());
                    stream.write_all(&ret).await?;
                    continue;
                }
                if cmd != USBIP_CMD_SUBMIT {
                    break;
                }

                if direction == 0 {
                    // USBIP_DIR_OUT: read transfer payload and route to SpecTwinRuntime!
                    let capped = transfer_len.min(65_536);
                    let mut payload = vec![0u8; capped];
                    if capped > 0 {
                        stream.read_exact(&mut payload).await?;
                    }
                    let (latency_ms, reply_opt) = {
                        let mut guard = runtime.lock().await;
                        let lat = guard.current_latency_ms();
                        let rep = guard.handle_tx(&format!("usb:ep0x{ep:02x}"), &payload);
                        (lat, rep)
                    };
                    if latency_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(latency_ms)).await;
                    }
                    if let Some(rep) = reply_opt {
                        rx_queue.push_back(rep);
                    }
                    let mut ret = vec![0u8; 48];
                    ret[0..4].copy_from_slice(&USBIP_RET_SUBMIT.to_be_bytes());
                    ret[4..8].copy_from_slice(&seqnum.to_be_bytes());
                    ret[24..28].copy_from_slice(&(capped as u32).to_be_bytes());
                    stream.write_all(&ret).await?;
                } else {
                    // USBIP_DIR_IN: serve GET_DESCRIPTOR on EP0 or pop buffered reply / telemetry!
                    let data = if ep == 0 && setup[1] == 0x06 {
                        build_usb_device_descriptor(vid, pid)
                    } else if let Some(queued) = rx_queue.pop_front() {
                        queued
                    } else {
                        let mut guard = runtime.lock().await;
                        guard
                            .emit_telemetry()
                            .into_iter()
                            .next()
                            .map(|p| p.payload)
                            .unwrap_or_default()
                    };
                    let slice = &data[..data.len().min(transfer_len)];
                    let mut ret = Vec::with_capacity(48 + slice.len());
                    ret.resize(48, 0);
                    ret[0..4].copy_from_slice(&USBIP_RET_SUBMIT.to_be_bytes());
                    ret[4..8].copy_from_slice(&seqnum.to_be_bytes());
                    ret[12..16].copy_from_slice(&1u32.to_be_bytes()); // DIR_IN
                    ret[16..20].copy_from_slice(&ep.to_be_bytes());
                    ret[24..28].copy_from_slice(&(slice.len() as u32).to_be_bytes());
                    ret.extend_from_slice(slice);
                    stream.write_all(&ret).await?;
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn write_usb_device_record(out: &mut Vec<u8>, vid: u16, pid: u16) {
    // 256-byte sysfs path + 32-byte busid + 24 bytes metadata = 312 bytes
    let mut path = [0u8; 256];
    let pbytes = b"/sys/devices/pci0000:00/usb1/1-1";
    path[..pbytes.len()].copy_from_slice(pbytes);
    out.extend_from_slice(&path);

    let mut busid = [0u8; 32];
    busid[..DEFAULT_BUS_ID.len()].copy_from_slice(DEFAULT_BUS_ID.as_bytes());
    out.extend_from_slice(&busid);

    out.extend_from_slice(&1u32.to_be_bytes()); // busnum
    out.extend_from_slice(&2u32.to_be_bytes()); // devnum
    out.extend_from_slice(&2u32.to_be_bytes()); // speed = Full-Speed (USB 2.0)
    out.extend_from_slice(&vid.to_be_bytes());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // bcdDevice 1.00
    out.push(0x00); // bDeviceClass (defined at interface)
    out.push(0x00); // bDeviceSubClass
    out.push(0x00); // bDeviceProtocol
    out.push(0x01); // bConfigurationValue
    out.push(0x01); // bNumConfigurations
    out.push(0x01); // bNumInterfaces
}

fn build_usb_device_descriptor(vid: u16, pid: u16) -> Vec<u8> {
    let mut d = vec![
        18,   // bLength
        0x01, // bDescriptorType = DEVICE
        0x00, 0x02, // bcdUSB 2.00
        0x00, 0x00, 0x00, // class/subclass/proto
        64,   // bMaxPacketSize0
    ];
    d.extend_from_slice(&vid.to_le_bytes());
    d.extend_from_slice(&pid.to_le_bytes());
    d.extend_from_slice(&0x0100u16.to_le_bytes());
    d.extend_from_slice(&[1, 2, 3, 1]); // string indices + bNumConfigurations
    d
}
