use liberatehw_spec::TransportKind;
use liberatehw_spec::validate::decode_clean_hex;

use crate::pcap_usb::{MAX_CAPTURE_PACKETS, MAX_PACKET_BYTES};
use crate::session::{CaptureError, CaptureSession, Direction};

/// Inter-byte silence gap (in microseconds) used to split continuous byte-by-byte
/// Saleae Logic / PulseView UART CSV exports into discrete hardware frames.
const DEFAULT_FRAME_GAP_US: u64 = 5_000;
/// Hard cap on columns parsed per CSV row (prevents comma-flood memory amplification).
const MAX_CSV_COLUMNS: usize = 64;

/// Parses a Saleae Logic 2 or PulseView `.csv` analyzer export into a [`CaptureSession`].
///
/// Supports both:
/// 1. Frame-per-row CSVs: `time_s,direction,data_hex` (e.g. `0.012,TX,AA 55 01 00 FE`)
/// 2. Saleae Async Serial / SPI byte-per-row CSVs: `Time [s],Value` or `name,start_time,data`
///    automatically framed by inter-byte timing gaps (> 5 ms).
pub fn parse_logic_csv(text: &str) -> Result<CaptureSession, CaptureError> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header_line) = lines.next() else {
        return Err(CaptureError::InvalidHeader(
            "empty logic analyzer CSV file".to_string(),
        ));
    };

    let headers: Vec<String> = header_line
        .split(',')
        .take(MAX_CSV_COLUMNS)
        .map(|h| h.trim().trim_matches('"').to_ascii_lowercase())
        .collect();

    let time_col = headers
        .iter()
        .position(|h| h.contains("time") || h == "ts" || h == "timestamp");
    let dir_col = headers
        .iter()
        .position(|h| h.contains("dir") || h.contains("channel") || h == "name");
    let data_col = headers
        .iter()
        .position(|h| {
            h.contains("hex")
                || h.contains("data")
                || h.contains("value")
                || h.contains("payload")
                || h.contains("byte")
        })
        .ok_or_else(|| {
            CaptureError::InvalidHeader(
                "logic CSV header missing data/value/hex column".to_string(),
            )
        })?;

    let mut session = CaptureSession::new(
        "logic-csv-import",
        "Logic Analyzer UART/SPI Device",
        TransportKind::SerialUart,
    );

    let mut pending_frame: Vec<u8> = Vec::new();
    let mut pending_dir = Direction::HostToDevice;
    let mut pending_ep = "uart:ch0".to_string();
    let mut pending_start_us = 0u64;
    let mut last_ts_us: Option<u64> = None;

    let max_needed_col = data_col
        .max(time_col.unwrap_or(0))
        .max(dir_col.unwrap_or(0));

    for raw_line in lines {
        if session.packets.len() >= MAX_CAPTURE_PACKETS {
            session.warnings.push(format!(
                "logic CSV truncated at {MAX_CAPTURE_PACKETS} packet safety ceiling"
            ));
            break;
        }
        let mut time_raw: Option<&str> = None;
        let mut dir_raw: Option<&str> = None;
        let mut data_raw: Option<&str> = None;
        for (idx, cell) in raw_line.split(',').take(max_needed_col + 1).enumerate() {
            let clean = cell.trim().trim_matches('"');
            if Some(idx) == time_col {
                time_raw = Some(clean);
            }
            if Some(idx) == dir_col {
                dir_raw = Some(clean);
            }
            if idx == data_col {
                data_raw = Some(clean);
            }
        }
        let Some(data_raw) = data_raw else {
            continue;
        };
        if data_raw.len() > MAX_PACKET_BYTES * 4 {
            continue;
        }
        let Some(bytes) = decode_clean_hex(data_raw) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > MAX_PACKET_BYTES {
            continue;
        }

        let ts_us = time_raw
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map_or(0, |secs| (secs * 1_000_000.0).round() as u64);

        let (dir, ep) = match dir_raw {
            Some(tag) => {
                let lower = tag.to_ascii_lowercase();
                if lower.contains("rx")
                    || lower.contains("miso")
                    || lower.contains("in")
                    || lower.contains("dev")
                {
                    (Direction::DeviceToHost, format!("uart:{lower}"))
                } else {
                    (Direction::HostToDevice, format!("uart:{lower}"))
                }
            }
            None => (Direction::HostToDevice, "uart:ch0".to_string()),
        };

        if bytes.len() > 1 {
            // Multi-byte frame already pre-grouped on this CSV row.
            flush_pending(
                &mut session,
                &mut pending_frame,
                pending_start_us,
                pending_dir,
                &pending_ep,
            );
            session.push_packet(ts_us, dir, ep, bytes, None);
            last_ts_us = Some(ts_us);
        } else {
            // Single-byte analyzer stream -> coalesce into frames by gap or direction switch.
            let gap_exceeded =
                last_ts_us.is_some_and(|prev| ts_us.saturating_sub(prev) >= DEFAULT_FRAME_GAP_US);
            let dir_changed = !pending_frame.is_empty() && (dir != pending_dir || ep != pending_ep);

            if gap_exceeded || dir_changed || pending_frame.len() >= MAX_PACKET_BYTES {
                flush_pending(
                    &mut session,
                    &mut pending_frame,
                    pending_start_us,
                    pending_dir,
                    &pending_ep,
                );
            }
            if pending_frame.is_empty() {
                pending_start_us = ts_us;
                pending_dir = dir;
                pending_ep = ep;
            }
            pending_frame.push(bytes[0]);
            last_ts_us = Some(ts_us);
        }
    }

    flush_pending(
        &mut session,
        &mut pending_frame,
        pending_start_us,
        pending_dir,
        &pending_ep,
    );

    Ok(session)
}

fn flush_pending(
    session: &mut CaptureSession,
    buf: &mut Vec<u8>,
    ts_us: u64,
    dir: Direction,
    ep: &str,
) {
    if !buf.is_empty() && session.packets.len() < MAX_CAPTURE_PACKETS {
        let payload = std::mem::take(buf);
        session.push_packet(ts_us, dir, ep.to_string(), payload, None);
    } else {
        buf.clear();
    }
}
