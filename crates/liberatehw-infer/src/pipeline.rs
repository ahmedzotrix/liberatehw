use std::collections::{BTreeMap, HashSet};

use liberatehw_capture::{
    ActionLabel, ActionValue, CaptureSession, CapturedPacket, Direction, EntropyReport,
    analyze_entropy,
};
use liberatehw_checksum::{ChecksumCandidate, Confidence, Endianness, solve_checksum, verify};
use liberatehw_spec::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FieldValue, FrameChecksumSpec, HWSPEC_VERSION, HwSpec, SafetyBounds, encode_command,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cluster::{cluster_tx_packets, slugify};
use crate::correlate::infer_cluster_fields;
use crate::counter::detect_sequence_counters;
use crate::handshake::{extract_handshake, format_hex_spaced};
use crate::length_field::{DetectedLengthField, detect_length_field};
use crate::telemetry::infer_telemetry_specs;

#[derive(Debug, Error)]
pub enum InferError {
    #[error("capture session contains no usable packets")]
    EmptyCapture,
    #[error("encrypted or high-entropy transport detected ({:.2} bits/byte); aborting speculative inference", .0.variable_byte_entropy)]
    EncryptionDetected(EntropyReport),
    #[error("generated spec failed validation: {0:?}")]
    InvalidGeneratedSpec(Vec<liberatehw_spec::ValidationError>),
}

/// Semantic role assigned to each byte offset in a command frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteRole {
    Constant,
    LengthField,
    Variable,
    SequenceCounter,
    Checksum,
    Trailer,
}

/// Per-byte cell rendered in the Studio Byte-Diff Heatmap.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ByteHeatmapCell {
    pub offset: usize,
    pub role: ByteRole,
    pub sample_hex: String,
    pub distinct_values: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    pub confidence: Confidence,
}

/// Explanation for a single inferred field hypothesis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldHypothesis {
    pub command_id: String,
    pub field_name: String,
    pub offset: usize,
    pub confidence: Confidence,
    pub r_squared: Option<f64>,
    pub rationale: String,
}

/// Per-command inference breakdown and byte heatmap.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandInferenceSummary {
    pub command_id: String,
    pub name: String,
    pub endpoint: String,
    pub frame_len: usize,
    pub packet_count: usize,
    pub heatmap: Vec<ByteHeatmapCell>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<ChecksumCandidate>,
    pub reencode_matched: usize,
    pub reencode_total: usize,
}

/// Complete deterministic inference report produced by [`infer_protocol`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceReport {
    pub spec: HwSpec,
    pub entropy: EntropyReport,
    pub commands: Vec<CommandInferenceSummary>,
    pub hypotheses: Vec<FieldHypothesis>,
    pub overall_reencode_ratio: f64,
    pub warnings: Vec<String>,
}

/// Applies manual user action labels (by packet `seq`) onto an unlabeled capture session
/// (e.g. imported from `.pcapng`, `.pcap`, `btsnoop`, or `.csv`) before running inference.
#[must_use]
pub fn apply_packet_annotations(
    session: &CaptureSession,
    annotations: &BTreeMap<usize, ActionLabel>,
) -> CaptureSession {
    let mut cloned = session.clone();
    for pkt in &mut cloned.packets {
        if let Some(label) = annotations.get(&pkt.seq) {
            pkt.action = Some(label.clone());
        }
    }
    cloned
}

/// Infers a complete, validated [`HwSpec`] from a captured hardware session.
pub fn infer_protocol(session: &CaptureSession) -> Result<InferenceReport, InferError> {
    if session.packets.is_empty() {
        return Err(InferError::EmptyCapture);
    }

    // Step 1: Review Focus #1 — abort immediately if transport appears encrypted.
    let entropy = analyze_entropy(session);
    if entropy.encryption_suspected {
        return Err(InferError::EncryptionDetected(entropy));
    }

    let tx_packets = session.tx_packets();
    let rx_packets = session.rx_packets();

    // Step 2: Extract Init Handshake steps.
    let handshake = extract_handshake(session);

    // Step 3: Solve protocol-wide checksum and length-prefix candidates per endpoint.
    let mut endpoint_checksums: BTreeMap<String, Vec<ChecksumCandidate>> = BTreeMap::new();
    let mut endpoint_len_fields: BTreeMap<String, DetectedLengthField> = BTreeMap::new();
    let mut tx_by_ep: BTreeMap<String, Vec<&[u8]>> = BTreeMap::new();
    for pkt in &tx_packets {
        if !matches!(
            pkt.action.as_ref().map(|a| &a.value),
            Some(ActionValue::Init)
        ) && !pkt.payload.is_empty()
        {
            tx_by_ep
                .entry(pkt.endpoint.clone())
                .or_default()
                .push(pkt.payload.as_slice());
        }
    }
    for (ep, payloads) in tx_by_ep {
        if let Some(lf) = detect_length_field(&payloads) {
            endpoint_len_fields.insert(ep.clone(), lf);
        }
        endpoint_checksums.insert(ep, solve_checksum(&payloads));
    }

    // Step 4: Cluster control TX packets into logical commands.
    let clusters = cluster_tx_packets(&tx_packets);
    let mut commands = Vec::new();
    let mut summaries = Vec::new();
    let mut hypotheses = Vec::new();
    let mut warnings = session.warnings.clone();

    let mut total_reencode_matched = 0usize;
    let mut total_reencode_checked = 0usize;

    for cluster in clusters {
        let payloads: Vec<&[u8]> = cluster
            .packets
            .iter()
            .map(|p| p.payload.as_slice())
            .collect();

        // Pick best checksum candidate: prefer endpoint-wide High-confidence candidate if it verifies 100%
        // on this cluster; otherwise fall back to cluster-local solver.
        let chosen_chk = pick_cluster_checksum(
            &payloads,
            endpoint_checksums.get(&cluster.endpoint).map(Vec::as_slice),
        );

        let mut excluded = HashSet::new();
        let mut checksum_cols = HashSet::new();
        let mut trailer_cols = HashSet::new();

        if let Some(ref cand) = chosen_chk {
            let suffix = cand.placement.field_len + cand.placement.trailer_bytes;
            let chk_start = cluster.frame_len - suffix;
            for b in chk_start..chk_start + cand.placement.field_len {
                checksum_cols.insert(b);
                excluded.insert(b);
            }
            for b in (chk_start + cand.placement.field_len)..cluster.frame_len {
                trailer_cols.insert(b);
                excluded.insert(b);
            }
        }

        // Detect protocol-wide length-prefix byte if applicable to this cluster.
        let length_field = endpoint_len_fields
            .get(&cluster.endpoint)
            .copied()
            .filter(|lf| lf.offset < cluster.frame_len && !excluded.contains(&lf.offset));
        if let Some(lf) = length_field {
            excluded.insert(lf.offset);
        }

        // Detect wrapping sequence counter columns.
        let counter_cols: HashSet<usize> =
            detect_sequence_counters(&cluster.packets, cluster.frame_len, &excluded)
                .into_iter()
                .collect();
        for &c in &counter_cols {
            excluded.insert(c);
        }

        // Separate constant vs variable columns (constant trailer delimiters stay locked too!).
        let mut constant_mask = vec![false; cluster.frame_len];
        let mut variable_cols = Vec::new();
        for col in 0..cluster.frame_len {
            if trailer_cols.contains(&col) || length_field.is_some_and(|lf| lf.offset == col) {
                constant_mask[col] = true;
                continue;
            }
            if excluded.contains(&col) {
                continue;
            }
            let uniq: HashSet<u8> = cluster.packets.iter().map(|p| p.payload[col]).collect();
            if uniq.len() <= 1 {
                constant_mask[col] = true;
            } else {
                variable_cols.push(col);
            }
        }

        // Infer fields from labeled actions.
        let mut inferred_fields = infer_cluster_fields(
            &cluster.packets,
            cluster.frame_len,
            &variable_cols,
            &excluded,
        );

        if let Some(lf) = length_field {
            inferred_fields.push(crate::correlate::InferredField {
                spec: FieldSpec {
                    name: format!("len_{}", lf.offset),
                    label: "Frame Length".to_string(),
                    offset: lf.offset,
                    kind: FieldKind::LengthField {
                        bytes: 1,
                        endian: Endianness::Big,
                        overhead_offset: lf.overhead_offset,
                    },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: Some("B".to_string()),
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!(
                    "Variable-length frame prefix at byte[{}] (len {:+})",
                    lf.offset, lf.overhead_offset
                ),
            });
        }

        // Append SequenceCounter fields explicitly so FrameCodec reproduces them.
        for &seq_col in &counter_cols {
            inferred_fields.push(crate::correlate::InferredField {
                spec: FieldSpec {
                    name: format!("seq_{seq_col}"),
                    label: "Sequence Counter".to_string(),
                    offset: seq_col,
                    kind: FieldKind::SequenceCounter {
                        bytes: 1,
                        endian: Endianness::Big,
                    },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!("Wrapping +1 mod 256 sequence counter at byte[{seq_col}]"),
            });
        }

        inferred_fields.sort_by_key(|f| (f.spec.offset, f.spec.name.clone()));

        let mut field_by_byte: BTreeMap<usize, (String, Confidence)> = BTreeMap::new();
        let mut field_specs = Vec::new();
        for inf in inferred_fields {
            for b in inf.spec.offset..inf.spec.offset + inf.spec.kind.byte_len() {
                field_by_byte
                    .entry(b)
                    .and_modify(|(existing, _)| {
                        if !existing.contains(&inf.spec.name) {
                            existing.push_str(" | ");
                            existing.push_str(&inf.spec.name);
                        }
                    })
                    .or_insert_with(|| (inf.spec.name.clone(), inf.confidence));
            }
            hypotheses.push(FieldHypothesis {
                command_id: cluster.id.clone(),
                field_name: inf.spec.name.clone(),
                offset: inf.spec.offset,
                confidence: inf.confidence,
                r_squared: inf.r_squared,
                rationale: inf.rationale,
            });
            field_specs.push(inf.spec);
        }

        // Any byte occupied by a mutable field (e.g. low mantissa bytes of Float32 or zero-padded ASCII)
        // must never remain locked in constant_mask.
        for &b in field_by_byte.keys() {
            if let Some(slot) = constant_mask.get_mut(b) {
                *slot = false;
            }
        }

        // Build template frame from first packet (constant bytes preserved, variable bytes initialized).
        let template_bytes = cluster.packets[0].payload.clone();

        // Detect expected ACK prefix if RX replies immediately follow TX commands in this cluster.
        let expected_ack_prefix_hex = infer_cluster_ack_prefix(session, &cluster.packets);

        let cmd_spec = CommandSpec {
            id: cluster.id.clone(),
            name: cluster.name.clone(),
            endpoint: cluster.endpoint.clone(),
            frame_len: cluster.frame_len,
            template_hex: format_hex_spaced(&template_bytes),
            constant_mask: constant_mask.clone(),
            fields: field_specs,
            checksum: chosen_chk.as_ref().map(|c| FrameChecksumSpec {
                algorithm: c.algorithm.clone(),
                placement: c.placement.clone(),
            }),
            expected_ack_prefix_hex,
        };

        // Build Byte-Diff Heatmap for Studio UI.
        let mut heatmap = Vec::with_capacity(cluster.frame_len);
        for col in 0..cluster.frame_len {
            let uniq: HashSet<u8> = cluster.packets.iter().map(|p| p.payload[col]).collect();
            let (role, field_name, confidence) = if checksum_cols.contains(&col) {
                (
                    ByteRole::Checksum,
                    chosen_chk.as_ref().map(|c| c.algorithm.display_name()),
                    chosen_chk
                        .as_ref()
                        .map_or(Confidence::Low, |c| c.confidence),
                )
            } else if trailer_cols.contains(&col) {
                (
                    ByteRole::Trailer,
                    Some("trailer".to_string()),
                    Confidence::High,
                )
            } else if length_field.is_some_and(|lf| lf.offset == col) {
                (
                    ByteRole::LengthField,
                    Some(format!("len_{col}")),
                    Confidence::High,
                )
            } else if counter_cols.contains(&col) {
                (
                    ByteRole::SequenceCounter,
                    Some(format!("seq_{col}")),
                    Confidence::High,
                )
            } else if constant_mask[col] {
                (ByteRole::Constant, None, Confidence::High)
            } else {
                let (fname, conf) = field_by_byte
                    .get(&col)
                    .cloned()
                    .unwrap_or((String::new(), Confidence::Low));
                (
                    ByteRole::Variable,
                    if fname.is_empty() { None } else { Some(fname) },
                    conf,
                )
            };

            heatmap.push(ByteHeatmapCell {
                offset: col,
                role,
                sample_hex: format!("{:02X}", template_bytes[col]),
                distinct_values: uniq.len(),
                field_name,
                confidence,
            });
        }

        // Verify byte-for-byte re-encoding fidelity on every packet in this cluster!
        let (matched, checked) = verify_cluster_reencode(&cmd_spec, &cluster.packets);
        total_reencode_matched += matched;
        total_reencode_checked += checked;

        if checked > 0 && matched < checked {
            warnings.push(format!(
                "Command '{}' re-encoded {matched}/{checked} captured packets identically",
                cmd_spec.id
            ));
        }

        summaries.push(CommandInferenceSummary {
            command_id: cmd_spec.id.clone(),
            name: cmd_spec.name.clone(),
            endpoint: cmd_spec.endpoint.clone(),
            frame_len: cmd_spec.frame_len,
            packet_count: cluster.packets.len(),
            heatmap,
            checksum: chosen_chk,
            reencode_matched: matched,
            reencode_total: checked,
        });
        commands.push(cmd_spec);
    }

    // Step 5: Infer RX Telemetry specifications.
    let telemetry = infer_telemetry_specs(&rx_packets);

    let spec = HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: slugify(&session.device_name),
            name: session.device_name.clone(),
            vendor: "Inferred".to_string(),
            model: session
                .device_hint
                .clone()
                .unwrap_or_else(|| "Unknown".to_string()),
            category: infer_category(&commands, &telemetry),
            description: format!(
                "Automatically inferred by LiberateHW from {} captured packets",
                session.packets.len()
            ),
            transport: session.transport,
            fingerprint: DeviceFingerprint::default(),
        },
        handshake,
        commands,
        telemetry,
        safety: SafetyBounds::default(),
    };

    spec.validate().map_err(InferError::InvalidGeneratedSpec)?;

    let overall_reencode_ratio = if total_reencode_checked > 0 {
        total_reencode_matched as f64 / total_reencode_checked as f64
    } else {
        1.0
    };

    Ok(InferenceReport {
        spec,
        entropy,
        commands: summaries,
        hypotheses,
        overall_reencode_ratio,
        warnings,
    })
}

fn pick_cluster_checksum(
    cluster_payloads: &[&[u8]],
    endpoint_candidates: Option<&[ChecksumCandidate]>,
) -> Option<ChecksumCandidate> {
    if let Some(ep_cands) = endpoint_candidates {
        for cand in ep_cands {
            let all_match = cluster_payloads.iter().all(|pkt| {
                cand.placement.slice_packet(pkt).is_some_and(|(data, chk)| {
                    verify(&cand.algorithm, data, cand.placement.endian, chk).unwrap_or(false)
                })
            });
            if all_match && !cluster_payloads.is_empty() {
                return Some(cand.clone());
            }
        }
    }
    solve_checksum(cluster_payloads).into_iter().next()
}

fn infer_cluster_ack_prefix(
    session: &CaptureSession,
    cluster_packets: &[&CapturedPacket],
) -> Option<String> {
    let mut acks: Vec<&[u8]> = Vec::new();
    for pkt in cluster_packets {
        let Some(pos) = session.packets.iter().position(|p| p.seq == pkt.seq) else {
            continue;
        };
        if let Some(next_idx) = pos.checked_add(1)
            && let Some(next) = session.packets.get(next_idx)
            && next.direction == Direction::DeviceToHost
            && !next.payload.is_empty()
        {
            acks.push(next.payload.as_slice());
        }
    }
    if acks.is_empty() {
        return None;
    }
    let min_len = acks.iter().map(|a| a.len()).min().unwrap_or(0).min(3);
    let mut common = Vec::new();
    for col in 0..min_len {
        let first = acks[0][col];
        if acks.iter().all(|a| a[col] == first) {
            common.push(first);
        } else {
            break;
        }
    }
    if common.is_empty() {
        None
    } else {
        Some(format_hex_spaced(&common))
    }
}

fn verify_cluster_reencode(cmd: &CommandSpec, packets: &[&CapturedPacket]) -> (usize, usize) {
    let temp_spec = HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "verify".to_string(),
            name: "Verify".to_string(),
            vendor: String::new(),
            model: String::new(),
            category: DeviceCategory::Generic,
            description: String::new(),
            transport: liberatehw_spec::TransportKind::Virtual,
            fingerprint: DeviceFingerprint::default(),
        },
        handshake: Vec::new(),
        commands: vec![cmd.clone()],
        telemetry: Vec::new(),
        safety: SafetyBounds::default(),
    };

    let mut matched = 0usize;
    let mut checked = 0usize;

    // Track stateful field values across unified multi-field frames so partial per-action
    // labels re-encode accurately against the running device state.
    let mut running_values: BTreeMap<String, FieldValue> = BTreeMap::new();
    for field in &cmd.fields {
        if let Some(def) = &field.default_value {
            running_values.insert(field.name.clone(), def.clone());
        }
    }

    for pkt in packets {
        let Some(label) = &pkt.action else {
            continue;
        };
        let field_key = slugify(&label.action_id);
        let mapped_val = match &label.value {
            ActionValue::Slider(v) => Some(FieldValue::Float(*v)),
            ActionValue::Toggle(b) => Some(FieldValue::Bool(*b)),
            ActionValue::Enum(s) => Some(FieldValue::Enum(s.clone())),
            ActionValue::Rgb { r, g, b } => Some(FieldValue::Rgb {
                r: *r,
                g: *g,
                b: *b,
            }),
            ActionValue::Text(s) => Some(FieldValue::Text(s.clone())),
            ActionValue::Init | ActionValue::Telemetry(_) => None,
        };
        if let Some(val) = mapped_val {
            running_values.insert(field_key, val);
        }

        // Read the observed sequence counter from the original packet if present.
        let seq_val = cmd.fields.iter().find_map(|f| match f.kind {
            FieldKind::SequenceCounter { .. } => pkt.payload.get(f.offset).copied().map(u64::from),
            _ => None,
        });

        checked += 1;
        if let Ok(reencoded) = encode_command(&temp_spec, &cmd.id, &running_values, seq_val)
            && reencoded == pkt.payload
        {
            matched += 1;
        }
    }

    (matched, checked)
}

fn infer_category(
    commands: &[CommandSpec],
    telemetry: &[liberatehw_spec::TelemetrySpec],
) -> DeviceCategory {
    let all_names: String = commands
        .iter()
        .flat_map(|c| c.fields.iter().map(|f| f.name.as_str()))
        .chain(
            telemetry
                .iter()
                .flat_map(|t| t.fields.iter().map(|f| f.name.as_str())),
        )
        .collect::<Vec<_>>()
        .join(" ");

    if all_names.contains("color")
        || all_names.contains("brightness")
        || all_names.contains("kelvin")
    {
        DeviceCategory::Lighting
    } else if all_names.contains("temp") || all_names.contains("fan") {
        DeviceCategory::Climate
    } else if all_names.contains("weight") || all_names.contains("humidity") {
        DeviceCategory::Sensor
    } else if all_names.contains("profile")
        || all_names.contains("macro")
        || all_names.contains("caps")
    {
        DeviceCategory::Input
    } else {
        DeviceCategory::Generic
    }
}
