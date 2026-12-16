use std::collections::BTreeMap;

use liberatehw_spec::{CommandSpec, FieldKind, FieldValue, HwSpec, encode_command};
use serde::{Deserialize, Serialize};

use crate::guard::{SafetyGuard, SafetyPolicy, SafetyViolation};

/// A single pre-validated, safe interpolation probe ready to replay against hardware.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbePlan {
    pub command_id: String,
    pub description: String,
    pub endpoint: String,
    pub values: BTreeMap<String, FieldValue>,
    pub tx_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_ack_prefix_hex: Option<String>,
}

/// Generates strictly interpolated, safety-verified active probes for every command in `spec`.
pub fn generate_safe_probes(spec: &HwSpec) -> Result<Vec<ProbePlan>, SafetyViolation> {
    let policy = SafetyPolicy::try_from_spec(spec)?;
    generate_safe_probes_with_policy(spec, &policy)
}

/// Generates safe probes validated against an explicit caller-supplied [`SafetyPolicy`].
pub fn generate_safe_probes_with_policy(
    spec: &HwSpec,
    policy: &SafetyPolicy,
) -> Result<Vec<ProbePlan>, SafetyViolation> {
    if !policy.allow_active_probe {
        return Err(SafetyViolation::ProbingDisabled);
    }
    let guard = SafetyGuard::new(policy.clone());
    let mut plans = Vec::new();
    let mut seq_counter = 100u64;

    for cmd in &spec.commands {
        let base_values = baseline_defaults(cmd);
        let probe_variants = build_interpolated_variants(cmd, &base_values);

        for (desc, values) in probe_variants {
            let Ok(tx_bytes) = encode_command(spec, &cmd.id, &values, Some(seq_counter)) else {
                continue;
            };
            seq_counter = seq_counter.wrapping_add(1);

            guard.validate_probe(cmd, &values, &tx_bytes)?;
            plans.push(ProbePlan {
                command_id: cmd.id.clone(),
                description: desc,
                endpoint: cmd.endpoint.clone(),
                values,
                tx_bytes,
                expected_ack_prefix_hex: cmd.expected_ack_prefix_hex.clone(),
            });
        }
    }

    Ok(plans)
}

fn baseline_defaults(cmd: &CommandSpec) -> BTreeMap<String, FieldValue> {
    let mut map = BTreeMap::new();
    for field in &cmd.fields {
        if let Some(def) = &field.default_value {
            map.insert(field.name.clone(), def.clone());
            continue;
        }
        let fallback = match &field.kind {
            FieldKind::UInt { .. } => {
                if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max) {
                    FieldValue::Float(((lo + hi) * 0.5).round())
                } else if let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max) {
                    FieldValue::UInt(lo.midpoint(hi).max(0) as u64)
                } else {
                    FieldValue::UInt(0)
                }
            }
            FieldKind::Int { .. } => {
                let mid = match (field.raw_min, field.raw_max) {
                    (Some(lo), Some(hi)) => lo.midpoint(hi),
                    _ => 0,
                };
                FieldValue::Int(mid)
            }
            FieldKind::Bool { .. } | FieldKind::BitFlag { .. } => FieldValue::Bool(false),
            FieldKind::Enum { variants } => {
                if let Some(first) = variants.keys().next() {
                    FieldValue::Enum(first.clone())
                } else {
                    continue;
                }
            }
            FieldKind::ColorRgb => FieldValue::Rgb {
                r: 64,
                g: 128,
                b: 192,
            },
            FieldKind::Float32 { .. } => {
                if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max) {
                    FieldValue::Float((lo + hi) * 0.5)
                } else {
                    FieldValue::Float(0.0)
                }
            }
            FieldKind::AsciiString { .. } => FieldValue::Text("TEST".to_string()),
            FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. } => continue,
        };
        map.insert(field.name.clone(), fallback);
    }
    map
}

fn build_interpolated_variants(
    cmd: &CommandSpec,
    base: &BTreeMap<String, FieldValue>,
) -> Vec<(String, BTreeMap<String, FieldValue>)> {
    let mut variants = Vec::new();

    for field in &cmd.fields {
        match &field.kind {
            FieldKind::UInt { .. } | FieldKind::Int { .. } => {
                if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max) {
                    for frac in [0.33, 0.66] {
                        let v = (lo + (hi - lo) * frac).round();
                        let mut m = base.clone();
                        m.insert(field.name.clone(), FieldValue::Float(v));
                        variants.push((format!("{} -> {} = {v}", cmd.id, field.name), m));
                    }
                } else if let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max) {
                    let mid = lo.midpoint(hi);
                    let mut m = base.clone();
                    let val = if matches!(field.kind, FieldKind::UInt { .. }) {
                        FieldValue::UInt(mid.max(0) as u64)
                    } else {
                        FieldValue::Int(mid)
                    };
                    m.insert(field.name.clone(), val);
                    variants.push((format!("{} -> {} = {mid}", cmd.id, field.name), m));
                }
            }
            FieldKind::ColorRgb => {
                let mut m = base.clone();
                m.insert(
                    field.name.clone(),
                    FieldValue::Rgb {
                        r: 32,
                        g: 160,
                        b: 224,
                    },
                );
                variants.push((format!("{} -> {} = #20A0E0", cmd.id, field.name), m));
            }
            FieldKind::Bool { .. } | FieldKind::BitFlag { .. } => {
                for state in [true, false] {
                    let mut m = base.clone();
                    m.insert(field.name.clone(), FieldValue::Bool(state));
                    variants.push((format!("{} -> {} = {state}", cmd.id, field.name), m));
                }
            }
            FieldKind::Enum { variants: map } => {
                for key in map.keys().take(3) {
                    let mut m = base.clone();
                    m.insert(field.name.clone(), FieldValue::Enum(key.clone()));
                    variants.push((format!("{} -> {} = {key}", cmd.id, field.name), m));
                }
            }
            FieldKind::Float32 { .. } => {
                if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max) {
                    for frac in [0.33, 0.66] {
                        let v = ((lo + (hi - lo) * frac) * 100.0).round() / 100.0;
                        let mut m = base.clone();
                        m.insert(field.name.clone(), FieldValue::Float(v));
                        variants.push((format!("{} -> {} = {v:.2}", cmd.id, field.name), m));
                    }
                }
            }
            FieldKind::AsciiString { .. } => {
                if let Some(def) = base.get(&field.name).cloned() {
                    let mut m = base.clone();
                    m.insert(field.name.clone(), def);
                    variants.push((
                        format!("{} -> {} (observed safe text)", cmd.id, field.name),
                        m,
                    ));
                }
            }
            FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. } => {}
        }
    }

    variants
}
