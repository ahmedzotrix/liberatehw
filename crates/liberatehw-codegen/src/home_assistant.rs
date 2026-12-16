use liberatehw_spec::{FieldKind, HwSpec};
use serde_json::{Value, json};

use crate::sanitize::{escape_string_literal, sanitize_comment, to_snake_ident};
use crate::{CodegenError, GeneratedFile};

/// Generates 100% offline Home Assistant MQTT Auto-Discovery JSON payloads + local bridge script.
pub fn generate_home_assistant(spec: &HwSpec) -> Result<Vec<GeneratedFile>, CodegenError> {
    let dev_slug = to_snake_ident(&spec.device.id);
    let base_topic = format!("liberatehw/{dev_slug}");

    let device_block = json!({
        "identifiers": [format!("liberatehw_{dev_slug}")],
        "name": spec.device.name,
        "manufacturer": spec.device.vendor,
        "model": spec.device.model,
        "sw_version": format!("LiberateHW {}", spec.schema_version)
    });

    let mut discovery_entries: Vec<Value> = Vec::new();

    for cmd in &spec.commands {
        let cmd_slug = to_snake_ident(&cmd.id);
        for field in &cmd.fields {
            if matches!(
                field.kind,
                FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. }
            ) {
                continue;
            }
            let fslug = to_snake_ident(&field.name);
            let unique_id = format!("lhw_{dev_slug}_{cmd_slug}_{fslug}");
            let topic_prefix = format!("{base_topic}/{cmd_slug}/{fslug}");

            let (component, mut payload) = match &field.kind {
                FieldKind::Bool { .. } | FieldKind::BitFlag { .. } => (
                    "switch",
                    json!({
                        "name": field.label,
                        "unique_id": unique_id,
                        "command_topic": format!("{topic_prefix}/set"),
                        "state_topic": format!("{topic_prefix}/state"),
                        "payload_on": "ON",
                        "payload_off": "OFF",
                        "device": device_block,
                    }),
                ),
                FieldKind::UInt { .. } | FieldKind::Int { .. } | FieldKind::Float32 { .. } => {
                    let min = field
                        .ui_min
                        .or_else(|| field.raw_min.map(|v| v as f64))
                        .unwrap_or(0.0);
                    let max = field
                        .ui_max
                        .or_else(|| field.raw_max.map(|v| v as f64))
                        .unwrap_or(255.0);
                    let mut p = json!({
                        "name": field.label,
                        "unique_id": unique_id,
                        "command_topic": format!("{topic_prefix}/set"),
                        "state_topic": format!("{topic_prefix}/state"),
                        "min": min,
                        "max": max,
                        "device": device_block,
                    });
                    if let Some(unit) = &field.unit {
                        p["unit_of_measurement"] = json!(unit);
                    }
                    ("number", p)
                }
                FieldKind::AsciiString { len } => (
                    "text",
                    json!({
                        "name": field.label,
                        "unique_id": unique_id,
                        "command_topic": format!("{topic_prefix}/set"),
                        "state_topic": format!("{topic_prefix}/state"),
                        "max": len,
                        "device": device_block,
                    }),
                ),
                FieldKind::Enum { variants } => (
                    "select",
                    json!({
                        "name": field.label,
                        "unique_id": unique_id,
                        "command_topic": format!("{topic_prefix}/set"),
                        "state_topic": format!("{topic_prefix}/state"),
                        "options": variants.keys().collect::<Vec<_>>(),
                        "device": device_block,
                    }),
                ),
                FieldKind::ColorRgb => (
                    "light",
                    json!({
                        "name": field.label,
                        "unique_id": unique_id,
                        "schema": "json",
                        "supported_color_modes": ["rgb"],
                        "command_topic": format!("{topic_prefix}/set"),
                        "state_topic": format!("{topic_prefix}/state"),
                        "device": device_block,
                    }),
                ),
                FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. } => continue,
            };

            payload["availability_topic"] = json!(format!("{base_topic}/availability"));
            discovery_entries.push(json!({
                "discovery_topic": format!("homeassistant/{component}/{dev_slug}_{cmd_slug}_{fslug}/config"),
                "payload": payload
            }));
        }
    }

    for tel in &spec.telemetry {
        let tslug = to_snake_ident(&tel.id);
        for field in &tel.fields {
            let fslug = to_snake_ident(&field.name);
            let mut payload = json!({
                "name": field.label,
                "unique_id": format!("lhw_{dev_slug}_{tslug}_{fslug}"),
                "state_topic": format!("{base_topic}/telemetry/{tslug}"),
                "value_template": format!("{{{{ value_json.{fslug} }}}}"),
                "device": device_block,
            });
            if let Some(unit) = &field.unit {
                payload["unit_of_measurement"] = json!(unit);
            }
            let comp = if matches!(
                field.kind,
                FieldKind::Bool { .. } | FieldKind::BitFlag { .. }
            ) {
                "binary_sensor"
            } else {
                "sensor"
            };
            discovery_entries.push(json!({
                "discovery_topic": format!("homeassistant/{comp}/{dev_slug}_{tslug}_{fslug}/config"),
                "payload": payload
            }));
        }
    }

    let discovery_json = serde_json::to_string_pretty(&discovery_entries)?;
    let bridge_py = format!(
        r#"# Offline Home Assistant MQTT Discovery Bridge generated by LiberateHW
# Device: {name_comment}
import json
from pathlib import Path

DEVICE_ID = "{id_esc}"
DISCOVERY_FILE = Path(__file__).with_name("mqtt_discovery.json")

def load_discovery_payloads():
    return json.loads(DISCOVERY_FILE.read_text(encoding="utf-8"))

if __name__ == "__main__":
    entries = load_discovery_payloads()
    print("Loaded", len(entries), "Home Assistant MQTT entities for", DEVICE_ID)
    for entry in entries:
        print("  TOPIC:", entry["discovery_topic"])
"#,
        name_comment = sanitize_comment(&spec.device.name),
        id_esc = escape_string_literal(&spec.device.id)
    );

    Ok(vec![
        GeneratedFile {
            path: format!("home_assistant/{dev_slug}/mqtt_discovery.json"),
            language: "json".to_string(),
            content: discovery_json,
        },
        GeneratedFile {
            path: format!("home_assistant/{dev_slug}/bridge.py"),
            language: "python".to_string(),
            content: bridge_py,
        },
    ])
}
