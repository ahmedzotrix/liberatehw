use std::fmt::Write as _;

use liberatehw_spec::{FieldKind, HwSpec, TransportKind};

use crate::GeneratedFile;
use crate::sanitize::{ScopeAllocator, escape_double_quoted, sanitize_comment, to_snake_ident};

/// Escapes an ESPHome double-quoted YAML value and neutralizes `${...}` substitution exfiltration.
fn escape_esphome_yaml(raw: &str) -> String {
    escape_double_quoted(raw).replace('$', "_")
}

/// Generates an ESPHome YAML package pairing cleanly with the generated C/C++ embedded header.
#[must_use]
pub fn generate_esphome(spec: &HwSpec) -> Vec<GeneratedFile> {
    let mod_name = to_snake_ident(&spec.device.id);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "# Auto-generated ESPHome package by LiberateHW (.hwspec v{})",
        sanitize_comment(&spec.schema_version)
    );
    let _ = writeln!(
        out,
        "# Device: {} ({})",
        sanitize_comment(&spec.device.name),
        sanitize_comment(&spec.device.vendor)
    );
    let _ = writeln!(
        out,
        "# Place c_cpp/{mod_name}_driver.h in your ESPHome config folder and include it below.\n"
    );
    let _ = writeln!(out, "esphome:");
    let _ = writeln!(out, "  name: \"{}\"", escape_esphome_yaml(&mod_name));
    let _ = writeln!(
        out,
        "  friendly_name: \"{}\"",
        escape_esphome_yaml(&spec.device.name)
    );
    let _ = writeln!(out, "  includes:");
    let _ = writeln!(out, "    - \"{mod_name}_driver.h\"\n");

    match spec.device.transport {
        TransportKind::SerialUart => {
            let baud = spec.device.fingerprint.baud_rate.unwrap_or(115200);
            let _ = writeln!(out, "uart:");
            let _ = writeln!(out, "  id: lhw_bus");
            let _ = writeln!(out, "  tx_pin: GPIO17");
            let _ = writeln!(out, "  rx_pin: GPIO16");
            let _ = writeln!(out, "  baud_rate: {baud}\n");
        }
        TransportKind::BleGatt => {
            let _ = writeln!(out, "esp32_ble_tracker:");
            let _ = writeln!(out, "ble_client:");
            let _ = writeln!(out, "  - mac_address: \"AA:BB:CC:DD:EE:FF\"");
            let _ = writeln!(out, "    id: lhw_ble_client\n");
        }
        _ => {
            let _ = writeln!(
                out,
                "# Configure your ESPHome transport bus (UART / BLE / UDP)"
            );
            let _ = writeln!(out, "logger:\n");
        }
    }

    let mut switches = Vec::new();
    let mut numbers = Vec::new();
    let mut selects = Vec::new();

    let mut id_scope = ScopeAllocator::new();
    for cmd in &spec.commands {
        let cslug = to_snake_ident(&cmd.id);
        for field in &cmd.fields {
            if matches!(
                field.kind,
                FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. }
            ) {
                continue;
            }
            let fslug = to_snake_ident(&field.name);
            let id = id_scope.alloc_snake(&format!("{cslug}_{fslug}"));
            match &field.kind {
                FieldKind::Bool { .. } | FieldKind::BitFlag { .. } => {
                    switches.push((id, field.label.clone(), cmd.frame_len, cslug.clone()));
                }
                FieldKind::UInt { .. } | FieldKind::Int { .. } | FieldKind::Float32 { .. } => {
                    let min = field
                        .ui_min
                        .or_else(|| field.raw_min.map(|v| v as f64))
                        .unwrap_or(0.0);
                    let max = field
                        .ui_max
                        .or_else(|| field.raw_max.map(|v| v as f64))
                        .unwrap_or(255.0);
                    numbers.push((id, field.label.clone(), min, max, field.unit.clone()));
                }
                FieldKind::Enum { variants } => {
                    let opts: Vec<String> = variants.keys().cloned().collect();
                    selects.push((id, field.label.clone(), opts));
                }
                _ => {}
            }
        }
    }

    if !switches.is_empty() {
        let _ = writeln!(out, "switch:");
        for (id, label, frame_len, cslug) in switches {
            let _ = writeln!(out, "  - platform: template");
            let _ = writeln!(out, "    id: \"{id}\"");
            let _ = writeln!(out, "    name: \"{}\"", escape_esphome_yaml(&label));
            let _ = writeln!(out, "    optimistic: true");
            let _ = writeln!(out, "    turn_on_action:");
            let _ = writeln!(
                out,
                "      - logger.log: \"Invoke lhw_{mod_name}_encode_{cslug} ({frame_len} B) ON\""
            );
            let _ = writeln!(out, "    turn_off_action:");
            let _ = writeln!(
                out,
                "      - logger.log: \"Invoke lhw_{mod_name}_encode_{cslug} ({frame_len} B) OFF\""
            );
        }
        let _ = writeln!(out);
    }

    if !numbers.is_empty() {
        let _ = writeln!(out, "number:");
        for (id, label, min, max, unit) in numbers {
            let _ = writeln!(out, "  - platform: template");
            let _ = writeln!(out, "    id: \"{id}\"");
            let _ = writeln!(out, "    name: \"{}\"", escape_esphome_yaml(&label));
            let _ = writeln!(out, "    min_value: {min}");
            let _ = writeln!(out, "    max_value: {max}");
            let _ = writeln!(out, "    step: 1");
            if let Some(u) = unit {
                let _ = writeln!(
                    out,
                    "    unit_of_measurement: \"{}\"",
                    escape_esphome_yaml(&u)
                );
            }
            let _ = writeln!(out, "    optimistic: true");
        }
        let _ = writeln!(out);
    }

    if !selects.is_empty() {
        let _ = writeln!(out, "select:");
        for (id, label, opts) in selects {
            let _ = writeln!(out, "  - platform: template");
            let _ = writeln!(out, "    id: \"{id}\"");
            let _ = writeln!(out, "    name: \"{}\"", escape_esphome_yaml(&label));
            let _ = writeln!(out, "    optimistic: true");
            let _ = writeln!(out, "    options:");
            for opt in opts {
                let _ = writeln!(out, "      - \"{}\"", escape_esphome_yaml(&opt));
            }
        }
    }

    vec![GeneratedFile {
        path: format!("esphome/{mod_name}.yaml"),
        language: "yaml".to_string(),
        content: out,
    }]
}
