use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{CommandSpec, FieldSpec, HwSpec, TelemetrySpec};

/// Structural diff between two `.hwspec` revisions (e.g. Firmware v1 vs v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecDiff {
    pub old_device_id: String,
    pub new_device_id: String,
    pub transport_changed: Option<(String, String)>,
    pub handshake_changed: bool,
    pub added_commands: Vec<String>,
    pub removed_commands: Vec<String>,
    pub modified_commands: Vec<CommandDiff>,
    pub added_telemetry: Vec<String>,
    pub removed_telemetry: Vec<String>,
    pub modified_telemetry: Vec<TelemetryDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandDiff {
    pub command_id: String,
    pub frame_len_changed: Option<(usize, usize)>,
    pub endpoint_changed: Option<(String, String)>,
    pub checksum_changed: Option<(String, String)>,
    pub added_fields: Vec<String>,
    pub removed_fields: Vec<String>,
    pub modified_fields: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryDiff {
    pub telemetry_id: String,
    pub min_len_changed: Option<(usize, usize)>,
    pub checksum_changed: Option<(String, String)>,
    pub added_fields: Vec<String>,
    pub removed_fields: Vec<String>,
    pub modified_fields: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field_name: String,
    pub detail: String,
}

impl SpecDiff {
    /// Returns true if the two specifications are structurally equivalent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transport_changed.is_none()
            && !self.handshake_changed
            && self.added_commands.is_empty()
            && self.removed_commands.is_empty()
            && self.modified_commands.is_empty()
            && self.added_telemetry.is_empty()
            && self.removed_telemetry.is_empty()
            && self.modified_telemetry.is_empty()
    }

    /// Formats a human-readable CLI summary of protocol differences.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if self.is_empty() {
            return format!(
                "No protocol differences between '{}' and '{}'.",
                self.old_device_id, self.new_device_id
            );
        }
        let mut lines = vec![format!(
            "Protocol Diff: {} -> {}",
            self.old_device_id, self.new_device_id
        )];
        if let Some((a, b)) = &self.transport_changed {
            lines.push(format!("  ~ transport: {a} -> {b}"));
        }
        if self.handshake_changed {
            lines.push("  ~ handshake sequence changed".to_string());
        }
        for c in &self.added_commands {
            lines.push(format!("  + command: {c}"));
        }
        for c in &self.removed_commands {
            lines.push(format!("  - command: {c}"));
        }
        for mc in &self.modified_commands {
            lines.push(format!("  ~ command '{}':", mc.command_id));
            if let Some((a, b)) = mc.frame_len_changed {
                lines.push(format!("      frame_len: {a} -> {b}"));
            }
            if let Some((a, b)) = &mc.endpoint_changed {
                lines.push(format!("      endpoint: {a} -> {b}"));
            }
            if let Some((a, b)) = &mc.checksum_changed {
                lines.push(format!("      checksum: {a} -> {b}"));
            }
            for f in &mc.added_fields {
                lines.push(format!("      + field: {f}"));
            }
            for f in &mc.removed_fields {
                lines.push(format!("      - field: {f}"));
            }
            for mf in &mc.modified_fields {
                lines.push(format!("      ~ field '{}': {}", mf.field_name, mf.detail));
            }
        }
        for t in &self.added_telemetry {
            lines.push(format!("  + telemetry: {t}"));
        }
        for t in &self.removed_telemetry {
            lines.push(format!("  - telemetry: {t}"));
        }
        for mt in &self.modified_telemetry {
            lines.push(format!("  ~ telemetry '{}':", mt.telemetry_id));
            if let Some((a, b)) = mt.min_len_changed {
                lines.push(format!("      min_len: {a} -> {b}"));
            }
            if let Some((a, b)) = &mt.checksum_changed {
                lines.push(format!("      checksum: {a} -> {b}"));
            }
            for f in &mt.added_fields {
                lines.push(format!("      + field: {f}"));
            }
            for f in &mt.removed_fields {
                lines.push(format!("      - field: {f}"));
            }
            for mf in &mt.modified_fields {
                lines.push(format!("      ~ field '{}': {}", mf.field_name, mf.detail));
            }
        }
        lines.join("\n")
    }
}

/// Computes a structured protocol difference report between `old` and `new`.
#[must_use]
pub fn diff_specs(old: &HwSpec, new: &HwSpec) -> SpecDiff {
    let transport_changed = if old.device.transport != new.device.transport {
        Some((
            format!("{:?}", old.device.transport),
            format!("{:?}", new.device.transport),
        ))
    } else {
        None
    };

    let handshake_changed = old.handshake != new.handshake;

    let old_cmds: BTreeMap<&str, &CommandSpec> =
        old.commands.iter().map(|c| (c.id.as_str(), c)).collect();
    let new_cmds: BTreeMap<&str, &CommandSpec> =
        new.commands.iter().map(|c| (c.id.as_str(), c)).collect();

    let mut added_commands = Vec::new();
    let mut removed_commands = Vec::new();
    let mut modified_commands = Vec::new();

    for (id, nc) in &new_cmds {
        if let Some(oc) = old_cmds.get(id) {
            if let Some(cd) = diff_command(oc, nc) {
                modified_commands.push(cd);
            }
        } else {
            added_commands.push((*id).to_string());
        }
    }
    for id in old_cmds.keys() {
        if !new_cmds.contains_key(id) {
            removed_commands.push((*id).to_string());
        }
    }

    let old_tels: BTreeMap<&str, &TelemetrySpec> =
        old.telemetry.iter().map(|t| (t.id.as_str(), t)).collect();
    let new_tels: BTreeMap<&str, &TelemetrySpec> =
        new.telemetry.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut added_telemetry = Vec::new();
    let mut removed_telemetry = Vec::new();
    let mut modified_telemetry = Vec::new();

    for (id, nt) in &new_tels {
        if let Some(ot) = old_tels.get(id) {
            if let Some(td) = diff_telemetry(ot, nt) {
                modified_telemetry.push(td);
            }
        } else {
            added_telemetry.push((*id).to_string());
        }
    }
    for id in old_tels.keys() {
        if !new_tels.contains_key(id) {
            removed_telemetry.push((*id).to_string());
        }
    }

    SpecDiff {
        old_device_id: old.device.id.clone(),
        new_device_id: new.device.id.clone(),
        transport_changed,
        handshake_changed,
        added_commands,
        removed_commands,
        modified_commands,
        added_telemetry,
        removed_telemetry,
        modified_telemetry,
    }
}

fn diff_command(old: &CommandSpec, new: &CommandSpec) -> Option<CommandDiff> {
    let frame_len_changed =
        (old.frame_len != new.frame_len).then_some((old.frame_len, new.frame_len));
    let endpoint_changed =
        (old.endpoint != new.endpoint).then(|| (old.endpoint.clone(), new.endpoint.clone()));
    let old_chk = old
        .checksum
        .as_ref()
        .map_or_else(|| "none".to_string(), |c| c.algorithm.display_name());
    let new_chk = new
        .checksum
        .as_ref()
        .map_or_else(|| "none".to_string(), |c| c.algorithm.display_name());
    let checksum_changed = (old.checksum != new.checksum).then_some((old_chk, new_chk));

    let (added_fields, removed_fields, modified_fields) = diff_fields(&old.fields, &new.fields);

    if frame_len_changed.is_none()
        && endpoint_changed.is_none()
        && checksum_changed.is_none()
        && added_fields.is_empty()
        && removed_fields.is_empty()
        && modified_fields.is_empty()
    {
        None
    } else {
        Some(CommandDiff {
            command_id: new.id.clone(),
            frame_len_changed,
            endpoint_changed,
            checksum_changed,
            added_fields,
            removed_fields,
            modified_fields,
        })
    }
}

fn diff_telemetry(old: &TelemetrySpec, new: &TelemetrySpec) -> Option<TelemetryDiff> {
    let min_len_changed = (old.min_len != new.min_len).then_some((old.min_len, new.min_len));
    let old_chk = old
        .checksum
        .as_ref()
        .map_or_else(|| "none".to_string(), |c| c.algorithm.display_name());
    let new_chk = new
        .checksum
        .as_ref()
        .map_or_else(|| "none".to_string(), |c| c.algorithm.display_name());
    let checksum_changed = (old.checksum != new.checksum).then_some((old_chk, new_chk));

    let (added_fields, removed_fields, modified_fields) = diff_fields(&old.fields, &new.fields);

    if min_len_changed.is_none()
        && checksum_changed.is_none()
        && added_fields.is_empty()
        && removed_fields.is_empty()
        && modified_fields.is_empty()
    {
        None
    } else {
        Some(TelemetryDiff {
            telemetry_id: new.id.clone(),
            min_len_changed,
            checksum_changed,
            added_fields,
            removed_fields,
            modified_fields,
        })
    }
}

fn diff_fields(
    old: &[FieldSpec],
    new: &[FieldSpec],
) -> (Vec<String>, Vec<String>, Vec<FieldChange>) {
    let old_map: BTreeMap<&str, &FieldSpec> = old.iter().map(|f| (f.name.as_str(), f)).collect();
    let new_map: BTreeMap<&str, &FieldSpec> = new.iter().map(|f| (f.name.as_str(), f)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (name, nf) in &new_map {
        if let Some(of) = old_map.get(name) {
            let mut parts = Vec::new();
            if of.offset != nf.offset {
                parts.push(format!("offset {} -> {}", of.offset, nf.offset));
            }
            if of.kind != nf.kind {
                parts.push(format!("kind {:?} -> {:?}", of.kind, nf.kind));
            }
            if of.raw_min != nf.raw_min || of.raw_max != nf.raw_max {
                parts.push(format!(
                    "raw_range {:?}..={:?} -> {:?}..={:?}",
                    of.raw_min, of.raw_max, nf.raw_min, nf.raw_max
                ));
            }
            if of.scale != nf.scale || of.value_offset != nf.value_offset {
                parts.push(format!(
                    "scale/offset ({:?},{:?}) -> ({:?},{:?})",
                    of.scale, of.value_offset, nf.scale, nf.value_offset
                ));
            }
            if !parts.is_empty() {
                modified.push(FieldChange {
                    field_name: (*name).to_string(),
                    detail: parts.join(", "),
                });
            }
        } else {
            added.push((*name).to_string());
        }
    }

    for name in old_map.keys() {
        if !new_map.contains_key(name) {
            removed.push((*name).to_string());
        }
    }

    (added, removed, modified)
}
