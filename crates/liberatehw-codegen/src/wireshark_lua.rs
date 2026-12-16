use std::fmt::Write as _;

use liberatehw_checksum::Endianness;
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{FieldKind, HwSpec};

use crate::GeneratedFile;
use crate::sanitize::{ScopeAllocator, escape_string_literal, sanitize_comment, to_snake_ident};

/// Generates a Wireshark Lua `Proto` dissector documenting every inferred byte field
/// and discriminating same-length commands by their constant header/opcode bytes.
#[must_use]
pub fn generate_wireshark_lua(spec: &HwSpec) -> Vec<GeneratedFile> {
    let mut out = String::new();
    let proto_id = to_snake_ident(&spec.device.id);

    let _ = writeln!(
        out,
        "-- Auto-generated Wireshark Lua Dissector by LiberateHW"
    );
    let _ = writeln!(out, "-- Device: {}", sanitize_comment(&spec.device.name));
    let _ = writeln!(
        out,
        "local proto = Proto(\"{proto_id}\", \"{}\")\n",
        escape_string_literal(&spec.device.name)
    );

    let mut var_scope = ScopeAllocator::new();
    let mut field_vars = Vec::new();
    let mut cmd_field_vars: Vec<Vec<(String, usize, usize, bool)>> = Vec::new();
    let mut cmd_chk_vars: Vec<Option<String>> = Vec::new();

    for cmd in &spec.commands {
        let cslug = to_snake_ident(&cmd.id);
        let mut this_fields = Vec::new();
        for field in &cmd.fields {
            let fslug = to_snake_ident(&field.name);
            let var_name = var_scope.alloc_snake(&format!("f_{cslug}_{fslug}"));
            let proto_field = match &field.kind {
                FieldKind::UInt { bytes: 1, .. }
                | FieldKind::Bool { .. }
                | FieldKind::BitFlag { .. }
                | FieldKind::Enum { .. }
                | FieldKind::SequenceCounter { bytes: 1, .. }
                | FieldKind::LengthField { bytes: 1, .. } => "ProtoField.uint8",
                FieldKind::UInt { bytes: 2, .. }
                | FieldKind::SequenceCounter { bytes: 2, .. }
                | FieldKind::LengthField { bytes: 2, .. } => "ProtoField.uint16",
                FieldKind::UInt { .. }
                | FieldKind::SequenceCounter { .. }
                | FieldKind::LengthField { .. } => "ProtoField.uint32",
                FieldKind::Int { bytes: 1, .. } => "ProtoField.int8",
                FieldKind::Int { bytes: 2, .. } => "ProtoField.int16",
                FieldKind::Int { .. } => "ProtoField.int32",
                FieldKind::Float32 { .. } => "ProtoField.float",
                FieldKind::AsciiString { .. } => "ProtoField.string",
                FieldKind::ColorRgb => "ProtoField.bytes",
            };
            let base = if matches!(
                field.kind,
                FieldKind::ColorRgb | FieldKind::Float32 { .. } | FieldKind::AsciiString { .. }
            ) {
                ""
            } else {
                ", base.DEC"
            };
            let _ = writeln!(
                out,
                "local {var_name} = {proto_field}(\"{proto_id}.{var_name}\", \"{}\"{base})",
                escape_string_literal(&field.label)
            );
            let is_le = matches!(
                field.kind,
                FieldKind::UInt {
                    endian: Endianness::Little,
                    ..
                } | FieldKind::Int {
                    endian: Endianness::Little,
                    ..
                } | FieldKind::SequenceCounter {
                    endian: Endianness::Little,
                    ..
                } | FieldKind::Float32 {
                    endian: Endianness::Little,
                }
            );
            this_fields.push((var_name.clone(), field.offset, field.kind.byte_len(), is_le));
            field_vars.push(var_name);
        }
        cmd_field_vars.push(this_fields);

        if cmd.checksum.is_some() {
            let var_name = var_scope.alloc_snake(&format!("f_{cslug}_checksum"));
            let _ = writeln!(
                out,
                "local {var_name} = ProtoField.bytes(\"{proto_id}.{var_name}\", \"Checksum\")"
            );
            field_vars.push(var_name.clone());
            cmd_chk_vars.push(Some(var_name));
        } else {
            cmd_chk_vars.push(None);
        }
    }

    let _ = writeln!(out, "\nproto.fields = {{ {} }}\n", field_vars.join(", "));
    let _ = writeln!(out, "function proto.dissector(buffer, pinfo, tree)");
    let _ = writeln!(out, "    local length = buffer:len()");
    let _ = writeln!(out, "    if length == 0 then return end");
    let _ = writeln!(
        out,
        "    pinfo.cols.protocol = \"{}\"",
        escape_string_literal(&spec.device.id.to_ascii_uppercase())
    );
    let _ = writeln!(
        out,
        "    local subtree = tree:add(proto, buffer(), \"{}\")",
        escape_string_literal(&spec.device.name)
    );

    for (idx, cmd) in spec.commands.iter().enumerate() {
        let mut conds = vec![format!("length == {}", cmd.frame_len)];
        if let Some(template) = decode_clean_hex(&cmd.template_hex) {
            for (b_idx, &is_const) in cmd.constant_mask.iter().enumerate().take(4) {
                if is_const && let Some(&val) = template.get(b_idx) {
                    conds.push(format!("buffer({b_idx}, 1):uint() == 0x{val:02X}"));
                }
            }
        }
        let kw = if idx == 0 { "if" } else { "elseif" };
        let _ = writeln!(out, "    {kw} {} then", conds.join(" and "));
        for (var_name, offset, len, is_le) in &cmd_field_vars[idx] {
            let add_fn = if *is_le { "add_le" } else { "add" };
            let _ = writeln!(
                out,
                "        subtree:{add_fn}({var_name}, buffer({offset}, {len}))"
            );
        }
        if let (Some(chk), Some(chk_var)) = (&cmd.checksum, &cmd_chk_vars[idx]) {
            let suffix = chk.placement.field_len + chk.placement.trailer_bytes;
            let _ = writeln!(
                out,
                "        subtree:add({chk_var}, buffer(length - {suffix}, {}))",
                chk.placement.field_len
            );
        }
    }
    if !spec.commands.is_empty() {
        let _ = writeln!(out, "    end");
    }

    let _ = writeln!(out, "end\n");

    vec![GeneratedFile {
        path: format!("wireshark/{proto_id}.lua"),
        language: "lua".to_string(),
        content: out,
    }]
}
