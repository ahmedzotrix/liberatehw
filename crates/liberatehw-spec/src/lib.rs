//! Canonical `.hwspec` v1 hardware protocol specification, strict validator,
//! and deterministic binary frame encoder/decoder (`FrameCodec`).

pub mod codec;
pub mod diff;
pub mod schema;
pub mod validate;

pub use codec::{
    ChecksumDiagnostic, CodecError, DecodedTelemetry, FrameDecodeReport, decode_any_frame,
    decode_command, decode_telemetry, encode_command, encode_telemetry,
};
pub use diff::{CommandDiff, FieldChange, SpecDiff, TelemetryDiff, diff_specs};
pub use schema::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FieldValue, FrameChecksumSpec, HWSPEC_VERSION, HandshakeStep, HwSpec, SafetyBounds, SpecError,
    TelemetrySpec, TransportKind,
};
pub use validate::ValidationError;
