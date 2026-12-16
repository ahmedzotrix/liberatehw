//! Canonical `.hwspec` v1 hardware protocol specification, strict validator,
//! and deterministic binary frame encoder/decoder (`FrameCodec`).

pub mod codec;
pub mod schema;
pub mod validate;

pub use codec::{
    CodecError, DecodedTelemetry, decode_command, decode_telemetry, encode_command,
    encode_telemetry,
};
pub use schema::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FieldValue, FrameChecksumSpec, HWSPEC_VERSION, HandshakeStep, HwSpec, SafetyBounds, SpecError,
    TelemetrySpec, TransportKind,
};
pub use validate::ValidationError;
