//! Deterministic differential protocol inference engine.
//!
//! Converts an action-labeled [`liberatehw_capture::CaptureSession`] into a
//! validated [`liberatehw_spec::HwSpec`] alongside byte-level heatmaps,
//! confidence scores, and byte-for-byte re-encoding verification metrics.

pub mod cluster;
pub mod correlate;
pub mod counter;
pub mod handshake;
pub mod length_field;
pub mod pipeline;
pub mod telemetry;

pub use pipeline::{
    ByteHeatmapCell, ByteRole, CommandInferenceSummary, FieldHypothesis, InferError,
    InferenceReport, apply_packet_annotations, infer_protocol,
};
