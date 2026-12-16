//! Zero-Brick hardware safety guardrails, safe interpolation probe planning,
//! and active live verification against real or virtual transports.

pub mod guard;
pub mod planner;
pub mod verifier;

pub use guard::{SafetyGuard, SafetyPolicy, SafetyViolation};
pub use planner::{ProbePlan, generate_safe_probes, generate_safe_probes_with_policy};
pub use verifier::{ActiveVerifier, ProbeOutcome, VerificationReport, VerifyError};
