use std::time::Duration;

use liberatehw_spec::HwSpec;
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_transport::{TransportAdapter, TransportError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::guard::{SafetyGuard, SafetyPolicy, SafetyViolation};
use crate::planner::generate_safe_probes_with_policy;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("safety violation blocked active verification: {0}")]
    Safety(#[from] SafetyViolation),
    #[error("transport failure during verification: {0}")]
    Transport(#[from] TransportError),
    #[error("invalid handshake hex in step '{step}': {hex}")]
    InvalidHandshakeHex { step: String, hex: String },
}

/// Outcome of executing a single safety-approved probe against hardware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub command_id: String,
    pub description: String,
    pub tx_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_hex: Option<String>,
    pub ack_matched: bool,
}

/// Complete active verification result for an inferred [`HwSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub device_id: String,
    pub handshake_steps_passed: usize,
    pub handshake_steps_total: usize,
    pub probes: Vec<ProbeOutcome>,
    pub passed_count: usize,
    pub total_count: usize,
    pub verified: bool,
}

/// Executes handshake and strictly safety-checked interpolation probes against a transport.
pub struct ActiveVerifier {
    policy: SafetyPolicy,
    skip_delays: bool,
}

impl ActiveVerifier {
    #[must_use]
    pub fn new(policy: SafetyPolicy) -> Self {
        Self {
            policy,
            skip_delays: false,
        }
    }

    /// Disables inter-probe sleep intervals (intended for deterministic virtual device testing).
    #[must_use]
    pub fn without_delays(mut self) -> Self {
        self.skip_delays = true;
        self
    }

    /// Runs handshake + safety-validated probes and collects a [`VerificationReport`].
    pub async fn verify<T: TransportAdapter + ?Sized>(
        &self,
        adapter: &mut T,
        spec: &HwSpec,
    ) -> Result<VerificationReport, VerifyError> {
        if !self.policy.allow_active_probe || !spec.safety.allow_active_probe {
            return Err(VerifyError::Safety(SafetyViolation::ProbingDisabled));
        }

        let guard = SafetyGuard::new(self.policy.clone());
        let plans = generate_safe_probes_with_policy(spec, &self.policy)?;

        // Pre-validate EVERY handshake frame through SafetyGuard before sending a single byte!
        let mut decoded_handshake = Vec::with_capacity(spec.handshake.len());
        for step in &spec.handshake {
            let tx =
                decode_clean_hex(&step.tx_hex).ok_or_else(|| VerifyError::InvalidHandshakeHex {
                    step: step.name.clone(),
                    hex: step.tx_hex.clone(),
                })?;
            guard.validate_handshake_step(step, &tx)?;
            decoded_handshake.push((step, tx));
        }

        // Step 1: Run safety-verified handshake steps first.
        let mut hs_passed = 0usize;
        for (step, tx) in decoded_handshake {
            let rx = adapter.send(&step.endpoint, &tx).await?;
            let ok = match (&step.expected_rx_prefix_hex, &rx) {
                (Some(expected_hex), Some(rx_bytes)) => decode_clean_hex(expected_hex)
                    .is_some_and(|prefix| rx_bytes.starts_with(&prefix)),
                (None, _) => true,
                (Some(_), None) => false,
            };
            if ok {
                hs_passed += 1;
            }
            if !self.skip_delays && step.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(step.delay_ms)).await;
            }
        }

        // Step 2: Re-validate every probe right before transport emission and record replies.
        let mut outcomes = Vec::with_capacity(plans.len());
        let mut passed = 0usize;

        for plan in plans {
            if let Some(cmd) = spec.command(&plan.command_id) {
                guard.validate_probe(cmd, &plan.values, &plan.tx_bytes)?;
            }

            let rx = adapter.send(&plan.endpoint, &plan.tx_bytes).await?;
            let ack_matched = match (&plan.expected_ack_prefix_hex, &rx) {
                (Some(expected_hex), Some(rx_bytes)) => decode_clean_hex(expected_hex)
                    .is_some_and(|prefix| rx_bytes.starts_with(&prefix)),
                (None, Some(rx_bytes)) => !rx_bytes.is_empty(),
                (None, None) => true,
                (Some(_), None) => false,
            };

            if ack_matched {
                passed += 1;
            }

            outcomes.push(ProbeOutcome {
                command_id: plan.command_id,
                description: plan.description,
                tx_hex: hex::encode_upper(&plan.tx_bytes),
                rx_hex: rx.map(hex::encode_upper),
                ack_matched,
            });

            if !self.skip_delays && self.policy.min_probe_interval_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.policy.min_probe_interval_ms)).await;
            }
        }

        let total = outcomes.len();
        let hs_total = spec.handshake.len();
        let non_vacuous = spec.commands.is_empty() || total > 0;
        let verified = non_vacuous && hs_passed == hs_total && passed == total;

        Ok(VerificationReport {
            device_id: spec.device.id.clone(),
            handshake_steps_passed: hs_passed,
            handshake_steps_total: hs_total,
            probes: outcomes,
            passed_count: passed,
            total_count: total,
            verified,
        })
    }
}
