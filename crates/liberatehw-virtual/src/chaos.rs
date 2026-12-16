use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

/// Deterministic seeded fault-injection profile for Virtual Hardware Twins.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChaosProfile {
    /// Deterministic PRNG seed for 100% reproducible CI chaos runs.
    #[serde(default = "default_seed")]
    pub seed: u64,
    /// Artificial response delay in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
    /// Probability `[0.0..=1.0]` of silently dropping a packet.
    #[serde(default)]
    pub drop_rate: f64,
    /// Probability `[0.0..=1.0]` of corrupting the trailing checksum byte of a reply.
    #[serde(default)]
    pub corrupt_checksum_rate: f64,
}

fn default_seed() -> u64 {
    0x4C48_5730_0000_0001
}

impl Default for ChaosProfile {
    fn default() -> Self {
        Self {
            seed: default_seed(),
            latency_ms: 0,
            drop_rate: 0.0,
            corrupt_checksum_rate: 0.0,
        }
    }
}

/// Stateful seeded chaos evaluator.
pub struct ChaosEngine {
    profile: ChaosProfile,
    rng: StdRng,
}

impl ChaosEngine {
    #[must_use]
    pub fn new(profile: ChaosProfile) -> Self {
        let rng = StdRng::seed_from_u64(profile.seed);
        Self { profile, rng }
    }

    #[must_use]
    pub fn profile(&self) -> &ChaosProfile {
        &self.profile
    }

    pub fn should_drop(&mut self) -> bool {
        self.profile.drop_rate > 0.0 && self.rng.gen_range(0.0..1.0) < self.profile.drop_rate
    }

    pub fn maybe_corrupt_reply(&mut self, reply: &mut [u8]) -> bool {
        if self.profile.corrupt_checksum_rate > 0.0
            && !reply.is_empty()
            && self.rng.gen_range(0.0..1.0) < self.profile.corrupt_checksum_rate
        {
            if let Some(last) = reply.last_mut() {
                *last ^= 0xFF;
            }
            return true;
        }
        false
    }
}
