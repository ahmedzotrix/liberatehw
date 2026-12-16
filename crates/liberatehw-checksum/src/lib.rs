//! Deterministic checksum and CRC calculation and automatic solver for
//! hardware protocol reverse engineering.

pub mod algorithms;
pub mod crc_catalog;
pub mod discover;
pub mod solver;

pub use algorithms::{
    ChecksumAlgorithm, ChecksumError, Crc8Params, Crc16Params, Crc32Params, Endianness, compute,
    verify,
};
pub use crc_catalog::{all_standard_algorithms, crc8_catalog, crc16_catalog, crc32_catalog};
pub use discover::discover_custom_crc;
pub use solver::{
    ChecksumCandidate, ChecksumPlacement, Confidence, SolverOptions, solve_checksum,
    solve_checksum_with_options,
};
