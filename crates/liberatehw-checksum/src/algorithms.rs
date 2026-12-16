use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Byte order for multi-byte integer fields and checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    #[default]
    Big,
    Little,
}

/// Parameterized 8-bit CRC definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Crc8Params {
    pub name: String,
    pub poly: u8,
    pub init: u8,
    pub ref_in: bool,
    pub ref_out: bool,
    pub xor_out: u8,
}

/// Parameterized 16-bit CRC definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Crc16Params {
    pub name: String,
    pub poly: u16,
    pub init: u16,
    pub ref_in: bool,
    pub ref_out: bool,
    pub xor_out: u16,
}

/// Parameterized 32-bit CRC definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Crc32Params {
    pub name: String,
    pub poly: u32,
    pub init: u32,
    pub ref_in: bool,
    pub ref_out: bool,
    pub xor_out: u32,
}

/// Supported hardware protocol checksum and CRC algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChecksumAlgorithm {
    Xor8,
    Sum8,
    Sum8TwosComp,
    Sum16,
    Fletcher16,
    Crc8(Crc8Params),
    Crc16(Crc16Params),
    Crc32(Crc32Params),
}

impl ChecksumAlgorithm {
    /// Width of the produced checksum in bytes.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Xor8 | Self::Sum8 | Self::Sum8TwosComp | Self::Crc8(_) => 1,
            Self::Sum16 | Self::Fletcher16 | Self::Crc16(_) => 2,
            Self::Crc32(_) => 4,
        }
    }

    /// Human-readable canonical identifier.
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Xor8 => "XOR-8".to_string(),
            Self::Sum8 => "SUM-8".to_string(),
            Self::Sum8TwosComp => "SUM-8/TWOS-COMP".to_string(),
            Self::Sum16 => "SUM-16".to_string(),
            Self::Fletcher16 => "FLETCHER-16".to_string(),
            Self::Crc8(p) => p.name.clone(),
            Self::Crc16(p) => p.name.clone(),
            Self::Crc32(p) => p.name.clone(),
        }
    }

    /// Simplicity rank used to break ties in favor of simpler canonical schemes.
    #[must_use]
    pub fn simplicity_rank(&self) -> u8 {
        match self {
            Self::Xor8 => 1,
            Self::Sum8 => 2,
            Self::Sum8TwosComp => 3,
            Self::Sum16 => 4,
            Self::Fletcher16 => 5,
            Self::Crc8(_) => 6,
            Self::Crc16(_) => 7,
            Self::Crc32(_) => 8,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChecksumError {
    #[error("checksum slice out of bounds: range {start}..{end} for packet len {len}")]
    RangeOutOfBounds {
        start: usize,
        end: usize,
        len: usize,
    },
    #[error("expected {expected} checksum bytes, found {actual}")]
    LengthMismatch { expected: usize, actual: usize },
}

#[must_use]
fn reflect_u8(mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        out = (out << 1) | (b & 1);
        b >>= 1;
    }
    out
}

#[must_use]
fn reflect_u16(mut v: u16) -> u16 {
    let mut out = 0u16;
    for _ in 0..16 {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    out
}

#[must_use]
fn reflect_u32(mut v: u32) -> u32 {
    let mut out = 0u32;
    for _ in 0..32 {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    out
}

#[must_use]
pub fn compute_crc8(params: &Crc8Params, data: &[u8]) -> u8 {
    let mut crc = params.init;
    for &byte in data {
        let b = if params.ref_in {
            reflect_u8(byte)
        } else {
            byte
        };
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ params.poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if params.ref_out {
        crc = reflect_u8(crc);
    }
    crc ^ params.xor_out
}

#[must_use]
pub fn compute_crc16(params: &Crc16Params, data: &[u8]) -> u16 {
    let mut crc = params.init;
    for &byte in data {
        let b = if params.ref_in {
            reflect_u8(byte)
        } else {
            byte
        };
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ params.poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if params.ref_out {
        crc = reflect_u16(crc);
    }
    crc ^ params.xor_out
}

#[must_use]
pub fn compute_crc32(params: &Crc32Params, data: &[u8]) -> u32 {
    let mut crc = params.init;
    for &byte in data {
        let b = if params.ref_in {
            reflect_u8(byte)
        } else {
            byte
        };
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ params.poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if params.ref_out {
        crc = reflect_u32(crc);
    }
    crc ^ params.xor_out
}

#[must_use]
pub fn compute_fletcher16(data: &[u8]) -> u16 {
    let mut sum1: u16 = 0;
    let mut sum2: u16 = 0;
    for &byte in data {
        sum1 = (sum1 + u16::from(byte)) % 255;
        sum2 = (sum2 + sum1) % 255;
    }
    (sum2 << 8) | sum1
}

/// Computes the serialized checksum bytes using the given algorithm and endianness.
#[must_use]
pub fn compute(algo: &ChecksumAlgorithm, data: &[u8], endian: Endianness) -> Vec<u8> {
    match algo {
        ChecksumAlgorithm::Xor8 => {
            let acc = data.iter().fold(0u8, |acc, &b| acc ^ b);
            vec![acc]
        }
        ChecksumAlgorithm::Sum8 => {
            let acc = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
            vec![acc]
        }
        ChecksumAlgorithm::Sum8TwosComp => {
            let acc = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
            vec![0u8.wrapping_sub(acc)]
        }
        ChecksumAlgorithm::Sum16 => {
            let acc = data
                .iter()
                .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
            match endian {
                Endianness::Big => acc.to_be_bytes().to_vec(),
                Endianness::Little => acc.to_le_bytes().to_vec(),
            }
        }
        ChecksumAlgorithm::Fletcher16 => {
            let acc = compute_fletcher16(data);
            match endian {
                Endianness::Big => acc.to_be_bytes().to_vec(),
                Endianness::Little => acc.to_le_bytes().to_vec(),
            }
        }
        ChecksumAlgorithm::Crc8(params) => vec![compute_crc8(params, data)],
        ChecksumAlgorithm::Crc16(params) => {
            let acc = compute_crc16(params, data);
            match endian {
                Endianness::Big => acc.to_be_bytes().to_vec(),
                Endianness::Little => acc.to_le_bytes().to_vec(),
            }
        }
        ChecksumAlgorithm::Crc32(params) => {
            let acc = compute_crc32(params, data);
            match endian {
                Endianness::Big => acc.to_be_bytes().to_vec(),
                Endianness::Little => acc.to_le_bytes().to_vec(),
            }
        }
    }
}

/// Verifies that `expected_checksum` matches `compute(algo, data, endian)`.
pub fn verify(
    algo: &ChecksumAlgorithm,
    data: &[u8],
    endian: Endianness,
    expected_checksum: &[u8],
) -> Result<bool, ChecksumError> {
    let expected_len = algo.byte_len();
    if expected_checksum.len() != expected_len {
        return Err(ChecksumError::LengthMismatch {
            expected: expected_len,
            actual: expected_checksum.len(),
        });
    }
    Ok(compute(algo, data, endian).as_slice() == expected_checksum)
}
