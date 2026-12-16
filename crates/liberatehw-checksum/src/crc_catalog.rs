use crate::algorithms::{ChecksumAlgorithm, Crc8Params, Crc16Params, Crc32Params};

/// Standard CRC-8 parameter catalog (reveng/catalogue verified).
#[must_use]
pub fn crc8_catalog() -> Vec<Crc8Params> {
    vec![
        Crc8Params {
            name: "CRC-8/SMBUS".to_string(),
            poly: 0x07,
            init: 0x00,
            ref_in: false,
            ref_out: false,
            xor_out: 0x00,
        },
        Crc8Params {
            name: "CRC-8/MAXIM-DOW".to_string(),
            poly: 0x31,
            init: 0x00,
            ref_in: true,
            ref_out: true,
            xor_out: 0x00,
        },
        Crc8Params {
            name: "CRC-8/ROHC".to_string(),
            poly: 0x07,
            init: 0xFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0x00,
        },
        Crc8Params {
            name: "CRC-8/AUTOSAR".to_string(),
            poly: 0x2F,
            init: 0xFF,
            ref_in: false,
            ref_out: false,
            xor_out: 0xFF,
        },
        Crc8Params {
            name: "CRC-8/BLUETOOTH".to_string(),
            poly: 0xA7,
            init: 0x00,
            ref_in: true,
            ref_out: true,
            xor_out: 0x00,
        },
        Crc8Params {
            name: "CRC-8/ITU".to_string(),
            poly: 0x07,
            init: 0x00,
            ref_in: false,
            ref_out: false,
            xor_out: 0x55,
        },
    ]
}

/// Standard CRC-16 parameter catalog (reveng/catalogue verified).
#[must_use]
pub fn crc16_catalog() -> Vec<Crc16Params> {
    vec![
        Crc16Params {
            name: "CRC-16/MODBUS".to_string(),
            poly: 0x8005,
            init: 0xFFFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0x0000,
        },
        Crc16Params {
            name: "CRC-16/IBM-3740".to_string(), // CCITT-FALSE
            poly: 0x1021,
            init: 0xFFFF,
            ref_in: false,
            ref_out: false,
            xor_out: 0x0000,
        },
        Crc16Params {
            name: "CRC-16/XMODEM".to_string(),
            poly: 0x1021,
            init: 0x0000,
            ref_in: false,
            ref_out: false,
            xor_out: 0x0000,
        },
        Crc16Params {
            name: "CRC-16/KERMIT".to_string(),
            poly: 0x1021,
            init: 0x0000,
            ref_in: true,
            ref_out: true,
            xor_out: 0x0000,
        },
        Crc16Params {
            name: "CRC-16/USB".to_string(),
            poly: 0x8005,
            init: 0xFFFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0xFFFF,
        },
        Crc16Params {
            name: "CRC-16/ARC".to_string(),
            poly: 0x8005,
            init: 0x0000,
            ref_in: true,
            ref_out: true,
            xor_out: 0x0000,
        },
        Crc16Params {
            name: "CRC-16/IBM-SDLC".to_string(), // X-25
            poly: 0x1021,
            init: 0xFFFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0xFFFF,
        },
        Crc16Params {
            name: "CRC-16/AUG-CCITT".to_string(),
            poly: 0x1021,
            init: 0x1D0F,
            ref_in: false,
            ref_out: false,
            xor_out: 0x0000,
        },
    ]
}

/// Standard CRC-32 parameter catalog (reveng/catalogue verified).
#[must_use]
pub fn crc32_catalog() -> Vec<Crc32Params> {
    vec![
        Crc32Params {
            name: "CRC-32/ISO-HDLC".to_string(),
            poly: 0x04C1_1DB7,
            init: 0xFFFF_FFFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0xFFFF_FFFF,
        },
        Crc32Params {
            name: "CRC-32/ISCSI".to_string(), // CRC-32C Castagnoli
            poly: 0x1EDC_6F41,
            init: 0xFFFF_FFFF,
            ref_in: true,
            ref_out: true,
            xor_out: 0xFFFF_FFFF,
        },
        Crc32Params {
            name: "CRC-32/MPEG-2".to_string(),
            poly: 0x04C1_1DB7,
            init: 0xFFFF_FFFF,
            ref_in: false,
            ref_out: false,
            xor_out: 0x0000_0000,
        },
    ]
}

/// Returns all standard checksum and CRC algorithms ordered by simplicity.
#[must_use]
pub fn all_standard_algorithms() -> Vec<ChecksumAlgorithm> {
    let mut algos = vec![
        ChecksumAlgorithm::Xor8,
        ChecksumAlgorithm::Sum8,
        ChecksumAlgorithm::Sum8TwosComp,
        ChecksumAlgorithm::Sum16,
        ChecksumAlgorithm::Fletcher16,
    ];
    algos.extend(crc8_catalog().into_iter().map(ChecksumAlgorithm::Crc8));
    algos.extend(crc16_catalog().into_iter().map(ChecksumAlgorithm::Crc16));
    algos.extend(crc32_catalog().into_iter().map(ChecksumAlgorithm::Crc32));
    algos
}
