#![allow(clippy::unwrap_used, clippy::expect_used)]

use liberatehw_checksum::{
    ChecksumAlgorithm, Confidence, Endianness, compute, crc8_catalog, crc16_catalog, crc32_catalog,
    solve_checksum, verify,
};

#[test]
fn test_crc16_modbus_check_value_123456789() {
    let modbus = crc16_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-16/MODBUS")
        .unwrap();
    let bytes_be = compute(
        &ChecksumAlgorithm::Crc16(modbus),
        b"123456789",
        Endianness::Big,
    );
    assert_eq!(bytes_be, vec![0x4B, 0x37]);
}

#[test]
fn test_crc16_ccitt_false_and_xmodem_check_values() {
    let ccitt = crc16_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-16/IBM-3740")
        .unwrap();
    let xmodem = crc16_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-16/XMODEM")
        .unwrap();

    assert_eq!(
        compute(
            &ChecksumAlgorithm::Crc16(ccitt),
            b"123456789",
            Endianness::Big
        ),
        vec![0x29, 0xB1]
    );
    assert_eq!(
        compute(
            &ChecksumAlgorithm::Crc16(xmodem),
            b"123456789",
            Endianness::Big
        ),
        vec![0x31, 0xC3]
    );
}

#[test]
fn test_crc8_maxim_and_smbus_vectors() {
    let smbus = crc8_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-8/SMBUS")
        .unwrap();
    let maxim = crc8_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-8/MAXIM-DOW")
        .unwrap();

    assert_eq!(
        compute(
            &ChecksumAlgorithm::Crc8(smbus),
            b"123456789",
            Endianness::Big
        ),
        vec![0xF4]
    );
    assert_eq!(
        compute(
            &ChecksumAlgorithm::Crc8(maxim),
            b"123456789",
            Endianness::Big
        ),
        vec![0xA1]
    );
}

#[test]
fn test_crc32_iso_hdlc_check_value() {
    let crc32 = crc32_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-32/ISO-HDLC")
        .unwrap();
    assert_eq!(
        compute(
            &ChecksumAlgorithm::Crc32(crc32),
            b"123456789",
            Endianness::Big
        ),
        vec![0xCB, 0xF4, 0x39, 0x26]
    );
}

#[test]
fn test_xor8_sum8_twos_comp_fletcher16_vectors() {
    let data = [0x10u8, 0x20, 0x35];
    assert_eq!(
        compute(&ChecksumAlgorithm::Xor8, &data, Endianness::Big),
        vec![0x05]
    );
    assert_eq!(
        compute(&ChecksumAlgorithm::Sum8, &data, Endianness::Big),
        vec![0x65]
    );
    assert_eq!(
        compute(&ChecksumAlgorithm::Sum8TwosComp, &data, Endianness::Big),
        vec![0x9B]
    );
    assert!(verify(&ChecksumAlgorithm::Xor8, &data, Endianness::Big, &[0x05]).unwrap());
    // Fletcher-16 check value for "abcde" = 0xC8F0
    assert_eq!(
        compute(&ChecksumAlgorithm::Fletcher16, b"abcde", Endianness::Big),
        vec![0xC8, 0xF0]
    );
}

#[test]
fn test_solves_trailing_crc16_modbus_excluding_2byte_magic_header() {
    let modbus = ChecksumAlgorithm::Crc16(
        crc16_catalog()
            .into_iter()
            .find(|p| p.name == "CRC-16/MODBUS")
            .unwrap(),
    );

    let payloads: Vec<Vec<u8>> = [0u8, 64, 128, 192, 255]
        .into_iter()
        .map(|brightness| {
            let mut frame = vec![0xAA, 0x55, 0x02, brightness, 0x00];
            let crc = compute(&modbus, &frame[2..], Endianness::Little);
            frame.extend_from_slice(&crc);
            frame
        })
        .collect();

    let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let results = solve_checksum(&refs);

    assert!(!results.is_empty());
    let top = &results[0];
    assert_eq!(top.algorithm.display_name(), "CRC-16/MODBUS");
    assert_eq!(top.placement.range_start, 2);
    assert_eq!(top.placement.trailer_bytes, 0);
    assert_eq!(top.placement.endian, Endianness::Little);
    assert_eq!(top.confidence, Confidence::High);
}

#[test]
fn test_solves_xor8_with_constant_etx_trailer_byte() {
    let packets: Vec<Vec<u8>> = [10u8, 20, 30, 40, 50, 60]
        .into_iter()
        .map(|v| {
            let mut pkt = vec![0x5A, 0x01, v];
            let chk = compute(&ChecksumAlgorithm::Xor8, &pkt, Endianness::Big);
            pkt.extend_from_slice(&chk);
            pkt.push(0x0A); // constant trailing LF delimiter
            pkt
        })
        .collect();

    let refs: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    let results = solve_checksum(&refs);
    assert!(!results.is_empty());
    assert_eq!(results[0].algorithm, ChecksumAlgorithm::Xor8);
    assert_eq!(results[0].placement.range_start, 0);
    assert_eq!(results[0].placement.trailer_bytes, 1);
    assert_eq!(results[0].confidence, Confidence::High);
}

#[test]
fn test_low_sample_count_downgrades_confidence_no_overfit() {
    // Review Focus #2: only 2 distinct packets must never yield High confidence.
    let p1 = {
        let mut v = vec![0xAA, 0x01, 0x10];
        let c = compute(&ChecksumAlgorithm::Xor8, &v, Endianness::Big);
        v.extend(c);
        v
    };
    let p2 = {
        let mut v = vec![0xAA, 0x01, 0x20];
        let c = compute(&ChecksumAlgorithm::Xor8, &v, Endianness::Big);
        v.extend(c);
        v
    };

    let results = solve_checksum(&[p1.as_slice(), p2.as_slice()]);
    assert!(!results.is_empty());
    assert!(results.iter().all(|c| c.confidence == Confidence::Low));
}

#[test]
fn test_random_noise_packets_return_no_high_confidence_match() {
    let packets: Vec<Vec<u8>> = vec![
        vec![0x7C, 0x91, 0x3E, 0x02, 0xF4, 0x8A, 0x19],
        vec![0x11, 0xA4, 0x55, 0xCC, 0x09, 0x73, 0xE2],
        vec![0x88, 0x4F, 0xB0, 0x61, 0xD3, 0x22, 0x9F],
        vec![0x3A, 0xD8, 0x71, 0x4C, 0x95, 0x6E, 0x0B],
        vec![0xE9, 0x2B, 0xC6, 0x83, 0x17, 0x50, 0xA4],
    ];
    let refs: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    let results = solve_checksum(&refs);
    assert!(
        results.iter().all(|c| c.confidence != Confidence::High),
        "random packets must never produce High confidence checksum matches"
    );
}

#[test]
fn test_discovers_non_catalog_custom_crc8_and_crc16_polynomials() {
    use liberatehw_checksum::{Crc8Params, Crc16Params};

    // Custom CRC-8 (not in standard catalog): poly=0x39, init=0xFF, xor_out=0x5A
    let custom8 = ChecksumAlgorithm::Crc8(Crc8Params {
        name: "SECRET-8".to_string(),
        poly: 0x39,
        init: 0xFF,
        ref_in: false,
        ref_out: false,
        xor_out: 0x5A,
    });
    let pkts8: Vec<Vec<u8>> = [0x10_u8, 0x25, 0x41, 0x7E, 0xB3]
        .into_iter()
        .map(|v| {
            let mut p = vec![0xAA, 0x04, v, v.wrapping_mul(3)];
            let c = compute(&custom8, &p, Endianness::Big);
            p.extend(c);
            p
        })
        .collect();
    let refs8: Vec<&[u8]> = pkts8.iter().map(Vec::as_slice).collect();
    let res8 = solve_checksum(&refs8);
    assert!(!res8.is_empty(), "must recover custom CRC-8 polynomial");
    assert_eq!(res8[0].placement.field_len, 1);
    assert_eq!(res8[0].confidence, Confidence::High);
    // Verify recovered algorithm computes exact checksum on unseen data
    let unseen = [0xAA, 0x04, 0x99, 0x11];
    assert_eq!(
        compute(&res8[0].algorithm, &unseen, res8[0].placement.endian),
        compute(&custom8, &unseen, Endianness::Big)
    );

    // Custom CRC-16 (not in standard catalog): poly=0x5935, init=0xFFFF, reflected, xor_out=0x1337
    let custom16 = ChecksumAlgorithm::Crc16(Crc16Params {
        name: "SECRET-16".to_string(),
        poly: 0x5935,
        init: 0xFFFF,
        ref_in: true,
        ref_out: true,
        xor_out: 0x1337,
    });
    let pkts16: Vec<Vec<u8>> = [0x01_u8, 0x22, 0x55, 0x89, 0xF0]
        .into_iter()
        .map(|v| {
            let mut p = vec![0x55, 0xAA, 0x09, v, v ^ 0x5A];
            let c = compute(&custom16, &p, Endianness::Little);
            p.extend(c);
            p
        })
        .collect();
    let refs16: Vec<&[u8]> = pkts16.iter().map(Vec::as_slice).collect();
    let res16 = solve_checksum(&refs16);
    assert!(!res16.is_empty(), "must recover custom CRC-16 polynomial");
    assert_eq!(res16[0].placement.field_len, 2);
    assert_eq!(res16[0].confidence, Confidence::High);
    let unseen16 = [0x55, 0xAA, 0x09, 0x42, 0x18];
    assert_eq!(
        compute(&res16[0].algorithm, &unseen16, res16[0].placement.endian),
        compute(&custom16, &unseen16, Endianness::Little)
    );
}
