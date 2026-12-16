use std::collections::BTreeMap;

use liberatehw_capture::{ActionLabel, ActionValue, CaptureSession, CapturedPacket, Direction};
use liberatehw_checksum::{
    ChecksumAlgorithm, Endianness, compute, crc8_catalog, crc16_catalog, verify,
};
use liberatehw_spec::TransportKind;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::VirtualDevice;

/// Catalog entry for UI/CLI listing of built-in proprietary target simulators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDeviceInfo {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub transport: TransportKind,
    pub description: String,
    pub protocol_features: Vec<String>,
}

/// Returns metadata for all 6 built-in simulated proprietary devices.
#[must_use]
pub fn builtin_device_catalog() -> Vec<VirtualDeviceInfo> {
    vec![
        VirtualDeviceInfo {
            id: "luminaglow-lamp".to_string(),
            name: "LuminaGlow Smart RGB Lamp".to_string(),
            vendor: "Lumina Corp".to_string(),
            transport: TransportKind::BleGatt,
            description: "BLE smart lamp with 2-step handshake, separate opcodes for power/brightness/RGB/Kelvin (u16 BE), and CRC-16/MODBUS.".to_string(),
            protocol_features: vec![
                "2-Step Handshake".into(),
                "Separate Opcodes".into(),
                "Scaled 0..100% -> 0..255".into(),
                "u16 Big-Endian Kelvin".into(),
                "CRC-16/MODBUS (LE)".into(),
            ],
        },
        VirtualDeviceInfo {
            id: "kryptonpad-kbd".to_string(),
            name: "KryptonPad USB-HID Macro Keyboard".to_string(),
            vendor: "Krypton Gear".to_string(),
            transport: TransportKind::UsbHid,
            description: "USB HID keyboard using a unified 8-byte state frame with wrapping sequence counter, 3 bit-packed flags, profile enum, and XOR-8.".to_string(),
            protocol_features: vec![
                "Unified State Frame".into(),
                "Wrapping u8 Sequence Counter".into(),
                "Bit-Packed Flags Byte".into(),
                "Profile Enum".into(),
                "XOR-8 Checksum".into(),
            ],
        },
        VirtualDeviceInfo {
            id: "aurascale-ble".to_string(),
            name: "AuraScale BLE Smart Scale".to_string(),
            vendor: "Aura Health".to_string(),
            transport: TransportKind::BleGatt,
            description: "BLE body scale emitting live GATT telemetry notifications (u16 LE weight * 0.01 kg, battery %, stability bitflag) protected by Sum-8.".to_string(),
            protocol_features: vec![
                "BLE GATT Telemetry Stream".into(),
                "u16 Little-Endian Scaled (0.01 kg)".into(),
                "Stability BitFlag".into(),
                "Sum-8 Checksum".into(),
            ],
        },
        VirtualDeviceInfo {
            id: "breezenet-ac".to_string(),
            name: "BreezeNet LAN Smart AC".to_string(),
            vendor: "BreezeNet Home".to_string(),
            transport: TransportKind::LanUdp,
            description: "Local LAN UDP air conditioner using offset temperature encoding (16..30 C -> 0..14), fan speed enum, swing/power toggles, and Fletcher-16.".to_string(),
            protocol_features: vec![
                "LAN UDP Control".into(),
                "Shifted Temp Range (16..30 C)".into(),
                "Fan Speed Enum".into(),
                "Fletcher-16 (BE)".into(),
            ],
        },
        VirtualDeviceInfo {
            id: "novaring-tlv".to_string(),
            name: "NovaRing BLE Biometric Ring".to_string(),
            vendor: "Nova Wearables".to_string(),
            transport: TransportKind::BleGatt,
            description: "Variable-length TLV smart ring using length-prefixed framing ([0xAA, len, op, payload..., crc8]), haptic modes, u16 LE sample rate, RGB LED, live vitals telemetry, and CRC-8/MAXIM-DOW.".to_string(),
            protocol_features: vec![
                "Variable-Length TLV".into(),
                "Auto Length-Prefix Byte".into(),
                "u16 LE Sample Rate".into(),
                "Biometric Telemetry".into(),
                "CRC-8/MAXIM-DOW".into(),
            ],
        },
        VirtualDeviceInfo {
            id: "voltpulse-uart".to_string(),
            name: "VoltPulse UART Bench Power Meter".to_string(),
            vendor: "VoltPulse Instruments".to_string(),
            transport: TransportKind::SerialUart,
            description: "Serial/UART bench power analyzer with IEEE-754 Float32 (LE) voltage limits, 4-byte ASCII channel tags, Float32 live power telemetry, and CRC-16/XMODEM.".to_string(),
            protocol_features: vec![
                "Serial / UART Framing".into(),
                "IEEE-754 Float32 (LE)".into(),
                "Fixed-Width ASCII Tag".into(),
                "Float32 RX Telemetry".into(),
                "CRC-16/XMODEM (BE)".into(),
            ],
        },
    ]
}

/// Instantiates a fresh built-in simulated proprietary device by ID.
#[must_use]
pub fn create_builtin_device(id: &str) -> Option<Box<dyn VirtualDevice>> {
    match id {
        "luminaglow-lamp" => Some(Box::new(LuminaGlowLamp::new())),
        "kryptonpad-kbd" => Some(Box::new(KryptonPadKeyboard::new())),
        "aurascale-ble" => Some(Box::new(AuraScaleSensor::new())),
        "breezenet-ac" => Some(Box::new(BreezeNetSmartAc::new())),
        "novaring-tlv" => Some(Box::new(NovaRingSmartSensor::new())),
        "voltpulse-uart" => Some(Box::new(VoltPulsePowerMeter::new())),
        _ => None,
    }
}

// ============================================================================
// Device 1: LuminaGlow BLE RGB Lamp (Handshake + Separate Opcodes + CRC-16/MODBUS)
// ============================================================================

pub struct LuminaGlowLamp {
    handshake_stage: u8,
    pub power: bool,
    pub brightness: u8,
    pub color: (u8, u8, u8),
    pub kelvin: u16,
    modbus: ChecksumAlgorithm,
}

impl Default for LuminaGlowLamp {
    fn default() -> Self {
        Self::new()
    }
}

impl LuminaGlowLamp {
    #[must_use]
    pub fn new() -> Self {
        let modbus = crc16_catalog()
            .into_iter()
            .find(|p| p.name == "CRC-16/MODBUS")
            .map(ChecksumAlgorithm::Crc16)
            .unwrap_or(ChecksumAlgorithm::Sum16);
        Self {
            handshake_stage: 0,
            power: false,
            brightness: 128,
            color: (255, 255, 255),
            kelvin: 4000,
            modbus,
        }
    }

    fn build_vendor_frame(&self, opcode: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![0xAA, 0x55, opcode];
        frame.extend_from_slice(body);
        let crc = compute(&self.modbus, &frame[2..], Endianness::Little);
        frame.extend_from_slice(&crc);
        frame
    }
}

impl VirtualDevice for LuminaGlowLamp {
    fn id(&self) -> &str {
        "luminaglow-lamp"
    }

    fn name(&self) -> &str {
        "LuminaGlow Smart RGB Lamp"
    }

    fn description(&self) -> &str {
        "BLE smart lamp with 2-step handshake, RGB/Brightness/Kelvin, and CRC-16/MODBUS."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::BleGatt
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload == [0xAA, 0x55, 0x00, 0x48, 0x49] {
            self.handshake_stage = 1;
            return Some(vec![0xAA, 0x55, 0x80, 0x01]);
        }
        if payload == [0xAA, 0x55, 0x00, 0x4F, 0x4B] && self.handshake_stage >= 1 {
            self.handshake_stage = 2;
            return Some(vec![0xAA, 0x55, 0x80, 0x02]);
        }
        if self.handshake_stage < 2 || payload.len() < 6 || payload[0..2] != [0xAA, 0x55] {
            return Some(vec![0xAA, 0x55, 0xFF, 0x01]); // NACK: uninitialized or malformed
        }

        let crc_start = payload.len() - 2;
        if !verify(
            &self.modbus,
            &payload[2..crc_start],
            Endianness::Little,
            &payload[crc_start..],
        )
        .unwrap_or(false)
        {
            return Some(vec![0xAA, 0x55, 0xFF, 0x02]); // NACK: bad CRC
        }

        let opcode = payload[2];
        match opcode {
            0x01 if payload.len() == 6 => {
                self.power = payload[3] != 0;
                Some(vec![0xAA, 0x55, 0x81, payload[3]])
            }
            0x02 if payload.len() == 6 => {
                self.brightness = payload[3];
                Some(vec![0xAA, 0x55, 0x82, payload[3]])
            }
            0x03 if payload.len() == 8 => {
                self.color = (payload[3], payload[4], payload[5]);
                Some(vec![0xAA, 0x55, 0x83, 0x00])
            }
            0x04 if payload.len() == 7 => {
                self.kelvin = u16::from_be_bytes([payload[3], payload[4]]);
                Some(vec![0xAA, 0x55, 0x84, 0x00])
            }
            _ => Some(vec![0xAA, 0x55, 0xFF, 0x03]),
        }
    }

    fn state_snapshot(&self) -> serde_json::Value {
        json!({
            "initialized": self.handshake_stage >= 2,
            "power": self.power,
            "brightness_raw": self.brightness,
            "brightness_pct": ((f64::from(self.brightness) / 255.0) * 100.0).round(),
            "color_hex": format!("#{:02X}{:02X}{:02X}", self.color.0, self.color.1, self.color.2),
            "kelvin": self.kelvin
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let ep = "0000ffe1-0000-1000-8000-00805f9b34fb";
        let mut session = CaptureSession::new("cap-luminaglow", self.name(), self.transport());
        session.device_hint = Some("LG-100 BLE".to_string());
        let mut ts = 1000u64;

        let mut exchange = |dev: &mut Self, pkt: Vec<u8>, label: ActionLabel| {
            let rx = dev.handle_tx(ep, &pkt);
            session.push_packet(ts, Direction::HostToDevice, ep, pkt, Some(label));
            ts += 25_000;
            if let Some(reply) = rx {
                session.push_packet(ts, Direction::DeviceToHost, ep, reply, None);
                ts += 25_000;
            }
        };

        // 2-step init handshake
        exchange(
            self,
            vec![0xAA, 0x55, 0x00, 0x48, 0x49],
            ActionLabel {
                action_id: "handshake_hello".into(),
                value: ActionValue::Init,
            },
        );
        exchange(
            self,
            vec![0xAA, 0x55, 0x00, 0x4F, 0x4B],
            ActionLabel {
                action_id: "handshake_ready".into(),
                value: ActionValue::Init,
            },
        );

        // Power toggle
        for on in [false, true] {
            let f = self.build_vendor_frame(0x01, &[u8::from(on)]);
            exchange(
                self,
                f,
                ActionLabel {
                    action_id: "power".into(),
                    value: ActionValue::Toggle(on),
                },
            );
        }

        // Brightness sweep 0..100%
        for pct in [0.0_f64, 25.0, 50.0, 75.0, 100.0] {
            let raw = (pct * 255.0 / 100.0).round() as u8;
            let f = self.build_vendor_frame(0x02, &[raw]);
            exchange(
                self,
                f,
                ActionLabel {
                    action_id: "brightness".into(),
                    value: ActionValue::Slider(pct),
                },
            );
        }

        // RGB sweep
        for (r, g, b) in [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 160, 40)] {
            let f = self.build_vendor_frame(0x03, &[r, g, b]);
            exchange(
                self,
                f,
                ActionLabel {
                    action_id: "color".into(),
                    value: ActionValue::Rgb { r, g, b },
                },
            );
        }

        // Kelvin sweep 2700K..6500K
        for k in [2700u16, 3500, 4800, 6500] {
            let f = self.build_vendor_frame(0x04, &k.to_be_bytes());
            exchange(
                self,
                f,
                ActionLabel {
                    action_id: "kelvin".into(),
                    value: ActionValue::Slider(f64::from(k)),
                },
            );
        }

        session
    }
}

// ============================================================================
// Device 2: KryptonPad USB-HID Macro Keyboard (Unified Frame + Counter + BitFlags + Enum + XOR-8)
// ============================================================================

pub struct KryptonPadKeyboard {
    pub last_seq: Option<u8>,
    pub caps_lock: bool,
    pub game_mode: bool,
    pub backlight: bool,
    pub profile: u8,
}

impl Default for KryptonPadKeyboard {
    fn default() -> Self {
        Self::new()
    }
}

impl KryptonPadKeyboard {
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_seq: None,
            caps_lock: false,
            game_mode: false,
            backlight: true,
            profile: 0,
        }
    }

    fn build_frame(seq: u8, flags: u8, profile: u8) -> Vec<u8> {
        let mut frame = vec![0x5A, 0x10, seq, flags, profile, 0x00, 0x00];
        let chk = compute(&ChecksumAlgorithm::Xor8, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }
}

impl VirtualDevice for KryptonPadKeyboard {
    fn id(&self) -> &str {
        "kryptonpad-kbd"
    }

    fn name(&self) -> &str {
        "KryptonPad USB-HID Macro Keyboard"
    }

    fn description(&self) -> &str {
        "USB HID keyboard with sequence counter, bit-packed flags, profile enum, and XOR-8."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::UsbHid
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() != 8 || payload[0..2] != [0x5A, 0x10] {
            return Some(vec![0x5A, 0xEE, 0x01]);
        }
        if !verify(
            &ChecksumAlgorithm::Xor8,
            &payload[..7],
            Endianness::Big,
            &payload[7..],
        )
        .unwrap_or(false)
        {
            return Some(vec![0x5A, 0xEE, 0x02]);
        }
        self.last_seq = Some(payload[2]);
        let flags = payload[3];
        self.caps_lock = (flags & 0x01) != 0;
        self.game_mode = (flags & 0x02) != 0;
        self.backlight = (flags & 0x04) != 0;
        self.profile = payload[4];
        Some(vec![0x5A, 0x90, payload[2], 0x00])
    }

    fn state_snapshot(&self) -> serde_json::Value {
        let profile_name = match self.profile {
            0 => "work",
            1 => "gaming",
            2 => "studio",
            _ => "custom",
        };
        json!({
            "last_seq": self.last_seq,
            "caps_lock": self.caps_lock,
            "game_mode": self.game_mode,
            "backlight": self.backlight,
            "profile": profile_name
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let ep = "usb:ep0x02";
        let mut session = CaptureSession::new("cap-kryptonpad", self.name(), self.transport());
        session.device_hint = Some("KP-800 USB HID".to_string());
        let mut ts = 1000u64;
        let mut seq = 1u8;
        let mut flags = 0u8;
        let mut profile = 0u8;

        let mut send_step =
            |dev: &mut Self, seq: &mut u8, flags: u8, profile: u8, label: ActionLabel| {
                let pkt = Self::build_frame(*seq, flags, profile);
                *seq = seq.wrapping_add(1);
                let rx = dev.handle_tx(ep, &pkt);
                session.push_packet(ts, Direction::HostToDevice, ep, pkt, Some(label));
                ts += 20_000;
                if let Some(reply) = rx {
                    session.push_packet(ts, Direction::DeviceToHost, ep, reply, None);
                    ts += 20_000;
                }
            };

        // Caps lock toggle (bit 0)
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "caps_lock".into(),
                value: ActionValue::Toggle(false),
            },
        );
        flags |= 0x01;
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "caps_lock".into(),
                value: ActionValue::Toggle(true),
            },
        );

        // Game mode toggle (bit 1)
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "game_mode".into(),
                value: ActionValue::Toggle(false),
            },
        );
        flags |= 0x02;
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "game_mode".into(),
                value: ActionValue::Toggle(true),
            },
        );

        // Backlight toggle (bit 2)
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "backlight".into(),
                value: ActionValue::Toggle(false),
            },
        );
        flags |= 0x04;
        send_step(
            self,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "backlight".into(),
                value: ActionValue::Toggle(true),
            },
        );

        // Profile enum
        for (name, code) in [("work", 0u8), ("gaming", 1), ("studio", 2)] {
            profile = code;
            send_step(
                self,
                &mut seq,
                flags,
                profile,
                ActionLabel {
                    action_id: "profile".into(),
                    value: ActionValue::Enum(name.into()),
                },
            );
        }

        session
    }
}

// ============================================================================
// Device 3: AuraScale BLE Smart Scale (Telemetry Notifications + Sum-8 + Tare)
// ============================================================================

pub struct AuraScaleSensor {
    pub weight_kg: f64,
    pub battery_pct: u8,
    pub stable: bool,
    pub tare_offset_kg: f64,
    tick: usize,
}

impl Default for AuraScaleSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl AuraScaleSensor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            weight_kg: 72.45,
            battery_pct: 88,
            stable: true,
            tare_offset_kg: 0.0,
            tick: 0,
        }
    }

    fn encode_reading(weight_kg: f64, battery_pct: u8, stable: bool) -> Vec<u8> {
        let raw_w = (weight_kg.max(0.0) * 100.0).round() as u16;
        let mut frame = vec![0x55, 0xAA];
        frame.extend_from_slice(&raw_w.to_le_bytes());
        frame.push(battery_pct);
        frame.push(u8::from(stable));
        let chk = compute(&ChecksumAlgorithm::Sum8, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }
}

impl VirtualDevice for AuraScaleSensor {
    fn id(&self) -> &str {
        "aurascale-ble"
    }

    fn name(&self) -> &str {
        "AuraScale BLE Smart Scale"
    }

    fn description(&self) -> &str {
        "BLE smart scale streaming little-endian scaled weight telemetry protected by Sum-8."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::BleGatt
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() != 5 || payload[0..2] != [0x55, 0xCC] {
            return Some(vec![0x55, 0xEE, 0x01]);
        }
        if !verify(
            &ChecksumAlgorithm::Sum8,
            &payload[..4],
            Endianness::Big,
            &payload[4..],
        )
        .unwrap_or(false)
        {
            return Some(vec![0x55, 0xEE, 0x02]);
        }
        // Command 0x01: unit_mode (0 = kg, 1 = lb), tare_flag
        if payload[2] == 0x01 {
            if payload[3] == 1 {
                self.tare_offset_kg = self.weight_kg;
            }
            return Some(vec![0x55, 0xCC, 0x81, payload[3]]);
        }
        Some(vec![0x55, 0xEE, 0x03])
    }

    fn emit_telemetry(&mut self) -> Vec<CapturedPacket> {
        self.tick += 1;
        let effective = (self.weight_kg - self.tare_offset_kg).max(0.0);
        let payload = Self::encode_reading(effective, self.battery_pct, self.stable);
        vec![CapturedPacket {
            seq: self.tick,
            timestamp_us: self.tick as u64 * 250_000,
            direction: Direction::DeviceToHost,
            endpoint: "0000fff4-0000-1000-8000-00805f9b34fb".to_string(),
            payload,
            action: None,
        }]
    }

    fn state_snapshot(&self) -> serde_json::Value {
        json!({
            "weight_kg": self.weight_kg,
            "tare_offset_kg": self.tare_offset_kg,
            "battery_pct": self.battery_pct,
            "stable": self.stable
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let tx_ep = "0000fff1-0000-1000-8000-00805f9b34fb";
        let rx_ep = "0000fff4-0000-1000-8000-00805f9b34fb";
        let mut session = CaptureSession::new("cap-aurascale", self.name(), self.transport());
        session.device_hint = Some("AS-200 BLE".to_string());
        let mut ts = 1000u64;

        // Tare command TX samples (unit/tare modes)
        for (name, val) in [("idle", 0u8), ("tare", 1), ("calibrate", 2), ("hold", 3)] {
            let mut pkt = vec![0x55, 0xCC, 0x01, val];
            let chk = compute(&ChecksumAlgorithm::Sum8, &pkt, Endianness::Big);
            pkt.extend_from_slice(&chk);
            let rx = self.handle_tx(tx_ep, &pkt);
            session.push_packet(
                ts,
                Direction::HostToDevice,
                tx_ep,
                pkt,
                Some(ActionLabel {
                    action_id: "scale_mode".into(),
                    value: ActionValue::Enum(name.into()),
                }),
            );
            ts += 25_000;
            if let Some(reply) = rx {
                session.push_packet(ts, Direction::DeviceToHost, tx_ep, reply, None);
                ts += 25_000;
            }
        }

        // Labeled telemetry readings
        let samples: [(f64, u8, bool); 5] = [
            (42.50, 95, false),
            (58.30, 91, false),
            (72.45, 88, true),
            (84.10, 82, true),
            (99.85, 76, true),
        ];
        for (kg, batt, stable) in samples {
            let frame = Self::encode_reading(kg, batt, stable);
            let mut map = BTreeMap::new();
            map.insert("weight_kg".to_string(), kg);
            map.insert("battery_pct".to_string(), f64::from(batt));
            map.insert("stable".to_string(), if stable { 1.0 } else { 0.0 });
            session.push_packet(
                ts,
                Direction::DeviceToHost,
                rx_ep,
                frame,
                Some(ActionLabel {
                    action_id: "weight_reading".into(),
                    value: ActionValue::Telemetry(map),
                }),
            );
            ts += 100_000;
        }

        session
    }
}

// ============================================================================
// Device 4: BreezeNet LAN Smart AC (UDP + Shifted Temp + Fan Enum + Toggle + Fletcher-16)
// ============================================================================

pub struct BreezeNetSmartAc {
    pub power: bool,
    pub target_temp_c: u8,
    pub fan_speed: u8,
    pub swing: bool,
}

impl Default for BreezeNetSmartAc {
    fn default() -> Self {
        Self::new()
    }
}

impl BreezeNetSmartAc {
    #[must_use]
    pub fn new() -> Self {
        Self {
            power: true,
            target_temp_c: 22,
            fan_speed: 1,
            swing: false,
        }
    }

    fn build_frame(power: bool, temp_c: u8, fan_speed: u8, swing: bool) -> Vec<u8> {
        let temp_raw = temp_c.saturating_sub(16);
        let mut frame = vec![
            0x7E,
            0x01,
            u8::from(power),
            temp_raw,
            fan_speed,
            u8::from(swing),
        ];
        let chk = compute(&ChecksumAlgorithm::Fletcher16, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }
}

impl VirtualDevice for BreezeNetSmartAc {
    fn id(&self) -> &str {
        "breezenet-ac"
    }

    fn name(&self) -> &str {
        "BreezeNet LAN Smart AC"
    }

    fn description(&self) -> &str {
        "Local LAN UDP smart AC with shifted temperature encoding, fan enum, and Fletcher-16."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::LanUdp
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() != 8 || payload[0..2] != [0x7E, 0x01] {
            return Some(vec![0x7E, 0xEE, 0x01]);
        }
        if !verify(
            &ChecksumAlgorithm::Fletcher16,
            &payload[..6],
            Endianness::Big,
            &payload[6..],
        )
        .unwrap_or(false)
        {
            return Some(vec![0x7E, 0xEE, 0x02]);
        }

        self.power = payload[2] != 0;
        self.target_temp_c = 16u8.saturating_add(payload[3]);
        self.fan_speed = payload[4];
        self.swing = payload[5] != 0;
        Some(vec![0x7E, 0x81, 0x00])
    }

    fn state_snapshot(&self) -> serde_json::Value {
        let fan_label = match self.fan_speed {
            0 => "low",
            1 => "medium",
            2 => "high",
            3 => "auto",
            _ => "unknown",
        };
        json!({
            "power": self.power,
            "target_temp_c": self.target_temp_c,
            "fan_speed": fan_label,
            "swing": self.swing
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let ep = "udp:55443";
        let mut session = CaptureSession::new("cap-breezenet", self.name(), self.transport());
        session.device_hint = Some("BN-AC900 LAN".to_string());
        let mut ts = 1000u64;

        let mut temp_c = 22u8;
        let mut fan = 1u8;
        let mut swing = false;

        let mut step = |dev: &mut Self, p: bool, t: u8, f: u8, s: bool, label: ActionLabel| {
            let pkt = Self::build_frame(p, t, f, s);
            let rx = dev.handle_tx(ep, &pkt);
            session.push_packet(ts, Direction::HostToDevice, ep, pkt, Some(label));
            ts += 20_000;
            if let Some(reply) = rx {
                session.push_packet(ts, Direction::DeviceToHost, ep, reply, None);
                ts += 20_000;
            }
        };

        // Power toggle
        step(
            self,
            false,
            temp_c,
            fan,
            swing,
            ActionLabel {
                action_id: "power".into(),
                value: ActionValue::Toggle(false),
            },
        );
        let power = true;
        step(
            self,
            true,
            temp_c,
            fan,
            swing,
            ActionLabel {
                action_id: "power".into(),
                value: ActionValue::Toggle(true),
            },
        );

        // Temperature slider 16..30 C
        for t in [16u8, 20, 24, 27, 30] {
            temp_c = t;
            step(
                self,
                power,
                temp_c,
                fan,
                swing,
                ActionLabel {
                    action_id: "temperature_c".into(),
                    value: ActionValue::Slider(f64::from(t)),
                },
            );
        }

        // Fan mode enum
        for (name, code) in [("low", 0u8), ("medium", 1), ("high", 2), ("auto", 3)] {
            fan = code;
            step(
                self,
                power,
                temp_c,
                fan,
                swing,
                ActionLabel {
                    action_id: "fan_speed".into(),
                    value: ActionValue::Enum(name.into()),
                },
            );
        }

        // Swing toggle
        step(
            self,
            power,
            temp_c,
            fan,
            false,
            ActionLabel {
                action_id: "swing".into(),
                value: ActionValue::Toggle(false),
            },
        );
        swing = true;
        step(
            self,
            power,
            temp_c,
            fan,
            swing,
            ActionLabel {
                action_id: "swing".into(),
                value: ActionValue::Toggle(true),
            },
        );

        session
    }
}

// ============================================================================
// Device 5: NovaRing BLE Biometric Ring (Variable-Length TLV + Length-Prefix + CRC-8/MAXIM)
// ============================================================================

pub struct NovaRingSmartSensor {
    pub haptic_mode: u8,
    pub sample_rate_hz: u16,
    pub ring_led: (u8, u8, u8),
    pub heart_rate_bpm: u8,
    pub spo2_pct: u8,
    pub skin_temp_c: f64,
    crc8: ChecksumAlgorithm,
    tick: usize,
}

impl Default for NovaRingSmartSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl NovaRingSmartSensor {
    #[must_use]
    pub fn new() -> Self {
        let crc8 = crc8_catalog()
            .into_iter()
            .find(|p| p.name == "CRC-8/MAXIM-DOW")
            .map(ChecksumAlgorithm::Crc8)
            .unwrap_or(ChecksumAlgorithm::Xor8);
        Self {
            haptic_mode: 0,
            sample_rate_hz: 50,
            ring_led: (0, 200, 120),
            heart_rate_bpm: 72,
            spo2_pct: 98,
            skin_temp_c: 36.6,
            crc8,
            tick: 0,
        }
    }

    fn build_tlv(&self, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let len_byte = (1 + payload.len()) as u8; // opcode + payload (frame.len() - 3)
        let mut frame = vec![0xAA, len_byte, opcode];
        frame.extend_from_slice(payload);
        let chk = compute(&self.crc8, &frame[1..], Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }

    fn encode_vitals(&self, bpm: u8, spo2: u8, temp_c: f64) -> Vec<u8> {
        let raw_temp = (temp_c * 10.0).round() as u16;
        let mut frame = vec![0xBB, 0x05, bpm, spo2];
        frame.extend_from_slice(&raw_temp.to_le_bytes());
        let chk = compute(&self.crc8, &frame[1..], Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }
}

impl VirtualDevice for NovaRingSmartSensor {
    fn id(&self) -> &str {
        "novaring-tlv"
    }

    fn name(&self) -> &str {
        "NovaRing BLE Biometric Ring"
    }

    fn description(&self) -> &str {
        "Variable-length TLV smart ring with automatic length prefix, vitals telemetry, and CRC-8/MAXIM-DOW."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::BleGatt
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() < 5 || payload[0] != 0xAA {
            return Some(vec![0xAA, 0xFF, 0x01]);
        }
        let expected_len_byte = payload.len() - 3;
        if usize::from(payload[1]) != expected_len_byte {
            return Some(vec![0xAA, 0xFF, 0x02]); // NACK: length prefix mismatch
        }
        let crc_idx = payload.len() - 1;
        if !verify(
            &self.crc8,
            &payload[1..crc_idx],
            Endianness::Big,
            &payload[crc_idx..],
        )
        .unwrap_or(false)
        {
            return Some(vec![0xAA, 0xFF, 0x03]); // NACK: bad CRC-8
        }

        match payload[2] {
            0x10 if payload.len() == 5 => {
                self.haptic_mode = payload[3];
                Some(vec![0xAA, 0x02, 0x90, payload[3]])
            }
            0x11 if payload.len() == 6 => {
                self.sample_rate_hz = u16::from_le_bytes([payload[3], payload[4]]);
                Some(vec![0xAA, 0x02, 0x91, 0x00])
            }
            0x12 if payload.len() == 7 => {
                self.ring_led = (payload[3], payload[4], payload[5]);
                Some(vec![0xAA, 0x02, 0x92, 0x00])
            }
            _ => Some(vec![0xAA, 0xFF, 0x04]),
        }
    }

    fn emit_telemetry(&mut self) -> Vec<CapturedPacket> {
        self.tick += 1;
        let frame = self.encode_vitals(self.heart_rate_bpm, self.spo2_pct, self.skin_temp_c);
        vec![CapturedPacket {
            seq: self.tick,
            timestamp_us: self.tick as u64 * 500_000,
            direction: Direction::DeviceToHost,
            endpoint: "0000aa02-0000-1000-8000-00805f9b34fb".to_string(),
            payload: frame,
            action: None,
        }]
    }

    fn state_snapshot(&self) -> serde_json::Value {
        let haptic = match self.haptic_mode {
            0 => "off",
            1 => "pulse",
            2 => "double",
            3 => "sos",
            _ => "unknown",
        };
        json!({
            "haptic_mode": haptic,
            "sample_rate_hz": self.sample_rate_hz,
            "ring_led": format!("#{:02X}{:02X}{:02X}", self.ring_led.0, self.ring_led.1, self.ring_led.2),
            "heart_rate_bpm": self.heart_rate_bpm,
            "spo2_pct": self.spo2_pct,
            "skin_temp_c": self.skin_temp_c
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let tx_ep = "0000aa01-0000-1000-8000-00805f9b34fb";
        let rx_ep = "0000aa02-0000-1000-8000-00805f9b34fb";
        let mut session = CaptureSession::new("cap-novaring", self.name(), self.transport());
        session.device_hint = Some("NR-3 TLV BLE".to_string());
        let mut ts = 1000u64;

        let mut step = |dev: &mut Self, pkt: Vec<u8>, label: ActionLabel| {
            let rx = dev.handle_tx(tx_ep, &pkt);
            session.push_packet(ts, Direction::HostToDevice, tx_ep, pkt, Some(label));
            ts += 20_000;
            if let Some(reply) = rx {
                session.push_packet(ts, Direction::DeviceToHost, tx_ep, reply, None);
                ts += 20_000;
            }
        };

        // 5-byte Haptic Enum commands (len byte = 0x02)
        for (name, val) in [("off", 0u8), ("pulse", 1), ("double", 2), ("sos", 3)] {
            let pkt = self.build_tlv(0x10, &[val]);
            step(
                self,
                pkt,
                ActionLabel {
                    action_id: "haptic_mode".into(),
                    value: ActionValue::Enum(name.into()),
                },
            );
        }

        // 6-byte u16 LE Sample Rate commands (len byte = 0x03)
        for hz in [25u16, 100, 250, 500] {
            let pkt = self.build_tlv(0x11, &hz.to_le_bytes());
            step(
                self,
                pkt,
                ActionLabel {
                    action_id: "sample_rate_hz".into(),
                    value: ActionValue::Slider(f64::from(hz)),
                },
            );
        }

        // 7-byte RGB LED commands (len byte = 0x04)
        for (r, g, b) in [(255, 0, 0), (0, 255, 0), (0, 0, 255), (40, 220, 180)] {
            let pkt = self.build_tlv(0x12, &[r, g, b]);
            step(
                self,
                pkt,
                ActionLabel {
                    action_id: "ring_led".into(),
                    value: ActionValue::Rgb { r, g, b },
                },
            );
        }

        // Biometric Telemetry RX frames
        let vitals: [(u8, u8, f64); 5] = [
            (62, 99, 36.1),
            (74, 98, 36.5),
            (88, 97, 36.8),
            (105, 96, 37.2),
            (122, 95, 37.6),
        ];
        for (bpm, spo2, temp) in vitals {
            let frame = self.encode_vitals(bpm, spo2, temp);
            let mut map = BTreeMap::new();
            map.insert("heart_rate_bpm".to_string(), f64::from(bpm));
            map.insert("spo2_pct".to_string(), f64::from(spo2));
            map.insert("skin_temp_c".to_string(), temp);
            session.push_packet(
                ts,
                Direction::DeviceToHost,
                rx_ep,
                frame,
                Some(ActionLabel {
                    action_id: "biometric_vitals".into(),
                    value: ActionValue::Telemetry(map),
                }),
            );
            ts += 100_000;
        }

        session
    }
}

// ============================================================================
// Device 6: VoltPulse UART Bench Power Meter (Float32 LE + AsciiString + CRC-16/XMODEM)
// ============================================================================

pub struct VoltPulsePowerMeter {
    pub voltage_limit_v: f32,
    pub channel_label: String,
    pub live_voltage_v: f32,
    pub live_current_a: f32,
    tick: usize,
    crc16: ChecksumAlgorithm,
}

impl Default for VoltPulsePowerMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl VoltPulsePowerMeter {
    #[must_use]
    pub fn new() -> Self {
        let xmodem = crc16_catalog()
            .into_iter()
            .find(|p| p.name == "CRC-16/XMODEM")
            .map(ChecksumAlgorithm::Crc16)
            .unwrap_or(ChecksumAlgorithm::Sum16);
        Self {
            voltage_limit_v: 12.0,
            channel_label: "CH01".to_string(),
            live_voltage_v: 11.95,
            live_current_a: 1.42,
            tick: 0,
            crc16: xmodem,
        }
    }

    fn build_cmd(&self, opcode: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.push(0x7E);
        frame.push(opcode);
        frame.extend_from_slice(body);
        let chk = compute(&self.crc16, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }

    fn encode_power_rx(&self, voltage_v: f32, current_a: f32) -> Vec<u8> {
        let mut frame = vec![0x7E, 0x80];
        frame.extend_from_slice(&voltage_v.to_le_bytes());
        frame.extend_from_slice(&current_a.to_le_bytes());
        let chk = compute(&self.crc16, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);
        frame
    }
}

impl VirtualDevice for VoltPulsePowerMeter {
    fn id(&self) -> &str {
        "voltpulse-uart"
    }

    fn name(&self) -> &str {
        "VoltPulse UART Bench Power Meter"
    }

    fn description(&self) -> &str {
        "Serial/UART bench power analyzer using IEEE-754 Float32 (LE), 4-byte ASCII tags, and CRC-16/XMODEM."
    }

    fn transport(&self) -> TransportKind {
        TransportKind::SerialUart
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() != 8 || payload[0] != 0x7E {
            return Some(vec![0x7E, 0xFF, 0x01]);
        }
        if !verify(&self.crc16, &payload[..6], Endianness::Big, &payload[6..]).unwrap_or(false) {
            return Some(vec![0x7E, 0xFF, 0x02]);
        }
        match payload[1] {
            0x01 => {
                let v = f32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
                if v.is_finite() {
                    self.voltage_limit_v = v;
                    self.live_voltage_v = (v * 0.99).clamp(0.0, 30.0);
                    Some(vec![0x7E, 0x91, 0x00])
                } else {
                    Some(vec![0x7E, 0xFF, 0x03])
                }
            }
            0x02 => {
                let text = String::from_utf8_lossy(&payload[2..6])
                    .trim_end_matches('\0')
                    .to_string();
                self.channel_label = text;
                Some(vec![0x7E, 0x92, 0x00])
            }
            _ => Some(vec![0x7E, 0xFF, 0x04]),
        }
    }

    fn emit_telemetry(&mut self) -> Vec<CapturedPacket> {
        self.tick += 1;
        let payload = self.encode_power_rx(self.live_voltage_v, self.live_current_a);
        vec![CapturedPacket {
            seq: self.tick,
            timestamp_us: self.tick as u64 * 250_000,
            direction: Direction::DeviceToHost,
            endpoint: "uart:115200".to_string(),
            payload,
            action: None,
        }]
    }

    fn state_snapshot(&self) -> serde_json::Value {
        json!({
            "voltage_limit_v": self.voltage_limit_v,
            "channel_label": self.channel_label,
            "live_voltage_v": self.live_voltage_v,
            "live_current_a": self.live_current_a
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        let ep = "uart:115200";
        let mut session = CaptureSession::new("cap-voltpulse", self.name(), self.transport());
        session.device_hint = Some("VP-240 UART".to_string());
        let mut ts = 1000u64;

        let mut step = |dev: &mut Self, pkt: Vec<u8>, label: ActionLabel| {
            let rx = dev.handle_tx(ep, &pkt);
            session.push_packet(ts, Direction::HostToDevice, ep, pkt, Some(label));
            ts += 20_000;
            if let Some(reply) = rx {
                session.push_packet(ts, Direction::DeviceToHost, ep, reply, None);
                ts += 20_000;
            }
        };

        // Float32 LE voltage limit sweep (5.0V .. 24.0V)
        for v in [5.0_f32, 12.25, 18.5, 24.0] {
            let pkt = self.build_cmd(0x01, &v.to_le_bytes());
            step(
                self,
                pkt,
                ActionLabel {
                    action_id: "voltage_limit_v".into(),
                    value: ActionValue::Slider(f64::from(v)),
                },
            );
        }

        // Fixed 4-byte ASCII channel label sweep
        for label in ["CH01", "LOAD", "BAT2", "TEST"] {
            let pkt = self.build_cmd(0x02, label.as_bytes());
            step(
                self,
                pkt,
                ActionLabel {
                    action_id: "channel_label".into(),
                    value: ActionValue::Text(label.to_string()),
                },
            );
        }

        // Float32 LE RX power telemetry sweep
        for (v, a) in [
            (4.98_f32, 0.45_f32),
            (12.10, 1.25),
            (18.40, 2.15),
            (23.85, 3.05),
        ] {
            let frame = self.encode_power_rx(v, a);
            let mut map = BTreeMap::new();
            map.insert("voltage_v".to_string(), f64::from(v));
            map.insert("current_a".to_string(), f64::from(a));
            session.push_packet(
                ts,
                Direction::DeviceToHost,
                ep,
                frame,
                Some(ActionLabel {
                    action_id: "power_telemetry".into(),
                    value: ActionValue::Telemetry(map),
                }),
            );
            ts += 100_000;
        }

        session
    }
}
