export type TransportKind =
  | "usb_hid"
  | "usb_vendor"
  | "ble_gatt"
  | "serial_uart"
  | "lan_udp"
  | "lan_tcp"
  | "virtual";

export type Confidence = "low" | "medium" | "high";

export type ByteRole =
  | "constant"
  | "length_field"
  | "variable"
  | "sequence_counter"
  | "checksum"
  | "trailer";

export type TwinProtocol = "udp" | "tcp" | "usbip";

export interface VirtualDeviceInfo {
  id: string;
  name: string;
  vendor: string;
  transport: TransportKind;
  description: string;
  protocol_features: string[];
}

export interface HostCaptureCapabilities {
  usbpcap_available: boolean;
  usbmon_available: boolean;
  adb_available: boolean;
  os: string;
}

export interface HostDevicesResponse {
  usb: Array<{
    vendor_id: number;
    product_id: number;
    manufacturer?: string | null;
    product?: string | null;
    class_code: number;
  }>;
  serial: string[];
  capabilities?: HostCaptureCapabilities;
}

export interface ByteHeatmapCell {
  offset: number;
  role: ByteRole;
  sample_hex: string;
  distinct_values: number;
  field_name?: string | null;
  confidence: Confidence;
}

export interface ChecksumCandidate {
  algorithm: { kind: string; name?: string };
  placement: {
    range_start: number;
    trailer_bytes: number;
    field_len: number;
    endian: "big" | "little";
  };
  matched_packets: number;
  total_packets: number;
  confidence: Confidence;
}

export interface CommandInferenceSummary {
  command_id: string;
  name: string;
  endpoint: string;
  frame_len: number;
  packet_count: number;
  heatmap: ByteHeatmapCell[];
  checksum?: ChecksumCandidate | null;
  reencode_matched: number;
  reencode_total: number;
}

export interface FieldHypothesis {
  command_id: string;
  field_name: string;
  offset: number;
  confidence: Confidence;
  r_squared?: number | null;
  rationale: string;
}

export interface EntropyReport {
  packet_count: number;
  total_bytes: number;
  shannon_bits_per_byte: number;
  variable_byte_entropy: number;
  variable_byte_ratio: number;
  encryption_suspected: boolean;
  diagnostic?: string | null;
}

export type FieldKind =
  | { type: "u_int"; bytes: number; endian: "big" | "little" }
  | { type: "int"; bytes: number; endian: "big" | "little" }
  | { type: "bool"; true_value: number; false_value: number }
  | { type: "bit_flag"; bit: number }
  | { type: "enum"; variants: Record<string, number> }
  | { type: "color_rgb" }
  | { type: "sequence_counter"; bytes: number; endian: "big" | "little" }
  | { type: "length_field"; bytes: number; endian: "big" | "little"; overhead_offset: number }
  | { type: "float32"; endian: "big" | "little" }
  | { type: "ascii_string"; len: number };

export type FieldValue =
  | { kind: "u_int"; value: number }
  | { kind: "int"; value: number }
  | { kind: "float"; value: number }
  | { kind: "bool"; value: boolean }
  | { kind: "enum"; value: string }
  | { kind: "rgb"; value: { r: number; g: number; b: number } }
  | { kind: "text"; value: string };

export interface FieldSpec {
  name: string;
  label: string;
  offset: number;
  kind: FieldKind;
  raw_min?: number | null;
  raw_max?: number | null;
  ui_min?: number | null;
  ui_max?: number | null;
  unit?: string | null;
  scale?: number | null;
  default_value?: FieldValue | null;
}

export interface CommandSpec {
  id: string;
  name: string;
  endpoint: string;
  frame_len: number;
  template_hex: string;
  constant_mask: boolean[];
  fields: FieldSpec[];
  expected_ack_prefix_hex?: string | null;
}

export interface TelemetrySpec {
  id: string;
  name: string;
  endpoint: string;
  min_len: number;
  match_prefix_hex: string;
  fields: FieldSpec[];
}

export interface HwSpec {
  schema_version: string;
  device: {
    id: string;
    name: string;
    vendor: string;
    model: string;
    category: string;
    description: string;
    transport: TransportKind;
  };
  handshake: Array<{
    name: string;
    endpoint: string;
    tx_hex: string;
    expected_rx_prefix_hex?: string | null;
    delay_ms: number;
  }>;
  commands: CommandSpec[];
  telemetry: TelemetrySpec[];
}

export interface InferenceReport {
  spec: HwSpec;
  entropy: EntropyReport;
  commands: CommandInferenceSummary[];
  hypotheses: FieldHypothesis[];
  overall_reencode_ratio: number;
  warnings: string[];
}

export interface VerificationReport {
  device_id: string;
  handshake_steps_passed: number;
  handshake_steps_total: number;
  probes: Array<{
    command_id: string;
    description: string;
    tx_hex: string;
    rx_hex?: string | null;
    ack_matched: boolean;
  }>;
  passed_count: number;
  total_count: number;
  verified: boolean;
}

export interface GeneratedFile {
  path: string;
  language: string;
  content: string;
}

export interface GeneratedBundle {
  device_id: string;
  target: string;
  files: GeneratedFile[];
}

export interface RegistryEntry {
  spec: HwSpec;
  source_path?: string | null;
}

export interface TwinMetrics {
  rx_packets: number;
  valid_commands: number;
  rejected_packets: number;
  dropped_by_chaos: number;
  corrupted_by_chaos: number;
  handshake_completed: boolean;
}

export interface StreamEvent {
  kind: string;
  device_id: string;
  direction: string;
  hex: string;
  note: string;
}

export interface ChecksumDiagnostic {
  algorithm: string;
  expected_hex: string;
  actual_hex: string;
  valid: boolean;
}

export interface FrameDecodeReport {
  matched_kind: string;
  matched_id: string;
  matched_name: string;
  frame_len: number;
  fields: Record<string, FieldValue>;
  checksum?: ChecksumDiagnostic | null;
}

export interface ActionLabelDto {
  action_id: string;
  value:
    | { kind: "slider"; value: number }
    | { kind: "toggle"; value: boolean }
    | { kind: "enum"; value: string }
    | { kind: "text"; value: string }
    | { kind: "rgb"; value: { r: number; g: number; b: number } }
    | { kind: "init" };
}

export interface CapturedPacketDto {
  seq: number;
  timestamp_us: number;
  direction: "host_to_device" | "device_to_host";
  endpoint: string;
  payload: number[];
  action?: ActionLabelDto | null;
}

export interface CaptureSessionDto {
  session_id: string;
  device_name: string;
  transport: TransportKind;
  device_hint?: string | null;
  warnings: string[];
  packets: CapturedPacketDto[];
}

export interface RegistryMatchItem {
  vendor_id: number;
  product_id: number;
  product?: string | null;
  entry: RegistryEntry;
}
