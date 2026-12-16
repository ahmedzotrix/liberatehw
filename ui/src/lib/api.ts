import type {
  ActionLabelDto,
  CaptureSessionDto,
  FieldValue,
  FrameDecodeReport,
  GeneratedBundle,
  HostDevicesResponse,
  HwSpec,
  InferenceReport,
  RegistryEntry,
  RegistryMatchItem,
  TwinMetrics,
  TwinProtocol,
  VerificationReport,
  VirtualDeviceInfo,
} from "../types";

async function jsonRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text.trim().length > 0) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) {
        throw new Error(text.slice(0, 200) || `HTTP ${resp.status}`);
      }
      throw new Error("Invalid JSON response from Studio API");
    }
  }
  if (!resp.ok) {
    throw new Error(typeof data.error === "string" ? data.error : `HTTP ${resp.status}`);
  }
  return data as T;
}

export const api = {
  getVirtualDevices: () => jsonRequest<VirtualDeviceInfo[]>("/api/devices/virtual"),
  getHostDevices: () => jsonRequest<HostDevicesResponse>("/api/devices/host"),
  getRegistry: (q = "") =>
    jsonRequest<{ entries: RegistryEntry[] }>(
      `/api/registry${q ? `?q=${encodeURIComponent(q)}` : ""}`
    ),
  matchRegistry: () => jsonRequest<{ matches: RegistryMatchItem[] }>("/api/registry/match"),

  captureVirtual: (device_id: string) =>
    jsonRequest<{
      session: CaptureSessionDto;
      report: InferenceReport;
      spec_yaml: string;
      device_state: Record<string, unknown>;
    }>("/api/capture/virtual", {
      method: "POST",
      body: JSON.stringify({ device_id }),
    }),

  importCapture: (filename: string, content_base64: string, format = "auto") =>
    jsonRequest<{
      session?: CaptureSessionDto;
      report?: InferenceReport;
      spec_yaml?: string;
      error?: string;
    }>("/api/capture/import", {
      method: "POST",
      body: JSON.stringify({ filename, format, content_base64 }),
    }),

  annotateCapture: (session: CaptureSessionDto, annotations: Record<number, ActionLabelDto>) =>
    jsonRequest<{
      session: CaptureSessionDto;
      report: InferenceReport;
      spec_yaml: string;
    }>("/api/capture/annotate", {
      method: "POST",
      body: JSON.stringify({ session, annotations }),
    }),

  validateSpec: (spec_yaml: string) =>
    jsonRequest<{
      valid: boolean;
      spec: HwSpec;
      spec_yaml: string;
    }>("/api/spec/validate", {
      method: "POST",
      body: JSON.stringify({ spec_yaml }),
    }),

  decodeFrame: (spec_yaml: string, hex: string) =>
    jsonRequest<{ decoded: FrameDecodeReport }>("/api/decode", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, hex }),
    }),

  encodeControl: (
    spec_yaml: string,
    command_id: string,
    values: Record<string, FieldValue>,
    seq?: number
  ) =>
    jsonRequest<{
      endpoint: string;
      tx_hex: string;
      tx_bytes: number[];
    }>("/api/control/encode", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, command_id, values, seq }),
    }),

  verifySpec: (spec_yaml: string, virtual_device_id: string) =>
    jsonRequest<{
      verification: VerificationReport;
      device_state: Record<string, unknown>;
    }>("/api/verify", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, virtual_device_id }),
    }),

  sendControl: (
    spec_yaml: string,
    command_id: string,
    values: Record<string, FieldValue>,
    virtual_device_id?: string
  ) =>
    jsonRequest<{
      tx_hex: string;
      rx_hex?: string | null;
      device_state: Record<string, unknown>;
      telemetry: Array<{ telemetry_id: string; name: string; fields: Record<string, FieldValue> }>;
    }>("/api/control/send", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, command_id, values, virtual_device_id }),
    }),

  compileSpec: (spec_yaml: string, target = "all") =>
    jsonRequest<GeneratedBundle>("/api/compile", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, target }),
    }),

  downloadZip: async (spec_yaml: string, deviceId: string) => {
    const resp = await fetch("/api/compile/zip", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ spec_yaml, target: "all" }),
    });
    if (!resp.ok) throw new Error("ZIP export failed");
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${deviceId}-liberatehw.zip`;
    a.click();
    URL.revokeObjectURL(url);
  },

  getTwinStatus: () =>
    jsonRequest<{
      running: boolean;
      protocol?: TwinProtocol;
      device_id?: string;
      bind_addr?: string;
      metrics?: TwinMetrics;
      state?: Record<string, unknown>;
    }>("/api/twin/status"),

  startTwin: (
    spec_yaml: string,
    chaos: { seed: number; latency_ms: number; drop_rate: number; corrupt_checksum_rate: number },
    protocol: TwinProtocol = "udp"
  ) =>
    jsonRequest<{
      running: boolean;
      protocol: TwinProtocol;
      device_id: string;
      bind_addr: string;
      metrics: TwinMetrics;
      state: Record<string, unknown>;
    }>("/api/twin/start", {
      method: "POST",
      body: JSON.stringify({ spec_yaml, protocol, chaos }),
    }),

  probeTwin: (tx_hex: string) =>
    jsonRequest<{
      tx_hex: string;
      rx_hex?: string | null;
      metrics: TwinMetrics;
      state: Record<string, unknown>;
    }>("/api/twin/probe", {
      method: "POST",
      body: JSON.stringify({ tx_hex }),
    }),

  updateTwinChaos: (chaos: {
    seed: number;
    latency_ms: number;
    drop_rate: number;
    corrupt_checksum_rate: number;
  }) =>
    jsonRequest<{ updated: boolean }>("/api/twin/chaos", {
      method: "POST",
      body: JSON.stringify(chaos),
    }),

  stopTwin: () =>
    jsonRequest<{ running: boolean }>("/api/twin/stop", {
      method: "POST",
    }),
};
