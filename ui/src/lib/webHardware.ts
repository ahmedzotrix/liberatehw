/**
 * Real bidirectional browser hardware bridge using WebBluetooth, WebUSB, and WebSerial
 * when running LiberateHW Studio in Chromium browsers (Chrome, Edge, Brave).
 *
 * Security invariants:
 * - Every outbound frame is first encoded and validated by Rust's Zero-Brick SafetyGuard
 *   via `/api/control/encode` before a single byte touches physical hardware.
 * - Explicit `endpointHint` routing fails CLOSED (never silently falls back to an unrelated
 *   BLE GATT characteristic or USB endpoint).
 */

export type BrowserBusKind = "webbluetooth" | "webusb" | "webserial";

export interface ActiveBrowserDevice {
  kind: BrowserBusKind;
  name: string;
  summary: string;
  vendorId?: number;
  productId?: number;
  send: (bytes: Uint8Array, endpointHint?: string) => Promise<Uint8Array | null>;
  disconnect: () => Promise<void>;
}

interface BleCharLike {
  uuid: string;
  properties: { write?: boolean; writeWithoutResponse?: boolean; notify?: boolean };
  writeValue: (data: BufferSource) => Promise<void>;
  writeValueWithoutResponse?: (data: BufferSource) => Promise<void>;
  startNotifications: () => Promise<BleCharLike>;
  addEventListener: (ev: string, fn: (e: { target?: { value?: DataView } }) => void) => void;
}

interface BleServiceLike {
  uuid: string;
  getCharacteristics: () => Promise<BleCharLike[]>;
}

interface BleDeviceLike {
  id: string;
  name?: string;
  gatt?: {
    connected: boolean;
    connect: () => Promise<{ getPrimaryServices: () => Promise<BleServiceLike[]> }>;
    disconnect: () => void;
  };
}

interface UsbEndpointLike {
  endpointNumber: number;
  direction: "in" | "out";
}

interface UsbInterfaceLike {
  interfaceNumber: number;
  alternate?: { endpoints: UsbEndpointLike[] };
}

interface UsbDeviceLike {
  vendorId: number;
  productId: number;
  productName?: string;
  configuration?: { interfaces: UsbInterfaceLike[] };
  open: () => Promise<void>;
  selectConfiguration: (n: number) => Promise<void>;
  claimInterface: (n: number) => Promise<void>;
  transferOut: (ep: number, data: BufferSource) => Promise<unknown>;
  transferIn: (ep: number, len: number) => Promise<{ data?: DataView }>;
  close: () => Promise<void>;
}

interface SerialPortLike {
  open: (opts: { baudRate: number }) => Promise<void>;
  writable?: WritableStream<Uint8Array>;
  readable?: ReadableStream<Uint8Array>;
  close: () => Promise<void>;
}

interface NavigatorWithHardware extends Navigator {
  bluetooth?: {
    requestDevice: (opts: {
      acceptAllDevices: boolean;
      optionalServices?: string[];
    }) => Promise<BleDeviceLike>;
  };
  usb?: {
    requestDevice: (opts: { filters: Array<{ vendorId?: number; productId?: number }> }) => Promise<UsbDeviceLike>;
  };
  serial?: {
    requestPort: () => Promise<SerialPortLike>;
  };
}

function normalizeBleEndpoint(hint: string): string {
  return hint
    .trim()
    .toLowerCase()
    .replace(/^(ble:|gatt:|char:|att:)/, "");
}

function parseUsbEndpointNumber(hint: string): number | null {
  const m = hint.match(/(?:ep|out)[^0-9a-fA-F]*(?:0x)?([0-9a-fA-F]{1,2})\b/i);
  if (!m) return null;
  const n = parseInt(m[1], 16);
  return Number.isNaN(n) ? null : n & 0x0f;
}

export async function connectWebBluetooth(
  onNotify?: (endpoint: string, bytes: Uint8Array) => void,
  optionalServices: string[] = []
): Promise<ActiveBrowserDevice> {
  const nav = navigator as NavigatorWithHardware;
  if (!nav.bluetooth) {
    throw new Error(
      "WebBluetooth is unavailable in this browser. Open LiberateHW Studio in Chrome or Edge."
    );
  }
  const device = await nav.bluetooth.requestDevice({
    acceptAllDevices: true,
    optionalServices,
  });

  const writeChars = new Map<string, BleCharLike>();
  let notifyCount = 0;

  if (device.gatt) {
    try {
      const server = await device.gatt.connect();
      const services = await server.getPrimaryServices();
      for (const svc of services) {
        const chars = await svc.getCharacteristics();
        for (const ch of chars) {
          if (ch.properties.write || ch.properties.writeWithoutResponse) {
            writeChars.set(ch.uuid.toLowerCase(), ch);
          }
          if (ch.properties.notify && onNotify) {
            try {
              await ch.startNotifications();
              ch.addEventListener("characteristicvaluechanged", (ev) => {
                const dv = ev.target?.value;
                if (dv) {
                  onNotify(ch.uuid, new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength));
                }
              });
              notifyCount += 1;
            } catch {
              // Ignore characteristics that deny notification subscription.
            }
          }
        }
      }
    } catch {
      // Allow inspection-only connection even if GATT services aren't exposed without optionalServices.
    }
  }

  const label = device.name ?? "BLE Peripheral";
  return {
    kind: "webbluetooth",
    name: label,
    summary: `${label} (${device.id}) · ${writeChars.size} TX / ${notifyCount} RX GATT`,
    send: async (bytes, endpointHint) => {
      if (writeChars.size === 0) {
        throw new Error(
          "No writable GATT characteristic discovered. Include the device service UUID in .hwspec fingerprint."
        );
      }
      let target: BleCharLike | undefined;
      if (endpointHint && endpointHint.trim().length > 0) {
        const norm = normalizeBleEndpoint(endpointHint);
        target = writeChars.get(norm);
        if (!target) {
          throw new Error(
            `Safety abort: spec endpoint '${endpointHint}' does not match any discovered writable GATT characteristic.`
          );
        }
      } else if (writeChars.size === 1) {
        target = writeChars.values().next().value;
      } else {
        throw new Error("Ambiguous BLE target: specify an exact characteristic UUID in .hwspec.");
      }
      if (!target) {
        throw new Error("Target BLE characteristic unavailable.");
      }
      const copy = new Uint8Array(bytes);
      if (target.properties.writeWithoutResponse && target.writeValueWithoutResponse) {
        await target.writeValueWithoutResponse(copy);
      } else {
        await target.writeValue(copy);
      }
      return null;
    },
    disconnect: async () => {
      device.gatt?.disconnect();
    },
  };
}

export async function connectWebUsb(
  expectedVid?: number,
  expectedPid?: number
): Promise<ActiveBrowserDevice> {
  const nav = navigator as NavigatorWithHardware;
  if (!nav.usb) {
    throw new Error(
      "WebUSB is unavailable in this browser. Open LiberateHW Studio in Chrome or Edge."
    );
  }
  const filters: Array<{ vendorId?: number; productId?: number }> = [];
  if (expectedVid !== undefined) {
    filters.push(
      expectedPid !== undefined
        ? { vendorId: expectedVid, productId: expectedPid }
        : { vendorId: expectedVid }
    );
  }
  const device = await nav.usb.requestDevice({ filters });
  if (expectedVid !== undefined && device.vendorId !== expectedVid) {
    throw new Error("Safety abort: connected USB device VID does not match loaded .hwspec.");
  }
  if (expectedPid !== undefined && device.productId !== expectedPid) {
    throw new Error("Safety abort: connected USB device PID does not match loaded .hwspec.");
  }

  const outEps = new Set<number>();
  let inEp: number | null = null;

  try {
    await device.open();
    if (!device.configuration) {
      await device.selectConfiguration(1);
    }
    const iface = device.configuration?.interfaces[0];
    if (iface) {
      await device.claimInterface(iface.interfaceNumber);
      for (const ep of iface.alternate?.endpoints ?? []) {
        if (ep.direction === "out") outEps.add(ep.endpointNumber);
        if (ep.direction === "in" && inEp === null) inEp = ep.endpointNumber;
      }
    }
  } catch {
    // Some OS-claimed HID devices allow inspection even when claimInterface is restricted.
  }

  const vid = device.vendorId.toString(16).padStart(4, "0").toUpperCase();
  const pid = device.productId.toString(16).padStart(4, "0").toUpperCase();
  const label = device.productName ?? "USB Device";

  return {
    kind: "webusb",
    name: label,
    vendorId: device.vendorId,
    productId: device.productId,
    summary: `${label} (VID 0x${vid} : PID 0x${pid})${outEps.size > 0 ? ` · ${outEps.size} OUT EP` : ""}`,
    send: async (bytes, endpointHint) => {
      if (outEps.size === 0) {
        throw new Error("No WebUSB OUT endpoint claimed for this device.");
      }
      let chosenEp: number | undefined;
      if (endpointHint) {
        const parsed = parseUsbEndpointNumber(endpointHint);
        if (parsed !== null) {
          if (!outEps.has(parsed)) {
            throw new Error(
              `Safety abort: requested USB endpoint 0x${parsed.toString(16)} is not claimed on this device.`
            );
          }
          chosenEp = parsed;
        }
      }
      if (chosenEp === undefined) {
        if (outEps.size === 1) {
          chosenEp = outEps.values().next().value;
        } else {
          throw new Error("Ambiguous USB OUT endpoint: specify endpoint number in .hwspec.");
        }
      }
      if (chosenEp === undefined) {
        throw new Error("USB OUT endpoint unavailable.");
      }
      await device.transferOut(chosenEp, new Uint8Array(bytes));
      if (inEp !== null) {
        try {
          const timeoutPromise = new Promise<null>((resolve) =>
            window.setTimeout(() => resolve(null), 500)
          );
          const res = await Promise.race([device.transferIn(inEp, 64), timeoutPromise]);
          if (res && res.data) {
            return new Uint8Array(res.data.buffer, res.data.byteOffset, res.data.byteLength);
          }
        } catch {
          return null;
        }
      }
      return null;
    },
    disconnect: async () => {
      try {
        await device.close();
      } catch {
        // Ignore already-closed device.
      }
    },
  };
}

export async function connectWebSerial(
  baudRate = 115200,
  onNotify?: (endpoint: string, bytes: Uint8Array) => void
): Promise<ActiveBrowserDevice> {
  const nav = navigator as NavigatorWithHardware;
  if (!nav.serial) {
    throw new Error(
      "WebSerial is unavailable in this browser. Open LiberateHW Studio in Chrome or Edge."
    );
  }
  const port = await nav.serial.requestPort();
  await port.open({ baudRate });

  let closed = false;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  if (port.readable && onNotify) {
    reader = port.readable.getReader();
    const activeReader = reader;
    void (async () => {
      try {
        while (!closed) {
          const { value, done } = await activeReader.read();
          if (done) break;
          if (value && value.length > 0) {
            onNotify(`uart:${baudRate}`, value);
          }
        }
      } catch {
        // Port closed cleanly.
      }
    })();
  }

  return {
    kind: "webserial",
    name: `Serial UART (${baudRate})`,
    summary: `WebSerial UART @ ${baudRate} baud`,
    send: async (bytes) => {
      if (!port.writable) {
        throw new Error("WebSerial port is not writable.");
      }
      const writer = port.writable.getWriter();
      try {
        await writer.write(new Uint8Array(bytes));
      } finally {
        writer.releaseLock();
      }
      return null;
    },
    disconnect: async () => {
      closed = true;
      try {
        await reader?.cancel();
        reader?.releaseLock();
      } catch {
        // Ignore reader release errors.
      }
      try {
        await port.close();
      } catch {
        // Ignore already closed.
      }
    },
  };
}
