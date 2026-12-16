/**
 * Direct browser hardware bridge using WebBluetooth & WebUSB when running
 * LiberateHW Studio in Chromium-based browsers (Chrome, Edge, Brave).
 */

export interface BrowserHardwareResult {
  kind: "webbluetooth" | "webusb";
  summary: string;
}

interface NavigatorWithHardware extends Navigator {
  bluetooth?: {
    requestDevice: (opts: { acceptAllDevices: boolean }) => Promise<{ id: string; name?: string }>;
  };
  usb?: {
    requestDevice: (opts: { filters: unknown[] }) => Promise<{
      vendorId: number;
      productId: number;
      productName?: string;
    }>;
  };
}

export async function probeWebBluetooth(): Promise<BrowserHardwareResult> {
  const nav = navigator as NavigatorWithHardware;
  if (!nav.bluetooth) {
    throw new Error("WebBluetooth is unavailable in this browser. Open LiberateHW Studio in Chrome or Edge.");
  }
  const device = await nav.bluetooth.requestDevice({ acceptAllDevices: true });
  return {
    kind: "webbluetooth",
    summary: `${device.name ?? "Unnamed BLE Device"} (${device.id})`,
  };
}

export async function probeWebUsb(): Promise<BrowserHardwareResult> {
  const nav = navigator as NavigatorWithHardware;
  if (!nav.usb) {
    throw new Error("WebUSB is unavailable in this browser. Open LiberateHW Studio in Chrome or Edge.");
  }
  const device = await nav.usb.requestDevice({ filters: [] });
  const vid = device.vendorId.toString(16).padStart(4, "0").toUpperCase();
  const pid = device.productId.toString(16).padStart(4, "0").toUpperCase();
  return {
    kind: "webusb",
    summary: `${device.productName ?? "USB Device"} (VID 0x${vid} : PID 0x${pid})`,
  };
}
