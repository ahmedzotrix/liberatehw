import React, { useRef, useState } from "react";
import type { Translations } from "../i18n/translations";
import type {
  CaptureSessionDto,
  HostDevicesResponse,
  InferenceReport,
  VirtualDeviceInfo,
} from "../types";
import { api } from "../lib/api";
import {
  connectWebBluetooth,
  connectWebSerial,
  connectWebUsb,
  type ActiveBrowserDevice,
} from "../lib/webHardware";
import { BidiText } from "../components/BidiText";
import { LtrToken } from "../components/LtrToken";
import { UploadIcon } from "../components/Icons";

interface CaptureViewProps {
  t: Translations;
  virtualDevices: VirtualDeviceInfo[];
  hostDevices: HostDevicesResponse | null;
  activeHardware: ActiveBrowserDevice | null;
  onHardwareChange: (dev: ActiveBrowserDevice | null) => void;
  onCaptured: (
    deviceId: string | undefined,
    report: InferenceReport,
    specYaml: string,
    deviceState: Record<string, unknown>,
    session?: CaptureSessionDto
  ) => void;
}

export function CaptureView({
  t,
  virtualDevices,
  hostDevices,
  activeHardware,
  onHardwareChange,
  onCaptured,
}: CaptureViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  async function handleVirtualCapture(deviceId: string) {
    setBusyId(deviceId);
    setError(null);
    try {
      const res = await api.captureVirtual(deviceId);
      onCaptured(deviceId, res.report, res.spec_yaml, res.device_state, res.session);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleFileSelect(ev: React.ChangeEvent<HTMLInputElement>) {
    const file = ev.target.files?.[0];
    if (!file) return;
    setBusyId("import");
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = "";
      for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
      }
      const b64 = btoa(binary);
      const res = await api.importCapture(file.name, b64, "auto");
      if (res.report && res.spec_yaml) {
        onCaptured(undefined, res.report, res.spec_yaml, {}, res.session);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleBrowserConnect(kind: "ble" | "usb" | "serial") {
    setError(null);
    try {
      if (activeHardware) {
        await activeHardware.disconnect();
      }
      const dev =
        kind === "ble"
          ? await connectWebBluetooth()
          : kind === "usb"
            ? await connectWebUsb()
            : await connectWebSerial(115200);
      onHardwareChange(dev);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleDisconnect() {
    if (!activeHardware) return;
    await activeHardware.disconnect();
    onHardwareChange(null);
  }

  return (
    <>
      {error && (
        <div role="alert" className="alert-banner">
          {error}
        </div>
      )}

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="section-heading">
              <BidiText text={t.simulatorsHeading} />
            </h2>
            <p className="section-note">
              <BidiText text={t.simulatorsNote} />
            </p>
          </div>
        </div>
        <div className="device-list-grid">
          {virtualDevices.map((dev) => (
            <div key={dev.id} className="device-row">
              <div className="device-row-top">
                <div>
                  <h3 className="device-row-title">{dev.name}</h3>
                  <div className="tag-row" style={{ marginTop: "0.25rem" }}>
                    <span className="spec-chip">
                      <LtrToken mono>{dev.transport.toUpperCase()}</LtrToken>
                    </span>
                    <span className="spec-chip">{dev.vendor}</span>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyId !== null}
                  onClick={() => handleVirtualCapture(dev.id)}
                >
                  {busyId === dev.id ? t.capturing : t.runGuidedCapture}
                </button>
              </div>
              <p className="device-row-desc">
                <BidiText text={t.simulatorDescriptions[dev.id] ?? dev.description} />
              </p>
              <div className="tag-row">
                {dev.protocol_features.map((feat) => (
                  <span key={feat} className="spec-chip">
                    <LtrToken>{feat}</LtrToken>
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="section-heading">
                <BidiText text={t.importHeading} />
              </h2>
              <p className="section-note">
                <BidiText text={t.importNote} />
              </p>
            </div>
          </div>
          <div className="dropzone">
            <div>
              <LtrToken mono>.pcapng / .pcap / btsnoop_hci.log / .csv / .hwcap</LtrToken>
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcapng,.pcap,.log,.csv,.hwcap,.json,.jsonl"
              onChange={handleFileSelect}
              style={{ display: "none" }}
              aria-label={t.chooseFile}
            />
            <button
              type="button"
              className="btn"
              disabled={busyId !== null}
              onClick={() => fileInputRef.current?.click()}
            >
              <UploadIcon />
              {busyId === "import" ? t.capturing : t.chooseFile}
            </button>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="section-heading">
                <BidiText text={t.webHardwareHeading} />
              </h2>
              <p className="section-note">
                <BidiText text={t.webHardwareNote} />
              </p>
            </div>
          </div>
          <div className="segmented">
            <button type="button" className="btn" onClick={() => void handleBrowserConnect("ble")}>
              <BidiText text={t.connectWebBle} />
            </button>
            <button type="button" className="btn" onClick={() => void handleBrowserConnect("usb")}>
              <BidiText text={t.connectWebUsb} />
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => void handleBrowserConnect("serial")}
            >
              <BidiText text={t.connectWebSerial} />
            </button>
            {activeHardware && (
              <button type="button" className="btn btn-danger" onClick={() => void handleDisconnect()}>
                {t.disconnectHw}
              </button>
            )}
          </div>
          {activeHardware && (
            <p className="section-note" style={{ marginTop: "0.75rem" }}>
              <span className="status-tag verified">{t.hwConnectedLabel}</span>{" "}
              <LtrToken mono>{activeHardware.summary}</LtrToken>
            </p>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-header">
          <h2 className="section-heading">{t.hostDevicesHeading}</h2>
          {hostDevices?.capabilities && (
            <div className="tag-row" aria-label={t.hostCapabilitiesLabel}>
              <span className="spec-chip">
                <LtrToken mono>{hostDevices.capabilities.os.toUpperCase()}</LtrToken>
              </span>
              <span
                className={`status-tag ${hostDevices.capabilities.adb_available ? "verified" : ""}`}
              >
                <LtrToken mono>ADB</LtrToken>{" "}
                {hostDevices.capabilities.adb_available ? t.capAvailable : t.capUnavailable}
              </span>
              {hostDevices.capabilities.os === "windows" && (
                <span
                  className={`status-tag ${hostDevices.capabilities.usbpcap_available ? "verified" : ""}`}
                >
                  <LtrToken mono>USBPcap</LtrToken>{" "}
                  {hostDevices.capabilities.usbpcap_available ? t.capAvailable : t.capUnavailable}
                </span>
              )}
              {hostDevices.capabilities.os === "linux" && (
                <span
                  className={`status-tag ${hostDevices.capabilities.usbmon_available ? "verified" : ""}`}
                >
                  <LtrToken mono>usbmon</LtrToken>{" "}
                  {hostDevices.capabilities.usbmon_available ? t.capAvailable : t.capUnavailable}
                </span>
              )}
            </div>
          )}
        </div>
        <div className="split-grid">
          <div>
            <div className="metric-label" style={{ marginBottom: "0.4rem" }}>
              {t.usbDevicesLabel}{" "}
              <LtrToken mono>({hostDevices?.usb.length ?? 0})</LtrToken>
            </div>
            {hostDevices && hostDevices.usb.length > 0 ? (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t.colVidPid}</th>
                      <th>{t.colProduct}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hostDevices.usb.slice(0, 6).map((u, idx) => (
                      <tr key={`${u.vendor_id}-${u.product_id}-${idx}`}>
                        <td>
                          <LtrToken mono>
                            {u.vendor_id.toString(16).padStart(4, "0").toUpperCase()}:
                            {u.product_id.toString(16).padStart(4, "0").toUpperCase()}
                          </LtrToken>
                        </td>
                        <td>{u.product ?? u.manufacturer ?? t.usbPeripheralFallback}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="section-note">{t.noneDetected}</p>
            )}
          </div>
          <div>
            <div className="metric-label" style={{ marginBottom: "0.4rem" }}>
              {t.serialPortsLabel}{" "}
              <LtrToken mono>({hostDevices?.serial.length ?? 0})</LtrToken>
            </div>
            {hostDevices && hostDevices.serial.length > 0 ? (
              <div className="tag-row">
                {hostDevices.serial.map((port) => (
                  <span key={port} className="spec-chip">
                    <LtrToken mono>{port}</LtrToken>
                  </span>
                ))}
              </div>
            ) : (
              <p className="section-note">{t.noneDetected}</p>
            )}
          </div>
        </div>
      </section>
    </>
  );
}
