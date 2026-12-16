import { useEffect, useState } from "react";
import type { Translations } from "../i18n/translations";
import type { CommandSpec, FieldSpec, FieldValue, HwSpec, StreamEvent } from "../types";
import { api } from "../lib/api";
import type { ActiveBrowserDevice } from "../lib/webHardware";
import { BidiText } from "../components/BidiText";
import { LtrToken } from "../components/LtrToken";

interface WireEntry {
  cmdId: string;
  txHex: string;
  rxHex: string;
}

interface LiveControllerViewProps {
  t: Translations;
  spec: HwSpec | null;
  specYaml: string;
  activeVirtualId?: string;
  activeHardware: ActiveBrowserDevice | null;
  deviceState: Record<string, unknown>;
  streamEvents: StreamEvent[];
  wsConnected: boolean;
  onClearStream: () => void;
  onStateChange: (state: Record<string, unknown>) => void;
  onGoCapture: () => void;
}

function defaultForField(f: FieldSpec): FieldValue {
  if (f.default_value) return f.default_value;
  switch (f.kind.type) {
    case "u_int":
    case "int":
    case "float32":
      return { kind: "float", value: f.ui_min ?? f.raw_min ?? 0 };
    case "bool":
    case "bit_flag":
      return { kind: "bool", value: false };
    case "enum": {
      const first = Object.keys(f.kind.variants)[0] ?? "";
      return { kind: "enum", value: first };
    }
    case "color_rgb":
      return { kind: "rgb", value: { r: 220, g: 92, b: 36 } };
    case "ascii_string":
      return { kind: "text", value: "CH01" };
    case "sequence_counter":
    case "length_field":
      return { kind: "u_int", value: 0 };
  }
}

function rgbToHex(r: number, g: number, b: number): string {
  return `#${[r, g, b].map((x) => x.toString(16).padStart(2, "0")).join("")}`;
}

export function LiveControllerView({
  t,
  spec,
  specYaml,
  activeVirtualId,
  activeHardware,
  deviceState,
  streamEvents,
  wsConnected,
  onClearStream,
  onStateChange,
  onGoCapture,
}: LiveControllerViewProps) {
  const [formState, setFormState] = useState<Record<string, Record<string, FieldValue>>>({});
  const [wireLog, setWireLog] = useState<WireEntry[]>([]);
  const [telemetry, setTelemetry] = useState<Array<{ name: string; fields: Record<string, FieldValue> }>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!spec) return;
    const init: Record<string, Record<string, FieldValue>> = {};
    for (const cmd of spec.commands) {
      init[cmd.id] = {};
      for (const field of cmd.fields) {
        if (field.kind.type !== "sequence_counter" && field.kind.type !== "length_field") {
          init[cmd.id][field.name] = defaultForField(field);
        }
      }
    }
    setFormState(init);
    setWireLog([]);
    setTelemetry([]);
    setError(null);
  }, [spec]);

  if (!spec) {
    return (
      <div className="empty-state">
        <h3>{t.emptyLabTitle}</h3>
        <p>{t.emptyLabBody}</p>
        <button type="button" className="btn btn-primary" onClick={onGoCapture}>
          {t.goToCapture}
        </button>
      </div>
    );
  }

  function updateField(cmdId: string, fieldName: string, val: FieldValue) {
    setFormState((prev) => ({
      ...prev,
      [cmdId]: { ...(prev[cmdId] ?? {}), [fieldName]: val },
    }));
  }

  async function dispatchCommand(cmd: CommandSpec) {
    setError(null);
    const values = formState[cmd.id] ?? {};
    try {
      if (activeHardware && !activeVirtualId) {
        const enc = await api.encodeControl(specYaml, cmd.id, values);
        const rxBytes = await activeHardware.send(new Uint8Array(enc.tx_bytes), enc.endpoint);
        const rxHex = rxBytes
          ? Array.from(rxBytes)
              .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
              .join("")
          : "—";
        setWireLog((prev) => [{ cmdId: cmd.id, txHex: enc.tx_hex, rxHex }, ...prev.slice(0, 14)]);
        return;
      }
      const res = await api.sendControl(specYaml, cmd.id, values, activeVirtualId);
      setWireLog((prev) => [
        { cmdId: cmd.id, txHex: res.tx_hex, rxHex: res.rx_hex ?? "—" },
        ...prev.slice(0, 14),
      ]);
      if (res.device_state && typeof res.device_state === "object") {
        onStateChange(res.device_state);
      }
      if (res.telemetry.length > 0) {
        setTelemetry(res.telemetry);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <>
      {error && (
        <div role="alert" className="alert-banner">
          {error}
        </div>
      )}

      <div className="split-grid">
        <div className="control-group">
          {spec.commands.map((cmd) => (
            <section key={cmd.id} className="panel">
              <div className="panel-header">
                <div>
                  <h2 className="section-heading">{cmd.name}</h2>
                  <p className="section-note">
                    <LtrToken mono>
                      {cmd.id} · {cmd.endpoint} · {cmd.frame_len} B
                    </LtrToken>
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => dispatchCommand(cmd)}
                >
                  {t.sendCommand}
                </button>
              </div>

              <div className="control-group">
                {cmd.fields
                  .filter(
                    (f) => f.kind.type !== "sequence_counter" && f.kind.type !== "length_field"
                  )
                  .map((field) => {
                    const current = formState[cmd.id]?.[field.name] ?? defaultForField(field);
                    return (
                      <div key={field.name} className="field-control">
                        <div className="field-control-head">
                          <label htmlFor={`${cmd.id}-${field.name}`}>{field.label}</label>
                          <LtrToken mono>
                            {current.kind === "rgb"
                              ? rgbToHex(current.value.r, current.value.g, current.value.b).toUpperCase()
                              : String(current.value)}
                            {field.unit ? ` ${field.unit}` : ""}
                          </LtrToken>
                        </div>

                        {(field.kind.type === "u_int" ||
                          field.kind.type === "int" ||
                          field.kind.type === "float32") && (
                          <input
                            id={`${cmd.id}-${field.name}`}
                            type="range"
                            min={field.ui_min ?? field.raw_min ?? 0}
                            max={field.ui_max ?? field.raw_max ?? 255}
                            step={field.kind.type === "float32" ? 0.25 : 1}
                            value={current.kind === "float" || current.kind === "u_int" || current.kind === "int" ? current.value : 0}
                            onChange={(e) =>
                              updateField(cmd.id, field.name, {
                                kind: "float",
                                value: Number(e.target.value),
                              })
                            }
                          />
                        )}

                        {field.kind.type === "ascii_string" && (
                          <input
                            id={`${cmd.id}-${field.name}`}
                            type="text"
                            className="mono"
                            dir="ltr"
                            maxLength={field.kind.len}
                            value={current.kind === "text" ? current.value : ""}
                            onChange={(e) =>
                              updateField(cmd.id, field.name, {
                                kind: "text",
                                value: e.target.value.slice(0, field.kind.type === "ascii_string" ? field.kind.len : 32),
                              })
                            }
                          />
                        )}

                        {(field.kind.type === "bool" || field.kind.type === "bit_flag") && (
                          <div className="segmented" role="group" aria-label={field.label}>
                            <button
                              type="button"
                              className="tab-btn"
                              aria-pressed={current.kind === "bool" && !current.value}
                              onClick={() =>
                                updateField(cmd.id, field.name, { kind: "bool", value: false })
                              }
                            >
                              {t.toggleOff}
                            </button>
                            <button
                              type="button"
                              className="tab-btn"
                              aria-pressed={current.kind === "bool" && current.value}
                              onClick={() =>
                                updateField(cmd.id, field.name, { kind: "bool", value: true })
                              }
                            >
                              {t.toggleOn}
                            </button>
                          </div>
                        )}

                        {field.kind.type === "enum" && (
                          <div className="segmented" role="group" aria-label={field.label}>
                            {Object.keys(field.kind.variants).map((variant) => (
                              <button
                                key={variant}
                                type="button"
                                className="tab-btn"
                                aria-pressed={current.kind === "enum" && current.value === variant}
                                onClick={() =>
                                  updateField(cmd.id, field.name, { kind: "enum", value: variant })
                                }
                              >
                                <LtrToken>{variant}</LtrToken>
                              </button>
                            ))}
                          </div>
                        )}

                        {field.kind.type === "color_rgb" && current.kind === "rgb" && (
                          <input
                            id={`${cmd.id}-${field.name}`}
                            type="color"
                            value={rgbToHex(current.value.r, current.value.g, current.value.b)}
                            onChange={(e) => {
                              const hex = e.target.value.replace("#", "");
                              updateField(cmd.id, field.name, {
                                kind: "rgb",
                                value: {
                                  r: parseInt(hex.slice(0, 2), 16),
                                  g: parseInt(hex.slice(2, 4), 16),
                                  b: parseInt(hex.slice(4, 6), 16),
                                },
                              });
                            }}
                          />
                        )}
                      </div>
                    );
                  })}
              </div>
            </section>
          ))}
        </div>

        <div className="control-group">
          <section className="panel">
            <div className="panel-header">
              <h2 className="section-heading">{t.deviceStateHeading}</h2>
            </div>
            <pre className="code-block code-block-compact">{JSON.stringify(deviceState, null, 2)}</pre>
          </section>

          {telemetry.length > 0 && (
            <section className="panel">
              <div className="panel-header">
                <h2 className="section-heading">{t.telemetryHeading}</h2>
              </div>
              <pre className="code-block code-block-compact">{JSON.stringify(telemetry, null, 2)}</pre>
            </section>
          )}

          <section className="panel">
            <div className="panel-header">
              <h2 className="section-heading">
                <BidiText text={t.wireMonitorHeading} />
              </h2>
            </div>
            {wireLog.length === 0 ? (
              <p className="section-note">—</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t.colCommand}</th>
                      <th>{t.txLabel}</th>
                      <th>{t.rxLabel}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {wireLog.map((row, idx) => (
                      <tr key={`${row.cmdId}-${idx}`}>
                        <td>
                          <LtrToken mono>{row.cmdId}</LtrToken>
                        </td>
                        <td>
                          <LtrToken mono>{row.txHex}</LtrToken>
                        </td>
                        <td>
                          <LtrToken mono>{row.rxHex}</LtrToken>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>

      <section className="panel">
        <div className="panel-header">
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <span className={`ws-dot ${wsConnected ? "live" : ""}`} aria-hidden="true" />
            <h2 className="section-heading">
              <BidiText text={t.wsBusHeading} />
            </h2>
          </div>
          {streamEvents.length > 0 && (
            <button type="button" className="btn" onClick={onClearStream}>
              {t.wsClear}
            </button>
          )}
        </div>
        {streamEvents.length === 0 ? (
          <p className="section-note">{t.wsEmpty}</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t.colKind}</th>
                  <th>{t.colPayload}</th>
                  <th>{t.colNote}</th>
                </tr>
              </thead>
              <tbody>
                {streamEvents.slice(0, 10).map((ev, idx) => (
                  <tr key={`${ev.kind}-${ev.hex}-${idx}`}>
                    <td>
                      <LtrToken mono>{ev.kind}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{ev.hex}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{ev.note}</LtrToken>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
