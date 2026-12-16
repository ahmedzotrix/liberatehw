import { useEffect, useState } from "react";
import type { Translations } from "../i18n/translations";
import type { HwSpec, RegistryEntry, RegistryMatchItem, TwinMetrics, TwinProtocol } from "../types";
import { api } from "../lib/api";
import { BidiText } from "../components/BidiText";
import { LtrToken } from "../components/LtrToken";

interface TwinRegistryViewProps {
  t: Translations;
  spec: HwSpec | null;
  specYaml: string;
  onLoadRegistrySpec: (spec: HwSpec, yaml: string) => void;
}

export function TwinRegistryView({
  t,
  spec,
  specYaml,
  onLoadRegistrySpec,
}: TwinRegistryViewProps) {
  const [running, setRunning] = useState(false);
  const [protocol, setProtocol] = useState<TwinProtocol>("udp");
  const [runningProtocol, setRunningProtocol] = useState<TwinProtocol>("udp");
  const [bindAddr, setBindAddr] = useState<string>("");
  const [metrics, setMetrics] = useState<TwinMetrics | null>(null);
  const [twinState, setTwinState] = useState<Record<string, unknown>>({});
  const [chaos, setChaos] = useState({
    seed: 42,
    latency_ms: 0,
    drop_rate: 0,
    corrupt_checksum_rate: 0,
  });
  const [probeHex, setProbeHex] = useState("");
  const [probeReply, setProbeReply] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [entries, setEntries] = useState<RegistryEntry[]>([]);
  const [hostMatches, setHostMatches] = useState<RegistryMatchItem[] | null>(null);

  useEffect(() => {
    void api
      .getTwinStatus()
      .then((st) => {
        if (st.running) {
          setRunning(true);
          if (st.protocol) {
            setProtocol(st.protocol);
            setRunningProtocol(st.protocol);
          }
          setBindAddr(st.bind_addr ?? "");
          setMetrics(st.metrics ?? null);
          setTwinState(st.state ?? {});
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    let active = true;
    void api
      .getRegistry(query)
      .then((res) => {
        if (active) setEntries(res.entries);
      })
      .catch(() => {
        if (active) setEntries([]);
      });
    return () => {
      active = false;
    };
  }, [query]);

  async function handleStartTwin() {
    if (!specYaml) return;
    setError(null);
    try {
      const res = await api.startTwin(specYaml, chaos, protocol);
      setRunning(res.running);
      setRunningProtocol(res.protocol ?? protocol);
      setBindAddr(res.bind_addr);
      setMetrics(res.metrics);
      setTwinState(res.state);
      if (spec?.handshake[0]) {
        setProbeHex(spec.handshake[0].tx_hex);
      } else if (spec?.commands[0]) {
        setProbeHex(spec.commands[0].template_hex);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleStopTwin() {
    await api.stopTwin();
    setRunning(false);
    setBindAddr("");
  }

  async function handleApplyChaos() {
    setError(null);
    try {
      await api.updateTwinChaos(chaos);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleProbe() {
    if (!probeHex.trim()) return;
    setError(null);
    try {
      const res = await api.probeTwin(probeHex);
      setMetrics(res.metrics);
      setTwinState(res.state);
      setProbeReply(res.rx_hex ?? t.probeDropped);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleMatchHost() {
    setError(null);
    try {
      const res = await api.matchRegistry();
      setHostMatches(res.matches);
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

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="section-heading">
              <BidiText text={t.twinHeading} />
            </h2>
            <p className="section-note">
              <BidiText text={t.twinNote} />
            </p>
          </div>
          <div className="segmented">
            {!running ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={!specYaml}
                onClick={handleStartTwin}
              >
                {t.startTwin}
              </button>
            ) : (
              <button type="button" className="btn btn-danger" onClick={handleStopTwin}>
                {t.stopTwin}
              </button>
            )}
          </div>
        </div>

        <div className="split-grid">
          <div className="control-group">
            <div className="field-control">
              <div className="field-control-head">
                <span>{t.twinProtocolLabel}</span>
                <LtrToken mono>{protocol.toUpperCase()}</LtrToken>
              </div>
              <div className="segmented" role="group" aria-label={t.twinProtocolLabel}>
                {(["udp", "tcp", "usbip"] as TwinProtocol[]).map((proto) => (
                  <button
                    key={proto}
                    type="button"
                    className="tab-btn"
                    disabled={running}
                    aria-pressed={protocol === proto}
                    onClick={() => setProtocol(proto)}
                  >
                    <LtrToken mono>{proto === "usbip" ? "USB/IP v1.1.1" : proto.toUpperCase()}</LtrToken>
                  </button>
                ))}
              </div>
            </div>

            <div className="field-control">
              <div className="field-control-head">
                <label htmlFor="chaos-latency">{t.latencyLabel}</label>
                <LtrToken mono>{chaos.latency_ms} ms</LtrToken>
              </div>
              <input
                id="chaos-latency"
                type="range"
                min={0}
                max={500}
                step={10}
                value={chaos.latency_ms}
                onChange={(e) => setChaos({ ...chaos, latency_ms: Number(e.target.value) })}
              />
            </div>

            <div className="field-control">
              <div className="field-control-head">
                <label htmlFor="chaos-drop">{t.dropRateLabel}</label>
                <LtrToken mono>{Math.round(chaos.drop_rate * 100)}%</LtrToken>
              </div>
              <input
                id="chaos-drop"
                type="range"
                min={0}
                max={100}
                step={5}
                value={Math.round(chaos.drop_rate * 100)}
                onChange={(e) => setChaos({ ...chaos, drop_rate: Number(e.target.value) / 100 })}
              />
            </div>

            <div className="field-control">
              <div className="field-control-head">
                <label htmlFor="chaos-corrupt">{t.corruptRateLabel}</label>
                <LtrToken mono>{Math.round(chaos.corrupt_checksum_rate * 100)}%</LtrToken>
              </div>
              <input
                id="chaos-corrupt"
                type="range"
                min={0}
                max={100}
                step={5}
                value={Math.round(chaos.corrupt_checksum_rate * 100)}
                onChange={(e) =>
                  setChaos({ ...chaos, corrupt_checksum_rate: Number(e.target.value) / 100 })
                }
              />
            </div>

            <div className="field-control">
              <div className="field-control-head">
                <label htmlFor="chaos-seed">{t.seedLabel}</label>
                <LtrToken mono>{chaos.seed}</LtrToken>
              </div>
              <div className="segmented">
                <input
                  id="chaos-seed"
                  type="number"
                  value={chaos.seed}
                  onChange={(e) => setChaos({ ...chaos, seed: Number(e.target.value) })}
                />
                <button type="button" className="btn" disabled={!running} onClick={handleApplyChaos}>
                  {t.applyChaos}
                </button>
              </div>
            </div>
          </div>

          <div className="control-group">
            {running && (
              <div className="field-control">
                <span className="metric-label">{t.bindAddrLabel}</span>
                <strong>
                  <LtrToken mono>{runningProtocol}://{bindAddr}</LtrToken>
                </strong>
                {runningProtocol === "usbip" && (
                  <p className="section-note" style={{ marginTop: "0.35rem" }}>
                    {t.twinUsbipHint}{" "}
                    <LtrToken mono>usbip attach -r 127.0.0.1 -b 1-1</LtrToken>
                  </p>
                )}
                <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
                  <input
                    type="text"
                    className="mono"
                    dir="ltr"
                    style={{ flex: 1 }}
                    value={probeHex}
                    onChange={(e) => setProbeHex(e.target.value)}
                    placeholder="AA 55 00 48 49"
                  />
                  <button type="button" className="btn btn-primary" onClick={handleProbe}>
                    {t.sendProbe}
                  </button>
                </div>
                {probeReply && (
                  <p className="section-note" style={{ marginTop: "0.35rem" }}>
                    RX: <LtrToken mono>{probeReply}</LtrToken>
                  </p>
                )}
              </div>
            )}

            <pre className="code-block">
              {JSON.stringify({ metrics, state: twinState }, null, 2)}
            </pre>
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="section-heading">
            <BidiText text={t.registryHeading} />
          </h2>
          <div className="segmented">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t.registrySearchPlaceholder}
              style={{ minWidth: "290px" }}
            />
            <button type="button" className="btn" onClick={() => void handleMatchHost()}>
              <BidiText text={t.matchHostBtn} />
            </button>
          </div>
        </div>
        {hostMatches !== null && (
          <div style={{ marginBottom: "0.85rem" }}>
            {hostMatches.length === 0 ? (
              <p className="section-note">{t.matchNoneFound}</p>
            ) : (
              <div className="tag-row">
                {hostMatches.map((m, idx) => (
                  <button
                    key={`${m.entry.spec.device.id}-${idx}`}
                    type="button"
                    className="btn btn-primary"
                    onClick={() =>
                      onLoadRegistrySpec(m.entry.spec, JSON.stringify(m.entry.spec, null, 2))
                    }
                  >
                    <LtrToken mono>
                      {m.vendor_id.toString(16).padStart(4, "0").toUpperCase()}:
                      {m.product_id.toString(16).padStart(4, "0").toUpperCase()} →{" "}
                      {m.entry.spec.device.id}
                    </LtrToken>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
        {entries.length === 0 ? (
          <p className="section-note">{t.noneDetected}</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t.colId}</th>
                  <th>{t.colDevice}</th>
                  <th>{t.colTransport}</th>
                  <th>{t.colCommandsCount}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.spec.device.id}>
                    <td>
                      <LtrToken mono>{entry.spec.device.id}</LtrToken>
                    </td>
                    <td>
                      <strong>{entry.spec.device.name}</strong> — {entry.spec.device.vendor}
                    </td>
                    <td>
                      <LtrToken mono>{entry.spec.device.transport.toUpperCase()}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{entry.spec.commands.length}</LtrToken>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        onClick={() =>
                          onLoadRegistrySpec(entry.spec, JSON.stringify(entry.spec, null, 2))
                        }
                      >
                        {t.loadSpecBtn}
                      </button>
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
