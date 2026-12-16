import { useEffect, useState } from "react";
import type { Translations } from "../i18n/translations";
import type {
  ActionLabelDto,
  CaptureSessionDto,
  FrameDecodeReport,
  HwSpec,
  InferenceReport,
  VerificationReport,
} from "../types";
import { api } from "../lib/api";
import { BidiText } from "../components/BidiText";
import { LtrToken } from "../components/LtrToken";
import { CheckCircleIcon, CopyIcon } from "../components/Icons";

interface ProtocolLabViewProps {
  t: Translations;
  report: InferenceReport | null;
  session: CaptureSessionDto | null;
  specYaml: string;
  activeVirtualId?: string;
  verification: VerificationReport | null;
  onSpecUpdated: (spec: HwSpec, yaml: string) => void;
  onAnnotated: (session: CaptureSessionDto, report: InferenceReport, yaml: string) => void;
  onVerified: (v: VerificationReport, state: Record<string, unknown>) => void;
  onGoCapture: () => void;
}

export function ProtocolLabView({
  t,
  report,
  session,
  specYaml,
  activeVirtualId,
  verification,
  onSpecUpdated,
  onAnnotated,
  onVerified,
  onGoCapture,
}: ProtocolLabViewProps) {
  const [selectedCmdIdx, setSelectedCmdIdx] = useState(0);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Live Editable YAML Workbench state
  const [editingYaml, setEditingYaml] = useState(false);
  const [yamlDraft, setYamlDraft] = useState(specYaml);
  const [yamlStatus, setYamlStatus] = useState<string | null>(null);
  const [yamlError, setYamlError] = useState<string | null>(null);

  // Live Hex Frame Dissector state
  const [decodeInput, setDecodeInput] = useState("");
  const [decodeResult, setDecodeResult] = useState<FrameDecodeReport | null>(null);
  const [decodeError, setDecodeError] = useState<string | null>(null);

  // Interactive Packet Annotator state
  const [annSeq, setAnnSeq] = useState<number>(0);
  const [annActionId, setAnnActionId] = useState("brightness");
  const [annValueRaw, setAnnValueRaw] = useState("50");
  const [annBusy, setAnnBusy] = useState(false);
  const [annError, setAnnError] = useState<string | null>(null);

  useEffect(() => {
    setYamlDraft(specYaml);
    setYamlStatus(null);
    setYamlError(null);
  }, [specYaml]);

  useEffect(() => {
    const firstCmd = report?.spec.commands[0];
    if (firstCmd) {
      setDecodeInput(firstCmd.template_hex);
      setDecodeResult(null);
      setDecodeError(null);
    }
  }, [report?.spec.device.id]);

  useEffect(() => {
    const firstTx = session?.packets.find((p) => p.direction === "host_to_device");
    if (firstTx) setAnnSeq(firstTx.seq);
  }, [session?.session_id]);

  if (!report) {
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

  const clampedIdx = Math.min(selectedCmdIdx, Math.max(0, report.commands.length - 1));
  const activeCmd = report.commands[clampedIdx];

  async function handleVerify() {
    if (!activeVirtualId) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await api.verifySpec(specYaml, activeVirtualId);
      onVerified(res.verification, res.device_state);
    } catch (e) {
      setVerifyError(e instanceof Error ? e.message : String(e));
    } finally {
      setVerifying(false);
    }
  }

  function handleCopyYaml() {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(specYaml);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  async function handleApplyYaml() {
    setYamlError(null);
    setYamlStatus(null);
    try {
      const res = await api.validateSpec(yamlDraft);
      onSpecUpdated(res.spec, res.spec_yaml);
      setYamlDraft(res.spec_yaml);
      setYamlStatus(t.yamlAppliedMsg);
      setEditingYaml(false);
    } catch (e) {
      setYamlError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleDecodeHex() {
    if (!decodeInput.trim()) return;
    setDecodeError(null);
    setDecodeResult(null);
    try {
      const res = await api.decodeFrame(specYaml, decodeInput);
      setDecodeResult(res.decoded);
    } catch (e) {
      setDecodeError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleAnnotateReinfer() {
    if (!session || !annActionId.trim()) return;
    setAnnBusy(true);
    setAnnError(null);
    try {
      const trimmed = annValueRaw.trim();
      let val: ActionLabelDto["value"];
      if (trimmed.toLowerCase() === "true" || trimmed.toLowerCase() === "false") {
        val = { kind: "toggle", value: trimmed.toLowerCase() === "true" };
      } else if (trimmed !== "" && !Number.isNaN(Number(trimmed))) {
        val = { kind: "slider", value: Number(trimmed) };
      } else {
        val = { kind: "text", value: trimmed };
      }
      const res = await api.annotateCapture(session, {
        [annSeq]: { action_id: annActionId.trim(), value: val },
      });
      onAnnotated(res.session, res.report, res.spec_yaml);
    } catch (e) {
      setAnnError(e instanceof Error ? e.message : String(e));
    } finally {
      setAnnBusy(false);
    }
  }

  return (
    <>
      <div className="metrics-strip">
        <div className="metric-cell">
          <span className="metric-label">{t.metricReencode}</span>
          <span className="metric-value">
            <LtrToken mono>{(report.overall_reencode_ratio * 100).toFixed(1)}%</LtrToken>
          </span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">{t.metricEntropy}</span>
          <span className="metric-value">
            <LtrToken mono>{report.entropy.variable_byte_entropy.toFixed(2)} b/B</LtrToken>
          </span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">{t.metricHandshake}</span>
          <span className="metric-value">
            <LtrToken mono>{report.spec.handshake.length}</LtrToken>
          </span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">{t.metricCommands}</span>
          <span className="metric-value">
            <LtrToken mono>
              {report.spec.commands.length} / {report.spec.telemetry.length} RX
            </LtrToken>
          </span>
        </div>
      </div>

      {activeCmd && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="section-heading">
              <BidiText text={t.heatmapHeading} />
            </h2>
              <p className="section-note">
                {t.checksumLabel}:{" "}
                <strong>
                  <LtrToken mono>
                    {activeCmd.checksum
                      ? activeCmd.checksum.algorithm.name ?? activeCmd.checksum.algorithm.kind.toUpperCase()
                      : t.checksumNone}
                  </LtrToken>
                </strong>{" "}
                — <LtrToken mono>{activeCmd.endpoint}</LtrToken>{" "}
                <LtrToken mono>({activeCmd.frame_len} B)</LtrToken>
              </p>
            </div>
          </div>

          <div className="tab-bar" role="tablist">
            {report.commands.map((cmd, idx) => (
              <button
                key={cmd.command_id}
                type="button"
                role="tab"
                className="tab-btn"
                aria-selected={idx === clampedIdx}
                onClick={() => setSelectedCmdIdx(idx)}
              >
                <LtrToken mono>
                  {cmd.command_id} ({cmd.reencode_matched}/{cmd.reencode_total})
                </LtrToken>
              </button>
            ))}
          </div>

          <div className="heatmap-strip">
            {activeCmd.heatmap.map((cell) => (
              <div key={cell.offset} className={`byte-cell role-${cell.role}`}>
                <span className="byte-offset">[{cell.offset.toString().padStart(2, "0")}]</span>
                <span className="byte-hex">0x{cell.sample_hex}</span>
                <span className="byte-tag" title={cell.field_name ?? cell.role}>
                  {cell.field_name ?? (cell.role === "constant" ? t.roleConstantShort : cell.role)}
                </span>
              </div>
            ))}
          </div>

          <div className="legend-row">
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-const-bg)", borderColor: "var(--role-const-border)" }} />
              {t.roleConstant}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-len-bg)", borderColor: "var(--role-len-border)" }} />
              {t.roleLengthField}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-var-bg)", borderColor: "var(--role-var-border)" }} />
              {t.roleVariable}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-seq-bg)", borderColor: "var(--role-seq-border)" }} />
              {t.roleCounter}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-chk-bg)", borderColor: "var(--role-chk-border)" }} />
              {t.roleChecksum}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "var(--role-trl-bg)", borderColor: "var(--role-trl-border)" }} />
              {t.roleTrailer}
            </span>
          </div>
        </section>
      )}

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="section-heading">
              <BidiText text={t.verifyHeading} />
            </h2>
            <p className="section-note">
              <BidiText text={t.verifyNote} />
            </p>
          </div>
          {activeVirtualId && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={verifying}
              onClick={handleVerify}
            >
              <CheckCircleIcon />
              {verifying ? t.verifying : t.runVerifyBtn}
            </button>
          )}
        </div>
        {verifyError && (
          <div role="alert" className="alert-banner" style={{ marginBottom: "0.75rem" }}>
            {verifyError}
          </div>
        )}
        {verification && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t.colCommand}</th>
                  <th>{t.txLabel}</th>
                  <th>{t.rxLabel}</th>
                  <th>{t.colAck}</th>
                </tr>
              </thead>
              <tbody>
                {verification.probes.map((p, i) => (
                  <tr key={`${p.command_id}-${i}`}>
                    <td>
                      <LtrToken mono>{p.description}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{p.tx_hex}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{p.rx_hex ?? "—"}</LtrToken>
                    </td>
                    <td>
                      <span className={`status-tag ${p.ack_matched ? "verified" : "danger"}`}>
                        {p.ack_matched ? t.badgeOk : t.badgeFail}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-header">
            <h2 className="section-heading">{t.hypothesesHeading}</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t.colField}</th>
                  <th>{t.colOffset}</th>
                  <th>{t.colConfidence}</th>
                  <th>{t.colRationale}</th>
                </tr>
              </thead>
              <tbody>
                {report.hypotheses.map((h, i) => (
                  <tr key={`${h.command_id}-${h.field_name}-${i}`}>
                    <td>
                      <LtrToken mono>{h.field_name}</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>[{h.offset}]</LtrToken>
                    </td>
                    <td>
                      <LtrToken mono>{h.confidence.toUpperCase()}</LtrToken>
                    </td>
                    <td>
                      <LtrToken>{h.rationale}</LtrToken>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="section-heading">
              <BidiText text={t.yamlHeading} />
            </h2>
            <div className="segmented">
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setEditingYaml((v) => !v);
                  setYamlDraft(specYaml);
                  setYamlError(null);
                }}
              >
                <BidiText text={t.editYamlBtn} />
              </button>
              {editingYaml && (
                <button type="button" className="btn btn-primary" onClick={() => void handleApplyYaml()}>
                  <BidiText text={t.applyYamlBtn} />
                </button>
              )}
              <button type="button" className="btn" onClick={handleCopyYaml}>
                <CopyIcon />
                <BidiText text={copied ? t.copied : t.copyYaml} />
              </button>
            </div>
          </div>
          {yamlError && (
            <div role="alert" className="alert-banner" style={{ marginBottom: "0.75rem" }}>
              {yamlError}
            </div>
          )}
          {yamlStatus && (
            <p className="section-note" style={{ marginBottom: "0.5rem" }}>
              <span className="status-tag verified">{yamlStatus}</span>
            </p>
          )}
          {editingYaml ? (
            <textarea
              dir="ltr"
              className="code-block yaml-editor"
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              aria-label={t.yamlHeading}
            />
          ) : (
            <pre className="code-block code-block-wrap">{specYaml}</pre>
          )}
        </section>
      </div>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="section-heading">
                <BidiText text={t.decodeHeading} />
              </h2>
              <p className="section-note">
                <BidiText text={t.decodeNote} />
              </p>
            </div>
          </div>
          <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.75rem" }}>
            <input
              type="text"
              className="mono"
              dir="ltr"
              style={{ flex: 1 }}
              value={decodeInput}
              onChange={(e) => setDecodeInput(e.target.value)}
              placeholder={t.decodePlaceholder}
              aria-label={t.decodeHeading}
            />
            <button type="button" className="btn btn-primary" onClick={() => void handleDecodeHex()}>
              {t.decodeBtn}
            </button>
          </div>
          {decodeError && (
            <div role="alert" className="alert-banner">
              {decodeError}
            </div>
          )}
          {decodeResult && (
            <div className="control-group">
              <div className="tag-row">
                <span className="spec-chip">
                  <LtrToken mono>
                    {decodeResult.matched_kind}:{decodeResult.matched_id}
                  </LtrToken>
                </span>
                <span className="spec-chip">
                  <LtrToken mono>{decodeResult.frame_len} B</LtrToken>
                </span>
                {decodeResult.checksum && (
                  <span
                    className={`status-tag ${decodeResult.checksum.valid ? "verified" : "danger"}`}
                  >
                    <BidiText
                      text={
                        decodeResult.checksum.valid
                          ? t.checksumValidLabel
                          : t.checksumInvalidLabel
                      }
                    />{" "}
                    <LtrToken mono>
                      ({decodeResult.checksum.algorithm}: {decodeResult.checksum.actual_hex}
                      {decodeResult.checksum.valid
                        ? ""
                        : ` != ${decodeResult.checksum.expected_hex}`}
                      )
                    </LtrToken>
                  </span>
                )}
              </div>
              <pre className="code-block code-block-compact">
                {JSON.stringify(decodeResult.fields, null, 2)}
              </pre>
            </div>
          )}
        </section>

        {session && session.packets.length > 0 && (
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="section-heading">
                  <BidiText text={t.annotatorHeading} />
                </h2>
                <p className="section-note">
                  <BidiText text={t.annotatorNote} />
                </p>
              </div>
            </div>
            <div className="control-group">
              <select
                value={annSeq}
                onChange={(e) => setAnnSeq(Number(e.target.value))}
                className="mono"
                dir="ltr"
                aria-label={t.annotatorHeading}
              >
                {session.packets
                  .filter((p) => p.direction === "host_to_device")
                  .slice(0, 20)
                  .map((p) => (
                    <option key={p.seq} value={p.seq}>
                      #{p.seq} [{p.endpoint}]{" "}
                      {p.payload
                        .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
                        .join(" ")}
                    </option>
                  ))}
              </select>
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <input
                  type="text"
                  value={annActionId}
                  onChange={(e) => setAnnActionId(e.target.value)}
                  placeholder={t.actionIdLabel}
                  style={{ flex: 1, minWidth: "130px" }}
                />
                <input
                  type="text"
                  value={annValueRaw}
                  onChange={(e) => setAnnValueRaw(e.target.value)}
                  placeholder={t.actionValueLabel}
                  style={{ flex: 1, minWidth: "130px" }}
                />
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={annBusy}
                  onClick={() => void handleAnnotateReinfer()}
                >
                  {t.annotateReinferBtn}
                </button>
              </div>
              {annError && (
                <div role="alert" className="alert-banner">
                  {annError}
                </div>
              )}
            </div>
          </section>
        )}
      </div>
    </>
  );
}
