import { useState } from "react";
import type { Translations } from "../i18n/translations";
import type { InferenceReport, VerificationReport } from "../types";
import { api } from "../lib/api";
import { LtrToken } from "../components/LtrToken";
import { CheckCircleIcon, CopyIcon } from "../components/Icons";

interface ProtocolLabViewProps {
  t: Translations;
  report: InferenceReport | null;
  specYaml: string;
  activeVirtualId?: string;
  verification: VerificationReport | null;
  onVerified: (v: VerificationReport, state: Record<string, unknown>) => void;
  onGoCapture: () => void;
}

export function ProtocolLabView({
  t,
  report,
  specYaml,
  activeVirtualId,
  verification,
  onVerified,
  onGoCapture,
}: ProtocolLabViewProps) {
  const [selectedCmdIdx, setSelectedCmdIdx] = useState(0);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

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
              <h2 className="section-heading">{t.heatmapHeading}</h2>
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
            <h2 className="section-heading">{t.verifyHeading}</h2>
            <p className="section-note">{t.verifyNote}</p>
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
            <h2 className="section-heading">{t.yamlHeading}</h2>
            <button type="button" className="btn" onClick={handleCopyYaml}>
              <CopyIcon />
              {copied ? t.copied : t.copyYaml}
            </button>
          </div>
          <pre className="code-block code-block-wrap">{specYaml}</pre>
        </section>
      </div>
    </>
  );
}
