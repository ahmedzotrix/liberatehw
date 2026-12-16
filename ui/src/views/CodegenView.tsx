import { useEffect, useState } from "react";
import type { Translations } from "../i18n/translations";
import type { GeneratedBundle, HwSpec } from "../types";
import { api } from "../lib/api";
import { LtrToken } from "../components/LtrToken";
import { CopyIcon, DownloadIcon } from "../components/Icons";

interface CodegenViewProps {
  t: Translations;
  spec: HwSpec | null;
  specYaml: string;
  onGoCapture: () => void;
}

export function CodegenView({ t, spec, specYaml, onGoCapture }: CodegenViewProps) {
  const [bundle, setBundle] = useState<GeneratedBundle | null>(null);
  const [activeIdx, setActiveIdx] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  async function runCompile() {
    if (!specYaml) return;
    setError(null);
    try {
      const b = await api.compileSpec(specYaml, "all");
      setBundle(b);
      setActiveIdx(0);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    void runCompile();
  }, [specYaml]);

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

  const activeFile = bundle?.files[Math.min(activeIdx, Math.max(0, (bundle?.files.length ?? 1) - 1))];

  function handleCopy() {
    if (!activeFile) return;
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(activeFile.content);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="section-heading">
            <LtrToken>{spec.device.name}</LtrToken> —{" "}
            <LtrToken mono>{bundle?.files.length ?? 0}</LtrToken> {t.filesLabel}
          </h2>
          <p className="section-note">{t.codegenSubtitle}</p>
        </div>
        <div className="segmented">
          <button type="button" className="btn" onClick={runCompile}>
            {t.compileAll}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void api.downloadZip(specYaml, spec.device.id)}
          >
            <DownloadIcon />
            {t.downloadZip}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="alert-banner" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}

      {bundle && (
        <>
          <div className="tab-bar" role="tablist">
            {bundle.files.map((f, idx) => (
              <button
                key={f.path}
                type="button"
                role="tab"
                className="tab-btn"
                aria-selected={idx === activeIdx}
                onClick={() => setActiveIdx(idx)}
              >
                <LtrToken mono>{f.path}</LtrToken>
              </button>
            ))}
          </div>

          {activeFile && (
            <div>
              <div className="panel-header" style={{ marginBottom: "0.5rem" }}>
                <LtrToken mono>{activeFile.path}</LtrToken>
                <button type="button" className="btn" onClick={handleCopy}>
                  <CopyIcon />
                  {copied ? t.copied : t.copyCode}
                </button>
              </div>
              <pre className="code-block">{activeFile.content}</pre>
            </div>
          )}
        </>
      )}
    </section>
  );
}
