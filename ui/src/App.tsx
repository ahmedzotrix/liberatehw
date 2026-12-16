import { useEffect, useState } from "react";
import { TRANSLATIONS, type Lang } from "./i18n/translations";
import type {
  CaptureSessionDto,
  HostDevicesResponse,
  HwSpec,
  InferenceReport,
  StreamEvent,
  VerificationReport,
  VirtualDeviceInfo,
} from "./types";
import { api } from "./lib/api";
import type { ActiveBrowserDevice } from "./lib/webHardware";
import { BrandCircuitIcon, ICON_MAP } from "./components/Icons";
import { BidiText } from "./components/BidiText";
import { LtrToken } from "./components/LtrToken";
import { CaptureView } from "./views/CaptureView";
import { ProtocolLabView } from "./views/ProtocolLabView";
import { LiveControllerView } from "./views/LiveControllerView";
import { CodegenView } from "./views/CodegenView";
import { TwinRegistryView } from "./views/TwinRegistryView";

type PageId = "capture" | "lab" | "controller" | "codegen" | "twin";

export function App() {
  const [lang, setLang] = useState<Lang>(() => {
    const param = new URLSearchParams(window.location.search).get("lang");
    return param === "en" ? "en" : "ar";
  });
  const [page, setPage] = useState<PageId>("capture");

  const [virtualDevices, setVirtualDevices] = useState<VirtualDeviceInfo[]>([]);
  const [hostDevices, setHostDevices] = useState<HostDevicesResponse | null>(null);

  const [activeVirtualId, setActiveVirtualId] = useState<string | undefined>(undefined);
  const [session, setSession] = useState<CaptureSessionDto | null>(null);
  const [activeHardware, setActiveHardware] = useState<ActiveBrowserDevice | null>(null);
  const [report, setReport] = useState<InferenceReport | null>(null);
  const [spec, setSpec] = useState<HwSpec | null>(null);
  const [specYaml, setSpecYaml] = useState<string>("");
  const [deviceState, setDeviceState] = useState<Record<string, unknown>>({});
  const [verification, setVerification] = useState<VerificationReport | null>(null);
  const [streamEvents, setStreamEvents] = useState<StreamEvent[]>([]);
  const [wsConnected, setWsConnected] = useState(false);

  const t = TRANSLATIONS[lang];

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.documentElement.scrollLeft = 0;
    document.body.scrollLeft = 0;
    window.scrollTo(0, 0);
  }, [lang]);

  useEffect(() => {
    document.documentElement.scrollLeft = 0;
    document.body.scrollLeft = 0;
    window.scrollTo(0, 0);
  }, [page]);

  useEffect(() => {
    void api.getVirtualDevices().then(setVirtualDevices).catch(() => {});
    void api.getHostDevices().then(setHostDevices).catch(() => {});
  }, []);

  useEffect(() => {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/stream`;
    let socket: WebSocket | null = null;
    let closed = false;
    let reconnectTimer: number | null = null;

    function connect() {
      if (closed) return;
      try {
        socket = new WebSocket(wsUrl);
        socket.onopen = () => {
          if (!closed) setWsConnected(true);
        };
        socket.onclose = () => {
          if (!closed) {
            setWsConnected(false);
            reconnectTimer = window.setTimeout(connect, 2500);
          }
        };
        socket.onerror = () => {
          socket?.close();
        };
        socket.onmessage = (ev) => {
          try {
            const parsed = JSON.parse(String(ev.data)) as StreamEvent;
            if (parsed && typeof parsed.hex === "string") {
              setStreamEvents((prev) => [parsed, ...prev.slice(0, 24)]);
            }
          } catch {
            // Ignore malformed stream frames.
          }
        };
      } catch {
        setWsConnected(false);
      }
    }

    connect();
    return () => {
      closed = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, []);

  const navItems: Array<{ id: PageId; label: string }> = [
    { id: "capture", label: t.navCapture },
    { id: "lab", label: t.navLab },
    { id: "controller", label: t.navController },
    { id: "codegen", label: t.navCodegen },
    { id: "twin", label: t.navTwin },
  ];

  const pageMeta: Record<PageId, { title: string; subtitle: string }> = {
    capture: { title: t.captureTitle, subtitle: t.captureSubtitle },
    lab: { title: t.labTitle, subtitle: t.labSubtitle },
    controller: { title: t.controllerTitle, subtitle: t.controllerSubtitle },
    codegen: { title: t.codegenTitle, subtitle: t.codegenSubtitle },
    twin: { title: t.twinTitle, subtitle: t.twinSubtitle },
  };

  function handleCaptured(
    deviceId: string | undefined,
    newReport: InferenceReport,
    yaml: string,
    state: Record<string, unknown>,
    capturedSession?: CaptureSessionDto
  ) {
    setActiveVirtualId(deviceId);
    setSession(capturedSession ?? null);
    setReport(newReport);
    setSpec(newReport.spec);
    setSpecYaml(yaml);
    setDeviceState(state);
    setVerification(null);
    setPage("lab");
  }

  function handleSpecUpdated(newSpec: HwSpec, newYaml: string) {
    setSpec(newSpec);
    setSpecYaml(newYaml);
    setReport((prev) => (prev ? { ...prev, spec: newSpec } : prev));
  }

  function handleLoadRegistrySpec(loadedSpec: HwSpec, serialized: string) {
    setActiveVirtualId(undefined);
    setSession(null);
    setSpec(loadedSpec);
    setSpecYaml(serialized);
    setReport(null);
    setVerification(null);
    setDeviceState({});
    setPage("controller");
  }

  return (
    <div className="studio-shell">
      <aside className="studio-rail" aria-label={t.ariaWorkspaceNav}>
        <div className="studio-rail-inner">
          <div className="brand-header">
          <div className="brand-mark">
            <BrandCircuitIcon />
          </div>
          <div>
            <div className="brand-title">
              <LtrToken>LiberateHW</LtrToken>
            </div>
            <div className="brand-version">
              <LtrToken mono>v2.0.0 · .hwspec 1.0</LtrToken>
            </div>
          </div>
        </div>

        <nav aria-label={t.ariaStudioViews}>
          <ul className="nav-list">
            {navItems.map((item) => {
              const Icon = ICON_MAP[item.id];
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    className="nav-btn"
                    aria-current={page === item.id ? "page" : undefined}
                    onClick={() => setPage(item.id)}
                  >
                    <Icon />
                    <span>{item.label}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="rail-footer">
          <div className="active-device-pill">
            <span className="label">{t.activeDevice}</span>
            <span className="name">{spec ? spec.device.name : t.noDeviceLoaded}</span>
          </div>

            <div className="lang-switch" role="group" aria-label={t.ariaLanguage}>
              <button
                type="button"
                className="lang-btn"
                aria-pressed={lang === "ar"}
                onClick={() => setLang("ar")}
              >
                العربية
              </button>
              <button
                type="button"
                className="lang-btn"
                aria-pressed={lang === "en"}
                onClick={() => setLang("en")}
              >
                English
              </button>
            </div>
          </div>
        </div>
      </aside>

      <main className="studio-main">
        <header className="topbar">
          <div className="topbar-title-group">
            <h1 className="page-title">
              <BidiText text={pageMeta[page].title} />
            </h1>
            <p className="page-subtitle">
              <BidiText text={pageMeta[page].subtitle} />
            </p>
          </div>
          <div className="status-strip">
            <span className="status-tag">
              <span className={`ws-dot ${wsConnected ? "live" : ""}`} aria-hidden="true" />
              {wsConnected ? t.wsConnected : t.wsDisconnected}
            </span>
            <span className="status-tag">{t.statusEngineReady}</span>
            {spec && (
              <span className={`status-tag ${verification?.verified ? "verified" : ""}`}>
                {verification?.verified ? t.statusVerified : t.statusUnverified}
              </span>
            )}
          </div>
        </header>

        <div className="workspace-content">
          {page === "capture" && (
            <CaptureView
              t={t}
              virtualDevices={virtualDevices}
              hostDevices={hostDevices}
              activeHardware={activeHardware}
              onHardwareChange={setActiveHardware}
              onCaptured={handleCaptured}
            />
          )}
          {page === "lab" && (
            <ProtocolLabView
              t={t}
              report={report}
              session={session}
              specYaml={specYaml}
              activeVirtualId={activeVirtualId}
              verification={verification}
              onSpecUpdated={handleSpecUpdated}
              onAnnotated={(newSess, newRep, newYaml) => {
                setSession(newSess);
                setReport(newRep);
                setSpec(newRep.spec);
                setSpecYaml(newYaml);
              }}
              onVerified={(v, st) => {
                setVerification(v);
                setDeviceState(st);
              }}
              onGoCapture={() => setPage("capture")}
            />
          )}
          {page === "controller" && (
            <LiveControllerView
              t={t}
              spec={spec}
              specYaml={specYaml}
              activeVirtualId={activeVirtualId}
              activeHardware={activeHardware}
              deviceState={deviceState}
              streamEvents={streamEvents}
              wsConnected={wsConnected}
              onClearStream={() => setStreamEvents([])}
              onStateChange={setDeviceState}
              onGoCapture={() => setPage("capture")}
            />
          )}
          {page === "codegen" && (
            <CodegenView
              t={t}
              spec={spec}
              specYaml={specYaml}
              onGoCapture={() => setPage("capture")}
            />
          )}
          {page === "twin" && (
            <TwinRegistryView
              t={t}
              spec={spec}
              specYaml={specYaml}
              onLoadRegistrySpec={handleLoadRegistrySpec}
            />
          )}
        </div>
      </main>
    </div>
  );
}
