export type Lang = "ar" | "en";

export interface Translations {
  appName: string;
  ariaWorkspaceNav: string;
  ariaStudioViews: string;
  ariaLanguage: string;
  navCapture: string;
  navLab: string;
  navController: string;
  navCodegen: string;
  navTwin: string;
  activeDevice: string;
  noDeviceLoaded: string;
  statusEngineReady: string;
  statusVerified: string;
  statusUnverified: string;
  // Capture page
  captureTitle: string;
  captureSubtitle: string;
  simulatorsHeading: string;
  simulatorsNote: string;
  simulatorDescriptions: Record<string, string>;
  runGuidedCapture: string;
  capturing: string;
  importHeading: string;
  importNote: string;
  chooseFile: string;
  webHardwareHeading: string;
  webHardwareNote: string;
  connectWebBle: string;
  connectWebUsb: string;
  connectWebSerial: string;
  disconnectHw: string;
  hwConnectedLabel: string;
  hostDevicesHeading: string;
  usbDevicesLabel: string;
  serialPortsLabel: string;
  colVidPid: string;
  colProduct: string;
  usbPeripheralFallback: string;
  noneDetected: string;
  hostCapabilitiesLabel: string;
  capAvailable: string;
  capUnavailable: string;
  // Protocol Lab
  labTitle: string;
  labSubtitle: string;
  emptyLabTitle: string;
  emptyLabBody: string;
  goToCapture: string;
  metricReencode: string;
  metricEntropy: string;
  metricHandshake: string;
  metricCommands: string;
  heatmapHeading: string;
  checksumLabel: string;
  checksumNone: string;
  roleConstant: string;
  roleConstantShort: string;
  roleLengthField: string;
  roleVariable: string;
  roleCounter: string;
  roleChecksum: string;
  roleTrailer: string;
  hypothesesHeading: string;
  colCommand: string;
  colField: string;
  colOffset: string;
  colConfidence: string;
  colRationale: string;
  colAck: string;
  badgeOk: string;
  badgeFail: string;
  verifyHeading: string;
  verifyNote: string;
  runVerifyBtn: string;
  verifying: string;
  yamlHeading: string;
  copyYaml: string;
  copied: string;
  editYamlBtn: string;
  applyYamlBtn: string;
  yamlAppliedMsg: string;
  decodeHeading: string;
  decodeNote: string;
  decodeBtn: string;
  decodePlaceholder: string;
  checksumValidLabel: string;
  checksumInvalidLabel: string;
  annotatorHeading: string;
  annotatorNote: string;
  annotateReinferBtn: string;
  actionIdLabel: string;
  actionValueLabel: string;
  // Controller
  controllerTitle: string;
  controllerSubtitle: string;
  sendCommand: string;
  toggleOn: string;
  toggleOff: string;
  deviceStateHeading: string;
  wireMonitorHeading: string;
  telemetryHeading: string;
  txLabel: string;
  rxLabel: string;
  wsBusHeading: string;
  wsConnected: string;
  wsDisconnected: string;
  wsClear: string;
  wsEmpty: string;
  colKind: string;
  colPayload: string;
  colNote: string;
  // Codegen
  codegenTitle: string;
  codegenSubtitle: string;
  filesLabel: string;
  downloadZip: string;
  copyCode: string;
  compileAll: string;
  // Twin & Registry
  twinTitle: string;
  twinSubtitle: string;
  twinHeading: string;
  twinNote: string;
  startTwin: string;
  stopTwin: string;
  applyChaos: string;
  sendProbe: string;
  probeDropped: string;
  latencyLabel: string;
  dropRateLabel: string;
  corruptRateLabel: string;
  seedLabel: string;
  bindAddrLabel: string;
  twinProtocolLabel: string;
  twinUsbipHint: string;
  registryHeading: string;
  registrySearchPlaceholder: string;
  colId: string;
  colDevice: string;
  colTransport: string;
  colCommandsCount: string;
  loadSpecBtn: string;
  matchHostBtn: string;
  matchNoneFound: string;
}

export const TRANSLATIONS: Record<Lang, Translations> = {
  ar: {
    appName: "LiberateHW Studio",
    ariaWorkspaceNav: "التنقل في مساحة العمل",
    ariaStudioViews: "شاشات الاستوديو",
    ariaLanguage: "اختيار اللغة",
    navCapture: "الالتقاط والاستكشاف",
    navLab: "مختبر البروتوكول",
    navController: "لوحة التحكم الحية",
    navCodegen: "توليد الكود والتصدير",
    navTwin: "التوأم الافتراضي والسجل",
    activeDevice: "الجهاز النشط",
    noDeviceLoaded: "لم يُحمَّل جهاز بعد",
    statusEngineReady: "المحرك جاهز",
    statusVerified: "تم التحقق الآمن",
    statusUnverified: "بانتظار التحقق",
    captureTitle: "الالتقاط الموجّه واستكشاف الأجهزة",
    captureSubtitle:
      "التقط حزم جهاز محاكى فوراً، أو استورد ملفات \u2066USBPcap\u2069 و \u2066Android btsnoop\u2069، أو اربط جهازاً حقيقياً عبر \u2066WebUSB\u2069 و \u2066WebBluetooth\u2069.",
    simulatorsHeading: "أجهزة محاكاة مغلقة مدمجة (اختبار فوري)",
    simulatorsNote:
      "كل جهاز هنا يحمل بروتوكولاً ثنائياً مغلقاً وحقيقياً (\u2066CRC-16, CRC-8, XOR-8, Sum-8, Fletcher-16, TLV\u2069) يُعامَل كصندوق أسود بالكامل.",
    simulatorDescriptions: {
      "luminaglow-lamp":
        "مصباح بلوتوث ذكي بمصافحة تهيئة من خطوتين، وأوامر منفصلة للطاقة والسطوع والألوان ودرجة الحرارة اللونية (\u2066u16 BE\u2069) محمي بـ \u2066CRC-16/MODBUS\u2069.",
      "kryptonpad-kbd":
        "لوحة مفاتيح ماكرو \u2066USB HID\u2069 بإطار حالة موحد من \u20668 B\u2069 مع عداد تسلسلي و\u20663\u2069 أعلام بتّية مضغوطة وقائمة ملفات تعريف و \u2066XOR-8\u2069.",
      "aurascale-ble":
        "ميزان بلوتوث ذكي يبث قراءات تليميتري فورية عبر \u2066BLE GATT\u2069 (الوزن بدقة \u20660.01 kg\u2069 والبطارية وعلم الاستقرار) محمية بـ \u2066Sum-8\u2069.",
      "breezenet-ac":
        "مكيف شبكة محلية \u2066LAN UDP\u2069 بترميز حرارة مزاح (\u206616..30 °C\u2069) وسرعات مروحة ومفتاح تأرجح محمي بخوارزمية \u2066Fletcher\u201116\u2069.",
      "novaring-tlv":
        "خاتم استشعار حيوي عبر \u2066BLE GATT\u2069 بإطارات متغيّرة الطول (\u2066TLV Length-Prefix\u2069) مع أنماط اهتزاز ومعدل عينات (\u2066u16\u00A0LE\u2069) ولون \u2066RGB\u2069 وتليميتري نبض محمي بـ \u2066CRC-8/MAXIM-DOW\u2069.",
      "voltpulse-uart":
        "جهاز قياس طاقة مخبري عبر \u2066Serial/UART\u2069 بحقول عشرية \u2066Float32\u00A0(LE)\u2069 ووسوم نصية \u2066ASCII\u2069 وتليميتري جهد وتيار محمي بـ \u2066CRC-16/XMODEM\u2069.",
    },
    runGuidedCapture: "بدء الالتقاط والاستنتاج",
    capturing: "جارٍ التحليل...",
    importHeading: "استيراد ملفات الالتقاط الحقيقية",
    importNote:
      "يدعم ملفات \u2066Wireshark .pcapng\u2069 و \u2066USBPcap / usbmon .pcap\u2069 و \u2066Android btsnoop_hci.log\u2069 و \u2066Saleae Logic .csv\u2069 و \u2066.hwcap\u2069 و \u2066.jsonl\u2069 مع فحص تلقائي لإنتروبيا التشفير.",
    chooseFile: "اختيار ملف التقاط",
    webHardwareHeading: "اتصال وتحكم مباشر بالهاردوير من المتصفح",
    webHardwareNote:
      "اربط جهازك الحقيقي عبر \u2066WebBluetooth\u2069 أو \u2066WebUSB\u2069 أو \u2066WebSerial\u2069 في \u2066Chrome\u2069 و \u2066Edge\u2069 لإرسال أوامر محمية بحارس \u2066Zero-Brick\u2069 مباشرة من لوحة التحكم.",
    connectWebBle: "ربط \u2066WebBluetooth\u2069",
    connectWebUsb: "ربط \u2066WebUSB\u2069",
    connectWebSerial: "ربط \u2066WebSerial\u2069",
    disconnectHw: "قطع الاتصال",
    hwConnectedLabel: "هاردوير متصل:",
    hostDevicesHeading: "المنافذ والأجهزة المتصلة حالياً بالنظام",
    usbDevicesLabel: "أجهزة \u2066USB\u2069 المرصودة",
    serialPortsLabel: "منافذ \u2066Serial / UART\u2069",
    colVidPid: "معرّف \u2066VID:PID\u2069",
    colProduct: "اسم الجهاز",
    usbPeripheralFallback: "جهاز USB طرفي",
    noneDetected: "لم يُرصد أي جهاز",
    hostCapabilitiesLabel: "أدوات الالتقاط المتاحة على النظام",
    capAvailable: "متاح",
    capUnavailable: "غير مثبّت",
    labTitle: "مختبر تحليل البروتوكول وخريطة البايتات",
    labSubtitle:
      "خريطة حرارية دلالية لكل بايت، كشف معادلات الـ \u2066Checksum\u2069 والإنتروبيا، وتحقق حي محمي بحارس \u2066Zero-Brick\u2069.",
    emptyLabTitle: "لا يوجد بروتوكول محلَّل بعد",
    emptyLabBody:
      "انتقل إلى شاشة الالتقاط واختر أحد الأجهزة المحاكاة أو ارفع ملف التقاط لتشغيل محرك الاستنتاج الرياضي.",
    goToCapture: "الانتقال للالتقاط",
    metricReencode: "دقة إعادة التشفير",
    metricEntropy: "إنتروبيا المتغيرات",
    metricHandshake: "خطوات \u2066Handshake\u2069",
    metricCommands: "الأوامر المستنتجة",
    heatmapHeading: "خريطة البايتات الدلالية (\u2066Byte-Diff Heatmap\u2069)",
    checksumLabel: "خوارزمية التحقق",
    checksumNone: "غير مرصودة",
    roleConstant: "ثابت (\u2066Header/Opcode\u2069)",
    roleConstantShort: "ثابت",
    roleLengthField: "حقل الطول (\u2066Length\u2069)",
    roleVariable: "حقل متغيّر",
    roleCounter: "عداد تسلسلي",
    roleChecksum: "\u2066Checksum / CRC\u2069",
    roleTrailer: "نهاية الإطار",
    hypothesesHeading: "جدول الفرضيات المستنتجة ومبرراتها الرياضية",
    colCommand: "الأمر",
    colField: "الحقل",
    colOffset: "الموضع",
    colConfidence: "الثقة",
    colRationale: "التحليل الرياضي",
    colAck: "الاستجابة",
    badgeOk: "ناجح",
    badgeFail: "فشل",
    verifyHeading: "التحقق الحي الآمن (\u2066Zero-Brick Active Verification\u2069)",
    verifyNote:
      "يختبر فقط قيماً وسطية داخل النطاق المرصود بعد تمرير كل حزمة على حارس منع أوامر \u2066DFU\u2069 و \u2066Bootloader\u2069.",
    runVerifyBtn: "تشغيل التحقق الآمن",
    verifying: "جارٍ التحقق...",
    yamlHeading: "محرّر المواصفات المعياري الحي (\u2066.hwspec v1\u2069)",
    copyYaml: "نسخ \u2066YAML\u2069",
    copied: "تم النسخ",
    editYamlBtn: "تعديل \u2066YAML\u2069",
    applyYamlBtn: "تحقق وتطبيق التعديلات",
    yamlAppliedMsg: "تم التحقق من المخطط وتحديث الاستوديو بنجاح.",
    decodeHeading: "مفكّك الحزم الثنائية الحي (\u2066Hex Frame Dissector\u2069)",
    decodeNote:
      "ألصق أي حزمة \u2066Hex\u2069 ملتقطة من السلك لفك جميع حقولها فوراً وتشخيص صحة الـ \u2066Checksum\u2069 (حتى لو كان تالفاً).",
    decodeBtn: "فك الحزمة",
    decodePlaceholder: "7E 01 00 00 A0 40 ...",
    checksumValidLabel: "\u2066Checksum\u2069 مطابق",
    checksumInvalidLabel: "\u2066Checksum\u2069 تالف",
    annotatorHeading: "مُوسِّم الحزم التفاعلي (\u2066Packet Annotator\u2069)",
    annotatorNote:
      "أضف وسماً لإجراء المستخدم على حزم الالتقاط الخام (\u2066.pcapng / .csv\u2069) ثم أعد تشغيل محرك الاستنتاج الرياضي.",
    annotateReinferBtn: "إعادة الاستنتاج بالوسوم",
    actionIdLabel: "اسم الحقل (\u2066action_id\u2069)",
    actionValueLabel: "القيمة (\u2066رقم / true / نص\u2069)",
    controllerTitle: "لوحة التحكم المولَّدة تلقائياً",
    controllerSubtitle:
      "تُولَّد عناصر التحكم مباشرة من ملف \u2066.hwspec\u2069 وتُرسل الحزم بعد فحص حارس الأمان \u2066Zero-Brick\u2069 مع مراقبة السلك لحظياً.",
    sendCommand: "إرسال الأمر للجهاز",
    toggleOn: "تشغيل",
    toggleOff: "إيقاف",
    deviceStateHeading: "حالة السجلات الداخلية للجهاز",
    wireMonitorHeading: "مراقب الحزم الثنائية الحي (\u2066TX / RX\u2069)",
    telemetryHeading: "قراءات التليميتري المفكوكة",
    txLabel: "إرسال \u2066TX\u2069",
    rxLabel: "استجابة \u2066RX\u2069",
    wsBusHeading: "بث السلك الحي (\u2066WebSocket /ws/stream\u2069)",
    wsConnected: "بث مباشر متصل",
    wsDisconnected: "غير متصل",
    wsClear: "مسح السجل",
    wsEmpty: "بانتظار حزم الالتقاط أو التحقق أو التوأم الافتراضي...",
    colKind: "المصدر",
    colPayload: "البايتات (\u2066Hex\u2069)",
    colNote: "الملاحظة",
    codegenTitle: "توليد الـ \u2066SDKs\u2069 و\u2066C/C++\u2069 و\u2066Go\u2069 و\u2066ESPHome\u2069",
    codegenSubtitle:
      "حوّل مواصفات \u2066.hwspec\u2069 بضغطة زر إلى \u2066Python+pytest\u2069 و \u2066TypeScript/WebBLE\u2069 و \u2066Rust\u2069 و \u2066C/C++\u2069 (\u2066ESP32/Arduino\u2069) و \u2066Go\u2069 و \u2066ESPHome\u2069 و \u2066Home Assistant\u2069 و \u2066Wireshark Lua\u2069.",
    filesLabel: "ملفات",
    downloadZip: "تنزيل الحزمة الكاملة (\u2066ZIP\u2069)",
    copyCode: "نسخ الكود",
    compileAll: "إعادة التوليد",
    twinTitle: "مختبر التوأم الافتراضي (\u2066.hwtwin\u2069) وسجل الأجهزة",
    twinSubtitle:
      "شغّل توأماً افتراضياً محلياً عبر \u2066UDP\u2069 أو \u2066TCP\u2069 أو \u2066USB/IP v1.1.1\u2069 للاختبار في \u2066CI\u2069 مع حقن أعطال حتمي، وتصفّح سجل الأجهزة المفتوح.",
    twinHeading: "توأم هاردوير افتراضي حي (\u2066UDP / TCP / USB/IP\u2069)",
    twinNote:
      "يحاكي الحالة الداخلية للجهاز ويفرض الـ \u2066Handshake\u2069 والـ \u2066Checksum\u2069 مع إمكانية حقن التأخير وإسقاط الحزم ببذرة \u2066Seed\u2069 ثابتة.",
    startTwin: "تشغيل التوأم الافتراضي",
    stopTwin: "إيقاف التوأم",
    applyChaos: "تحديث إعدادات \u2066Chaos\u2069",
    sendProbe: "إرسال حزمة اختبار",
    probeDropped: "(أُسقطت الحزمة / بلا رد)",
    latencyLabel: "التأخير الاصطناعي (\u2066ms\u2069)",
    dropRateLabel: "نسبة إسقاط الحزم",
    corruptRateLabel: "نسبة تشويه \u2066Checksum\u2069",
    seedLabel: "بذرة العشوائية (\u2066Seed\u2069)",
    bindAddrLabel: "عنوان الاستماع",
    twinProtocolLabel: "بروتوكول النقل للتوأم",
    twinUsbipHint: "اربطه كجهاز USB افتراضي عبر الأمر:",
    registryHeading: "سجل الأجهزة المفتوح (\u2066Open .hwspec Registry\u2069)",
    registrySearchPlaceholder: "ابحث بالاسم أو الشركة أو البروتوكول...",
    colId: "المعرّف",
    colDevice: "الجهاز",
    colTransport: "البروتوكول",
    colCommandsCount: "الأوامر",
    loadSpecBtn: "تحميل في المختبر",
    matchHostBtn: "مطابقة أجهزة \u2066USB\u2069 المتصلة",
    matchNoneFound: "لا يوجد جهاز USB متصل مطابق حالياً في السجل.",
  },
  en: {
    appName: "LiberateHW Studio",
    ariaWorkspaceNav: "Workspace navigation",
    ariaStudioViews: "Studio views",
    ariaLanguage: "Language selector",
    navCapture: "Capture & Discover",
    navLab: "Protocol Lab",
    navController: "Live Controller",
    navCodegen: "Codegen & Export",
    navTwin: "Virtual Twin & Registry",
    activeDevice: "Active Device",
    noDeviceLoaded: "No device loaded",
    statusEngineReady: "Engine Ready",
    statusVerified: "Safety Verified",
    statusUnverified: "Unverified",
    captureTitle: "Guided Capture & Device Discovery",
    captureSubtitle:
      "Run black-box inference on built-in proprietary simulators, import USBPcap / Android btsnoop captures, or connect directly via WebUSB / WebBluetooth.",
    simulatorsHeading: "Built-In Proprietary Simulators (Instant Demo)",
    simulatorsNote:
      "Each simulator enforces a distinct closed binary protocol (CRC-16/MODBUS, CRC-8/MAXIM-DOW, XOR-8, Sum-8, Fletcher-16, TLV length-prefix) treated as a 100% black box.",
    simulatorDescriptions: {},
    runGuidedCapture: "Capture & Infer",
    capturing: "Analyzing...",
    importHeading: "Import Real Hardware Captures",
    importNote:
      "Supports Wireshark .pcapng, Windows USBPcap, Linux usbmon (.pcap), Android btsnoop_hci.log, Saleae Logic .csv, .hwcap, and .jsonl with automatic Shannon entropy encryption detection.",
    chooseFile: "Select Capture File",
    webHardwareHeading: "Direct Live Browser Hardware Control",
    webHardwareNote:
      "Connect real BLE GATT, USB, or Serial/UART hardware in Chrome / Edge and dispatch Zero-Brick guarded commands straight from Live Controller.",
    connectWebBle: "Connect WebBluetooth",
    connectWebUsb: "Connect WebUSB",
    connectWebSerial: "Connect WebSerial",
    disconnectHw: "Disconnect",
    hwConnectedLabel: "Live Hardware:",
    hostDevicesHeading: "Connected Host Hardware Interfaces",
    usbDevicesLabel: "Detected USB Devices",
    serialPortsLabel: "Serial / UART Ports",
    colVidPid: "VID:PID",
    colProduct: "Product",
    usbPeripheralFallback: "USB Peripheral",
    noneDetected: "None detected",
    hostCapabilitiesLabel: "Host Capture Capabilities",
    capAvailable: "Ready",
    capUnavailable: "Not installed",
    labTitle: "Protocol Lab & Byte-Diff Analyzer",
    labSubtitle:
      "Semantic per-byte heatmap, deterministic checksum and entropy diagnostics, and Zero-Brick active verification.",
    emptyLabTitle: "No inferred protocol loaded yet",
    emptyLabBody:
      "Open Capture & Discover to run a built-in proprietary device capture or import a PCAP / btsnoop file.",
    goToCapture: "Go to Capture",
    metricReencode: "Re-Encode Fidelity",
    metricEntropy: "Variable Entropy",
    metricHandshake: "Handshake Steps",
    metricCommands: "Inferred Commands",
    heatmapHeading: "Semantic Byte-Diff Heatmap",
    checksumLabel: "Integrity Checksum",
    checksumNone: "None detected",
    roleConstant: "Constant (Header/Opcode)",
    roleConstantShort: "const",
    roleLengthField: "Length Prefix",
    roleVariable: "Mutable Field",
    roleCounter: "Sequence Counter",
    roleChecksum: "Checksum / CRC",
    roleTrailer: "Frame Trailer",
    hypothesesHeading: "Inferred Field Hypotheses & Mathematical Rationale",
    colCommand: "Command",
    colField: "Field",
    colOffset: "Offset",
    colConfidence: "Confidence",
    colRationale: "Mathematical Rationale",
    colAck: "ACK",
    badgeOk: "OK",
    badgeFail: "FAIL",
    verifyHeading: "Zero-Brick Active Verification",
    verifyNote:
      "Replays strictly interpolated mid-range values after checking every frame against DFU / Bootloader / constant-mask guardrails.",
    runVerifyBtn: "Run Safe Verification",
    verifying: "Verifying...",
    yamlHeading: "Live Editable Protocol Spec (.hwspec v1)",
    copyYaml: "Copy YAML",
    copied: "Copied",
    editYamlBtn: "Edit YAML",
    applyYamlBtn: "Validate & Apply",
    yamlAppliedMsg: "Schema validated and applied across Studio.",
    decodeHeading: "Live Hex Frame Dissector",
    decodeNote:
      "Paste any raw wire hex frame to dissect every field immediately and diagnose checksum integrity (even on corrupted frames).",
    decodeBtn: "Decode Frame",
    decodePlaceholder: "7E 01 00 00 A0 40 ...",
    checksumValidLabel: "Checksum OK",
    checksumInvalidLabel: "Checksum Mismatch",
    annotatorHeading: "Interactive Packet Annotator",
    annotatorNote:
      "Assign action labels to unlabeled imported capture frames (.pcapng / .csv) and re-run deterministic inference immediately.",
    annotateReinferBtn: "Re-Infer with Labels",
    actionIdLabel: "Field / Action ID",
    actionValueLabel: "Value (number / true / text)",
    controllerTitle: "Auto-Generated Live Controller",
    controllerSubtitle:
      "Controls are rendered dynamically from .hwspec, guarded by SafetyGuard, and streamed over the live binary bus.",
    sendCommand: "Send Command",
    toggleOn: "ON",
    toggleOff: "OFF",
    deviceStateHeading: "Live Device Register State",
    wireMonitorHeading: "Live Binary Wire Monitor (TX / RX)",
    telemetryHeading: "Decoded Telemetry Readings",
    txLabel: "TX Frame",
    rxLabel: "RX Reply",
    wsBusHeading: "Live Wire Bus Feed (WebSocket /ws/stream)",
    wsConnected: "Stream Live",
    wsDisconnected: "Offline",
    wsClear: "Clear",
    wsEmpty: "Waiting for capture, verification, or twin frames...",
    colKind: "Source",
    colPayload: "Payload (Hex)",
    colNote: "Note",
    codegenTitle: "8-Target SDK & Firmware Compiler",
    codegenSubtitle:
      "Compile .hwspec into Python+pytest, TypeScript/WebBLE, Rust, embedded C/C++ (.h for ESP32/Arduino), Go, ESPHome, Home Assistant MQTT, and Wireshark Lua.",
    filesLabel: "files",
    downloadZip: "Download Full ZIP",
    copyCode: "Copy Code",
    compileAll: "Recompile",
    twinTitle: "Virtual Hardware Twin (.hwtwin) & Registry",
    twinSubtitle:
      "Run a stateful localhost UDP, TCP, or USB/IP v1.1.1 virtual twin for CI testing with seeded Chaos Injection, and browse the open .hwspec registry.",
    twinHeading: "Live Stateful Virtual Twin (UDP / TCP / USB/IP)",
    twinNote:
      "Enforces handshake & checksums, tracks device registers, and injects deterministic latency, packet drops, or checksum faults.",
    startTwin: "Start Virtual Twin",
    stopTwin: "Stop Twin",
    applyChaos: "Apply Chaos Profile",
    sendProbe: "Send Hex Probe",
    probeDropped: "(dropped / no reply)",
    latencyLabel: "Artificial Latency (ms)",
    dropRateLabel: "Packet Drop Rate",
    corruptRateLabel: "Checksum Corrupt Rate",
    seedLabel: "Deterministic Seed",
    bindAddrLabel: "Listening Socket",
    twinProtocolLabel: "Twin Transport Protocol",
    twinUsbipHint: "Attach as a virtual USB device with:",
    registryHeading: "Open Community .hwspec Registry",
    registrySearchPlaceholder: "Search device, vendor, or protocol...",
    colId: "ID",
    colDevice: "Device",
    colTransport: "Transport",
    colCommandsCount: "Commands",
    loadSpecBtn: "Load into Studio",
    matchHostBtn: "Auto-Match Host USB",
    matchNoneFound: "No connected host USB device matched a registry VID:PID.",
  },
};
