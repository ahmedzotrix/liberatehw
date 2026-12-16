use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use liberatehw_cli::{commands, server};
use liberatehw_codegen::CodegenTarget;
use liberatehw_virtual::ChaosProfile;

#[derive(Debug, Parser)]
#[command(
    name = "liberatehw",
    version,
    about = "LiberateHW: Automated hardware protocol reverse-engineering, Zero-Brick verifier, multi-target driver compiler, and Virtual Hardware Twin studio"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTarget {
    Python,
    Ts,
    Rust,
    C,
    Go,
    Esphome,
    Ha,
    Wireshark,
    All,
}

impl From<CliTarget> for CodegenTarget {
    fn from(value: CliTarget) -> Self {
        match value {
            CliTarget::Python => Self::Python,
            CliTarget::Ts => Self::TypeScript,
            CliTarget::Rust => Self::Rust,
            CliTarget::C => Self::CCpp,
            CliTarget::Go => Self::Go,
            CliTarget::Esphome => Self::EspHome,
            CliTarget::Ha => Self::HomeAssistant,
            CliTarget::Wireshark => Self::WiresharkLua,
            CliTarget::All => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CaptureFormat {
    Auto,
    Pcap,
    Pcapng,
    Btsnoop,
    Csv,
    Jsonl,
    Hwcap,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TwinProtocol {
    Udp,
    Tcp,
    Usbip,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a complete end-to-end black-box demo (Capture -> Infer -> Verify -> Compile) on built-in proprietary simulators
    Demo {
        /// Device ID (`luminaglow-lamp`, `kryptonpad-kbd`, `aurascale-ble`, `breezenet-ac`, `novaring-tlv`, `voltpulse-uart`, or `all`)
        #[arg(long, default_value = "luminaglow-lamp")]
        device: String,
        /// Optional output directory to write inferred .hwspec and compiled SDKs
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Infer a canonical .hwspec protocol file from a capture (.pcapng, .pcap, btsnoop_hci.log, .csv, .hwcap, .jsonl)
    Infer {
        /// Path to the capture file
        input: PathBuf,
        /// Input capture format
        #[arg(long, value_enum, default_value_t = CaptureFormat::Auto)]
        format: CaptureFormat,
        /// Optional USB device address filter for USBPcap/usbmon files
        #[arg(long)]
        device_id: Option<u16>,
        /// Optional path to write the inferred .hwspec YAML
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run Zero-Brick active verification against a virtual device, UDP, Serial, or USB device
    Verify {
        /// Path to the .hwspec YAML file
        spec: PathBuf,
        /// Built-in virtual device ID to verify against
        #[arg(long)]
        virtual_device: Option<String>,
        /// UDP target address (e.g. 127.0.0.1:55443)
        #[arg(long)]
        udp: Option<SocketAddr>,
        /// Serial port target in the form PORT:BAUD (e.g. COM3:115200 or /dev/ttyUSB0:9600)
        #[arg(long)]
        serial: Option<String>,
        /// Physical USB target in the form VID:PID:IFACE:OUT_EP (hex, e.g. 0FD9:0063:0:02)
        #[arg(long)]
        usb: Option<String>,
    },
    /// Compile a .hwspec file into Python/TS/Rust SDKs, Home Assistant MQTT Discovery, and Wireshark Lua
    Compile {
        /// Path to the .hwspec YAML file
        spec: PathBuf,
        /// Codegen target
        #[arg(long, value_enum, default_value_t = CliTarget::All)]
        target: CliTarget,
        /// Directory where generated files will be written
        #[arg(long, default_value = "./generated")]
        out: PathBuf,
    },
    /// Run a stateful Virtual Hardware Twin (.hwtwin) server (UDP, TCP, or USB/IP v1.1.1) from any .hwspec
    Twin {
        /// Path to the .hwspec YAML file
        spec: PathBuf,
        /// Twin wire protocol: udp, tcp, or usbip (standard Linux/Windows USB/IP v1.1.1)
        #[arg(long, value_enum, default_value_t = TwinProtocol::Udp)]
        protocol: TwinProtocol,
        /// Local bind address (default 127.0.0.1:55443; USB/IP standard port is 3240)
        #[arg(long, default_value = "127.0.0.1:55443")]
        bind: SocketAddr,
        #[arg(long, default_value_t = 0)]
        latency_ms: u64,
        #[arg(long, default_value_t = 0.0)]
        drop_rate: f64,
        #[arg(long, default_value_t = 0.0)]
        corrupt_rate: f64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// List connected physical USB/Serial devices and built-in virtual simulators
    Devices,
    /// Live transparent LAN UDP/TCP MITM proxy capture to record vendor traffic into .hwcap
    Capture {
        /// Local bind address to listen on for vendor app traffic (e.g. 127.0.0.1:55443)
        #[arg(long)]
        listen: SocketAddr,
        /// Upstream hardware device address to forward packets to (e.g. 192.168.1.50:55443)
        #[arg(long)]
        target: SocketAddr,
        /// Transport protocol to proxy (`udp` or `tcp`)
        #[arg(long, default_value = "udp")]
        protocol: String,
        /// Output .hwcap file path
        #[arg(long, default_value = "captured.hwcap")]
        out: PathBuf,
        /// Optional auto-stop duration in seconds (otherwise stops on Ctrl+C)
        #[arg(long)]
        duration_secs: Option<u64>,
    },
    /// Dissect and verify any raw hex frame against a .hwspec file (diagnoses checksum mismatches)
    Decode {
        /// Path to the .hwspec YAML file
        spec: PathBuf,
        /// Hex payload string (spaces and 0x prefixes allowed)
        hex: String,
    },
    /// Compare two .hwspec protocol revisions to inspect command, field, or checksum drift
    Diff {
        /// Baseline .hwspec YAML file
        old_spec: PathBuf,
        /// Updated .hwspec YAML file
        new_spec: PathBuf,
        /// Emit structured JSON instead of human-readable summary
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pull Bluetooth HCI snoop log directly from a connected Android phone via adb
    PullAndroidBle {
        #[arg(long, default_value = "btsnoop_hci.log")]
        out: PathBuf,
    },
    /// Search, list, or validate a .hwspec community registry directory
    Registry {
        #[command(subcommand)]
        action: RegistryAction,
    },
    /// Launch LiberateHW Studio (embedded bilingual Arabic RTL / English LTR Web UI + REST/WebSocket server)
    Ui {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7878)]
        port: u16,
        #[arg(long, default_value = "./registry")]
        registry: PathBuf,
        /// Allow /api/verify to target non-loopback LAN UDP addresses (off by default to prevent SSRF)
        #[arg(long, default_value_t = false)]
        allow_lan_verify: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RegistryAction {
    List {
        #[arg(long, default_value = "./registry")]
        dir: PathBuf,
    },
    Search {
        query: String,
        #[arg(long, default_value = "./registry")]
        dir: PathBuf,
    },
    Validate {
        #[arg(long, default_value = "./registry")]
        dir: PathBuf,
    },
    /// Scan connected host USB devices and match them against the community .hwspec registry
    Match {
        #[arg(long, default_value = "./registry")]
        dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Demo { device, out } => commands::run_demo(&device, out.as_deref()).await,
        Commands::Infer {
            input,
            format,
            device_id,
            out,
        } => {
            let fmt = match format {
                CaptureFormat::Auto => "auto",
                CaptureFormat::Pcap => "pcap",
                CaptureFormat::Pcapng => "pcapng",
                CaptureFormat::Btsnoop => "btsnoop",
                CaptureFormat::Csv => "csv",
                CaptureFormat::Jsonl => "jsonl",
                CaptureFormat::Hwcap => "hwcap",
            };
            commands::run_infer(&input, fmt, device_id, out.as_deref())
        }
        Commands::Verify {
            spec,
            virtual_device,
            udp,
            serial,
            usb,
        } => {
            commands::run_verify(
                &spec,
                virtual_device.as_deref(),
                udp,
                serial.as_deref(),
                usb.as_deref(),
            )
            .await
        }
        Commands::Compile { spec, target, out } => {
            commands::run_compile(&spec, target.into(), &out)
        }
        Commands::Twin {
            spec,
            protocol,
            bind,
            latency_ms,
            drop_rate,
            corrupt_rate,
            seed,
        } => {
            let chaos = ChaosProfile {
                seed,
                latency_ms,
                drop_rate,
                corrupt_checksum_rate: corrupt_rate,
            };
            let proto = match protocol {
                TwinProtocol::Udp => "udp",
                TwinProtocol::Tcp => "tcp",
                TwinProtocol::Usbip => "usbip",
            };
            commands::run_twin(&spec, proto, bind, chaos).await
        }
        Commands::Capture {
            listen,
            target,
            protocol,
            out,
            duration_secs,
        } => commands::run_capture_proxy(&protocol, listen, target, &out, duration_secs).await,
        Commands::Decode { spec, hex } => commands::run_decode(&spec, &hex),
        Commands::Diff {
            old_spec,
            new_spec,
            json,
        } => commands::run_diff(&old_spec, &new_spec, json),
        Commands::Devices => commands::run_devices(),
        Commands::PullAndroidBle { out } => commands::run_pull_android_ble(&out),
        Commands::Registry { action } => match action {
            RegistryAction::List { dir } => commands::run_registry_list(&dir),
            RegistryAction::Search { query, dir } => commands::run_registry_search(&dir, &query),
            RegistryAction::Validate { dir } => commands::run_registry_validate(&dir),
            RegistryAction::Match { dir } => commands::run_registry_match(&dir),
        },
        Commands::Ui {
            host,
            port,
            registry,
            allow_lan_verify,
        } => server::serve(&host, port, registry, allow_lan_verify).await,
    }
}
