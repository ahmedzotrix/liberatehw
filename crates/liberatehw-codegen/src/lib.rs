//! Multi-target `.hwspec` compiler producing clean, injection-safe SDKs
//! (Python, TypeScript/WebBluetooth, Rust), Home Assistant MQTT Auto-Discovery
//! bundles, and Wireshark Lua dissectors.

pub mod c_cpp;
pub mod esphome;
pub mod go_gen;
pub mod home_assistant;
pub mod python;
pub mod rust_gen;
pub mod sanitize;
pub mod typescript;
pub mod wireshark_lua;

use std::io::{Cursor, Write};

use liberatehw_spec::HwSpec;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zip::write::SimpleFileOptions;

#[derive(Debug, Error)]
pub enum CodegenError {
    #[error("spec validation failed before codegen: {0:?}")]
    InvalidSpec(Vec<liberatehw_spec::ValidationError>),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Target language or integration emitted by [`compile_spec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodegenTarget {
    Python,
    TypeScript,
    Rust,
    CCpp,
    Go,
    EspHome,
    HomeAssistant,
    WiresharkLua,
    All,
}

/// Single generated source or config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedFile {
    pub path: String,
    pub language: String,
    pub content: String,
}

/// Complete collection of generated artifacts for a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedBundle {
    pub device_id: String,
    pub target: CodegenTarget,
    pub files: Vec<GeneratedFile>,
}

impl GeneratedBundle {
    /// Packs all generated files into an in-memory ZIP archive for 1-click download.
    pub fn to_zip_bytes(&self) -> Result<Vec<u8>, CodegenError> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut archive = zip::ZipWriter::new(&mut buf);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for file in &self.files {
                archive.start_file(&file.path, options)?;
                archive.write_all(file.content.as_bytes())?;
            }
            archive.finish()?;
        }
        Ok(buf.into_inner())
    }
}

/// Compiles a validated [`HwSpec`] into one or all target artifacts.
pub fn compile_spec(spec: &HwSpec, target: CodegenTarget) -> Result<GeneratedBundle, CodegenError> {
    spec.validate().map_err(CodegenError::InvalidSpec)?;
    let mut files = Vec::new();

    match target {
        CodegenTarget::Python => files.extend(python::generate_python(spec)),
        CodegenTarget::TypeScript => files.extend(typescript::generate_typescript(spec)),
        CodegenTarget::Rust => files.extend(rust_gen::generate_rust(spec)),
        CodegenTarget::CCpp => files.extend(c_cpp::generate_c_cpp(spec)),
        CodegenTarget::Go => files.extend(go_gen::generate_go(spec)),
        CodegenTarget::EspHome => files.extend(esphome::generate_esphome(spec)),
        CodegenTarget::HomeAssistant => {
            files.extend(home_assistant::generate_home_assistant(spec)?)
        }
        CodegenTarget::WiresharkLua => files.extend(wireshark_lua::generate_wireshark_lua(spec)),
        CodegenTarget::All => {
            files.extend(python::generate_python(spec));
            files.extend(typescript::generate_typescript(spec));
            files.extend(rust_gen::generate_rust(spec));
            files.extend(c_cpp::generate_c_cpp(spec));
            files.extend(go_gen::generate_go(spec));
            files.extend(esphome::generate_esphome(spec));
            files.extend(home_assistant::generate_home_assistant(spec)?);
            files.extend(wireshark_lua::generate_wireshark_lua(spec));
        }
    }

    Ok(GeneratedBundle {
        device_id: spec.device.id.clone(),
        target,
        files,
    })
}
