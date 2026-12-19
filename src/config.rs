//! Runtime configuration loading and shape validation.

#[cfg(feature = "std")]
extern crate std;

extern crate alloc;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde::Deserialize;
use serde_json::Value;

#[cfg(feature = "std")]
use std::{fs, path::Path};

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub contract: ContractConfig,
    pub attestors: AttestorsConfig,
    pub sessions: Option<SessionsConfig>,
    pub operations: Option<OperationsConfig>,
    pub remittance: Option<RemittanceConfig>,
    pub stablecoin: Option<StablecoinConfig>,
    pub compliance: Option<Value>,
    pub storage: Option<StorageConfig>,
    pub security: Option<SecurityConfig>,
    pub monitoring: Option<MonitoringConfig>,
    /// Optional proxy configuration for HTTP-based anchor discovery and webhook delivery.
    pub proxy: Option<ProxyConfig>,
}

/// Proxy settings embedded in the runtime configuration file.
///
/// When present, all outbound HTTP requests (stellar.toml discovery, webhook
/// delivery, SEP-6 status checks) route through the selected proxy.
/// Scheme-specific proxies (`http_proxy_url` / `https_proxy_url`) take
/// precedence over the catch-all `proxy_url`; hosts on `no_proxy` bypass all
/// proxies. Optional `credentials` authenticate to the proxy via HTTP Basic.
///
/// The configuration is validated on load: malformed proxy URLs, credentials
/// without a username, and credentials supplied without any proxy URL are all
/// rejected (see [`ProxyConfig::validate`]).
///
/// # Example (JSON)
///
/// ```json
/// {
///   "proxy": {
///     "proxy_url": "http://proxy.corp.example.com:3128",
///     "https_proxy_url": "http://tls-proxy.corp.example.com:3129",
///     "no_proxy": "localhost,127.0.0.1",
///     "credentials": { "username": "svc-anchor", "password": "s3cret" }
///   }
/// }
/// ```
///
/// These are re-exports of [`http_client::ProxyConfig`] /
/// [`http_client::ProxyCredentials`] so that config files and the HTTP client
/// share a single type.
pub use crate::http_client::{ProxyConfig, ProxyCredentials};

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContractConfig {
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub network: String,
    pub admin_address: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AttestorsConfig {
    pub registry: Vec<AttestorConfig>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AttestorConfig {
    pub name: String,
    pub address: String,
    pub description: Option<String>,
    pub endpoint: Option<String>,
    pub contact_email: Option<String>,
    pub role: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    pub enable_session_tracking: Option<bool>,
    pub session_timeout_seconds: Option<u64>,
    pub operations_per_session: Option<u64>,
    pub audit_log_retention_days: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OperationsConfig {
    pub templates: Option<Vec<OperationTemplateConfig>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OperationTemplateConfig {
    pub id: String,
    pub name: String,
    pub attestor: String,
    pub operation_type: String,
    pub required_fields: Vec<String>,
    pub replay_protection: String,
    pub description: Option<String>,
    pub payload_schema: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RemittanceConfig {
    pub corridors: Option<Vec<RemittanceCorridorConfig>>,
    pub exchange_rate: Option<ExchangeRateConfig>,
    pub fee_structure: Option<Vec<FeeStructureConfig>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RemittanceCorridorConfig {
    pub source: String,
    pub destination: String,
    pub local_currency: String,
    pub settlement_method: String,
    pub expected_settlement_hours: Option<u64>,
    pub minimum_amount: Option<f64>,
    pub maximum_amount: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExchangeRateConfig {
    pub enable_live_rates: Option<bool>,
    pub rate_lock_duration_seconds: Option<u64>,
    pub rate_variance_tolerance_percent: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FeeStructureConfig {
    pub corridor: String,
    pub fee_type: String,
    pub fee_value: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StablecoinConfig {
    pub name: String,
    pub symbol: String,
    pub decimals: u64,
    pub reserve_currency: String,
    pub reserve_composition: Option<Vec<ReserveCompositionConfig>>,
    pub supply_caps: Option<SupplyCapsConfig>,
    pub collateral_types: Option<Vec<CollateralTypeConfig>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReserveCompositionConfig {
    pub asset: String,
    pub target_percentage: f64,
    pub minimum_percentage: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SupplyCapsConfig {
    pub maximum_supply_cap: Option<u64>,
    pub warning_threshold_percent: Option<f64>,
    pub emergency_threshold_percent: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CollateralTypeConfig {
    pub name: String,
    pub symbol: String,
    pub liquidation_ratio: f64,
    pub liquidation_fee_percent: Option<f64>,
    pub price_feed: Option<String>,
    pub minimum_deposit: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub instance_ttl_days: Option<u64>,
    pub session_cache_enabled: Option<bool>,
    pub persistent_ttl_days: Option<u64>,
    pub audit_log_enabled: Option<bool>,
    pub audit_log_compression: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    pub require_signature_verification: Option<bool>,
    pub signature_algorithm: Option<String>,
    pub signature_expiry_seconds: Option<u64>,
    pub nonce_required: Option<bool>,
    pub nonce_reuse_prevention: Option<bool>,
    pub endpoint_pins: Option<Vec<EndpointPinConfig>>,
    pub rate_limits: Option<Vec<RateLimitConfig>>,
    pub multisig_requirements: Option<Vec<MultisigRequirementConfig>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EndpointPinConfig {
    pub endpoint: String,
    pub pin_sha256: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub attestor: String,
    pub requests_per_minute: u64,
    pub requests_per_hour: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MultisigRequirementConfig {
    pub operation: String,
    pub required_signatures: u64,
    pub signatory_attestors: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MonitoringConfig {
    pub enable_metrics: Option<bool>,
    pub log_all_operations: Option<bool>,
    pub alert_on_failed_attestations: Option<bool>,
    pub alert_on_replay_attempts: Option<bool>,
    pub metrics_namespace: Option<String>,
    pub alerts: Option<Vec<AlertConfig>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertConfig {
    pub condition: String,
    pub severity: String,
    pub recipients: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Schema version identifier reported alongside offline validation results.
///
/// This is the version of the embedded `config_schema.json` contract used to
/// interpret a configuration file. It is surfaced in validation reports so
/// operators can tell which schema a file was checked against.
pub const CONFIG_SCHEMA_VERSION: &str = "1.0";

/// A single deprecated configuration key detected during loading.
#[derive(Clone, Debug, PartialEq)]
pub struct DeprecationWarning {
    /// Dot/bracket path of the deprecated key (e.g. `sessions.session_timeout`).
    pub key: String,
    /// Supported replacement key, or `None` when the key is simply removed.
    pub replacement: Option<String>,
    /// Human-readable migration timing guidance.
    pub migration_timing: String,
}

impl DeprecationWarning {
    /// Render the warning as a single human-readable line.
    pub fn message(&self) -> String {
        match &self.replacement {
            Some(replacement) => format!(
                "deprecated config key '{}': use '{}' instead ({}).",
                self.key, replacement, self.migration_timing
            ),
            None => format!(
                "deprecated config key '{}': remove it ({}).",
                self.key, self.migration_timing
            ),
        }
    }
}

/// Table of deprecated keys, their supported replacements, and migration timing.
///
/// Each entry is `(deprecated_path, replacement_path, migration_timing)`.
const DEPRECATED_KEYS: &[(&str, Option<&str>, &str)] = &[
    (
        "sessions.session_timeout",
        Some("sessions.session_timeout_seconds"),
        "supported through schema 1.x; removal planned for schema 2.0",
    ),
    (
        "sessions.operations_per_session_limit",
        Some("sessions.operations_per_session"),
        "supported through schema 1.x; removal planned for schema 2.0",
    ),
    (
        "storage.audit_log_retention_days",
        Some("sessions.audit_log_retention_days"),
        "supported through schema 1.x; removal planned for schema 2.0",
    ),
    (
        "monitoring.metrics_prefix",
        Some("monitoring.metrics_namespace"),
        "supported through schema 1.x; removal planned for schema 2.0",
    ),
];

/// Scan a parsed config value for deprecated keys and return warnings.
///
/// The scan is purely structural: it walks the JSON object tree and matches
/// dotted paths against [`DEPRECATED_KEYS`]. It never echoes values, only key
/// names, so it is safe to surface in logs and offline reports.
pub fn collect_deprecation_warnings(value: &Value) -> Vec<DeprecationWarning> {
    let mut warnings = Vec::new();
    for (deprecated, replacement, timing) in DEPRECATED_KEYS {
        if has_dotted_path(value, deprecated) {
            warnings.push(DeprecationWarning {
                key: (*deprecated).to_string(),
                replacement: replacement.map(|r| r.to_string()),
                migration_timing: (*timing).to_string(),
            });
        }
    }
    warnings
}

/// Return `true` when `path` (dot-separated) resolves to an existing key in
/// `value`. Array segments are not traversed; deprecated keys are object keys.
fn has_dotted_path(value: &Value, path: &str) -> bool {
    let mut current = value;
    for segment in path.split('.') {
        match current {
            Value::Object(map) => match map.get(segment) {
                Some(next) => current = next,
                None => return false,
            },
            _ => return false,
        }
    }
    true
}

/// Result of an offline validation pass, including schema version and any
/// deprecation warnings. Used by offline report output paths.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidationReport {
    /// Schema version used to interpret the file.
    pub schema_version: String,
    /// Deprecated keys found in the file (empty when none).
    pub deprecation_warnings: Vec<DeprecationWarning>,
}

impl ValidationReport {
    /// Render the report as a JSON object, preserving a stable key contract.
    pub fn to_json(&self) -> Value {
        let warnings: Vec<Value> = self
            .deprecation_warnings
            .iter()
            .map(|w| {
                let mut obj = serde_json::Map::new();
                obj.insert("key".to_string(), Value::String(w.key.clone()));
                obj.insert(
                    "replacement".to_string(),
                    match &w.replacement {
                        Some(r) => Value::String(r.clone()),
                        None => Value::Null,
                    },
                );
                obj.insert(
                    "migration_timing".to_string(),
                    Value::String(w.migration_timing.clone()),
                );
                obj.insert("message".to_string(), Value::String(w.message()));
                Value::Object(obj)
            })
            .collect();
        let mut obj = serde_json::Map::new();
        obj.insert(
            "schema_version".to_string(),
            Value::String(self.schema_version.clone()),
        );
        obj.insert("deprecation_warnings".to_string(), Value::Array(warnings));
        Value::Object(obj)
    }

    /// Render the report as human-readable text lines.
    pub fn to_text(&self) -> String {
        let mut out = format!("schema_version: {}\n", self.schema_version);
        for warning in &self.deprecation_warnings {
            out.push_str("warning: ");
            out.push_str(&warning.message());
            out.push('\n');
        }
        out
    }
}

/// Validate a config string offline and produce a [`ValidationReport`].
///
/// This runs the same parse/schema/semantic validation as
/// [`parse_runtime_config_str`] and additionally reports the schema version
/// used and any deprecated keys detected.
pub fn validate_config_offline(
    input: &str,
    format: ConfigFormat,
) -> Result<ValidationReport, String> {
    let json_value: serde_json::Value = match format {
        ConfigFormat::Json => serde_json::from_str(input).map_err(|e| e.to_string())?,
        ConfigFormat::Toml => {
            let toml_value: toml::Value = toml::from_str(input).map_err(|e| e.to_string())?;
            serde_json::to_value(toml_value).map_err(|e| e.to_string())?
        },
    };
    validate_against_schema(&json_value)?;
    let config: RuntimeConfig =
        serde_json::from_value(json_value.clone()).map_err(|e| e.to_string())?;
    validate_runtime_config(&config)?;
    Ok(ValidationReport {
        schema_version: CONFIG_SCHEMA_VERSION.to_string(),
        deprecation_warnings: collect_deprecation_warnings(&json_value),
    })
}

pub fn parse_runtime_config_str(
    input: &str,
    format: ConfigFormat,
) -> Result<RuntimeConfig, String> {
    // Step 1: parse into a serde_json::Value first so we can run JSON Schema
    // validation before attempting typed deserialization. This catches unknown
    // fields, wrong types, and missing required fields with clear messages.
    let json_value: serde_json::Value = match format {
        ConfigFormat::Json => serde_json::from_str(input).map_err(|e| e.to_string())?,
        ConfigFormat::Toml => {
            // Parse TOML then round-trip through JSON so the schema validator
            // always operates on a serde_json::Value regardless of input format.
            let toml_value: toml::Value = toml::from_str(input)
                .map_err(|e| format_toml_parse_error(input, &e))?;
            serde_json::to_value(toml_value).map_err(|e| e.to_string())?
        },
    };

    // Step 2: validate against the embedded JSON Schema.
    validate_against_schema(&json_value)?;

    // Step 3: typed deserialization (shape already confirmed by schema).
    let config: RuntimeConfig = serde_json::from_value(json_value).map_err(|e| e.to_string())?;

    // Step 4: cross-field semantic validation (referential integrity, etc.).
    validate_runtime_config(&config)?;
    Ok(config)
}

/// Enrich a TOML parse error with the section (and, where applicable, the
/// asset or attestor name) responsible for the failure.
///
/// The TOML parser reports a line/column span; we map that span back to the
/// nearest preceding `[section]` / `[[array]]` header and, when the section
/// carries an identifying `name` or `asset` key, include it so operators can
/// locate the offending entry without counting lines by hand. The original
/// parser message is preserved verbatim so existing error contracts hold.
fn format_toml_parse_error(input: &str, err: &toml::de::Error) -> String {
    let base = err.to_string();
    let Some(span) = err.span() else {
        return base;
    };
    let offset = span.start.min(input.len());
    let prefix = &input[..offset];

    // Walk backwards through the lines preceding the error to find the most
    // recent table header, e.g. `[proxy]` or `[[attestors.registry]]`.
    let mut section: Option<&str> = None;
    let mut section_start = 0usize;
    let mut cursor = 0usize;
    for line in prefix.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') {
            if let Some(end) = trimmed.find(']') {
                let inner = trimmed[1..end].trim_matches(|c| c == '[' || c == ']').trim();
                if !inner.is_empty() {
                    section = Some(inner);
                    section_start = cursor + line.len();
                }
            }
        }
        cursor += line.len();
    }

    let Some(section) = section else {
        return base;
    };

    // Look for an identifying key (`name` or `asset`) within the section body
    // up to the error location so the diagnostic can name the offending entry.
    let body = &input[section_start..offset];
    let mut identifier: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        for key in ["name", "asset"] {
            if let Some(rest) = trimmed.strip_prefix(key) {
                let rest = rest.trim_start();
                if let Some(rest) = rest.strip_prefix('=') {
                    let value = rest.trim().trim_matches('"').trim_matches('\'');
                    if !value.is_empty() {
                        identifier = Some(value.to_string());
                    }
                }
            }
        }
    }

    match identifier {
        Some(id) => format!("{base} (in section [{section}], entry '{id}')"),
        None => format!("{base} (in section [{section}])"),
    }
}

/// Validate a `serde_json::Value` against the embedded `config_schema.json`.
///
/// The schema is compiled once per call. For hot-reload scenarios the
/// compilation cost is negligible compared to I/O.
///
/// Each reported error includes the JSON field path (e.g.
/// `attestors.registry[0].role`) and a concise summary of the violated
/// constraint (e.g. `must be one of: kyc-issuer, transfer-verifier, …`).
/// Secret or credential values are never echoed — only the structural path
/// and the schema keyword are included.
/// Redact raw instance values from a schema diagnostic before it is surfaced.
///
/// Quoted substrings and long numeric literals can echo operator-supplied field
/// values; both are replaced with a neutral placeholder so the error keeps the
/// field path and constraint label but never leaks the value itself.
#[cfg(feature = "std")]
fn redact_schema_values(message: &str) -> String {
    let mut out = String::new();
    let mut in_quote = false;
    let mut digits = String::new();
    for c in message.chars() {
        if c == '"' {
            in_quote = !in_quote;
            if !in_quote {
                out.push_str("[value]");
            }
            continue;
        }
        if in_quote {
            continue;
        }
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if !digits.is_empty() {
            if digits.len() >= 5 {
                out.push_str("[value]");
            } else {
                out.push_str(&digits);
            }
            digits.clear();
        }
        out.push(c);
    }
    if !digits.is_empty() {
        if digits.len() >= 5 {
            out.push_str("[value]");
        } else {
            out.push_str(&digits);
        }
    }
    out
}

#[cfg(feature = "std")]
fn validate_against_schema(value: &serde_json::Value) -> Result<(), String> {
    const SCHEMA_TEXT: &str = include_str!("../config_schema.json");
    let schema_json: serde_json::Value =
        serde_json::from_str(SCHEMA_TEXT).map_err(|e| format!("schema parse error: {e}"))?;
    let compiled = jsonschema::JSONSchema::compile(&schema_json)
        .map_err(|e| format!("schema compile error: {e}"))?;
    compiled.validate(value).map_err(|errors| {
        let messages: alloc::vec::Vec<String> = errors
            .map(|e| {
                // Convert the JSON Pointer path into a dot/bracket notation
                // that is easy to read and act on:
                //   "/attestors/registry/0/role"  →  "attestors.registry[0].role"
                let raw_path = e.instance_path.to_string();
                let field_path = if raw_path.is_empty() || raw_path == "/" {
                    "(root)".to_string()
                } else {
                    raw_path
                        .trim_start_matches('/')
                        .split('/')
                        .enumerate()
                        .map(|(i, segment)| {
                            // If the segment is a pure integer it is an array index.
                            if segment.chars().all(|c| c.is_ascii_digit()) {
                                format!("[{segment}]")
                            } else if i == 0 {
                                segment.to_string()
                            } else {
                                format!(".{segment}")
                            }
                        })
                        .collect::<alloc::vec::Vec<_>>()
                        .join("")
                };

                // Extract the schema keyword from the tail of schema_path
                // (e.g. "/properties/attestors/properties/registry/items/…/enum"
                // → "enum") as a concise constraint label.
                let schema_path_str = e.schema_path.to_string();
                let constraint = schema_path_str
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("unknown");

                // Build the final message: path + constraint + a redacted
                // description. Raw instance values are never echoed.
                format!(
                    "{field_path}: [{constraint}] {}",
                    redact_schema_values(&e.to_string())
                )
            })
            .collect();
        format!("schema validation failed:\n{}", messages.join("\n"))
    })
}

#[cfg(not(feature = "std"))]
fn validate_against_schema(_value: &serde_json::Value) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "std")]
pub fn load_runtime_config_file(path: impl AsRef<Path>) -> Result<RuntimeConfig, String> {
    let path = path.as_ref();
    // Guard: reject a blank path before any filesystem access so callers receive
    // a clear, configuration-level error rather than an opaque OS error.
    if path.as_os_str().is_empty() {
        return Err("config path must not be blank".to_string());
    }
    let input = fs::read_to_string(path).map_err(|err| err.to_string())?;
    let format = ConfigFormat::from_path(path)?;
    parse_runtime_config_str(&input, format)
}

/// A configuration value paired with the file that supplied it.
///
/// Used by [`load_merged_runtime_config_files`] so validation reports can
/// identify which file is responsible for each effective value when several
/// configuration sources are merged together.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfigOrigin {
    /// Dotted path of the effective value (e.g. `contract.name`).
    pub path: String,
    /// File that supplied the effective value.
    pub source: String,
}

/// Load and merge several configuration files, later files overriding earlier
/// ones, and record the origin of every effective top-level value.
///
/// The merged document is validated exactly like a single-file config, so
/// existing error contracts are preserved. The returned origin map lets
/// validation reports point at the file responsible for each effective value.
#[cfg(feature = "std")]
pub fn load_merged_runtime_config_files(
    paths: &[impl AsRef<Path>],
) -> Result<(RuntimeConfig, Vec<ConfigOrigin>), String> {
    let mut merged = serde_json::Map::new();
    let mut origins: BTreeMap<String, String> = BTreeMap::new();

    for path in paths {
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            return Err("config path must not be blank".to_string());
        }
        let input = fs::read_to_string(path).map_err(|err| err.to_string())?;
        let format = ConfigFormat::from_path(path)?;
        let value: serde_json::Value = match format {
            ConfigFormat::Json => serde_json::from_str(&input).map_err(|e| e.to_string())?,
            ConfigFormat::Toml => {
                let toml_value: toml::Value =
                    toml::from_str(&input).map_err(|e| format_toml_parse_error(&input, &e))?;
                serde_json::to_value(toml_value).map_err(|e| e.to_string())?
            },
        };
        let source = path.display().to_string();
        if let serde_json::Value::Object(map) = value {
            for (key, entry) in map {
                origins.insert(key.clone(), source.clone());
                merged.insert(key, entry);
            }
        }
    }

    let merged_value = serde_json::Value::Object(merged);
    validate_against_schema(&merged_value)?;
    let config: RuntimeConfig =
        serde_json::from_value(merged_value).map_err(|e| e.to_string())?;
    validate_runtime_config(&config)?;

    let origin_list = origins
        .into_iter()
        .map(|(path, source)| ConfigOrigin { path, source })
        .collect();
    Ok((config, origin_list))
}

/// Thread-safe runtime configuration holder supporting hot-reload.
///
/// Wraps a [`RuntimeConfig`] loaded from disk so a long-running process can
/// pick up configuration changes without restarting. [`RuntimeConfigManager::reload`]
/// re-reads and re-validates the backing file; a file that fails to parse or
/// fails shape validation is rejected and the previously loaded configuration
/// is left in place untouched.
///
/// # Examples
///
/// ```rust,no_run
/// use anchorkit::config::RuntimeConfigManager;
///
/// let manager = RuntimeConfigManager::new("configs/remittance-anchor.toml").unwrap();
/// // ... time passes, an operator edits the file on disk ...
/// match manager.reload() {
///     Ok(()) => println!("config reloaded"),
///     Err(e) => eprintln!("reload rejected, keeping previous config: {e}"),
/// }
/// let current = manager.current();
/// ```
#[cfg(feature = "std")]
pub struct RuntimeConfigManager {
    path: std::path::PathBuf,
    config: std::sync::RwLock<RuntimeConfig>,
    last_modified: std::sync::RwLock<Option<std::time::SystemTime>>,
}

#[cfg(feature = "std")]
impl RuntimeConfigManager {
    /// Load and validate the configuration at `path`, keeping it in memory for hot-reload.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let config = load_runtime_config_file(&path)?;
        let last_modified = Self::file_modified_time(&path);
        Ok(Self {
            path,
            config: std::sync::RwLock::new(config),
            last_modified: std::sync::RwLock::new(last_modified),
        })
    }

    /// Return a clone of the currently loaded configuration.
    pub fn current(&self) -> RuntimeConfig {
        self.config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Path to the config file backing this manager.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-read and re-validate the config file, swapping it in on success.
    ///
    /// On failure (I/O error, malformed input, or shape-validation failure) the
    /// previously loaded configuration is left untouched and the error is
    /// returned so the caller can log/alert on the rejected reload.
    pub fn reload(&self) -> Result<(), String> {
        let new_config = load_runtime_config_file(&self.path)?;
        let mut guard = self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = new_config;
        drop(guard);
        let mut mtime_guard = self
            .last_modified
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *mtime_guard = Self::file_modified_time(&self.path);
        Ok(())
    }

    /// Check whether the on-disk file has a newer modification time than the
    /// last successful load/reload, without reading or reloading it.
    pub fn has_changed(&self) -> bool {
        let current_mtime = Self::file_modified_time(&self.path);
        let last = *self
            .last_modified
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match (current_mtime, last) {
            (Some(cur), Some(last)) => cur > last,
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// Reload only if the file's modification time changed since the last load.
    ///
    /// Returns `Ok(true)` if a reload happened, `Ok(false)` if the file was
    /// unchanged (no I/O beyond a metadata stat), or `Err` if a reload was
    /// attempted but rejected — in which case the previous configuration
    /// remains active.
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        if !self.has_changed() {
            return Ok(false);
        }
        self.reload()?;
        Ok(true)
    }

    fn file_modified_time(path: &Path) -> Option<std::time::SystemTime> {
        fs::metadata(path).and_then(|m| m.modified()).ok()
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

impl ConfigFormat {
    #[cfg(feature = "std")]
    fn from_path(path: &Path) -> Result<Self, String> {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => Ok(Self::Json),
            Some("toml") => Ok(Self::Toml),
            Some(ext) => Err(format!(
                "unsupported config file extension '.{ext}' \
                 (supported formats: .json, .toml)"
            )),
            None => Err("config path has no file extension \
                 (supported formats: .json, .toml)"
                .to_string()),
        }
    }
}

/// A single disagreement between a command-line value and an environment
/// variable that both target the same configuration key.
#[derive(Clone, Debug, PartialEq)]
pub struct EnvConflict {
    /// Configuration key both sources set (e.g. `contract.network`).
    pub key: String,
    /// Value supplied on the command line.
    pub cli_value: String,
    /// Value supplied through the environment.
    pub env_value: String,
    /// Which source wins under the established precedence rules.
    pub effective_source: ConfigSource,
}

/// The source whose value is effective for a configuration key.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum ConfigSource {
    Cli,
    Env,
}

impl ConfigSource {
    /// Human-readable label for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigSource::Cli => "command-line",
            ConfigSource::Env => "environment",
        }
    }
}

/// Detect keys where a command-line value and an environment variable disagree.
///
/// Both inputs are key/value maps of configuration overrides. Keys present in
/// only one source are not conflicts. When a key is present in both with
/// different values, an [`EnvConflict`] is recorded; the effective source
/// follows the established precedence rule (command-line wins over
/// environment). Values are compared verbatim after trimming surrounding
/// whitespace.
pub fn detect_env_conflicts(
    cli: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) -> Vec<EnvConflict> {
    let mut conflicts = Vec::new();
    for (key, cli_value) in cli {
        if let Some(env_value) = env.get(key) {
            if cli_value.trim() != env_value.trim() {
                conflicts.push(EnvConflict {
                    key: key.clone(),
                    cli_value: cli_value.clone(),
                    env_value: env_value.clone(),
                    effective_source: ConfigSource::Cli,
                });
            }
        }
    }
    conflicts
}

/// Render conflict diagnostics as a single human-readable report.
///
/// Each line names the key, both disagreeing values, and the effective source
/// so operators can tell which value is actually in use. Returns `None` when
/// there are no conflicts.
pub fn format_env_conflicts(conflicts: &[EnvConflict]) -> Option<String> {
    if conflicts.is_empty() {
        return None;
    }
    let lines: Vec<String> = conflicts
        .iter()
        .map(|c| {
            format!(
                "config key '{}': command-line value '{}' conflicts with environment value '{}'; \
                 effective source: {} (value '{}')",
                c.key,
                c.cli_value,
                c.env_value,
                c.effective_source.as_str(),
                match c.effective_source {
                    ConfigSource::Cli => &c.cli_value,
                    ConfigSource::Env => &c.env_value,
                }
            )
        })
        .collect();
    Some(format!(
        "environment variable conflict diagnostics:\n{}",
        lines.join("\n")
    ))
}

fn validate_runtime_config(config: &RuntimeConfig) -> Result<(), String> {
    if config.contract.name.trim().is_empty() {
        return Err("contract.name cannot be empty or whitespace".to_string());
    }
    // Whitespace-only version or network strings are not meaningful config values
    // and most likely indicate a copy-paste or template-substitution error.
    if config.contract.version.trim().is_empty() {
        return Err("contract.version cannot be empty or whitespace".to_string());
    }
    if config.contract.network.trim().is_empty() {
        return Err("contract.network cannot be empty or whitespace".to_string());
    }

    if config.attestors.registry.is_empty() {
        return Err("attestors.registry cannot be empty".to_string());
    }

    // Collect attestor names, rejecting duplicates.
    let mut seen_names: alloc::collections::BTreeSet<&str> = alloc::collections::BTreeSet::new();
    for attestor in &config.attestors.registry {
        if attestor.name.trim().is_empty() {
            return Err("attestor name cannot be empty or whitespace".to_string());
        }
        if !seen_names.insert(attestor.name.as_str()) {
            return Err(format!(
                "duplicate attestor name '{}': each attestor name must be unique",
                attestor.name
            ));
        }
    }

    let attestors: alloc::vec::Vec<&str> = seen_names.iter().copied().collect();

    if let Some(operations) = &config.operations {
        if let Some(templates) = &operations.templates {
            let mut seen_op_ids: alloc::collections::BTreeSet<&str> =
                alloc::collections::BTreeSet::new();
            for template in templates {
                if !seen_op_ids.insert(template.id.as_str()) {
                    return Err(format!(
                        "duplicate operation template id '{}': each template id must be unique",
                        template.id
                    ));
                }
                if !attestors.contains(&template.attestor.as_str()) {
                    return Err(format!(
                        "operation '{}' references unknown attestor '{}'",
                        template.id, template.attestor
                    ));
                }
            }
        }
    }

    if let Some(security) = &config.security {
        if let Some(rate_limits) = &security.rate_limits {
            for rate_limit in rate_limits {
                if !attestors.contains(&rate_limit.attestor.as_str()) {
                    return Err(format!(
                        "rate limit references unknown attestor '{}'",
                        rate_limit.attestor
                    ));
                }
                // Issue #1126: reject zero rate limits
                if rate_limit.requests_per_minute == 0 {
                    return Err(format!(
                        "rate limit for '{}': requests_per_minute must be positive (got 0)",
                        rate_limit.attestor
                    ));
                }
                if rate_limit.requests_per_hour == 0 {
                    return Err(format!(
                        "rate limit for '{}': requests_per_hour must be positive (got 0)",
                        rate_limit.attestor
                    ));
                }
            }
        }

        if let Some(requirements) = &security.multisig_requirements {
            for requirement in requirements {
                // Issue #1126: reject zero signature requirements
                if requirement.required_signatures == 0 {
                    return Err(format!(
                        "multisig requirement for '{}': required_signatures must be positive (got 0)",
                        requirement.operation
                    ));
                }
                for signatory in &requirement.signatory_attestors {
                    if !attestors.contains(&signatory.as_str()) {
                        return Err(format!(
                            "multisig requirement '{}' references unknown attestor '{}'",
                            requirement.operation, signatory
                        ));
                    }
                }
            }
        }
    }

    if let Some(proxy) = &config.proxy {
        proxy.validate().map_err(|err| format!("proxy: {err}"))?;
    }

    // Duplicate asset codes in stablecoin.reserve_composition produce ambiguous
    // routing: the same asset cannot appear in two reserve slots.
    if let Some(stablecoin) = &config.stablecoin {
        if let Some(reserve_composition) = &stablecoin.reserve_composition {
            let mut seen_assets: alloc::collections::BTreeSet<String> =
                alloc::collections::BTreeSet::new();
            for entry in reserve_composition {
                let key = entry.asset.trim().to_ascii_uppercase();
                if key.is_empty() {
                    return Err(
                        "stablecoin.reserve_composition entry asset cannot be empty or whitespace"
                            .to_string(),
                    );
                }
                if !seen_assets.insert(key.clone()) {
                    return Err(format!(
                        "duplicate asset '{}' in stablecoin.reserve_composition: \
                         each asset must appear at most once",
                        entry.asset
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod proxy_config_tests {
    use super::*;

    /// Minimal valid config JSON used as a base for proxy tests.
    fn base_config_json(proxy_section: &str) -> String {
        alloc::format!(
            r#"{{
                "contract": {{
                    "name": "test-anchor",
                    "version": "1.0.0",
                    "network": "stellar-testnet"
                }},
                "attestors": {{
                    "registry": [{{
                        "name": "attestor-1",
                        "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                        "role": "kyc-issuer",
                        "enabled": true
                    }}]
                }}
                {proxy_section}
            }}"#
        )
    }

    #[test]
    fn test_config_without_proxy_parses_successfully() {
        let json = base_config_json("");
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        assert!(config.proxy.is_none(), "proxy should be None when absent");
    }

    #[test]
    fn test_config_with_proxy_url_parses_correctly() {
        let proxy_section =
            r#","proxy": {"proxy_url": "http://proxy.corp.example.com:3128", "no_proxy": null}"#;
        let json = base_config_json(proxy_section);
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        let proxy = config.proxy.expect("proxy should be Some");
        assert_eq!(
            proxy.proxy_url.as_deref(),
            Some("http://proxy.corp.example.com:3128")
        );
        assert!(proxy.no_proxy.is_none());
        assert!(proxy.is_configured());
    }

    #[test]
    fn test_config_with_proxy_url_and_no_proxy_list() {
        let proxy_section = r#","proxy": {"proxy_url": "http://proxy.corp.example.com:3128", "no_proxy": "localhost,127.0.0.1"}"#;
        let json = base_config_json(proxy_section);
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        let proxy = config.proxy.expect("proxy should be Some");
        assert_eq!(
            proxy.proxy_url.as_deref(),
            Some("http://proxy.corp.example.com:3128")
        );
        assert_eq!(proxy.no_proxy.as_deref(), Some("localhost,127.0.0.1"));
    }

    #[test]
    fn test_config_with_null_proxy_fields() {
        let proxy_section = r#","proxy": {"proxy_url": null, "no_proxy": null}"#;
        let json = base_config_json(proxy_section);
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        let proxy = config.proxy.expect("proxy key present → Some");
        assert!(proxy.proxy_url.is_none());
        assert!(proxy.no_proxy.is_none());
        assert!(
            !proxy.is_configured(),
            "null proxy_url means not configured"
        );
    }

    #[test]
    fn test_config_proxy_is_configured_helper() {
        let configured = ProxyConfig {
            proxy_url: Some("http://proxy.example.com:3128".to_string()),
            no_proxy: None,
            ..ProxyConfig::default()
        };
        assert!(configured.is_configured());

        let unconfigured = ProxyConfig::default();
        assert!(!unconfigured.is_configured());
    }

    #[test]
    fn test_config_toml_with_proxy() {
        let toml_input = r#"
[contract]
name = "test-anchor"
version = "1.0.0"
network = "stellar-testnet"

[[attestors.registry]]
name = "attestor-1"
address = "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ"
role = "kyc-issuer"
enabled = true

[proxy]
proxy_url = "http://proxy.corp.example.com:3128"
no_proxy = "localhost"
"#;
        let config = parse_runtime_config_str(toml_input, ConfigFormat::Toml).unwrap();
        let proxy = config.proxy.expect("proxy should be Some");
        assert_eq!(
            proxy.proxy_url.as_deref(),
            Some("http://proxy.corp.example.com:3128")
        );
        assert_eq!(proxy.no_proxy.as_deref(), Some("localhost"));
    }

    // ── Proxy credentials and validation (#606) ───────────────────────────────

    #[test]
    fn test_config_with_proxy_credentials_and_per_scheme_urls() {
        let proxy_section = r#","proxy": {
            "proxy_url": "http://proxy.corp.example.com:3128",
            "https_proxy_url": "http://tls-proxy.corp.example.com:3129",
            "no_proxy": "localhost",
            "credentials": {"username": "svc-anchor", "password": "s3cret"}
        }"#;
        let json = base_config_json(proxy_section);
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        let proxy = config.proxy.expect("proxy should be Some");
        assert_eq!(
            proxy.https_proxy_url.as_deref(),
            Some("http://tls-proxy.corp.example.com:3129")
        );
        let creds = proxy
            .credentials
            .as_ref()
            .expect("credentials should be Some");
        assert_eq!(creds.username, "svc-anchor");
        assert_eq!(creds.password, "s3cret");
        assert!(proxy.has_credentials());
    }

    #[test]
    fn test_config_toml_with_proxy_credentials() {
        let toml_input = r#"
[contract]
name = "test-anchor"
version = "1.0.0"
network = "stellar-testnet"

[[attestors.registry]]
name = "attestor-1"
address = "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ"
role = "kyc-issuer"
enabled = true

[proxy]
http_proxy_url = "http://http-proxy.corp:3128"
https_proxy_url = "http://tls-proxy.corp:3129"

[proxy.credentials]
username = "svc-anchor"
password = "s3cret"
"#;
        let config = parse_runtime_config_str(toml_input, ConfigFormat::Toml).unwrap();
        let proxy = config.proxy.expect("proxy should be Some");
        assert_eq!(
            proxy.http_proxy_url.as_deref(),
            Some("http://http-proxy.corp:3128")
        );
        assert_eq!(
            proxy.credentials.as_ref().map(|c| c.username.as_str()),
            Some("svc-anchor")
        );
    }

    #[test]
    fn test_config_rejects_invalid_proxy_scheme_at_parse_time() {
        let proxy_section = r#","proxy": {"proxy_url": "socks5://proxy.corp:1080"}"#;
        let json = base_config_json(proxy_section);
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("proxy_url"),
            "error must name the failing proxy field, got: {err}"
        );
        assert!(
            err.contains("pattern") || err.contains("invalid proxy URL"),
            "non-http(s) proxy schemes must be rejected, got: {err}"
        );
    }

    #[test]
    fn test_config_rejects_credentials_without_proxy_url() {
        let proxy_section = r#","proxy": {"credentials": {"username": "svc", "password": "pw"}}"#;
        let json = base_config_json(proxy_section);
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(err.contains("no proxy URL configured"), "got: {err}");
    }

    #[test]
    fn test_config_rejects_credentials_missing_password() {
        let proxy_section = r#","proxy": {"proxy_url": "http://proxy.corp:3128", "credentials": {"username": "svc"}}"#;
        let json = base_config_json(proxy_section);
        assert!(
            parse_runtime_config_str(&json, ConfigFormat::Json).is_err(),
            "credentials without a password field must be rejected"
        );
    }

    #[test]
    fn test_config_rejects_unknown_proxy_field() {
        let proxy_section =
            r#","proxy": {"proxy_url": "http://proxy.corp:3128", "pasword": "typo"}"#;
        let json = base_config_json(proxy_section);
        assert!(
            parse_runtime_config_str(&json, ConfigFormat::Json).is_err(),
            "unknown proxy fields (likely typos) must be rejected"
        );
    }

    #[test]
    fn test_config_rejects_empty_credential_username() {
        let proxy_section = r#","proxy": {"proxy_url": "http://proxy.corp:3128", "credentials": {"username": "", "password": "pw"}}"#;
        let json = base_config_json(proxy_section);
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("username"),
            "error must name the failing credential field, got: {err}"
        );
        assert!(
            err.contains("minLength") || err.contains("cannot be empty"),
            "blank credential usernames must be rejected, got: {err}"
        );
    }
}

#[cfg(all(test, feature = "std"))]
mod hot_reload_tests {
    use super::*;

    const VALID_CONFIG: &str = r#"{
        "contract": {
            "name": "test-anchor",
            "version": "1.0.0",
            "network": "stellar-testnet"
        },
        "attestors": {
            "registry": [{
                "name": "attestor-1",
                "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                "role": "kyc-issuer",
                "enabled": true
            }]
        }
    }"#;

    const VALID_CONFIG_V2: &str = r#"{
        "contract": {
            "name": "test-anchor-v2",
            "version": "2.0.0",
            "network": "stellar-testnet"
        },
        "attestors": {
            "registry": [{
                "name": "attestor-1",
                "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                "role": "kyc-issuer",
                "enabled": true
            }]
        }
    }"#;

    const INVALID_CONFIG: &str = r#"{
        "contract": {
            "name": "",
            "version": "1.0.0",
            "network": "stellar-testnet"
        },
        "attestors": {
            "registry": []
        }
    }"#;

    /// Create a unique scratch file path under the OS temp dir for this test
    /// process. `ext` selects the file extension (`""` yields an extensionless
    /// path) so extension-dispatch tests exercise the intended file names.
    fn scratch_path(label: &str, ext: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let suffix = if ext.is_empty() {
            alloc::string::String::new()
        } else {
            alloc::format!(".{ext}")
        };
        std::env::temp_dir().join(format!(
            "anchorkit_hot_reload_{}_{}_{}{}",
            label,
            std::process::id(),
            nanos,
            suffix
        ))
    }

    /// Write `content`, sleeping briefly beforehand so the resulting mtime is
    /// observably later than any previous write to the same path (guards
    /// against flakiness from coarse filesystem mtime resolution).
    fn write_with_advanced_mtime(path: &std::path::Path, content: &str) {
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(path, content).expect("write scratch config");
    }

    #[test]
    fn test_manager_new_loads_valid_config() {
        let path = scratch_path("new_valid", "json");
        fs::write(&path, VALID_CONFIG).unwrap();

        let manager = RuntimeConfigManager::new(&path).expect("valid config should load");
        assert_eq!(manager.current().contract.name, "test-anchor");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_manager_new_rejects_invalid_config() {
        let path = scratch_path("new_invalid", "json");
        fs::write(&path, INVALID_CONFIG).unwrap();

        let result = RuntimeConfigManager::new(&path);
        assert!(result.is_err(), "empty contract.name must be rejected");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_reload_picks_up_valid_change() {
        let path = scratch_path("reload_valid", "json");
        fs::write(&path, VALID_CONFIG).unwrap();
        let manager = RuntimeConfigManager::new(&path).unwrap();
        assert_eq!(manager.current().contract.name, "test-anchor");

        fs::write(&path, VALID_CONFIG_V2).unwrap();
        manager
            .reload()
            .expect("reload of a valid config must succeed");
        assert_eq!(manager.current().contract.name, "test-anchor-v2");
        assert_eq!(manager.current().contract.version, "2.0.0");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_reload_rejects_invalid_change_and_keeps_previous_config() {
        let path = scratch_path("reload_invalid", "json");
        fs::write(&path, VALID_CONFIG).unwrap();
        let manager = RuntimeConfigManager::new(&path).unwrap();
        assert_eq!(manager.current().contract.name, "test-anchor");

        fs::write(&path, INVALID_CONFIG).unwrap();
        let result = manager.reload();
        assert!(result.is_err(), "invalid reload input must be rejected");

        // Previous valid configuration must still be active.
        assert_eq!(
            manager.current().contract.name,
            "test-anchor",
            "a rejected reload must not mutate the active configuration"
        );

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_reload_rejects_malformed_json() {
        let path = scratch_path("reload_malformed", "json");
        fs::write(&path, VALID_CONFIG).unwrap();
        let manager = RuntimeConfigManager::new(&path).unwrap();

        fs::write(&path, "{ this is not valid json").unwrap();
        let result = manager.reload();
        assert!(result.is_err(), "malformed JSON must be rejected");
        assert_eq!(manager.current().contract.name, "test-anchor");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_reload_if_changed_skips_when_file_untouched() {
        let path = scratch_path("reload_if_unchanged", "json");
        fs::write(&path, VALID_CONFIG).unwrap();
        let manager = RuntimeConfigManager::new(&path).unwrap();

        // No modification since load: has_changed() must report false and
        // reload_if_changed() must be a no-op returning Ok(false).
        assert!(!manager.has_changed());
        let result = manager.reload_if_changed();
        assert_eq!(result, Ok(false));
        assert_eq!(manager.current().contract.name, "test-anchor");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_reload_if_changed_reloads_when_file_modified() {
        let path = scratch_path("reload_if_changed", "json");
        write_with_advanced_mtime(&path, VALID_CONFIG);
        let manager = RuntimeConfigManager::new(&path).unwrap();

        write_with_advanced_mtime(&path, VALID_CONFIG_V2);
        let result = manager.reload_if_changed();
        assert_eq!(result, Ok(true));
        assert_eq!(manager.current().contract.name, "test-anchor-v2");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_manager_new_reports_missing_file() {
        let path = scratch_path("does_not_exist", "json");
        let result = RuntimeConfigManager::new(&path);
        assert!(result.is_err());
    }

    // ── #806: blank-path guard ────────────────────────────────────────────────

    #[test]
    fn test_load_blank_path_returns_clear_error() {
        // An empty path must be rejected with a configuration-level error
        // before any filesystem access is attempted.
        let result = load_runtime_config_file("");
        assert!(result.is_err(), "blank path must be rejected");
        let err = result.unwrap_err();
        assert!(
            err.contains("blank"),
            "error message should mention 'blank', got: {err}"
        );
    }

    #[test]
    fn test_load_nonblank_missing_path_returns_io_error() {
        // A non-blank path that does not exist must still produce an I/O error
        // (not the blank-path error), preserving the existing error classification.
        let path = scratch_path("definitely_does_not_exist_nonblank", "json");
        let result = load_runtime_config_file(&path);
        assert!(result.is_err(), "missing nonblank path must error");
        let err = result.unwrap_err();
        // The error should NOT mention "blank" — it must be an OS I/O error.
        assert!(
            !err.contains("blank"),
            "missing-file error must not say 'blank', got: {err}"
        );
    }

    // ── #unsupported-format: clear diagnostic for bad extensions ─────────────

    #[test]
    fn test_load_yaml_extension_names_supported_formats() {
        let path = scratch_path("config", "yaml");
        fs::write(&path, "{}").unwrap();
        let err = load_runtime_config_file(&path).unwrap_err();
        fs::remove_file(&path).ok();
        assert!(
            err.contains(".json") && err.contains(".toml"),
            "unsupported extension error must name both supported formats, got: {err}",
        );
    }

    #[test]
    fn test_load_extensionless_path_names_supported_formats() {
        let path = scratch_path("configrc", ""); // no dot → no extension
        fs::write(&path, "{}").unwrap();
        let err = load_runtime_config_file(&path).unwrap_err();
        fs::remove_file(&path).ok();
        assert!(
            err.contains(".json") && err.contains(".toml"),
            "no-extension error must name both supported formats, got: {err}",
        );
    }

    #[test]
    fn test_load_json_extension_still_parses_successfully() {
        let path = scratch_path("valid_ext_check.json", "json");
        fs::write(&path, VALID_CONFIG).unwrap();
        let result = load_runtime_config_file(&path);
        fs::remove_file(&path).ok();
        assert!(
            result.is_ok(),
            "valid .json config must load, got: {:?}",
            result
        );
    }

    #[test]
    fn test_load_toml_extension_still_parses_successfully() {
        let toml = r#"
[contract]
name = "test-anchor"
version = "1.0.0"
network = "stellar-testnet"

[[attestors.registry]]
name = "attestor-1"
address = "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ"
role = "kyc-issuer"
enabled = true
"#;
        let path = scratch_path("valid_ext_check", "toml");
        fs::write(&path, toml).unwrap();
        let result = load_runtime_config_file(&path);
        fs::remove_file(&path).ok();
        assert!(
            result.is_ok(),
            "valid .toml config must load, got: {:?}",
            result
        );
    }
}

#[cfg(test)]
mod config_validation_tests {
    use super::*;

    fn valid_config_json() -> String {
        r#"{
            "contract": {
                "name": "test-anchor",
                "version": "1.0.0",
                "network": "stellar-testnet"
            },
            "attestors": {
                "registry": [{
                    "name": "attestor-1",
                    "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                    "role": "kyc-issuer",
                    "enabled": true
                }]
            }
        }"#
        .to_string()
    }

    #[test]
    fn test_zero_rate_limit_requests_per_minute_rejected() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "security": {
                "rate_limits": [{
                    "attestor": "attestor-1",
                    "requests_per_minute": 0,
                    "requests_per_hour": 100
                }]
            }
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("requests_per_minute must be positive"),
            "got: {err}"
        );
        assert!(err.contains("got 0"), "got: {err}");
    }

    #[test]
    fn test_zero_rate_limit_requests_per_hour_rejected() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "security": {
                "rate_limits": [{
                    "attestor": "attestor-1",
                    "requests_per_minute": 10,
                    "requests_per_hour": 0
                }]
            }
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("requests_per_hour must be positive"),
            "got: {err}"
        );
        assert!(err.contains("got 0"), "got: {err}");
    }

    #[test]
    fn test_positive_rate_limits_accepted() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "security": {
                "rate_limits": [{
                    "attestor": "attestor-1",
                    "requests_per_minute": 10,
                    "requests_per_hour": 100
                }]
            }
        }"#;
        let config = parse_runtime_config_str(json, ConfigFormat::Json).unwrap();
        assert_eq!(
            config.security.unwrap().rate_limits.unwrap()[0].requests_per_minute,
            10
        );
    }

    #[test]
    fn test_zero_multisig_required_signatures_rejected() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "security": {
                "multisig_requirements": [{
                    "operation": "high_value_transfer",
                    "required_signatures": 0,
                    "signatory_attestors": ["attestor-1"]
                }]
            }
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("required_signatures"),
            "error must name the failing field, got: {err}"
        );
        assert!(
            err.contains("minimum") || err.contains("must be positive"),
            "zero required signatures must be rejected, got: {err}"
        );
    }

    #[test]
    fn test_positive_multisig_required_signatures_accepted() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "security": {
                "multisig_requirements": [{
                    "operation": "high_value_transfer",
                    "required_signatures": 2,
                    "signatory_attestors": ["attestor-1"]
                }]
            }
        }"#;
        let config = parse_runtime_config_str(json, ConfigFormat::Json).unwrap();
        assert_eq!(
            config.security.unwrap().multisig_requirements.unwrap()[0].required_signatures,
            2
        );
    }

    // ── #1125: duplicate operation template IDs ───────────────────────────────

    #[test]
    fn test_duplicate_operation_template_id_rejected() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "operations": {
                "templates": [
                    {
                        "id": "op-deposit",
                        "name": "Deposit",
                        "attestor": "attestor-1",
                        "operation_type": "deposit",
                        "required_fields": ["amount"],
                        "replay_protection": "enabled"
                    },
                    {
                        "id": "op-deposit",
                        "name": "Deposit Duplicate",
                        "attestor": "attestor-1",
                        "operation_type": "deposit",
                        "required_fields": ["amount"],
                        "replay_protection": "enabled"
                    }
                ]
            }
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("duplicate operation template id"),
            "expected duplicate-id error, got: {err}"
        );
        assert!(
            err.contains("op-deposit"),
            "error should name the duplicate id, got: {err}"
        );
    }

    #[test]
    fn test_unique_operation_template_ids_accepted() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "operations": {
                "templates": [
                    {
                        "id": "op-deposit",
                        "name": "Deposit",
                        "attestor": "attestor-1",
                        "operation_type": "deposit",
                        "required_fields": ["amount"],
                        "replay_protection": "enabled"
                    },
                    {
                        "id": "op-withdraw",
                        "name": "Withdraw",
                        "attestor": "attestor-1",
                        "operation_type": "withdrawal",
                        "required_fields": ["amount"],
                        "replay_protection": "enabled"
                    }
                ]
            }
        }"#;
        let config = parse_runtime_config_str(json, ConfigFormat::Json).unwrap();
        let templates = config.operations.unwrap().templates.unwrap();
        assert_eq!(templates.len(), 2);
        assert_eq!(templates[0].id, "op-deposit");
        assert_eq!(templates[1].id, "op-withdraw");
    }

    // ── Path-based schema error messages ─────────────────────────────────────

    /// An invalid attestor role (not in the schema's enum) must produce an
    /// error that identifies the nested field path
    /// (`attestors.registry[0].role`) and the violated constraint (`enum`),
    /// making it immediately actionable without the operator having to
    /// consult the schema separately.
    #[cfg(feature = "std")]
    #[test]
    fn schema_error_for_invalid_attestor_role_includes_field_path() {
        let bad = r#"{
            "contract": {
                "name": "test-anchor",
                "version": "1.0.0",
                "network": "stellar-testnet"
            },
            "attestors": {
                "registry": [{
                    "name": "kyc-issuer",
                    "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                    "role": "not-a-valid-role",
                    "enabled": true
                }]
            }
        }"#;
        let err = parse_runtime_config_str(bad, ConfigFormat::Json).unwrap_err();

        // The error must mention the nested field path.
        assert!(
            err.contains("attestors") && err.contains("registry") && err.contains("role"),
            "error must identify the failing field path, got:\n{err}"
        );
        // The violated constraint (enum) must appear in the message.
        assert!(
            err.contains("enum"),
            "error must name the violated constraint (enum), got:\n{err}"
        );
        // The raw field value must never be echoed back (security: no secret leakage).
        assert!(
            !err.contains("not-a-valid-role"),
            "error must not echo the invalid field value, got:\n{err}"
        );
    }

    /// A `session_timeout_seconds` value that exceeds the schema's `maximum`
    /// (86400) must produce an error that names the nested field
    /// (`sessions.session_timeout_seconds`) and the violated constraint
    /// (`maximum`), and must not repeat the offending integer literal.
    #[cfg(feature = "std")]
    #[test]
    fn schema_error_for_session_timeout_out_of_range_includes_field_path() {
        let bad = r#"{
            "contract": {
                "name": "test-anchor",
                "version": "1.0.0",
                "network": "stellar-testnet"
            },
            "attestors": {
                "registry": [{
                    "name": "kyc-issuer",
                    "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                    "role": "kyc-issuer",
                    "enabled": true
                }]
            },
            "sessions": {
                "session_timeout_seconds": 999999
            }
        }"#;
        let err = parse_runtime_config_str(bad, ConfigFormat::Json).unwrap_err();

        // The error must mention the nested field path.
        assert!(
            err.contains("sessions") && err.contains("session_timeout_seconds"),
            "error must identify the failing field path, got:\n{err}"
        );
        // The violated constraint (`maximum`) must appear.
        assert!(
            err.contains("maximum"),
            "error must name the violated constraint (maximum), got:\n{err}"
        );
    }

    /// Existing valid configs must continue to parse through the new
    /// error-formatting code path without any regression.
    #[cfg(feature = "std")]
    #[test]
    fn schema_error_formatting_does_not_break_valid_config() {
        let good = r#"{
            "contract": {
                "name": "test-anchor",
                "version": "1.0.0",
                "network": "stellar-testnet"
            },
            "attestors": {
                "registry": [{
                    "name": "kyc-issuer",
                    "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ",
                    "role": "kyc-issuer",
                    "enabled": true
                }]
            },
            "sessions": {
                "session_timeout_seconds": 3600
            }
        }"#;
        let result = parse_runtime_config_str(good, ConfigFormat::Json);
        assert!(
            result.is_ok(),
            "valid config must still parse successfully, got: {:?}",
            result.err()
        );
    }

    // ── Issue: whitespace-only contract fields ────────────────────────────────

    #[test]
    fn test_whitespace_only_contract_version_rejected() {
        // A version string that is entirely whitespace is indistinguishable from
        // an absent value and must be rejected with a clear field-level error.
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "   ", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]}
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("contract.version"),
            "error must name the offending field, got: {err}"
        );
        assert!(
            err.contains("whitespace") || err.contains("empty"),
            "error must describe the constraint, got: {err}"
        );
    }

    #[test]
    fn test_whitespace_only_contract_network_rejected() {
        // A network string that is entirely whitespace must be rejected.
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "  \t  "},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]}
        }"#;
        let err = parse_runtime_config_str(json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("contract.network"),
            "error must name the offending field, got: {err}"
        );
        assert!(
            err.contains("whitespace") || err.contains("empty"),
            "error must describe the constraint, got: {err}"
        );
    }

    #[test]
    fn test_non_whitespace_contract_version_and_network_accepted() {
        // A config with non-whitespace version and network must continue to load.
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]}
        }"#;
        assert!(
            parse_runtime_config_str(json, ConfigFormat::Json).is_ok(),
            "valid version and network must be accepted"
        );
    }

    // ── Issue: duplicate assets in stablecoin.reserve_composition ────────────

    fn stablecoin_config_json(reserve_composition: &str) -> String {
        alloc::format!(
            r#"{{
                "contract": {{"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"}},
                "attestors": {{"registry": [{{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}}]}},
                "stablecoin": {{
                    "name": "Test Stable",
                    "symbol": "TUST",
                    "decimals": 6,
                    "reserve_currency": "USD",
                    "reserve_composition": {reserve_composition}
                }}
            }}"#
        )
    }

    #[test]
    fn test_duplicate_reserve_asset_rejected() {
        // Two entries with the same asset code (case-insensitive) must be rejected.
        let json = stablecoin_config_json(
            r#"[
                {"asset": "USDC", "target_percentage": 60.0, "minimum_percentage": 50.0},
                {"asset": "USDC", "target_percentage": 40.0, "minimum_percentage": 30.0}
            ]"#,
        );
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("duplicate asset"),
            "error must name the constraint, got: {err}"
        );
        assert!(
            err.contains("USDC"),
            "error must name the duplicate asset, got: {err}"
        );
        assert!(
            err.contains("reserve_composition"),
            "error must reference the field, got: {err}"
        );
    }

    #[test]
    fn test_duplicate_reserve_asset_case_insensitive_rejected() {
        // "usdc" and "USDC" refer to the same asset and must be caught.
        let json = stablecoin_config_json(
            r#"[
                {"asset": "usdc", "target_percentage": 60.0, "minimum_percentage": 50.0},
                {"asset": "USDC", "target_percentage": 40.0, "minimum_percentage": 30.0}
            ]"#,
        );
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("duplicate asset"),
            "case-insensitive duplicate must be rejected, got: {err}"
        );
    }

    #[test]
    fn test_unique_reserve_assets_accepted() {
        // A well-formed reserve composition with distinct assets must be accepted.
        let json = stablecoin_config_json(
            r#"[
                {"asset": "USDC", "target_percentage": 60.0, "minimum_percentage": 50.0},
                {"asset": "USDT", "target_percentage": 40.0, "minimum_percentage": 30.0}
            ]"#,
        );
        let config = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap();
        let entries = config.stablecoin.unwrap().reserve_composition.unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].asset, "USDC");
        assert_eq!(entries[1].asset, "USDT");
    }

    #[test]
    fn test_whitespace_only_reserve_asset_rejected() {
        // A reserve composition entry whose asset field is blank must be rejected.
        let json = stablecoin_config_json(
            r#"[
                {"asset": "   ", "target_percentage": 60.0, "minimum_percentage": 50.0}
            ]"#,
        );
        let err = parse_runtime_config_str(&json, ConfigFormat::Json).unwrap_err();
        assert!(
            err.contains("reserve_composition"),
            "blank asset error must reference the field, got: {err}"
        );
    }

    // ── #1605: deprecation warnings ───────────────────────────────────────────

    #[test]
    fn test_deprecation_warning_names_key_replacement_and_timing() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "sessions": {"session_timeout": 3600}
        }"#;
        let value: Value = serde_json::from_str(json).unwrap();
        let warnings = collect_deprecation_warnings(&value);
        assert_eq!(warnings.len(), 1, "expected one deprecation warning");
        let warning = &warnings[0];
        assert_eq!(warning.key, "sessions.session_timeout");
        assert_eq!(
            warning.replacement.as_deref(),
            Some("sessions.session_timeout_seconds")
        );
        assert!(
            warning.migration_timing.contains("schema 2.0"),
            "timing must explain migration window, got: {}",
            warning.migration_timing
        );
        let message = warning.message();
        assert!(message.contains("sessions.session_timeout"));
        assert!(message.contains("sessions.session_timeout_seconds"));
        assert!(message.contains("schema 2.0"));
    }

    #[test]
    fn test_no_deprecation_warnings_for_current_config() {
        let json = valid_config_json();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(
            collect_deprecation_warnings(&value).is_empty(),
            "current config must not emit deprecation warnings"
        );
    }

    // ── #1606: schema version in offline reports ──────────────────────────────

    #[test]
    fn test_offline_validation_report_includes_schema_version() {
        let json = valid_config_json();
        let report = validate_config_offline(&json, ConfigFormat::Json).unwrap();
        assert_eq!(report.schema_version, CONFIG_SCHEMA_VERSION);
        assert!(report.deprecation_warnings.is_empty());

        let as_json = report.to_json();
        assert_eq!(
            as_json.get("schema_version").and_then(|v| v.as_str()),
            Some(CONFIG_SCHEMA_VERSION),
            "JSON report must include schema_version"
        );
        assert!(
            as_json
                .get("deprecation_warnings")
                .map(|v| v.is_array())
                .unwrap_or(false),
            "JSON report must include deprecation_warnings array"
        );

        let text = report.to_text();
        assert!(
            text.contains(&format!("schema_version: {CONFIG_SCHEMA_VERSION}")),
            "text report must include schema version, got: {text}"
        );
    }

    #[test]
    fn test_offline_validation_report_surfaces_deprecation_warnings() {
        let json = r#"{
            "contract": {"name": "test-anchor", "version": "1.0.0", "network": "stellar-testnet"},
            "attestors": {"registry": [{"name": "attestor-1", "address": "GBBD6A7KNZF5WNWQEPZP5DYJD2AYUTLXRB6VXJ4RCX4RTNPPQVNF3GQ", "role": "kyc-issuer", "enabled": true}]},
            "monitoring": {"metrics_prefix": "anchor"}
        }"#;
        let report = validate_config_offline(json, ConfigFormat::Json).unwrap();
        assert_eq!(report.deprecation_warnings.len(), 1);
        assert_eq!(report.deprecation_warnings[0].key, "monitoring.metrics_prefix");
        let text = report.to_text();
        assert!(text.contains("deprecated config key 'monitoring.metrics_prefix'"));
        assert!(text.contains("monitoring.metrics_namespace"));
    }
}
