use std::collections::HashMap;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::constants::PROTOCOL_VERSION;
use crate::schemas::{
    CheckContext, CheckResult, CollectContext, ControlDefinition, EvidenceBatch, HealthCheckResult,
    MapValue, PluginManifest,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolMethod {
    Manifest,
    HealthCheck,
    Collect,
    EvaluateCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolRequest {
    pub protocol_version: String,
    pub method: ProtocolMethod,
    #[serde(default)]
    pub context: Option<CollectContext>,
    #[serde(default)]
    pub check_request: Option<CheckContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub result: Option<Value>,
}

impl ProtocolResponse {
    pub fn success(val: Value) -> Self {
        Self {
            ok: true,
            error: None,
            result: Some(val),
        }
    }

    pub fn failure(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            result: None,
        }
    }
}

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

pub trait PlatformPlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;
    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult>;
    fn collect<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, EvidenceBatch>;
}

pub trait CompliancePlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;
    fn controls(&self) -> Result<Vec<ControlDefinition>, String>;
    fn evaluate_check<'a>(
        &'a self,
        _check_function: &'a str,
        _context: &'a CheckContext,
    ) -> BoxFut<'a, Vec<CheckResult>> {
        Box::pin(async { Err("No custom check functions implemented".to_string()) })
    }
    fn law_corpus(&self) -> Vec<HashMap<String, String>> {
        Vec::new()
    }
}

/// Maximum protocol request size, matching the playground stdin cap.
pub const MAX_PROTOCOL_REQUEST_BYTES: usize = 1024 * 1024;

/// Parse one protocol request. Malformed, truncated, wrong-type and
/// oversized inputs return an error; this never panics on untrusted input.
pub fn parse_protocol_request(input: &str) -> Result<ProtocolRequest, String> {
    if input.len() > MAX_PROTOCOL_REQUEST_BYTES {
        return Err(format!(
            "Protocol request exceeds {MAX_PROTOCOL_REQUEST_BYTES} bytes; refusing to parse"
        ));
    }
    let req: ProtocolRequest = serde_json::from_str(input.trim())
        .map_err(|e| format!("Invalid protocol request JSON: {e}"))?;
    if req.protocol_version != PROTOCOL_VERSION {
        return Err(format!(
            "Unsupported protocol_version '{}', expected '{PROTOCOL_VERSION}'",
            req.protocol_version
        ));
    }
    Ok(req)
}

fn read_stdin_request() -> Result<ProtocolRequest, String> {
    let mut input = Vec::new();
    std::io::stdin()
        .take((MAX_PROTOCOL_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|e| format!("Failed reading stdin: {e}"))?;
    let input = String::from_utf8(input)
        .map_err(|_| "Invalid protocol request: stdin is not valid UTF-8".to_string())?;
    parse_protocol_request(&input)
}

fn success_response<T: Serialize>(value: T) -> ProtocolResponse {
    match serde_json::to_value(value) {
        Ok(value) => ProtocolResponse::success(value),
        Err(err) => ProtocolResponse::failure(format!("Failed to serialise plugin result: {err}")),
    }
}

fn print_response(resp: &ProtocolResponse) {
    match serde_json::to_string(resp) {
        Ok(line) => println!("{line}"),
        Err(err) => {
            println!("{{\"ok\":false,\"error\":\"Failed to serialise protocol response: {err}\"}}")
        }
    }
}

pub async fn serve_platform_plugin<P: PlatformPlugin>(plugin: &P) {
    let resp = match read_stdin_request() {
        Err(err) => ProtocolResponse::failure(err),
        Ok(req) => match req.method {
            ProtocolMethod::Manifest => success_response(plugin.manifest()),
            ProtocolMethod::HealthCheck => match req.context {
                None => ProtocolResponse::failure("Missing context for health_check"),
                Some(ctx) => match plugin.health_check(&ctx).await {
                    Ok(res) => success_response(res),
                    Err(err) => ProtocolResponse::failure(err),
                },
            },
            ProtocolMethod::Collect => match req.context {
                None => ProtocolResponse::failure("Missing context for collect"),
                Some(ctx) => match plugin.collect(&ctx).await {
                    Ok(batch) => success_response(batch),
                    Err(err) => ProtocolResponse::failure(err),
                },
            },
            ProtocolMethod::EvaluateCheck => {
                ProtocolResponse::failure("Platform plugins do not support evaluate_check")
            }
        },
    };
    print_response(&resp);
}

pub async fn serve_compliance_plugin<C: CompliancePlugin>(plugin: &C) {
    let resp = match read_stdin_request() {
        Err(err) => ProtocolResponse::failure(err),
        Ok(req) => match req.method {
            ProtocolMethod::Manifest => success_response(plugin.manifest()),
            ProtocolMethod::EvaluateCheck => match req.check_request {
                None => ProtocolResponse::failure("Missing check_request for evaluate_check"),
                Some(ctx) => {
                    let fn_name = ctx.control.rule.check_function.clone().unwrap_or_default();
                    match plugin.evaluate_check(&fn_name, &ctx).await {
                        Ok(results) => success_response(results),
                        Err(err) => ProtocolResponse::failure(err),
                    }
                }
            },
            _ => {
                ProtocolResponse::failure("Compliance plugins only support manifest/evaluate_check")
            }
        },
    };
    print_response(&resp);
}

pub fn empty_map() -> MapValue {
    MapValue::new()
}
