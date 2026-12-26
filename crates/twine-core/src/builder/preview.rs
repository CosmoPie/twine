//! Pretty-printed Raw JSON preview builder for `sing-box` and `Xray-core` inspection.
//!
//! By default, secrets (`uuid`, `id`, `password`, `private_key`, `secret`, Reality keys, etc.)
//! are redacted to `"<REDACTED>"` so screenshots and "Copy JSON" never leak VPN credentials.

use serde_json::Value;

use crate::error::BuildError;
use crate::model::{CoreMode, Node};

use super::planner::{BuildContext, ExecutionPlan, TandemPlanner};

/// Keys redacted by default in Raw JSON preview output.
const REDACTED_KEYS: &[&str] = &[
    "uuid",
    "id",
    "password",
    "pass",
    "private_key",
    "pre_shared_key",
    "secret",
    "public_key",
    "publickey",
    "short_id",
    "shortid",
    "seed",
];

/// Pretty-printed JSON preview of the compiled core config(s) without touching disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPreview {
    /// Human-readable engine summary (e.g. `"Tandem: sing-box → Xray"`).
    pub engine_summary: String,
    /// Pretty-printed `sing-box v1.14.10` JSON, if used in this plan.
    pub singbox_json: Option<String>,
    /// Pretty-printed `Xray-core v26.12.22` JSON, if used in this plan.
    pub xray_json: Option<String>,
}

impl CompiledPreview {
    /// Compiles a live redacted Raw JSON preview for `node` under `core_mode` and `ctx`.
    pub fn build(node: &Node, core_mode: CoreMode, ctx: &BuildContext) -> Result<Self, BuildError> {
        let plan = TandemPlanner::plan(node, core_mode, ctx)?;
        Self::from_plan(&plan)
    }

    /// Compiles a live redacted Raw JSON preview for an auto-select group under `core_mode` and `ctx`.
    pub fn build_auto_select(
        members: &[&Node],
        core_mode: CoreMode,
        ctx: &BuildContext,
    ) -> Result<Self, BuildError> {
        let plan = TandemPlanner::plan_auto_select(members, core_mode, ctx)?;
        Self::from_plan(&plan)
    }

    /// Compiles an unredacted JSON preview strictly for in-memory binary validation (`sing-box check` / `xray -test`).
    pub fn build_unredacted(
        node: &Node,
        core_mode: CoreMode,
        ctx: &BuildContext,
    ) -> Result<Self, BuildError> {
        let plan = TandemPlanner::plan(node, core_mode, ctx)?;
        Self::from_plan_with_redaction(&plan, false)
    }

    /// Compiles an unredacted auto-select JSON preview strictly for binary validation.
    pub fn build_auto_select_unredacted(
        members: &[&Node],
        core_mode: CoreMode,
        ctx: &BuildContext,
    ) -> Result<Self, BuildError> {
        let plan = TandemPlanner::plan_auto_select(members, core_mode, ctx)?;
        Self::from_plan_with_redaction(&plan, false)
    }

    /// Converts an [`ExecutionPlan`] into a formatted preview with all secrets redacted.
    pub fn from_plan(plan: &ExecutionPlan) -> Result<Self, BuildError> {
        Self::from_plan_with_redaction(plan, true)
    }

    /// Converts an [`ExecutionPlan`] into a formatted preview, optionally redacting sensitive fields.
    pub fn from_plan_with_redaction(
        plan: &ExecutionPlan,
        redact: bool,
    ) -> Result<Self, BuildError> {
        let fmt_val = |val: &Value| -> Result<String, BuildError> {
            if redact {
                let mut cloned = val.clone();
                redact_secrets(&mut cloned);
                serde_json::to_string_pretty(&cloned)
                    .map_err(|e| BuildError::InvalidConfig(e.to_string()))
            } else {
                serde_json::to_string_pretty(val)
                    .map_err(|e| BuildError::InvalidConfig(e.to_string()))
            }
        };

        let preview = match plan {
            ExecutionPlan::SingBoxOnly { singbox_config, .. } => Self {
                engine_summary: "sing-box v1.14.10 (standalone)".to_owned(),
                singbox_json: Some(fmt_val(singbox_config)?),
                xray_json: None,
            },
            ExecutionPlan::Tandem {
                singbox_config,
                xray_config,
                ..
            } => Self {
                engine_summary: "Tandem: sing-box v1.14.10 → Xray v26.12.22".to_owned(),
                singbox_json: Some(fmt_val(singbox_config)?),
                xray_json: Some(fmt_val(xray_config)?),
            },
            ExecutionPlan::XrayOnly { xray_config } => Self {
                engine_summary: "Xray-core v26.12.22 (standalone)".to_owned(),
                singbox_json: None,
                xray_json: Some(fmt_val(xray_config)?),
            },
        };
        Ok(preview)
    }
}

/// Recursively replaces sensitive credential values inside a compiled JSON config with `"<REDACTED>"`.
pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if REDACTED_KEYS.iter().any(|&k| key.eq_ignore_ascii_case(k))
                    && matches!(val, Value::String(s) if !s.is_empty())
                {
                    *val = Value::String("<REDACTED>".to_owned());
                } else {
                    redact_secrets(val);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_secrets(item);
            }
        }
        _ => {}
    }
}
