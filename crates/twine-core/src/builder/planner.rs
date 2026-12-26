//! Tandem execution planner (`Auto` / `sing-box` / `Xray`) and build context types.

use std::net::IpAddr;
use std::path::PathBuf;

use rand::Rng;
use rand::distr::Alphanumeric;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::BuildError;
use crate::model::{
    CoreMode, DnsConfig, FragmentConfig, InboundMode, Node, NoiseConfig, ProxyMode, RoutingProfile,
};

use super::singbox::{SingBoxConfigBuilder, SingBoxTarget};
use super::xray::XrayConfigBuilder;

/// Local Clash API connection parameters (always bound to `127.0.0.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashApiEndpoint {
    /// Local loopback port.
    pub port: u16,
    /// Ephemeral Bearer token for API authentication.
    pub secret: String,
}

impl ClashApiEndpoint {
    /// Creates an endpoint with a cryptographically random ephemeral secret.
    #[must_use]
    pub fn with_ephemeral_secret(port: u16) -> Self {
        Self {
            port,
            secret: random_token(24),
        }
    }

    /// Returns `127.0.0.1:<port>` for `experimental.clash_api.external_controller`.
    #[must_use]
    pub fn controller_addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

/// Ephemeral loopback SOCKS5 bridge between `sing-box` and `xray.exe` in tandem mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSocksEndpoint {
    /// Loopback port where `xray.exe` listens.
    pub port: u16,
    /// Ephemeral username.
    pub username: String,
    /// Ephemeral password.
    pub password: String,
}

impl LocalSocksEndpoint {
    /// Creates a loopback SOCKS5 endpoint with random one-time credentials.
    #[must_use]
    pub fn with_ephemeral_auth(port: u16) -> Self {
        Self {
            port,
            username: "twine".to_owned(),
            password: random_token(24),
        }
    }
}

/// All runtime parameters required to compile a core configuration.
#[derive(Debug, Clone)]
pub struct BuildContext {
    /// Capture mode (`SystemProxy` or `Tun`).
    pub inbound_mode: InboundMode,
    /// High-level routing mode (`Rule`, `Global`, or `Direct`).
    pub proxy_mode: ProxyMode,
    /// Local `mixed` port for `SystemProxy` mode (or SOCKS port in pure `Xray` mode).
    pub mixed_port: u16,
    /// Secondary HTTP port used only in pure `Xray` mode (defaults to `mixed_port + 1`).
    pub xray_http_port: u16,
    /// Loopback Clash API endpoint for `sing-box`.
    pub clash_api: ClashApiEndpoint,
    /// Loopback SOCKS5 endpoint reserved for tandem `xray.exe`.
    pub tandem_socks: LocalSocksEndpoint,
    /// Full path to Twine's `xray.exe` binary (used for strict `process_path` TUN anti-loop).
    pub xray_binary_path: Option<PathBuf>,
    /// Pre-resolved IP addresses of the active proxy server (used for deterministic TUN anti-loop).
    pub resolved_server_ips: Vec<IpAddr>,
    /// DNS settings (`RealIP` default for Win11 TUN).
    pub dns: DnsConfig,
    /// Traffic fragmentation settings.
    pub fragment: FragmentConfig,
    /// Packet noise injection settings.
    pub noise: NoiseConfig,
    /// Active routing profile.
    pub routing: RoutingProfile,
}

impl Default for BuildContext {
    fn default() -> Self {
        Self {
            inbound_mode: InboundMode::SystemProxy,
            proxy_mode: ProxyMode::Rule,
            mixed_port: 2080,
            xray_http_port: 2081,
            clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
            tandem_socks: LocalSocksEndpoint::with_ephemeral_auth(10808),
            xray_binary_path: None,
            resolved_server_ips: Vec::new(),
            dns: DnsConfig::default(),
            fragment: FragmentConfig::default(),
            noise: NoiseConfig::default(),
            routing: RoutingProfile::default(),
        }
    }
}

/// Output of [`TandemPlanner::plan`]: exact core process(es) and JSON configs to run.
#[derive(Debug, Clone)]
pub enum ExecutionPlan {
    /// Run `sing-box` alone.
    SingBoxOnly {
        /// Validated `sing-box v1.14.10` JSON config.
        singbox_config: Value,
        /// Clash API connection details.
        clash_api: ClashApiEndpoint,
    },
    /// Run `sing-box` in front (routing/DNS/TUN/Clash API) chained into local `xray.exe`.
    Tandem {
        /// `sing-box v1.14.10` frontend JSON config.
        singbox_config: Value,
        /// Minimal `Xray-core v26.12.22` backend bridge JSON config.
        xray_config: Value,
        /// Ephemeral loopback SOCKS5 bridge parameters.
        tandem_socks: LocalSocksEndpoint,
        /// Clash API connection details.
        clash_api: ClashApiEndpoint,
    },
    /// Run pure `Xray-core` alone.
    XrayOnly {
        /// Standalone `Xray-core v26.12.22` JSON config.
        xray_config: Value,
    },
}

/// Decides which core(s) to launch for a given [`Node`] and [`CoreMode`] and compiles their configs.
pub struct TandemPlanner;

impl TandemPlanner {
    /// Plans and compiles configs for `node` under `core_mode` and `ctx`.
    pub fn plan(
        node: &Node,
        core_mode: CoreMode,
        ctx: &BuildContext,
    ) -> Result<ExecutionPlan, BuildError> {
        match core_mode {
            CoreMode::Auto => {
                let needs_xray_obfuscation =
                    node.supported_by_xray() && (ctx.fragment.enabled || ctx.noise.enabled);
                if node.requires_xray() || needs_xray_obfuscation {
                    let xray_config = XrayConfigBuilder::build_tandem_bridge(
                        node,
                        &ctx.tandem_socks,
                        &ctx.fragment,
                        &ctx.noise,
                    )?;
                    let singbox_config = SingBoxConfigBuilder::build(
                        SingBoxTarget::Tandem {
                            upstream_nodes: &[node],
                            socks: &ctx.tandem_socks,
                        },
                        ctx,
                    )?;
                    Ok(ExecutionPlan::Tandem {
                        singbox_config,
                        xray_config,
                        tandem_socks: ctx.tandem_socks.clone(),
                        clash_api: ctx.clash_api.clone(),
                    })
                } else {
                    let singbox_config =
                        SingBoxConfigBuilder::build(SingBoxTarget::DirectNode(node), ctx)?;
                    Ok(ExecutionPlan::SingBoxOnly {
                        singbox_config,
                        clash_api: ctx.clash_api.clone(),
                    })
                }
            }
            CoreMode::SingBox => {
                if let Some(reason) = node.xray_requirement_reason() {
                    return Err(BuildError::UnsupportedBySingBox {
                        node_name: node.name.clone(),
                        reason: reason.to_owned(),
                    });
                }
                let singbox_config =
                    SingBoxConfigBuilder::build(SingBoxTarget::DirectNode(node), ctx)?;
                Ok(ExecutionPlan::SingBoxOnly {
                    singbox_config,
                    clash_api: ctx.clash_api.clone(),
                })
            }
            CoreMode::Xray => {
                if !node.supported_by_xray() {
                    return Err(BuildError::UnsupportedByXray {
                        node_name: node.name.clone(),
                        reason: format!("protocol {}", node.badge()),
                    });
                }
                let xray_config = XrayConfigBuilder::build_standalone(node, ctx)?;
                Ok(ExecutionPlan::XrayOnly { xray_config })
            }
        }
    }

    /// Plans and compiles configs for a native auto-select (`urltest` / `leastPing`) group across `members`.
    pub fn plan_auto_select(
        members: &[&Node],
        core_mode: CoreMode,
        ctx: &BuildContext,
    ) -> Result<ExecutionPlan, BuildError> {
        if members.is_empty() {
            return Err(BuildError::InvalidConfig(
                "auto-select group has no compatible servers".to_owned(),
            ));
        }

        match core_mode {
            CoreMode::SingBox => {
                let native: Vec<&Node> = members
                    .iter()
                    .copied()
                    .filter(|n| !n.requires_xray())
                    .collect();
                if native.is_empty() {
                    return Err(BuildError::UnsupportedBySingBox {
                        node_name: "Auto Select".to_owned(),
                        reason: "all group members require Xray-core".to_owned(),
                    });
                }
                let singbox_config = SingBoxConfigBuilder::build_urltest(&native, ctx)?;
                Ok(ExecutionPlan::SingBoxOnly {
                    singbox_config,
                    clash_api: ctx.clash_api.clone(),
                })
            }
            CoreMode::Xray => {
                let supported: Vec<&Node> = members
                    .iter()
                    .copied()
                    .filter(|n| n.supported_by_xray())
                    .collect();
                if supported.is_empty() {
                    return Err(BuildError::UnsupportedByXray {
                        node_name: "Auto Select".to_owned(),
                        reason: "no group members are supported by Xray-core".to_owned(),
                    });
                }
                let xray_config = XrayConfigBuilder::build_balancer_standalone(&supported, ctx)?;
                Ok(ExecutionPlan::XrayOnly { xray_config })
            }
            CoreMode::Auto => {
                let wants_xray_obfuscation = ctx.fragment.enabled || ctx.noise.enabled;
                let xray_supported: Vec<&Node> = members
                    .iter()
                    .copied()
                    .filter(|n| n.supported_by_xray())
                    .collect();
                let native: Vec<&Node> = members
                    .iter()
                    .copied()
                    .filter(|n| !n.requires_xray())
                    .collect();
                if native.is_empty() || (wants_xray_obfuscation && !xray_supported.is_empty()) {
                    let target_members = if native.is_empty() {
                        members
                    } else {
                        &xray_supported
                    };
                    let xray_config = XrayConfigBuilder::build_tandem_balancer_bridge(
                        target_members,
                        &ctx.tandem_socks,
                        &ctx.fragment,
                        &ctx.noise,
                    )?;
                    let singbox_config = SingBoxConfigBuilder::build(
                        SingBoxTarget::Tandem {
                            upstream_nodes: target_members,
                            socks: &ctx.tandem_socks,
                        },
                        ctx,
                    )?;
                    Ok(ExecutionPlan::Tandem {
                        singbox_config,
                        xray_config,
                        tandem_socks: ctx.tandem_socks.clone(),
                        clash_api: ctx.clash_api.clone(),
                    })
                } else {
                    let singbox_config = SingBoxConfigBuilder::build_urltest(&native, ctx)?;
                    Ok(ExecutionPlan::SingBoxOnly {
                        singbox_config,
                        clash_api: ctx.clash_api.clone(),
                    })
                }
            }
        }
    }
}

fn random_token(len: usize) -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}
