//! Execution planning and JSON config compilers for `sing-box v1.14.10` and `Xray-core v26.12.22`.

pub mod matcher;
pub mod planner;
pub mod preview;
pub mod singbox;
pub mod xray;

pub use matcher::{RouteMatchResult, match_route};
pub use planner::{
    BuildContext, ClashApiEndpoint, ExecutionPlan, LocalSocksEndpoint, TandemPlanner,
};
pub use preview::CompiledPreview;
pub use singbox::SingBoxConfigBuilder;
pub use xray::XrayConfigBuilder;
