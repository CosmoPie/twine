//! Core-agnostic domain models for Twine.

pub mod auto_select;
pub mod dns;
pub mod node;
pub mod routing;
pub mod settings;
pub mod subscription;

pub use auto_select::{AutoSelectGroup, AutoSelectIcon, AutoSelectListMode, parse_keywords};
pub use dns::{DnsConfig, DnsStrategy, TunDnsMode};
pub use node::{
    Hysteria2Obfs, Node, Protocol, RealityConfig, Security, TlsConfig, Transport, XhttpMode,
};
pub use routing::{
    DEFAULT_ADBLOCK_SRS_URL, DEFAULT_ANTIZAPRET_SRS_URL, DEFAULT_GEOIP_DAT_URL,
    DEFAULT_GEOIP_RU_SRS_URL, DEFAULT_GEOSITE_DAT_URL, DEFAULT_GEOSITE_DISCORD_SRS_URL,
    DEFAULT_GEOSITE_PRIVATE_SRS_URL, DEFAULT_GEOSITE_RU_SRS_URL, DEFAULT_GEOSITE_YOUTUBE_SRS_URL,
    DEFAULT_ROSCOMVPN_GEOIP_DIRECT_SRS_URL, DEFAULT_ROSCOMVPN_GEOSITE_RU_SRS_URL, GeoSources,
    ProxyMode, RoutingPreset, RoutingProfile, RoutingRule, RuleAction, RuleSetFormat, RuleSetRef,
};
pub use settings::{
    AccentColor, AppSettings, CoreMode, FragmentConfig, GlobalAutoSelectConfig, InboundMode,
    NoiseConfig, PingType, ProxyPingMode, ServerSortOrder, SpeedTestProvider, ThemeMode,
    WindowMaterial,
};
pub use subscription::{
    Subscription, SubscriptionMeta, SubscriptionUserInfo, global_node_exclusion_key, is_lte_node,
    node_exclusion_key,
};
