//! Subscription profile and HTTP metadata models.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AutoSelectGroup, AutoSelectIcon, AutoSelectListMode, Node, PingType, ProxyPingMode,
    ServerSortOrder, SpeedTestProvider,
};

const fn default_true() -> bool {
    true
}

/// Returns a stable exclusion key for a node within its subscription so exclusions survive refreshes.
#[must_use]
pub fn node_exclusion_key(node: &Node) -> String {
    format!(
        "{}|{}|{}",
        node.name.trim(),
        node.server.trim().to_ascii_lowercase(),
        node.port
    )
}

/// Returns a stable exclusion key scoped to a specific subscription ID (used for global auto-select).
#[must_use]
pub fn global_node_exclusion_key(sub_id: Uuid, node: &Node) -> String {
    format!("{}|{}", sub_id, node_exclusion_key(node))
}

/// Returns `true` if a node name belongs to the LTE auto-select pool.
#[must_use]
pub fn is_lte_node(node: &Node) -> bool {
    node.name.to_ascii_lowercase().contains("lte")
}

/// A remote or local subscription containing proxy nodes and provider metadata.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    /// Stable local identifier.
    pub id: Uuid,
    /// Display name (user-assigned or derived from `profile-title`).
    pub name: String,
    /// Optional manual display name set by the user in Settings (preserved across refreshes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
    /// Source subscription URL, if remote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Parsed provider metadata from HTTP headers.
    #[serde(default)]
    pub meta: SubscriptionMeta,
    /// Nodes imported from this subscription.
    #[serde(default)]
    pub nodes: Vec<Node>,
    /// Unix timestamp (seconds) of the last successful refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix: Option<i64>,
    /// Optional per-subscription `User-Agent` override (`None` inherits global setting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_user_agent: Option<String>,
    /// Optional per-subscription `X-HWID` toggle (`Some(true)` sends, `Some(false)` omits, `None` inherits global).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_hwid: Option<bool>,
    /// Optional per-subscription auto-update interval in hours (`Some(0)` disables, `None` inherits global).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u32>,
    /// Optional per-subscription HTTP fetch timeout in seconds (`None` inherits global).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Per-subscription server sorting order.
    #[serde(default)]
    pub sort_order: ServerSortOrder,
    /// Automatically refresh this subscription when Twine starts.
    #[serde(default)]
    pub auto_update_on_start: bool,
    /// Automatically TCP-ping servers in this subscription when Twine starts.
    #[serde(default)]
    pub auto_ping_on_start: bool,
    /// Whether this subscription is pinned to the top of the Servers list.
    #[serde(default)]
    pub pinned: bool,
    /// Optional per-subscription ping type override (`None` inherits global default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_type: Option<PingType>,
    /// Optional per-subscription `via Proxy` mode override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_ping_mode: Option<ProxyPingMode>,
    /// Optional per-subscription test URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_url: Option<String>,
    /// Optional per-subscription ping concurrency override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_concurrency: Option<u32>,
    /// Optional per-subscription speed test provider override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test_provider: Option<SpeedTestProvider>,
    /// Optional per-subscription toggle to run ping alongside speed test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test_with_ping: Option<bool>,
    /// Master toggle for this subscription's compact auto-select strip (`true` by default).
    #[serde(default = "default_true")]
    pub auto_select_enabled: bool,
    /// User-configurable auto-select groups for this subscription (custom name, icon, Include/Exclude, keywords).
    #[serde(default)]
    pub auto_groups: Vec<AutoSelectGroup>,
    /// Tracks whether legacy `std`/`lte` auto-select fields have been migrated into `auto_groups`.
    #[serde(default)]
    pub auto_groups_migrated: bool,
    /// Stable node keys excluded from ping tests for this subscription.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ping_excluded: Vec<String>,
    /// Stable node keys excluded from speed tests for this subscription.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub speed_excluded: Vec<String>,
    /// Stable node keys hidden (archived) by the user from the main Servers list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived_nodes: Vec<String>,
    /// Stable node keys starred (pinned to Favorites) by the user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub favorite_nodes: Vec<String>,
    // Legacy read-only fields migrated once on load (never written back).
    #[serde(default, skip_serializing)]
    auto_std_enabled: Option<bool>,
    #[serde(default, skip_serializing)]
    auto_lte_enabled: Option<bool>,
    #[serde(default, skip_serializing)]
    auto_std_excluded: Vec<String>,
    #[serde(default, skip_serializing)]
    auto_lte_excluded: Vec<String>,
}

impl Subscription {
    /// Creates a new subscription with clean defaults (one `"Auto"` exclude group, no LTE split).
    #[must_use]
    pub fn new(
        id: Uuid,
        name: String,
        url: Option<String>,
        meta: SubscriptionMeta,
        nodes: Vec<Node>,
        updated_at_unix: Option<i64>,
    ) -> Self {
        Self {
            id,
            name,
            custom_name: None,
            url,
            meta,
            nodes,
            updated_at_unix,
            custom_user_agent: None,
            send_hwid: None,
            update_interval_hours: None,
            timeout_secs: None,
            sort_order: ServerSortOrder::Default,
            auto_update_on_start: false,
            auto_ping_on_start: false,
            pinned: false,
            ping_type: None,
            proxy_ping_mode: None,
            ping_url: None,
            ping_concurrency: None,
            speed_test_provider: None,
            speed_test_with_ping: None,
            auto_select_enabled: true,
            auto_groups: Self::default_auto_groups(),
            auto_groups_migrated: true,
            ping_excluded: Vec::new(),
            speed_excluded: Vec::new(),
            archived_nodes: Vec::new(),
            favorite_nodes: Vec::new(),
            auto_std_enabled: None,
            auto_lte_enabled: None,
            auto_std_excluded: Vec::new(),
            auto_lte_excluded: Vec::new(),
        }
    }

    /// Returns the clean default auto-select group list for a newly created subscription
    /// (one `"Auto"` group with no hardcoded LTE split).
    #[must_use]
    pub fn default_auto_groups() -> Vec<AutoSelectGroup> {
        vec![AutoSelectGroup::default_auto()]
    }

    /// Migrates legacy `std`/`lte` fields into `auto_groups` once on load.
    ///
    /// Returns `true` if the subscription was modified and should be persisted.
    pub fn migrate_legacy_auto_groups(&mut self) -> bool {
        if self.auto_groups_migrated {
            return false;
        }
        self.auto_groups_migrated = true;
        if !self.auto_groups.is_empty() {
            self.auto_std_enabled = None;
            self.auto_lte_enabled = None;
            self.auto_std_excluded.clear();
            self.auto_lte_excluded.clear();
            return true;
        }
        let mut auto =
            AutoSelectGroup::new("Auto", AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
        auto.enabled = self.auto_std_enabled.unwrap_or(true);
        auto.keys = std::mem::take(&mut self.auto_std_excluded);
        self.auto_groups.push(auto);

        let has_lte_nodes = self.nodes.iter().any(is_lte_node);
        let had_lte_excl = !self.auto_lte_excluded.is_empty();
        if had_lte_excl || (self.auto_lte_enabled == Some(true) && has_lte_nodes) {
            let mut lte =
                AutoSelectGroup::new("LTE", AutoSelectIcon::Signal, AutoSelectListMode::Include);
            lte.enabled = self.auto_lte_enabled.unwrap_or(true);
            if had_lte_excl {
                lte.mode = AutoSelectListMode::Exclude;
                lte.keys = std::mem::take(&mut self.auto_lte_excluded);
            } else {
                lte.keywords = vec!["lte".to_owned()];
            }
            self.auto_groups.push(lte);
        }
        self.auto_std_enabled = None;
        self.auto_lte_enabled = None;
        true
    }

    /// Returns `true` if the given node is hidden in this subscription's archive.
    #[must_use]
    pub fn is_node_archived(&self, node: &Node) -> bool {
        self.archived_nodes.contains(&node_exclusion_key(node))
    }

    /// Returns `true` if the given node is starred in Favorites.
    #[must_use]
    pub fn is_node_favorite(&self, node: &Node) -> bool {
        self.favorite_nodes.contains(&node_exclusion_key(node))
    }

    /// Copies all user-configured preferences and server exclusion/group lists from `existing`
    /// onto a freshly fetched copy of the same subscription.
    pub fn preserve_preferences_from(&mut self, existing: &Self) {
        self.custom_name.clone_from(&existing.custom_name);
        self.custom_user_agent
            .clone_from(&existing.custom_user_agent);
        self.send_hwid = existing.send_hwid;
        self.update_interval_hours = existing.update_interval_hours;
        self.timeout_secs = existing.timeout_secs;
        self.sort_order = existing.sort_order;
        self.auto_update_on_start = existing.auto_update_on_start;
        self.auto_ping_on_start = existing.auto_ping_on_start;
        self.pinned = existing.pinned;
        self.ping_type = existing.ping_type;
        self.proxy_ping_mode = existing.proxy_ping_mode;
        self.ping_url.clone_from(&existing.ping_url);
        self.ping_concurrency = existing.ping_concurrency;
        self.speed_test_provider = existing.speed_test_provider;
        self.speed_test_with_ping = existing.speed_test_with_ping;
        self.auto_select_enabled = existing.auto_select_enabled;
        self.auto_groups.clone_from(&existing.auto_groups);
        self.auto_groups_migrated = existing.auto_groups_migrated;
        self.ping_excluded.clone_from(&existing.ping_excluded);
        self.speed_excluded.clone_from(&existing.speed_excluded);
        self.archived_nodes.clone_from(&existing.archived_nodes);
        self.favorite_nodes.clone_from(&existing.favorite_nodes);
    }
}

/// Metadata extracted from HTTP subscription response headers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubscriptionMeta {
    /// Decoded `profile-title` header (supports plain UTF-8 and `base64:` prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Parsed `Subscription-Userinfo` quota and expiration data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<SubscriptionUserInfo>,
    /// Recommended auto-update interval in hours (`profile-update-interval`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u32>,
    /// Provider announcement banner (`announce`, supports `base64:` prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<String>,
    /// Provider dashboard link (`profile-web-page-url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_page_url: Option<String>,
    /// Provider support link (`support-url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    /// Informational pseudo-nodes extracted from the subscription body (e.g. remaining traffic, expiry, bot link).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub info_notices: Vec<String>,
}

/// Parsed values from the `Subscription-Userinfo` HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    /// Uploaded traffic in bytes.
    pub upload_bytes: u64,
    /// Downloaded traffic in bytes.
    pub download_bytes: u64,
    /// Total quota in bytes (`0` means unlimited or unspecified).
    pub total_bytes: u64,
    /// Optional expiration Unix timestamp in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix: Option<i64>,
}

impl SubscriptionUserInfo {
    /// Returns total consumed traffic (`upload + download`) using saturating arithmetic.
    #[must_use]
    pub const fn used_bytes(self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    /// Returns remaining bytes if a finite quota is present.
    #[must_use]
    pub const fn remaining_bytes(self) -> Option<u64> {
        if self.total_bytes == 0 {
            None
        } else {
            Some(self.total_bytes.saturating_sub(self.used_bytes()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Security, Transport};

    fn sample_node(name: &str, server: &str, port: u16) -> Node {
        Node {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            server: server.to_owned(),
            port,
            protocol: Protocol::Shadowsocks {
                method: "aes-128-gcm".to_owned(),
                password: "secret".to_owned(),
                plugin: None,
                plugin_opts: None,
            },
            transport: Transport::Tcp {
                header_type: None,
                host: None,
                path: None,
            },
            security: Security::None,
            raw_uri: None,
        }
    }

    #[test]
    fn preserve_preferences_keeps_auto_select_and_exclusions_across_refresh() {
        let node = sample_node("Finland", "fi.example.com", 443);
        let key = node_exclusion_key(&node);

        let mut grp =
            AutoSelectGroup::new("Europe", AutoSelectIcon::Globe, AutoSelectListMode::Include);
        grp.keys = vec![key.clone()];
        let existing = Subscription {
            id: Uuid::new_v4(),
            name: "Provider".to_owned(),
            custom_name: Some("My Sub".to_owned()),
            url: Some("https://example.com/sub".to_owned()),
            meta: SubscriptionMeta::default(),
            nodes: vec![node.clone()],
            updated_at_unix: None,
            custom_user_agent: None,
            send_hwid: Some(false),
            update_interval_hours: Some(6),
            timeout_secs: Some(30),
            sort_order: ServerSortOrder::Ping,
            auto_update_on_start: true,
            auto_ping_on_start: true,
            pinned: true,
            ping_type: None,
            proxy_ping_mode: None,
            ping_url: None,
            ping_concurrency: None,
            speed_test_provider: None,
            speed_test_with_ping: None,
            auto_select_enabled: true,
            auto_groups: vec![grp.clone()],
            auto_groups_migrated: true,
            ping_excluded: vec![key.clone()],
            speed_excluded: vec![key.clone()],
            archived_nodes: vec![key.clone()],
            favorite_nodes: Vec::new(),
            auto_std_enabled: None,
            auto_lte_enabled: None,
            auto_std_excluded: Vec::new(),
            auto_lte_excluded: Vec::new(),
        };

        let mut refreshed = Subscription {
            id: Uuid::new_v4(),
            name: "Provider New".to_owned(),
            custom_name: None,
            url: Some("https://example.com/sub".to_owned()),
            meta: SubscriptionMeta::default(),
            nodes: vec![sample_node("Finland", "FI.EXAMPLE.COM", 443)],
            updated_at_unix: Some(1234),
            custom_user_agent: None,
            send_hwid: None,
            update_interval_hours: None,
            timeout_secs: None,
            sort_order: ServerSortOrder::Default,
            auto_update_on_start: false,
            auto_ping_on_start: false,
            pinned: false,
            ping_type: None,
            proxy_ping_mode: None,
            ping_url: None,
            ping_concurrency: None,
            speed_test_provider: None,
            speed_test_with_ping: None,
            auto_select_enabled: true,
            auto_groups: Subscription::default_auto_groups(),
            auto_groups_migrated: true,
            ping_excluded: Vec::new(),
            speed_excluded: Vec::new(),
            archived_nodes: Vec::new(),
            favorite_nodes: Vec::new(),
            auto_std_enabled: None,
            auto_lte_enabled: None,
            auto_std_excluded: Vec::new(),
            auto_lte_excluded: Vec::new(),
        };

        refreshed.preserve_preferences_from(&existing);
        assert!(refreshed.auto_select_enabled);
        assert_eq!(refreshed.auto_groups, vec![grp]);
        assert_eq!(refreshed.ping_excluded, vec![key.clone()]);
        assert_eq!(refreshed.speed_excluded, vec![key.clone()]);
        assert_eq!(refreshed.archived_nodes, vec![key]);
        assert_eq!(
            node_exclusion_key(&refreshed.nodes[0]),
            node_exclusion_key(&node)
        );
    }

    #[test]
    fn legacy_subscription_json_migrates_without_forced_lte_split() {
        let json = r#"{"id":"00000000-0000-0000-0000-000000000001","name":"Legacy"}"#;
        let mut sub: Subscription = serde_json::from_str(json).expect("deserialize legacy sub");
        assert!(sub.auto_select_enabled);
        assert!(sub.migrate_legacy_auto_groups());
        assert_eq!(sub.auto_groups.len(), 1);
        assert_eq!(sub.auto_groups[0].name, "Auto");
        assert_eq!(sub.auto_groups[0].mode, AutoSelectListMode::Exclude);
        assert_eq!(sub.ping_excluded, Vec::<String>::new());
        assert_eq!(sub.speed_excluded, Vec::<String>::new());
        assert!(!sub.migrate_legacy_auto_groups());
    }
}
