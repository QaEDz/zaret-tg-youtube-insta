use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    DpiBypass,
    UpstreamProxy,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyScheme {
    Socks5,
    Http,
}

impl Default for ProxyScheme {
    fn default() -> Self {
        Self::Socks5
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub scheme: ProxyScheme,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_upstream_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
}

fn default_upstream_port() -> u16 {
    1080
}

fn default_connect_timeout_ms() -> u64 {
    8000
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scheme: ProxyScheme::Socks5,
            host: String::new(),
            port: default_upstream_port(),
            username: None,
            password: None,
            connect_timeout_ms: default_connect_timeout_ms(),
        }
    }
}

impl UpstreamConfig {
    pub fn is_valid(&self) -> bool {
        self.enabled && !self.host.trim().is_empty() && self.port > 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Byte offset inside the TLS ClientHello record to perform the first split.
    #[serde(default = "default_split_pos")]
    pub split_pos: usize,
    /// Also split inside the SNI hostname itself when detected.
    #[serde(default = "default_true")]
    pub split_sni: bool,
    /// Delay between split TCP writes in milliseconds (helps avoid coalescing).
    #[serde(default = "default_delay_ms")]
    pub delay_ms: u64,
    /// Split plain HTTP requests before the Host header value.
    #[serde(default = "default_true")]
    pub split_http_host: bool,
    /// Block QUIC (UDP 443) so clients fall back to TCP/TLS where DPI desync works.
    #[serde(default = "default_true")]
    pub block_quic_udp_443: bool,
    /// Optional local ByeDPI SOCKS5 port (e.g. 10809). When set, DpiBypass routes chain to it.
    #[serde(default)]
    pub byedpi_port: Option<u16>,
}

fn default_true() -> bool {
    true
}

fn default_split_pos() -> usize {
    2
}

fn default_delay_ms() -> u64 {
    15
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            split_pos: default_split_pos(),
            split_sni: true,
            delay_ms: default_delay_ms(),
            split_http_host: true,
            block_quic_udp_443: true,
            byedpi_port: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRule {
    pub domain_suffix: String,
    pub action: RouteAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicePresets {
    #[serde(default = "default_true")]
    pub youtube_enabled: bool,
    #[serde(default = "default_true")]
    pub discord_enabled: bool,
    #[serde(default = "default_true")]
    pub instagram_enabled: bool,
    /// Fallback to DPI bypass for Instagram when no upstream proxy is configured.
    #[serde(default)]
    pub instagram_dpi_fallback: bool,
    /// Use upstream proxy for YouTube/Discord if DPI bypass is disabled.
    #[serde(default)]
    pub dpi_fallback_to_upstream: bool,
}

impl Default for ServicePresets {
    fn default() -> Self {
        Self {
            youtube_enabled: true,
            discord_enabled: true,
            instagram_enabled: true,
            instagram_dpi_fallback: false,
            dpi_fallback_to_upstream: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_connect_timeout_ms")]
    pub direct_timeout_ms: u64,
    #[serde(default)]
    pub dpi: DpiConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub presets: ServicePresets,
    #[serde(default)]
    pub custom_rules: Vec<DomainRule>,
    #[serde(default = "default_action_direct")]
    pub default_action: RouteAction,
}

fn default_listen_addr() -> String {
    "127.0.0.1:10808".to_string()
}

fn default_action_direct() -> RouteAction {
    RouteAction::Direct
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            direct_timeout_ms: default_connect_timeout_ms(),
            dpi: DpiConfig::default(),
            upstream: UpstreamConfig::default(),
            presets: ServicePresets::default(),
            custom_rules: Vec::new(),
            default_action: RouteAction::Direct,
        }
    }
}
