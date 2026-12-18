use crate::config::{RouteAction, RouterConfig};

pub const YOUTUBE_DOMAINS: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtubei.googleapis.com",
    "youtube-nocookie.com",
    "yt3.googleusercontent.com",
];

pub const DISCORD_DOMAINS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "discordcdn.com",
    "discordstatus.com",
];

pub const INSTAGRAM_DOMAINS: &[&str] = &[
    "instagram.com",
    "cdninstagram.com",
    "ig.me",
    "igcdn.com",
    "fbcdn.net",
    "facebook.com",
    "meta.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub matched_rule: &'static str,
}

fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn matches_suffix(domain: &str, suffix: &str) -> bool {
    let d = normalize_domain(domain);
    let s = normalize_domain(suffix);
    if d.is_empty() || s.is_empty() {
        return false;
    }
    d == s || d.ends_with(&format!(".{s}"))
}

fn matches_any(domain: &str, list: &[&str]) -> bool {
    list.iter().any(|suffix| matches_suffix(domain, suffix))
}

pub fn decide_route(host: Option<&str>, cfg: &RouterConfig) -> RouteDecision {
    let Some(raw_host) = host else {
        return RouteDecision {
            action: cfg.default_action,
            matched_rule: "default_no_host",
        };
    };

    let domain = normalize_domain(raw_host);
    if domain.is_empty() {
        return RouteDecision {
            action: cfg.default_action,
            matched_rule: "default_empty_host",
        };
    }

    // 1. Custom user rules take highest priority (first match wins).
    for rule in &cfg.custom_rules {
        if matches_suffix(&domain, &rule.domain_suffix) {
            return RouteDecision {
                action: rule.action,
                matched_rule: "custom_rule",
            };
        }
    }

    // 2. Instagram preset -> Upstream proxy (or optional DPI fallback / direct).
    if cfg.presets.instagram_enabled && matches_any(&domain, INSTAGRAM_DOMAINS) {
        if cfg.upstream.is_valid() {
            return RouteDecision {
                action: RouteAction::UpstreamProxy,
                matched_rule: "preset_instagram_upstream",
            };
        }
        if cfg.presets.instagram_dpi_fallback && cfg.dpi.enabled {
            return RouteDecision {
                action: RouteAction::DpiBypass,
                matched_rule: "preset_instagram_dpi_fallback",
            };
        }
        return RouteDecision {
            action: RouteAction::Direct,
            matched_rule: "preset_instagram_no_upstream",
        };
    }

    // 3. YouTube preset -> DPI bypass (optional upstream fallback).
    if cfg.presets.youtube_enabled && matches_any(&domain, YOUTUBE_DOMAINS) {
        if cfg.dpi.enabled {
            return RouteDecision {
                action: RouteAction::DpiBypass,
                matched_rule: "preset_youtube_dpi",
            };
        }
        if cfg.presets.dpi_fallback_to_upstream && cfg.upstream.is_valid() {
            return RouteDecision {
                action: RouteAction::UpstreamProxy,
                matched_rule: "preset_youtube_upstream",
            };
        }
    }

    // 4. Discord preset -> DPI bypass (optional upstream fallback).
    if cfg.presets.discord_enabled && matches_any(&domain, DISCORD_DOMAINS) {
        if cfg.dpi.enabled {
            return RouteDecision {
                action: RouteAction::DpiBypass,
                matched_rule: "preset_discord_dpi",
            };
        }
        if cfg.presets.dpi_fallback_to_upstream && cfg.upstream.is_valid() {
            return RouteDecision {
                action: RouteAction::UpstreamProxy,
                matched_rule: "preset_discord_upstream",
            };
        }
    }

    RouteDecision {
        action: cfg.default_action,
        matched_rule: "default",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainRule;

    #[test]
    fn matches_exact_and_subdomains_only() {
        assert!(matches_suffix("youtube.com", "youtube.com"));
        assert!(matches_suffix("m.YOUTUBE.com.", "youtube.com"));
        assert!(matches_suffix("rr1---sn.googlevideo.com", "googlevideo.com"));
        assert!(!matches_suffix("notyoutube.com", "youtube.com"));
        assert!(!matches_suffix("fakegooglevideo.com", "googlevideo.com"));
    }

    #[test]
    fn routes_youtube_and_discord_to_dpi_bypass() {
        let cfg = RouterConfig::default();
        assert_eq!(
            decide_route(Some("www.youtube.com"), &cfg).action,
            RouteAction::DpiBypass
        );
        assert_eq!(
            decide_route(Some("gateway.discord.gg"), &cfg).action,
            RouteAction::DpiBypass
        );
    }

    #[test]
    fn routes_instagram_to_upstream_when_configured() {
        let mut cfg = RouterConfig::default();
        cfg.upstream.enabled = true;
        cfg.upstream.host = "127.0.0.1".into();
        cfg.upstream.port = 1080;

        assert_eq!(
            decide_route(Some("i.instagram.com"), &cfg).action,
            RouteAction::UpstreamProxy
        );
        assert_eq!(
            decide_route(Some("scontent.cdninstagram.com"), &cfg).action,
            RouteAction::UpstreamProxy
        );
    }

    #[test]
    fn instagram_falls_back_when_no_upstream() {
        let mut cfg = RouterConfig::default();
        assert_eq!(
            decide_route(Some("instagram.com"), &cfg).action,
            RouteAction::Direct
        );

        cfg.presets.instagram_dpi_fallback = true;
        assert_eq!(
            decide_route(Some("instagram.com"), &cfg).action,
            RouteAction::DpiBypass
        );
    }

    #[test]
    fn custom_rules_override_presets() {
        let mut cfg = RouterConfig::default();
        cfg.custom_rules.push(DomainRule {
            domain_suffix: "youtube.com".into(),
            action: RouteAction::Block,
        });
        let decision = decide_route(Some("www.youtube.com"), &cfg);
        assert_eq!(decision.action, RouteAction::Block);
        assert_eq!(decision.matched_rule, "custom_rule");
    }

    #[test]
    fn unknown_domains_use_default_action() {
        let cfg = RouterConfig::default();
        assert_eq!(
            decide_route(Some("example.org"), &cfg).action,
            RouteAction::Direct
        );
    }
}
