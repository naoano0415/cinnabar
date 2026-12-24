//! SOCKS5 proxy configuration shared by launcher settings, CLI/environment overrides,
//! Rust HTTP clients, and the spawned `bedrock-core` child process.

use serde::{Deserialize, Serialize};

/// Environment variable overriding the saved SOCKS5 proxy URL.
pub const ENV_VAR: &str = "CINNABAR_SOCKS5_PROXY";

/// Default SOCKS5 proxy port when omitted.
pub const DEFAULT_PORT: u16 = 1080;

/// Maximum UTF-8 byte length of a SOCKS5 host, username or password field.
pub const MAX_FIELD_BYTES: usize = 255;

/// Transient text-box drafts shown in Settings' SOCKS5 proxy panel.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyDraft {
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: String,
    /// Non-empty when an external source (`--socks5-proxy` or `CINNABAR_SOCKS5_PROXY`) overrides
    /// the saved settings.
    pub override_label: Option<&'static str>,
}

/// Persisted SOCKS5 proxy settings stored in `settings.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: DEFAULT_PORT,
            username: String::new(),
            password: String::new(),
        }
    }
}

impl ProxySettings {
    /// Returns a sanitized copy with trimmed host and clamped port/field lengths.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let host = trim_bytes(self.host.trim(), MAX_FIELD_BYTES).to_owned();
        let port = if self.port == 0 {
            DEFAULT_PORT
        } else {
            self.port
        };
        let username = trim_bytes(&self.username, MAX_FIELD_BYTES).to_owned();
        let password = trim_bytes(&self.password, MAX_FIELD_BYTES).to_owned();
        Self {
            enabled: self.enabled,
            host,
            port,
            username,
            password,
        }
    }

    /// Formats the active SOCKS5 URL (`socks5h://[user:pass@]host:port`) when enabled and valid.
    /// Uses `socks5h` so DNS resolution also runs through the proxy where supported.
    #[must_use]
    pub fn to_url(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let host = self.host.trim();
        if host.is_empty() || self.port == 0 {
            return None;
        }
        let formatted_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if !self.username.is_empty() || !self.password.is_empty() {
            let user = percent_encode_userinfo(&self.username);
            let pass = percent_encode_userinfo(&self.password);
            Some(format!(
                "socks5h://{user}:{pass}@{formatted_host}:{}",
                self.port
            ))
        } else {
            Some(format!("socks5h://{formatted_host}:{}", self.port))
        }
    }

    /// Formats a log- and UI-safe representation with credentials hidden.
    #[must_use]
    pub fn redacted_url(&self) -> Option<String> {
        self.to_url().map(|url| redact_proxy_url(&url))
    }
}

/// Validates and normalizes a SOCKS5 proxy URL from CLI or environment.
/// Accepts `socks5://`, `socks5h://`, or bare `host[:port]`.
pub fn parse_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("SOCKS5 proxy URL is empty".to_owned());
    }
    let (scheme, rest) = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let lower = scheme.to_ascii_lowercase();
        if lower != "socks5" && lower != "socks5h" {
            return Err(format!(
                "unsupported proxy scheme {scheme:?} (expected socks5 or socks5h)"
            ));
        }
        (lower, rest)
    } else {
        ("socks5h".to_owned(), trimmed)
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, hp)) => (Some(user), hp),
        None => (None, authority),
    };
    let (host, port) = split_host_port(hostport)?;
    if host.is_empty() {
        return Err("SOCKS5 proxy host is required".to_owned());
    }
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match userinfo {
        Some(user) => Ok(format!("{scheme}://{user}@{formatted_host}:{port}")),
        None => Ok(format!("{scheme}://{formatted_host}:{port}")),
    }
}

/// Resolves the effective SOCKS5 URL using precedence: CLI > env > saved settings.
#[must_use]
pub fn resolve_effective_url(
    cli_override: Option<&str>,
    env_override: Option<&str>,
    saved: &ProxySettings,
) -> Option<String> {
    if let Some(raw) = cli_override.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_proxy_url(raw).ok();
    }
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_proxy_url(raw).ok();
    }
    saved.to_url()
}

/// Returns a log-safe URL with any `user:pass@` portion replaced by `***@`.
#[must_use]
pub fn redact_proxy_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    match rest.rsplit_once('@') {
        Some((_, hostport)) => format!("{scheme}://***@{hostport}"),
        None => url.to_owned(),
    }
}

fn split_host_port(hostport: &str) -> Result<(&str, u16), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!("unclosed IPv6 host in {hostport:?}"));
        };
        if after.is_empty() {
            return Ok((host, DEFAULT_PORT));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(format!("invalid host:port {hostport:?}"));
        };
        let port = parse_port(port_str)?;
        return Ok((host, port));
    }
    if let Some((host, port_str)) = hostport.rsplit_once(':')
        && !host.contains(':')
    {
        let port = parse_port(port_str)?;
        return Ok((host, port));
    }
    Ok((hostport, DEFAULT_PORT))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid SOCKS5 port {raw:?}"))?;
    if port == 0 {
        return Err("SOCKS5 port must be between 1 and 65535".to_owned());
    }
    Ok(port)
}

fn percent_encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn trim_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_format_and_redact_urls() {
        let mut settings = ProxySettings::default();
        assert_eq!(settings.to_url(), None);

        settings.enabled = true;
        settings.host = "proxy.example.test".into();
        settings.port = 1081;
        assert_eq!(
            settings.to_url().as_deref(),
            Some("socks5h://proxy.example.test:1081")
        );

        settings.username = "user@name".into();
        settings.password = "p:ss/word".into();
        assert_eq!(
            settings.to_url().as_deref(),
            Some("socks5h://user%40name:p%3Ass%2Fword@proxy.example.test:1081")
        );
        assert_eq!(
            settings.redacted_url().as_deref(),
            Some("socks5h://***@proxy.example.test:1081")
        );
    }

    #[test]
    fn parse_proxy_url_accepts_valid_and_rejects_invalid() {
        assert_eq!(
            parse_proxy_url("socks5://127.0.0.1:1080").unwrap(),
            "socks5://127.0.0.1:1080"
        );
        assert_eq!(
            parse_proxy_url("proxy.example.test").unwrap(),
            "socks5h://proxy.example.test:1080"
        );
        assert_eq!(
            parse_proxy_url("socks5://[::1]:1085").unwrap(),
            "socks5://[::1]:1085"
        );
        assert!(parse_proxy_url("http://127.0.0.1:8080").is_err());
        assert!(parse_proxy_url("socks5://:1080").is_err());
        assert!(parse_proxy_url("socks5://host:0").is_err());
    }

    #[test]
    fn precedence_prefers_cli_then_env_then_saved() {
        let saved = ProxySettings {
            enabled: true,
            host: "saved.test".into(),
            port: 1080,
            ..Default::default()
        };
        assert_eq!(
            resolve_effective_url(
                Some("socks5://cli.test:1082"),
                Some("socks5://env.test:1081"),
                &saved
            )
            .as_deref(),
            Some("socks5://cli.test:1082")
        );
        assert_eq!(
            resolve_effective_url(None, Some("socks5://env.test:1081"), &saved).as_deref(),
            Some("socks5://env.test:1081")
        );
        assert_eq!(
            resolve_effective_url(None, None, &saved).as_deref(),
            Some("socks5h://saved.test:1080")
        );
    }
}
