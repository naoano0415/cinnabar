//! Runtime SOCKS5 proxy resolution for Rust HTTP clients and spawned `bedrock-core` processes.

use std::{
    process::Command,
    sync::{OnceLock, RwLock},
};

use launcher::proxy::{ENV_VAR, ProxySettings, resolve_effective_url};

#[derive(Default)]
struct ProxyState {
    cli_override: Option<String>,
    saved: ProxySettings,
}

fn state() -> &'static RwLock<ProxyState> {
    static STATE: OnceLock<RwLock<ProxyState>> = OnceLock::new();
    STATE.get_or_init(|| RwLock::new(ProxyState::default()))
}

/// Records the process-wide `--socks5-proxy` CLI override.
pub fn set_cli_override(url: Option<String>) {
    if let Ok(mut guard) = state().write() {
        guard.cli_override = url;
    }
}

/// Updates the active saved settings from `settings.json` or the Settings UI.
pub fn set_saved(settings: &ProxySettings) {
    if let Ok(mut guard) = state().write() {
        guard.saved = settings.sanitized();
    }
}

/// Returns the effective SOCKS5 proxy URL (`CLI > CINNABAR_SOCKS5_PROXY > settings.json`).
#[must_use]
pub fn effective_url() -> Option<String> {
    let env_override = std::env::var(ENV_VAR).ok();
    let guard = state().read().ok()?;
    resolve_effective_url(
        guard.cli_override.as_deref(),
        env_override.as_deref(),
        &guard.saved,
    )
}

/// Returns a label when the proxy is overridden outside `settings.json`.
#[must_use]
pub fn override_label() -> Option<&'static str> {
    if let Ok(guard) = state().read()
        && guard
            .cli_override
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        return Some("--socks5-proxy");
    }
    if std::env::var(ENV_VAR)
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Some(ENV_VAR);
    }
    None
}

/// Applies the active SOCKS5 proxy (excluding loopback/localhost) to a `reqwest::ClientBuilder`.
#[must_use]
pub fn apply_to_reqwest(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let Some(url) = effective_url() else {
        return builder;
    };
    match reqwest::Proxy::all(&url) {
        Ok(proxy) => {
            let proxy = proxy.no_proxy(reqwest::NoProxy::from_string("localhost,127.0.0.1,::1"));
            builder.proxy(proxy)
        }
        Err(error) => {
            tracing::warn!(
                proxy = %launcher::proxy::redact_proxy_url(&url),
                "ignoring invalid SOCKS5 proxy URL for HTTP client: {error}"
            );
            builder
        }
    }
}

/// Passes the active SOCKS5 proxy to a spawned `bedrock-core` process via environment variable
/// (avoiding credential exposure in process command-line arguments).
pub fn apply_to_core_command(command: &mut Command) {
    if let Some(url) = effective_url() {
        command.env(ENV_VAR, url);
    } else {
        command.env_remove(ENV_VAR);
    }
}
