//! SOCKS5 proxy settings rows inside Settings → General → Network.

use super::super::theme::{BODY, CAPTION, TEXT, TEXT_DIMMER};
use super::super::widgets;
use super::{Content, controls};
use launcher::menu::{MenuAction, MenuField};
use ui_engine::engine::screen::PaintError;

pub(super) fn draw(content: &mut Content<'_, '_>) -> Result<(), PaintError> {
    let saved = content.view.settings_options.proxy();
    let draft = content.view.proxy_draft.as_ref();
    let description = match draft.and_then(|d| d.override_label) {
        Some(source) => format!(
            "Route authentication, downloads, and RakNet server traffic through SOCKS5. Currently overridden by {source}."
        ),
        None => "Route authentication, downloads, and RakNet server traffic through a SOCKS5 proxy (TCP + UDP ASSOCIATE). Local loopback traffic is never proxied.".to_owned(),
    };
    content.heading("SOCKS5 Proxy", &description)?;

    // Enable/disable toggle row.
    draw_toggle_row(
        content,
        "Enable SOCKS5 Proxy",
        saved.enabled,
        MenuAction::SettingsProxyToggle,
    )?;

    let host = draft.map_or(saved.host.as_str(), |d| d.host.as_str()).to_owned();
    let port_default = saved.port.to_string();
    let port = draft
        .map_or(port_default.as_str(), |d| d.port.as_str())
        .to_owned();
    let username = draft
        .map_or(saved.username.as_str(), |d| d.username.as_str())
        .to_owned();
    let password_raw = draft
        .map_or(saved.password.as_str(), |d| d.password.as_str())
        .to_owned();

    let port_error = (!port.trim().is_empty()
        && port.trim().parse::<u16>().ok().filter(|&p| p > 0).is_none())
    .then_some("Port must be an integer between 1 and 65535.");

    draw_text_row(
        content,
        "Proxy Host",
        &host,
        "127.0.0.1 or proxy.example.com",
        MenuField::ProxyHost,
        MenuAction::SettingsProxyHost,
        None,
    )?;
    draw_text_row(
        content,
        "Proxy Port",
        &port,
        "1080",
        MenuField::ProxyPort,
        MenuAction::SettingsProxyPort,
        port_error,
    )?;
    draw_text_row(
        content,
        "Username (optional)",
        &username,
        "Optional SOCKS5 username",
        MenuField::ProxyUsername,
        MenuAction::SettingsProxyUsername,
        None,
    )?;

    let password_focused = content.view.field == Some(MenuField::ProxyPassword);
    let password_display = if password_focused || password_raw.is_empty() {
        password_raw
    } else {
        "•".repeat(password_raw.chars().count().min(16))
    };
    draw_text_row(
        content,
        "Password (optional)",
        &password_display,
        "Optional SOCKS5 password",
        MenuField::ProxyPassword,
        MenuAction::SettingsProxyPassword,
        None,
    )?;
    Ok(())
}

fn draw_toggle_row(
    content: &mut Content<'_, '_>,
    title: &str,
    on: bool,
    action: MenuAction,
) -> Result<(), PaintError> {
    let [left, right] = content.inset();
    let switch_width = content.canvas.r(6.4);
    let label_width = (right - left - switch_width - content.canvas.r(1.2)).max(1.0);
    let bounds = content.row(title, "", label_width, Some(action), content.canvas.r(3.2))?;
    let middle = (bounds[1] + bounds[3]) * 0.5;
    let label_half = content.title_height(title, label_width)? * 0.5;
    content.canvas.text(
        title,
        [left, middle - label_half],
        label_width,
        BODY,
        TEXT,
        false,
    )?;
    let switch_at = [right - switch_width, middle - content.canvas.r(1.6)];
    controls::toggle_control(content.canvas, content.view, switch_at, on, action, true)?;
    let hit = [
        switch_at[0],
        switch_at[1],
        right,
        switch_at[1] + content.canvas.r(3.2),
    ];
    content.canvas.focus_target(action, bounds)?;
    content.canvas.pointer_hit(action, hit)?;
    Ok(())
}

fn draw_text_row(
    content: &mut Content<'_, '_>,
    label: &str,
    value: &str,
    placeholder: &str,
    field_id: MenuField,
    action: MenuAction,
    error: Option<&str>,
) -> Result<(), PaintError> {
    let focused = content.view.field == Some(field_id);
    let [left, right] = content.inset();
    let label_height = content.canvas.measure_height(label, right - left, CAPTION)?;
    let error_height = if let Some(error) = error {
        content
            .canvas
            .measure_height(error, right - left, CAPTION)?
            + content.canvas.r(0.4)
    } else {
        0.0
    };
    let field_height = content.canvas.r(4.8);
    let gap = content.canvas.r(0.4);
    let total_height = label_height + gap + field_height + error_height;
    let bounds = content.row("", "", right - left, Some(action), total_height)?;
    let top = bounds[1] + (bounds[3] - bounds[1] - total_height) * 0.5;
    content
        .canvas
        .text(label, [left, top], right - left, CAPTION, TEXT_DIMMER, false)?;
    let field_top = top + label_height + gap;
    let field_bounds = [left, field_top, right, field_top + field_height];
    let capture_focus = content.canvas.capture_focus;
    content.canvas.focus_target(action, bounds)?;
    content.canvas.capture_focus = false;
    let result = widgets::text_field_on_panel(
        content.canvas,
        content.view,
        field_bounds,
        value,
        placeholder,
        focused,
        Some(action),
    );
    content.canvas.capture_focus = capture_focus;
    result?;
    if let Some(error) = error {
        content.canvas.text(
            error,
            [left, field_bounds[3] + content.canvas.r(0.4)],
            right - left,
            CAPTION,
            TEXT_DIMMER,
            false,
        )?;
    }
    Ok(())
}
