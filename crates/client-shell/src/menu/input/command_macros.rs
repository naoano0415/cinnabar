//! Command drafts stay editable while only valid commands reach persisted settings.
use super::fields::field_editor;
use crate::menu::MenuRuntime;
use launcher::menu::MenuField;
use launcher::menu::settings_options::{COMMAND_MACRO_COUNT, SettingsOptions};
use std::sync::Arc;

impl MenuRuntime {
    /// Saves a valid command edit while leaving invalid drafts available to correct.
    pub(super) fn sync_macro_command(&mut self, slot: usize) {
        let text = self.text.macro_commands[slot].as_str().to_owned();
        if Arc::make_mut(&mut self.preferences.settings_options).set_macro_command(slot, &text) {
            self.preferences.settings_dirty = true;
            self.preferences.settings_apply = true;
        }
    }

    /// Persists valid SOCKS5 proxy field edits and refreshes the host runtime proxy config.
    pub(super) fn sync_proxy_settings(&mut self) {
        let current = self.preferences.settings_options.proxy().clone();
        let port = self
            .text
            .proxy_port
            .as_str()
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(current.port);
        let updated = launcher::proxy::ProxySettings {
            enabled: current.enabled,
            host: self.text.proxy_host.as_str().to_owned(),
            port,
            username: self.text.proxy_username.as_str().to_owned(),
            password: self.text.proxy_password.as_str().to_owned(),
        };
        if Arc::make_mut(&mut self.preferences.settings_options).set_proxy(updated) {
            launcher_host::proxy::set_saved(self.preferences.settings_options.proxy());
            self.preferences.settings_dirty = true;
            self.preferences.settings_apply = true;
        }
    }
}

/// Seeded macro command boxes, so saved commands show before the first edit.
pub(in crate::menu) fn macro_editors(
    settings: &SettingsOptions,
) -> [ui::ChatEditor; COMMAND_MACRO_COUNT] {
    core::array::from_fn(|slot| {
        let mut editor = field_editor(MenuField::MacroCommand(slot));
        let command = settings.macro_command(slot);
        if !command.is_empty() {
            editor.set_text(command);
        }
        editor
    })
}
