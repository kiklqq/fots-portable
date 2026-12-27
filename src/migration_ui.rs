//! Pre-launch vanilla data migration modal rendered via `PluginContext::show_prelaunch_ui`
//! and `fots_modloader_sdk::ui::Ui` (zero `unsafe`, zero local `egui` / DX11 dependencies in `portable.dll`).

#![forbid(unsafe_code)]

use crate::migration::{FoundTrace, MigrationAction, MigrationScan, TraceKind};
use fots_modloader_sdk::plugin::PluginContext;
use fots_modloader_sdk::ui::{Color32, Ui};

const WINDOW_CLIENT_W: u32 = 580;
const WINDOW_CLIENT_H: u32 = 420;
const WINDOW_TITLE: &str = "Flight of the Swallow — Portable Mode";

const INTRO_TEXT: &str = "Vanilla Flight of the Swallow data was detected outside the portable folder. Choose what to do before the game loads:";
const NO_TRACES_TEXT: &str = "No vanilla traces found.";
const LEGEND_IMPORT: &str =
    "Import: copy into portable\\ (overwriting conflicts) and keep vanilla originals.";
const LEGEND_MOVE: &str =
    "Move: copy into portable\\ (overwriting conflicts) and delete vanilla originals.";
const LEGEND_CLEAR: &str = "Clear: delete vanilla originals and start fresh in portable\\.";

const COLOR_INTRO: Color32 = Color32::rgb(198, 206, 218);
const COLOR_MUTED: Color32 = Color32::rgb(150, 158, 170);
const COLOR_LABEL: Color32 = Color32::rgb(225, 232, 245);
const COLOR_SUMMARY: Color32 = Color32::rgb(125, 195, 255);
const COLOR_PATH: Color32 = Color32::rgb(156, 166, 182);
const COLOR_LEGEND: Color32 = Color32::rgb(162, 170, 184);

/// Format a byte count into a compact human-readable string (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MB {
        format!("{:.1} KB", (bytes as f64) / KB)
    } else if (bytes as f64) < GB {
        format!("{:.1} MB", (bytes as f64) / MB)
    } else {
        format!("{:.2} GB", (bytes as f64) / GB)
    }
}

fn format_trace_summary(trace: &FoundTrace) -> String {
    let (singular, plural) = match trace.kind {
        TraceKind::RegistryHkcu | TraceKind::RegistryAppDataLow => ("value", "values"),
        TraceKind::MyGames | TraceKind::LocalLow => ("file", "files"),
    };
    let noun = if trace.item_count == 1 {
        singular
    } else {
        plural
    };
    format!(
        "{} {noun} ({})",
        trace.item_count,
        format_bytes(trace.total_bytes)
    )
}

/// Shared state passed to [`render_migration_panel`].
pub struct MigrationUiContext<'a> {
    pub scan: &'a MigrationScan,
    pub chosen: Option<MigrationAction>,
}

/// Render the 5-button migration dialog purely through safe [`fots_modloader_sdk::ui::Ui`].
///
/// Sets `ctx.chosen` when any action button is clicked and returns `true` to close the modal.
pub fn render_migration_panel(ui: &mut Ui<'_>, ctx: &mut MigrationUiContext<'_>) -> bool {
    ui.heading(WINDOW_TITLE);
    ui.colored_label(COLOR_INTRO, INTRO_TEXT);
    ui.separator();

    if ctx.scan.traces.is_empty() {
        ui.colored_label(COLOR_MUTED, NO_TRACES_TEXT);
    } else {
        for trace in &ctx.scan.traces {
            let summary = format!("— {}", format_trace_summary(trace));
            ui.horizontal(|row| {
                row.colored_label(COLOR_LABEL, &trace.label);
                row.colored_label(COLOR_SUMMARY, &summary);
            });
            ui.colored_label(COLOR_PATH, &trace.path);
        }
    }

    ui.separator();
    ui.colored_label(COLOR_LEGEND, LEGEND_IMPORT);
    ui.colored_label(COLOR_LEGEND, LEGEND_MOVE);
    ui.colored_label(COLOR_LEGEND, LEGEND_CLEAR);
    ui.separator();

    ui.horizontal(|row| {
        if row.button("Import") {
            ctx.chosen = Some(MigrationAction::Import);
        }
        if row.button("Move") {
            ctx.chosen = Some(MigrationAction::Move);
        }
        if row.button("Clear") {
            ctx.chosen = Some(MigrationAction::Clear);
        }
        if row.button("Ask next time") {
            ctx.chosen = Some(MigrationAction::AskNextTime);
        }
        if row.button("Don't ask") {
            ctx.chosen = Some(MigrationAction::DontAsk);
        }
    });

    ctx.chosen.is_some()
}

/// Display the pre-launch migration modal via `PluginContext::show_prelaunch_ui` and block until
/// the user picks an action (closing `[X]` or pressing `Esc` returns [`MigrationAction::AskNextTime`]).
pub fn show_migration_dialog(scan: &MigrationScan, ctx: &PluginContext) -> MigrationAction {
    let mut ui_ctx = MigrationUiContext { scan, chosen: None };
    let closed_by_choice =
        ctx.show_prelaunch_ui(WINDOW_TITLE, WINDOW_CLIENT_W, WINDOW_CLIENT_H, |ui| {
            render_migration_panel(ui, &mut ui_ctx)
        });
    if closed_by_choice {
        ui_ctx.chosen.unwrap_or(MigrationAction::AskNextTime)
    } else {
        MigrationAction::AskNextTime
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{FoundTrace, MigrationScan, TraceKind};
    use fots_modloader_sdk::ui::MockUi;

    fn sample_scan() -> MigrationScan {
        MigrationScan {
            traces: vec![
                FoundTrace {
                    kind: TraceKind::RegistryHkcu,
                    label: "Registry (HKCU PlayerPrefs)".to_string(),
                    path: r"HKCU\Software\MK\Flight of the Swallow".to_string(),
                    item_count: 14,
                    total_bytes: 512,
                },
                FoundTrace {
                    kind: TraceKind::MyGames,
                    label: "My Games (Saves & Config)".to_string(),
                    path: r"C:\Users\Player\Documents\My Games\Flight of the Swallow".to_string(),
                    item_count: 6,
                    total_bytes: 49_152,
                },
                FoundTrace {
                    kind: TraceKind::LocalLow,
                    label: "AppData LocalLow (Logs & Unity Data)".to_string(),
                    path: r"C:\Users\Player\AppData\LocalLow\MK\Flight of the Swallow".to_string(),
                    item_count: 2,
                    total_bytes: 8_192,
                },
            ],
            reg_hkcu_entries: Vec::new(),
            reg_low_entries: Vec::new(),
        }
    }

    #[test]
    fn mock_ui_renders_traces_and_all_five_buttons_idle() {
        let scan = sample_scan();
        let mut mock = MockUi::new();
        let mut ctx = MigrationUiContext {
            scan: &scan,
            chosen: None,
        };

        let close = mock.render(|ui| render_migration_panel(ui, &mut ctx));

        assert!(!close);
        assert_eq!(ctx.chosen, None);
        assert_eq!(mock.headings, vec![WINDOW_TITLE.to_string()]);
        assert_eq!(
            mock.buttons,
            vec!["Import", "Move", "Clear", "Ask next time", "Don't ask"]
        );
        assert!(mock.separators >= 3);
        assert!(
            mock.labels
                .iter()
                .any(|l| l.contains("Registry (HKCU PlayerPrefs)"))
        );
        assert!(mock.labels.iter().any(|l| l.contains("48.0 KB")));
        assert!(
            mock.labels
                .iter()
                .any(|l| l.contains(r"HKCU\Software\MK\Flight of the Swallow"))
        );
    }

    #[test]
    fn mock_ui_every_button_sets_action_and_returns_close_true() {
        let scan = sample_scan();
        let cases = [
            ("Import", MigrationAction::Import),
            ("Move", MigrationAction::Move),
            ("Clear", MigrationAction::Clear),
            ("Ask next time", MigrationAction::AskNextTime),
            ("Don't ask", MigrationAction::DontAsk),
        ];

        for (btn_label, expected) in cases {
            let mut mock = MockUi::new().click_button(btn_label);
            let mut ctx = MigrationUiContext {
                scan: &scan,
                chosen: None,
            };

            let close = mock.render(|ui| render_migration_panel(ui, &mut ctx));

            assert!(close, "clicking '{btn_label}' must return true to close");
            assert_eq!(
                ctx.chosen,
                Some(expected),
                "clicking '{btn_label}' must set {expected:?}"
            );
        }
    }

    #[test]
    fn format_bytes_outputs_expected_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
    }
}
