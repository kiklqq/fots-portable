//! Pre-launch vanilla data migration modal rendered via `fots-loader`'s `HostApi::show_prelaunch_ui`
//! and `fots_modloader_abi::UiApi` (zero local `egui` / DX11 dependencies in `portable.dll`).

use crate::log::log_line;
use crate::migration::{FoundTrace, MigrationAction, MigrationScan, TraceKind};
use core::ffi::{c_char, c_void};
use core::mem::size_of;
use fots_modloader_abi::{HostApi, UiApi};
use fots_modloader_sdk::safety::guard_ffi;
use std::ffi::CString;

const WINDOW_CLIENT_W: u32 = 580;
const WINDOW_CLIENT_H: u32 = 420;
const WINDOW_TITLE: &str = "Flight of the Swallow — Portable Mode";

const TITLE_CSTR: &[u8] = b"Flight of the Swallow \xE2\x80\x94 Portable Mode\0";
const INTRO_CSTR: &[u8] = b"Vanilla Flight of the Swallow data was detected outside the portable folder. Choose what to do before the game loads:\0";
const NO_TRACES_CSTR: &[u8] = b"No vanilla traces found.\0";
const LEGEND_IMPORT_CSTR: &[u8] =
    b"Import: copy into portable\\ (overwriting conflicts) and keep vanilla originals.\0";
const LEGEND_MOVE_CSTR: &[u8] =
    b"Move: copy into portable\\ (overwriting conflicts) and delete vanilla originals.\0";
const LEGEND_CLEAR_CSTR: &[u8] =
    b"Clear: delete vanilla originals and start fresh in portable\\.\0";

const BTN_IMPORT_CSTR: &[u8] = b"Import\0";
const BTN_MOVE_CSTR: &[u8] = b"Move\0";
const BTN_CLEAR_CSTR: &[u8] = b"Clear\0";
const BTN_ASK_NEXT_CSTR: &[u8] = b"Ask next time\0";
const BTN_DONT_ASK_CSTR: &[u8] = b"Don't ask\0";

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

#[inline]
fn to_cstring_sanitized(s: &str) -> CString {
    fots_modloader_sdk::to_cstring(s)
}

/// Shared state passed through `user_data` to `HostApi::show_prelaunch_ui`.
pub struct MigrationUiContext<'a> {
    pub scan: &'a MigrationScan,
    pub chosen: Option<MigrationAction>,
}

struct TraceRowData<'a> {
    label: &'a CString,
    summary: &'a CString,
}

unsafe extern "C" fn draw_trace_header_row(
    ui: *mut c_void,
    api: *const UiApi,
    user_data: *mut c_void,
) {
    unsafe {
        if api.is_null() || user_data.is_null() {
            return;
        }
        let api_ref = &*api;
        let row = &*(user_data as *const TraceRowData<'_>);
        (api_ref.colored_label)(ui, 225, 232, 245, row.label.as_ptr());
        (api_ref.colored_label)(ui, 125, 195, 255, row.summary.as_ptr());
    }
}

unsafe extern "C" fn draw_action_buttons_row(
    ui: *mut c_void,
    api: *const UiApi,
    user_data: *mut c_void,
) {
    unsafe {
        if api.is_null() || user_data.is_null() {
            return;
        }
        let api_ref = &*api;
        let chosen = &mut *(user_data as *mut Option<MigrationAction>);

        if (api_ref.button)(ui, BTN_IMPORT_CSTR.as_ptr() as *const c_char) != 0 {
            *chosen = Some(MigrationAction::Import);
        }
        if (api_ref.button)(ui, BTN_MOVE_CSTR.as_ptr() as *const c_char) != 0 {
            *chosen = Some(MigrationAction::Move);
        }
        if (api_ref.button)(ui, BTN_CLEAR_CSTR.as_ptr() as *const c_char) != 0 {
            *chosen = Some(MigrationAction::Clear);
        }
        if (api_ref.button)(ui, BTN_ASK_NEXT_CSTR.as_ptr() as *const c_char) != 0 {
            *chosen = Some(MigrationAction::AskNextTime);
        }
        if (api_ref.button)(ui, BTN_DONT_ASK_CSTR.as_ptr() as *const c_char) != 0 {
            *chosen = Some(MigrationAction::DontAsk);
        }
    }
}

/// Render the 5-button migration dialog purely through [`fots_modloader_abi::UiApi`].
///
/// Sets `ctx.chosen` when any action button is clicked and returns `1` to close the modal
/// (`0` to keep it open).
///
/// # Safety
/// `ui` must be a valid host UI context pointer expected by the callbacks in `api`.
pub unsafe fn render_migration_panel(
    ui: *mut c_void,
    api: &UiApi,
    ctx: &mut MigrationUiContext<'_>,
) -> u8 {
    unsafe {
        (api.heading)(ui, TITLE_CSTR.as_ptr() as *const c_char);
        (api.colored_label)(ui, 198, 206, 218, INTRO_CSTR.as_ptr() as *const c_char);
        (api.separator)(ui);

        if ctx.scan.traces.is_empty() {
            (api.colored_label)(ui, 150, 158, 170, NO_TRACES_CSTR.as_ptr() as *const c_char);
        } else {
            for trace in &ctx.scan.traces {
                let label_c = to_cstring_sanitized(&trace.label);
                let summary_c = to_cstring_sanitized(&format!("— {}", format_trace_summary(trace)));
                let path_c = to_cstring_sanitized(&trace.path);

                let row = TraceRowData {
                    label: &label_c,
                    summary: &summary_c,
                };
                (api.horizontal_begin)(
                    ui,
                    draw_trace_header_row,
                    (&row as *const TraceRowData<'_>) as *mut c_void,
                );
                (api.colored_label)(ui, 156, 166, 182, path_c.as_ptr());
            }
        }

        (api.separator)(ui);
        (api.colored_label)(
            ui,
            162,
            170,
            184,
            LEGEND_IMPORT_CSTR.as_ptr() as *const c_char,
        );
        (api.colored_label)(
            ui,
            162,
            170,
            184,
            LEGEND_MOVE_CSTR.as_ptr() as *const c_char,
        );
        (api.colored_label)(
            ui,
            162,
            170,
            184,
            LEGEND_CLEAR_CSTR.as_ptr() as *const c_char,
        );
        (api.separator)(ui);

        (api.horizontal_begin)(
            ui,
            draw_action_buttons_row,
            (&mut ctx.chosen as *mut Option<MigrationAction>) as *mut c_void,
        );

        u8::from(ctx.chosen.is_some())
    }
}

unsafe extern "C" fn migration_draw_cb(
    ui: *mut c_void,
    api: *const UiApi,
    user_data: *mut c_void,
) -> u8 {
    unsafe {
        guard_ffi("migration_draw_cb", 0, || {
            if api.is_null() || user_data.is_null() {
                return 0;
            }
            let ctx = &mut *(user_data as *mut MigrationUiContext<'_>);
            render_migration_panel(ui, &*api, ctx)
        })
    }
}

/// Display the pre-launch migration modal via `host.show_prelaunch_ui` and block until the user
/// picks an action (closing `[X]` or pressing `Esc` returns [`MigrationAction::AskNextTime`]).
pub fn show_migration_dialog_with_host(scan: &MigrationScan, host: &HostApi) -> MigrationAction {
    if (host.struct_size as usize) < size_of::<HostApi>() {
        log_line(
            "migration-ui",
            "show_migration_dialog_with_host",
            "warn",
            "fallback",
            &format!(
                "reason=host_api_too_small struct_size={} expected>={} action=AskNextTime",
                host.struct_size,
                size_of::<HostApi>()
            ),
        );
        return MigrationAction::AskNextTime;
    }

    let mut ctx = MigrationUiContext { scan, chosen: None };
    let title = to_cstring_sanitized(WINDOW_TITLE);
    let rc = unsafe {
        (host.show_prelaunch_ui)(
            title.as_ptr(),
            WINDOW_CLIENT_W,
            WINDOW_CLIENT_H,
            migration_draw_cb,
            (&mut ctx as *mut MigrationUiContext<'_>) as *mut c_void,
        )
    };

    if rc == 1 {
        ctx.chosen.unwrap_or(MigrationAction::AskNextTime)
    } else {
        MigrationAction::AskNextTime
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{FoundTrace, MigrationScan, TraceKind};
    use core::ffi::CStr;
    use fots_modloader_abi::UiChildFn;

    struct MockUiState {
        click_button: Option<&'static str>,
        headings: Vec<String>,
        labels: Vec<String>,
        buttons: Vec<String>,
        separators: usize,
    }

    impl MockUiState {
        fn new(click_button: Option<&'static str>) -> Self {
            Self {
                click_button,
                headings: Vec::new(),
                labels: Vec::new(),
                buttons: Vec::new(),
                separators: 0,
            }
        }
    }

    unsafe fn mock_cstr(ptr: *const c_char) -> String {
        unsafe {
            if ptr.is_null() {
                String::new()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }

    unsafe extern "C" fn mock_heading(ui: *mut c_void, text: *const c_char) {
        unsafe {
            let state = &mut *(ui as *mut MockUiState);
            state.headings.push(mock_cstr(text));
        }
    }

    unsafe extern "C" fn mock_label(ui: *mut c_void, text: *const c_char) {
        unsafe {
            let state = &mut *(ui as *mut MockUiState);
            state.labels.push(mock_cstr(text));
        }
    }

    unsafe extern "C" fn mock_colored_label(
        ui: *mut c_void,
        _r: u8,
        _g: u8,
        _b: u8,
        text: *const c_char,
    ) {
        unsafe {
            let state = &mut *(ui as *mut MockUiState);
            state.labels.push(mock_cstr(text));
        }
    }

    unsafe extern "C" fn mock_separator(ui: *mut c_void) {
        unsafe {
            let state = &mut *(ui as *mut MockUiState);
            state.separators += 1;
        }
    }

    unsafe extern "C" fn mock_button(ui: *mut c_void, text: *const c_char) -> u8 {
        unsafe {
            let state = &mut *(ui as *mut MockUiState);
            let label = mock_cstr(text);
            let clicked = state.click_button == Some(label.as_str());
            state.buttons.push(label);
            u8::from(clicked)
        }
    }

    unsafe extern "C" fn mock_checkbox(
        _ui: *mut c_void,
        _text: *const c_char,
        _value: *mut u8,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_slider_f32(
        _ui: *mut c_void,
        _label: *const c_char,
        _value: *mut f32,
        _min: f32,
        _max: f32,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_slider_i32(
        _ui: *mut c_void,
        _label: *const c_char,
        _value: *mut i32,
        _min: i32,
        _max: i32,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_text_input(
        _ui: *mut c_void,
        _label: *const c_char,
        _buf: *mut u8,
        _buf_cap: usize,
        _len_out: *mut usize,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_sparkline(
        _ui: *mut c_void,
        _samples: *const f32,
        _count: usize,
        _max_y: f32,
        _height: f32,
    ) {
    }

    unsafe extern "C" fn mock_progress_bar(
        _ui: *mut c_void,
        _fraction: f32,
        _overlay_text: *const c_char,
    ) {
    }

    unsafe extern "C" fn mock_horizontal_begin(
        ui: *mut c_void,
        cb: UiChildFn,
        user_data: *mut c_void,
    ) {
        unsafe {
            cb(ui, &MOCK_UI_API as *const UiApi, user_data);
        }
    }

    unsafe extern "C" fn mock_collapsing(
        ui: *mut c_void,
        _title: *const c_char,
        _default_open: u8,
        cb: UiChildFn,
        user_data: *mut c_void,
    ) {
        unsafe {
            cb(ui, &MOCK_UI_API as *const UiApi, user_data);
        }
    }

    unsafe extern "C" fn mock_zero_ms() -> f32 {
        0.0
    }

    unsafe extern "C" fn mock_selectable_tab(
        _ui: *mut c_void,
        _text: *const c_char,
        _selected: u8,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_combo_box(
        _ui: *mut c_void,
        _id_and_label: *const c_char,
        _items: *const *const c_char,
        _item_count: usize,
        _selected_idx: *mut usize,
    ) -> u8 {
        0
    }

    unsafe extern "C" fn mock_draw_native_texture(
        _ui: *mut c_void,
        _srv_ptr: *mut c_void,
        _width: f32,
        _height: f32,
        _u0: f32,
        _v0: f32,
        _u1: f32,
        _v1: f32,
    ) {
    }

    unsafe extern "C" fn mock_columns(
        ui: *mut c_void,
        count: usize,
        cb: fots_modloader_abi::UiColumnFn,
        ud: *mut c_void,
    ) {
        unsafe {
            for idx in 0..count {
                cb(ui, &MOCK_UI_API, idx, ud);
            }
        }
    }

    unsafe extern "C" fn mock_card_begin(
        ui: *mut c_void,
        cb: fots_modloader_abi::UiChildFn,
        ud: *mut c_void,
    ) {
        unsafe {
            cb(ui, &MOCK_UI_API, ud);
        }
    }

    static MOCK_UI_API: UiApi = UiApi {
        heading: mock_heading,
        label: mock_label,
        colored_label: mock_colored_label,
        separator: mock_separator,
        button: mock_button,
        checkbox: mock_checkbox,
        slider_f32: mock_slider_f32,
        slider_i32: mock_slider_i32,
        text_input: mock_text_input,
        sparkline: mock_sparkline,
        progress_bar: mock_progress_bar,
        horizontal_begin: mock_horizontal_begin,
        collapsing: mock_collapsing,
        gpu_frame_ms: mock_zero_ms,
        present_frame_ms: mock_zero_ms,
        selectable_tab: mock_selectable_tab,
        combo_box: mock_combo_box,
        draw_native_texture: mock_draw_native_texture,
        columns: mock_columns,
        card_begin: mock_card_begin,
    };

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
    fn mock_ui_api_renders_traces_and_all_five_buttons_idle() {
        let scan = sample_scan();
        let mut ui_state = MockUiState::new(None);
        let mut ctx = MigrationUiContext {
            scan: &scan,
            chosen: None,
        };

        let close = unsafe {
            render_migration_panel(
                (&mut ui_state as *mut MockUiState) as *mut c_void,
                &MOCK_UI_API,
                &mut ctx,
            )
        };

        assert_eq!(close, 0);
        assert_eq!(ctx.chosen, None);
        assert_eq!(ui_state.headings, vec![WINDOW_TITLE.to_string()]);
        assert_eq!(
            ui_state.buttons,
            vec!["Import", "Move", "Clear", "Ask next time", "Don't ask"]
        );
        assert!(ui_state.separators >= 3);
        assert!(
            ui_state
                .labels
                .iter()
                .any(|l| l.contains("Registry (HKCU PlayerPrefs)"))
        );
        assert!(ui_state.labels.iter().any(|l| l.contains("48.0 KB")));
        assert!(
            ui_state
                .labels
                .iter()
                .any(|l| l.contains(r"HKCU\Software\MK\Flight of the Swallow"))
        );
    }

    #[test]
    fn mock_ui_api_every_button_sets_action_and_returns_close_one() {
        let scan = sample_scan();
        let cases = [
            ("Import", MigrationAction::Import),
            ("Move", MigrationAction::Move),
            ("Clear", MigrationAction::Clear),
            ("Ask next time", MigrationAction::AskNextTime),
            ("Don't ask", MigrationAction::DontAsk),
        ];

        for (btn_label, expected) in cases {
            let mut ui_state = MockUiState::new(Some(btn_label));
            let mut ctx = MigrationUiContext {
                scan: &scan,
                chosen: None,
            };

            let close = unsafe {
                render_migration_panel(
                    (&mut ui_state as *mut MockUiState) as *mut c_void,
                    &MOCK_UI_API,
                    &mut ctx,
                )
            };

            assert_eq!(close, 1, "clicking '{btn_label}' must return 1 to close");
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
