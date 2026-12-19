use std::{
    cell::RefCell,
    ffi::c_void,
    path::PathBuf,
    sync::mpsc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use shared::Digest;
use windows::{
    Win32::{
        Foundation::{COLORREF, ERROR_CANCELLED, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::{
            Dwm::{
                DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
                DwmSetWindowAttribute,
            },
            Gdi::{
                BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreatePen,
                CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect,
                GetStockObject, HBRUSH, HDC, HFONT, HGDIOBJ, InvalidateRect, LineTo, MoveToEx,
                NULL_BRUSH, OPAQUE, PAINTSTRUCT, PS_SOLID, RoundRect, SRCCOPY, SelectObject,
                SetBkColor, SetBkMode, SetTextColor, TRANSPARENT, UpdateWindow,
            },
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
                CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize,
            },
            LibraryLoader::GetModuleHandleW,
        },
        UI::{
            Controls::{
                DRAWITEMSTRUCT, EM_LIMITTEXT, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
                InitCommonControlsEx, MEASUREITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED,
                ODT_BUTTON, ODT_LISTBOX,
            },
            HiDpi::{
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, GetDpiForWindow,
                SetProcessDpiAwarenessContext,
            },
            Input::KeyboardAndMouse::{EnableWindow, GetKeyState, VK_CONTROL, VK_ESCAPE, VK_F5},
            Shell::{
                FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
                FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
            },
            WindowsAndMessaging::{
                BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_OWNERDRAW, CS_DBLCLKS,
                CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DI_NORMAL, DefWindowProcW, DestroyWindow,
                DispatchMessageW, DrawIconEx, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
                ES_READONLY, GWLP_USERDATA, GetClientRect, GetMessageW, GetWindowLongPtrW,
                GetWindowTextLengthW, GetWindowTextW, HICON, HMENU, ICON_BIG, ICON_SMALL,
                IDC_ARROW, IDI_SHIELD, IsDialogMessageW, IsIconic, KillTimer, LB_ADDSTRING,
                LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, LB_SETITEMHEIGHT, LBN_SELCHANGE,
                LBS_HASSTRINGS, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, LBS_OWNERDRAWFIXED, LoadCursorW,
                LoadIconW, MB_ICONERROR, MB_OK, MINMAXINFO, MSG, MessageBoxW, MoveWindow,
                PostMessageW, PostQuitMessage, RegisterClassExW, SW_HIDE, SW_RESTORE, SW_SHOW,
                SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetTimer,
                SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage,
                UnregisterClassW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND,
                WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY,
                WM_DPICHANGED, WM_DRAWITEM, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_LBUTTONDBLCLK,
                WM_LBUTTONUP, WM_MEASUREITEM, WM_NCDESTROY, WM_PAINT, WM_RBUTTONUP, WM_SETFONT,
                WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN,
                WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
            },
        },
    },
    core::{HSTRING, PCWSTR},
};

use super::{
    brand::{
        ActiveVariantIcons, LogoPreferenceStore, LogoVariant, RegistryLogoStore, SelectorPreviews,
        load_logo_variant, save_logo_variant,
    },
    model::{AppStatus, DashboardState, Finding, FindingFilter, GuardMode, sanitize_display_text},
    runner::{
        ActiveRun, WorkerEvent, format_os_path, spawn_guard_run, validate_local_watch_dir,
        verify_sibling_core_guard,
    },
    theme::{
        Layout, Palette, UiRect, create_ui_font, default_window_size, min_window_size, scale_px,
        to_wide_buf, to_wide_null,
    },
    tray::{
        MENU_EXIT, MENU_SCAN, MENU_STOP, MENU_TOGGLE_BG, MENU_TOGGLE_WINDOW, TrayIcon, WM_APP_TRAY,
        WM_APP_WORKER, format_tray_tooltip,
    },
};

const WINDOW_CLASS: &str = "AntiviRUST.Desktop.MainWindow.v1";
const WINDOW_TITLE: &str = "AntiviRUST — Çevrimdışı Gözlem Paneli";
const WM_PRINTCLIENT_MSG: u32 = 0x0318;
const BST_UNCHECKED_VAL: usize = 0;
const BST_CHECKED_VAL: usize = 1;
const TIMER_POLL_ID: usize = 1;
const TIMER_BG_SCAN_ID: usize = 2;
const POLL_INTERVAL_MS: u32 = 250;
const BG_SCAN_INTERVAL_MS: u32 = 60_000;

const IDC_EDIT_PATH: usize = 101;
const IDC_BTN_BROWSE: usize = 102;
const IDC_BTN_SCAN: usize = 103;
const IDC_BTN_PLAN: usize = 104;
const IDC_BTN_STOP: usize = 105;
const IDC_BTN_HIDE: usize = 106;
const IDC_BTN_LOGO_01B: usize = 107;
const IDC_BTN_LOGO_01A: usize = 108;
const IDC_FILTER_ALL: usize = 110;
const IDC_FILTER_HIGH: usize = 111;
const IDC_FILTER_MED: usize = 112;
const IDC_FILTER_INFO: usize = 113;
const IDC_FILTER_ERR: usize = 114;
const IDC_LIST_FINDINGS: usize = 120;
const IDC_EDIT_DETAIL: usize = 121;
const IDC_EDIT_LOG: usize = 122;
const IDC_CHK_BACKGROUND: usize = 123;

const FW_NORMAL: i32 = 400;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;

const DT_LEFT_FLAGS: u32 = 0x0000_0000;
const DT_CENTER_FLAGS: u32 = 0x0000_0001;
const DT_RIGHT_FLAGS: u32 = 0x0000_0002;
const DT_VCENTER_FLAGS: u32 = 0x0000_0004;
const DT_WORDBREAK_FLAGS: u32 = 0x0000_0010;
const DT_SINGLELINE_FLAGS: u32 = 0x0000_0020;
const DT_NOPREFIX_FLAGS: u32 = 0x0000_0800;
const DT_END_ELLIPSIS_FLAGS: u32 = 0x0000_8000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn show_fatal_error(message: &str) {
    let text = to_wide_null(&sanitize_display_text(message, 600));
    let title = to_wide_null("AntiviRUST — Başlatma Hatası");
    // SAFETY: Both wide strings are NUL-terminated and live during the modal dialog.
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

struct OwnedFonts {
    title: HFONT,
    section: HFONT,
    kpi_val: HFONT,
    body: HFONT,
    body_bold: HFONT,
    small: HFONT,
}

impl OwnedFonts {
    fn create(dpi: u32) -> Self {
        Self {
            title: create_ui_font("Segoe UI", 18, dpi, FW_BOLD),
            section: create_ui_font("Segoe UI", 12, dpi, FW_SEMIBOLD),
            kpi_val: create_ui_font("Segoe UI", 21, dpi, FW_BOLD),
            body: create_ui_font("Segoe UI", 12, dpi, FW_NORMAL),
            body_bold: create_ui_font("Segoe UI", 12, dpi, FW_SEMIBOLD),
            small: create_ui_font("Segoe UI", 10, dpi, FW_NORMAL),
        }
    }
}

impl Drop for OwnedFonts {
    fn drop(&mut self) {
        for f in [
            self.title,
            self.section,
            self.kpi_val,
            self.body,
            self.body_bold,
            self.small,
        ] {
            if !f.is_invalid() {
                // SAFETY: Each HFONT is exclusively owned by OwnedFonts.
                let _ = unsafe { DeleteObject(HGDIOBJ(f.0)) };
            }
        }
    }
}

struct OwnedBrushes {
    app: HBRUSH,
    card: HBRUSH,
    input: HBRUSH,
    footer: HBRUSH,
}

impl OwnedBrushes {
    fn create(p: &Palette) -> Self {
        // SAFETY: CreateSolidBrush takes a plain COLORREF and returns an owned GDI brush.
        unsafe {
            Self {
                app: CreateSolidBrush(p.bg_app),
                card: CreateSolidBrush(p.bg_card),
                input: CreateSolidBrush(p.bg_input),
                footer: CreateSolidBrush(p.bg_header),
            }
        }
    }
}

impl Drop for OwnedBrushes {
    fn drop(&mut self) {
        for b in [self.app, self.card, self.input, self.footer] {
            if !b.is_invalid() {
                // SAFETY: Each HBRUSH is exclusively owned by OwnedBrushes.
                let _ = unsafe { DeleteObject(HGDIOBJ(b.0)) };
            }
        }
    }
}

struct Controls {
    path_edit: HWND,
    btn_browse: HWND,
    btn_scan: HWND,
    btn_plan: HWND,
    btn_stop: HWND,
    btn_hide: HWND,
    btn_logo_01b: HWND,
    btn_logo_01a: HWND,
    filter_btns: [HWND; 5],
    findings_list: HWND,
    detail_edit: HWND,
    log_edit: HWND,
    chk_background: HWND,
}

impl Controls {
    fn all_font_targets(&self) -> [HWND; 16] {
        [
            self.path_edit,
            self.btn_browse,
            self.btn_scan,
            self.btn_plan,
            self.btn_stop,
            self.btn_hide,
            self.btn_logo_01b,
            self.btn_logo_01a,
            self.filter_btns[0],
            self.filter_btns[1],
            self.filter_btns[2],
            self.filter_btns[3],
            self.filter_btns[4],
            self.findings_list,
            self.detail_edit,
            self.log_edit,
        ]
    }
}

struct AppData {
    hwnd: HWND,
    dpi: u32,
    palette: Palette,
    fonts: OwnedFonts,
    brushes: OwnedBrushes,
    fallback_icon: HICON,
    active_icons: ActiveVariantIcons,
    previews: SelectorPreviews,
    pref_store: Box<dyn LogoPreferenceStore>,
    controls: Option<Controls>,
    state: DashboardState,
    sibling_pin: Option<Digest>,
    active_run: Option<ActiveRun>,
    rx: Option<mpsc::Receiver<WorkerEvent>>,
    tray: Option<TrayIcon>,
    smoke_mode: bool,
}

struct AppWindow {
    data: RefCell<AppData>,
}

impl AppWindow {
    fn with_mut<R>(&self, f: impl FnOnce(&mut AppData) -> R) -> Option<R> {
        self.data.try_borrow_mut().ok().map(|mut d| f(&mut d))
    }

    fn with_ref<R>(&self, f: impl FnOnce(&AppData) -> R) -> Option<R> {
        self.data.try_borrow().ok().map(|d| f(&d))
    }
}

struct ComGuard {
    active: bool,
}

impl ComGuard {
    fn init_sta() -> Self {
        // SAFETY: STA COM initialization for standard file picker dialogs on the UI thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        Self { active: hr.is_ok() }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Balances a successful CoInitializeEx on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

pub fn run_desktop_app() -> Result<()> {
    enable_dpi_awareness();
    init_common_controls();
    let _com = ComGuard::init_sta();

    let (hwnd, hinst, class_name) = create_main_window(false, Box::new(RegistryLogoStore))?;
    // SAFETY: `hwnd` is a newly created visible desktop window.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
    }

    let exit_code = run_message_loop(hwnd);
    // SAFETY: Unregisters the window class after all windows of this class are destroyed.
    unsafe {
        let _ = UnregisterClassW(PCWSTR(class_name.as_ptr()), Some(hinst));
    }
    if exit_code != 0 {
        bail!("mesaj döngüsü beklenmedik şekilde sonlandı ({exit_code})");
    }
    Ok(())
}

fn enable_dpi_awareness() {
    // SAFETY: Process-wide DPI awareness setup before any window is created.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

fn init_common_controls() {
    let icc = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_STANDARD_CLASSES,
    };
    // SAFETY: `icc` is fully initialized with exact struct size.
    let _ = unsafe { InitCommonControlsEx(&icc) };
}

fn current_system_dpi() -> u32 {
    // SAFETY: Queries system DPI with no caller-owned memory.
    let d = unsafe { GetDpiForSystem() };
    if d == 0 { 96 } else { d }
}

fn create_main_window(
    smoke_mode: bool,
    pref_store: Box<dyn LogoPreferenceStore>,
) -> Result<(HWND, HINSTANCE, Vec<u16>)> {
    // SAFETY: Null module name returns the current executable module handle.
    let hmod = unsafe { GetModuleHandleW(None) }.context("GetModuleHandleW")?;
    let hinst = HINSTANCE(hmod.0);
    // SAFETY: Loads the shared Windows stock shield icon (`IDI_SHIELD`) only as a non-owned fallback.
    let fallback_icon = unsafe { LoadIconW(None, IDI_SHIELD) }.unwrap_or_default();
    // SAFETY: Loads the standard arrow cursor (`IDC_ARROW`).
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();

    let class_name = to_wide_null(WINDOW_CLASS);
    let title = to_wide_null(WINDOW_TITLE);
    let palette = Palette::navy_teal();
    let dpi = current_system_dpi();
    // Read-only preference load on startup; never writes or creates registry keys here.
    let initial_variant = load_logo_variant(pref_store.as_ref());
    let active_icons = ActiveVariantIcons::create(initial_variant, dpi, fallback_icon);
    let previews = SelectorPreviews::create(dpi, fallback_icon);
    // SAFETY: Plain COLORREF brush for window class background.
    let bg_brush = unsafe { CreateSolidBrush(palette.bg_app) };

    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinst,
        hIcon: HICON::default(),
        hIconSm: HICON::default(),
        hCursor: cursor,
        hbrBackground: bg_brush,
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };

    // SAFETY: `wc` and `class_name` stay live for RegisterClassExW.
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        let last = std::io::Error::last_os_error();
        if !bg_brush.is_invalid() {
            // SAFETY: `bg_brush` is owned and was not attached to a newly registered class.
            let _ = unsafe { DeleteObject(HGDIOBJ(bg_brush.0)) };
        }
        // Class may already be registered in tests reusing the same process; only fail if unknown.
        if last.raw_os_error() != Some(1410) {
            return Err(last).context("RegisterClassExW");
        }
    }

    let (win_w, win_h) = default_window_size(dpi);
    let state = DashboardState {
        logo_variant: initial_variant,
        ..DashboardState::default()
    };
    let app = Box::new(AppWindow {
        data: RefCell::new(AppData {
            hwnd: HWND::default(),
            dpi,
            palette,
            fonts: OwnedFonts::create(dpi),
            brushes: OwnedBrushes::create(&palette),
            fallback_icon,
            active_icons,
            previews,
            pref_store,
            controls: None,
            state,
            sibling_pin: None,
            active_run: None,
            rx: None,
            tray: None,
            smoke_mode,
        }),
    });
    let app_ptr = Box::into_raw(app);

    let style = WINDOW_STYLE(WS_OVERLAPPEDWINDOW.0 | WS_CLIPCHILDREN.0);
    // SAFETY: Creates the main application window transferring `app_ptr` ownership to WM_NCDESTROY.
    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            style,
            80,
            60,
            win_w,
            win_h,
            None,
            None,
            Some(hinst),
            Some(app_ptr.cast()),
        )
    } {
        Ok(h) => h,
        Err(err) => {
            // SAFETY: Window creation failed before WM_NCDESTROY could free `app_ptr`.
            let _ = unsafe { Box::from_raw(app_ptr) };
            return Err(err).context("CreateWindowExW");
        }
    };

    // SAFETY: `app_ptr` stays valid until WM_NCDESTROY (window is alive).
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
    }

    apply_dark_titlebar(hwnd, &palette);

    // SAFETY: `hwnd` is live and `app_ptr` was stored in GWLP_USERDATA above.
    let dpi_win = unsafe { GetDpiForWindow(hwnd) };
    let actual_dpi = if dpi_win == 0 { dpi } else { dpi_win };

    // SAFETY: `app_ptr` is uniquely managed by this thread while initializing child controls.
    let app_ref = unsafe { &*app_ptr };
    app_ref.with_mut(|d| {
        d.hwnd = hwnd;
        if actual_dpi != d.dpi {
            d.dpi = actual_dpi;
            d.fonts = OwnedFonts::create(actual_dpi);
            let new_icons =
                ActiveVariantIcons::create(d.state.logo_variant, actual_dpi, d.fallback_icon);
            let new_previews = SelectorPreviews::create(actual_dpi, d.fallback_icon);
            apply_window_icons(hwnd, &new_icons);
            d.active_icons = new_icons;
            d.previews = new_previews;
        } else {
            apply_window_icons(hwnd, &d.active_icons);
        }
        d.state.log.push(
            now_ms(),
            &format!(
                "AntiviRUST çevrimdışı gözlem paneli başlatıldı (dry_run=true, logo: {}).",
                d.state.logo_variant.display_name()
            ),
        );
        if !smoke_mode {
            match verify_sibling_core_guard(None) {
                Ok(sib) => {
                    let short_hash = sib.sha256_hex.chars().take(12).collect::<String>();
                    d.sibling_pin = Some(sib.sha256);
                    d.state.sibling_sha256 = Some(sib.sha256_hex);
                    d.state.sibling_trust_label = sib.trust_label.clone();
                    d.state.log.push(
                        now_ms(),
                        &format!("Kardeş core-guard.exe doğrulandı (SHA-256: {short_hash}...)."),
                    );
                }
                Err(err) => {
                    d.state.sibling_trust_label = "Eksik veya doğrulanamadı".to_string();
                    d.state
                        .log
                        .push(now_ms(), &format!("Kardeş core-guard.exe uyarısı: {err}"));
                }
            }
        } else {
            d.state.sibling_trust_label = "CI test kipi (sentetik)".to_string();
        }
    });

    if let Err(err) = create_child_controls(hwnd, hinst, app_ref) {
        // SAFETY: Tears down partially initialized window so WM_NCDESTROY frees `app_ptr`.
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
        return Err(err);
    }

    if !smoke_mode {
        app_ref.with_mut(|d| {
            let mut tray = TrayIcon::new(hwnd, d.active_icons.small.raw());
            let tip = format_tray_tooltip(
                d.state.status.label_tr(),
                d.state.counts.high_count,
                d.state.background_enabled,
            );
            if tray.install(&tip) {
                d.state
                    .log
                    .push(now_ms(), "Sistem tepsisi simgesi etkinleştirildi.");
            } else {
                d.state.log.push(
                    now_ms(),
                    "Sistem tepsisi eklenemedi; pencere kapanışta çıkar.",
                );
            }
            d.tray = Some(tray);
        });
    }

    app_ref.with_mut(|d| {
        sync_controls_from_state(d);
        apply_layout(d);
    });

    Ok((hwnd, hinst, class_name))
}

fn apply_window_icons(hwnd: HWND, icons: &ActiveVariantIcons) {
    // SAFETY: `hwnd` is live and both icon handles remain owned (or shared) for the window lifetime.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_BIG as usize)),
            Some(LPARAM(icons.big.raw().0 as isize)),
        );
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_SMALL as usize)),
            Some(LPARAM(icons.small.raw().0 as isize)),
        );
    }
}

fn clear_window_icons(hwnd: HWND) {
    // SAFETY: Detaches window icons before OwnedIcon handles are destroyed in WM_NCDESTROY.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_BIG as usize)),
            Some(LPARAM(0)),
        );
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_SMALL as usize)),
            Some(LPARAM(0)),
        );
    }
}

fn apply_dark_titlebar(hwnd: HWND, p: &Palette) {
    let dark: i32 = 1;
    // SAFETY: Passes a live i32 matching DWMWA_USE_IMMERSIVE_DARK_MODE; errors ignored on older OS.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            std::ptr::from_ref(&dark).cast(),
            size_of::<i32>() as u32,
        )
    };
    let cap = p.bg_header.0;
    // SAFETY: Passes a live COLORREF matching DWMWA_CAPTION_COLOR; ignored on Windows 10.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            std::ptr::from_ref(&cap).cast(),
            size_of::<u32>() as u32,
        )
    };
    let txt = p.text_primary.0;
    // SAFETY: Passes a live COLORREF matching DWMWA_TEXT_COLOR; ignored on Windows 10.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            std::ptr::from_ref(&txt).cast(),
            size_of::<u32>() as u32,
        )
    };
}

fn create_child(
    parent: HWND,
    hinst: HINSTANCE,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    id: usize,
) -> Result<HWND> {
    let cls = to_wide_null(class);
    let txt = to_wide_null(text);
    // SAFETY: Creates a child Win32 control parented to live `parent` with a numeric control ID.
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(ex_style),
            PCWSTR(cls.as_ptr()),
            PCWSTR(txt.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | style),
            0,
            0,
            10,
            10,
            Some(parent),
            Some(HMENU(id as isize as *mut c_void)),
            Some(hinst),
            None,
        )
    }
    .with_context(|| format!("child control {class} ({id})"))
}

fn create_child_controls(hwnd: HWND, hinst: HINSTANCE, app: &AppWindow) -> Result<()> {
    let path_edit = create_child(
        hwnd,
        hinst,
        "EDIT",
        "",
        WS_TABSTOP.0 | WS_BORDER.0 | (ES_AUTOHSCROLL as u32),
        0,
        IDC_EDIT_PATH,
    )?;
    // SAFETY: Sets max character limit for path input edit control.
    unsafe {
        let _ = SendMessageW(
            path_edit,
            EM_LIMITTEXT,
            Some(WPARAM(32_767)),
            Some(LPARAM(0)),
        );
    }

    let owner_btn = WS_TABSTOP.0 | (BS_OWNERDRAW as u32);
    let btn_browse = create_child(
        hwnd,
        hinst,
        "BUTTON",
        "Klasör Seç...",
        owner_btn,
        0,
        IDC_BTN_BROWSE,
    )?;
    let btn_scan = create_child(hwnd, hinst, "BUTTON", "Tara", owner_btn, 0, IDC_BTN_SCAN)?;
    let btn_plan = create_child(
        hwnd,
        hinst,
        "BUTTON",
        "Kurtarma Planı",
        owner_btn,
        0,
        IDC_BTN_PLAN,
    )?;
    let btn_stop = create_child(hwnd, hinst, "BUTTON", "Durdur", owner_btn, 0, IDC_BTN_STOP)?;
    let btn_hide = create_child(
        hwnd,
        hinst,
        "BUTTON",
        "Tepsiye Gizle",
        owner_btn,
        0,
        IDC_BTN_HIDE,
    )?;
    let initial_variant = app
        .with_ref(|d| d.state.logo_variant)
        .unwrap_or(LogoVariant::ForgeShield01B);
    let btn_logo_01b = create_child(
        hwnd,
        hinst,
        "BUTTON",
        LogoVariant::ForgeShield01B.accessible_name(initial_variant == LogoVariant::ForgeShield01B),
        owner_btn,
        0,
        IDC_BTN_LOGO_01B,
    )?;
    let btn_logo_01a = create_child(
        hwnd,
        hinst,
        "BUTTON",
        LogoVariant::RustArmor01A.accessible_name(initial_variant == LogoVariant::RustArmor01A),
        owner_btn,
        0,
        IDC_BTN_LOGO_01A,
    )?;

    let filter_btns = [
        create_child(hwnd, hinst, "BUTTON", "Tümü", owner_btn, 0, IDC_FILTER_ALL)?,
        create_child(
            hwnd,
            hinst,
            "BUTTON",
            "Yüksek",
            owner_btn,
            0,
            IDC_FILTER_HIGH,
        )?,
        create_child(hwnd, hinst, "BUTTON", "Orta", owner_btn, 0, IDC_FILTER_MED)?,
        create_child(
            hwnd,
            hinst,
            "BUTTON",
            "Bilgi",
            owner_btn,
            0,
            IDC_FILTER_INFO,
        )?,
        create_child(hwnd, hinst, "BUTTON", "Hata", owner_btn, 0, IDC_FILTER_ERR)?,
    ];

    let findings_list = create_child(
        hwnd,
        hinst,
        "LISTBOX",
        "",
        WS_TABSTOP.0
            | WS_VSCROLL.0
            | WS_BORDER.0
            | (LBS_NOTIFY as u32)
            | (LBS_OWNERDRAWFIXED as u32)
            | (LBS_HASSTRINGS as u32)
            | (LBS_NOINTEGRALHEIGHT as u32),
        0,
        IDC_LIST_FINDINGS,
    )?;

    let edit_multi = WS_TABSTOP.0
        | WS_VSCROLL.0
        | WS_BORDER.0
        | (ES_MULTILINE as u32)
        | (ES_AUTOVSCROLL as u32)
        | (ES_READONLY as u32);
    let detail_edit = create_child(hwnd, hinst, "EDIT", "", edit_multi, 0, IDC_EDIT_DETAIL)?;
    let log_edit = create_child(hwnd, hinst, "EDIT", "", edit_multi, 0, IDC_EDIT_LOG)?;
    let chk_background = create_child(
        hwnd,
        hinst,
        "BUTTON",
        "Gizliyken arka planda gözlem yap (60 sn)",
        WS_TABSTOP.0 | (BS_AUTOCHECKBOX as u32),
        0,
        IDC_CHK_BACKGROUND,
    )?;

    app.with_mut(|d| {
        let ctrls = Controls {
            path_edit,
            btn_browse,
            btn_scan,
            btn_plan,
            btn_stop,
            btn_hide,
            btn_logo_01b,
            btn_logo_01a,
            filter_btns,
            findings_list,
            detail_edit,
            log_edit,
            chk_background,
        };
        apply_fonts_to_controls(&ctrls, &d.fonts, d.dpi);
        d.controls = Some(ctrls);
    });
    Ok(())
}

fn apply_fonts_to_controls(ctrls: &Controls, fonts: &OwnedFonts, dpi: u32) {
    for target in ctrls.all_font_targets() {
        let font = if target == ctrls.log_edit {
            fonts.small
        } else {
            fonts.body
        };
        // SAFETY: `target` is a live child control and `font` stays alive in `OwnedFonts`.
        unsafe {
            let _ = SendMessageW(
                target,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
    }
    // SAFETY: Sets font on the background observation checkbox control.
    unsafe {
        let _ = SendMessageW(
            ctrls.chk_background,
            WM_SETFONT,
            Some(WPARAM(fonts.small.0 as usize)),
            Some(LPARAM(1)),
        );
        let _ = SendMessageW(
            ctrls.findings_list,
            LB_SETITEMHEIGHT,
            Some(WPARAM(0)),
            Some(LPARAM(scale_px(50, dpi) as isize)),
        );
    }
}

fn apply_layout(d: &AppData) {
    let Some(ref c) = d.controls else {
        return;
    };
    let mut rc = RECT::default();
    // SAFETY: Queries client area of live main window.
    if unsafe { GetClientRect(d.hwnd, &mut rc) }.is_err() {
        return;
    }
    let l = Layout::compute(rc.right - rc.left, rc.bottom - rc.top, d.dpi);
    let place = |h: HWND, r: UiRect| {
        // SAFETY: Moves a live child control inside the parent client area.
        let _ = unsafe { MoveWindow(h, r.x, r.y, r.w.max(1), r.h.max(1), true) };
    };
    place(c.path_edit, l.path_edit);
    place(c.btn_browse, l.btn_browse);
    place(c.btn_scan, l.btn_scan);
    place(c.btn_plan, l.btn_plan);
    place(c.btn_stop, l.btn_stop);
    place(c.btn_hide, l.btn_hide);
    place(c.btn_logo_01b, l.logo_btn_01b);
    place(c.btn_logo_01a, l.logo_btn_01a);
    for (btn, r) in c.filter_btns.iter().zip(l.filter_btns.iter()) {
        place(*btn, *r);
    }
    place(c.findings_list, l.findings_list);
    place(c.detail_edit, l.detail_edit);
    place(c.log_edit, l.log_edit);
    place(c.chk_background, l.chk_background);

    let has_items = !d.state.filtered_indices().is_empty();
    // SAFETY: Shows listbox only when rows exist so empty/error card text renders cleanly beneath.
    unsafe {
        let _ = ShowWindow(c.findings_list, if has_items { SW_SHOW } else { SW_HIDE });
        let _ = InvalidateRect(Some(d.hwnd), None, false);
    }
}

fn set_window_text(hwnd: HWND, text: &str) {
    let wide = HSTRING::from(text);
    // SAFETY: `hwnd` is a live control and `wide` is NUL-terminated.
    let _ = unsafe { SetWindowTextW(hwnd, &wide) };
}

fn get_window_text(hwnd: HWND) -> String {
    // SAFETY: Queries length of text inside live child EDIT control.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let cap = (len as usize).min(32_768) + 1;
    let mut buf = vec![0u16; cap];
    // SAFETY: `buf` holds `cap` writable UTF-16 code units.
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if copied <= 0 {
        return String::new();
    }
    let n = (copied as usize).min(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn format_finding_detail(f: &Finding) -> String {
    let kind = if f.is_baseline {
        "Temel envanter / bilgi"
    } else {
        "İnceleme / uyarı"
    };
    let mut header = format!("Kayıt türü: {kind}\r\nOlay kodu: {}\r\n", f.event_name);
    if !f.target_path.is_empty() {
        header.push_str(&format!("Hedef: {}\r\n", f.target_path));
    }
    header.push_str("----------------------------------------\r\n");
    header.push_str(&f.actionable_detail);
    header
}

fn sync_controls_from_state(d: &mut AppData) {
    let filtered = d.state.filtered_indices();
    let busy = d.state.status.is_busy();
    if let Some(ref c) = d.controls {
        // SAFETY: Toggles enabled states of live action buttons based on worker lifecycle.
        unsafe {
            let _ = EnableWindow(c.btn_browse, !busy);
            let _ = EnableWindow(c.btn_scan, !busy);
            let _ = EnableWindow(c.btn_plan, !busy);
            let _ = EnableWindow(c.btn_stop, busy);
            let _ = EnableWindow(c.path_edit, !busy);
            let _ = SendMessageW(
                c.chk_background,
                BM_SETCHECK,
                Some(WPARAM(if d.state.background_enabled {
                    BST_CHECKED_VAL
                } else {
                    BST_UNCHECKED_VAL
                })),
                Some(LPARAM(0)),
            );
            let _ = SendMessageW(
                c.findings_list,
                LB_RESETCONTENT,
                Some(WPARAM(0)),
                Some(LPARAM(0)),
            );
        }
        for &raw_idx in &filtered {
            if let Some(f) = d.state.findings.get(raw_idx) {
                let row_text = to_wide_null(&format!("[{}] {}", f.severity.label_tr(), f.title));
                // SAFETY: Adds a NUL-terminated display label for screen readers and owner draw.
                unsafe {
                    let _ = SendMessageW(
                        c.findings_list,
                        LB_ADDSTRING,
                        Some(WPARAM(0)),
                        Some(LPARAM(row_text.as_ptr() as isize)),
                    );
                }
            }
        }
        if let Some(sel) = d.state.selected_filtered_idx {
            // SAFETY: Selects the valid filtered row index inside the live listbox.
            unsafe {
                let _ = SendMessageW(
                    c.findings_list,
                    LB_SETCURSEL,
                    Some(WPARAM(sel)),
                    Some(LPARAM(0)),
                );
            }
        }
        let has_items = !filtered.is_empty();
        // SAFETY: Updates listbox visibility to match empty/error state rendering.
        unsafe {
            let _ = ShowWindow(c.findings_list, if has_items { SW_SHOW } else { SW_HIDE });
        }
        let detail = d
            .state
            .selected_finding()
            .map_or_else(|| d.state.default_guidance_text(), format_finding_detail);
        set_window_text(c.detail_edit, &detail);
        set_window_text(c.log_edit, &d.state.log.render_crlf());
        for b in c.filter_btns {
            // SAFETY: Repaints filter buttons so the active selection ring updates.
            unsafe {
                let _ = InvalidateRect(Some(b), None, false);
            }
        }
        for b in [
            c.btn_browse,
            c.btn_scan,
            c.btn_plan,
            c.btn_stop,
            c.btn_hide,
            c.btn_logo_01b,
            c.btn_logo_01a,
        ] {
            // SAFETY: Repaints action and selector buttons so state/selection colors update.
            unsafe {
                let _ = InvalidateRect(Some(b), None, false);
            }
        }
        let label_01b = LogoVariant::ForgeShield01B
            .accessible_name(d.state.logo_variant == LogoVariant::ForgeShield01B);
        if get_window_text(c.btn_logo_01b) != label_01b {
            set_window_text(c.btn_logo_01b, label_01b);
        }
        let label_01a = LogoVariant::RustArmor01A
            .accessible_name(d.state.logo_variant == LogoVariant::RustArmor01A);
        if get_window_text(c.btn_logo_01a) != label_01a {
            set_window_text(c.btn_logo_01a, label_01a);
        }
    }
    if let Some(ref mut tray) = d.tray {
        let tip = format_tray_tooltip(
            d.state.status.label_tr(),
            d.state.counts.high_count,
            d.state.background_enabled,
        );
        tray.update_tooltip(&tip);
    }
    // SAFETY: Triggers full double-buffered dashboard repaint.
    unsafe {
        let _ = InvalidateRect(Some(d.hwnd), None, false);
    }
}

fn update_detail_only(d: &AppData) {
    if let Some(ref c) = d.controls {
        let detail = d
            .state
            .selected_finding()
            .map_or_else(|| d.state.default_guidance_text(), format_finding_detail);
        set_window_text(c.detail_edit, &detail);
    }
}

fn select_logo_variant(d: &mut AppData, variant: LogoVariant) {
    let saved = save_logo_variant(d.pref_store.as_mut(), variant);
    let changed = d.state.logo_variant != variant || d.active_icons.variant != variant;
    d.state.logo_variant = variant;

    if changed {
        let new_icons = ActiveVariantIcons::create(variant, d.dpi, d.fallback_icon);
        apply_window_icons(d.hwnd, &new_icons);
        if let Some(ref mut tray) = d.tray {
            let tip = format_tray_tooltip(
                d.state.status.label_tr(),
                d.state.counts.high_count,
                d.state.background_enabled,
            );
            tray.update_icon(new_icons.small.raw(), &tip);
        }
        // Drop old icons strictly after HWND and tray stop referencing them.
        d.active_icons = new_icons;
        d.state.log.push(
            now_ms(),
            &format!("Logo değiştirildi: {}.", variant.display_name()),
        );
    } else if saved.is_ok() {
        d.state.log.push(
            now_ms(),
            &format!("Logo tercihi kaydedildi: {}.", variant.display_name()),
        );
    }

    if let Err(err) = saved {
        d.state.log.push(
            now_ms(),
            &format!("Logo tercihi kaydedilemedi (yalnızca bu oturumda uygulanır): {err}"),
        );
    }

    sync_controls_from_state(d);
}

fn start_scan(d: &mut AppData, mode: GuardMode) {
    if d.state.status.is_busy() {
        return;
    }
    let raw_path = d
        .controls
        .as_ref()
        .map_or_else(String::new, |c| get_window_text(c.path_edit));
    let validated = match validate_local_watch_dir(&raw_path) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!("Klasör doğrulanamadı: {err}");
            d.state.last_error = Some(msg.clone());
            d.state.status = AppStatus::Error;
            d.state.log.push(now_ms(), &msg);
            sync_controls_from_state(d);
            return;
        }
    };
    let display = format_os_path(validated.as_os_str());
    d.state.begin_run(mode, now_ms(), &display);

    let (tx, rx) = mpsc::channel();
    let hwnd_raw = d.hwnd.0 as usize;
    let notify = move || {
        let h = HWND(hwnd_raw as *mut c_void);
        // SAFETY: Posts a wake message; Worker thread is joined in WM_DESTROY before `h` is freed.
        unsafe {
            let _ = PostMessageW(Some(h), WM_APP_WORKER, WPARAM(0), LPARAM(0));
        }
    };

    let run = spawn_guard_run(mode, validated, d.sibling_pin, tx, notify);
    d.active_run = Some(run);
    d.rx = Some(rx);
    // SAFETY: Starts bounded polling timer for timeout enforcement and event draining.
    unsafe {
        let _ = SetTimer(Some(d.hwnd), TIMER_POLL_ID, POLL_INTERVAL_MS, None);
    }
    sync_controls_from_state(d);
}

fn stop_active_run(d: &mut AppData) {
    if let Some(ref run) = d.active_run {
        run.cancel();
        d.state.status = AppStatus::Stopping;
        d.state.log.push(now_ms(), "Durdurma isteği gönderildi...");
        sync_controls_from_state(d);
    }
}

fn drain_worker_events(d: &mut AppData) {
    let mut finished = None;
    let mut dirty = false;
    let mut hit_batch_cap = false;
    if let Some(ref rx) = d.rx {
        let mut drained = 0usize;
        for _ in 0..256 {
            match rx.try_recv() {
                Ok(WorkerEvent::SiblingVerified {
                    sha256,
                    sha256_hex,
                    trust_label,
                }) => {
                    if d.sibling_pin.is_none() {
                        d.sibling_pin = Some(sha256);
                    }
                    d.state.sibling_sha256 = Some(sha256_hex);
                    d.state.sibling_trust_label = trust_label;
                    dirty = true;
                }
                Ok(WorkerEvent::Parsed(parsed)) => {
                    d.state.push_event_record(parsed);
                    dirty = true;
                }
                Ok(WorkerEvent::ParseWarning(msg)) => {
                    d.state.log.push(now_ms(), &msg);
                    dirty = true;
                }
                Ok(WorkerEvent::Finished {
                    cancelled,
                    error,
                    truncated_stream,
                }) => {
                    finished = Some((cancelled, error, truncated_stream));
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    finished = Some((
                        false,
                        Some("İşçi iş parçacığı beklenmedik kapandı.".into()),
                        false,
                    ));
                    break;
                }
            }
            drained += 1;
        }
        hit_batch_cap = finished.is_none() && drained == 256;
    }

    if let Some((cancelled, error, truncated)) = finished {
        if let Some(mut run) = d.active_run.take() {
            run.join();
        }
        d.rx = None;
        // SAFETY: Cancels polling timer now that no worker run is active.
        unsafe {
            let _ = KillTimer(Some(d.hwnd), TIMER_POLL_ID);
        }
        d.state.finish_run(now_ms(), cancelled, error, truncated);
        dirty = true;
    } else {
        if hit_batch_cap {
            // SAFETY: Reposts worker wake so queued events drain before thread completion closes rx.
            unsafe {
                let _ = PostMessageW(Some(d.hwnd), WM_APP_WORKER, WPARAM(0), LPARAM(0));
            }
        }
        // Only cancel and log once when timeout elapses; wait for Finished/Disconnected.
        if let Some(ref run) = d.active_run
            && run.timed_out()
            && d.state.status != AppStatus::Stopping
        {
            run.cancel();
            d.state.status = AppStatus::Stopping;
            d.state.log.push(
                now_ms(),
                "Tarama 90 sn zaman aşımına ulaştı; sonlandırılıyor.",
            );
            dirty = true;
        }
    }

    if dirty {
        sync_controls_from_state(d);
    }
}

fn update_bg_timer(d: &AppData) {
    if d.state.background_enabled && d.state.is_hidden && !d.smoke_mode {
        // SAFETY: Arms explicit user-requested periodic read-only observation timer while hidden.
        unsafe {
            let _ = SetTimer(Some(d.hwnd), TIMER_BG_SCAN_ID, BG_SCAN_INTERVAL_MS, None);
        }
    } else {
        // SAFETY: Disarms background observation timer when disabled or window is visible.
        unsafe {
            let _ = KillTimer(Some(d.hwnd), TIMER_BG_SCAN_ID);
        }
    }
}

fn hide_to_tray(d: &mut AppData) {
    if d.tray.as_ref().is_some_and(TrayIcon::is_installed) {
        d.state.is_hidden = true;
        d.state.log.push(
            now_ms(),
            if d.state.background_enabled {
                "Pencere tepsiye gizlendi (arka plan gözlemi açık)."
            } else {
                "Pencere tepsiye gizlendi (arka plan gözlemi kapalı)."
            },
        );
        update_bg_timer(d);
        // SAFETY: Hides main window without destroying it.
        unsafe {
            let _ = ShowWindow(d.hwnd, SW_HIDE);
        }
    } else {
        d.state.log.push(
            now_ms(),
            "Sistem tepsisi kullanılamadığından pencere gizlenemedi.",
        );
        sync_controls_from_state(d);
    }
}

fn restore_from_tray(d: &mut AppData) {
    d.state.is_hidden = false;
    update_bg_timer(d);
    // SAFETY: Restores and activates the main application window.
    unsafe {
        if IsIconic(d.hwnd).as_bool() {
            let _ = ShowWindow(d.hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(d.hwnd, SW_SHOW);
        }
        let _ = SetForegroundWindow(d.hwnd);
    }
    sync_controls_from_state(d);
}

fn pick_folder_dialog(hwnd: HWND) -> Result<Option<PathBuf>> {
    // SAFETY: Creates the Windows Common Item Dialog in-proc COM object.
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }
            .context("Klasör seçici açılamadı; yolu doğrudan metin kutusuna yazın")?;

    let opts = FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    let title = HSTRING::from("İzlenecek yerel klasörü seçin (salt okunur)");
    // SAFETY: `dialog` is a live COM interface on the STA UI thread.
    unsafe {
        dialog.SetOptions(opts).context("SetOptions")?;
        dialog.SetTitle(&title).context("SetTitle")?;
        if let Err(err) = dialog.Show(Some(hwnd)) {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(None);
            }
            return Err(err).context("Klasör seçici kapatılamadı veya engellendi");
        }
        let item = dialog.GetResult().context("GetResult")?;
        let raw_pwstr = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .context("GetDisplayName")?;
        let res = raw_pwstr.to_string();
        CoTaskMemFree(Some(raw_pwstr.0.cast()));
        let text = res.context("seçilen yol UTF-16 hatası")?;
        Ok(Some(PathBuf::from(text)))
    }
}

fn handle_browse_folder(hwnd: HWND, app: &AppWindow) {
    if app
        .data
        .try_borrow()
        .ok()
        .is_none_or(|d| d.state.status.is_busy())
    {
        return;
    }
    let picked = pick_folder_dialog(hwnd);
    app.with_mut(|d| {
        if d.state.status.is_busy() {
            return;
        }
        match picked {
            Ok(Some(path)) => {
                let raw = path.to_string_lossy().to_string();
                match validate_local_watch_dir(&raw) {
                    Ok(clean) => {
                        let display = clean.to_string_lossy().to_string();
                        if let Some(ref c) = d.controls {
                            set_window_text(c.path_edit, &display);
                        }
                        d.state.last_error = None;
                        d.state.log.push(
                            now_ms(),
                            &format!("Klasör seçildi: {}", sanitize_display_text(&display, 240)),
                        );
                    }
                    Err(err) => {
                        let msg = format!("Seçilen klasör reddedildi: {err}");
                        d.state.last_error = Some(msg.clone());
                        d.state.status = AppStatus::Error;
                        d.state.log.push(now_ms(), &msg);
                    }
                }
                sync_controls_from_state(d);
            }
            Ok(None) => {}
            Err(err) => {
                let msg = format!("{err}");
                d.state.log.push(now_ms(), &msg);
                sync_controls_from_state(d);
            }
        }
    });
}

fn run_message_loop(hwnd: HWND) -> i32 {
    let mut msg = MSG::default();
    loop {
        // SAFETY: Standard Win32 UI message retrieval on the window's owning thread.
        let status = unsafe { GetMessageW(&mut msg, None, 0, 0) }.0;
        if status == 0 {
            return msg.wParam.0 as i32;
        }
        if status < 0 {
            return -1;
        }
        if handle_shortcut(&msg, hwnd) {
            continue;
        }
        // SAFETY: `IsDialogMessageW` enables standard Tab/Shift+Tab/Arrow/Space keyboard navigation.
        if unsafe { IsDialogMessageW(hwnd, &msg) }.as_bool() {
            continue;
        }
        // SAFETY: Translates virtual keys and dispatches the message to `wnd_proc`.
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn handle_shortcut(msg: &MSG, main_hwnd: HWND) -> bool {
    const WM_KEYDOWN_MSG: u32 = 0x0100;
    if msg.message != WM_KEYDOWN_MSG {
        return false;
    }
    let vk = msg.wParam.0 as u16;
    // SAFETY: Queries keyboard modifier state synchronously on UI thread.
    let ctrl = unsafe { GetKeyState(i32::from(VK_CONTROL.0)) } < 0;
    let cmd_id = if vk == VK_F5.0 {
        Some(IDC_BTN_SCAN)
    } else if vk == VK_ESCAPE.0 {
        Some(IDC_BTN_STOP)
    } else if ctrl && vk == u16::from(b'O') {
        Some(IDC_BTN_BROWSE)
    } else if ctrl && vk == u16::from(b'R') {
        Some(IDC_BTN_PLAN)
    } else if ctrl && vk == u16::from(b'H') {
        Some(IDC_BTN_HIDE)
    } else {
        None
    };
    let Some(id) = cmd_id else {
        return false;
    };
    // SAFETY: Dispatches keyboard shortcut command to the live main window.
    unsafe {
        let _ = PostMessageW(Some(main_hwnd), WM_COMMAND, WPARAM(id), LPARAM(0));
    }
    true
}

fn get_app(hwnd: HWND) -> Option<&'static AppWindow> {
    // SAFETY: Reads the pointer previously stored in GWLP_USERDATA by create_main_window.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const AppWindow;
    if ptr.is_null() {
        None
    } else {
        // SAFETY: Valid from SetWindowLongPtrW until WM_NCDESTROY reclaims it.
        Some(unsafe { &*ptr })
    }
}

fn fill_solid(hdc: HDC, r: UiRect, color: COLORREF) {
    // SAFETY: Creates and immediately frees a temporary GDI solid brush for filling `r`.
    unsafe {
        let brush = CreateSolidBrush(color);
        if !brush.is_invalid() {
            let win_rc = r.to_win32();
            let _ = FillRect(hdc, &win_rc, brush);
            let _ = DeleteObject(HGDIOBJ(brush.0));
        }
    }
}

fn draw_round_card(hdc: HDC, r: UiRect, fill: COLORREF, border: COLORREF, radius: i32) {
    // SAFETY: Creates, selects, restores, and deletes temporary GDI brush and pen on `hdc`.
    unsafe {
        let brush = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_b = SelectObject(hdc, HGDIOBJ(brush.0));
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = RoundRect(hdc, r.x, r.y, r.right(), r.bottom(), radius, radius);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(HGDIOBJ(brush.0));
        let _ = DeleteObject(HGDIOBJ(pen.0));
    }
}

fn draw_text(hdc: HDC, text: &str, r: UiRect, font: HFONT, color: COLORREF, flags: u32) {
    let mut wide = to_wide_buf(text);
    if wide.is_empty() {
        return;
    }
    let mut rc = r.to_win32();
    // SAFETY: `wide` is mutable UTF-16 slice, `rc` is live, and previous font is restored.
    unsafe {
        let old_f = SelectObject(hdc, HGDIOBJ(font.0));
        let _ = SetBkMode(hdc, TRANSPARENT);
        let _ = SetTextColor(hdc, color);
        let _ = DrawTextW(
            hdc,
            &mut wide,
            &mut rc,
            windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT(flags),
        );
        let _ = SelectObject(hdc, old_f);
    }
}

fn draw_line(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32, color: COLORREF, width: i32) {
    // SAFETY: Creates, uses, restores, and deletes a temporary GDI pen.
    unsafe {
        let pen = CreatePen(PS_SOLID, width, color);
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = MoveToEx(hdc, x1, y1, None);
        let _ = LineTo(hdc, x2, y2);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(HGDIOBJ(pen.0));
    }
}

fn paint_dashboard(d: &AppData, hdc: HDC, cw: i32, ch: i32) {
    let p = &d.palette;
    let l = Layout::compute(cw, ch, d.dpi);
    let rad = scale_px(8, d.dpi);
    let pad = scale_px(12, d.dpi);

    fill_solid(hdc, UiRect::new(0, 0, cw, ch), p.bg_app);

    // Header
    fill_solid(hdc, l.header, p.bg_header);
    draw_line(
        hdc,
        0,
        l.header.bottom() - 1,
        cw,
        l.header.bottom() - 1,
        p.border,
        1,
    );

    let icon_box = l.header_icon_box;
    draw_round_card(
        hdc,
        icon_box,
        p.teal_badge_bg,
        p.teal_fill,
        scale_px(10, d.dpi),
    );
    let ic_sz = scale_px(36, d.dpi);
    let header_icon = d.active_icons.header.raw();
    if !header_icon.is_invalid() {
        // SAFETY: Draws active brand shield icon centered inside the header preview badge.
        unsafe {
            let _ = DrawIconEx(
                hdc,
                icon_box.x + (icon_box.w - ic_sz) / 2,
                icon_box.y + (icon_box.h - ic_sz) / 2,
                header_icon,
                ic_sz,
                ic_sz,
                0,
                None,
                DI_NORMAL,
            );
        }
    }

    let title_x = icon_box.right() + scale_px(14, d.dpi);
    draw_text(
        hdc,
        "AntiviRUST",
        UiRect::new(
            title_x,
            scale_px(11, d.dpi),
            scale_px(140, d.dpi),
            scale_px(28, d.dpi),
        ),
        d.fonts.title,
        p.text_primary,
        DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    let mode_pill = UiRect::new(
        title_x + scale_px(128, d.dpi),
        scale_px(15, d.dpi),
        scale_px(210, d.dpi),
        scale_px(22, d.dpi),
    );
    draw_round_card(
        hdc,
        mode_pill,
        p.teal_badge_bg,
        p.teal_fill,
        scale_px(10, d.dpi),
    );
    draw_text(
        hdc,
        "ÇEVRİMDIŞI GÖZLEM · dry_run",
        mode_pill,
        d.fonts.small,
        p.teal_accent,
        DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    draw_text(
        hdc,
        "Standart kullanıcı salt okunur Windows paneli · Otomatik müdahale veya yükleme kapalı",
        UiRect::new(
            title_x,
            scale_px(40, d.dpi),
            (cw - title_x - scale_px(220, d.dpi)).max(scale_px(120, d.dpi)),
            scale_px(20, d.dpi),
        ),
        d.fonts.small,
        p.text_secondary,
        DT_LEFT_FLAGS
            | DT_VCENTER_FLAGS
            | DT_SINGLELINE_FLAGS
            | DT_END_ELLIPSIS_FLAGS
            | DT_NOPREFIX_FLAGS,
    );

    let status_pill_w = scale_px(150, d.dpi);
    let status_pill = UiRect::new(
        cw - scale_px(16, d.dpi) - status_pill_w,
        scale_px(12, d.dpi),
        status_pill_w,
        scale_px(26, d.dpi),
    );
    let (st_fg, st_bg, st_bd) = match d.state.status {
        AppStatus::Error => (p.err_fg, p.err_bg, p.err_border),
        AppStatus::Scanning | AppStatus::RecoveryPlan => {
            (p.teal_accent, p.teal_badge_bg, p.teal_fill)
        }
        AppStatus::Stopping | AppStatus::Cancelled => (p.med_fg, p.med_bg, p.med_border),
        AppStatus::Completed | AppStatus::Idle => (p.info_fg, p.info_bg, p.info_border),
    };
    draw_round_card(hdc, status_pill, st_bg, st_bd, scale_px(12, d.dpi));
    draw_text(
        hdc,
        d.state.status.label_tr(),
        status_pill,
        d.fonts.body_bold,
        st_fg,
        DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    let trust_line = match d.state.sibling_sha256.as_deref() {
        Some(hex_str) => {
            let short_hex: String = hex_str.chars().take(10).collect();
            format!("{} · {short_hex}...", d.state.sibling_trust_label)
        }
        None => d.state.sibling_trust_label.clone(),
    };
    draw_text(
        hdc,
        &trust_line,
        UiRect::new(
            cw - scale_px(16, d.dpi) - scale_px(300, d.dpi),
            scale_px(42, d.dpi),
            scale_px(300, d.dpi),
            scale_px(18, d.dpi),
        ),
        d.fonts.small,
        p.text_muted,
        DT_RIGHT_FLAGS
            | DT_VCENTER_FLAGS
            | DT_SINGLELINE_FLAGS
            | DT_END_ELLIPSIS_FLAGS
            | DT_NOPREFIX_FLAGS,
    );

    // Toolbar card
    draw_round_card(hdc, l.toolbar_card, p.bg_card, p.border, rad);
    draw_text(
        hdc,
        "İzlenecek yerel klasör (salt okunur):",
        l.path_label,
        d.fonts.small,
        p.text_secondary,
        DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );
    draw_text(
        hdc,
        "Logo:",
        l.logo_label,
        d.fonts.small,
        p.text_secondary,
        DT_RIGHT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    // KPI Cards
    let last_time_sub = d.state.last_scan_time_ms.map_or_else(
        || format!("Bilgi: {} · Henüz tarama yok", d.state.counts.info_count),
        |t| {
            format!(
                "Bilgi: {} · {}",
                d.state.counts.info_count,
                super::model::format_utc_hms(t)
            )
        },
    );
    let review_sub = format!(
        "Yüksek: {} · Orta: {} · Hata: {}",
        d.state.counts.high_count, d.state.counts.medium_count, d.state.counts.error_count
    );
    let high_sub = if d.state.counts.high_count > 0 {
        "İnceleme önerilir"
    } else {
        "Yüksek bulgu yok"
    };
    let mode_val = if d.state.counts.dry_run_violations > 0 {
        "İHLAL!"
    } else if d.state.status.is_busy() {
        "Gözlemde"
    } else {
        "Salt Okunur"
    };
    let mode_sub = if d.state.counts.truncated_findings {
        "dry_run=true · Çıktı sınırlandı".to_string()
    } else if let Some(mode) = d.state.active_mode {
        format!("dry_run=true · {}", mode.label_tr())
    } else {
        "dry_run=true · Ağ kapalı".to_string()
    };

    let kpi_specs = [
        (
            "TARANAN OLAY",
            d.state.counts.total_events.to_string(),
            last_time_sub,
            p.teal_accent,
        ),
        (
            "İNCELEME / BULGU",
            d.state.counts.review_count.to_string(),
            review_sub,
            if d.state.counts.review_count > 0 {
                p.med_fg
            } else {
                p.text_primary
            },
        ),
        (
            "YÜKSEK ÖNEM",
            d.state.counts.high_count.to_string(),
            high_sub.to_string(),
            if d.state.counts.high_count > 0 {
                p.high_fg
            } else {
                p.text_primary
            },
        ),
        (
            "ÇALIŞMA KİPİ",
            mode_val.to_string(),
            mode_sub,
            if d.state.counts.dry_run_violations > 0 {
                p.err_fg
            } else {
                p.teal_accent
            },
        ),
    ];

    for (rect, (label, value, sub, val_color)) in l.kpis.iter().zip(kpi_specs.iter()) {
        draw_round_card(hdc, *rect, p.bg_card, p.border, rad);
        // Subtle top accent bar
        fill_solid(
            hdc,
            UiRect::new(
                rect.x + pad,
                rect.y + 1,
                scale_px(34, d.dpi),
                scale_px(3, d.dpi),
            ),
            *val_color,
        );
        draw_text(
            hdc,
            label,
            UiRect::new(
                rect.x + pad,
                rect.y + scale_px(8, d.dpi),
                rect.w - pad * 2,
                scale_px(16, d.dpi),
            ),
            d.fonts.small,
            p.text_muted,
            DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
        );
        draw_text(
            hdc,
            value,
            UiRect::new(
                rect.x + pad,
                rect.y + scale_px(24, d.dpi),
                rect.w - pad * 2,
                scale_px(30, d.dpi),
            ),
            d.fonts.kpi_val,
            *val_color,
            DT_LEFT_FLAGS
                | DT_VCENTER_FLAGS
                | DT_SINGLELINE_FLAGS
                | DT_END_ELLIPSIS_FLAGS
                | DT_NOPREFIX_FLAGS,
        );
        draw_text(
            hdc,
            sub,
            UiRect::new(
                rect.x + pad,
                rect.y + scale_px(53, d.dpi),
                rect.w - pad * 2,
                scale_px(18, d.dpi),
            ),
            d.fonts.small,
            p.text_secondary,
            DT_LEFT_FLAGS
                | DT_VCENTER_FLAGS
                | DT_SINGLELINE_FLAGS
                | DT_END_ELLIPSIS_FLAGS
                | DT_NOPREFIX_FLAGS,
        );
    }

    // Main cards
    draw_round_card(hdc, l.findings_card, p.bg_card, p.border, rad);
    let list_count = d.state.filtered_indices().len();
    let findings_heading = format!("Bulgular ve Olaylar ({list_count})");
    draw_text(
        hdc,
        &findings_heading,
        UiRect::new(
            l.findings_card.x + pad,
            l.findings_card.y + scale_px(7, d.dpi),
            l.findings_card.w - pad * 2,
            scale_px(20, d.dpi),
        ),
        d.fonts.section,
        p.text_primary,
        DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    if list_count == 0 {
        let empty_box = l.findings_list;
        draw_round_card(hdc, empty_box, p.bg_input, p.border, scale_px(6, d.dpi));
        let (title, body, color) = if let Some(ref err) = d.state.last_error {
            ("İşlem tamamlanamadı", err.as_str(), p.err_fg)
        } else if d.state.status.is_busy() {
            (
                "Salt okunur gözlem sürüyor...",
                "core-guard.exe çıktısı sınırlı ve güvenli borudan okunuyor.",
                p.teal_accent,
            )
        } else if d.state.findings.is_empty() {
            (
                "Henüz bulgu yok",
                "Yerel bir klasör seçip 'Tara' veya 'Kurtarma Planı' ile salt okunur gözlem başlatın. Otomatik dosya değişikliği yapılmaz.",
                p.text_primary,
            )
        } else {
            (
                "Bu filtrede kayıt yok",
                "Diğer önem düzeylerini görmek için 'Tümü' filtresini seçin.",
                p.text_primary,
            )
        };
        let cy = empty_box.y + empty_box.h / 2 - scale_px(28, d.dpi);
        draw_text(
            hdc,
            title,
            UiRect::new(
                empty_box.x + pad * 2,
                cy,
                (empty_box.w - pad * 4).max(1),
                scale_px(24, d.dpi),
            ),
            d.fonts.section,
            color,
            DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
        );
        draw_text(
            hdc,
            body,
            UiRect::new(
                empty_box.x + pad * 2,
                cy + scale_px(28, d.dpi),
                (empty_box.w - pad * 4).max(1),
                scale_px(60, d.dpi),
            ),
            d.fonts.small,
            p.text_secondary,
            DT_CENTER_FLAGS | DT_WORDBREAK_FLAGS | DT_NOPREFIX_FLAGS,
        );
    }

    draw_round_card(hdc, l.detail_card, p.bg_card, p.border, rad);
    draw_text(
        hdc,
        "Bulgu Ayrıntıları ve Güvenli Rehber",
        UiRect::new(
            l.detail_card.x + pad,
            l.detail_card.y + scale_px(7, d.dpi),
            l.detail_card.w - pad * 2,
            scale_px(20, d.dpi),
        ),
        d.fonts.section,
        p.text_primary,
        DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    draw_round_card(hdc, l.log_card, p.bg_card, p.border, rad);
    let log_heading = format!("Sınırlı İşlem Günlüğü ({} kayıt)", d.state.log.len());
    draw_text(
        hdc,
        &log_heading,
        UiRect::new(
            l.log_card.x + pad,
            l.log_card.y + scale_px(7, d.dpi),
            l.log_card.w - pad * 2,
            scale_px(20, d.dpi),
        ),
        d.fonts.section,
        p.text_primary,
        DT_LEFT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    // Footer
    fill_solid(hdc, l.footer, p.bg_header);
    draw_line(hdc, 0, l.footer.y, cw, l.footer.y, p.border, 1);
    draw_text(
        hdc,
        "Koruma garantisi vermez · Otomatik silme/yükleme yok · Sadece yerel gözlem",
        l.footer_note,
        d.fonts.small,
        p.text_muted,
        DT_RIGHT_FLAGS
            | DT_VCENTER_FLAGS
            | DT_SINGLELINE_FLAGS
            | DT_END_ELLIPSIS_FLAGS
            | DT_NOPREFIX_FLAGS,
    );
}

fn draw_logo_selector_button(
    d: &AppData,
    dis: &DRAWITEMSTRUCT,
    variant: LogoVariant,
    r: UiRect,
    pressed: bool,
    focused: bool,
) {
    let p = &d.palette;
    let is_current = d.state.logo_variant == variant;
    let fill = if pressed {
        p.btn_sec_pressed
    } else if is_current {
        p.teal_badge_bg
    } else {
        p.bg_input
    };
    let border = if focused {
        p.teal_accent
    } else if is_current {
        p.teal_fill
    } else {
        p.border
    };
    let fg = if is_current {
        p.teal_accent
    } else {
        p.text_secondary
    };
    let font = if is_current {
        d.fonts.body_bold
    } else {
        d.fonts.small
    };

    fill_solid(dis.hDC, r, p.bg_card);
    draw_round_card(dis.hDC, r, fill, border, scale_px(6, d.dpi));

    if is_current {
        let bar_h = scale_px(2, d.dpi).max(2);
        let bar_pad = scale_px(8, d.dpi);
        fill_solid(
            dis.hDC,
            UiRect::new(
                r.x + bar_pad,
                r.bottom() - bar_h - 1,
                (r.w - bar_pad * 2).max(1),
                bar_h,
            ),
            p.teal_accent,
        );
    }

    let ic_sz = scale_px(18, d.dpi).clamp(16, (r.h - 2).max(16));
    let ic_x = r.x + scale_px(8, d.dpi);
    let ic_y = r.y + (r.h - ic_sz) / 2;
    let icon = d.previews.icon_for(variant);
    if !icon.is_invalid() {
        // SAFETY: Draws owned mini-preview icon centered vertically inside the selector button.
        unsafe {
            let _ = DrawIconEx(dis.hDC, ic_x, ic_y, icon, ic_sz, ic_sz, 0, None, DI_NORMAL);
        }
    }

    let text_x = ic_x + ic_sz + scale_px(4, d.dpi);
    let text_rect = UiRect::new(
        text_x,
        r.y,
        (r.right() - scale_px(6, d.dpi) - text_x).max(1),
        r.h,
    );
    draw_text(
        dis.hDC,
        variant.short_label(),
        text_rect,
        font,
        fg,
        DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    if focused {
        let inner = UiRect::new(r.x + 2, r.y + 2, (r.w - 4).max(1), (r.h - 4).max(1));
        let focus_col = if is_current {
            p.text_primary
        } else {
            p.teal_accent
        };
        // SAFETY: Draws an inner keyboard focus outline with a null brush and solid pen.
        unsafe {
            let pen = CreatePen(PS_SOLID, 1, focus_col);
            let old_p = SelectObject(dis.hDC, HGDIOBJ(pen.0));
            let old_b = SelectObject(dis.hDC, GetStockObject(NULL_BRUSH));
            let _ = RoundRect(
                dis.hDC,
                inner.x,
                inner.y,
                inner.right(),
                inner.bottom(),
                scale_px(4, d.dpi),
                scale_px(4, d.dpi),
            );
            let _ = SelectObject(dis.hDC, old_b);
            let _ = SelectObject(dis.hDC, old_p);
            let _ = DeleteObject(HGDIOBJ(pen.0));
        }
    }
}

fn draw_owner_button(d: &AppData, dis: &DRAWITEMSTRUCT) {
    let p = &d.palette;
    let id = dis.CtlID as usize;
    let disabled = (dis.itemState.0 & ODS_DISABLED.0) != 0;
    let selected = (dis.itemState.0 & ODS_SELECTED.0) != 0;
    let focused = (dis.itemState.0 & ODS_FOCUS.0) != 0;

    let r = UiRect::new(
        dis.rcItem.left,
        dis.rcItem.top,
        dis.rcItem.right - dis.rcItem.left,
        dis.rcItem.bottom - dis.rcItem.top,
    );

    if id == IDC_BTN_LOGO_01B {
        draw_logo_selector_button(d, dis, LogoVariant::ForgeShield01B, r, selected, focused);
        return;
    }
    if id == IDC_BTN_LOGO_01A {
        draw_logo_selector_button(d, dis, LogoVariant::RustArmor01A, r, selected, focused);
        return;
    }

    let active_filter = match d.state.filter {
        FindingFilter::All => IDC_FILTER_ALL,
        FindingFilter::High => IDC_FILTER_HIGH,
        FindingFilter::Medium => IDC_FILTER_MED,
        FindingFilter::Info => IDC_FILTER_INFO,
        FindingFilter::Error => IDC_FILTER_ERR,
    };

    let (fill, border, fg, label, font) = match id {
        IDC_BTN_SCAN => (
            if disabled {
                p.btn_disabled_bg
            } else if selected {
                p.teal_fill_pressed
            } else {
                p.teal_fill
            },
            if focused { p.teal_accent } else { p.teal_fill },
            if disabled {
                p.text_disabled
            } else {
                p.text_on_accent
            },
            "Tara",
            d.fonts.body_bold,
        ),
        IDC_BTN_STOP => (
            if disabled {
                p.btn_disabled_bg
            } else if selected {
                p.danger_pressed
            } else {
                p.danger_bg
            },
            if focused {
                p.high_fg
            } else if disabled {
                p.border
            } else {
                p.danger_bg
            },
            if disabled {
                p.text_disabled
            } else {
                p.text_on_accent
            },
            "Durdur",
            d.fonts.body_bold,
        ),
        IDC_BTN_BROWSE => (
            if disabled {
                p.btn_disabled_bg
            } else if selected {
                p.btn_sec_pressed
            } else {
                p.btn_sec_bg
            },
            if focused {
                p.teal_accent
            } else {
                p.border_strong
            },
            if disabled {
                p.text_disabled
            } else {
                p.text_primary
            },
            "Klasör Seç...",
            d.fonts.body,
        ),
        IDC_BTN_PLAN => (
            if disabled {
                p.btn_disabled_bg
            } else if selected {
                p.btn_sec_pressed
            } else {
                p.btn_sec_bg
            },
            if focused {
                p.teal_accent
            } else {
                p.border_strong
            },
            if disabled {
                p.text_disabled
            } else {
                p.text_primary
            },
            "Kurtarma Planı",
            d.fonts.body,
        ),
        IDC_BTN_HIDE => (
            if selected {
                p.btn_sec_pressed
            } else {
                p.btn_sec_bg
            },
            if focused {
                p.teal_accent
            } else {
                p.border_strong
            },
            p.text_primary,
            "Tepsiye Gizle",
            d.fonts.body,
        ),
        IDC_FILTER_ALL | IDC_FILTER_HIGH | IDC_FILTER_MED | IDC_FILTER_INFO | IDC_FILTER_ERR => {
            let is_active = id == active_filter;
            let text = match id {
                IDC_FILTER_ALL => "Tümü",
                IDC_FILTER_HIGH => "Yüksek",
                IDC_FILTER_MED => "Orta",
                IDC_FILTER_INFO => "Bilgi",
                _ => "Hata",
            };
            (
                if is_active {
                    p.teal_badge_bg
                } else {
                    p.bg_input
                },
                if focused {
                    p.teal_accent
                } else if is_active {
                    p.teal_fill
                } else {
                    p.border
                },
                if is_active {
                    p.teal_accent
                } else {
                    p.text_secondary
                },
                text,
                if is_active {
                    d.fonts.body_bold
                } else {
                    d.fonts.small
                },
            )
        }
        _ => (p.btn_sec_bg, p.border, p.text_primary, "", d.fonts.body),
    };

    fill_solid(dis.hDC, r, p.bg_card);
    draw_round_card(dis.hDC, r, fill, border, scale_px(6, d.dpi));
    draw_text(
        dis.hDC,
        label,
        r,
        font,
        fg,
        DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );
    if focused {
        let inner = UiRect::new(r.x + 2, r.y + 2, (r.w - 4).max(1), (r.h - 4).max(1));
        // SAFETY: Draws a subtle inner focus outline using a null brush and teal pen.
        unsafe {
            let pen = CreatePen(PS_SOLID, 1, p.teal_accent);
            let old_p = SelectObject(dis.hDC, HGDIOBJ(pen.0));
            let old_b = SelectObject(dis.hDC, GetStockObject(NULL_BRUSH));
            let _ = RoundRect(
                dis.hDC,
                inner.x,
                inner.y,
                inner.right(),
                inner.bottom(),
                scale_px(4, d.dpi),
                scale_px(4, d.dpi),
            );
            let _ = SelectObject(dis.hDC, old_b);
            let _ = SelectObject(dis.hDC, old_p);
            let _ = DeleteObject(HGDIOBJ(pen.0));
        }
    }
}

fn draw_finding_row(d: &AppData, dis: &DRAWITEMSTRUCT) {
    let p = &d.palette;
    let r = UiRect::new(
        dis.rcItem.left,
        dis.rcItem.top,
        dis.rcItem.right - dis.rcItem.left,
        dis.rcItem.bottom - dis.rcItem.top,
    );
    if dis.itemID == u32::MAX {
        fill_solid(dis.hDC, r, p.bg_input);
        return;
    }
    let filtered = d.state.filtered_indices();
    let Some(&raw_idx) = filtered.get(dis.itemID as usize) else {
        fill_solid(dis.hDC, r, p.bg_input);
        return;
    };
    let Some(f): Option<&Finding> = d.state.findings.get(raw_idx) else {
        fill_solid(dis.hDC, r, p.bg_input);
        return;
    };

    let selected = (dis.itemState.0 & ODS_SELECTED.0) != 0;
    let bg = if selected {
        p.bg_selected
    } else if dis.itemID.is_multiple_of(2) {
        p.bg_input
    } else {
        p.bg_row_alt
    };
    fill_solid(dis.hDC, r, bg);
    draw_line(
        dis.hDC,
        r.x,
        r.bottom() - 1,
        r.right(),
        r.bottom() - 1,
        p.border,
        1,
    );

    let (sev_fg, sev_bg, sev_bd) = p.severity_colors(f.severity);
    let pad = scale_px(8, d.dpi);
    let badge = UiRect::new(
        r.x + pad,
        r.y + scale_px(7, d.dpi),
        scale_px(62, d.dpi),
        scale_px(20, d.dpi),
    );
    draw_round_card(dis.hDC, badge, sev_bg, sev_bd, scale_px(6, d.dpi));
    draw_text(
        dis.hDC,
        f.severity.label_tr(),
        badge,
        d.fonts.small,
        sev_fg,
        DT_CENTER_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    let time_w = scale_px(86, d.dpi);
    let title_x = badge.right() + scale_px(8, d.dpi);
    let title_w = (r.right() - pad - time_w - title_x).max(scale_px(60, d.dpi));
    draw_text(
        dis.hDC,
        &f.title,
        UiRect::new(
            title_x,
            r.y + scale_px(5, d.dpi),
            title_w,
            scale_px(22, d.dpi),
        ),
        d.fonts.body_bold,
        p.text_primary,
        DT_LEFT_FLAGS
            | DT_VCENTER_FLAGS
            | DT_SINGLELINE_FLAGS
            | DT_END_ELLIPSIS_FLAGS
            | DT_NOPREFIX_FLAGS,
    );
    draw_text(
        dis.hDC,
        &f.time_label,
        UiRect::new(
            r.right() - pad - time_w,
            r.y + scale_px(6, d.dpi),
            time_w,
            scale_px(20, d.dpi),
        ),
        d.fonts.small,
        p.text_muted,
        DT_RIGHT_FLAGS | DT_VCENTER_FLAGS | DT_SINGLELINE_FLAGS | DT_NOPREFIX_FLAGS,
    );

    draw_text(
        dis.hDC,
        &f.subtitle,
        UiRect::new(
            title_x,
            r.y + scale_px(27, d.dpi),
            (r.right() - pad - title_x).max(scale_px(60, d.dpi)),
            scale_px(18, d.dpi),
        ),
        d.fonts.small,
        p.text_secondary,
        DT_LEFT_FLAGS
            | DT_VCENTER_FLAGS
            | DT_SINGLELINE_FLAGS
            | DT_END_ELLIPSIS_FLAGS
            | DT_NOPREFIX_FLAGS,
    );

    if selected {
        fill_solid(
            dis.hDC,
            UiRect::new(r.x, r.y, scale_px(3, d.dpi), r.h),
            p.teal_accent,
        );
    }
    if (dis.itemState.0 & ODS_FOCUS.0) != 0 {
        // SAFETY: Subtle crisp teal focus border for keyboard navigation.
        unsafe {
            let brush = CreateSolidBrush(p.teal_accent);
            let win_rc = r.to_win32();
            let _ = FrameRect(dis.hDC, &win_rc, brush);
            let _ = DeleteObject(HGDIOBJ(brush.0));
        }
    }
}

fn handle_command(hwnd: HWND, app: &AppWindow, id: usize, code: u32) {
    match id {
        IDC_BTN_BROWSE => handle_browse_folder(hwnd, app),
        IDC_BTN_SCAN | MENU_SCAN => {
            app.with_mut(|d| start_scan(d, GuardMode::OnceWatch));
        }
        IDC_BTN_PLAN => {
            app.with_mut(|d| start_scan(d, GuardMode::RecoveryPlanWatch));
        }
        IDC_BTN_STOP | MENU_STOP => {
            app.with_mut(stop_active_run);
        }
        IDC_BTN_HIDE => {
            app.with_mut(hide_to_tray);
        }
        IDC_BTN_LOGO_01B => {
            app.with_mut(|d| select_logo_variant(d, LogoVariant::ForgeShield01B));
        }
        IDC_BTN_LOGO_01A => {
            app.with_mut(|d| select_logo_variant(d, LogoVariant::RustArmor01A));
        }
        IDC_FILTER_ALL => {
            app.with_mut(|d| {
                d.state.set_filter(FindingFilter::All);
                sync_controls_from_state(d);
            });
        }
        IDC_FILTER_HIGH => {
            app.with_mut(|d| {
                d.state.set_filter(FindingFilter::High);
                sync_controls_from_state(d);
            });
        }
        IDC_FILTER_MED => {
            app.with_mut(|d| {
                d.state.set_filter(FindingFilter::Medium);
                sync_controls_from_state(d);
            });
        }
        IDC_FILTER_INFO => {
            app.with_mut(|d| {
                d.state.set_filter(FindingFilter::Info);
                sync_controls_from_state(d);
            });
        }
        IDC_FILTER_ERR => {
            app.with_mut(|d| {
                d.state.set_filter(FindingFilter::Error);
                sync_controls_from_state(d);
            });
        }
        IDC_LIST_FINDINGS if code == LBN_SELCHANGE => {
            app.with_mut(|d| {
                if let Some(ref c) = d.controls {
                    // SAFETY: Reads currently selected index from the live listbox.
                    let idx = unsafe {
                        SendMessageW(
                            c.findings_list,
                            LB_GETCURSEL,
                            Some(WPARAM(0)),
                            Some(LPARAM(0)),
                        )
                    }
                    .0;
                    d.state.selected_filtered_idx = (idx >= 0).then_some(idx as usize);
                }
                update_detail_only(d);
            });
        }
        IDC_CHK_BACKGROUND if code == BN_CLICKED => {
            app.with_mut(|d| {
                if let Some(ref c) = d.controls {
                    // SAFETY: Reads checked state of the live background observation checkbox.
                    let checked = unsafe {
                        SendMessageW(c.chk_background, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0)))
                    }
                    .0 == BST_CHECKED_VAL as isize;
                    d.state.background_enabled = checked;
                    d.state.log.push(
                        now_ms(),
                        if checked {
                            "Gizliyken arka plan gözlemi kullanıcı tarafından açıldı (60 sn, salt okunur)."
                        } else {
                            "Gizliyken arka plan gözlemi kapatıldı."
                        },
                    );
                    update_bg_timer(d);
                    sync_controls_from_state(d);
                }
            });
        }
        MENU_TOGGLE_WINDOW => {
            app.with_mut(|d| {
                if d.state.is_hidden {
                    restore_from_tray(d);
                } else {
                    hide_to_tray(d);
                }
            });
        }
        MENU_TOGGLE_BG => {
            app.with_mut(|d| {
                d.state.background_enabled = !d.state.background_enabled;
                d.state.log.push(
                    now_ms(),
                    if d.state.background_enabled {
                        "Tepsi menüsünden arka plan gözlemi açıldı."
                    } else {
                        "Tepsi menüsünden arka plan gözlemi kapatıldı."
                    },
                );
                update_bg_timer(d);
                sync_controls_from_state(d);
            });
        }
        MENU_EXIT => {
            app.with_mut(|d| {
                d.state.exit_requested = true;
            });
            // SAFETY: Initiates clean window close and shutdown.
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        _ => {}
    }
}

extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_NCDESTROY {
        // SAFETY: Reclaims the heap-allocated AppWindow stored during creation.
        let ptr = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut AppWindow;
        if !ptr.is_null() {
            // SAFETY: `ptr` was allocated with Box::into_raw and is no longer referenced.
            let _ = unsafe { Box::from_raw(ptr) };
        }
        // SAFETY: Passes final teardown message to DefWindowProcW.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    let Some(app) = get_app(hwnd) else {
        // SAFETY: Messages prior to GWLP_USERDATA setup use default processing.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };

    let taskbar_msg = app
        .data
        .try_borrow()
        .ok()
        .and_then(|d| d.tray.as_ref().map(TrayIcon::taskbar_created_msg))
        .unwrap_or(0);
    if taskbar_msg != 0 && msg == taskbar_msg {
        app.with_mut(|d| {
            let tip = format_tray_tooltip(
                d.state.status.label_tr(),
                d.state.counts.high_count,
                d.state.background_enabled,
            );
            if let Some(ref mut tray) = d.tray
                && tray.on_taskbar_created(&tip)
            {
                d.state.log.push(
                    now_ms(),
                    "Explorer yeniden başladı; tepsi simgesi geri yüklendi.",
                );
                sync_controls_from_state(d);
            }
        });
        return LRESULT(0);
    }

    match msg {
        WM_GETMINMAXINFO => {
            if lparam.0 != 0 {
                // SAFETY: `lparam` points to a writable MINMAXINFO supplied by Windows.
                let info = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
                let dpi = app.data.try_borrow().map_or(96, |d| d.dpi);
                let (min_w, min_h) = min_window_size(dpi);
                info.ptMinTrackSize.x = min_w;
                info.ptMinTrackSize.y = min_h;
            }
            LRESULT(0)
        }
        WM_SIZE => {
            app.with_ref(apply_layout);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam.0 & 0xFFFF) as u32;
            app.with_mut(|d| {
                d.dpi = new_dpi.clamp(96, 384);
                d.fonts = OwnedFonts::create(d.dpi);
                let new_icons =
                    ActiveVariantIcons::create(d.state.logo_variant, d.dpi, d.fallback_icon);
                let new_previews = SelectorPreviews::create(d.dpi, d.fallback_icon);
                apply_window_icons(hwnd, &new_icons);
                if let Some(ref mut tray) = d.tray {
                    let tip = format_tray_tooltip(
                        d.state.status.label_tr(),
                        d.state.counts.high_count,
                        d.state.background_enabled,
                    );
                    tray.update_icon(new_icons.small.raw(), &tip);
                }
                // Drop old DPI icons strictly after HWND and tray point to the new handles.
                d.active_icons = new_icons;
                d.previews = new_previews;
                if let Some(ref c) = d.controls {
                    apply_fonts_to_controls(c, &d.fonts, d.dpi);
                }
                if lparam.0 != 0 {
                    // SAFETY: `lparam` points to Windows' suggested DPI-scaled window RECT.
                    let rc = unsafe { &*(lparam.0 as *const RECT) };
                    // SAFETY: Moves/resizes live window to the suggested monitor-DPI rect.
                    let _ = unsafe {
                        SetWindowPos(
                            hwnd,
                            None,
                            rc.left,
                            rc.top,
                            rc.right - rc.left,
                            rc.bottom - rc.top,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        )
                    };
                }
                apply_layout(d);
            });
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            // SAFETY: Balanced BeginPaint/EndPaint pair on the live window.
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let mut rc = RECT::default();
            // SAFETY: Queries client bounds for double-buffered offscreen paint.
            let got = unsafe { GetClientRect(hwnd, &mut rc) }.is_ok();
            let cw = (rc.right - rc.left).max(1);
            let ch = (rc.bottom - rc.top).max(1);
            if got && let Ok(d) = app.data.try_borrow() {
                // SAFETY: Allocates, paints, blits, and frees double-buffer DC/bitmap.
                unsafe {
                    let mem_dc = CreateCompatibleDC(Some(hdc));
                    let bmp = CreateCompatibleBitmap(hdc, cw, ch);
                    if !mem_dc.is_invalid() && !bmp.is_invalid() {
                        let old = SelectObject(mem_dc, HGDIOBJ(bmp.0));
                        paint_dashboard(&d, mem_dc, cw, ch);
                        let _ = BitBlt(hdc, 0, 0, cw, ch, Some(mem_dc), 0, 0, SRCCOPY);
                        let _ = SelectObject(mem_dc, old);
                    } else {
                        paint_dashboard(&d, hdc, cw, ch);
                    }
                    if !bmp.is_invalid() {
                        let _ = DeleteObject(HGDIOBJ(bmp.0));
                    }
                    if !mem_dc.is_invalid() {
                        let _ = DeleteDC(mem_dc);
                    }
                }
            }
            // SAFETY: Ends the BeginPaint session on `hwnd`.
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_PRINTCLIENT_MSG => {
            let hdc = HDC(wparam.0 as *mut c_void);
            let mut rc = RECT::default();
            // SAFETY: Renders the real dashboard directly into the caller-supplied DC.
            if unsafe { GetClientRect(hwnd, &mut rc) }.is_ok()
                && !hdc.is_invalid()
                && let Ok(d) = app.data.try_borrow()
            {
                let cw = (rc.right - rc.left).max(1);
                let ch = (rc.bottom - rc.top).max(1);
                paint_dashboard(&d, hdc, cw, ch);
            }
            LRESULT(0)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let hdc = HDC(wparam.0 as *mut c_void);
            if let Ok(d) = app.data.try_borrow() {
                // SAFETY: Sets text/background colors and returns an owned dark navy brush.
                unsafe {
                    let _ = SetTextColor(hdc, d.palette.text_primary);
                    let _ = SetBkColor(hdc, d.palette.bg_input);
                    let _ = SetBkMode(hdc, OPAQUE);
                }
                return LRESULT(d.brushes.input.0 as isize);
            }
            // SAFETY: Default handling if borrow unavailable.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = HDC(wparam.0 as *mut c_void);
            if let Ok(d) = app.data.try_borrow() {
                // SAFETY: Styles static labels and checkbox text over the dark header footer surface.
                unsafe {
                    let _ = SetTextColor(hdc, d.palette.text_secondary);
                    let _ = SetBkColor(hdc, d.palette.bg_header);
                    let _ = SetBkMode(hdc, OPAQUE);
                }
                return LRESULT(d.brushes.footer.0 as isize);
            }
            // SAFETY: Default handling if borrow unavailable.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_MEASUREITEM => {
            if lparam.0 != 0 {
                // SAFETY: `lparam` points to a writable MEASUREITEMSTRUCT for the listbox.
                let mis = unsafe { &mut *(lparam.0 as *mut MEASUREITEMSTRUCT) };
                if mis.CtlID as usize == IDC_LIST_FINDINGS {
                    let dpi = app.data.try_borrow().map_or(96, |d| d.dpi);
                    mis.itemHeight = scale_px(50, dpi).max(24) as u32;
                    return LRESULT(1);
                }
            }
            // SAFETY: Unhandled measure-item messages fall through to default processing.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_DRAWITEM => {
            if lparam.0 != 0 {
                // SAFETY: `lparam` points to a valid DRAWITEMSTRUCT supplied by Windows.
                let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
                if let Ok(d) = app.data.try_borrow() {
                    if dis.CtlType == ODT_BUTTON {
                        draw_owner_button(&d, dis);
                        return LRESULT(1);
                    }
                    if dis.CtlType == ODT_LISTBOX && dis.CtlID as usize == IDC_LIST_FINDINGS {
                        draw_finding_row(&d, dis);
                        return LRESULT(1);
                    }
                }
            }
            // SAFETY: Default processing for non-owner-drawn items.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            handle_command(hwnd, app, id, code);
            LRESULT(0)
        }
        WM_APP_WORKER => {
            app.with_mut(drain_worker_events);
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_POLL_ID {
                app.with_mut(drain_worker_events);
            } else if wparam.0 == TIMER_BG_SCAN_ID {
                app.with_mut(|d| {
                    if d.state.background_enabled && d.state.is_hidden && !d.state.status.is_busy()
                    {
                        let raw = d
                            .controls
                            .as_ref()
                            .map_or_else(String::new, |c| get_window_text(c.path_edit));
                        if !raw.trim().is_empty() {
                            start_scan(d, GuardMode::OnceWatch);
                        }
                    }
                });
            }
            LRESULT(0)
        }
        WM_APP_TRAY => {
            let event = (lparam.0 & 0xFFFF) as u32;
            match event {
                WM_LBUTTONDBLCLK | WM_LBUTTONUP => {
                    app.with_mut(restore_from_tray);
                }
                WM_RBUTTONUP => {
                    let menu_choice = app.data.try_borrow().ok().and_then(|d| {
                        let has_folder = d
                            .controls
                            .as_ref()
                            .is_some_and(|c| !get_window_text(c.path_edit).trim().is_empty());
                        d.tray.as_ref()?.show_context_menu(
                            d.state.is_hidden,
                            d.state.status.is_busy(),
                            has_folder,
                            d.state.background_enabled,
                        )
                    });
                    if let Some(cmd) = menu_choice {
                        handle_command(hwnd, app, cmd, 0);
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let should_hide = app.data.try_borrow().ok().is_some_and(|d| {
                !d.smoke_mode
                    && !d.state.exit_requested
                    && d.tray.as_ref().is_some_and(TrayIcon::is_installed)
            });
            if should_hide {
                app.with_mut(hide_to_tray);
            } else {
                // SAFETY: Destroys main window and triggers WM_DESTROY cleanup.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: Stops all window timers before terminating worker and removing tray icon.
            unsafe {
                let _ = KillTimer(Some(hwnd), TIMER_POLL_ID);
                let _ = KillTimer(Some(hwnd), TIMER_BG_SCAN_ID);
            }
            app.with_mut(|d| {
                if let Some(mut run) = d.active_run.take() {
                    run.cancel_and_join();
                }
                d.rx = None;
                if let Some(ref mut tray) = d.tray {
                    tray.remove();
                }
                d.tray = None;
            });
            clear_window_icons(hwnd);
            // SAFETY: Exits the window's message loop cleanly.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: Standard fallback for all unhandled Win32 messages.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, GdiFlush, GetDC,
        ReleaseDC,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindow, PM_REMOVE, PeekMessageW, WM_GETICON, WM_PRINT, WM_QUIT,
    };

    fn render_window_dib(hwnd: HWND, cw: i32, ch: i32) -> Result<Vec<u32>> {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: cw,
                biHeight: -ch,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        // SAFETY: Allocates an in-memory 32-bit top-down DIB section and renders the window into it.
        unsafe {
            let screen_dc = GetDC(Some(hwnd));
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            let dib = CreateDIBSection(Some(mem_dc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
                .context("CreateDIBSection")?;
            let old = SelectObject(mem_dc, HGDIOBJ(dib.0));
            // PRF_CLIENT (0x04) | PRF_ERASEBKGND (0x08) | PRF_CHILDREN (0x10)
            let _ = SendMessageW(
                hwnd,
                WM_PRINT,
                Some(WPARAM(mem_dc.0 as usize)),
                Some(LPARAM(0x04 | 0x08 | 0x10)),
            );
            let _ = GdiFlush();

            let total = (cw as usize) * (ch as usize);
            let out = if bits.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(bits.cast::<u32>(), total).to_vec()
            };
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(HGDIOBJ(dib.0));
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(Some(hwnd), screen_dc);
            Ok(out)
        }
    }

    fn extract_region(pixels: &[u32], cw: i32, ch: i32, r: UiRect) -> Vec<u32> {
        let mut out = Vec::new();
        let x0 = r.x.clamp(0, cw) as usize;
        let x1 = r.right().clamp(0, cw) as usize;
        let y0 = r.y.clamp(0, ch) as usize;
        let y1 = r.bottom().clamp(0, ch) as usize;
        let stride = cw as usize;
        for y in y0..y1 {
            out.extend_from_slice(&pixels[y * stride + x0..y * stride + x1]);
        }
        out
    }

    #[test]
    fn ci_headless_gui_smoke() -> Result<()> {
        enable_dpi_awareness();
        init_common_controls();

        let mem_store = super::super::brand::MemoryLogoStore::new(None);
        let (hwnd, hinst, class_name) =
            create_main_window(true, Box::new(mem_store.clone_handle()))?;
        assert_eq!(mem_store.save_calls(), 0);
        // Populate with synthetic CI-only test findings (never used in release builds).
        let mut win_dpi = 96u32;
        if let Some(app) = get_app(hwnd) {
            app.with_mut(|d| {
                win_dpi = d.dpi;
                assert_eq!(d.state.logo_variant, LogoVariant::ForgeShield01B);
                assert_eq!(d.active_icons.variant, LogoVariant::ForgeShield01B);
                if let Some(ref c) = d.controls {
                    assert!(get_window_text(c.btn_logo_01b).contains("seçili"));
                    assert!(!get_window_text(c.btn_logo_01a).contains("seçili"));
                }
                d.state
                    .begin_run(GuardMode::OnceWatch, 3_661_000, r"D:\ci-synthetic\watch");
                if let Ok(p) = super::super::model::parse_guard_event_line(
                    br#"{"time_ms":3661000,"dry_run":true,"event":"ground_renamer_alert","data":{"severity":"red","visible":"D:\\ci-synthetic\\a.exe","hidden":"D:\\ci-synthetic\\ga.exe","evidence_complete":true,"digests_match":false,"visible_evidence":{"sha256":"1111","signature_status":"unsigned","known_code":false},"hidden_evidence":{"sha256":"2222","signature_status":"unsigned","known_code":false}}}"#,
                ) {
                    d.state.push_event_record(p);
                }
                if let Ok(p) = super::super::model::parse_guard_event_line(
                    br#"{"time_ms":3662000,"dry_run":true,"event":"process_observed","data":{"severity":"medium","pid":9001,"path":"D:\\ci-synthetic\\demo.exe","decision":"review_unsigned_or_unknown"}}"#,
                ) {
                    d.state.push_event_record(p);
                }
                d.state.finish_run(3_663_000, false, None, false);
                sync_controls_from_state(d);
            });
        }

        // Exercise resize layout across three sizes without showing the window on screen.
        for (w, h) in [(860, 580), (1140, 760), (1280, 820)] {
            // SAFETY: Resizes the hidden smoke-test window synchronously.
            unsafe {
                let _ = SetWindowPos(hwnd, None, 0, 0, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if let Some(app) = get_app(hwnd) {
                app.with_ref(apply_layout);
            }
        }

        // Offscreen visualization check (in-memory only; nothing written to disk or uploaded).
        let mut rc = RECT::default();
        // SAFETY: Reads client area of the hidden smoke-test window.
        unsafe { GetClientRect(hwnd, &mut rc) }.context("GetClientRect")?;
        let cw = (rc.right - rc.left).max(1);
        let ch = (rc.bottom - rc.top).max(1);
        let pixels_01b = render_window_dib(hwnd, cw, ch)?;
        let mut distinct = HashSet::new();
        let mut non_bg_pixels = 0usize;
        let bg = pixels_01b.first().copied().unwrap_or(0) & 0x00FF_FFFF;
        for &px in pixels_01b.iter().step_by(7) {
            let rgb_only = px & 0x00FF_FFFF;
            distinct.insert(rgb_only);
            if rgb_only != bg {
                non_bg_pixels += 1;
            }
        }
        assert!(
            distinct.len() >= 6,
            "offscreen paint produced too few distinct colors: {}",
            distinct.len()
        );
        assert!(
            non_bg_pixels > 500,
            "offscreen paint looked mostly blank: {non_bg_pixels}"
        );

        // SAFETY: Queries runtime window icons assigned via WM_SETICON for default 01B.
        let (big_01b, small_01b) = unsafe {
            (
                SendMessageW(
                    hwnd,
                    WM_GETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(0)),
                )
                .0,
                SendMessageW(
                    hwnd,
                    WM_GETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(0)),
                )
                .0,
            )
        };
        assert_ne!(big_01b, 0);
        assert_ne!(small_01b, 0);

        let header_box = Layout::compute(cw, ch, win_dpi).header_icon_box;
        let header_01b = extract_region(&pixels_01b, cw, ch, header_box);

        // Switch logo to 01A using the real selector command path (memory backend only).
        if let Some(app) = get_app(hwnd) {
            handle_command(hwnd, app, IDC_BTN_LOGO_01A, 0);
            app.with_ref(|d| {
                assert_eq!(d.state.logo_variant, LogoVariant::RustArmor01A);
                assert_eq!(d.active_icons.variant, LogoVariant::RustArmor01A);
                if let Some(ref c) = d.controls {
                    assert!(get_window_text(c.btn_logo_01a).contains("seçili"));
                    assert!(!get_window_text(c.btn_logo_01b).contains("seçili"));
                }
            });
        }
        assert_eq!(mem_store.save_calls(), 1);
        assert_eq!(
            mem_store.last_saved(),
            Some(LogoVariant::RustArmor01A.to_dword())
        );

        // SAFETY: Queries runtime window icons assigned via WM_SETICON after switching to 01A.
        let (big_01a, small_01a) = unsafe {
            (
                SendMessageW(
                    hwnd,
                    WM_GETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(0)),
                )
                .0,
                SendMessageW(
                    hwnd,
                    WM_GETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(0)),
                )
                .0,
            )
        };
        assert_ne!(big_01a, 0);
        assert_ne!(small_01a, 0);
        assert_ne!(big_01a, big_01b);
        assert_ne!(small_01a, small_01b);

        let pixels_01a = render_window_dib(hwnd, cw, ch)?;
        let header_01a = extract_region(&pixels_01a, cw, ch, header_box);
        assert_ne!(
            header_01b, header_01a,
            "header logo preview must update immediately when switching from 01B to 01A"
        );

        // SAFETY: Posts WM_CLOSE to close the hidden smoke-test window with timeout.
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_quit = false;
        let mut msg = MSG::default();
        while Instant::now() < deadline {
            // SAFETY: Non-blocking message pump with strict deadline.
            let got = unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool();
            if got {
                if msg.message == WM_QUIT {
                    saw_quit = true;
                    break;
                }
                // SAFETY: Dispatches pending messages during teardown.
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(
            saw_quit,
            "headless smoke window did not quit before timeout"
        );
        // SAFETY: Verifies the HWND is fully destroyed.
        let still_alive = unsafe { IsWindow(Some(hwnd)) }.as_bool();
        assert!(!still_alive, "headless smoke window handle remained valid");

        // SAFETY: Unregisters the test class cleanly.
        unsafe {
            let _ = UnregisterClassW(PCWSTR(class_name.as_ptr()), Some(hinst));
        }
        Ok(())
    }
}
