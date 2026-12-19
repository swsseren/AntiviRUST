use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, POINT, WPARAM},
        UI::{
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, HICON, MF_CHECKED,
                MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, PostMessageW,
                RegisterWindowMessageW, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
                TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenuEx, WM_APP, WM_NULL,
            },
        },
    },
    core::{HSTRING, PCWSTR},
};

use super::theme::to_wide_null;

pub const WM_APP_TRAY: u32 = WM_APP + 1;
pub const WM_APP_WORKER: u32 = WM_APP + 2;
const TRAY_ICON_ID: u32 = 1;

pub const MENU_TOGGLE_WINDOW: usize = 1001;
pub const MENU_SCAN: usize = 1002;
pub const MENU_STOP: usize = 1003;
pub const MENU_TOGGLE_BG: usize = 1004;
pub const MENU_EXIT: usize = 1005;

pub struct TrayIcon {
    hwnd: HWND,
    icon: HICON,
    installed: bool,
    taskbar_created_msg: u32,
}

impl TrayIcon {
    pub fn new(hwnd: HWND, icon: HICON) -> Self {
        let msg_name = HSTRING::from("TaskbarCreated");
        // SAFETY: `msg_name` is a valid NUL-terminated static window message name.
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(&msg_name) };
        Self {
            hwnd,
            icon,
            installed: false,
            taskbar_created_msg,
        }
    }

    pub fn taskbar_created_msg(&self) -> u32 {
        self.taskbar_created_msg
    }

    pub fn is_installed(&self) -> bool {
        self.installed
    }

    pub fn install(&mut self, tooltip: &str) -> bool {
        let nid = self.build_nid(tooltip);
        // SAFETY: `nid` is fully initialized with a live window handle and icon handle.
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool();
        self.installed = ok;
        ok
    }

    pub fn update_icon(&mut self, icon: HICON, tooltip: &str) {
        // Keep the latest icon handle even if not yet installed so TaskbarCreated restores it.
        self.icon = icon;
        if !self.installed {
            return;
        }
        let mut nid = self.build_nid(tooltip);
        nid.uFlags = NIF_ICON | NIF_TIP;
        // SAFETY: `nid` is fully initialized with the registered tray icon ID and live icon.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    pub fn update_tooltip(&mut self, tooltip: &str) {
        if !self.installed {
            return;
        }
        let mut nid = self.build_nid(tooltip);
        nid.uFlags = NIF_TIP;
        // SAFETY: `nid` is fully initialized with the registered tray icon identifier.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    pub fn on_taskbar_created(&mut self, tooltip: &str) -> bool {
        self.installed = false;
        self.install(tooltip)
    }

    pub fn remove(&mut self) {
        if !self.installed {
            return;
        }
        let nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        };
        // SAFETY: Removes the previously added icon owned by `self.hwnd`.
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
        self.installed = false;
    }

    pub fn show_context_menu(
        &self,
        is_hidden: bool,
        is_busy: bool,
        has_folder: bool,
        background_enabled: bool,
    ) -> Option<usize> {
        // SAFETY: Creates a temporary Win32 popup menu owned and destroyed in this function.
        let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
            return None;
        };

        let toggle_label = if is_hidden {
            to_wide_null("Pencereyi Göster")
        } else {
            to_wide_null("Tepsiye Gizle")
        };
        let scan_label = to_wide_null("Salt Okunur Tara");
        let stop_label = to_wide_null("Taramayı Durdur");
        let bg_label = to_wide_null("Gizliyken arka planda gözlem");
        let exit_label = to_wide_null("Çıkış");

        let scan_flags = if is_busy || !has_folder {
            MF_STRING | MF_GRAYED
        } else {
            MF_STRING
        };
        let stop_flags = if is_busy {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let bg_flags = if background_enabled {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };

        // SAFETY: All wide strings stay live for the calls below and `menu` is valid.
        unsafe {
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                MENU_TOGGLE_WINDOW,
                PCWSTR(toggle_label.as_ptr()),
            );
            let _ = AppendMenuW(menu, scan_flags, MENU_SCAN, PCWSTR(scan_label.as_ptr()));
            let _ = AppendMenuW(menu, stop_flags, MENU_STOP, PCWSTR(stop_label.as_ptr()));
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, bg_flags, MENU_TOGGLE_BG, PCWSTR(bg_label.as_ptr()));
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, MENU_EXIT, PCWSTR(exit_label.as_ptr()));
        }

        let mut pt = POINT::default();
        // SAFETY: `pt` is a live writable POINT on the stack.
        let got_pos = unsafe { GetCursorPos(&mut pt) }.is_ok();
        let selected = if got_pos {
            // SAFETY: Microsoft requires SetForegroundWindow before TrackPopupMenuEx on tray icons.
            let _ = unsafe { SetForegroundWindow(self.hwnd) };
            let flags =
                (TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN)
                    .0;
            // SAFETY: `menu` and `self.hwnd` are valid; `TPM_RETURNCMD` returns chosen command ID.
            let cmd = unsafe { TrackPopupMenuEx(menu, flags, pt.x, pt.y, self.hwnd, None) }.0;
            // SAFETY: Posting WM_NULL after TrackPopupMenuEx closes tray menu properly.
            let _ = unsafe { PostMessageW(Some(self.hwnd), WM_NULL, WPARAM(0), LPARAM(0)) };
            (cmd > 0).then_some(cmd as usize)
        } else {
            None
        };

        // SAFETY: `menu` is exclusively owned by this call and no longer referenced.
        let _ = unsafe { DestroyMenu(menu) };
        selected
    }

    fn build_nid(&self, tooltip: &str) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_APP_TRAY,
            hIcon: self.icon,
            ..Default::default()
        };
        write_tooltip_utf16(&mut nid.szTip, tooltip);
        nid
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

pub fn write_tooltip_utf16(dst: &mut [u16; 128], text: &str) {
    dst.fill(0);
    let mut pos = 0usize;
    for ch in text.chars() {
        let needed = ch.len_utf16();
        if pos + needed >= dst.len() {
            break;
        }
        let mut pair = [0u16; 2];
        let encoded = ch.encode_utf16(&mut pair);
        dst[pos..pos + encoded.len()].copy_from_slice(encoded);
        pos += encoded.len();
    }
}

pub fn format_tray_tooltip(status_label: &str, high_count: usize, bg_enabled: bool) -> String {
    let bg_tag = if bg_enabled {
        " · Oto-gözlem açık"
    } else {
        ""
    };
    if high_count > 0 {
        format!("AntiviRUST · Çevrimdışı · {status_label} · Yüksek: {high_count}{bg_tag}")
    } else {
        format!("AntiviRUST · Çevrimdışı · {status_label}{bg_tag}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_writer_caps_utf16_length_and_preserves_nul() {
        let mut buf = [0u16; 128];
        let long = "AntiviRUST Türkçe ".repeat(20);
        write_tooltip_utf16(&mut buf, &long);
        assert_eq!(buf[127], 0);
        let len = buf.iter().position(|&w| w == 0).unwrap_or(128);
        assert!(len < 128);
        let decoded = String::from_utf16(&buf[..len]);
        assert!(decoded.is_ok());

        let tip = format_tray_tooltip("Hazır", 2, true);
        assert!(tip.contains("Yüksek: 2"));
        assert!(tip.contains("Oto-gözlem açık"));
    }

    #[test]
    fn update_icon_stores_latest_handle_for_future_readd_without_shell_io() {
        let mut tray = TrayIcon::new(HWND::default(), HICON(std::ptr::null_mut()));
        let fake_icon = HICON(0x1234usize as *mut std::ffi::c_void);
        tray.update_icon(fake_icon, "AntiviRUST");
        assert!(!tray.is_installed());
        assert_eq!(tray.icon, fake_icon);
        let nid = tray.build_nid("AntiviRUST");
        assert_eq!(nid.hIcon, fake_icon);
        assert_eq!(nid.uFlags, NIF_MESSAGE | NIF_ICON | NIF_TIP);
    }
}
