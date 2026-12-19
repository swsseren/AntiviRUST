use windows::Win32::{
    Foundation::{COLORREF, RECT},
    Graphics::Gdi::{CLEARTYPE_QUALITY, CreateFontIndirectW, DEFAULT_CHARSET, HFONT, LOGFONTW},
};

use super::model::Severity;

pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub bg_app: COLORREF,
    pub bg_header: COLORREF,
    pub bg_card: COLORREF,
    pub bg_input: COLORREF,
    pub bg_row_alt: COLORREF,
    pub bg_selected: COLORREF,
    pub border: COLORREF,
    pub border_strong: COLORREF,
    pub teal_accent: COLORREF,
    pub teal_fill: COLORREF,
    pub teal_fill_pressed: COLORREF,
    pub teal_badge_bg: COLORREF,
    pub btn_sec_bg: COLORREF,
    pub btn_sec_pressed: COLORREF,
    pub danger_bg: COLORREF,
    pub danger_pressed: COLORREF,
    pub btn_disabled_bg: COLORREF,
    pub text_primary: COLORREF,
    pub text_secondary: COLORREF,
    pub text_muted: COLORREF,
    pub text_on_accent: COLORREF,
    pub text_disabled: COLORREF,
    pub high_fg: COLORREF,
    pub high_bg: COLORREF,
    pub high_border: COLORREF,
    pub med_fg: COLORREF,
    pub med_bg: COLORREF,
    pub med_border: COLORREF,
    pub info_fg: COLORREF,
    pub info_bg: COLORREF,
    pub info_border: COLORREF,
    pub err_fg: COLORREF,
    pub err_bg: COLORREF,
    pub err_border: COLORREF,
}

impl Palette {
    pub const fn navy_teal() -> Self {
        Self {
            bg_app: rgb(11, 18, 32),
            bg_header: rgb(15, 26, 46),
            bg_card: rgb(19, 34, 56),
            bg_input: rgb(14, 24, 41),
            bg_row_alt: rgb(16, 29, 48),
            bg_selected: rgb(25, 52, 78),
            border: rgb(34, 54, 82),
            border_strong: rgb(47, 74, 110),
            teal_accent: rgb(45, 212, 191),
            teal_fill: rgb(15, 118, 110),
            teal_fill_pressed: rgb(17, 94, 89),
            teal_badge_bg: rgb(14, 47, 52),
            btn_sec_bg: rgb(26, 43, 68),
            btn_sec_pressed: rgb(36, 59, 92),
            danger_bg: rgb(153, 27, 27),
            danger_pressed: rgb(127, 29, 29),
            btn_disabled_bg: rgb(24, 36, 54),
            text_primary: rgb(241, 245, 249),
            text_secondary: rgb(163, 183, 206),
            text_muted: rgb(132, 154, 179),
            text_on_accent: rgb(248, 250, 252),
            text_disabled: rgb(110, 126, 148),
            high_fg: rgb(252, 165, 165),
            high_bg: rgb(59, 21, 27),
            high_border: rgb(127, 29, 29),
            med_fg: rgb(252, 211, 77),
            med_bg: rgb(53, 40, 14),
            med_border: rgb(120, 53, 15),
            info_fg: rgb(94, 234, 212),
            info_bg: rgb(14, 47, 52),
            info_border: rgb(17, 94, 89),
            err_fg: rgb(253, 164, 175),
            err_bg: rgb(59, 19, 32),
            err_border: rgb(136, 19, 55),
        }
    }

    pub fn severity_colors(&self, sev: Severity) -> (COLORREF, COLORREF, COLORREF) {
        match sev {
            Severity::High => (self.high_fg, self.high_bg, self.high_border),
            Severity::Medium => (self.med_fg, self.med_bg, self.med_border),
            Severity::Info => (self.info_fg, self.info_bg, self.info_border),
            Severity::Error => (self.err_fg, self.err_bg, self.err_border),
        }
    }
}

pub fn scale_px(px: i32, dpi: u32) -> i32 {
    let d = i64::from(dpi.clamp(96, 384));
    let v = (i64::from(px) * d + 48) / 96;
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

pub fn min_window_size(dpi: u32) -> (i32, i32) {
    (scale_px(860, dpi), scale_px(580, dpi))
}

pub fn default_window_size(dpi: u32) -> (i32, i32) {
    (scale_px(1140, dpi), scale_px(760, dpi))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl UiRect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub fn right(self) -> i32 {
        self.x.saturating_add(self.w)
    }

    pub fn bottom(self) -> i32 {
        self.y.saturating_add(self.h)
    }

    pub fn to_win32(self) -> RECT {
        RECT {
            left: self.x,
            top: self.y,
            right: self.right(),
            bottom: self.bottom(),
        }
    }

    #[cfg(test)]
    pub fn intersects(self, other: Self) -> bool {
        self.x < other.right()
            && self.right() > other.x
            && self.y < other.bottom()
            && self.bottom() > other.y
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Layout {
    pub header: UiRect,
    pub header_icon_box: UiRect,
    pub toolbar_card: UiRect,
    pub path_label: UiRect,
    pub logo_label: UiRect,
    pub logo_btn_01b: UiRect,
    pub logo_btn_01a: UiRect,
    pub path_edit: UiRect,
    pub btn_browse: UiRect,
    pub btn_scan: UiRect,
    pub btn_plan: UiRect,
    pub btn_stop: UiRect,
    pub btn_hide: UiRect,
    pub kpis: [UiRect; 4],
    pub findings_card: UiRect,
    pub filter_btns: [UiRect; 5],
    pub findings_list: UiRect,
    pub detail_card: UiRect,
    pub detail_edit: UiRect,
    pub log_card: UiRect,
    pub log_edit: UiRect,
    pub footer: UiRect,
    pub chk_background: UiRect,
    pub footer_note: UiRect,
}

impl Layout {
    pub fn compute(client_w: i32, client_h: i32, dpi: u32) -> Self {
        let cw = client_w.max(scale_px(640, dpi));
        let ch = client_h.max(scale_px(480, dpi));
        let pad = scale_px(16, dpi);
        let gap = scale_px(12, dpi);
        let inner_pad = scale_px(12, dpi);
        let header_h = scale_px(68, dpi);
        let footer_h = scale_px(40, dpi);
        let toolbar_h = scale_px(76, dpi);
        let kpi_h = scale_px(76, dpi);
        let card_title_h = scale_px(28, dpi);
        let btn_h = scale_px(32, dpi);
        let filter_h = scale_px(26, dpi);

        let header = UiRect::new(0, 0, cw, header_h);
        let header_icon_box = UiRect::new(
            scale_px(16, dpi),
            scale_px(12, dpi),
            scale_px(44, dpi),
            scale_px(44, dpi),
        );
        let footer = UiRect::new(0, ch - footer_h, cw, footer_h);

        let content_x = pad;
        let content_w = (cw - pad * 2).max(1);

        let toolbar_y = header.bottom() + gap;
        let toolbar_card = UiRect::new(content_x, toolbar_y, content_w, toolbar_h);

        let top_row_y = toolbar_card.y + scale_px(6, dpi);
        let logo_btn_h = scale_px(24, dpi);
        let logo_btn_w = scale_px(88, dpi);
        let logo_gap = scale_px(6, dpi);
        let logo_label_w = scale_px(42, dpi);
        let logo_btn_01a = UiRect::new(
            toolbar_card.right() - inner_pad - logo_btn_w,
            top_row_y,
            logo_btn_w,
            logo_btn_h,
        );
        let logo_btn_01b = UiRect::new(
            logo_btn_01a.x - logo_gap - logo_btn_w,
            top_row_y,
            logo_btn_w,
            logo_btn_h,
        );
        let logo_label = UiRect::new(
            logo_btn_01b.x - logo_gap - logo_label_w,
            top_row_y + scale_px(3, dpi),
            logo_label_w,
            scale_px(18, dpi),
        );

        let row_label_h = scale_px(18, dpi);
        let max_path_label_w =
            (logo_label.x - logo_gap - (toolbar_card.x + inner_pad)).max(scale_px(80, dpi));
        let path_label = UiRect::new(
            toolbar_card.x + inner_pad,
            top_row_y + scale_px(3, dpi),
            scale_px(260, dpi).min(max_path_label_w),
            row_label_h,
        );
        let controls_y = toolbar_card.y + scale_px(36, dpi);
        let btn_gap = scale_px(8, dpi);
        let w_browse = scale_px(100, dpi);
        let w_scan = scale_px(78, dpi);
        let w_plan = scale_px(120, dpi);
        let w_stop = scale_px(78, dpi);
        let w_hide = scale_px(108, dpi);
        let total_btns_w = w_browse + w_scan + w_plan + w_stop + w_hide + btn_gap * 4;
        let edit_w =
            (toolbar_card.w - inner_pad * 2 - total_btns_w - btn_gap).max(scale_px(120, dpi));

        let path_edit = UiRect::new(toolbar_card.x + inner_pad, controls_y, edit_w, btn_h);
        let mut bx = path_edit.right() + btn_gap;
        let btn_browse = UiRect::new(bx, controls_y, w_browse, btn_h);
        bx = btn_browse.right() + btn_gap;
        let btn_scan = UiRect::new(bx, controls_y, w_scan, btn_h);
        bx = btn_scan.right() + btn_gap;
        let btn_plan = UiRect::new(bx, controls_y, w_plan, btn_h);
        bx = btn_plan.right() + btn_gap;
        let btn_stop = UiRect::new(bx, controls_y, w_stop, btn_h);
        bx = btn_stop.right() + btn_gap;
        let hide_w = (toolbar_card.right() - inner_pad - bx).max(scale_px(72, dpi));
        let btn_hide = UiRect::new(bx, controls_y, hide_w, btn_h);

        let kpi_y = toolbar_card.bottom() + gap;
        let kpi_total_gaps = gap * 3;
        let kpi_w = ((content_w - kpi_total_gaps) / 4).max(1);
        let kpi_last_w = (content_w - kpi_total_gaps - kpi_w * 3).max(1);
        let kpis = [
            UiRect::new(content_x, kpi_y, kpi_w, kpi_h),
            UiRect::new(content_x + (kpi_w + gap), kpi_y, kpi_w, kpi_h),
            UiRect::new(content_x + (kpi_w + gap) * 2, kpi_y, kpi_w, kpi_h),
            UiRect::new(content_x + (kpi_w + gap) * 3, kpi_y, kpi_last_w, kpi_h),
        ];

        let split_y = kpi_y + kpi_h + gap;
        let split_h = (footer.y - gap - split_y).max(scale_px(160, dpi));
        let left_w = ((content_w - gap) * 55 / 100).max(scale_px(260, dpi));
        let right_x = content_x + left_w + gap;
        let right_w = (content_w - left_w - gap).max(scale_px(220, dpi));

        let findings_card = UiRect::new(content_x, split_y, left_w, split_h);
        let filter_y = findings_card.y + card_title_h + scale_px(6, dpi);
        let filter_gap = scale_px(6, dpi);
        let filter_avail = (findings_card.w - inner_pad * 2 - filter_gap * 4).max(5);
        let fw = (filter_avail / 5).max(1);
        let fw_last = (filter_avail - fw * 4).max(1);
        let fx0 = findings_card.x + inner_pad;
        let filter_btns = [
            UiRect::new(fx0, filter_y, fw, filter_h),
            UiRect::new(fx0 + (fw + filter_gap), filter_y, fw, filter_h),
            UiRect::new(fx0 + (fw + filter_gap) * 2, filter_y, fw, filter_h),
            UiRect::new(fx0 + (fw + filter_gap) * 3, filter_y, fw, filter_h),
            UiRect::new(fx0 + (fw + filter_gap) * 4, filter_y, fw_last, filter_h),
        ];

        let list_y = filter_y + filter_h + scale_px(8, dpi);
        let list_h = (findings_card.bottom() - inner_pad - list_y).max(scale_px(60, dpi));
        let findings_list = UiRect::new(
            findings_card.x + inner_pad,
            list_y,
            (findings_card.w - inner_pad * 2).max(1),
            list_h,
        );

        let detail_h = ((split_h - gap) * 58 / 100).max(scale_px(90, dpi));
        let log_y = split_y + detail_h + gap;
        let log_h = (split_y + split_h - log_y).max(scale_px(64, dpi));
        let detail_card = UiRect::new(right_x, split_y, right_w, detail_h);
        let detail_edit = UiRect::new(
            detail_card.x + inner_pad,
            detail_card.y + card_title_h + scale_px(6, dpi),
            (detail_card.w - inner_pad * 2).max(1),
            (detail_card.h - card_title_h - inner_pad - scale_px(6, dpi)).max(1),
        );

        let log_card = UiRect::new(right_x, log_y, right_w, log_h);
        let log_edit = UiRect::new(
            log_card.x + inner_pad,
            log_card.y + card_title_h + scale_px(6, dpi),
            (log_card.w - inner_pad * 2).max(1),
            (log_card.h - card_title_h - inner_pad - scale_px(6, dpi)).max(1),
        );

        let chk_w = scale_px(300, dpi).min((content_w / 2).max(scale_px(200, dpi)));
        let chk_background = UiRect::new(
            content_x,
            footer.y + scale_px(8, dpi),
            chk_w,
            scale_px(24, dpi),
        );
        let note_x = chk_background.right() + gap;
        let footer_note = UiRect::new(
            note_x,
            footer.y + scale_px(8, dpi),
            (cw - pad - note_x).max(scale_px(100, dpi)),
            scale_px(24, dpi),
        );

        Self {
            header,
            header_icon_box,
            toolbar_card,
            path_label,
            logo_label,
            logo_btn_01b,
            logo_btn_01a,
            path_edit,
            btn_browse,
            btn_scan,
            btn_plan,
            btn_stop,
            btn_hide,
            kpis,
            findings_card,
            filter_btns,
            findings_list,
            detail_card,
            detail_edit,
            log_card,
            log_edit,
            footer,
            chk_background,
            footer_note,
        }
    }
}

pub fn create_ui_font(face: &str, pt_height: i32, dpi: u32, weight: i32) -> HFONT {
    let mut lf = LOGFONTW {
        lfHeight: -scale_px(pt_height, dpi),
        lfWeight: weight,
        lfCharSet: DEFAULT_CHARSET,
        lfQuality: CLEARTYPE_QUALITY,
        ..Default::default()
    };
    let units: Vec<u16> = face.encode_utf16().take(lf.lfFaceName.len() - 1).collect();
    lf.lfFaceName[..units.len()].copy_from_slice(&units);
    // SAFETY: `lf` is a fully initialized, NUL-terminated LOGFONTW on the stack.
    unsafe { CreateFontIndirectW(&lf) }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn to_wide_buf(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_has_no_overlaps_and_stays_in_bounds_across_dpis_and_sizes() {
        for dpi in [96u32, 120, 144, 192] {
            let (min_w, min_h) = min_window_size(dpi);
            let (def_w, def_h) = default_window_size(dpi);
            for (cw, ch) in [
                (min_w, min_h),
                (def_w, def_h),
                (scale_px(1440, dpi), scale_px(900, dpi)),
            ] {
                let l = Layout::compute(cw, ch, dpi);
                let bounds = UiRect::new(0, 0, cw, ch);
                let top_blocks = [
                    l.header,
                    l.toolbar_card,
                    l.kpis[0],
                    l.kpis[1],
                    l.kpis[2],
                    l.kpis[3],
                    l.findings_card,
                    l.detail_card,
                    l.log_card,
                    l.footer,
                ];
                for (i, a) in top_blocks.iter().enumerate() {
                    assert!(a.w > 0 && a.h > 0, "block {i} positive size at dpi={dpi}");
                    assert!(
                        a.x >= bounds.x
                            && a.y >= bounds.y
                            && a.right() <= bounds.right()
                            && a.bottom() <= bounds.bottom(),
                        "block {i} in bounds at dpi={dpi} {cw}x{ch}"
                    );
                    for (j, b) in top_blocks.iter().enumerate().skip(i + 1) {
                        assert!(
                            !a.intersects(*b),
                            "blocks {i} and {j} overlap at dpi={dpi} {cw}x{ch}"
                        );
                    }
                }
                assert!(
                    l.header_icon_box.w > 0
                        && l.header_icon_box.h > 0
                        && l.header_icon_box.x >= l.header.x
                        && l.header_icon_box.y >= l.header.y
                        && l.header_icon_box.right() <= l.header.right()
                        && l.header_icon_box.bottom() <= l.header.bottom()
                );
                let top_row_items = [l.path_label, l.logo_label, l.logo_btn_01b, l.logo_btn_01a];
                let toolbar_items = [
                    l.path_edit,
                    l.btn_browse,
                    l.btn_scan,
                    l.btn_plan,
                    l.btn_stop,
                    l.btn_hide,
                ];
                for (i, a) in top_row_items.iter().enumerate() {
                    assert!(a.w > 0 && a.h > 0);
                    assert!(
                        a.x >= l.toolbar_card.x
                            && a.y >= l.toolbar_card.y
                            && a.right() <= l.toolbar_card.right()
                            && a.bottom() <= l.toolbar_card.bottom(),
                        "top row item {i} out of bounds at dpi={dpi} {cw}x{ch}"
                    );
                    for b in top_row_items.iter().skip(i + 1) {
                        assert!(!a.intersects(*b), "top row overlap at dpi={dpi} {cw}x{ch}");
                    }
                    for b in &toolbar_items {
                        assert!(
                            !a.intersects(*b),
                            "top row item {i} overlaps controls at dpi={dpi} {cw}x{ch}"
                        );
                    }
                }
                for (i, a) in toolbar_items.iter().enumerate() {
                    assert!(a.w > 0 && a.h > 0);
                    assert!(a.right() <= l.toolbar_card.right());
                    assert!(a.bottom() <= l.toolbar_card.bottom());
                    for b in toolbar_items.iter().skip(i + 1) {
                        assert!(!a.intersects(*b));
                    }
                }
                for (i, a) in l.filter_btns.iter().enumerate() {
                    assert!(a.w > 0 && a.h > 0);
                    assert!(a.right() <= l.findings_card.right());
                    for b in l.filter_btns.iter().skip(i + 1) {
                        assert!(!a.intersects(*b));
                    }
                }
                assert!(l.findings_list.w > 0 && l.findings_list.h > 0);
                assert!(l.detail_edit.w > 0 && l.detail_edit.h > 0);
                assert!(l.log_edit.w > 0 && l.log_edit.h > 0);
                assert!(!l.chk_background.intersects(l.footer_note));
            }
        }
    }

    #[test]
    fn colorref_uses_bgr_byte_order() {
        let c = rgb(0x11, 0x22, 0x33);
        assert_eq!(c.0, 0x0033_2211);
    }
}
