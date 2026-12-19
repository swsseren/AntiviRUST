use std::ffi::c_void;

use anyhow::{Context, Result, ensure};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
            DeleteObject, GdiFlush, GetDC, HGDIOBJ, ReleaseDC,
        },
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
            REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegOpenKeyExW,
            RegQueryValueExW, RegSetValueExW,
        },
        UI::WindowsAndMessaging::{CreateIconIndirect, DestroyIcon, HICON, ICONINFO},
    },
    core::{HSTRING, PCWSTR},
};

use super::theme::scale_px;

pub const DESIGN_W: f32 = 408.0;
pub const DESIGN_H: f32 = 470.0;
pub const MAX_ICON_SIZE: u32 = 256;
const CURVE_STEPS: usize = 20;

pub const LOGO_REG_SUBKEY: &str = r"Software\AntiviRUST";
pub const LOGO_REG_VALUE: &str = "LogoVariant";
pub const LOGO_DWORD_01B: u32 = 0;
pub const LOGO_DWORD_01A: u32 = 1;

const COL_BURNT_RUST: Rgb = Rgb::new(0xE3, 0x5C, 0x20);
const COL_CHARCOAL: Rgb = Rgb::new(0x1C, 0x18, 0x17);
const COL_IVORY: Rgb = Rgb::new(0xFF, 0xF0, 0xD6);
const COL_COPPER_ORANGE: Rgb = Rgb::new(0xF5, 0x8B, 0x32);
const COL_DEEP_RUSSET: Rgb = Rgb::new(0x96, 0x33, 0x12);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogoVariant {
    #[default]
    ForgeShield01B,
    RustArmor01A,
}

impl LogoVariant {
    pub const fn to_dword(self) -> u32 {
        match self {
            Self::ForgeShield01B => LOGO_DWORD_01B,
            Self::RustArmor01A => LOGO_DWORD_01A,
        }
    }

    pub const fn from_dword(value: u32) -> Option<Self> {
        match value {
            LOGO_DWORD_01B => Some(Self::ForgeShield01B),
            LOGO_DWORD_01A => Some(Self::RustArmor01A),
            _ => None,
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::ForgeShield01B => "01B",
            Self::RustArmor01A => "01A",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ForgeShield01B => "01B Forge Shield",
            Self::RustArmor01A => "01A Rust Armor",
        }
    }

    pub const fn accessible_name(self, selected: bool) -> &'static str {
        match (self, selected) {
            (Self::ForgeShield01B, true) => "Logo 01B Forge Shield (seçili)",
            (Self::ForgeShield01B, false) => "Logo 01B Forge Shield",
            (Self::RustArmor01A, true) => "Logo 01A Rust Armor (seçili)",
            (Self::RustArmor01A, false) => "Logo 01A Rust Armor",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPreference {
    Dword(u32),
    Other { reg_type: u32, len: usize },
}

pub trait LogoPreferenceStore {
    fn load_raw(&self) -> std::result::Result<Option<RawPreference>, String>;
    fn save_dword(&mut self, value: u32) -> std::result::Result<(), String>;
}

pub fn decode_logo_preference(raw: Option<RawPreference>) -> LogoVariant {
    match raw {
        Some(RawPreference::Dword(v)) => LogoVariant::from_dword(v).unwrap_or_default(),
        Some(RawPreference::Other { .. }) | None => LogoVariant::default(),
    }
}

pub fn load_logo_variant(store: &dyn LogoPreferenceStore) -> LogoVariant {
    match store.load_raw() {
        Ok(raw) => decode_logo_preference(raw),
        Err(_) => LogoVariant::default(),
    }
}

pub fn save_logo_variant(
    store: &mut dyn LogoPreferenceStore,
    variant: LogoVariant,
) -> std::result::Result<(), String> {
    store.save_dword(variant.to_dword())
}

struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHKey exclusively owns an open registry key handle.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

pub struct RegistryLogoStore;

impl LogoPreferenceStore for RegistryLogoStore {
    fn load_raw(&self) -> std::result::Result<Option<RawPreference>, String> {
        let mut hkey = HKEY::default();
        let subkey = HSTRING::from(LOGO_REG_SUBKEY);
        // SAFETY: `subkey` is NUL-terminated; strictly read-only HKCU lookup.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                &subkey,
                Some(0),
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("RegOpenKeyExW başarısız ({})", status.0));
        }
        let hkey = OwnedHKey(hkey);

        let value_name = HSTRING::from(LOGO_REG_VALUE);
        let mut val_type = REG_VALUE_TYPE::default();
        let mut buf = [0u8; 4];
        let mut data_len = buf.len() as u32;
        // SAFETY: `hkey.0` is an open read-only HKCU handle; `buf` holds `data_len` writable bytes.
        let qstatus = unsafe {
            RegQueryValueExW(
                hkey.0,
                &value_name,
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if qstatus == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if qstatus == ERROR_MORE_DATA {
            return Ok(Some(RawPreference::Other {
                reg_type: val_type.0,
                len: data_len as usize,
            }));
        }
        if qstatus != ERROR_SUCCESS {
            return Err(format!("RegQueryValueExW başarısız ({})", qstatus.0));
        }
        if val_type != REG_DWORD || data_len != 4 {
            return Ok(Some(RawPreference::Other {
                reg_type: val_type.0,
                len: data_len as usize,
            }));
        }
        Ok(Some(RawPreference::Dword(u32::from_le_bytes(buf))))
    }

    fn save_dword(&mut self, value: u32) -> std::result::Result<(), String> {
        let mut hkey = HKEY::default();
        let subkey = HSTRING::from(LOGO_REG_SUBKEY);
        // SAFETY: Creates/opens only the narrow HKCU\Software\AntiviRUST key for REG_DWORD write.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                &subkey,
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                None,
                &mut hkey,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW başarısız ({})", status.0));
        }
        let hkey = OwnedHKey(hkey);

        let value_name = HSTRING::from(LOGO_REG_VALUE);
        let bytes = value.to_le_bytes();
        // SAFETY: `hkey.0` is an open HKCU key with KEY_SET_VALUE and `bytes` holds 4 LE bytes.
        let wstatus =
            unsafe { RegSetValueExW(hkey.0, &value_name, Some(0), REG_DWORD, Some(&bytes)) };
        if wstatus != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW başarısız ({})", wstatus.0));
        }
        Ok(())
    }
}

pub struct OwnedIcon(HICON);

impl OwnedIcon {
    pub fn raw(&self) -> HICON {
        self.0
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedIcon exclusively owns an HICON created by CreateIconIndirect.
            let _ = unsafe { DestroyIcon(self.0) };
        }
    }
}

pub enum IconHandle {
    Owned(OwnedIcon),
    Shared(HICON),
}

impl IconHandle {
    pub fn raw(&self) -> HICON {
        match self {
            Self::Owned(owned) => owned.raw(),
            Self::Shared(shared) => *shared,
        }
    }
}

pub struct ActiveVariantIcons {
    pub variant: LogoVariant,
    pub big: IconHandle,
    pub small: IconHandle,
    pub header: IconHandle,
}

impl ActiveVariantIcons {
    pub fn create(variant: LogoVariant, dpi: u32, fallback_shared: HICON) -> Self {
        let big_sz = scale_px(32, dpi).clamp(32, 128) as u32;
        let small_sz = scale_px(16, dpi).clamp(16, 64) as u32;
        let header_sz = scale_px(36, dpi).clamp(24, 128) as u32;
        Self {
            variant,
            big: create_icon_or_fallback(variant, big_sz, fallback_shared),
            small: create_icon_or_fallback(variant, small_sz, fallback_shared),
            header: create_icon_or_fallback(variant, header_sz, fallback_shared),
        }
    }
}

pub struct SelectorPreviews {
    pub p_01b: IconHandle,
    pub p_01a: IconHandle,
}

impl SelectorPreviews {
    pub fn create(dpi: u32, fallback_shared: HICON) -> Self {
        let sz = scale_px(18, dpi).clamp(16, 48) as u32;
        Self {
            p_01b: create_icon_or_fallback(LogoVariant::ForgeShield01B, sz, fallback_shared),
            p_01a: create_icon_or_fallback(LogoVariant::RustArmor01A, sz, fallback_shared),
        }
    }

    pub fn icon_for(&self, variant: LogoVariant) -> HICON {
        match variant {
            LogoVariant::ForgeShield01B => self.p_01b.raw(),
            LogoVariant::RustArmor01A => self.p_01a.raw(),
        }
    }
}

fn create_icon_or_fallback(variant: LogoVariant, size: u32, fallback_shared: HICON) -> IconHandle {
    match create_variant_hicon(variant, size) {
        Ok(owned) => IconHandle::Owned(owned),
        Err(_) => IconHandle::Shared(fallback_shared),
    }
}

fn create_variant_hicon(variant: LogoVariant, size: u32) -> Result<OwnedIcon> {
    ensure!(
        (1..=MAX_ICON_SIZE).contains(&size),
        "simge boyutu sınır dışı"
    );
    let bgra = rasterize_variant_bgra(variant, size);
    let sz = size as i32;
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: sz,
            biHeight: -sz,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut bits: *mut c_void = std::ptr::null_mut();
    // SAFETY: Allocates a 32-bit top-down DIB section matching `bgra.len()`.
    let color_bmp = unsafe {
        let screen_dc = GetDC(None);
        let res = CreateDIBSection(Some(screen_dc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0);
        if !screen_dc.is_invalid() {
            let _ = ReleaseDC(None, screen_dc);
        }
        res
    }
    .context("CreateDIBSection(icon)")?;

    if bits.is_null() {
        // SAFETY: `color_bmp` is exclusively owned and will not be passed to CreateIconIndirect.
        let _ = unsafe { DeleteObject(HGDIOBJ(color_bmp.0)) };
        anyhow::bail!("CreateDIBSection boş bellek döndürdü");
    }

    // SAFETY: `bits` points to `size * size * 4` writable bytes allocated by CreateDIBSection.
    unsafe {
        let dst = std::slice::from_raw_parts_mut(bits.cast::<u8>(), bgra.len());
        dst.copy_from_slice(&bgra);
        let _ = GdiFlush();
    }

    let row_bytes = (size as usize).div_ceil(16) * 2;
    let mask_bits = vec![0u8; row_bytes * (size as usize)];
    // SAFETY: `mask_bits` holds a valid 1-bpp WORD-aligned all-zero mask bitmap.
    let mask_bmp = unsafe { CreateBitmap(sz, sz, 1, 1, Some(mask_bits.as_ptr().cast())) };
    if mask_bmp.is_invalid() {
        // SAFETY: `color_bmp` is exclusively owned on error cleanup.
        let _ = unsafe { DeleteObject(HGDIOBJ(color_bmp.0)) };
        anyhow::bail!("CreateBitmap(icon mask) başarısız");
    }

    let info = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    // SAFETY: `info` references two live owned bitmaps; CreateIconIndirect copies them.
    let icon_res = unsafe { CreateIconIndirect(&info) };

    // SAFETY: Bitmaps are no longer needed after CreateIconIndirect returns.
    unsafe {
        let _ = DeleteObject(HGDIOBJ(mask_bmp.0));
        let _ = DeleteObject(HGDIOBJ(color_bmp.0));
    }

    let hicon = icon_res.context("CreateIconIndirect")?;
    Ok(OwnedIcon(hicon))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb {
    r: u8,
    g: u8,
    b: u8,
}

impl Rgb {
    const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

#[derive(Debug, Clone, Copy)]
struct Pt {
    x: f32,
    y: f32,
}

const fn pt(x: f32, y: f32) -> Pt {
    Pt { x, y }
}

struct Poly {
    pts: Vec<Pt>,
    min_x: f32,
    max_x: f32,
    min_y: f32,
    max_y: f32,
}

impl Poly {
    fn from_points(pts: Vec<Pt>) -> Self {
        let mut min_x = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for p in &pts {
            min_x = min_x.min(p.x);
            max_x = max_x.max(p.x);
            min_y = min_y.min(p.y);
            max_y = max_y.max(p.y);
        }
        Self {
            pts,
            min_x,
            max_x,
            min_y,
            max_y,
        }
    }

    fn contains(&self, px: f32, py: f32) -> bool {
        if px < self.min_x || px > self.max_x || py < self.min_y || py > self.max_y {
            return false;
        }
        let n = self.pts.len();
        if n < 3 {
            return false;
        }
        let mut inside = false;
        let mut j = n - 1;
        for i in 0..n {
            let a = self.pts[i];
            let b = self.pts[j];
            if (a.y > py) != (b.y > py) {
                let x_cross = (b.x - a.x) * (py - a.y) / (b.y - a.y) + a.x;
                if px < x_cross {
                    inside = !inside;
                }
            }
            j = i;
        }
        inside
    }
}

fn push_quad(out: &mut Vec<Pt>, p0: Pt, p1: Pt, p2: Pt) {
    for step in 1..=CURVE_STEPS {
        let t = (step as f32) / (CURVE_STEPS as f32);
        let u = 1.0 - t;
        out.push(pt(
            u * u * p0.x + 2.0 * u * t * p1.x + t * t * p2.x,
            u * u * p0.y + 2.0 * u * t * p1.y + t * t * p2.y,
        ));
    }
}

fn push_cubic(out: &mut Vec<Pt>, p0: Pt, p1: Pt, p2: Pt, p3: Pt) {
    for step in 1..=CURVE_STEPS {
        let t = (step as f32) / (CURVE_STEPS as f32);
        let u = 1.0 - t;
        let u2 = u * u;
        let t2 = t * t;
        out.push(pt(
            u2 * u * p0.x + 3.0 * u2 * t * p1.x + 3.0 * u * t2 * p2.x + t2 * t * p3.x,
            u2 * u * p0.y + 3.0 * u2 * t * p1.y + 3.0 * u * t2 * p2.y + t2 * t * p3.y,
        ));
    }
}

fn outer_shield_poly() -> Poly {
    // M204 0 Q161 38 116 52 L99 29 74 40 85 65 61 75 49 52 23 64 33 90 0 104
    // C0 260 52 366 204 469 C356 366 408 260 408 104
    // L375 90 385 64 359 52 347 75 323 65 334 40 309 29 292 52 Q247 38 204 0
    let mut pts = Vec::with_capacity(16 + CURVE_STEPS * 4);
    pts.push(pt(204.0, 0.0));
    push_quad(&mut pts, pt(204.0, 0.0), pt(161.0, 38.0), pt(116.0, 52.0));
    pts.extend_from_slice(&[
        pt(99.0, 29.0),
        pt(74.0, 40.0),
        pt(85.0, 65.0),
        pt(61.0, 75.0),
        pt(49.0, 52.0),
        pt(23.0, 64.0),
        pt(33.0, 90.0),
        pt(0.0, 104.0),
    ]);
    push_cubic(
        &mut pts,
        pt(0.0, 104.0),
        pt(0.0, 260.0),
        pt(52.0, 366.0),
        pt(204.0, 469.0),
    );
    push_cubic(
        &mut pts,
        pt(204.0, 469.0),
        pt(356.0, 366.0),
        pt(408.0, 260.0),
        pt(408.0, 104.0),
    );
    pts.extend_from_slice(&[
        pt(375.0, 90.0),
        pt(385.0, 64.0),
        pt(359.0, 52.0),
        pt(347.0, 75.0),
        pt(323.0, 65.0),
        pt(334.0, 40.0),
        pt(309.0, 29.0),
        pt(292.0, 52.0),
    ]);
    push_quad(&mut pts, pt(292.0, 52.0), pt(247.0, 38.0), pt(204.0, 0.0));
    Poly::from_points(pts)
}

fn inset_shield_poly_01b() -> Poly {
    // M204 43 Q136 99 34 126 C34 253 70 328 204 430 C338 328 374 253 374 126 Q272 99 204 43
    let mut pts = Vec::with_capacity(1 + CURVE_STEPS * 4);
    pts.push(pt(204.0, 43.0));
    push_quad(&mut pts, pt(204.0, 43.0), pt(136.0, 99.0), pt(34.0, 126.0));
    push_cubic(
        &mut pts,
        pt(34.0, 126.0),
        pt(34.0, 253.0),
        pt(70.0, 328.0),
        pt(204.0, 430.0),
    );
    push_cubic(
        &mut pts,
        pt(204.0, 430.0),
        pt(338.0, 328.0),
        pt(374.0, 253.0),
        pt(374.0, 126.0),
    );
    push_quad(&mut pts, pt(374.0, 126.0), pt(272.0, 99.0), pt(204.0, 43.0));
    Poly::from_points(pts)
}

struct VariantScene {
    outer: Poly,
    layers: Vec<(Poly, Rgb)>,
}

impl VariantScene {
    fn build(variant: LogoVariant) -> Self {
        let outer = outer_shield_poly();
        let layers = match variant {
            LogoVariant::ForgeShield01B => {
                let inset = inset_shield_poly_01b();
                let a_poly = Poly::from_points(vec![
                    pt(65.0, 277.0),
                    pt(163.0, 95.0),
                    pt(198.0, 166.0),
                    pt(163.0, 166.0),
                    pt(141.0, 208.0),
                    pt(179.0, 208.0),
                    pt(196.0, 242.0),
                    pt(124.0, 242.0),
                    pt(105.0, 277.0),
                ]);
                let v_poly = Poly::from_points(vec![
                    pt(163.0, 166.0),
                    pt(198.0, 166.0),
                    pt(261.0, 289.0),
                    pt(316.0, 166.0),
                    pt(357.0, 166.0),
                    pt(261.0, 345.0),
                ]);
                let diamond = Poly::from_points(vec![
                    pt(204.0, 374.0 - 21.0),
                    pt(204.0 + 21.0, 374.0),
                    pt(204.0, 374.0 + 21.0),
                    pt(204.0 - 21.0, 374.0),
                ]);
                vec![
                    (inset, COL_CHARCOAL),
                    (a_poly, COL_IVORY),
                    (v_poly, COL_COPPER_ORANGE),
                    (diamond, COL_COPPER_ORANGE),
                ]
            }
            LogoVariant::RustArmor01A => {
                let lower_facet = Poly::from_points(vec![
                    pt(-1.0, 322.0),
                    pt(67.0, 322.0),
                    pt(204.0, 403.0),
                    pt(341.0, 322.0),
                    pt(409.0, 322.0),
                    pt(409.0, 471.0),
                    pt(-1.0, 471.0),
                ]);
                let chevron = Poly::from_points(vec![
                    pt(67.0, 322.0),
                    pt(204.0, 403.0),
                    pt(341.0, 322.0),
                    pt(319.0, 350.0),
                    pt(204.0, 418.0),
                    pt(89.0, 350.0),
                ]);
                let av_poly = Poly::from_points(vec![
                    pt(35.0, 277.0),
                    pt(148.0, 78.0),
                    pt(264.0, 282.0),
                    pt(323.0, 160.0),
                    pt(380.0, 160.0),
                    pt(266.0, 355.0),
                    pt(148.0, 161.0),
                    pt(82.0, 277.0),
                ]);
                let crossbar = Poly::from_points(vec![
                    pt(112.0, 248.0),
                    pt(133.0, 210.0),
                    pt(164.0, 210.0),
                    pt(189.0, 248.0),
                ]);
                vec![
                    (lower_facet, COL_DEEP_RUSSET),
                    (chevron, COL_IVORY),
                    (av_poly, COL_CHARCOAL),
                    (crossbar, COL_CHARCOAL),
                ]
            }
        };
        Self { outer, layers }
    }

    fn sample(&self, dx: f32, dy: f32) -> Option<Rgb> {
        if !self.outer.contains(dx, dy) {
            return None;
        }
        for (poly, color) in self.layers.iter().rev() {
            if poly.contains(dx, dy) {
                return Some(*color);
            }
        }
        Some(COL_BURNT_RUST)
    }
}

pub fn rasterize_variant_bgra(variant: LogoVariant, size: u32) -> Vec<u8> {
    let sz = size.clamp(1, MAX_ICON_SIZE);
    let ss: u32 = if sz <= 48 {
        4
    } else if sz <= 96 {
        3
    } else {
        2
    };
    let total_samples = ss * ss;
    let half = total_samples / 2;

    let size_f = sz as f32;
    let margin = size_f * 0.02;
    let scale = ((size_f - margin * 2.0) / DESIGN_H).max(0.001);
    let offset_x = (size_f - DESIGN_W * scale) * 0.5;
    let offset_y = (size_f - DESIGN_H * scale) * 0.5;

    let scene = VariantScene::build(variant);
    let mut out = vec![0u8; (sz as usize) * (sz as usize) * 4];
    let inv_ss = 1.0 / (ss as f32);
    let inv_scale = 1.0 / scale;

    for py in 0..sz {
        for px in 0..sz {
            let mut r_sum = 0u32;
            let mut g_sum = 0u32;
            let mut b_sum = 0u32;
            let mut a_count = 0u32;

            for sy in 0..ss {
                let y = (py as f32) + ((sy as f32) + 0.5) * inv_ss;
                let dy = (y - offset_y) * inv_scale;
                for sx in 0..ss {
                    let x = (px as f32) + ((sx as f32) + 0.5) * inv_ss;
                    let dx = (x - offset_x) * inv_scale;
                    if let Some(c) = scene.sample(dx, dy) {
                        r_sum += u32::from(c.r);
                        g_sum += u32::from(c.g);
                        b_sum += u32::from(c.b);
                        a_count += 1;
                    }
                }
            }

            if a_count > 0 {
                // Transparent samples contribute 0 to r/g/b sums, yielding premultiplied BGRA directly.
                let r_pre = ((r_sum + half) / total_samples) as u8;
                let g_pre = ((g_sum + half) / total_samples) as u8;
                let b_pre = ((b_sum + half) / total_samples) as u8;
                let alpha = ((a_count * 255 + half) / total_samples) as u8;
                let idx = ((py as usize) * (sz as usize) + (px as usize)) * 4;
                out[idx] = b_pre;
                out[idx + 1] = g_pre;
                out[idx + 2] = r_pre;
                out[idx + 3] = alpha;
            }
        }
    }
    out
}

#[cfg(test)]
pub struct MemoryLogoStore {
    inner: std::sync::Arc<std::sync::Mutex<MemoryLogoState>>,
}

#[cfg(test)]
struct MemoryLogoState {
    raw: Option<RawPreference>,
    fail_load: bool,
    fail_save: bool,
    save_calls: usize,
    last_saved: Option<u32>,
}

#[cfg(test)]
impl MemoryLogoStore {
    pub fn new(initial: Option<RawPreference>) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(MemoryLogoState {
                raw: initial,
                fail_load: false,
                fail_save: false,
                save_calls: 0,
                last_saved: None,
            })),
        }
    }

    pub fn clone_handle(&self) -> Self {
        Self {
            inner: std::sync::Arc::clone(&self.inner),
        }
    }

    pub fn save_calls(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.save_calls
    }

    pub fn last_saved(&self) -> Option<u32> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_saved
    }

    pub fn set_fail_load(&self, fail: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.fail_load = fail;
    }

    pub fn set_fail_save(&self, fail: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.fail_save = fail;
    }
}

#[cfg(test)]
impl LogoPreferenceStore for MemoryLogoStore {
    fn load_raw(&self) -> std::result::Result<Option<RawPreference>, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.fail_load {
            return Err("sentetik okuma hatası".to_string());
        }
        Ok(guard.raw.clone())
    }

    fn save_dword(&mut self, value: u32) -> std::result::Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.save_calls = guard.save_calls.saturating_add(1);
        if guard.fail_save {
            return Err("sentetik yazma hatası".to_string());
        }
        guard.raw = Some(RawPreference::Dword(value));
        guard.last_saved = Some(value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel_at(buf: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y as usize) * (size as usize) + (x as usize)) * 4;
        [buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]]
    }

    fn design_to_pixel(size: u32, dx: f32, dy: f32) -> (u32, u32) {
        let size_f = size as f32;
        let margin = size_f * 0.02;
        let scale = (size_f - margin * 2.0) / DESIGN_H;
        let offset_x = (size_f - DESIGN_W * scale) * 0.5;
        let offset_y = (size_f - DESIGN_H * scale) * 0.5;
        let px = (offset_x + dx * scale).clamp(0.0, size_f - 1.0) as u32;
        let py = (offset_y + dy * scale).clamp(0.0, size_f - 1.0) as u32;
        (px, py)
    }

    fn matches_rgb(bgra: [u8; 4], rgb: Rgb) -> bool {
        bgra[3] == 255 && bgra[2] == rgb.r && bgra[1] == rgb.g && bgra[0] == rgb.b
    }

    #[test]
    fn variant_decode_defaults_and_rejects_bad_values() {
        assert_eq!(LogoVariant::default(), LogoVariant::ForgeShield01B);
        assert_eq!(
            LogoVariant::from_dword(LOGO_DWORD_01B),
            Some(LogoVariant::ForgeShield01B)
        );
        assert_eq!(
            LogoVariant::from_dword(LOGO_DWORD_01A),
            Some(LogoVariant::RustArmor01A)
        );
        assert_eq!(LogoVariant::from_dword(2), None);
        assert_eq!(LogoVariant::from_dword(u32::MAX), None);

        assert_eq!(decode_logo_preference(None), LogoVariant::ForgeShield01B);
        assert_eq!(
            decode_logo_preference(Some(RawPreference::Dword(0))),
            LogoVariant::ForgeShield01B
        );
        assert_eq!(
            decode_logo_preference(Some(RawPreference::Dword(1))),
            LogoVariant::RustArmor01A
        );
        assert_eq!(
            decode_logo_preference(Some(RawPreference::Dword(99))),
            LogoVariant::ForgeShield01B
        );
        assert_eq!(
            decode_logo_preference(Some(RawPreference::Other {
                reg_type: 1,
                len: 8,
            })),
            LogoVariant::ForgeShield01B
        );
    }

    #[test]
    fn memory_store_persists_only_on_explicit_save_and_handles_errors() -> Result<()> {
        let mut store = MemoryLogoStore::new(None);
        assert_eq!(load_logo_variant(&store), LogoVariant::ForgeShield01B);
        assert_eq!(store.save_calls(), 0);

        save_logo_variant(&mut store, LogoVariant::RustArmor01A).map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(store.save_calls(), 1);
        assert_eq!(store.last_saved(), Some(LOGO_DWORD_01A));
        assert_eq!(load_logo_variant(&store), LogoVariant::RustArmor01A);

        save_logo_variant(&mut store, LogoVariant::ForgeShield01B)
            .map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(store.save_calls(), 2);
        assert_eq!(store.last_saved(), Some(LOGO_DWORD_01B));
        assert_eq!(load_logo_variant(&store), LogoVariant::ForgeShield01B);

        store.set_fail_load(true);
        assert_eq!(load_logo_variant(&store), LogoVariant::ForgeShield01B);
        store.set_fail_load(false);

        store.set_fail_save(true);
        assert!(save_logo_variant(&mut store, LogoVariant::RustArmor01A).is_err());
        assert_eq!(store.last_saved(), Some(LOGO_DWORD_01B));
        assert_eq!(load_logo_variant(&store), LogoVariant::ForgeShield01B);

        let bad_type = MemoryLogoStore::new(Some(RawPreference::Other {
            reg_type: 1,
            len: 12,
        }));
        assert_eq!(load_logo_variant(&bad_type), LogoVariant::ForgeShield01B);
        assert_eq!(bad_type.save_calls(), 0);
        Ok(())
    }

    #[test]
    fn raster_has_transparent_corners_antialiasing_and_premultiplied_bgra() {
        for variant in [LogoVariant::ForgeShield01B, LogoVariant::RustArmor01A] {
            for size in [16u32, 32, 48] {
                let buf = rasterize_variant_bgra(variant, size);
                assert_eq!(buf.len(), (size as usize) * (size as usize) * 4);
                for (cx, cy) in [(0, 0), (size - 1, 0), (0, size - 1), (size - 1, size - 1)] {
                    assert_eq!(
                        pixel_at(&buf, size, cx, cy),
                        [0, 0, 0, 0],
                        "corner ({cx},{cy}) must be transparent for {variant:?} {size}px"
                    );
                }

                let mut saw_opaque = false;
                let mut saw_partial = false;
                for y in 0..size {
                    for x in 0..size {
                        let [b, g, r, a] = pixel_at(&buf, size, x, y);
                        assert!(b <= a && g <= a && r <= a);
                        if a == 255 {
                            saw_opaque = true;
                        } else if a > 0 {
                            saw_partial = true;
                        }
                        let mx = size - 1 - x;
                        let ma = pixel_at(&buf, size, mx, y)[3];
                        assert!(
                            a.abs_diff(ma) <= 16,
                            "alpha silhouette symmetry failed at ({x},{y}) for {variant:?}"
                        );
                    }
                }
                assert!(saw_opaque, "missing opaque pixels for {variant:?} {size}px");
                assert!(
                    saw_partial,
                    "missing antialiased edge pixels for {variant:?} {size}px"
                );
            }
        }
    }

    #[test]
    fn variants_are_distinct_and_preserve_design_features() {
        let size = 128u32;
        let b = rasterize_variant_bgra(LogoVariant::ForgeShield01B, size);
        let a = rasterize_variant_bgra(LogoVariant::RustArmor01A, size);
        let diff_pixels = b
            .as_chunks::<4>()
            .0
            .iter()
            .zip(a.as_chunks::<4>().0.iter())
            .filter(|(p1, p2)| p1 != p2)
            .count();
        assert!(
            diff_pixels > 2_000,
            "expected substantial visual difference, got {diff_pixels}"
        );

        let check = |buf: &[u8], dx: f32, dy: f32, expected: Rgb, label: &str| {
            let (px, py) = design_to_pixel(size, dx, dy);
            let got = pixel_at(buf, size, px, py);
            assert!(
                matches_rgb(got, expected),
                "{label}: expected {expected:?} at ({dx},{dy})->({px},{py}), got {got:?}"
            );
        };

        // 01B Forge Shield landmarks and seamless A-V join.
        check(&b, 330.0, 140.0, COL_CHARCOAL, "01B charcoal inset");
        check(&b, 115.0, 225.0, COL_IVORY, "01B ivory A leg");
        check(&b, 180.0, 160.0, COL_IVORY, "01B ivory A upper join");
        check(&b, 180.0, 175.0, COL_COPPER_ORANGE, "01B copper V join");
        let (jx, jy) = design_to_pixel(size, 180.0, 166.0);
        let join_px = pixel_at(&b, size, jx, jy);
        assert_eq!(join_px[3], 255);
        assert!(
            join_px[2] > 200,
            "01B A-V seam must not expose charcoal crack: {join_px:?}"
        );
        check(&b, 204.0, 374.0, COL_COPPER_ORANGE, "01B orange diamond");

        // 01A Rust Armor landmarks: solid outer rust, charcoal AV, ivory chevron, deep russet tip.
        check(&a, 330.0, 140.0, COL_BURNT_RUST, "01A solid burnt rust");
        check(&a, 148.0, 120.0, COL_CHARCOAL, "01A charcoal AV");
        check(&a, 204.0, 410.0, COL_IVORY, "01A ivory chevron");
        check(&a, 204.0, 440.0, COL_DEEP_RUSSET, "01A deep russet facet");
    }
}
