use std::collections::VecDeque;

use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};

use super::brand::LogoVariant;

pub const MAX_FINDINGS_KEPT: usize = 2_000;
pub const MAX_RECOVERY_PAIRS_EXPANDED: usize = 128;
pub const MAX_LOG_ENTRIES: usize = 200;
pub const MAX_LOG_TOTAL_CHARS: usize = 65_536;
pub const MAX_LINE_BYTES: usize = 65_536;
pub const MAX_PATH_DISPLAY: usize = 260;
pub const MAX_TITLE_DISPLAY: usize = 120;
pub const MAX_SUBTITLE_DISPLAY: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardMode {
    OnceWatch,
    RecoveryPlanWatch,
}

impl GuardMode {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::OnceWatch => "Salt Okunur Tarama",
            Self::RecoveryPlanWatch => "Kurtarma Planı",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Info,
    Error,
}

impl Severity {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::High => "YÜKSEK",
            Self::Medium => "ORTA",
            Self::Info => "BİLGİ",
            Self::Error => "HATA",
        }
    }

    pub fn matches(self, filter: FindingFilter) -> bool {
        match filter {
            FindingFilter::All => true,
            FindingFilter::High => self == Self::High,
            FindingFilter::Medium => self == Self::Medium,
            FindingFilter::Info => self == Self::Info,
            FindingFilter::Error => self == Self::Error,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingFilter {
    All,
    High,
    Medium,
    Info,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppStatus {
    Idle,
    Scanning,
    RecoveryPlan,
    Stopping,
    Completed,
    Cancelled,
    Error,
}

impl AppStatus {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Idle => "Hazır",
            Self::Scanning => "Taranıyor...",
            Self::RecoveryPlan => "Plan alınıyor...",
            Self::Stopping => "Durduruluyor...",
            Self::Completed => "Tamamlandı",
            Self::Cancelled => "Durduruldu",
            Self::Error => "Hata",
        }
    }

    pub fn is_busy(self) -> bool {
        matches!(self, Self::Scanning | Self::RecoveryPlan | Self::Stopping)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub event_name: String,
    pub time_label: String,
    pub title: String,
    pub subtitle: String,
    pub target_path: String,
    pub actionable_detail: String,
    pub is_baseline: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DashboardCounts {
    pub total_events: usize,
    pub review_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub info_count: usize,
    pub error_count: usize,
    pub dry_run_violations: usize,
    pub truncated_findings: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LogBuffer {
    entries: VecDeque<String>,
    total_chars: usize,
}

impl LogBuffer {
    pub fn push(&mut self, time_ms: u64, message: &str) {
        let ts = format_utc_hms(time_ms);
        let safe = sanitize_display_text(message, 400);
        let line = format!("[{ts}] {safe}");
        let line_len = line.chars().count();
        self.entries.push_front(line);
        self.total_chars = self.total_chars.saturating_add(line_len);

        while self.entries.len() > MAX_LOG_ENTRIES
            || (self.total_chars > MAX_LOG_TOTAL_CHARS && self.entries.len() > 1)
        {
            if let Some(removed) = self.entries.pop_back() {
                self.total_chars = self.total_chars.saturating_sub(removed.chars().count());
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn render_crlf(&self) -> String {
        if self.entries.is_empty() {
            return "İşlem günlüğü boş.\r\n".to_string();
        }
        let mut out = String::with_capacity(self.total_chars + self.entries.len() * 2);
        for (i, line) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
        }
        out
    }
}

#[derive(Debug)]
pub struct DashboardState {
    pub findings: Vec<Finding>,
    pub counts: DashboardCounts,
    pub filter: FindingFilter,
    pub selected_filtered_idx: Option<usize>,
    pub status: AppStatus,
    pub last_scan_time_ms: Option<u64>,
    pub last_error: Option<String>,
    pub active_mode: Option<GuardMode>,
    pub sibling_sha256: Option<String>,
    pub sibling_trust_label: String,
    pub background_enabled: bool,
    pub is_hidden: bool,
    pub exit_requested: bool,
    pub logo_variant: LogoVariant,
    pub log: LogBuffer,
}

impl Default for DashboardState {
    fn default() -> Self {
        Self {
            findings: Vec::new(),
            counts: DashboardCounts::default(),
            filter: FindingFilter::All,
            selected_filtered_idx: None,
            status: AppStatus::Idle,
            last_scan_time_ms: None,
            last_error: None,
            active_mode: None,
            sibling_sha256: None,
            sibling_trust_label: "Doğrulanmadı".to_string(),
            background_enabled: false,
            is_hidden: false,
            exit_requested: false,
            logo_variant: LogoVariant::default(),
            log: LogBuffer::default(),
        }
    }
}

impl DashboardState {
    pub fn begin_run(&mut self, mode: GuardMode, time_ms: u64, dir_display: &str) {
        self.findings.clear();
        self.counts = DashboardCounts::default();
        self.selected_filtered_idx = None;
        self.last_error = None;
        self.active_mode = Some(mode);
        self.status = match mode {
            GuardMode::OnceWatch => AppStatus::Scanning,
            GuardMode::RecoveryPlanWatch => AppStatus::RecoveryPlan,
        };
        let safe_dir = sanitize_display_text(dir_display, MAX_PATH_DISPLAY);
        self.log.push(
            time_ms,
            &format!("{} başlatıldı: {safe_dir}", mode.label_tr()),
        );
    }

    pub fn push_event_record(&mut self, parsed: ParsedEvent) {
        self.counts.total_events = self.counts.total_events.saturating_add(1);
        if !parsed.dry_run_ok {
            self.counts.dry_run_violations = self.counts.dry_run_violations.saturating_add(1);
        }
        for finding in parsed.findings {
            if self.findings.len() >= MAX_FINDINGS_KEPT {
                self.counts.truncated_findings = true;
                break;
            }
            match finding.severity {
                Severity::High => {
                    self.counts.high_count = self.counts.high_count.saturating_add(1);
                    self.counts.review_count = self.counts.review_count.saturating_add(1);
                }
                Severity::Medium => {
                    self.counts.medium_count = self.counts.medium_count.saturating_add(1);
                    self.counts.review_count = self.counts.review_count.saturating_add(1);
                }
                Severity::Error => {
                    self.counts.error_count = self.counts.error_count.saturating_add(1);
                    self.counts.review_count = self.counts.review_count.saturating_add(1);
                }
                Severity::Info => {
                    self.counts.info_count = self.counts.info_count.saturating_add(1);
                }
            }
            self.findings.push(finding);
        }
        self.clamp_selection();
    }

    pub fn finish_run(
        &mut self,
        time_ms: u64,
        cancelled: bool,
        error: Option<String>,
        truncated_stream: bool,
    ) {
        self.last_scan_time_ms = Some(time_ms);
        if truncated_stream {
            self.counts.truncated_findings = true;
        }
        if cancelled {
            self.status = AppStatus::Cancelled;
            self.last_error = None;
            self.log
                .push(time_ms, "İşlem kullanıcı tarafından durduruldu.");
        } else if let Some(err) = error {
            let safe_err = sanitize_display_text(&err, 360);
            self.status = AppStatus::Error;
            self.last_error = Some(safe_err.clone());
            self.log.push(time_ms, &format!("Hata: {safe_err}"));
        } else if self.counts.dry_run_violations > 0 {
            let msg = format!(
                "Güvenlik uyarısı: {} olayda dry_run=true doğrulanamadı.",
                self.counts.dry_run_violations
            );
            self.status = AppStatus::Error;
            self.last_error = Some(msg.clone());
            self.log.push(time_ms, &msg);
        } else {
            self.status = AppStatus::Completed;
            self.last_error = None;
            self.log.push(
                time_ms,
                &format!(
                    "Tamamlandı: {} olay, {} inceleme/bulgu, {} yüksek önem.",
                    self.counts.total_events, self.counts.review_count, self.counts.high_count
                ),
            );
        }
        self.clamp_selection();
    }

    pub fn set_filter(&mut self, filter: FindingFilter) {
        self.filter = filter;
        self.selected_filtered_idx = if self.filtered_indices().is_empty() {
            None
        } else {
            Some(0)
        };
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        self.findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.severity.matches(self.filter))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        let filtered = self.filtered_indices();
        let pos = self.selected_filtered_idx?;
        let raw_idx = *filtered.get(pos)?;
        self.findings.get(raw_idx)
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_indices().len();
        self.selected_filtered_idx = if len == 0 {
            None
        } else {
            match self.selected_filtered_idx {
                Some(idx) if idx < len => Some(idx),
                _ => Some(0),
            }
        };
    }

    pub fn default_guidance_text(&self) -> String {
        if let Some(ref err) = self.last_error {
            let safe_err = sanitize_multiline_text(err, 800);
            return format!(
                "Son işlem tamamlanamadı\r\n\r\nAyrıntı:\r\n{safe_err}\r\n\r\nGüvenli öneriler:\r\n\
                 - Yerel sabit diskte bulunan, bağlantı (reparse) olmayan bir klasör seçin.\r\n\
                 - core-guard.exe dosyasının antivirust.exe ile aynı klasörde olduğunu doğrulayın.\r\n\
                 - Uygulama yönetici yetkisiyle çalışmaz; standart kullanıcı oturumu kullanın.\r\n\
                 - Hiçbir dosya değiştirilmedi ve ağ bağlantısı kurulmadı."
            );
        }
        if self.findings.is_empty() {
            return "Çevrimdışı Gözlem Rehberi\r\n\r\n\
                    Bu panel yalnızca salt okunur gözlem yapar:\r\n\
                    - dry_run=true her zaman etkindir.\r\n\
                    - Otomatik dosya silme, karantina, dondurma veya ağ/VT yüklemesi yoktur.\r\n\
                    - Bir bulgu görüntülemek için soldaki listeden seçim yapın.\r\n\
                    - Yerel bir klasör seçip 'Tara' veya 'Kurtarma Planı' düğmesine basın.\r\n\r\n\
                    Klavye kısayolları:\r\n\
                    - Tab / Shift+Tab: Kontroller arası geçiş\r\n\
                    - F5: Salt okunur tarama\r\n\
                    - Ctrl+O: Klasör seç\r\n\
                    - Ctrl+R: Kurtarma planı\r\n\
                    - Esc: Aktif taramayı durdur\r\n\
                    - Ctrl+H: Sistem tepsisine gizle\r\n\r\n\
                    Not: Bu sürüm koruma garantisi vermez."
                .to_string();
        }
        "Listeden bir bulgu seçerek ayrıntıları, SHA-256 özetini ve güvenli sonraki adım \
         önerilerini görüntüleyebilirsiniz."
            .to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEvent {
    pub dry_run_ok: bool,
    pub findings: Vec<Finding>,
}

pub fn format_utc_hms(time_ms: u64) -> String {
    let total_secs = time_ms / 1_000;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    format!("{hour:02}:{min:02}:{sec:02} UTC")
}

pub fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub fn sanitize_display_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in input.chars() {
        let piece = if matches!(ch, '\r' | '\n' | '\t') {
            None
        } else if ch.is_control() || is_bidi_or_zero_width(ch) {
            Some(format!("\\u{{{:04X}}}", ch as u32))
        } else {
            None
        };
        let add_len = piece.as_ref().map_or(1, |s| s.chars().count());
        if count.saturating_add(add_len) > max_chars {
            truncated = true;
            break;
        }
        if let Some(esc) = piece {
            out.push_str(&esc);
        } else if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else {
            out.push(ch);
        }
        count = count.saturating_add(add_len);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

pub fn sanitize_multiline_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in input.chars() {
        if ch == '\r' {
            continue;
        }
        let piece = if matches!(ch, '\n' | '\t') {
            None
        } else if ch.is_control() || is_bidi_or_zero_width(ch) {
            Some(format!("\\u{{{:04X}}}", ch as u32))
        } else {
            None
        };
        let add_len = if ch == '\n' {
            1
        } else {
            piece.as_ref().map_or(1, |s| s.chars().count())
        };
        if count.saturating_add(add_len) > max_chars {
            truncated = true;
            break;
        }
        if ch == '\n' {
            out.push_str("\r\n");
        } else if ch == '\t' {
            out.push(' ');
        } else if let Some(esc) = piece {
            out.push_str(&esc);
        } else {
            out.push(ch);
        }
        count = count.saturating_add(add_len);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

pub fn leaf_display_name(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    let leaf = normalized
        .rsplit('\\')
        .find(|s| !s.is_empty())
        .unwrap_or(path);
    sanitize_display_text(leaf, 96)
}

pub fn parse_guard_event_line(line: &[u8]) -> Result<ParsedEvent> {
    ensure!(
        line.len() <= MAX_LINE_BYTES,
        "core-guard JSON satırı boyut sınırını aştı"
    );
    let text = std::str::from_utf8(line).context("geçersiz UTF-8 olay satırı")?;
    let val: Value = serde_json::from_str(text).context("geçersiz JSON olay satırı")?;
    let obj = val.as_object().context("olay kökü JSON nesnesi değil")?;

    let time_ms = obj.get("time_ms").and_then(Value::as_u64).unwrap_or(0);
    let time_label = format_utc_hms(time_ms);
    let dry_run_ok = obj.get("dry_run").and_then(Value::as_bool) == Some(true);
    let raw_event = obj
        .get("event")
        .and_then(Value::as_str)
        .context("olay adı eksik")?;
    let safe_event = sanitize_display_text(raw_event, 64);
    let empty_map = Map::new();
    let data = obj
        .get("data")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);

    if !dry_run_ok {
        return Ok(ParsedEvent {
            dry_run_ok: false,
            findings: vec![Finding {
                severity: Severity::Error,
                event_name: safe_event.clone(),
                time_label,
                title: "Güvenlik ihlali: dry_run=true doğrulanamadı".to_string(),
                subtitle: safe_event.clone(),
                target_path: String::new(),
                actionable_detail: format!(
                    "Olay: {safe_event}\r\nDurum: dry_run alanı true değil veya eksik.\r\n\
                     Güvenli adım: Tarama çıktısına güvenmeyin ve core-guard.exe ikilisini \
                     doğrulayın."
                ),
                is_baseline: false,
            }],
        });
    }

    let findings = match raw_event {
        "recovery_plan" => parse_recovery_plan_event(&time_label, data),
        "grenam_code_match" => vec![parse_grenam_match(&time_label, data)],
        "ground_renamer_alert" => vec![parse_ground_alert(&time_label, data)],
        "process_behavior_alert" => vec![parse_behavior_alert(&time_label, data)],
        "process_observed" => vec![parse_process_observed(&time_label, data)],
        "process_unverified" => vec![parse_process_unverified(&time_label, data)],
        "process_inaccessible" => vec![parse_process_inaccessible(&time_label, data)],
        "network_external_tcp" => vec![parse_network_tcp(&time_label, data)],
        "network_udp_bind" => vec![parse_network_udp(&time_label, data)],
        "network_table_error" => vec![make_simple_finding(SimpleFindingArgs {
            severity: Severity::Error,
            event_name: safe_event,
            time_label,
            title: "Ağ bağlantı tablosu okunamadı",
            subtitle: opt_str(data, "error").unwrap_or("bilinmeyen hata"),
            target_path: "",
            guidance: "Ağ tablosu okuma hatası oluştu; gözlem eksik olabilir.",
            is_baseline: false,
        })],
        "persistence_reg_added" | "persistence_reg_modified" => {
            vec![parse_reg_event(&time_label, raw_event, data, false)]
        }
        "persistence_reg_removed" | "persistence_reg_entry" => {
            vec![parse_reg_event(&time_label, raw_event, data, true)]
        }
        "persistence_startup_added" | "persistence_startup_modified" => {
            vec![parse_startup_event(&time_label, raw_event, data, false)]
        }
        "persistence_startup_entry" | "persistence_startup_removed" => {
            vec![parse_startup_event(&time_label, raw_event, data, true)]
        }
        "persistence_reg_baseline" | "persistence_startup_baseline" => {
            let count = data.get("entry_count").and_then(Value::as_u64).unwrap_or(0);
            let kind = if raw_event == "persistence_reg_baseline" {
                "Kayıt defteri Run/RunOnce başlangıç taraması"
            } else {
                "Başlangıç klasörü başlangıç taraması"
            };
            let sub = format!("{count} mevcut girdi kaydedildi");
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Info,
                event_name: safe_event,
                time_label,
                title: kind,
                subtitle: &sub,
                target_path: "",
                guidance: "Mevcut temel girdilerin salt okunur envanteridir.",
                is_baseline: true,
            })]
        }
        "binary_check" => vec![parse_binary_check(&time_label, data)],
        "binary_unverified" => vec![parse_binary_unverified(&time_label, data)],
        "ground_scan_skipped" | "startup_dir_skipped" => {
            let dir = opt_str(data, "directory").unwrap_or("");
            let reason = opt_str(data, "reason").unwrap_or("bilinmeyen neden");
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Medium,
                event_name: safe_event,
                time_label,
                title: "Dizin taraması güvenlik nedeniyle atlandı",
                subtitle: reason,
                target_path: dir,
                guidance: "Reparse/offline/erişim kısıtı nedeniyle dizin atlandı.",
                is_baseline: false,
            })]
        }
        "ground_inspection_budget_exceeded" | "ground_alert_capacity_reached" => {
            let limit = data.get("limit").and_then(Value::as_u64).unwrap_or(0);
            let extra = data
                .get("deferred_pairs")
                .or_else(|| data.get("skipped_pairs"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sub = format!("Sınır: {limit}, bekleyen/atlanan: {extra}");
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Medium,
                event_name: safe_event,
                time_label,
                title: "Dosya çifti inceleme sınırı doldu",
                subtitle: &sub,
                target_path: "",
                guidance: "İlgili alt klasörü ayrıca seçip tekrar tarayın.",
                is_baseline: false,
            })]
        }
        "sysmon_actor_event" => vec![parse_sysmon_actor(&time_label, data)],
        "sysmon_unavailable" => vec![make_simple_finding(SimpleFindingArgs {
            severity: Severity::Info,
            event_name: safe_event,
            time_label,
            title: "Sysmon kanalı kullanılamıyor",
            subtitle: opt_str(data, "error").unwrap_or("Sysmon erişilebilir değil"),
            target_path: "",
            guidance: "Sysmon olmadan dosya yazan süreç kimliği belirlenemeyebilir.",
            is_baseline: true,
        })],
        "sysmon_error" | "sysmon_parse_gap" | "sysmon_render_gap" => {
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Medium,
                event_name: safe_event,
                time_label,
                title: "Sysmon olay işleme eksikliği",
                subtitle: opt_str(data, "error").unwrap_or("olay okunamadı"),
                target_path: "",
                guidance: "Bazı Sysmon olayları çözümlenemedi; anlık gözlem sürer.",
                is_baseline: false,
            })]
        }
        "containment_outcome"
        | "malicious_containment_outcome"
        | "firewall_lan_only_outcome"
        | "upload_freeze_outcome" => {
            vec![parse_containment_outcome(&time_label, &safe_event, data)]
        }
        "persistence_reg_error" | "startup_dir_error" => {
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Error,
                event_name: safe_event,
                time_label,
                title: "Kalıcılık kaynağı okunamadı",
                subtitle: opt_str(data, "error").unwrap_or("erişim hatası"),
                target_path: opt_str(data, "directory").unwrap_or(""),
                guidance: "Okuma hatası silinme anlamına gelmez; izinleri kontrol edin.",
                is_baseline: false,
            })]
        }
        _ => {
            let safe_sub = sanitize_display_text(
                opt_str(data, "path")
                    .or_else(|| opt_str(data, "status"))
                    .or_else(|| opt_str(data, "reason"))
                    .unwrap_or("bilgi olayı"),
                MAX_SUBTITLE_DISPLAY,
            );
            let title = format!("Olay: {safe_event}");
            vec![make_simple_finding(SimpleFindingArgs {
                severity: Severity::Info,
                event_name: safe_event,
                time_label,
                title: &title,
                subtitle: &safe_sub,
                target_path: opt_str(data, "path").unwrap_or(""),
                guidance: "Çekirdek gözlemciden salt okunur (dry_run=true) olarak alındı.",
                is_baseline: true,
            })]
        }
    };

    Ok(ParsedEvent {
        dry_run_ok: true,
        findings,
    })
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn map_severity(raw: Option<&str>) -> Severity {
    match raw {
        Some("red" | "high" | "critical") => Severity::High,
        Some("medium" | "review" | "warn" | "warning") => Severity::Medium,
        Some("error") => Severity::Error,
        _ => Severity::Info,
    }
}

struct SimpleFindingArgs<'a> {
    severity: Severity,
    event_name: String,
    time_label: String,
    title: &'a str,
    subtitle: &'a str,
    target_path: &'a str,
    guidance: &'a str,
    is_baseline: bool,
}

fn make_simple_finding(args: SimpleFindingArgs<'_>) -> Finding {
    let safe_title = sanitize_display_text(args.title, MAX_TITLE_DISPLAY);
    let safe_subtitle = sanitize_display_text(args.subtitle, MAX_SUBTITLE_DISPLAY);
    let safe_path = sanitize_display_text(args.target_path, MAX_PATH_DISPLAY);
    let mut detail = format!(
        "Başlık: {safe_title}\r\nOlay: {}\r\nÖnem: {}\r\nZaman: {}\r\n\
         Kip: Çevrimdışı (dry_run=true)\r\n",
        args.event_name,
        args.severity.label_tr(),
        args.time_label
    );
    if !safe_path.is_empty() {
        detail.push_str(&format!("Yol: {safe_path}\r\n"));
    }
    if !safe_subtitle.is_empty() {
        detail.push_str(&format!("Özet: {safe_subtitle}\r\n"));
    }
    detail.push_str(&format!(
        "\r\nGüvenli öneri:\r\n{}\r\n\r\nOtomatik dosya değişikliği veya yükleme yapılmaz.",
        sanitize_multiline_text(args.guidance, 1_200)
    ));
    Finding {
        severity: args.severity,
        event_name: args.event_name,
        time_label: args.time_label,
        title: safe_title,
        subtitle: safe_subtitle,
        target_path: safe_path,
        actionable_detail: detail,
        is_baseline: args.is_baseline,
    }
}

fn parse_grenam_match(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let sha = sanitize_display_text(opt_str(data, "sha256").unwrap_or("yok"), 80);
    let text_sha = sanitize_display_text(opt_str(data, "text_sha256").unwrap_or("yok"), 80);
    let sig = sanitize_display_text(opt_str(data, "signature").unwrap_or("bilinmiyor"), 100);
    let safe_path = sanitize_display_text(path, MAX_PATH_DISPLAY);
    let leaf = leaf_display_name(path);
    let detail = format!(
        "Bilinen Grenam Kod Göstergesi Eşleşmesi\r\n\
         Önem: YÜKSEK\r\nZaman: {time_label}\r\nKip: Çevrimdışı (dry_run=true)\r\n\
         Dosya: {safe_path}\r\nSHA-256: {sha}\r\nKod Bölümü (.text) SHA-256: {text_sha}\r\n\
         İmza: {sig}\r\n\r\nNe anlama gelir?\r\n\
         Dosyanın PE kod bölümü gözlemlenen zararlı göstergeyle eşleşti.\r\n\r\n\
         Güvenli sonraki adım:\r\n\
         - Dosyayı çalıştırmayın.\r\n\
         - 'Kurtarma Planı' ile salt okunur sınıflandırmayı inceleyin.\r\n\
         - Bu masaüstü paneli otomatik silme/karantina yapmaz."
    );
    Finding {
        severity: Severity::High,
        event_name: "grenam_code_match".to_string(),
        time_label: time_label.to_string(),
        title: "Grenam kod göstergesi eşleşti".to_string(),
        subtitle: leaf,
        target_path: safe_path,
        actionable_detail: detail,
        is_baseline: false,
    }
}

fn parse_ground_alert(time_label: &str, data: &Map<String, Value>) -> Finding {
    let vis = opt_str(data, "visible").unwrap_or("");
    let hid = opt_str(data, "hidden").unwrap_or("");
    let complete = data
        .get("evidence_complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let same_hash = data.get("digests_match").and_then(Value::as_bool);
    let vis_ev = data.get("visible_evidence").and_then(Value::as_object);
    let hid_ev = data.get("hidden_evidence").and_then(Value::as_object);
    let known_any = vis_ev
        .and_then(|e| e.get("known_code"))
        .and_then(Value::as_bool)
        == Some(true)
        || hid_ev
            .and_then(|e| e.get("known_code"))
            .and_then(Value::as_bool)
            == Some(true);

    let safe_vis = sanitize_display_text(vis, MAX_PATH_DISPLAY);
    let safe_hid = sanitize_display_text(hid, MAX_PATH_DISPLAY);
    let vis_hash = sanitize_display_text(
        vis_ev.and_then(|e| opt_str(e, "sha256")).unwrap_or("yok"),
        80,
    );
    let hid_hash = sanitize_display_text(
        hid_ev.and_then(|e| opt_str(e, "sha256")).unwrap_or("yok"),
        80,
    );
    let vis_sig = sanitize_display_text(
        vis_ev
            .and_then(|e| opt_str(e, "signature_status"))
            .unwrap_or("bilinmiyor"),
        40,
    );
    let hid_sig = sanitize_display_text(
        hid_ev
            .and_then(|e| opt_str(e, "signature_status"))
            .unwrap_or("bilinmiyor"),
        40,
    );
    let hash_note = match same_hash {
        Some(true) => "Eşit (aynı içerik)",
        Some(false) => "Farklı",
        None => "Tamamlanamadı",
    };
    let evidence_note = if complete { "Tam" } else { "Eksik" };
    let code_note = if known_any {
        "Evet (bilinen kod eşleşmesi var!)"
    } else {
        "Hayır (yalnızca ad kalıbı / manuel inceleme gerekli)"
    };
    let detail = format!(
        "Görünür / Gizli g-önekli Dosya Çifti Uyarısı\r\n\
         Önem: YÜKSEK\r\nZaman: {time_label}\r\nKip: Çevrimdışı (dry_run=true)\r\n\
         Görünür: {safe_vis}\r\n  SHA-256: {vis_hash}\r\n  İmza: {vis_sig}\r\n\
         Gizli: {safe_hid}\r\n  SHA-256: {hid_hash}\r\n  İmza: {hid_sig}\r\n\
         Kanıt bütünlüğü: {evidence_note}\r\nÖzet eşitliği: {hash_note}\r\n\
         Bilinen zararlı kod: {code_note}\r\n\r\nGüvenli sonraki adım:\r\n\
         - Ad benzerliği tek başına zararlı yazılım kanıtı değildir.\r\n\
         - 'Kurtarma Planı' ile çiftin sınıflandırmasını kontrol edin.\r\n\
         - Hiçbir dosya otomatik olarak taşınmadı veya silinmedi."
    );
    Finding {
        severity: Severity::High,
        event_name: "ground_renamer_alert".to_string(),
        time_label: time_label.to_string(),
        title: "Ground/Renamer dosya çifti tespit edildi".to_string(),
        subtitle: format!("{} / {}", leaf_display_name(vis), leaf_display_name(hid)),
        target_path: safe_vis,
        actionable_detail: detail,
        is_baseline: false,
    }
}

fn parse_behavior_alert(time_label: &str, data: &Map<String, Value>) -> Finding {
    let sev = map_severity(opt_str(data, "severity"));
    let path = opt_str(data, "path").unwrap_or("");
    let parent = sanitize_display_text(
        opt_str(data, "parent_path").unwrap_or("yok"),
        MAX_PATH_DISPLAY,
    );
    let pid = data.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let alerts: Vec<String> = data
        .get("alerts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(12)
                .map(|s| sanitize_display_text(s, 48))
                .collect()
        })
        .unwrap_or_default();
    let alert_text = if alerts.is_empty() {
        "belirtilmedi".to_string()
    } else {
        alerts.join(", ")
    };
    let safe_path = sanitize_display_text(path, MAX_PATH_DISPLAY);
    let decision = sanitize_display_text(opt_str(data, "decision").unwrap_or("bilinmiyor"), 64);
    let detail = format!(
        "Süreç Davranış Uyarısı\r\nÖnem: {}\r\nZaman: {time_label}\r\n\
         PID: {pid}\r\nKarar: {decision}\r\nUyarılar: {alert_text}\r\n\
         Yol: {safe_path}\r\nEbeveyn: {parent}\r\n\r\nGüvenli sonraki adım:\r\n\
         - Şüpheli ebeveyn-çocuk ilişkisi veya imza bozulması manuel inceleme gerektirir.\r\n\
         - Süreç durdurulmadı veya değiştirilmedi (dry_run=true).",
        sev.label_tr()
    );
    Finding {
        severity: sev,
        event_name: "process_behavior_alert".to_string(),
        time_label: time_label.to_string(),
        title: "Süreç davranış uyarısı".to_string(),
        subtitle: format!("{} ({alert_text})", leaf_display_name(path)),
        target_path: safe_path,
        actionable_detail: detail,
        is_baseline: false,
    }
}

fn parse_process_observed(time_label: &str, data: &Map<String, Value>) -> Finding {
    let sev = map_severity(opt_str(data, "severity"));
    let path = opt_str(data, "path").unwrap_or("");
    let decision = sanitize_display_text(opt_str(data, "decision").unwrap_or("bilinmiyor"), 64);
    let sig = sanitize_display_text(opt_str(data, "signature").unwrap_or("bilinmiyor"), 100);
    let sha = sanitize_display_text(opt_str(data, "sha256").unwrap_or("yok"), 80);
    let pid = data.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let known = data
        .get("known_code")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let safe_path = sanitize_display_text(path, MAX_PATH_DISPLAY);
    let guidance = match sev {
        Severity::High => "Bozuk imza, taklit ad veya zararlı kod göstergesi içeriyor.",
        Severity::Medium => "İmzasız/sabitlenmemiş imzacı tek başına zararlı kanıtı değildir.",
        _ => "Gözlem kaydıdır; ek eylem gerekmez.",
    };
    let detail = format!(
        "Süreç Gözlemi\r\nÖnem: {}\r\nZaman: {time_label}\r\nPID: {pid}\r\n\
         Karar: {decision}\r\nİmza: {sig}\r\nSHA-256: {sha}\r\n\
         Bilinen zararlı kod: {}\r\nYol: {safe_path}\r\n\r\nGüvenli öneri:\r\n{guidance}",
        sev.label_tr(),
        if known { "Evet" } else { "Hayır" }
    );
    let title = if sev == Severity::High {
        "Yüksek öncelikli süreç bulgusu"
    } else if sev == Severity::Medium {
        "İnceleme gereken süreç"
    } else {
        "Gözlemlenen süreç"
    };
    Finding {
        severity: sev,
        event_name: "process_observed".to_string(),
        time_label: time_label.to_string(),
        title: title.to_string(),
        subtitle: format!("{} · PID {pid} · {decision}", leaf_display_name(path)),
        target_path: safe_path,
        actionable_detail: detail,
        is_baseline: sev == Severity::Info,
    }
}

fn parse_process_unverified(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let err = opt_str(data, "error").unwrap_or("doğrulanamadı");
    let sev = map_severity(opt_str(data, "severity"));
    let sub = format!("{} · {err}", leaf_display_name(path));
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: "process_unverified".to_string(),
        time_label: time_label.to_string(),
        title: "Süreç görüntüsü doğrulanamadı",
        subtitle: &sub,
        target_path: path,
        guidance: "Erişim reddi veya geçici hata olabilir; yayımcıyı elle doğrulayın.",
        is_baseline: false,
    })
}

fn parse_process_inaccessible(time_label: &str, data: &Map<String, Value>) -> Finding {
    let name = opt_str(data, "exe_name").unwrap_or("bilinmiyor");
    let critical = data
        .get("critical_name")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pid = data.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let sev = if critical {
        Severity::Medium
    } else {
        Severity::Info
    };
    let sub = format!("{} · PID {pid}", sanitize_display_text(name, 64));
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: "process_inaccessible".to_string(),
        time_label: time_label.to_string(),
        title: "Erişilemeyen süreç",
        subtitle: &sub,
        target_path: name,
        guidance: "Korumalı süreçlerde erişim reddi beklenir; süreç belleği okunmaz.",
        is_baseline: !critical,
    })
}

fn parse_network_tcp(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let remote = format!(
        "{}:{}",
        sanitize_display_text(opt_str(data, "remote_addr").unwrap_or("?"), 64),
        data.get("remote_port").and_then(Value::as_u64).unwrap_or(0)
    );
    let pid = data.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let sub = format!("{} -> {remote} (PID {pid})", leaf_display_name(path));
    make_simple_finding(SimpleFindingArgs {
        severity: Severity::Medium,
        event_name: "network_external_tcp".to_string(),
        time_label: time_label.to_string(),
        title: "Dış ağ TCP bağlantısı gözlendi",
        subtitle: &sub,
        target_path: path,
        guidance: "Bağlantı engellenmedi; uygulamanın ağ etkinliğini doğrulayın.",
        is_baseline: false,
    })
}

fn parse_network_udp(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let local = format!(
        "{}:{}",
        sanitize_display_text(opt_str(data, "local_addr").unwrap_or("?"), 64),
        data.get("local_port").and_then(Value::as_u64).unwrap_or(0)
    );
    let sub = format!("{} ({local})", leaf_display_name(path));
    make_simple_finding(SimpleFindingArgs {
        severity: Severity::Info,
        event_name: "network_udp_bind".to_string(),
        time_label: time_label.to_string(),
        title: "Yerel UDP bağ noktası",
        subtitle: &sub,
        target_path: path,
        guidance: "Yerel bağ noktasından uzak uç çıkarılmaz.",
        is_baseline: true,
    })
}

fn parse_reg_event(
    time_label: &str,
    raw_event: &str,
    data: &Map<String, Value>,
    is_baseline: bool,
) -> Finding {
    let hive = sanitize_display_text(opt_str(data, "hive").unwrap_or(""), 16);
    let name = sanitize_display_text(opt_str(data, "name").unwrap_or(""), 80);
    let target = opt_str(data, "target_exe").unwrap_or("");
    let title = match raw_event {
        "persistence_reg_added" => "Run/RunOnce girdisi eklendi",
        "persistence_reg_modified" => "Run/RunOnce girdisi değişti",
        "persistence_reg_removed" => "Run/RunOnce girdisi kaldırıldı",
        _ => "Run/RunOnce başlangıç girdisi",
    };
    let sev = if is_baseline {
        Severity::Info
    } else {
        Severity::Medium
    };
    let sub = format!("{hive} · {name}");
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: raw_event.to_string(),
        time_label: time_label.to_string(),
        title,
        subtitle: &sub,
        target_path: target,
        guidance: "Ham kayıt defteri değeri gizlilik için tutulmaz; imzayı kontrol edin.",
        is_baseline,
    })
}

fn parse_startup_event(
    time_label: &str,
    raw_event: &str,
    data: &Map<String, Value>,
    is_baseline: bool,
) -> Finding {
    let file = sanitize_display_text(opt_str(data, "file").unwrap_or(""), 96);
    let scope = sanitize_display_text(opt_str(data, "scope").unwrap_or(""), 32);
    let target = opt_str(data, "target_path").unwrap_or("");
    let title = match raw_event {
        "persistence_startup_added" => "Başlangıç klasörü öğesi eklendi",
        "persistence_startup_modified" => "Başlangıç klasörü öğesi değişti",
        "persistence_startup_removed" => "Başlangıç klasörü öğesi kaldırıldı",
        _ => "Başlangıç klasörü öğesi",
    };
    let sev = if is_baseline {
        Severity::Info
    } else {
        Severity::Medium
    };
    let sub = format!("{scope} · {file}");
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: raw_event.to_string(),
        time_label: time_label.to_string(),
        title,
        subtitle: &sub,
        target_path: target,
        guidance: "Kısayol argümanları kaydedilmez ve kısayollar çalıştırılmaz.",
        is_baseline,
    })
}

fn parse_binary_check(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let sig = sanitize_display_text(opt_str(data, "signature").unwrap_or("bilinmiyor"), 80);
    let known = data
        .get("known_code")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sev = if known {
        Severity::High
    } else {
        Severity::Info
    };
    let sub = format!("{} · {sig}", leaf_display_name(path));
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: "binary_check".to_string(),
        time_label: time_label.to_string(),
        title: if known {
            "İkili kontrolünde zararlı gösterge!"
        } else {
            "Uygulama ikilisi kontrol edildi"
        },
        subtitle: &sub,
        target_path: path,
        guidance: if known {
            "Çalıştırılabilir dosyada bilinen gösterge eşleşti; kaynağı doğrulayın."
        } else {
            "Başlangıç öz denetimi kaydıdır."
        },
        is_baseline: !known,
    })
}

fn parse_binary_unverified(time_label: &str, data: &Map<String, Value>) -> Finding {
    let path = opt_str(data, "path").unwrap_or("");
    let err = opt_str(data, "error").unwrap_or("doğrulanamadı");
    let sub = format!("{} · {err}", leaf_display_name(path));
    make_simple_finding(SimpleFindingArgs {
        severity: Severity::Medium,
        event_name: "binary_unverified".to_string(),
        time_label: time_label.to_string(),
        title: "Kardeş ikili doğrulanamadı",
        subtitle: &sub,
        target_path: path,
        guidance: "İkili mevcut değil veya erişilemiyor; kurulum bütünlüğünü kontrol edin.",
        is_baseline: false,
    })
}

fn parse_sysmon_actor(time_label: &str, data: &Map<String, Value>) -> Finding {
    let sev = map_severity(opt_str(data, "severity"));
    let event_id = data.get("event_id").and_then(Value::as_u64).unwrap_or(0);
    let writer = opt_str(data, "writer_image").unwrap_or("");
    let attr = sanitize_display_text(opt_str(data, "attribution").unwrap_or("unknown"), 32);
    let title = format!("Sysmon olay #{event_id} yazan süreç");
    let sub = format!("{} · {attr}", leaf_display_name(writer));
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: "sysmon_actor_event".to_string(),
        time_label: time_label.to_string(),
        title: &title,
        subtitle: &sub,
        target_path: writer,
        guidance: "Olay sonrası disk değişikliği olay anındaki imzadan farklı olabilir.",
        is_baseline: sev == Severity::Info,
    })
}

fn parse_containment_outcome(
    time_label: &str,
    event_name: &str,
    data: &Map<String, Value>,
) -> Finding {
    let status = sanitize_display_text(opt_str(data, "status").unwrap_or("bilinmiyor"), 48);
    let trigger = sanitize_display_text(opt_str(data, "trigger").unwrap_or(""), 48);
    let path = opt_str(data, "path").unwrap_or("");
    let sev = if status == "dry_run_planned" || status == "lan_only_dry_run_planned" {
        Severity::Medium
    } else {
        Severity::Info
    };
    let sub = format!("{status} · {trigger}");
    make_simple_finding(SimpleFindingArgs {
        severity: sev,
        event_name: event_name.to_string(),
        time_label: time_label.to_string(),
        title: "Kuru çalışma müdahale kararı",
        subtitle: &sub,
        target_path: path,
        guidance: "Kuru çalışma kipinde hiçbir süreç dondurulmadı veya kural eklenmedi.",
        is_baseline: sev == Severity::Info,
    })
}

fn parse_recovery_plan_event(time_label: &str, data: &Map<String, Value>) -> Vec<Finding> {
    let pair_count = data.get("pair_count").and_then(Value::as_u64).unwrap_or(0);
    let truncated = data
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let skipped_count = data
        .get("skipped_dirs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let pairs_arr = data.get("pairs").and_then(Value::as_array);
    let pairs_truncated = pairs_arr.is_some_and(|arr| arr.len() > MAX_RECOVERY_PAIRS_EXPANDED);
    let trunc_note = match (truncated, pairs_truncated) {
        (true, true) => " (kısaltıldı; görüntüleme 128 çiftle sınırlandı)",
        (true, false) => " (kısaltıldı)",
        (false, true) => " (görüntüleme 128 çiftle sınırlandı)",
        (false, false) => "",
    };
    let sub = format!("{pair_count} çift · {skipped_count} atlanan dizin{trunc_note}");
    let guidance = if pairs_truncated {
        "Dosyalar değişmedi; en fazla 128 çift listelendi, kalanı için alt klasör seçin."
    } else {
        "Dosyalar değişmedi ve otomatik karantina/geri yükleme yapılmadı."
    };
    let mut out = vec![make_simple_finding(SimpleFindingArgs {
        severity: if pair_count > 0 || skipped_count > 0 {
            Severity::Medium
        } else {
            Severity::Info
        },
        event_name: "recovery_plan".to_string(),
        time_label: time_label.to_string(),
        title: "Salt okunur kurtarma planı özeti",
        subtitle: &sub,
        target_path: "",
        guidance,
        is_baseline: pair_count == 0 && skipped_count == 0,
    })];

    if let Some(pairs) = pairs_arr {
        for item in pairs.iter().take(MAX_RECOVERY_PAIRS_EXPANDED) {
            let Some(p) = item.as_object() else {
                continue;
            };
            let class_raw = opt_str(p, "classification").unwrap_or("unknown");
            let class_safe = sanitize_display_text(class_raw, 48);
            let eligible = p
                .get("quarantine_eligible")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reason = sanitize_display_text(opt_str(p, "refusal_reason").unwrap_or("yok"), 200);
            let vis = opt_str(p, "visible_path").unwrap_or("");
            let hid = opt_str(p, "hidden_path").unwrap_or("");
            let safe_vis = sanitize_display_text(vis, MAX_PATH_DISPLAY);
            let safe_hid = sanitize_display_text(hid, MAX_PATH_DISPLAY);
            let (sev, class_tr) = match class_raw {
                "confirmed_indicator_match" => {
                    (Severity::High, "Bilinen zararlı gösterge eşleşmesi")
                }
                "name_pattern_only_needs_review" => {
                    (Severity::Medium, "Yalnızca ad kalıbı — manuel inceleme")
                }
                "ambiguous_refused" => (Severity::Medium, "Belirsiz kanıt — reddedildi"),
                _ => (Severity::Info, "Bilinmeyen sınıflandırma"),
            };
            let detail = format!(
                "Kurtarma Planı Çift Kaydı\r\nSınıflandırma: {class_tr} ({class_safe})\r\n\
                 Önem: {}\r\nZaman: {time_label}\r\n\
                 Karantinaya uygun: {}\r\nRed nedeni: {reason}\r\n\
                 Görünür: {safe_vis}\r\nGizli: {safe_hid}\r\n\r\n\
                 Güvenli sonraki adım:\r\n\
                 - Yalnızca ad benzerliği olan çiftler otomatik zararlı sayılmaz.\r\n\
                 - İzole kurtarma işlemleri yalnızca kullanıcı CLI komutu ve açık onay ile yürütülür.",
                sev.label_tr(),
                if eligible {
                    "Evet (yalnız izole onaylı CLI)"
                } else {
                    "Hayır"
                }
            );
            out.push(Finding {
                severity: sev,
                event_name: "recovery_plan_pair".to_string(),
                time_label: time_label.to_string(),
                title: format!("Plan: {class_tr}"),
                subtitle: format!("{} / {}", leaf_display_name(vis), leaf_display_name(hid)),
                target_path: safe_vis,
                actionable_detail: detail,
                is_baseline: false,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_bidi_control_and_zero_width_characters() {
        let evil = "invoice\u{202E}txt.exe\n\r\t\u{200B}\u{0007}ok";
        let clean = sanitize_display_text(evil, 120);
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{0007}'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(clean.contains(r"\u{202E}"));
        assert!(clean.contains(r"\u{200B}"));
        assert!(clean.contains(r"\u{0007}"));

        let multi = sanitize_multiline_text("line1\nline2\u{202E}x", 120);
        assert_eq!(multi, "line1\r\nline2\\u{202E}x");
    }

    #[test]
    fn parses_real_core_guard_events_and_rejects_dry_run_violation() -> Result<()> {
        let line = br#"{"time_ms":3661000,"dry_run":true,"event":"ground_renamer_alert","data":{"severity":"red","visible":"C:\\lab\\sample.exe","hidden":"C:\\lab\\gsample.exe","evidence_complete":true,"digests_match":false,"visible_evidence":{"sha256":"aaaa","signature_status":"unsigned","known_code":false},"hidden_evidence":{"sha256":"bbbb","signature_status":"unsigned","known_code":false}}}"#;
        let parsed = parse_guard_event_line(line)?;
        assert!(parsed.dry_run_ok);
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].severity, Severity::High);
        assert_eq!(parsed.findings[0].time_label, "01:01:01 UTC");
        assert!(parsed.findings[0].subtitle.contains("sample.exe"));

        let plan_line = br#"{"time_ms":5000,"dry_run":true,"event":"recovery_plan","data":{"offline_only":true,"auto_execution":false,"pair_count":1,"truncated":false,"skipped_dirs":[],"pairs":[{"visible_path":"C:\\lab\\a.exe","hidden_path":"C:\\lab\\ga.exe","classification":"name_pattern_only_needs_review","quarantine_eligible":false,"refusal_reason":"no known indicator"}]}}"#;
        let plan = parse_guard_event_line(plan_line)?;
        assert_eq!(plan.findings.len(), 2);
        assert_eq!(plan.findings[1].severity, Severity::Medium);
        assert!(plan.findings[1].actionable_detail.contains("Hayır"));

        let violated = br#"{"time_ms":1000,"dry_run":false,"event":"process_observed","data":{}}"#;
        let bad = parse_guard_event_line(violated)?;
        assert!(!bad.dry_run_ok);
        assert_eq!(bad.findings[0].severity, Severity::Error);
        Ok(())
    }

    #[test]
    fn rejects_oversized_or_malformed_jsonl_lines() {
        let huge = vec![b'a'; MAX_LINE_BYTES + 1];
        assert!(parse_guard_event_line(&huge).is_err());
        assert!(parse_guard_event_line(b"not-json").is_err());
        assert!(parse_guard_event_line(br#"{"dry_run":true}"#).is_err());
    }

    #[test]
    fn log_buffer_enforces_entry_and_char_caps() {
        let mut buf = LogBuffer::default();
        for i in 0..(MAX_LOG_ENTRIES + 50) {
            buf.push(i as u64 * 1_000, "test kaydı");
        }
        assert_eq!(buf.len(), MAX_LOG_ENTRIES);
        let rendered = buf.render_crlf();
        assert!(rendered.contains("test kaydı"));

        let mut big = LogBuffer::default();
        let chunk = "x".repeat(400);
        for i in 0..250 {
            big.push(i * 1_000, &chunk);
        }
        assert!(big.render_crlf().chars().count() <= MAX_LOG_TOTAL_CHARS + MAX_LOG_ENTRIES * 2);
    }

    #[test]
    fn dashboard_state_tracks_real_counts_filters_and_lifecycle() -> Result<()> {
        let mut st = DashboardState::default();
        st.begin_run(GuardMode::OnceWatch, 1_000, r"C:\lab");
        assert_eq!(st.status, AppStatus::Scanning);
        assert_eq!(st.counts.total_events, 0);

        let info = parse_guard_event_line(
            br#"{"time_ms":2000,"dry_run":true,"event":"persistence_reg_baseline","data":{"entry_count":5}}"#,
        )?;
        let med = parse_guard_event_line(
            br#"{"time_ms":3000,"dry_run":true,"event":"process_observed","data":{"severity":"medium","pid":123,"path":"C:\\lab\\app.exe","decision":"review_unsigned_or_unknown"}}"#,
        )?;
        let high = parse_guard_event_line(
            br#"{"time_ms":4000,"dry_run":true,"event":"grenam_code_match","data":{"path":"C:\\lab\\x.exe","sha256":"abcd"}}"#,
        )?;
        st.push_event_record(info);
        st.push_event_record(med);
        st.push_event_record(high);
        st.finish_run(5_000, false, None, false);

        assert_eq!(st.status, AppStatus::Completed);
        assert_eq!(st.counts.total_events, 3);
        assert_eq!(st.counts.info_count, 1);
        assert_eq!(st.counts.medium_count, 1);
        assert_eq!(st.counts.high_count, 1);
        assert_eq!(st.counts.review_count, 2);

        st.set_filter(FindingFilter::High);
        assert_eq!(st.filtered_indices().len(), 1);
        assert_eq!(
            st.selected_finding().map(|f| f.severity),
            Some(Severity::High)
        );
        Ok(())
    }

    #[test]
    fn recovery_plan_notes_when_pair_display_is_capped() -> Result<()> {
        let pairs: Vec<Value> = (0..130)
            .map(|i| {
                serde_json::json!({
                    "visible_path": format!(r"C:\lab\app{i}.exe"),
                    "hidden_path": format!(r"C:\lab\gapp{i}.exe"),
                    "classification": "name_pattern_only_needs_review",
                    "quarantine_eligible": false,
                    "refusal_reason": "name_only"
                })
            })
            .collect();
        let line = serde_json::json!({
            "time_ms": 5_000,
            "dry_run": true,
            "event": "recovery_plan",
            "data": {
                "pair_count": 130,
                "truncated": false,
                "skipped_dirs": [],
                "pairs": pairs
            }
        });
        let parsed = parse_guard_event_line(line.to_string().as_bytes())?;
        assert_eq!(parsed.findings.len(), MAX_RECOVERY_PAIRS_EXPANDED + 1);
        assert!(
            parsed.findings[0]
                .subtitle
                .contains("128 çiftle sınırlandı")
        );
        Ok(())
    }

    #[test]
    fn utc_formatter_wraps_days_cleanly() {
        assert_eq!(format_utc_hms(0), "00:00:00 UTC");
        assert_eq!(format_utc_hms(86_399_999), "23:59:59 UTC");
        assert_eq!(format_utc_hms(86_405_000), "00:00:05 UTC");
    }
}
