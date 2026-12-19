use std::{
    collections::HashSet,
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};

use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::image::Signature;

const CRITICAL_NAMES: &[&str] = &[
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "svchost.exe",
    "explorer.exe",
];

const ALLOWED_DEV_TOOLS: &[&str] = &[
    "cargo.exe",
    "windowsterminal.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "rustc.exe",
    "msbuild.exe",
    "dotnet.exe",
    "devenv.exe",
    "code.exe",
    "rust-analyzer.exe",
    "cmake.exe",
    "ninja.exe",
];

const SPAWN_WATCH_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "acrobat.exe",
    "acrord32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
];

const SCRIPT_OR_SHELL_CHILDREN: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub signers: HashSet<shared::Digest>,
    pub tools: HashSet<shared::Digest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyAssessment {
    pub decision: &'static str,
    pub severity: &'static str,
    pub protected_system: bool,
    pub impostor: bool,
    pub needs_review: bool,
}

impl PolicyAssessment {
    pub fn with_indicator(self, matched: bool) -> Self {
        if matched {
            Self {
                decision: "grenam_code_match",
                severity: "high",
                needs_review: true,
                ..self
            }
        } else {
            self
        }
    }
}

impl Config {
    pub fn pinned(&self, sig: &Signature) -> bool {
        matches!(sig, Signature::Valid(hash) if self.signers.contains(hash))
    }

    pub fn is_trusted_parent_tool(
        &self,
        parent_path: &Path,
        parent_hash: &shared::Digest,
        parent_created: u64,
        child_created: u64,
    ) -> bool {
        if parent_created == 0 || child_created == 0 || parent_created >= child_created {
            return false;
        }
        is_strict_local_file_path(parent_path)
            && !is_user_writable_staging_path(parent_path)
            && is_allowed_tool_name(parent_path)
            && self.tools.contains(parent_hash)
    }

    pub fn evaluate(
        &self,
        path: &Path,
        sig: &Signature,
        trusted_dev_parent: bool,
    ) -> PolicyAssessment {
        self.evaluate_with_root(path, sig, trusted_dev_parent, &system_root())
    }

    pub fn evaluate_with_root(
        &self,
        path: &Path,
        sig: &Signature,
        trusted_dev_parent: bool,
        sys_root: &Path,
    ) -> PolicyAssessment {
        let critical = is_critical_name(path);
        let protected_system = critical && is_expected_system_path(path, sys_root);
        let impostor = critical && !protected_system;
        let sys_root_valid = normalized_local_segments(sys_root, true).is_some();

        if matches!(sig, Signature::BadDigest) {
            return assess("high_bad_digest", "high", protected_system, impostor, true);
        }

        if impostor {
            return assess("high_impostor", "high", false, true, true);
        }

        if self.pinned(sig) {
            return assess("trusted", "info", protected_system, false, false);
        }

        if protected_system && matches!(sig, Signature::Unsigned | Signature::Unknown(_)) {
            return assess("high_unsigned_system_critical", "high", true, false, true);
        }

        if trusted_dev_parent
            && matches!(sig, Signature::Unsigned)
            && !protected_system
            && sys_root_valid
            && !is_under_dir(path, sys_root)
            && !is_user_writable_staging_path(path)
            && is_dev_build_path(path)
        {
            return assess("conditional_dev", "info", false, false, false);
        }

        match sig {
            Signature::Valid(_) => assess(
                "review_unpinned_signer",
                "medium",
                protected_system,
                false,
                true,
            ),
            Signature::Unsigned | Signature::Unknown(_) => assess(
                "review_unsigned_or_unknown",
                "medium",
                protected_system,
                false,
                true,
            ),
            Signature::BadDigest => {
                assess("high_bad_digest", "high", protected_system, false, true)
            }
        }
    }

    pub fn decide(&self, path: &Path, sig: &Signature, parent_allowed: bool) -> &'static str {
        self.evaluate(path, sig, parent_allowed).decision
    }
}

pub fn system_root() -> PathBuf {
    // Fail closed with an empty path when the trusted Win32 API fails; never read SystemRoot env.
    system_windows_directory().unwrap_or_default()
}

fn system_windows_directory() -> Option<PathBuf> {
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `buf` is a writable UTF-16 slice passed with its exact length via the slice fat pointer.
        let len = unsafe { GetSystemWindowsDirectoryW(Some(buf.as_mut_slice())) } as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() {
            let path = PathBuf::from(OsString::from_wide(&buf[..len]));
            return normalized_local_segments(&path, true)
                .is_some()
                .then_some(path);
        }
        if cap >= 32768 {
            return None;
        }
        let next = len.saturating_add(1).min(32768);
        if next <= buf.len() {
            return None;
        }
        cap = next;
    }
}

fn assess(
    decision: &'static str,
    severity: &'static str,
    protected_system: bool,
    impostor: bool,
    needs_review: bool,
) -> PolicyAssessment {
    PolicyAssessment {
        decision,
        severity,
        protected_system,
        impostor,
        needs_review,
    }
}

pub fn file_name_lower(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
}

pub fn is_critical_name(path: &Path) -> bool {
    let Some(name) = file_name_lower(path) else {
        return false;
    };
    CRITICAL_NAMES.contains(&name.as_str())
}

pub fn is_expected_system_path(path: &Path, sys_root: &Path) -> bool {
    let Some((path_drive, path_segs)) = normalized_local_segments(path, false) else {
        return false;
    };
    let Some((&file_name, parent_segs)) = path_segs.split_last() else {
        return false;
    };
    let Some(rel) = relative_parent_segments(path_drive, parent_segs, sys_root) else {
        return false;
    };

    let in_root = rel.is_empty();
    let in_system32 = rel.len() == 1 && rel[0].eq_ignore_ascii_case("system32");
    let in_syswow64 = rel.len() == 1 && rel[0].eq_ignore_ascii_case("syswow64");

    match file_name.to_ascii_lowercase().as_str() {
        "explorer.exe" => in_root || in_system32 || in_syswow64,
        "svchost.exe" => in_system32 || in_syswow64,
        "lsass.exe" | "csrss.exe" | "wininit.exe" | "services.exe" => in_system32,
        _ => false,
    }
}

pub fn is_allowed_tool_name(path: &Path) -> bool {
    let Some(name) = file_name_lower(path) else {
        return false;
    };
    ALLOWED_DEV_TOOLS.contains(&name.as_str())
}

pub fn is_dev_build_path(path: &Path) -> bool {
    let Some((_, segs)) = normalized_local_segments(path, false) else {
        return false;
    };
    let Some((&file_name, dir_segs)) = segs.split_last() else {
        return false;
    };
    if !Path::new(file_name)
        .extension()
        .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
    {
        return false;
    }
    if segs.iter().any(|s| is_dos_short_name(s)) || is_user_writable_staging_path(path) {
        return false;
    }
    dir_segs.windows(2).any(|w| {
        (w[0].eq_ignore_ascii_case("target") && w[1].eq_ignore_ascii_case("debug"))
            || (w[0].eq_ignore_ascii_case("bin") && w[1].eq_ignore_ascii_case("debug"))
    })
}

pub fn is_user_writable_staging_path(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('\\').filter(|s| !s.is_empty()).collect();
    let after_drive = match parts.split_first() {
        Some((first, rest)) if matches!(first.as_bytes(), [drive, b':'] if drive.is_ascii_alphabetic()) => {
            rest
        }
        _ => parts.as_slice(),
    };

    has_segment_seq(after_drive, &["appdata", "local", "temp"])
        || has_segment_seq(after_drive, &["windows", "temp"])
        || has_segment_seq(after_drive, &["windows", "tasks"])
        || has_segment_seq(after_drive, &["windows", "tracing"])
        || has_segment_seq(after_drive, &["users", "public"])
        || has_segment_seq(after_drive, &["microsoft", "windows", "inetcache"])
        || after_drive
            .first()
            .is_some_and(|p| matches!(*p, "temp" | "tmp" | "$recycle.bin"))
        || (after_drive.len() >= 3 && after_drive[0] == "users" && after_drive[2] == "downloads")
}

pub fn is_risky_network_path(path: &Path) -> bool {
    let Some((_, segs)) = normalized_local_segments(path, false) else {
        return false;
    };
    let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
    let refs: Vec<&str> = lower.iter().map(String::as_str).collect();
    has_segment_seq(&refs, &["appdata"])
        || has_segment_seq(&refs, &["appdata", "local", "temp"])
        || has_segment_seq(&refs, &["windows", "temp"])
        || has_segment_seq(&refs, &["users", "public"])
        || (refs.len() >= 3 && refs[0] == "users" && refs[2] == "downloads")
        || refs
            .first()
            .is_some_and(|p| matches!(*p, "temp" | "tmp" | "$recycle.bin"))
}

const EXTENDED_CRITICAL_NAMES: &[&str] = &[
    "smss.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "spoolsv.exe",
    "conhost.exe",
    "lsaiso.exe",
    "audiodg.exe",
    "searchindexer.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "werfault.exe",
    "wlanext.exe",
];

const SECURITY_PRODUCT_NAMES: &[&str] = &[
    "msmpeng.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "msseces.exe",
];

const SECURITY_PRODUCT_DIRS: &[&str] = &[
    "windows defender",
    "crowdstrike",
    "sentinelone",
    "kaspersky",
    "bitdefender",
    "eset",
    "malwarebytes",
    "norton",
    "mcafee",
    "avast",
    "avg",
    "sophos",
    "symantec",
    "carbon black",
    "cylance",
];

const ANTI_CHEAT_NAMES: &[&str] = &[
    "vgc.exe",
    "vgtray.exe",
    "beservice.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "pnkbstra.exe",
    "pnkbstrb.exe",
    "eaanticheat.gameservice.exe",
    "faceitclient.exe",
];

const ANTI_CHEAT_DIRS: &[&str] = &[
    "easyanticheat",
    "battleye",
    "riot vanguard",
    "eaanticheat",
    "gameguard",
    "punkbuster",
    "faceit ac",
    "xigncode",
    "nprotect",
    "ricochet",
    "equ8",
];

const GAME_NAMES: &[&str] = &[
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "battle.net.exe",
    "riotclientservices.exe",
    "upc.exe",
    "galaxyclient.exe",
    "eadesktop.exe",
];

const GAME_DIRS: &[&str] = &[
    "steam",
    "steamapps",
    "epic games",
    "ubisoft",
    "battle.net",
    "blizzard",
    "riot games",
    "ea games",
    "origin",
    "gog galaxy",
    "xboxgames",
    "windowsapps",
    "rockstar games",
];

pub fn is_protected_process_path(path: &Path, sys_root: &Path) -> Option<&'static str> {
    let (_, segs) = normalized_local_segments(path, false)?;
    let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
    let refs: Vec<&str> = lower.iter().map(String::as_str).collect();
    let file_name = *refs.last()?;

    if matches!(file_name, shared::CORE_EXE_NAME | shared::WORKER_EXE_NAME)
        || (refs.len() >= 3 && refs[0] == "program files" && refs[1] == "antivirust")
    {
        return Some("self_install");
    }
    if CRITICAL_NAMES.contains(&file_name) || EXTENDED_CRITICAL_NAMES.contains(&file_name) {
        return Some("critical_name");
    }
    let under_sys_root =
        normalized_local_segments(sys_root, true).is_some() && is_under_dir(path, sys_root);
    if under_sys_root || refs.first() == Some(&"windows") {
        return Some("windows_os");
    }
    if SECURITY_PRODUCT_NAMES.contains(&file_name)
        || refs.iter().any(|seg| SECURITY_PRODUCT_DIRS.contains(seg))
    {
        return Some("security_product");
    }
    if ANTI_CHEAT_NAMES.contains(&file_name) || refs.iter().any(|seg| ANTI_CHEAT_DIRS.contains(seg))
    {
        return Some("anti_cheat");
    }
    if GAME_NAMES.contains(&file_name) || refs.iter().any(|seg| GAME_DIRS.contains(seg)) {
        return Some("game_or_launcher");
    }
    None
}

pub(crate) fn paths_equal_normalized(a: &Path, b: &Path) -> bool {
    let (Some((da, sa)), Some((db, sb))) = (
        normalized_local_segments(a, false),
        normalized_local_segments(b, false),
    ) else {
        return false;
    };
    da == db && sa.len() == sb.len() && segs_match_prefix(&sa, &sb)
}

pub fn detect_behavior_alerts(
    parent_path: Option<&Path>,
    child_path: &Path,
    parent_reused: bool,
    assessment: PolicyAssessment,
) -> Vec<&'static str> {
    let mut alerts = Vec::new();
    if assessment.decision == "high_bad_digest" {
        alerts.push("bad_digest");
    }
    if assessment.impostor {
        alerts.push("critical_binary_impostor");
    }
    if assessment.protected_system && assessment.severity == "high" && !assessment.impostor {
        alerts.push("system_critical_untrusted");
    }
    if parent_reused {
        alerts.push("parent_pid_reused");
    }

    if let (Some(parent), Some(child_name)) = (
        parent_path.and_then(file_name_lower),
        file_name_lower(child_path),
    ) && SPAWN_WATCH_PARENTS.contains(&parent.as_str())
        && SCRIPT_OR_SHELL_CHILDREN.contains(&child_name.as_str())
    {
        alerts.push("suspicious_parent_child_spawn");
    }

    if is_user_writable_staging_path(child_path)
        && file_name_lower(child_path).is_some_and(|n| {
            SCRIPT_OR_SHELL_CHILDREN.contains(&n.as_str()) || CRITICAL_NAMES.contains(&n.as_str())
        })
    {
        alerts.push("staging_dir_sensitive_binary");
    }

    alerts
}

fn normalized_local_segments(path: &Path, allow_trailing_sep: bool) -> Option<(u8, Vec<&str>)> {
    let s = path.to_str()?;
    let bytes = s.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    if bytes.iter().any(|&b| b < 0x20) {
        return None;
    }
    let rest = &s[3..];
    if rest.contains([':', '/', '<', '>', '"', '|', '?', '*']) {
        return None;
    }
    let rest = if allow_trailing_sep {
        rest.strip_suffix('\\').unwrap_or(rest)
    } else {
        rest
    };
    if rest.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with(['.', ' ']) {
            return None;
        }
        segments.push(seg);
    }
    Some((bytes[0].to_ascii_lowercase(), segments))
}

pub(crate) fn is_strict_local_file_path(path: &Path) -> bool {
    normalized_local_segments(path, false)
        .is_some_and(|(_, segs)| !segs.iter().any(|s| is_dos_short_name(s)))
}

fn is_dos_short_name(seg: &str) -> bool {
    let (stem, ext) = match seg.split_once('.') {
        Some((stem, ext)) => (stem, Some(ext)),
        None => (seg, None),
    };
    if stem.len() > 8 || ext.is_some_and(|e| e.len() > 3 || e.contains('.')) {
        return false;
    }
    let Some((prefix, digits)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty()
        && !digits.is_empty()
        && digits.len() <= 4
        && digits.bytes().any(|b| b.is_ascii_digit())
        && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

fn segs_match_prefix(segs: &[&str], prefix: &[&str]) -> bool {
    segs.len() >= prefix.len()
        && segs
            .iter()
            .zip(prefix.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn relative_parent_segments<'a, 'b>(
    path_drive: u8,
    parent_segs: &'a [&'b str],
    dir: &Path,
) -> Option<&'a [&'b str]> {
    let (dir_drive, dir_segs) = normalized_local_segments(dir, true)?;
    if path_drive != dir_drive || !segs_match_prefix(parent_segs, &dir_segs) {
        return None;
    }
    parent_segs.get(dir_segs.len()..)
}

fn is_under_dir(path: &Path, dir: &Path) -> bool {
    let Some((path_drive, path_segs)) = normalized_local_segments(path, false) else {
        return false;
    };
    let Some((_, parent_segs)) = path_segs.split_last() else {
        return false;
    };
    relative_parent_segments(path_drive, parent_segs, dir).is_some()
}

fn has_segment_seq(haystack: &[&str], needle: &[&str]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_requires_valid_and_pinned_cert() {
        let cert_a = [1u8; 32];
        let cert_b = [2u8; 32];
        let mut cfg = Config::default();
        cfg.signers.insert(cert_a);

        let path = Path::new(r"C:\Program Files\App\tool.exe");
        assert!(cfg.pinned(&Signature::Valid(cert_a)));
        assert!(!cfg.pinned(&Signature::Valid(cert_b)));
        assert!(!cfg.pinned(&Signature::BadDigest));
        assert!(!cfg.pinned(&Signature::Unsigned));

        let trusted = cfg.evaluate(path, &Signature::Valid(cert_a), false);
        assert_eq!(trusted.decision, "trusted");
        assert!(!trusted.needs_review);

        let unpinned = cfg.evaluate(path, &Signature::Valid(cert_b), false);
        assert_eq!(unpinned.decision, "review_unpinned_signer");
        assert!(unpinned.needs_review);
    }

    #[test]
    fn known_code_overrides_a_pinned_signer() {
        let mut config = Config::default();
        config.signers.insert([1; 32]);
        let normal = config.evaluate(
            Path::new(r"C:\Projects\app.exe"),
            &Signature::Valid([1; 32]),
            false,
        );
        assert_eq!(normal.with_indicator(false).decision, "trusted");
        let alert = normal.with_indicator(true);
        assert_eq!(alert.decision, "grenam_code_match");
        assert!(alert.needs_review);
    }

    #[test]
    fn bad_digest_is_always_high_severity() {
        let tool_hash = [9u8; 32];
        let mut cfg = Config::default();
        cfg.tools.insert(tool_hash);

        let dev_path = Path::new(r"E:\repo\target\debug\app.exe");
        let a = cfg.evaluate(dev_path, &Signature::BadDigest, true);
        assert_eq!(a.decision, "high_bad_digest");
        assert_eq!(a.severity, "high");
        assert!(a.needs_review);

        let sys_path = Path::new(r"C:\Windows\System32\svchost.exe");
        let b = cfg.evaluate_with_root(
            sys_path,
            &Signature::BadDigest,
            false,
            Path::new(r"C:\Windows"),
        );
        assert_eq!(b.decision, "high_bad_digest");
        assert_eq!(b.severity, "high");
        assert!(b.protected_system);
    }

    #[test]
    fn conditional_dev_requires_path_allowed_tool_pinned_hash_and_older_parent() {
        let tool_hash = [7u8; 32];
        let other_hash = [8u8; 32];
        let mut cfg = Config::default();
        cfg.tools.insert(tool_hash);

        let cargo = Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe");
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        assert!(cfg.is_trusted_parent_tool(cargo, &tool_hash, 100, 200));
        assert!(!cfg.is_trusted_parent_tool(cargo, &tool_hash, 300, 200));
        assert!(!cfg.is_trusted_parent_tool(cargo, &other_hash, 100, 200));
        assert!(!cfg.is_trusted_parent_tool(notepad, &tool_hash, 100, 200));

        let target_debug = Path::new(r"E:\proj\target\debug\demo.exe");
        let bin_debug = Path::new(r"E:\proj\bin\Debug\demo.exe");
        assert!(!cfg.is_trusted_parent_tool(cargo, &tool_hash, 200, 200));
        assert!(
            cfg.evaluate(target_debug, &Signature::Unknown(-1), true)
                .needs_review
        );
        assert!(
            cfg.evaluate(
                Path::new(r"C:\Users\dev\AppData\Local\Temp\target\debug\demo.exe"),
                &Signature::Unsigned,
                true
            )
            .needs_review
        );
        let random_dir = Path::new(r"E:\proj\release\demo.exe");

        assert_eq!(
            cfg.decide(target_debug, &Signature::Unsigned, true),
            "conditional_dev"
        );
        assert_eq!(
            cfg.decide(bin_debug, &Signature::Unsigned, true),
            "conditional_dev"
        );
        assert_eq!(
            cfg.decide(target_debug, &Signature::Unsigned, false),
            "review_unsigned_or_unknown"
        );
        assert_eq!(
            cfg.decide(random_dir, &Signature::Unsigned, true),
            "review_unsigned_or_unknown"
        );
    }

    #[test]
    fn critical_names_protected_in_system_paths_and_impostors_flagged() {
        let cert = [3u8; 32];
        let mut cfg = Config::default();
        cfg.signers.insert(cert);
        let root = Path::new(r"C:\Windows");

        let real_svchost = Path::new(r"C:\Windows\System32\svchost.exe");
        let real_explorer = Path::new(r"C:\Windows\explorer.exe");
        let fake_svchost = Path::new(r"C:\Temp\svchost.exe");
        let fake_lsass = Path::new(r"C:\Windows\Temp\lsass.exe");

        // Even in System32, filename alone never grants trust.
        let unsigned_real = cfg.evaluate_with_root(real_svchost, &Signature::Unsigned, false, root);
        assert!(unsigned_real.protected_system);
        assert!(!unsigned_real.impostor);
        assert_eq!(unsigned_real.severity, "high");
        assert!(unsigned_real.needs_review);

        let trusted_real =
            cfg.evaluate_with_root(real_explorer, &Signature::Valid(cert), false, root);
        assert!(trusted_real.protected_system);
        assert_eq!(trusted_real.decision, "trusted");

        let impostor_eval = cfg.evaluate_with_root(fake_svchost, &Signature::Unsigned, false, root);
        assert!(impostor_eval.impostor);
        assert!(!impostor_eval.protected_system);
        assert_eq!(impostor_eval.decision, "high_impostor");
        assert_eq!(impostor_eval.severity, "high");

        // Even if signed with pinned cert, critical binary outside system path is an impostor.
        let signed_impostor =
            cfg.evaluate_with_root(fake_lsass, &Signature::Valid(cert), false, root);
        assert!(signed_impostor.impostor);
        assert_eq!(signed_impostor.decision, "high_impostor");
    }

    #[test]
    fn behavior_alerts_remain_active_even_for_trusted_binaries() {
        let cert = [4u8; 32];
        let mut cfg = Config::default();
        cfg.signers.insert(cert);

        let child = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let assessment = cfg.evaluate(child, &Signature::Valid(cert), false);
        assert_eq!(assessment.decision, "trusted");

        let alerts = detect_behavior_alerts(
            Some(Path::new(
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            )),
            child,
            false,
            assessment,
        );
        assert!(alerts.contains(&"suspicious_parent_child_spawn"));
    }

    #[test]
    fn conditional_dev_rejects_unnormalized_relative_short_staging_and_non_unsigned() {
        let tool_hash = [7u8; 32];
        let other_cert = [5u8; 32];
        let mut cfg = Config::default();
        cfg.tools.insert(tool_hash);
        let root = Path::new(r"C:\Windows");

        let rejected_paths = [
            r"target\debug\demo.exe",
            r"bin\Debug\demo.exe",
            r"\target\debug\demo.exe",
            r"C:target\debug\demo.exe",
            r"E:\proj\target\.\debug\demo.exe",
            r"E:\proj\target\..\target\debug\demo.exe",
            r"E:\proj\target\debug\..\release\demo.exe",
            r"E:/proj/target/debug/demo.exe",
            r"E:\proj\target\\debug\demo.exe",
            r"\\?\E:\proj\target\debug\demo.exe",
            r"\\host\share\target\debug\demo.exe",
            r"E:\proj\target\debug\demo.exe:ads",
            r"E:\proj\target\debug\demo.exe ",
            r"E:\proj\target\debug\demo.exe.",
            r"E:\proj\target\debug \demo.exe",
            r"E:\proj\TARGET~1\debug\demo.exe",
            r"C:\Users\dev\APPDAT~1\Local\Temp\target\debug\demo.exe",
            r"E:\proj\target\debug\demo.dll",
            r"E:\proj\target\debug\demo.exe.txt",
            r"C:\Temp\target\debug\demo.exe",
            r"D:\tmp\target\debug\demo.exe",
            r"C:\Windows\Temp\target\debug\demo.exe",
            r"C:\Users\Public\target\debug\demo.exe",
            r"C:\Users\dev\Downloads\target\debug\demo.exe",
            r"C:\$Recycle.Bin\S-1-5-21\target\debug\demo.exe",
            r"C:\Windows\target\debug\demo.exe",
            r"E:\proj\target\debug\svchost.exe",
        ];
        for raw in rejected_paths {
            let p = Path::new(raw);
            let res = cfg.evaluate_with_root(p, &Signature::Unsigned, true, root);
            assert_ne!(res.decision, "conditional_dev", "path must fail: {raw}");
            assert!(res.needs_review, "path must require review: {raw}");
        }

        let valid_nested_target = Path::new(r"E:\proj\target\debug\deps\demo.exe");
        let valid_nested_bin = Path::new(r"E:\proj\bin\Debug\net8.0\demo.exe");
        assert_eq!(
            cfg.evaluate_with_root(valid_nested_target, &Signature::Unsigned, true, root)
                .decision,
            "conditional_dev"
        );
        assert_eq!(
            cfg.evaluate_with_root(valid_nested_bin, &Signature::Unsigned, true, root)
                .decision,
            "conditional_dev"
        );

        // Unknown or unpinned signatures never qualify for conditional dev trust.
        assert_eq!(
            cfg.evaluate_with_root(valid_nested_target, &Signature::Unknown(-1), true, root)
                .decision,
            "review_unsigned_or_unknown"
        );
        assert_eq!(
            cfg.evaluate_with_root(
                valid_nested_target,
                &Signature::Valid(other_cert),
                true,
                root
            )
            .decision,
            "review_unpinned_signer"
        );

        // Empty/unverified system root fails closed for conditional dev trust.
        let no_root = cfg.evaluate_with_root(
            valid_nested_target,
            &Signature::Unsigned,
            true,
            Path::new(""),
        );
        assert_ne!(no_root.decision, "conditional_dev");
        assert!(no_root.needs_review);

        // Parent tool path must also be absolute, normalized, non-short, and outside staging.
        assert!(!cfg.is_trusted_parent_tool(Path::new("cargo.exe"), &tool_hash, 100, 200));
        assert!(!cfg.is_trusted_parent_tool(
            Path::new(r"C:\Users\dev\.cargo\bin\.\cargo.exe"),
            &tool_hash,
            100,
            200
        ));
        assert!(!cfg.is_trusted_parent_tool(
            Path::new(r"C:\Users\dev\AppData\Local\Temp\cargo.exe"),
            &tool_hash,
            100,
            200
        ));
        assert!(!cfg.is_trusted_parent_tool(
            Path::new(r"C:\Users\dev\APPDAT~1\Local\Temp\cargo.exe"),
            &tool_hash,
            100,
            200
        ));
        assert!(!cfg.is_trusted_parent_tool(
            Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe"),
            &tool_hash,
            0,
            200
        ));
    }

    #[test]
    fn expected_system_path_requires_normalized_local_paths_and_distinct_trust() {
        let unpinned = [6u8; 32];
        let cfg = Config::default();
        let root = Path::new(r"C:\Windows");

        assert!(is_expected_system_path(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            Path::new(r"C:\Windows\"),
        ));
        for bad in [
            r"C:\Windows\System32\.\svchost.exe",
            r"C:\Windows\Temp\..\System32\svchost.exe",
            r"C:/Windows/System32/svchost.exe",
            r"C:\Windows\System32\\svchost.exe",
            r"\\?\C:\Windows\System32\svchost.exe",
            r"C:\Windows\SysWOW64\lsass.exe",
        ] {
            assert!(
                !is_expected_system_path(Path::new(bad), root),
                "must reject: {bad}"
            );
        }
        assert!(!is_expected_system_path(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            Path::new(""),
        ));
        assert!(!is_expected_system_path(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            Path::new(r"C:\Temp\..\Windows"),
        ));

        let unpinned_sys = cfg.evaluate_with_root(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            &Signature::Valid(unpinned),
            false,
            root,
        );
        assert!(unpinned_sys.protected_system);
        assert!(!unpinned_sys.impostor);
        assert_eq!(unpinned_sys.decision, "review_unpinned_signer");
        assert!(unpinned_sys.needs_review);
    }

    #[test]
    fn paths_equal_normalized_rejects_unnormalized_and_mismatched() {
        assert!(paths_equal_normalized(
            Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe"),
            Path::new(r"c:\users\dev\.cargo\bin\CARGO.EXE"),
        ));
        assert!(!paths_equal_normalized(
            Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe"),
            Path::new(r"D:\Users\dev\.cargo\bin\cargo.exe"),
        ));
        assert!(!paths_equal_normalized(
            Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe"),
            Path::new(r"C:\Users\dev\.cargo\bin\.\cargo.exe"),
        ));
        assert!(!paths_equal_normalized(
            Path::new("cargo.exe"),
            Path::new("cargo.exe"),
        ));
    }

    #[test]
    fn behavior_alerts_cover_bad_digest_impostor_reuse_and_staging() {
        let cert = [4u8; 32];
        let mut cfg = Config::default();
        cfg.signers.insert(cert);
        let root = Path::new(r"C:\Windows");

        let sys_bad = cfg.evaluate_with_root(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            &Signature::BadDigest,
            false,
            root,
        );
        let sys_alerts = detect_behavior_alerts(
            None,
            Path::new(r"C:\Windows\System32\svchost.exe"),
            false,
            sys_bad,
        );
        assert!(sys_alerts.contains(&"bad_digest"));
        assert!(sys_alerts.contains(&"system_critical_untrusted"));

        let trusted_app = cfg.evaluate_with_root(
            Path::new(r"C:\Program Files\App\tool.exe"),
            &Signature::Valid(cert),
            false,
            root,
        );
        let reuse_alerts = detect_behavior_alerts(
            Some(Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe")),
            Path::new(r"C:\Program Files\App\tool.exe"),
            true,
            trusted_app,
        );
        assert!(reuse_alerts.contains(&"parent_pid_reused"));

        let fake_svchost = Path::new(r"C:\Temp\svchost.exe");
        let impostor = cfg.evaluate_with_root(fake_svchost, &Signature::Unsigned, false, root);
        let impostor_alerts = detect_behavior_alerts(None, fake_svchost, false, impostor);
        assert!(impostor_alerts.contains(&"critical_binary_impostor"));
        assert!(impostor_alerts.contains(&"staging_dir_sensitive_binary"));
    }

    #[test]
    fn risky_network_and_protected_process_classifiers_cover_phase3_policy() {
        let root = Path::new(r"C:\Windows");
        for risky in [
            r"C:\Users\dev\AppData\Local\Temp\x.exe",
            r"C:\Users\dev\AppData\Roaming\sub\x.exe",
            r"C:\Users\dev\AppData\Local\Programs\x.exe",
            r"C:\Users\dev\Downloads\x.exe",
            r"C:\Users\Public\x.exe",
            r"C:\Temp\x.exe",
        ] {
            assert!(is_risky_network_path(Path::new(risky)), "risky: {risky}");
        }
        assert!(!is_risky_network_path(Path::new(
            r"C:\Program Files\Vendor\app.exe"
        )));
        assert!(!is_risky_network_path(Path::new(
            r"relative\Downloads\x.exe"
        )));

        assert_eq!(
            is_protected_process_path(Path::new(r"C:\Windows\System32\svchost.exe"), root),
            Some("critical_name")
        );
        assert_eq!(
            is_protected_process_path(Path::new(r"C:\Windows\System32\notepad.exe"), root),
            Some("windows_os")
        );
        assert_eq!(
            is_protected_process_path(
                Path::new(r"C:\Program Files\AntiviRUST\vt-worker.exe"),
                root
            ),
            Some("self_install")
        );
        assert_eq!(
            is_protected_process_path(
                Path::new(r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"),
                root
            ),
            Some("security_product")
        );
        assert_eq!(
            is_protected_process_path(
                Path::new(r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat_EOS.exe"),
                root
            ),
            Some("anti_cheat")
        );
        assert_eq!(
            is_protected_process_path(
                Path::new(r"C:\Program Files (x86)\Steam\steamapps\common\App\game.exe"),
                root
            ),
            Some("game_or_launcher")
        );
        assert_eq!(
            is_protected_process_path(Path::new(r"C:\Users\dev\Downloads\unknown.exe"), root),
            None
        );
        // Exact segment matching must not misclassify unrelated folders containing substrings.
        for unrelated in [
            r"C:\Users\dev\Downloads\reset\app.exe",
            r"C:\Users\dev\Downloads\preset\app.exe",
            r"C:\Users\dev\Downloads\assets\app.exe",
            r"C:\Users\dev\Downloads\avg_test\app.exe",
            r"C:\Users\dev\Downloads\my_battleye_notes\app.exe",
        ] {
            assert_eq!(
                is_protected_process_path(Path::new(unrelated), root),
                None,
                "must not over-match substring in {unrelated}"
            );
        }
        assert_eq!(
            is_protected_process_path(
                Path::new(r"C:\Program Files\ESET\ESET Security\egui.exe"),
                root
            ),
            Some("security_product")
        );
        assert_eq!(
            is_protected_process_path(Path::new(r"C:\Program Files\AVG\Antivirus\AVGUI.exe"), root),
            Some("security_product")
        );
    }
}
