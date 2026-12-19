use std::path::Path;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use shared::FIREWALL_PREFIX;
use windows::{
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
            RPC_E_CHANGED_MODE, VARIANT_TRUE,
        },
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY,
            NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegEnumValueW,
                RegOpenKeyExW,
            },
        },
    },
    core::{BSTR, HSTRING, PWSTR},
};

use crate::{containment::ExecutionGate, policy};

pub const FIREWALL_GROUPING: &str = "AntiviRUST";
pub const FIREWALL_DESC_PREFIX: &str = "AntiviRUST owned outbound rule v3";
const FIREWALL_RULES_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
const MAX_REGISTRY_RULES: u32 = 16_384;
const MAX_RULE_NAME_UNITS: usize = 4_096;
const MAX_RULE_VALUE_BYTES: usize = 65_536;
const MAX_REG_ENUM_RETRIES: usize = 3;
const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;

/// Non-overlapping IPv4 and IPv6 complement ranges blocking internet traffic
/// while preserving unspecified, loopback, RFC 1918 LAN, link-local, ULA,
/// link-local multicast (`224.0.0.0/24`, `ff02::/16`), and limited broadcast.
pub const LAN_ONLY_BLOCKED_REMOTE_ADDRS: &str = concat!(
    "1.0.0.0-9.255.255.255,",
    "11.0.0.0-126.255.255.255,",
    "128.0.0.0-169.253.255.255,",
    "169.255.0.0-172.15.255.255,",
    "172.32.0.0-192.167.255.255,",
    "192.169.0.0-223.255.255.255,",
    "224.0.1.0-255.255.255.254,",
    "::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,",
    "fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff,",
    "fec0::-ff01:ffff:ffff:ffff:ffff:ffff:ffff:ffff,",
    "ff03::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub name: String,
    pub description: String,
    pub grouping: String,
    pub app_path: String,
    pub remote_addresses: String,
    pub sha256: shared::Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOwnershipMeta {
    pub name: String,
    pub grouping: String,
    pub description: String,
    pub direction_outbound: bool,
    pub action_block: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    pub inspected_candidates: usize,
    pub planned_removals: Vec<String>,
    pub removed_rules: Vec<String>,
    pub skipped_unowned: Vec<String>,
    pub errors: Vec<String>,
}

pub trait FirewallBackend {
    fn upsert_owned_rule(&mut self, spec: &RuleSpec) -> Result<()>;
    fn inspect_rule_ownership(&self, name: &str) -> Result<Option<RuleOwnershipMeta>>;
    fn remove_owned_rule(&mut self, name: &str) -> Result<bool>;
    fn list_candidate_rule_names(&self) -> Result<Vec<String>>;
}

pub fn build_rule_name(exe_path: &Path) -> Option<String> {
    if !policy::is_strict_local_file_path(exe_path) {
        return None;
    }
    let raw_str = exe_path.to_str()?;
    let file_name = policy::file_name_lower(exe_path)?;
    let sanitized: String = file_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if sanitized.is_empty() {
        return None;
    }
    let path_hash = Sha256::digest(raw_str.to_ascii_lowercase().as_bytes());
    let short_hash = &hex::encode(path_hash)[..8];
    Some(format!("{FIREWALL_PREFIX}{sanitized}_{short_hash}"))
}

pub fn build_lan_only_rule(exe_path: &Path, sha256: shared::Digest) -> Result<RuleSpec> {
    let name = build_rule_name(exe_path)
        .context("cannot construct firewall rule name for ambiguous or invalid path")?;
    let app_path = exe_path
        .to_str()
        .context("non-Unicode executable path for firewall rule")?
        .to_string();
    ensure!(
        policy::is_strict_local_file_path(exe_path),
        "firewall rule target must be normalized local path"
    );
    Ok(RuleSpec {
        name,
        description: format!(
            "{FIREWALL_DESC_PREFIX}; scope=lan_only; sha256={}",
            shared::format_hex_lower(&sha256)
        ),
        grouping: FIREWALL_GROUPING.to_string(),
        app_path,
        remote_addresses: LAN_ONLY_BLOCKED_REMOTE_ADDRS.to_string(),
        sha256,
    })
}

pub fn is_owned_rule(meta: &RuleOwnershipMeta) -> bool {
    meta.name.starts_with(FIREWALL_PREFIX)
        && meta.grouping == FIREWALL_GROUPING
        && meta.description.starts_with(FIREWALL_DESC_PREFIX)
        && meta.direction_outbound
        && meta.action_block
}

pub fn cleanup_owned_rules(
    backend: &mut impl FirewallBackend,
    gate: ExecutionGate,
) -> Result<CleanupReport> {
    let mut report = CleanupReport::default();
    let candidates = backend.list_candidate_rule_names()?;
    for name in candidates {
        if !name.starts_with(FIREWALL_PREFIX) {
            report.skipped_unowned.push(name);
            continue;
        }
        report.inspected_candidates += 1;
        let meta = match backend.inspect_rule_ownership(&name) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(err) => {
                report.errors.push(format!("{name}: {err}"));
                continue;
            }
        };
        if !is_owned_rule(&meta) {
            report.skipped_unowned.push(name);
            continue;
        }
        report.planned_removals.push(name.clone());
        if gate.allows_live_action() {
            match backend.remove_owned_rule(&name) {
                Ok(true) => report.removed_rules.push(name),
                Ok(false) => report.skipped_unowned.push(name),
                Err(err) => report.errors.push(format!("{name}: {err}")),
            }
        }
    }
    Ok(report)
}

pub fn parse_registry_rule_name(value: &str) -> Option<&str> {
    for part in value.split('|') {
        if let Some(name) = part.strip_prefix("Name=") {
            if !name.is_empty() && name.starts_with(FIREWALL_PREFIX) {
                return Some(name);
            }
            return None;
        }
    }
    None
}

struct ComInitGuard {
    should_uninit: bool,
}

impl ComInitGuard {
    fn init() -> Result<Self> {
        // SAFETY: Initializes COM MTA on the calling thread; uninitializes only if this call succeeded.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else if hr.is_ok() {
            Ok(Self {
                should_uninit: true,
            })
        } else {
            Err(windows::core::Error::from_hresult(hr)).context("CoInitializeEx")
        }
    }
}

impl Drop for ComInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balances a successful CoInitializeEx call on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHKey exclusively owns an open registry handle from RegOpenKeyExW.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

pub struct WinFirewallBackend;

impl WinFirewallBackend {
    fn open_rules() -> Result<(ComInitGuard, INetFwRules)> {
        let guard = ComInitGuard::init()?;
        // SAFETY: Creates the documented Windows Firewall policy COM object in-process.
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
                .context("CoCreateInstance(NetFwPolicy2)")?;
        // SAFETY: `policy` is a valid INetFwPolicy2 interface pointer.
        let rules = unsafe { policy.Rules() }.context("INetFwPolicy2::Rules")?;
        Ok((guard, rules))
    }

    fn read_ownership(rule: &INetFwRule) -> Result<RuleOwnershipMeta> {
        // SAFETY: `rule` is a valid INetFwRule COM interface pointer.
        let name = unsafe { rule.Name() }?.to_string();
        // SAFETY: `rule` is a valid INetFwRule COM interface pointer.
        let grouping = unsafe { rule.Grouping() }.unwrap_or_default().to_string();
        // SAFETY: `rule` is a valid INetFwRule COM interface pointer.
        let description = unsafe { rule.Description() }
            .unwrap_or_default()
            .to_string();
        // SAFETY: `rule` is a valid INetFwRule COM interface pointer.
        let dir = unsafe { rule.Direction() }?;
        // SAFETY: `rule` is a valid INetFwRule COM interface pointer.
        let action = unsafe { rule.Action() }?;
        Ok(RuleOwnershipMeta {
            name,
            grouping,
            description,
            direction_outbound: dir == NET_FW_RULE_DIR_OUT,
            action_block: action == NET_FW_ACTION_BLOCK,
        })
    }

    fn configure_rule(rule: &INetFwRule, spec: &RuleSpec) -> Result<()> {
        let name_b = BSTR::from(spec.name.as_str());
        let desc_b = BSTR::from(spec.description.as_str());
        let group_b = BSTR::from(spec.grouping.as_str());
        let app_b = BSTR::from(spec.app_path.as_str());
        let remote_b = BSTR::from(spec.remote_addresses.as_str());
        // SAFETY: `rule` is a live INetFwRule COM object and all BSTRs outlive each setter call.
        unsafe {
            rule.SetName(&name_b).context("SetName")?;
            rule.SetDescription(&desc_b).context("SetDescription")?;
            rule.SetGrouping(&group_b).context("SetGrouping")?;
            rule.SetApplicationName(&app_b)
                .context("SetApplicationName")?;
            rule.SetDirection(NET_FW_RULE_DIR_OUT)
                .context("SetDirection")?;
            rule.SetAction(NET_FW_ACTION_BLOCK).context("SetAction")?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                .context("SetProtocol")?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .context("SetProfiles")?;
            rule.SetRemoteAddresses(&remote_b)
                .context("SetRemoteAddresses")?;
            rule.SetEnabled(VARIANT_TRUE).context("SetEnabled")?;
        }
        Ok(())
    }
}

fn enum_registry_rule_value(
    name_buf: &mut Vec<u16>,
    data_buf: &mut Vec<u8>,
    mut query: impl FnMut(
        &mut [u16],
        &mut [u8],
    ) -> (windows::Win32::Foundation::WIN32_ERROR, u32, u32, u32),
) -> Option<(u32, usize)> {
    for _ in 0..=MAX_REG_ENUM_RETRIES {
        let (rc, name_len, reg_type, data_len) = query(name_buf, data_buf);
        if rc == ERROR_SUCCESS {
            return Some((reg_type, (data_len as usize).min(data_buf.len())));
        }
        if rc != ERROR_MORE_DATA {
            return None;
        }
        let needed_data = data_len as usize;
        if needed_data > MAX_RULE_VALUE_BYTES {
            return None;
        }
        let mut grew = false;
        if needed_data > data_buf.len() {
            data_buf.resize(needed_data, 0);
            grew = true;
        }
        let name_maybe_truncated = (name_len as usize) >= name_buf.len().saturating_sub(1);
        if (!grew || name_maybe_truncated) && name_buf.len() < MAX_RULE_NAME_UNITS {
            let next_name = (name_buf.len() * 2).min(MAX_RULE_NAME_UNITS);
            if next_name > name_buf.len() {
                name_buf.resize(next_name, 0);
                grew = true;
            }
        }
        if !grew {
            return None;
        }
    }
    None
}

impl FirewallBackend for WinFirewallBackend {
    fn upsert_owned_rule(&mut self, spec: &RuleSpec) -> Result<()> {
        ensure!(
            spec.name.starts_with(FIREWALL_PREFIX)
                && spec.grouping == FIREWALL_GROUPING
                && spec.description.starts_with(FIREWALL_DESC_PREFIX)
                && spec
                    .description
                    .contains(&shared::format_hex_lower(&spec.sha256)),
            "refusing to create firewall rule without AntiviRUST ownership markers"
        );
        ensure!(
            policy::is_strict_local_file_path(Path::new(&spec.app_path)),
            "refusing firewall rule for non-normalized application path"
        );
        let (_com, rules) = Self::open_rules()?;
        let name_b = BSTR::from(spec.name.as_str());
        // SAFETY: `rules` is a valid INetFwRules interface pointer and `name_b` is live.
        match unsafe { rules.Item(&name_b) } {
            Ok(existing) => {
                let meta = Self::read_ownership(&existing)?;
                ensure!(
                    is_owned_rule(&meta),
                    "refusing to overwrite unowned firewall rule with colliding name"
                );
                Self::configure_rule(&existing, spec)
            }
            Err(err) if err.code().0 == HRESULT_FILE_NOT_FOUND => {
                // SAFETY: Creates a new Windows Firewall rule COM object in-process.
                let rule: INetFwRule =
                    unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
                        .context("CoCreateInstance(NetFwRule)")?;
                Self::configure_rule(&rule, spec)?;
                // SAFETY: `rules` and `rule` are live COM interface pointers.
                unsafe { rules.Add(&rule) }.context("INetFwRules::Add")
            }
            Err(err) => Err(err).context("INetFwRules::Item"),
        }
    }

    fn inspect_rule_ownership(&self, name: &str) -> Result<Option<RuleOwnershipMeta>> {
        let (_com, rules) = Self::open_rules()?;
        let name_b = BSTR::from(name);
        // SAFETY: `rules` and `name_b` are valid for the duration of Item.
        match unsafe { rules.Item(&name_b) } {
            Ok(rule) => Ok(Some(Self::read_ownership(&rule)?)),
            Err(err) if err.code().0 == HRESULT_FILE_NOT_FOUND => Ok(None),
            Err(err) => Err(err).context("INetFwRules::Item"),
        }
    }

    fn remove_owned_rule(&mut self, name: &str) -> Result<bool> {
        if !name.starts_with(FIREWALL_PREFIX) {
            return Ok(false);
        }
        let (_com, rules) = Self::open_rules()?;
        let name_b = BSTR::from(name);
        // SAFETY: `rules` and `name_b` are live; re-verify ownership immediately before Remove.
        match unsafe { rules.Item(&name_b) } {
            Ok(rule) => {
                let meta = Self::read_ownership(&rule)?;
                if !is_owned_rule(&meta) {
                    return Ok(false);
                }
                // SAFETY: Ownership invariants were verified on the exact COM rule object.
                unsafe { rules.Remove(&name_b) }.context("INetFwRules::Remove")?;
                Ok(true)
            }
            Err(err) if err.code().0 == HRESULT_FILE_NOT_FOUND => Ok(false),
            Err(err) => Err(err).context("INetFwRules::Item"),
        }
    }

    fn list_candidate_rule_names(&self) -> Result<Vec<String>> {
        let mut hkey = HKEY::default();
        let subkey = HSTRING::from(FIREWALL_RULES_SUBKEY);
        // SAFETY: Read-only discovery enumeration of Windows Firewall rule definitions.
        let status =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, Some(0), KEY_READ, &mut hkey) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status != ERROR_SUCCESS {
            return Err(windows::core::Error::from_hresult(status.to_hresult()))
                .context("RegOpenKeyExW(FirewallRules)");
        }
        let hkey = OwnedHKey(hkey);
        let mut found = Vec::new();
        let mut name_buf = vec![0u16; 1_024];
        let mut data_buf = vec![0u8; 8_192];

        for index in 0..MAX_REGISTRY_RULES {
            let mut end_reached = false;
            let enumerated =
                enum_registry_rule_value(&mut name_buf, &mut data_buf, |n_buf, d_buf| {
                    let mut name_len = n_buf.len() as u32;
                    let mut reg_type = 0u32;
                    let mut data_len = d_buf.len() as u32;
                    // SAFETY: `hkey.0` is valid and both buffers match their reported lengths.
                    let rc = unsafe {
                        RegEnumValueW(
                            hkey.0,
                            index,
                            Some(PWSTR(n_buf.as_mut_ptr())),
                            &mut name_len,
                            None,
                            Some(&mut reg_type),
                            Some(d_buf.as_mut_ptr()),
                            Some(&mut data_len),
                        )
                    };
                    if rc == ERROR_NO_MORE_ITEMS {
                        end_reached = true;
                    }
                    (rc, name_len, reg_type, data_len)
                });
            if end_reached {
                break;
            }
            let Some((reg_type, used)) = enumerated else {
                continue;
            };
            if reg_type != REG_SZ.0 {
                continue;
            }
            let utf16: Vec<u16> = data_buf[..used]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .take_while(|&u| u != 0)
                .collect();
            let text = String::from_utf16_lossy(&utf16);
            if let Some(rule_name) = parse_registry_rule_name(&text)
                && !found.iter().any(|existing| existing == rule_name)
            {
                found.push(rule_name.to_string());
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, Ipv6Addr},
    };

    struct MockFirewall {
        rules: BTreeMap<String, (RuleOwnershipMeta, Option<RuleSpec>)>,
    }

    impl FirewallBackend for MockFirewall {
        fn upsert_owned_rule(&mut self, spec: &RuleSpec) -> Result<()> {
            if let Some((existing, _)) = self.rules.get(&spec.name)
                && !is_owned_rule(existing)
            {
                anyhow::bail!("collision with unowned rule");
            }
            self.rules.insert(
                spec.name.clone(),
                (
                    RuleOwnershipMeta {
                        name: spec.name.clone(),
                        grouping: spec.grouping.clone(),
                        description: spec.description.clone(),
                        direction_outbound: true,
                        action_block: true,
                    },
                    Some(spec.clone()),
                ),
            );
            Ok(())
        }

        fn inspect_rule_ownership(&self, name: &str) -> Result<Option<RuleOwnershipMeta>> {
            Ok(self.rules.get(name).map(|(m, _)| m.clone()))
        }

        fn remove_owned_rule(&mut self, name: &str) -> Result<bool> {
            let owned = self.rules.get(name).is_some_and(|(m, _)| is_owned_rule(m));
            if owned {
                self.rules.remove(name);
                return Ok(true);
            }
            Ok(false)
        }

        fn list_candidate_rule_names(&self) -> Result<Vec<String>> {
            Ok(self.rules.keys().cloned().collect())
        }
    }

    type V4Ranges = Vec<(u32, u32)>;
    type V6Ranges = Vec<(u128, u128)>;

    fn parse_ranges() -> Result<(V4Ranges, V6Ranges)> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for part in LAN_ONLY_BLOCKED_REMOTE_ADDRS.split(',') {
            let (start_s, end_s) = part.split_once('-').context("range missing separator")?;
            if let (Ok(a), Ok(b)) = (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>()) {
                v4.push((u32::from(a), u32::from(b)));
            } else {
                let a: Ipv6Addr = start_s.parse()?;
                let b: Ipv6Addr = end_s.parse()?;
                v6.push((u128::from(a), u128::from(b)));
            }
        }
        Ok((v4, v6))
    }

    #[test]
    fn lan_only_ranges_are_sorted_non_overlapping_and_cover_internet_incl_ipv6() -> Result<()> {
        let (v4, v6) = parse_ranges()?;
        for w in v4.windows(2) {
            assert!(w[0].0 <= w[0].1 && w[0].1 < w[1].0);
        }
        for w in v6.windows(2) {
            assert!(w[0].0 <= w[0].1 && w[0].1 < w[1].0);
        }

        let blocked_v4 = |ip: &str| -> Result<bool> {
            let val = u32::from(ip.parse::<Ipv4Addr>()?);
            Ok(v4.iter().any(|&(lo, hi)| (lo..=hi).contains(&val)))
        };
        let blocked_v6 = |ip: &str| -> Result<bool> {
            let val = u128::from(ip.parse::<Ipv6Addr>()?);
            Ok(v6.iter().any(|&(lo, hi)| (lo..=hi).contains(&val)))
        };

        for ext in [
            "1.1.1.1",
            "8.8.8.8",
            "100.64.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "224.0.1.0",
        ] {
            assert!(blocked_v4(ext)?, "must block IPv4 {ext}");
        }
        for lan in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.50",
            "224.0.0.251",
            "255.255.255.255",
        ] {
            assert!(!blocked_v4(lan)?, "must allow IPv4 {lan}");
        }

        for ext in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "64:ff9b::1",
            "2002:0101:0101::1",
            "fe00::1",
            "fec0::1",
            "ff0e::1",
        ] {
            assert!(blocked_v6(ext)?, "must block IPv6 {ext}");
        }
        for lan in ["::", "::1", "fc00::1", "fd12::1", "fe80::1", "ff02::fb"] {
            assert!(!blocked_v6(lan)?, "must allow IPv6 {lan}");
        }
        Ok(())
    }

    #[test]
    fn cleanup_removes_only_owned_rules_and_respects_dry_run_gate() -> Result<()> {
        let mut fw = MockFirewall {
            rules: BTreeMap::new(),
        };
        let owned_spec =
            build_lan_only_rule(Path::new(r"C:\Users\dev\Downloads\app.exe"), [7u8; 32])?;
        assert!(owned_spec.name.starts_with(FIREWALL_PREFIX));
        fw.upsert_owned_rule(&owned_spec)?;

        // Spoofed prefix without ownership grouping/description must survive cleanup.
        fw.rules.insert(
            format!("{FIREWALL_PREFIX}foreign.exe_deadbeef"),
            (
                RuleOwnershipMeta {
                    name: format!("{FIREWALL_PREFIX}foreign.exe_deadbeef"),
                    grouping: "OtherApp".into(),
                    description: "user rule".into(),
                    direction_outbound: true,
                    action_block: true,
                },
                None,
            ),
        );
        // Unrelated rule must survive cleanup.
        fw.rules.insert(
            "Windows Remote Assistance".into(),
            (
                RuleOwnershipMeta {
                    name: "Windows Remote Assistance".into(),
                    grouping: FIREWALL_GROUPING.into(),
                    description: FIREWALL_DESC_PREFIX.into(),
                    direction_outbound: true,
                    action_block: true,
                },
                None,
            ),
        );

        let dry_report = cleanup_owned_rules(&mut fw, ExecutionGate::default())?;
        assert_eq!(dry_report.planned_removals, vec![owned_spec.name.clone()]);
        assert!(dry_report.removed_rules.is_empty());
        assert_eq!(fw.rules.len(), 3);

        let live_gate = ExecutionGate {
            dry_run: false,
            privileged_opt_in: true,
            caller_elevated: true,
        };
        let live_report = cleanup_owned_rules(&mut fw, live_gate)?;
        assert_eq!(live_report.removed_rules, vec![owned_spec.name]);
        assert_eq!(live_report.skipped_unowned.len(), 2);
        assert_eq!(fw.rules.len(), 2);
        Ok(())
    }

    #[test]
    fn rule_name_rejects_ambiguous_paths_and_registry_parser_is_strict() {
        assert!(build_rule_name(Path::new("relative.exe")).is_none());
        assert!(build_rule_name(Path::new(r"C:\Temp\..\app.exe")).is_none());
        assert!(build_rule_name(Path::new(r"C:\Temp\app.exe:ads")).is_none());
        assert_eq!(
            parse_registry_rule_name(
                r"v2.31|Action=Block|Active=TRUE|Dir=Out|Name=AntiviRUST_Block_app.exe_12345678|EmbedCtxt=AntiviRUST|"
            ),
            Some("AntiviRUST_Block_app.exe_12345678")
        );
        assert_eq!(
            parse_registry_rule_name(r"v2.31|Action=Allow|Name=OtherRule|"),
            None
        );
    }

    #[test]
    fn registry_enum_grows_both_name_and_data_buffers_and_caps_oversized() {
        let mut name_buf = vec![0u16; 8];
        let mut data_buf = vec![0u8; 8];
        let mut attempts = 0usize;
        let res = enum_registry_rule_value(&mut name_buf, &mut data_buf, |n, d| {
            attempts += 1;
            if n.len() < 16 || d.len() < 24 {
                (ERROR_MORE_DATA, n.len() as u32, REG_SZ.0, 24)
            } else {
                (ERROR_SUCCESS, 12, REG_SZ.0, 20)
            }
        });
        assert_eq!(res, Some((REG_SZ.0, 20)));
        assert!(name_buf.len() >= 16);
        assert!(data_buf.len() >= 24);
        assert!(attempts >= 2);

        let mut capped_name = vec![0u16; 8];
        let mut capped_data = vec![0u8; 8];
        let oversized = enum_registry_rule_value(&mut capped_name, &mut capped_data, |_n, _d| {
            (
                ERROR_MORE_DATA,
                4,
                REG_SZ.0,
                (MAX_RULE_VALUE_BYTES + 1) as u32,
            )
        });
        assert_eq!(oversized, None);
    }
}
