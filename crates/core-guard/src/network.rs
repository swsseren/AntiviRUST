use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{Result, bail, ensure};
use windows::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_CLASS,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_CLASS, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TABLE_ENTRIES: usize = 65_536;
const MAX_TABLE_RETRIES: usize = 4;
const MAX_DEDUP_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpScope {
    Unspecified,
    Loopback,
    LanOrLinkLocal,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}

impl TcpState {
    pub fn from_mib(raw: u32) -> Self {
        match raw {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Listen => "listen",
            Self::SynSent => "syn_sent",
            Self::SynReceived => "syn_rcvd",
            Self::Established => "established",
            Self::FinWait1 => "fin_wait1",
            Self::FinWait2 => "fin_wait2",
            Self::CloseWait => "close_wait",
            Self::Closing => "closing",
            Self::LastAck => "last_ack",
            Self::TimeWait => "time_wait",
            Self::DeleteTcb => "delete_tcb",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn is_active_peer_state(self) -> bool {
        matches!(
            self,
            Self::SynSent
                | Self::SynReceived
                | Self::Established
                | Self::FinWait1
                | Self::FinWait2
                | Self::CloseWait
                | Self::Closing
                | Self::LastAck
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpConnection {
    pub pid: u32,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state_raw: u32,
}

impl TcpConnection {
    pub fn state(&self) -> TcpState {
        TcpState::from_mib(self.state_raw)
    }

    pub fn is_external_outbound(&self) -> bool {
        self.pid != 0
            && self.pid != 4
            && self.remote_port != 0
            && self.state().is_active_peer_state()
            && classify_ip(self.remote_addr) == IpScope::External
    }
}

/// UDP owner-PID tables expose only the local bind endpoint.
/// Remote peers are structurally omitted and must never be inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpBind {
    pub pid: u32,
    pub local_addr: IpAddr,
    pub local_port: u16,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub tcp: Vec<TcpConnection>,
    pub udp_binds: Vec<UdpBind>,
    pub errors: Vec<String>,
}

pub trait NetworkProvider {
    fn snapshot(&self) -> NetworkSnapshot;
}

pub struct WinNetworkProvider;

impl NetworkProvider for WinNetworkProvider {
    fn snapshot(&self) -> NetworkSnapshot {
        let mut snap = NetworkSnapshot::default();
        match query_tcp_v4() {
            Ok(mut rows) => snap.tcp.append(&mut rows),
            Err(err) => snap.errors.push(format!("tcp_v4: {err}")),
        }
        match query_tcp_v6() {
            Ok(mut rows) => snap.tcp.append(&mut rows),
            Err(err) => snap.errors.push(format!("tcp_v6: {err}")),
        }
        match query_udp_v4() {
            Ok(mut rows) => snap.udp_binds.append(&mut rows),
            Err(err) => snap.errors.push(format!("udp_v4: {err}")),
        }
        match query_udp_v6() {
            Ok(mut rows) => snap.udp_binds.append(&mut rows),
            Err(err) => snap.errors.push(format!("udp_v6: {err}")),
        }
        snap
    }
}

pub fn classify_ip(addr: IpAddr) -> IpScope {
    match addr {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_ipv4(mapped);
            }
            classify_ipv6(v6)
        }
    }
}

fn classify_ipv4(v4: Ipv4Addr) -> IpScope {
    let octets = v4.octets();
    if octets[0] == 0 {
        return IpScope::Unspecified;
    }
    if octets[0] == 127 {
        return IpScope::Loopback;
    }
    if octets[0] == 10
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 224 && octets[1] == 0 && octets[2] == 0)
        || v4 == Ipv4Addr::BROADCAST
    {
        return IpScope::LanOrLinkLocal;
    }
    IpScope::External
}

fn classify_ipv6(v6: Ipv6Addr) -> IpScope {
    if v6.is_unspecified() {
        return IpScope::Unspecified;
    }
    if v6.is_loopback() {
        return IpScope::Loopback;
    }
    let segs = v6.segments();
    // Unique local fc00::/7, link-local fe80::/10, link-local multicast ff02::/16.
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 || segs[0] == 0xff02 {
        return IpScope::LanOrLinkLocal;
    }
    IpScope::External
}

fn decode_port_dword(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn decode_ipv4_dword(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpSeenKey {
    pid: u32,
    creation_time: u64,
    remote_addr: IpAddr,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpSeenKey {
    pid: u32,
    creation_time: u64,
    local_addr: IpAddr,
    local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDelta {
    pub new_external_tcp: Vec<TcpConnection>,
    pub new_udp_binds: Vec<UdpBind>,
    pub external_tcp_pids: HashSet<u32>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct NetworkTracker {
    seen_tcp: HashSet<TcpSeenKey>,
    seen_udp: HashSet<UdpSeenKey>,
}

impl NetworkTracker {
    pub fn observe(
        &mut self,
        provider: &impl NetworkProvider,
        pid_start_times: &HashMap<u32, u64>,
    ) -> NetworkDelta {
        let snap = provider.snapshot();
        let mut active_tcp_keys = HashSet::new();
        let mut active_udp_keys = HashSet::new();
        let mut new_external_tcp = Vec::new();
        let mut new_udp_binds = Vec::new();
        let mut external_tcp_pids = HashSet::new();

        for conn in snap.tcp {
            if !conn.is_external_outbound() {
                continue;
            }
            external_tcp_pids.insert(conn.pid);
            let creation_time = pid_start_times.get(&conn.pid).copied().unwrap_or(0);
            let key = TcpSeenKey {
                pid: conn.pid,
                creation_time,
                remote_addr: conn.remote_addr,
                remote_port: conn.remote_port,
            };
            active_tcp_keys.insert(key);
            if !self.seen_tcp.contains(&key) {
                new_external_tcp.push(conn);
            }
        }

        for bind in snap.udp_binds {
            if bind.pid == 0 || bind.pid == 4 {
                continue;
            }
            let creation_time = pid_start_times.get(&bind.pid).copied().unwrap_or(0);
            let key = UdpSeenKey {
                pid: bind.pid,
                creation_time,
                local_addr: bind.local_addr,
                local_port: bind.local_port,
            };
            active_udp_keys.insert(key);
            if !self.seen_udp.contains(&key) {
                new_udp_binds.push(bind);
            }
        }

        self.seen_tcp.retain(|k| active_tcp_keys.contains(k));
        for key in active_tcp_keys {
            if self.seen_tcp.len() >= MAX_DEDUP_ENTRIES {
                break;
            }
            self.seen_tcp.insert(key);
        }

        self.seen_udp.retain(|k| active_udp_keys.contains(k));
        for key in active_udp_keys {
            if self.seen_udp.len() >= MAX_DEDUP_ENTRIES {
                break;
            }
            self.seen_udp.insert(key);
        }

        NetworkDelta {
            new_external_tcp,
            new_udp_binds,
            external_tcp_pids,
            errors: snap.errors,
        }
    }
}

fn fetch_tcp_table(family: u32, class: TCP_TABLE_CLASS) -> Result<Vec<u32>> {
    let mut size = 0u32;
    for _ in 0..MAX_TABLE_RETRIES {
        // SAFETY: Passing None probes required buffer byte count without dereferencing table storage.
        let rc = unsafe { GetExtendedTcpTable(None, &mut size, false, family, class, 0) };
        if rc == NO_ERROR.0 && size == 0 {
            return Ok(Vec::new());
        }
        if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
            bail!("GetExtendedTcpTable(size) failed with {rc}");
        }
        let len = size as usize;
        ensure!(
            len >= size_of::<u32>() && len <= MAX_TABLE_BYTES,
            "TCP table size out of bounds: {len}"
        );
        let mut buf = vec![0u32; len.div_ceil(4)];
        let mut cap = u32::try_from(buf.len() * 4).unwrap_or(u32::MAX);
        // SAFETY: `buf` is 4-byte aligned and owns at least `cap` writable bytes.
        let fill_rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut cap,
                false,
                family,
                class,
                0,
            )
        };
        if fill_rc == NO_ERROR.0 {
            let valid_bytes = (cap as usize).min(buf.len() * 4);
            let words = valid_bytes.div_ceil(4);
            buf.truncate(words);
            return Ok(buf);
        }
        if fill_rc != ERROR_INSUFFICIENT_BUFFER.0 {
            bail!("GetExtendedTcpTable(data) failed with {fill_rc}");
        }
        size = cap;
    }
    bail!("GetExtendedTcpTable kept resizing beyond retry limit")
}

fn fetch_udp_table(family: u32, class: UDP_TABLE_CLASS) -> Result<Vec<u32>> {
    let mut size = 0u32;
    for _ in 0..MAX_TABLE_RETRIES {
        // SAFETY: Passing None probes required buffer byte count without dereferencing table storage.
        let rc = unsafe { GetExtendedUdpTable(None, &mut size, false, family, class, 0) };
        if rc == NO_ERROR.0 && size == 0 {
            return Ok(Vec::new());
        }
        if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
            bail!("GetExtendedUdpTable(size) failed with {rc}");
        }
        let len = size as usize;
        ensure!(
            len >= size_of::<u32>() && len <= MAX_TABLE_BYTES,
            "UDP table size out of bounds: {len}"
        );
        let mut buf = vec![0u32; len.div_ceil(4)];
        let mut cap = u32::try_from(buf.len() * 4).unwrap_or(u32::MAX);
        // SAFETY: `buf` is 4-byte aligned and owns at least `cap` writable bytes.
        let fill_rc = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut cap,
                false,
                family,
                class,
                0,
            )
        };
        if fill_rc == NO_ERROR.0 {
            let valid_bytes = (cap as usize).min(buf.len() * 4);
            let words = valid_bytes.div_ceil(4);
            buf.truncate(words);
            return Ok(buf);
        }
        if fill_rc != ERROR_INSUFFICIENT_BUFFER.0 {
            bail!("GetExtendedUdpTable(data) failed with {fill_rc}");
        }
        size = cap;
    }
    bail!("GetExtendedUdpTable kept resizing beyond retry limit")
}

fn parse_table_rows<R: Copy>(buf: &[u32], table_offset: usize) -> Result<Vec<R>> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    let byte_len = std::mem::size_of_val(buf);
    ensure!(byte_len >= size_of::<u32>(), "truncated owner-PID table");
    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: `byte_len >= size_of::<u32>()` verified above and `read_unaligned` needs no alignment guarantee.
    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
    ensure!(
        count <= MAX_TABLE_ENTRIES,
        "owner-PID table entry count exceeded: {count}"
    );
    let row_size = size_of::<R>();
    let needed = table_offset.saturating_add(count.saturating_mul(row_size));
    ensure!(byte_len >= needed, "truncated owner-PID table rows");
    let mut rows = Vec::with_capacity(count);
    for idx in 0..count {
        // SAFETY: `table_offset + (idx + 1) * row_size <= byte_len` verified above.
        let row = unsafe {
            std::ptr::read_unaligned(base.add(table_offset + idx * row_size).cast::<R>())
        };
        rows.push(row);
    }
    Ok(rows)
}

fn query_tcp_v4() -> Result<Vec<TcpConnection>> {
    let buf = fetch_tcp_table(u32::from(AF_INET.0), TCP_TABLE_OWNER_PID_ALL)?;
    let offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let raw: Vec<MIB_TCPROW_OWNER_PID> = parse_table_rows(&buf, offset)?;
    Ok(raw
        .into_iter()
        .map(|r| TcpConnection {
            pid: r.dwOwningPid,
            local_addr: decode_ipv4_dword(r.dwLocalAddr),
            local_port: decode_port_dword(r.dwLocalPort),
            remote_addr: decode_ipv4_dword(r.dwRemoteAddr),
            remote_port: decode_port_dword(r.dwRemotePort),
            state_raw: r.dwState,
        })
        .collect())
}

fn query_tcp_v6() -> Result<Vec<TcpConnection>> {
    let buf = fetch_tcp_table(u32::from(AF_INET6.0), TCP_TABLE_OWNER_PID_ALL)?;
    let offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let raw: Vec<MIB_TCP6ROW_OWNER_PID> = parse_table_rows(&buf, offset)?;
    Ok(raw
        .into_iter()
        .map(|r| TcpConnection {
            pid: r.dwOwningPid,
            local_addr: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
            local_port: decode_port_dword(r.dwLocalPort),
            remote_addr: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
            remote_port: decode_port_dword(r.dwRemotePort),
            state_raw: r.dwState,
        })
        .collect())
}

fn query_udp_v4() -> Result<Vec<UdpBind>> {
    let buf = fetch_udp_table(u32::from(AF_INET.0), UDP_TABLE_OWNER_PID)?;
    let offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let raw: Vec<MIB_UDPROW_OWNER_PID> = parse_table_rows(&buf, offset)?;
    Ok(raw
        .into_iter()
        .map(|r| UdpBind {
            pid: r.dwOwningPid,
            local_addr: decode_ipv4_dword(r.dwLocalAddr),
            local_port: decode_port_dword(r.dwLocalPort),
        })
        .collect())
}

fn query_udp_v6() -> Result<Vec<UdpBind>> {
    let buf = fetch_udp_table(u32::from(AF_INET6.0), UDP_TABLE_OWNER_PID)?;
    let offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let raw: Vec<MIB_UDP6ROW_OWNER_PID> = parse_table_rows(&buf, offset)?;
    Ok(raw
        .into_iter()
        .map(|r| UdpBind {
            pid: r.dwOwningPid,
            local_addr: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
            local_port: decode_port_dword(r.dwLocalPort),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockNetwork(NetworkSnapshot);

    impl NetworkProvider for MockNetwork {
        fn snapshot(&self) -> NetworkSnapshot {
            self.0.clone()
        }
    }

    #[test]
    fn ip_classifier_handles_ipv4_ipv6_and_v4_mapped_addresses() -> Result<()> {
        for local in ["0.0.0.0", "::"] {
            assert_eq!(classify_ip(local.parse()?), IpScope::Unspecified, "{local}");
        }
        for loop_ip in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(
                classify_ip(loop_ip.parse()?),
                IpScope::Loopback,
                "{loop_ip}"
            );
        }
        for lan in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.42",
            "169.254.10.20",
            "224.0.0.251",
            "255.255.255.255",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::fb",
            "::ffff:192.168.1.10",
            "::ffff:10.0.0.2",
        ] {
            assert_eq!(classify_ip(lan.parse()?), IpScope::LanOrLinkLocal, "{lan}");
        }
        for ext in [
            "1.1.1.1",
            "8.8.8.8",
            "100.64.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "224.0.1.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "64:ff9b::1",
            "2002:0101:0101::1",
            "fe00::1",
            "fec0::1",
            "ff0e::1",
            "::ffff:8.8.8.8",
        ] {
            assert_eq!(classify_ip(ext.parse()?), IpScope::External, "{ext}");
        }
        Ok(())
    }

    #[test]
    fn udp_binds_never_produce_external_tcp_pids_and_dedup_tracks_start_time() -> Result<()> {
        let ext_tcp = TcpConnection {
            pid: 1200,
            local_addr: "192.168.1.10".parse()?,
            local_port: 50000,
            remote_addr: "203.0.113.10".parse()?,
            remote_port: 443,
            state_raw: 5,
        };
        let listen_ext = TcpConnection {
            pid: 1300,
            local_addr: "0.0.0.0".parse()?,
            local_port: 8080,
            remote_addr: "203.0.113.10".parse()?,
            remote_port: 443,
            state_raw: 2,
        };
        let lan_tcp = TcpConnection {
            pid: 1400,
            local_addr: "192.168.1.10".parse()?,
            local_port: 50001,
            remote_addr: "192.168.1.1".parse()?,
            remote_port: 445,
            state_raw: 5,
        };
        let udp_bind = UdpBind {
            pid: 1500,
            local_addr: "0.0.0.0".parse()?,
            local_port: 5353,
        };
        let provider = MockNetwork(NetworkSnapshot {
            tcp: vec![ext_tcp, listen_ext, lan_tcp],
            udp_binds: vec![udp_bind],
            errors: vec!["udp_v6: simulated".into()],
        });

        let mut tracker = NetworkTracker::default();
        let mut starts = HashMap::new();
        starts.insert(1200, 100);
        starts.insert(1500, 200);

        let d1 = tracker.observe(&provider, &starts);
        assert_eq!(d1.new_external_tcp, vec![ext_tcp]);
        assert_eq!(d1.new_udp_binds, vec![udp_bind]);
        assert!(d1.external_tcp_pids.contains(&1200));
        assert!(!d1.external_tcp_pids.contains(&1300));
        assert!(!d1.external_tcp_pids.contains(&1400));
        assert!(!d1.external_tcp_pids.contains(&1500));
        assert_eq!(d1.errors.len(), 1);

        // Same PID and creation time suppresses duplicate log emission.
        let d2 = tracker.observe(&provider, &starts);
        assert!(d2.new_external_tcp.is_empty());
        assert!(d2.new_udp_binds.is_empty());
        assert!(d2.external_tcp_pids.contains(&1200));

        // PID reuse (different creation_time) emits as a fresh observation.
        starts.insert(1200, 999);
        let d3 = tracker.observe(&provider, &starts);
        assert_eq!(d3.new_external_tcp, vec![ext_tcp]);
        assert!(d3.new_udp_binds.is_empty());
        Ok(())
    }

    #[test]
    fn decodes_network_byte_order_ports_and_ipv4_and_rejects_truncated_tables() {
        assert_eq!(decode_port_dword(0x0000_bb01), 443);
        assert_eq!(decode_port_dword(0x0000_5000), 80);
        assert_eq!(
            decode_ipv4_dword(u32::from_ne_bytes([127, 0, 0, 1])),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        // Header claims 2 rows but buffer only holds the count word.
        assert!(parse_table_rows::<MIB_UDPROW_OWNER_PID>(&[2u32], 4).is_err());
        // Header claims absurd entry count beyond cap.
        assert!(
            parse_table_rows::<MIB_UDPROW_OWNER_PID>(&[(MAX_TABLE_ENTRIES + 1) as u32], 4).is_err()
        );
    }
}
