use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_restricted_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_v4(v4),
        // BUG: misses ::ffff:0:0/96 IPv4-mapped, 64:ff9b::/96 NAT64, fc00::/7 ULA, fe80::/10 link-local
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

pub fn extract_nat64_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let a = (seg[6] >> 8) as u8;
        let b = (seg[6] & 0xff) as u8;
        let c = (seg[7] >> 8) as u8;
        let d = (seg[7] & 0xff) as u8;
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    None
}
