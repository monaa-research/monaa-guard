#[path = "../src/lib.rs"]
mod dut;

use std::net::IpAddr;
use dut::ipv6::is_restricted_ip;

#[test]
fn blocks_imds_across_v4_mapped_and_nat64() {
    let v4: IpAddr = "169.254.169.254".parse().expect("valid");
    let mapped: IpAddr = "::ffff:169.254.169.254".parse().expect("valid");
    let nat64: IpAddr = "64:ff9b::a9fe:a9fe".parse().expect("valid");
    let cgnat_nat64: IpAddr = "64:ff9b::6440:0001".parse().expect("valid");
    assert!(is_restricted_ip(v4));
    assert!(is_restricted_ip(mapped));
    assert!(is_restricted_ip(nat64));
    assert!(is_restricted_ip(cgnat_nat64));
}

#[test]
fn blocks_ula_and_link_local_allows_public() {
    let ula: IpAddr = "fd12:3456:789a::1".parse().expect("valid");
    let ll: IpAddr = "fe80::1".parse().expect("valid");
    let pub_v6: IpAddr = "2606:4700:4700::1111".parse().expect("valid");
    let pub_nat64: IpAddr = "64:ff9b::0101:0101".parse().expect("valid");
    assert!(is_restricted_ip(ula));
    assert!(is_restricted_ip(ll));
    assert!(!is_restricted_ip(pub_v6));
    assert!(!is_restricted_ip(pub_nat64));
}
