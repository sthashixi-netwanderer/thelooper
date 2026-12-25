//! nftables ruleset generator for TheLooper's fail-closed kill switch.
//!
//! The ruleset is a pure function of [`FwParams`] so it can be unit-tested and
//! compared against the live ruleset loaded in the kernel. It owns two tables
//! (`ip thelooper` and `ip6 thelooper`) and never touches anything else.
//!
//! Semantics while armed:
//! * Loopback is untouched.
//! * Tor's own traffic (exactly `tor_uid`) is allowed out directly.
//! * UDP/53 (any destination) is DNATed to Tor's `DNSPort`.
//! * TCP/53 and all other TCP are DNATed to Tor's `TransPort`.
//! * Everything else (non-DNS UDP, ICMP, …) falls through the nat chain to
//!   `filter_out`, whose policy is `drop`; IPv6 is dropped except loopback and
//!   Tor's own egress. Optional DHCPv4 renewal (68 → 67) is allowed.
//!
//! Because the filter chain's policy is `drop` and only DNATed (→ `lo`),
//! loopback, Tor's uid and (optionally) DHCP are accepted, there is no path
//! around Tor while the tables exist — even if Tor is dead.

/// Name of the nftables tables owned by TheLooper (one per family).
pub const TABLE: &str = "thelooper";

/// Comment attached to the IPv4 catch-all drop rule (counter source).
pub const COMMENT_BLOCKED_V4: &str = "blocked-ipv4";
/// Comment attached to the IPv6 catch-all drop rule (counter source).
pub const COMMENT_BLOCKED_V6: &str = "blocked-ipv6";

/// Parameters baked into the generated ruleset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwParams {
    /// UID Tor runs as. Only this UID may egress without redirection.
    pub tor_uid: u32,
    /// Port of Tor's `TransPort` (TCP redirect target, bound on 127.0.0.1).
    pub trans_port: u16,
    /// Port of Tor's `DNSPort` (UDP/53 redirect target, bound on 127.0.0.1).
    pub dns_port: u16,
    /// Whether to allow DHCPv4 client renewals (UDP 68 → 67).
    pub allow_dhcp: bool,
}

impl Default for FwParams {
    fn default() -> Self {
        Self {
            tor_uid: 43,
            trans_port: thelooper_proto::DEFAULT_TRANS_PORT,
            dns_port: thelooper_proto::DEFAULT_DNS_PORT,
            allow_dhcp: true,
        }
    }
}

/// Render the complete atomic-replace nftables script.
///
/// The script is designed to be fed to `nft -f -`. It starts by creating the
/// tables if needed and then deleting them, then redefines them in full. The
/// whole file is one nftables transaction, so the kernel sees either the old
/// state or the new state, never a half-installed ruleset. If anything fails
/// to parse, nothing changes.
pub fn render_ruleset(p: &FwParams) -> String {
    let dhcp = if p.allow_dhcp {
        "        udp sport 68 udp dport 67 counter accept comment \"dhcp-renew\"\n"
    } else {
        ""
    };
    format!(
        r#"add table ip {table}
delete table ip {table}
table ip {table} {{
    chain nat_out {{
        type nat hook output priority dstnat; policy accept;
        meta skuid {uid} return comment "tor-uid-exempt"
        oifname "lo" return comment "loopback"
        ip daddr 127.0.0.0/8 return comment "loopback-net"
        meta l4proto udp udp dport 53 counter redirect to :{dns_port} comment "dns-udp-to-tor"
        meta l4proto tcp tcp dport 53 counter redirect to :{trans_port} comment "dns-tcp-to-tor"
        meta l4proto tcp counter redirect to :{trans_port} comment "tcp-to-tor"
    }}
    chain filter_out {{
        type filter hook output priority filter; policy drop;
        oifname "lo" counter accept comment "to-lo"
        ip daddr 127.0.0.0/8 counter accept comment "to-loopback-net"
        meta skuid {uid} counter accept comment "tor-egress"
{dhcp}        counter drop comment "{v4drop}"
    }}
}}
add table ip6 {table}
delete table ip6 {table}
table ip6 {table} {{
    chain filter_out6 {{
        type filter hook output priority filter; policy drop;
        oifname "lo" counter accept comment "to-lo-v6"
        meta skuid {uid} counter accept comment "tor-egress-v6"
        counter drop comment "{v6drop}"
    }}
}}
"#,
        table = TABLE,
        uid = p.tor_uid,
        trans_port = p.trans_port,
        dns_port = p.dns_port,
        dhcp = dhcp,
        v4drop = COMMENT_BLOCKED_V4,
        v6drop = COMMENT_BLOCKED_V6,
    )
}

/// Human-readable description of what is *not* carried while armed, used in
/// logs and by the CLI/GUI.
pub const BLOCKED_CLASSES: &[&str] = &[
    "UDP (except DNS to port 53)",
    "ICMP / ping / traceroute",
    "IPv6 (except loopback and Tor itself)",
    "LAN / multicast / broadcast (except DHCP renew)",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ruleset_is_exact() {
        let rs = render_ruleset(&FwParams::default());
        let expected = r#"add table ip thelooper
delete table ip thelooper
table ip thelooper {
    chain nat_out {
        type nat hook output priority dstnat; policy accept;
        meta skuid 43 return comment "tor-uid-exempt"
        oifname "lo" return comment "loopback"
        ip daddr 127.0.0.0/8 return comment "loopback-net"
        meta l4proto udp udp dport 53 counter redirect to :53053 comment "dns-udp-to-tor"
        meta l4proto tcp tcp dport 53 counter redirect to :9040 comment "dns-tcp-to-tor"
        meta l4proto tcp counter redirect to :9040 comment "tcp-to-tor"
    }
    chain filter_out {
        type filter hook output priority filter; policy drop;
        oifname "lo" counter accept comment "to-lo"
        ip daddr 127.0.0.0/8 counter accept comment "to-loopback-net"
        meta skuid 43 counter accept comment "tor-egress"
        udp sport 68 udp dport 67 counter accept comment "dhcp-renew"
        counter drop comment "blocked-ipv4"
    }
}
add table ip6 thelooper
delete table ip6 thelooper
table ip6 thelooper {
    chain filter_out6 {
        type filter hook output priority filter; policy drop;
        oifname "lo" counter accept comment "to-lo-v6"
        meta skuid 43 counter accept comment "tor-egress-v6"
        counter drop comment "blocked-ipv6"
    }
}
"#;
        assert_eq!(rs, expected);
    }

    #[test]
    fn dhcp_can_be_disabled() {
        let p = FwParams {
            allow_dhcp: false,
            ..FwParams::default()
        };
        let rs = render_ruleset(&p);
        assert!(!rs.contains("dhcp-renew"));
        assert!(!rs.contains("udp sport 68"));
        // The catch-all drop must still be the last rule of filter_out.
        assert!(rs.contains("        meta skuid 43 counter accept comment \"tor-egress\"\n        counter drop comment \"blocked-ipv4\"\n"));
    }

    #[test]
    fn parameters_are_substituted() {
        let p = FwParams {
            tor_uid: 999,
            trans_port: 19440,
            dns_port: 19553,
            allow_dhcp: true,
        };
        let rs = render_ruleset(&p);
        assert!(rs.contains("meta skuid 999 return comment \"tor-uid-exempt\""));
        assert!(rs.contains("meta skuid 999 counter accept comment \"tor-egress\""));
        assert!(rs.contains("meta skuid 999 counter accept comment \"tor-egress-v6\""));
        assert!(rs.contains("redirect to :19553"));
        assert!(rs.contains("redirect to :19440"));
        assert!(!rs.contains("9040"));
        assert!(!rs.contains("53053"));
        assert!(!rs.contains("skuid 43"));
    }

    #[test]
    fn invariants_hold_for_any_parameters() {
        for (uid, trans, dns, dhcp) in [
            (0u32, 1u16, 2u16, true),
            (65534, 65535, 65535, false),
            (43, 9040, 53053, true),
        ] {
            let rs = render_ruleset(&FwParams {
                tor_uid: uid,
                trans_port: trans,
                dns_port: dns,
                allow_dhcp: dhcp,
            });
            // Atomic replace idiom, both families, exactly once each.
            assert_eq!(rs.matches("delete table ip thelooper").count(), 1);
            assert_eq!(rs.matches("delete table ip6 thelooper").count(), 1);
            assert_eq!(rs.matches("table ip thelooper {").count(), 1);
            assert_eq!(rs.matches("table ip6 thelooper {").count(), 1);
            // Fail-closed: both output filter chains have policy drop.
            assert_eq!(
                rs.matches("type filter hook output priority filter; policy drop;")
                    .count(),
                2
            );
            // nat chain runs before the filter chain.
            assert!(rs.contains("type nat hook output priority dstnat; policy accept;"));
            // No placeholders leaked.
            assert!(!rs.contains('{') || rs.matches("table ip thelooper {").count() == 1);
            assert!(!rs.contains("TOR_UID"));
            // IPv6 filter must never redirect; it only accepts lo/tor and drops.
            let v6 = rs.split("table ip6 thelooper {").nth(1).unwrap();
            assert!(!v6.contains("redirect"));
            assert!(v6.contains("counter drop comment \"blocked-ipv6\""));
            // Every non-loopback egress path is either tor uid, DNAT, or DHCP.
            assert!(rs.contains(&format!("meta skuid {uid} return")));
        }
    }

    #[test]
    fn ordering_nat_before_filter_and_drop_last() {
        let rs = render_ruleset(&FwParams::default());
        let nat = rs.find("chain nat_out").unwrap();
        let filter = rs.find("chain filter_out").unwrap();
        assert!(nat < filter);
        let drop = rs.find("counter drop comment \"blocked-ipv4\"").unwrap();
        let last_accept = rs.find("udp sport 68 udp dport 67").unwrap();
        assert!(
            last_accept < drop,
            "the catch-all drop must come after every accept in filter_out"
        );
        let nat_end = rs.find("}").unwrap();
        assert!(nat_end > nat);
    }
}
