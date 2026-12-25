//! Measure the resolver seen by Whoer's DNS test. A unique host prevents a
//! cached response. Only Tor's local DNS and SOCKS listeners are contacted;
//! if the route disappears midway, never fall back to the system resolver.
use dns_parser::{Builder, Packet, QueryClass, QueryType, RData, ResponseCode};
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    process::Command,
    time::Duration,
};
use thelooper_proto::{DEFAULT_DNS_PORT, DEFAULT_SOCKS_PORT};
use uuid::Uuid;

fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..] | [100, 64..=127, ..] | [198, 18..=19, ..] | [192, 0, 0, _]
                )
        }
        IpAddr::V6(v) => {
            v.segments()[0] & 0xe000 == 0x2000
                && !matches!(v.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..])
        }
    }
}

fn parse(body: &[u8]) -> Option<IpAddr> {
    let data: serde_json::Value = serde_json::from_slice(body).ok()?;
    let addr = data
        .pointer("/dns/ip")?
        .as_str()?
        .parse::<IpAddr>()
        .ok()?
        .to_canonical();
    public(addr).then_some(addr)
}

fn lookup(host: &str, id: u16) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    socket
        .connect((Ipv4Addr::LOCALHOST, DEFAULT_DNS_PORT))
        .ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(6))).ok()?;
    let mut query = Builder::new_query(id, true);
    query.add_question(host, false, QueryType::A, QueryClass::IN);
    socket.send(&query.build().ok()?).ok()?;
    let mut buffer = [0; 1024];
    let n = socket.recv(&mut buffer).ok()?;
    let packet = Packet::parse(&buffer[..n]).ok()?;
    let h = packet.header;
    if h.id != id
        || h.query
        || h.truncated
        || h.response_code != ResponseCode::NoError
        || packet.questions.first()?.qname.to_string() != host
    {
        return None;
    }
    packet.answers.iter().find_map(|a| match a.data {
        RData::A(ip) if a.name.to_string() == host && public(ip.0.into()) => Some(ip.0),
        _ => None,
    })
}

/// Blocking, bounded check for use on a worker, only after Tor verification.
pub fn observe() -> Option<IpAddr> {
    let nonce = Uuid::new_v4();
    let host = format!("{}.edns.ip-api.com", nonce.simple());
    let ip = lookup(&host, nonce.as_u128() as u16)?;
    // Pin the DNSPort answer while retaining TLS hostname verification. SOCKS
    // remote resolution would measure a second lookup on another circuit.
    let mut command = Command::new(thelooper_proto::system_curl());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let output = command
        .env_clear()
        .args([
            "--disable",
            "-4fsS",
            "--max-time",
            "10",
            "--max-filesize",
            "16384",
            "--socks5",
        ])
        .arg(format!("127.0.0.1:{DEFAULT_SOCKS_PORT}"))
        .arg("--resolve")
        .arg(format!("{host}:443:{ip}"))
        .arg(format!("https://{host}/json"))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse(&output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_reported_resolver() {
        let body = br#"{"query":"192.0.2.12", "dns":{"ip":"8.8.8.8"}}"#;
        assert_eq!(parse(body), Some("8.8.8.8".parse().unwrap()));
        for invalid in [
            r#"{"query":"8.8.8.8"}"#,
            r#"{"dns":{"ip":"127.0.0.1"}}"#,
            r#"{"dns":{"ip":"unknown"}}"#,
            "<html>",
        ] {
            assert_eq!(parse(invalid.as_bytes()), None);
        }
    }
}
