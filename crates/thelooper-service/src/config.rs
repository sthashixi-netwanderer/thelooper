//! Configuration for the two executables installed beside the service.
use serde_json::{Value, json};
use thelooper_proto::{DEFAULT_DNS_PORT, DEFAULT_SOCKS_PORT, is_valid_country_code};

pub const UPSTREAM_PORT: u16 = 19056;
pub const TUN_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(172, 31, 253, 1);
#[cfg(windows)]
pub const ADAPTER: &str = "TheLooper";

// Tor connects to relays through an authenticated SOCKS inbound. Only that
// inbound gets a physical-interface outbound. Routing by executable name
// would also let any program named tor.exe bypass the tunnel.
pub fn tunnel(secret: &str) -> Value {
    let settings = json!({
        "log":{"disabled":true},
        "dns": {"servers":[{"type":"udp","tag":"tor-dns","server":"127.0.0.1","server_port":DEFAULT_DNS_PORT}],
                 "final":"tor-dns","strategy":"ipv4_only","disable_cache":true},
        "inbounds":[
            {"type":"socks","tag":"upstream","listen":"127.0.0.1","listen_port":UPSTREAM_PORT,
             "users":[{"username":"tor","password":secret}]},
            {"type":"tun","tag":"system","address":[format!("{TUN_IP}/30"),"fdfe:8e87:f9ab::1/126"],
             "auto_route":true,"strict_route":true,"mtu":1500,"stack":"mixed"}
        ],
        "outbounds":[
            {"type":"socks","tag":"tor","server":"127.0.0.1","server_port":DEFAULT_SOCKS_PORT,"version":"5","network":"tcp"},
            {"type":"direct","tag":"physical"}
        ],
        "route":{"auto_detect_interface":true,"final":"tor","rules":[
            {"inbound":"upstream","action":"route","outbound":"physical"},
            {"port":53,"action":"hijack-dns"},
            {"network":"udp","action":"reject"},
            {"ip_version":6,"action":"reject"},
            {"network":"icmp","action":"reject"}
        ]}
    });
    #[cfg(windows)]
    let settings = {
        let mut named = settings;
        named["inbounds"][1]["interface_name"] = json!(ADAPTER);
        named
    };
    settings
}

pub fn tor(secret: &str, country: Option<&str>) -> Result<String, &'static str> {
    let mut text = format!(
        "\
ClientOnly 1
DataDirectory state
GeoIPFile data/geoip
GeoIPv6File data/geoip6
ControlPort 127.0.0.1:auto
ControlPortWriteToFile control.port
CookieAuthentication 1
CookieAuthFile control.cookie
SocksPort 127.0.0.1:{DEFAULT_SOCKS_PORT}
DNSPort 127.0.0.1:{DEFAULT_DNS_PORT}
Socks5Proxy 127.0.0.1:{UPSTREAM_PORT}
Socks5ProxyUsername tor
Socks5ProxyPassword {secret}
SafeLogging 1
Log warn stdout
"
    );
    if let Some(cc) = country {
        if !is_valid_country_code(cc) {
            return Err("Invalid country");
        }
        text.push_str(&format!("ExitNodes {{{cc}}}\nStrictNodes 1\n"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_private_upstream_can_go_direct() {
        let config = tunnel("secret");
        assert_eq!(config["route"]["final"], "tor");
        #[cfg(windows)]
        assert_eq!(config["inbounds"][1]["interface_name"], ADAPTER);
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules.iter().filter(|r| r["outbound"] == "physical").count(),
            1
        );
        assert_eq!(rules[0]["inbound"], "upstream");
        assert_eq!(config["inbounds"][0]["users"][0]["password"], "secret");
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert_eq!(config["dns"]["servers"][0]["server_port"], 53053);
        assert!(
            rules
                .iter()
                .any(|r| r["network"] == "udp" && r["action"] == "reject")
        );
    }

    #[test]
    fn country_cannot_add_options() {
        assert!(tor("secret", Some("de\nUser root")).is_err());
        let config = tor("secret", Some("de")).unwrap();
        assert!(config.contains("ExitNodes {de}\nStrictNodes 1"));
        assert!(config.contains("Socks5ProxyPassword secret\n"));
    }
}
