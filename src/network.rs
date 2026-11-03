//! Hints for network errors: when an upstream or database that fails to connect is reached
//! through a network the config names (like a VPN, whose addresses are in
//! 10.20.0.0/16), the error says so and what the user has to do, so the agent can ask.

use std::{fmt, net::IpAddr, str::FromStr};

use serde::{Deserialize, Deserializer, de};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Shown in errors, like "Example VPN".
    pub name: String,
    /// The addresses of the network, like `10.20.0.0/16`.
    pub cidrs: Vec<Cidr>,
    /// What the user has to do when connections through it fail.
    pub hint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (net, prefix) = s.split_once('/').unwrap_or((s, ""));
        let net: IpAddr = net
            .parse()
            .map_err(|_| format!("\"{s}\" is not an address or network"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = if prefix.is_empty() {
            max
        } else {
            prefix
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("\"{s}\" has a bad prefix length"))?
        };
        Ok(Self { net, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(de::Error::custom)
    }
}

#[derive(Debug, Default)]
pub struct Networks(Vec<Network>);

impl Networks {
    pub fn new(networks: Vec<Network>) -> Self {
        Self(networks)
    }

    /// The hint for the first configured network one of `ips` is in, if any.
    pub fn hint(&self, host: &str, ips: &[IpAddr]) -> Option<String> {
        self.0.iter().find_map(|n| {
            let ip = ips
                .iter()
                .find(|ip| n.cidrs.iter().any(|c| c.contains(**ip)))?;
            Some(format!(
                "{host} ({ip}) is reached through {}: {}",
                n.name, n.hint
            ))
        })
    }

    /// Like [`Networks::hint`], resolving `host` first.
    pub async fn hint_for(&self, host: &str, port: u16) -> Option<String> {
        if self.0.is_empty() {
            return None;
        }
        let ips: Vec<IpAddr> = tokio::net::lookup_host((host, port))
            .await
            .ok()?
            .map(|a| a.ip())
            .collect();
        self.hint(host, &ips)
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn matches_addresses_in_its_networks_only() {
        let vpn: Cidr = "10.20.0.0/16".parse().unwrap();
        assert!(vpn.contains("10.20.1.14".parse().unwrap()));
        assert!(!vpn.contains("10.21.0.1".parse().unwrap()));
        assert!(!vpn.contains("::1".parse().unwrap()));
        let one: Cidr = "10.1.2.3".parse().unwrap();
        assert!(one.contains("10.1.2.3".parse().unwrap()));
        assert!(!one.contains("10.1.2.4".parse().unwrap()));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        let v6: Cidr = "fc00::/7".parse().unwrap();
        assert!(v6.contains("fc00::6440:1".parse().unwrap()));
        assert!("10.20.0.0/33".parse::<Cidr>().is_err());
        assert!("vpn".parse::<Cidr>().is_err());
    }

    #[test]
    fn hints_only_for_addresses_in_a_network() {
        let networks = Networks::new(vec![Network {
            name: "VPN".into(),
            cidrs: vec!["10.20.0.0/16".parse().unwrap()],
            hint: "sign in again".into(),
        }]);
        assert_eq!(
            networks.hint(
                "ci.example",
                &["192.0.2.1".parse().unwrap(), "10.20.1.14".parse().unwrap()]
            ),
            Some("ci.example (10.20.1.14) is reached through VPN: sign in again".into())
        );
        assert_eq!(
            networks.hint("example.com", &["192.0.2.1".parse().unwrap()]),
            None
        );
    }
}
