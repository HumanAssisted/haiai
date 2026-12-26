//! Which addresses a check of a public web site may connect to.
//!
//! The domain of an agent comes from its configuration or from an argument. The
//! name servers of that domain choose the address, so without this rule they
//! could point the request at a service inside the network of the user.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Address ranges that the public Internet does not use, or not for one server
/// (IANA IPv4 Special-Purpose Address Registry, and multicast).
const IPV4_SPECIAL: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

/// Of IPv6, only this range is given out for public use.
const IPV6_PUBLIC: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The parts of [`IPV6_PUBLIC`] with another purpose: protocol assignments,
/// examples, and 6to4, which carries an IPv4 address of anybody's choice.
const IPV6_SPECIAL: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// IPv6 forms of an IPv4 address: mapped (RFC 4291), and translated by networks
/// that have only IPv6 (RFC 6052). The IPv4 address decides.
const IPV6_WITH_IPV4: &[Ipv6Addr] = &[
    Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
    Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
];

/// Whether the public Internet leads to this address.
pub(crate) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let in_range = |(start, length): &(Ipv4Addr, u32)| {
                (address.to_bits() ^ start.to_bits()) >> (32 - length) == 0
            };
            !IPV4_SPECIAL.iter().any(in_range)
        }
        IpAddr::V6(address) => {
            let in_range = |(start, length): &(Ipv6Addr, u32)| {
                (address.to_bits() ^ start.to_bits()) >> (128 - length) == 0
            };
            if IPV6_WITH_IPV4.iter().any(|start| in_range(&(*start, 96))) {
                return is_public(Ipv4Addr::from_bits(address.to_bits() as u32).into());
            }
            in_range(&IPV6_PUBLIC) && !IPV6_SPECIAL.iter().any(in_range)
        }
    }
}

/// Why no connection was made.
#[derive(Debug)]
pub(crate) struct NotPublic(pub(crate) IpAddr);

impl fmt::Display for NotPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the domain leads to {}, which is not an address of the public Internet",
            self.0
        )
    }
}

impl Error for NotPublic {}

/// The resolver of the machine, for a client that connects to public addresses
/// only. The client asks it for every connection and uses what it returns, so
/// a later answer of the name servers cannot lead elsewhere.
pub(crate) struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(public_only(found.collect())?)
        })
    }
}

fn public_only(found: Vec<SocketAddr>) -> Result<Addrs, NotPublic> {
    let first = found.first().copied();
    let mut public = found
        .into_iter()
        .filter(|address| is_public(address.ip()))
        .peekable();
    match first {
        Some(first) if public.peek().is_none() => Err(NotPublic(first.ip())),
        _ => Ok(Box::new(public)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_public_internet_is_public() {
        for address in [
            "8.8.8.8",
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2003::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(address.parse().unwrap()), "{address}");
        }
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::808:808",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "3fff::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn only_public_addresses_of_a_name_are_used() {
        let address = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 0);
        let (public, private) = (address("8.8.8.8"), address("10.0.0.1"));
        let used = public_only(vec![private, public]).ok().unwrap();
        assert_eq!(used.collect::<Vec<_>>(), [public]);
        let refused = public_only(vec![private]).err().unwrap();
        assert!(refused.to_string().contains("10.0.0.1"), "{refused}");
        assert_eq!(public_only(Vec::new()).ok().unwrap().count(), 0);
    }

    #[tokio::test]
    async fn this_machine_is_not_public() {
        let name = "localhost".parse().unwrap();
        let refused = PublicOnly.resolve(name).await.err().unwrap();
        assert!(refused.downcast_ref::<NotPublic>().is_some(), "{refused}");
    }
}
