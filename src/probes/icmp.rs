//! ICMP echo through the `surge-ping` crate.
//!
//! Unprivileged ping sockets (`SOCK_DGRAM`, governed by the `net.ipv4.ping_group_range` sysctl on
//! Linux) are tried first so the node needs no extra privileges; a raw socket, which needs
//! `CAP_NET_RAW`, is the fallback.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use socket2::Type as SocketType;
use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence, SurgeError};

use super::{EchoOutcome, Prober, failure_code};
use crate::policy::is_public;
use crate::protocol::{Capabilities, error_code};

/// Fixed payload: 56 bytes, like the classic `ping`. Never configurable.
const PAYLOAD: [u8; 56] = [0x69; 56];

pub struct IcmpProber {
    v4: Option<Client>,
    v6: Option<Client>,
}

fn client_for(kind: ICMP) -> Option<Client> {
    for socket_type in [SocketType::DGRAM, SocketType::RAW] {
        let config = Config::builder()
            .kind(kind)
            .sock_type_hint(socket_type)
            .build();
        match Client::new(&config) {
            Ok(client) => return Some(client),
            Err(error) => tracing::debug!(?kind, ?socket_type, %error, "ICMP socket unavailable"),
        }
    }
    None
}

/// The address this host would reach the public internet from over this IP version, or `None`
/// without a route. Connecting a UDP socket performs the route lookup without sending a packet.
fn source_address(v6: bool) -> Option<IpAddr> {
    let (bind, probe): (SocketAddr, SocketAddr) = if v6 {
        (
            "[::]:0".parse().unwrap(),
            "[2001:4860:4860::8888]:53".parse().unwrap(),
        )
    } else {
        ("0.0.0.0:0".parse().unwrap(), "8.8.8.8:53".parse().unwrap())
    };
    UdpSocket::bind(bind)
        .and_then(|socket| {
            socket.connect(probe)?;
            socket.local_addr()
        })
        .ok()
        .map(|address| address.ip())
}

/// [`source_address`] when it is a public one. Behind NAT an IPv4 source address is private and
/// says nothing about the address the world sees, so nothing is better than it.
pub fn public_source_address(v6: bool) -> Option<IpAddr> {
    source_address(v6).filter(|ip| is_public(*ip))
}

fn has_route(v6: bool) -> bool {
    source_address(v6).is_some()
}

impl IcmpProber {
    pub fn new() -> Self {
        Self {
            v4: client_for(ICMP::V4),
            v6: client_for(ICMP::V6),
        }
    }

    /// What this node can actually do, checked rather than assumed: the sockets can be opened
    /// *and* there is a route for that IP version. With no ICMP socket at all, `ping` is not
    /// offered and the route alone decides the IP versions: the other kinds need no ICMP, and the
    /// backend gives nothing to a node that has neither version.
    pub fn capabilities(&self) -> Capabilities {
        let icmp = self.has_any_socket();
        Capabilities {
            kinds: if icmp { vec!["ping".into()] } else { vec![] },
            ipv4: (self.v4.is_some() || !icmp) && has_route(false),
            ipv6: (self.v6.is_some() || !icmp) && has_route(true),
        }
    }

    pub fn has_any_socket(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }
}

impl Default for IcmpProber {
    fn default() -> Self {
        Self::new()
    }
}

impl Prober for IcmpProber {
    async fn echo(&self, ip: IpAddr, ident: u16, seq: u16, timeout: Duration) -> EchoOutcome {
        let client = match ip {
            IpAddr::V4(_) => self.v4.as_ref(),
            IpAddr::V6(_) => self.v6.as_ref(),
        };
        let Some(client) = client else {
            return EchoOutcome::Failed(error_code::PERMISSION_DENIED);
        };
        let mut pinger = client.pinger(ip, PingIdentifier(ident)).await;
        pinger.timeout(timeout);
        match pinger.ping(PingSequence(seq), &PAYLOAD).await {
            Ok((_packet, rtt)) => EchoOutcome::Reply(rtt),
            Err(SurgeError::Timeout { .. }) => EchoOutcome::Timeout,
            Err(SurgeError::IOError(error)) => EchoOutcome::Failed(failure_code(&error)),
            Err(error) => {
                tracing::debug!(%error, "echo failed");
                EchoOutcome::Failed(error_code::INTERNAL_ERROR)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_icmp_sockets_ping_is_not_offered_but_the_ip_versions_are() {
        let capabilities = IcmpProber { v4: None, v6: None }.capabilities();
        assert!(capabilities.kinds.is_empty());
        assert_eq!(capabilities.ipv4, has_route(false));
        assert_eq!(capabilities.ipv6, has_route(true));
    }
}
