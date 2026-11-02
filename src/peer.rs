//! Who is on the other end of a connection.
//!
//! A unix socket says it directly (`SO_PEERCRED`). For loopback TCP the kernel's socket
//! table says which uid owns the client's end, the way identd did it.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};

use axum::{extract::connect_info::Connected, serve::IncomingStream};
use serde::Serialize;
use tokio::net::{TcpListener, UnixListener};

#[derive(Debug, Clone, Serialize)]
pub struct Peer {
    /// `None` when the owner of a TCP connection can't be found.
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

impl Peer {
    fn from_pid(uid: Option<u32>, pid: Option<i32>) -> Self {
        let exe = pid
            .and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
            .map(|p| p.display().to_string());
        Self { uid, pid, exe }
    }
}

impl Connected<IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        match stream.io().peer_cred() {
            Ok(cred) => Self::from_pid(Some(cred.uid()), cred.pid()),
            Err(_) => Self {
                uid: None,
                pid: None,
                exe: None,
            },
        }
    }
}

impl Connected<IncomingStream<'_, TcpListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        let remote = *stream.remote_addr();
        let Ok(local) = stream.io().local_addr() else {
            return Self {
                uid: None,
                pid: None,
                exe: None,
            };
        };
        match tcp_owner(remote, local) {
            Some((uid, inode)) => Self::from_pid(Some(uid), find_socket_pid(inode)),
            None => Self {
                uid: None,
                pid: None,
                exe: None,
            },
        }
    }
}

/// The uid and socket inode of the client end of a loopback TCP connection: the entry of
/// `/proc/net/tcp{,6}` whose local address is the client's and remote address is ours.
fn tcp_owner(client: SocketAddr, server: SocketAddr) -> Option<(u32, u64)> {
    let table = if client.is_ipv4() {
        "/proc/net/tcp"
    } else {
        "/proc/net/tcp6"
    };
    let text = std::fs::read_to_string(table).ok()?;
    find_tcp_owner(&text, client, server)
}

fn find_tcp_owner(table: &str, client: SocketAddr, server: SocketAddr) -> Option<(u32, u64)> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (local, remote, uid, inode) = (
            fields.get(1)?,
            fields.get(2)?,
            fields.get(7)?,
            fields.get(9)?,
        );
        (parse_addr(local)? == client && parse_addr(remote)? == server).then_some(())?;
        Some((uid.parse().ok()?, inode.parse().ok()?))
    })
}

/// `0100007F:1F90` (an address as the kernel's u32 words in host byte order, then the
/// port) as a socket address.
fn parse_addr(text: &str) -> Option<SocketAddr> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Vec<[u8; 4]> = (0..addr.len() / 8)
        .map(|i| {
            addr.get(i * 8..i * 8 + 8)
                .and_then(|w| u32::from_str_radix(w, 16).ok())
                .map(u32::to_ne_bytes)
        })
        .collect::<Option<_>>()?;
    let ip = match words.as_slice() {
        [w] => IpAddr::from(*w),
        [_, _, _, _] => {
            let mut bytes = [0u8; 16];
            for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(&words) {
                *chunk = *word;
            }
            IpAddr::from(bytes)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The process that has the socket open, for the audit log. Only the user's own
/// processes can be looked at, which are the ones that matter.
fn find_socket_pid(inode: u64) -> Option<i32> {
    let target = format!("socket:[{inode}]");
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let pid: i32 = entry.file_name().to_str()?.parse().ok()?;
            let fds =
                std::fs::read_dir(Path::new("/proc").join(entry.file_name()).join("fd")).ok()?;
            fds.flatten()
                .any(|fd| {
                    std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == target.as_str())
                })
                .then_some(pid)
        })
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1CAD 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0
   1: 0100007F:1CAD 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 20 4 30 10 -1
   2: 0100007F:D431 0100007F:1CAD 01 00000000:00000000 00:00000000 00000000  1001        0 333 1 0 20 4 30 10 -1
";

    #[test]
    fn parses_kernel_addresses() {
        assert_eq!(
            parse_addr("0100007F:1CAD"),
            Some("127.0.0.1:7341".parse().unwrap())
        );
        assert_eq!(
            parse_addr("00000000000000000000000001000000:1CAD"),
            Some("[::1]:7341".parse().unwrap())
        );
        assert_eq!(parse_addr("zz:1"), None);
    }

    #[test]
    fn finds_the_client_end() {
        let client: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let server: SocketAddr = "127.0.0.1:7341".parse().unwrap();
        assert_eq!(find_tcp_owner(TCP, client, server), Some((1001, 333)));
        assert_eq!(find_tcp_owner(TCP, server, client), Some((1000, 222)));
        assert_eq!(
            find_tcp_owner(TCP, "127.0.0.1:1".parse().unwrap(), server),
            None
        );
    }

    #[tokio::test]
    async fn identifies_own_tcp_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(server).await.unwrap();
        let (_conn, client) = listener.accept().await.unwrap();
        let (uid, inode) = tcp_owner(client, server).unwrap();
        assert_eq!(uid, nix::unistd::getuid().as_raw());
        assert_eq!(
            find_socket_pid(inode),
            Some(i32::try_from(std::process::id()).unwrap())
        );
    }
}
