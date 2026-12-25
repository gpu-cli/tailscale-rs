//! Direct UDP transport actor.
//!
//! This is an involved wrapper around a [`UdpSocket`] to make it function as an underlay transport.
//! Technically, it's actually two sockets, an IPv4 and an IPv6 (if available). Both are bound
//! to the unspecified address for their network type (`0.0.0.0` or `::`), and the socket to use to
//! send a packet is determined by its address type.
//!
//! The primary function of this actor is just to bridge UDP tx/rx to its dataplane queues. But
//! also, because it's the actor that holds the UDP socket(s) (and hence knows the ports each is
//! bound on), it's additionally responsible for reporting this node's UDP endpoints on the bus (the
//! control actor reports these to control, and the path discovery actor uses this to set its
//! `CallMeMaybe` endpoints). It just aggregates the netmon and stun discovered addresses to
//! (combining the netmon addresses with the local port) to make this report.
//!
//! No disco concerns are directly handled by this actor; these are done in [`disco`][crate::disco]
//! (incoming `CallMeMaybe` and `Ping`s from peers) and [`path_discoverer`][crate::path_discoverer]
//! (PD for outgoing traffic). Other parts of the system can trigger underlay packets to be sent
//! by this actor directly via [`dataplane::SendUnderlay`][crate::dataplane::SendUnderlay] (only to
//! be used when absolutely necessary, i.e. disco).

use std::{
    collections::HashMap,
    io,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use bytes::BytesMut;
use futures::Stream;
use futures_util::StreamExt;
use itertools::Itertools;
use kameo::{
    actor::ActorRef,
    message::{Context, Message, StreamMessage},
};
use tokio::{net::UdpSocket, sync::Mutex};
use tokio_stream::wrappers::UnboundedReceiverStream;
use ts_bart::RoutingTable;
use ts_control::{Endpoint, EndpointType};
use ts_dataplane::async_tokio::{FromUnderlay, ToUnderlay, Tx};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    dataplane::DataplaneActor,
    disco::SendDisco,
    env::Env,
    netmon,
    peer_tracker::{PeerDb, PeerState},
    stunner::StunAddress,
};

pub struct DirectActor {
    transport_id: UnderlayTransportId,

    sock4: Arc<MarkedSocket>,
    sock6: Option<Arc<MarkedSocket>>,

    tx: Tx<FromUnderlay>,

    peers: Arc<PeerDb>,

    stun_addr: Option<SocketAddr>,
    addrs_v4: Vec<Endpoint>,
    addrs_v6: Vec<Endpoint>,

    reachable: ts_bart::Table<()>,

    env: Env,
}

#[derive(Clone, Debug)]
pub struct NewEndpoints(pub Arc<[Endpoint]>);

struct UdpRx(io::Result<HashMap<SocketAddr, Vec<PacketMut>>>);
struct UdpTx(ToUnderlay);

impl DirectActor {
    async fn publish_endpoints(&self) -> Result<(), crate::Error> {
        self.env
            .publish(NewEndpoints(
                self.addrs_v4
                    .iter()
                    .copied()
                    .chain(self.addrs_v6.iter().copied())
                    .chain(self.stun_addr.into_iter().map(|addr| Endpoint {
                        endpoint: addr,
                        ty: EndpointType::Stun,
                    }))
                    .collect(),
            ))
            .await
    }

    fn sock(&self, ipv4: bool) -> Option<&MarkedSocket> {
        if ipv4 {
            Some(self.sock4.as_ref())
        } else {
            self.sock6.as_deref()
        }
    }
}

impl kameo::Actor for DirectActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (id, rx, tx) = env
            .ask::<DataplaneActor, _>(None, crate::dataplane::NewUnderlayTransport, true)
            .await?;

        let sock4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        ignore_icmp_unreachable(&sock4);
        let sock4 = Arc::new(MarkedSocket::new(sock4));
        tracing::debug!(transport_id = ?id, local_addr = %sock4.socket.local_addr().unwrap(), "direct udp4 socket bound");

        slf.attach_stream(udp_rx(sock4.clone()).boxed(), (), ());

        let sock6 = UdpSocket::bind("[::]:0").await.ok().map(|sock| {
            ignore_icmp_unreachable(&sock);
            Arc::new(MarkedSocket::new(sock))
        });
        if let Some(sock6) = sock6.as_ref() {
            tracing::debug!(transport_id = ?id, local_addr = %sock6.socket.local_addr().unwrap(), "direct udp6 socket bound");
            slf.attach_stream(udp_rx(sock6.clone()).boxed(), (), ());
        } else {
            tracing::debug!("could not bind ipv6 direct");
        }

        slf.attach_stream(UnboundedReceiverStream::new(rx).map(UdpTx), (), ());

        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<StunAddress>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<SendDisco>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            transport_id: id,
            sock4,
            sock6,
            env,
            peers: Default::default(),
            stun_addr: None,
            addrs_v4: vec![],
            addrs_v6: vec![],
            reachable: Default::default(),
            tx,
        })
    }
}

#[kameo::messages]
impl DirectActor {
    #[message]
    pub async fn send_stun(&self, buf: BytesMut, ep: SocketAddr) -> io::Result<()> {
        let sock = match (ep.is_ipv4(), self.sock6.as_deref()) {
            (true, _) => self.sock4.as_ref(),
            (false, Some(x)) => x,
            (false, None) => {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        };

        sock.send_to(&buf, ep, false).await
    }
}

/// A UDP socket that marks single datagrams as video for Wi-Fi's queues.
///
/// One socket sends everything, since a second one would have a port, and so a way through
/// NAT, of its own. The mark is the socket's, so it is changed between datagrams when the
/// next one differs; only the actor sends, one datagram at a time.
struct MarkedSocket {
    socket: UdpSocket,
    /// What the socket is set to, and whether setting it ever failed, after which every
    /// datagram goes unmarked.
    marked: Mutex<Option<bool>>,
}

impl MarkedSocket {
    fn new(socket: UdpSocket) -> Self {
        Self {
            socket,
            marked: Mutex::new(Some(false)),
        }
    }

    async fn send_to(&self, buf: &[u8], to: SocketAddr, marked: bool) -> io::Result<()> {
        let mut now = self.marked.lock().await;
        if now.is_some_and(|now| now != marked) {
            *now = match set_mark(&self.socket, to.is_ipv4(), marked) {
                Ok(()) => {
                    tracing::trace!(%to, marked, "changed the mark");
                    Some(marked)
                }
                Err(e) => {
                    tracing::debug!(error = %e, "could not mark datagrams; they go unmarked");
                    set_mark(&self.socket, to.is_ipv4(), false).ok();
                    None
                }
            };
        }
        // Held over the send, so no other datagram changes the mark under this one.
        self.socket.send_to(buf, to).await.map(|_| ())
    }
}

/// DSCP AF41, interactive video, where the header keeps it above the two ECN bits.
const VIDEO: u32 = 34 << 2;

/// Marks what `sock` sends next as video, or no longer.
fn set_mark(sock: &UdpSocket, ipv4: bool, marked: bool) -> io::Result<()> {
    let sock = socket2::SockRef::from(sock);
    #[cfg(target_vendor = "apple")]
    set_service_type(&sock, marked)?;
    let tos = if marked { VIDEO } else { 0 };
    if ipv4 {
        return sock.set_tos_v4(tos);
    }
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    return sock.set_tclass_v6(tos);
    // socket2 offers no IPv6 traffic class elsewhere. iOS has its service type above; on
    // Windows, IPv6 goes unmarked.
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    Ok(())
}

/// Apple's systems choose the Wi-Fi queue by this, not by the header.
#[cfg(target_vendor = "apple")]
fn set_service_type(sock: &socket2::Socket, marked: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // <sys/socket.h>
    const SO_NET_SERVICE_TYPE: libc::c_int = 0x1116;
    const NET_SERVICE_TYPE_BE: libc::c_int = 0;
    const NET_SERVICE_TYPE_RV: libc::c_int = 5;

    let kind = if marked {
        NET_SERVICE_TYPE_RV
    } else {
        NET_SERVICE_TYPE_BE
    };
    // SAFETY: the socket is open for the call, and the value is a live c_int of the size given.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NET_SERVICE_TYPE,
            (&raw const kind).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn udp_rx(sock: Arc<MarkedSocket>) -> impl Stream<Item = UdpRx> {
    let buf = BytesMut::zeroed(u16::MAX as usize);

    futures_util::stream::try_unfold((sock, buf), async |(sock, mut buf)| {
        let mut v = vec![];

        // Batch receive: wait until any packets are available from the socket, then try
        // to read as many as possible until we exhaust the underlying buffer and see a wouldblock.
        {
            let sock = &sock.socket;
            sock.readable().await?;

            recv_batch(&mut buf, &mut v, |buf| sock.try_recv_from(buf))?;
        };

        tracing::trace!(n_pkts = v.len(), "udp rx batch");

        Ok(Some((v.into_iter().into_group_map(), (sock, buf))))
    })
    .map(UdpRx)
}

/// Reads every datagram `try_recv_from` has ready into `v`, until it would block.
///
/// An unconnected UDP socket can report an ICMP port or host unreachable, caused by an
/// earlier send, as an error on a later receive: Windows does so as `WSAECONNRESET`
/// (`ConnectionReset`) unless `SIO_UDP_CONNRESET` is off, and other systems can report
/// `ConnectionRefused`. Such an error belongs to that earlier send, not to the socket, and
/// the datagrams queued behind it are still there, so it is skipped rather than returned: a
/// peer that went away must not end the receive stream or the runtime. At most
/// [`MOST_SKIPPED`] are skipped in one batch, which then ends with what it has read, so a
/// stream of them never holds the task in one poll.
fn recv_batch(
    buf: &mut BytesMut,
    v: &mut Vec<(SocketAddr, PacketMut)>,
    mut try_recv_from: impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
) -> io::Result<()> {
    // Required capacity to receive a UDP datagram. Any smaller and data may technically be dropped
    // with a large MTU or a large fragmented packet. We keep the buffer capacity topped off to this
    // size each time we try a receive in the loop below.
    const REQUIRED_CAPACITY: usize = u16::MAX as _;

    let mut skipped = 0;
    loop {
        if buf.len() < REQUIRED_CAPACITY {
            buf.resize(REQUIRED_CAPACITY, 0);
        }

        let (n, who) = match try_recv_from(buf) {
            Ok((n, who)) => (n, who),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                return Ok(());
            }
            Err(e) if is_earlier_send_unreachable(&e) => {
                tracing::debug!(error = %e, "udp receive: an earlier send was unreachable, skipped");
                skipped += 1;
                if skipped >= MOST_SKIPPED {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        let pkt_buf = buf.split_to(n);
        v.push((who, PacketMut::from(pkt_buf)));
    }
}

/// The most unreachable reports one receive batch skips before it ends.
const MOST_SKIPPED: usize = 64;

/// Whether a receive error reports an earlier send's ICMP unreachable (see [`recv_batch`]).
fn is_earlier_send_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
    )
}

/// Turns off Windows' report of an ICMP port unreachable as `WSAECONNRESET` on the next
/// receive (`SIO_UDP_CONNRESET`), which would otherwise interrupt a receive batch for each
/// peer port that has closed. [`recv_batch`] skips the error anyway, for systems and
/// sockets where this cannot be turned off.
#[cfg(windows)]
fn ignore_icmp_unreachable(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, WSAIoctl};

    let enable: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: the socket is open for the call, the input buffer is a live u32 of the size
    // given, no output buffer is passed, and the call is synchronous (no overlapped I/O).
    let rc = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as SOCKET,
            SIO_UDP_CONNRESET,
            (&raw const enable).cast(),
            size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc != 0 {
        tracing::debug!(
            error = %io::Error::last_os_error(),
            "could not turn off SIO_UDP_CONNRESET; unreachable reports are skipped on receive"
        );
    }
}

#[cfg(not(windows))]
fn ignore_icmp_unreachable(_sock: &UdpSocket) {}

impl Message<Arc<PeerState>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.peers = msg.peers.clone();
    }
}

impl Message<SendDisco> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        SendDisco { ep, buf }: SendDisco,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(ep) = ep.as_udp() else {
            return;
        };

        let Some(sock) = self.sock(ep.is_ipv4()) else {
            tracing::trace!(?ep, "can't send disco, no ipv6");
            return;
        };

        if let Err(e) = sock.send_to(&buf, ep, false).await {
            tracing::warn!(?ep, error = %e, "sending disco msg");
        } else {
            tracing::trace!(?ep, "sent disco msg");
        }
    }
}

const CGNAT_RANGE: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
const TS_IP6_ULA: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(v4),
        IpAddr::V6(v6) => TS_IP6_ULA.contains(v6),
    }
}

impl Message<Arc<netmon::State>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _ctx: &mut Context<Self, Self::Reply>) {
        self.addrs_v4.clear();
        self.addrs_v6.clear();
        self.reachable.clear();

        for (_id, addr) in msg.up_addrs() {
            let ip = addr.addr();

            let invalid = match ip {
                IpAddr::V4(v4) => {
                    v4.is_broadcast()
                        || v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_documentation()
                        || v4.is_multicast()
                }
                IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified() || v6.is_loopback(),
            };

            if invalid {
                continue;
            }

            // NOTE(npry): this might be overly defensive -- while it probably makes sense to avoid
            // nesting our traffic through a VPN tun device if possible, this does cut off a
            // potential connectivity path, and we don't actually know for sure that it's tailscale.
            // Notionally, it's better to connect through another tailnet (via tailscaled) or a
            // 3rd-party VPN than not at all, but it may also make debugging horrible and this is
            // likely an edge case, so skip for the time being.
            if is_tailscale(&ip) {
                continue;
            }

            let Some(port) = self
                .sock(ip.is_ipv4())
                .map(|x| x.socket.local_addr().unwrap().port())
            else {
                continue;
            };

            let sockaddr = SocketAddr::new(ip, port);

            let ty = match ip {
                IpAddr::V4(x) => {
                    if x.is_link_local() || x.is_private() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
                IpAddr::V6(x) => {
                    if x.is_unique_local() || x.is_unicast_link_local() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
            };

            let ep = Endpoint {
                ty,
                endpoint: sockaddr,
            };

            if ep.endpoint.is_ipv4() {
                self.addrs_v4.push(ep);
            } else if self.sock6.is_some() {
                self.addrs_v6.push(ep);
            }

            self.reachable.insert(addr, ());
        }

        self.publish_endpoints().await.unwrap()
    }
}

impl Message<StunAddress> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: StunAddress, _ctx: &mut Context<Self, Self::Reply>) {
        self.stun_addr = Some(msg.addr);
        self.publish_endpoints().await.unwrap()
    }
}

impl Message<StreamMessage<UdpTx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpTx, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (ep_info, pkts) = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp tx stream shut down, closing");
                ctx.stop();
                return;
            }
            _ => return,
        };

        if pkts.is_empty() {
            return;
        }

        let Some(addr) = ep_info.as_udp() else {
            tracing::warn!(?ep_info, "invalid endpoint info for udp direct");
            return;
        };

        let Some(sock) = self.sock(addr.is_ipv4()) else {
            tracing::debug!("trying to send ipv6 traffic without ipv6 connectivity");
            return;
        };

        tracing::trace!(?ep_info, selected_addr = %addr, n_pkts = pkts.len(), "udp tx batch");

        let on_link = self.reachable.contains(addr.ip());
        for pkt in pkts {
            let marked = on_link && pkt.expedited();
            if let Err(e) = sock.send_to(&pkt, addr, marked).await {
                tracing::error!(error = %e, "sending packet");
            }
        }
    }
}

impl Message<StreamMessage<UdpRx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpRx, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let msg = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp rx stream shut down, closing");
                return;
            }
            _ => return,
        };

        const ACCEPTABLE_ERR: &[io::ErrorKind] = {
            use io::ErrorKind::*;
            &[NetworkDown, NetworkUnreachable, HostUnreachable, TimedOut]
        };

        match msg {
            Ok(mp) => {
                for (ep, pkts) in mp {
                    tracing::trace!(who = %ep, n_pkts = pkts.len(), "udp rx batch (by sender)");

                    self.tx
                        .send((self.transport_id, DynEndpoint::udp(ep), pkts))
                        .unwrap();
                }
            }
            Err(e) if ACCEPTABLE_ERR.contains(&e.kind()) => {
                tracing::error!(error = %e, "udp receive error");
            }
            Err(e) => {
                tracing::error!(error = %e, "unrecoverable error, die");
                panic!()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, time::Duration};

    use super::*;

    /// A receive that reports an earlier send's unreachable between two datagrams reads both
    /// and returns no error.
    #[test]
    fn recv_batch_skips_an_earlier_sends_unreachable() {
        let from: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        let mut script: VecDeque<io::Result<&[u8]>> = VecDeque::from([
            Ok(&b"one"[..]),
            Err(io::Error::from(ErrorKind::ConnectionReset)),
            Err(io::Error::from(ErrorKind::ConnectionRefused)),
            Ok(&b"two"[..]),
            Err(io::Error::from(ErrorKind::WouldBlock)),
        ]);
        let mut buf = BytesMut::new();
        let mut v = vec![];

        recv_batch(&mut buf, &mut v, |out| {
            let pkt = script.pop_front().expect("read past the script")?;
            out[..pkt.len()].copy_from_slice(pkt);
            Ok((pkt.len(), from))
        })
        .expect("an unreachable report ends the batch");

        let got: Vec<Vec<u8>> = v.iter().map(|(_, p)| p.as_ref().to_vec()).collect();
        assert_eq!(got, [b"one".to_vec(), b"two".to_vec()]);
        assert!(script.is_empty());
    }

    /// A run of unreachable reports ends the batch after [`MOST_SKIPPED`], keeping what it
    /// read, rather than holding the task.
    #[test]
    fn recv_batch_bounds_the_reports_it_skips() {
        let from: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        let mut calls = 0;
        let mut buf = BytesMut::new();
        let mut v = vec![];
        recv_batch(&mut buf, &mut v, |out| {
            calls += 1;
            if calls == 1 {
                out[0] = 7;
                return Ok((1, from));
            }
            Err(io::Error::from(ErrorKind::ConnectionReset))
        })
        .unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(calls, 1 + MOST_SKIPPED);
    }

    /// Any other receive error still ends the batch.
    #[test]
    fn recv_batch_returns_other_errors() {
        let mut buf = BytesMut::new();
        let mut v = vec![];
        let err = recv_batch(&mut buf, &mut v, |_| {
            Err(io::Error::from(ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    fn closed_port() -> SocketAddr {
        let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        gone.local_addr().unwrap()
    }

    /// On a real socket, a send to a closed port and then a datagram from a live one yields
    /// the datagram, never an error. Windows reports the closed port as `WSAECONNRESET` on
    /// the next receive; the socket here keeps that report on, so the receive must skip it.
    #[tokio::test]
    async fn udp_rx_survives_a_send_to_a_closed_port() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();

        sock.send_to(b"hello?", closed_port()).await.unwrap();
        // Let the port unreachable arrive before the live datagram, so it is first in line.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        peer.send_to(b"live", addr).await.unwrap();

        let mut rx = std::pin::pin!(udp_rx(Arc::new(MarkedSocket::new(sock))));
        let got = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let UdpRx(batch) = rx.next().await.expect("the receive stream ended");
                let batch = batch.expect("receive error");
                if let Some(pkts) = batch.get(&peer_addr) {
                    return pkts[0].as_ref().to_vec();
                }
            }
        })
        .await
        .expect("no datagram");
        assert_eq!(got, b"live");
    }

    /// With the report turned off, a send to a closed port leaves nothing to receive.
    #[tokio::test]
    async fn ignore_icmp_unreachable_leaves_no_report() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ignore_icmp_unreachable(&sock);

        // A blocking receive, so the system is asked even when tokio sees no readiness.
        let sock = sock.into_std().unwrap();
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        sock.send_to(b"hello?", closed_port()).unwrap();

        let mut buf = [0u8; 16];
        let err = sock.recv_from(&mut buf).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{err}"
        );
    }

    /// Each datagram leaves with the mark it was sent with, whatever went before it.
    #[tokio::test]
    async fn a_mark_is_one_datagrams_alone() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = peer.local_addr().unwrap();
        let sock = MarkedSocket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let tos = || socket2::SockRef::from(&sock.socket).tos_v4().unwrap();

        for marked in [false, true, true, false, true] {
            sock.send_to(b"x", to, marked).await.unwrap();
            assert_eq!(tos(), if marked { VIDEO } else { 0 });
        }
    }

    /// A socket that once refused the mark still sends, and never asks again.
    #[tokio::test]
    async fn a_refused_mark_leaves_every_datagram_unmarked() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = peer.local_addr().unwrap();
        let sock = MarkedSocket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        *sock.marked.lock().await = None;

        sock.send_to(b"still here", to, true).await.unwrap();
        assert_eq!(socket2::SockRef::from(&sock.socket).tos_v4().unwrap(), 0);
        let mut buf = [0; 16];
        let (n, _) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"still here");
    }
}
