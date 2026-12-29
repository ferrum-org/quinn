use std::{
    convert::TryInto,
    iter, mem,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use assert_matches::assert_matches;
#[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
use aws_lc_rs::hmac;
use bytes::{Bytes, BytesMut};
use hex_literal::hex;
use rand::Rng;
#[cfg(feature = "ring")]
use ring::hmac;
#[cfg(all(feature = "rustls-aws-lc-rs", not(feature = "rustls-ring")))]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "rustls-ring")]
use rustls::crypto::ring::default_provider;
use rustls::{
    AlertDescription, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use tracing::info;

use super::*;
use crate::{
    Duration, Instant,
    cid_generator::{ConnectionIdGenerator, RandomConnectionIdGenerator},
    crypto::rustls::QuicServerConfig,
    frame::FrameStruct,
    transport_parameters::TransportParameters,
};
mod receive_budget;
mod util;
use util::*;

mod chrome;
mod token;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

// Enable this if you want to run these tests in the browser.
// Unfortunately it's either-or: Enable this and you can run in the browser, disable to run in nodejs.
// #[cfg(all(target_family = "wasm", target_os = "unknown"))]
// wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

#[test]
fn pending_incoming_survives_server_config_change() {
    let _guard = subscribe();
    let replacement = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "replacement-only".into(),
    ])));
    for replacement in [None, Some(Arc::new(replacement))] {
        let mut pair = Pair::default();
        let client_ch = pair.begin_connect(client_config());
        pair.drive_client();
        let (received, ecn, data) = pair.server.inbound.pop_front().unwrap();
        let mut response = Vec::new();
        let Some(DatagramEvent::NewConnection(incoming)) = pair.server.handle(
            received,
            pair.client.addr,
            None,
            ecn,
            data.clone(),
            &mut response,
        ) else {
            panic!("expected an incoming connection");
        };

        pair.server.set_server_config(replacement);
        // Retransmitted Initials must still be buffered after the configuration changes.
        assert!(
            pair.server
                .handle(received, pair.client.addr, None, ecn, data, &mut response)
                .is_none()
        );
        let server_ch = pair.server.try_accept(incoming, pair.time).unwrap();
        pair.drive();
        for (endpoint, ch) in [(&mut pair.client, client_ch), (&mut pair.server, server_ch)] {
            let conn = endpoint.connections.get_mut(&ch).unwrap();
            assert!(
                std::iter::from_fn(|| conn.poll()).any(|event| matches!(event, Event::Connected))
            );
        }
    }
}

#[test]
fn pending_incoming_can_retry_after_disabling_server() {
    let _guard = subscribe();
    let config = server_config();
    let mut pair = Pair::new(Default::default(), config.clone());
    pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehavior::Wait);
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive_incoming(pair.time, pair.client.addr);
    let incoming = pair.server.waiting_incoming.pop().unwrap();

    pair.server.set_server_config(None);
    pair.server.retry(incoming);
    pair.server.set_server_config(Some(Arc::new(config)));
    pair.server.handle_incoming = Box::new(|incoming| {
        assert!(incoming.remote_address_validated());
        IncomingConnectionBehavior::Accept
    });
    pair.drive();
    pair.server.assert_accept();
    assert!(
        std::iter::from_fn(|| pair.client_conn_mut(client_ch).poll())
            .any(|event| matches!(event, Event::Connected))
    );
}

#[test]
fn version_negotiate_server() {
    let _guard = subscribe();
    let client_addr = "[::2]:7890".parse().unwrap();
    let mut server = Endpoint::new(
        Default::default(),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let now = Instant::now();
    let mut buf = Vec::with_capacity(server.config().get_max_udp_payload_size() as usize);
    // Long-header packet with reserved version number
    let header = hex!("80 0a1a2a3a 04 00000000 04 00000000 00");

    // RFC 9000 §5.2.2: packets too small to initiate a connection are dropped
    let event = server.handle(now, client_addr, None, None, header[..].into(), &mut buf);
    assert!(event.is_none());
    assert!(buf.is_empty());

    let mut packet = header.to_vec();
    packet.resize(MIN_INITIAL_SIZE as usize, 0);
    let event = server.handle(now, client_addr, None, None, packet[..].into(), &mut buf);
    let Some(DatagramEvent::Response(Transmit { .. })) = event else {
        panic!("expected a response");
    };

    assert_ne!(buf[0] & 0x80, 0);
    assert_eq!(&buf[1..15], hex!("00000000 04 00000000 04 00000000"));
    assert!(buf[15..].chunks(4).any(|x| {
        DEFAULT_SUPPORTED_VERSIONS.contains(&u32::from_be_bytes(x.try_into().unwrap()))
    }));
}

#[test]
fn version_negotiate_client() {
    let _guard = subscribe();
    let server_addr = "[::2]:7890".parse().unwrap();
    // Configure client to use empty CIDs so we can easily hardcode a server version negotiation
    // packet
    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(RandomConnectionIdGenerator::new(0));
    let mut client = Endpoint::new(
        Arc::new(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..Default::default()
        }),
        None,
        true,
        None,
    );
    let (_, mut client_ch) = client
        .connect(Instant::now(), client_config(), server_addr, "localhost")
        .unwrap();
    let now = Instant::now();
    let mut buf = Vec::with_capacity(client.config().get_max_udp_payload_size() as usize);
    let opt_event = client.handle(
        now,
        server_addr,
        None,
        None,
        // Version negotiation packet for reserved version, with empty DCID
        hex!(
            "80 00000000 00 04 00000000
             0a1a2a3a"
        )[..]
            .into(),
        &mut buf,
    );
    if let Some(DatagramEvent::ConnectionEvent(_, event)) = opt_event {
        client_ch.handle_event(event);
    }
    assert_matches!(
        client_ch.poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::VersionMismatch,
        })
    );
}

/// XRAY-PATCH 24: whether a datagram holds a short-header (1-RTT) packet.
fn has_short_header(mut datagram: &[u8]) -> bool {
    fn varint(b: &[u8]) -> (u64, usize) {
        let len = 1 << (b[0] >> 6);
        let mut v = (b[0] & 0x3f) as u64;
        for x in &b[1..len] {
            v = v << 8 | *x as u64;
        }
        (v, len)
    }
    while !datagram.is_empty() {
        if datagram[0] & 0x80 == 0 {
            return true;
        }
        let ty = (datagram[0] >> 4) & 3;
        let mut i = 5;
        i += 1 + datagram[i] as usize;
        i += 1 + datagram[i] as usize;
        if ty == 0 {
            let (token, n) = varint(&datagram[i..]);
            i += n + token as usize;
        }
        let (len, n) = varint(&datagram[i..]);
        datagram = &datagram[i + n + len as usize..];
    }
    false
}

/// XRAY-PATCH 24: a server shaped like nginx sends nothing 1-RTT before
/// the client's Finished, never marks ECN and never reports it (so the
/// client stops marking); quinn's own server does all three.
#[test]
fn nginx_server_sends_no_half_rtt_data_and_no_ecn() {
    let _guard = subscribe();
    for shape in [ServerShape::Quinn, ServerShape::Nginx] {
        let mut cfg = server_config();
        let mut transport = TransportConfig::default();
        transport.server_shape(shape);
        cfg.transport = Arc::new(transport);
        let mut pair = Pair::new(Default::default(), cfg);
        let client_ch = pair.begin_connect(client_config());
        pair.drive_client();
        pair.server.drive(pair.time, pair.client.addr);
        let first = &pair.server.outbound;
        let half_rtt = first.iter().any(|(_, bytes)| has_short_header(bytes));
        let marked = first.iter().any(|(transmit, _)| transmit.ecn.is_some());
        // XRAY-PATCH 31: long-header datagrams are Not-ECT, as from quic-go
        assert!(
            first
                .iter()
                .all(|(transmit, bytes)| bytes[0] & 0x80 == 0 || transmit.ecn.is_none()),
            "{shape:?}"
        );
        let nginx = shape == ServerShape::Nginx;
        assert_eq!(
            half_rtt, !nginx,
            "{shape:?}: 1-RTT before the client's Finished"
        );
        assert_eq!(marked, !nginx, "{shape:?}: ECN marks");
        pair.drive();
        let server_ch = pair.server.assert_accept();
        let s = pair
            .client_conn_mut(client_ch)
            .streams()
            .open(Dir::Uni)
            .unwrap();
        pair.client_send(client_ch, s).write(b"hello").unwrap();
        pair.drive();
        assert_eq!(
            pair.client_conn_mut(client_ch).using_ecn(),
            !nginx,
            "{shape:?}"
        );
        let _ = server_ch;
    }
}

/// XRAY-PATCH 24: the length fields of a datagram's long-header packets
/// whose length is under 64, as (length, encoded size).
fn small_long_header_lengths(mut datagram: &[u8]) -> Vec<(u64, usize)> {
    fn varint(b: &[u8]) -> (u64, usize) {
        let len = 1 << (b[0] >> 6);
        let mut v = (b[0] & 0x3f) as u64;
        for x in &b[1..len] {
            v = v << 8 | *x as u64;
        }
        (v, len)
    }
    let mut small = Vec::new();
    while !datagram.is_empty() && datagram[0] & 0x80 != 0 {
        let ty = (datagram[0] >> 4) & 3;
        let mut i = 5;
        i += 1 + datagram[i] as usize;
        i += 1 + datagram[i] as usize;
        if ty == 0 {
            let (token, n) = varint(&datagram[i..]);
            i += n + token as usize;
        }
        let (len, n) = varint(&datagram[i..]);
        if len < 64 {
            small.push((len, n));
        }
        datagram = &datagram[i + n + len as usize..];
    }
    small
}

/// XRAY-PATCH 24: nginx writes a small long-header packet's length in one
/// byte, quinn in two: the ACK-only Initial a server sends for the first
/// half of a two-packet hello.
#[test]
fn nginx_server_writes_small_lengths_in_one_byte() {
    let _guard = subscribe();
    // Long ALPN names make the hello take two packets.
    let mut alpn: Vec<Vec<u8>> = (0..7u8).map(|i| vec![b'a' + i; 230]).collect();
    alpn.push(b"h3".to_vec());
    for shape in [ServerShape::Quinn, ServerShape::Nginx] {
        let mut cfg = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn.clone())));
        let mut transport = TransportConfig::default();
        transport.server_shape(shape);
        cfg.transport = Arc::new(transport);
        let mut pair = firefox_pair(cfg);
        pair.begin_connect(firefox_client_config(Some(alpn.clone())));
        pair.drive_client();
        let second = pair.server.inbound.pop_back().expect("a two-packet hello");
        pair.server.drive(pair.time, pair.client.addr);
        let small: Vec<_> = (pair.server.outbound.iter())
            .flat_map(|(_, bytes)| small_long_header_lengths(bytes))
            .collect();
        assert!(!small.is_empty(), "{shape:?}: an ACK-only Initial");
        let one_byte = shape == ServerShape::Nginx;
        for (len, size) in small {
            assert_eq!(
                size,
                if one_byte { 1 } else { 2 },
                "{shape:?}: length {len}"
            );
        }
        pair.server.inbound.push_back(second);
        pair.drive();
        pair.server.assert_accept();
    }
}

/// XRAY-PATCH 26: the destination connection ID (`len` bytes) of a
/// datagram's short-header packet, if it has one.
fn short_header_dcid(mut datagram: &[u8], len: usize) -> Option<&[u8]> {
    use crate::coding::Codec;
    while datagram.first()? & 0x80 != 0 {
        let ty = (datagram[0] >> 4) & 3;
        let mut rest = &datagram[5..];
        for _ in 0..2 {
            rest = &rest[1 + rest[0] as usize..];
        }
        if ty == 0 {
            let token = VarInt::decode(&mut rest).unwrap().into_inner();
            rest = &rest[token as usize..];
        }
        let length = VarInt::decode(&mut rest).unwrap().into_inner();
        datagram = &rest[length as usize..];
    }
    Some(&datagram[1..1 + len])
}

/// XRAY-PATCH 26: a pair whose server has `shape`, its client (`config`,
/// `cid_len`-byte connection IDs) connecting; with the client's Initial
/// source connection ID.
fn begin_connect_to_shape(
    shape: ServerShape,
    config: ClientConfig,
    cid_len: usize,
) -> (Pair, ConnectionHandle, Vec<u8>) {
    let mut cfg = server_config();
    let mut transport = TransportConfig::default();
    transport.server_shape(shape);
    cfg.transport = Arc::new(transport);
    let server = Endpoint::new(Default::default(), Some(Arc::new(cfg)), true, None);
    let mut endpoint = EndpointConfig::default();
    endpoint.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(cid_len)));
    let client = Endpoint::new(Arc::new(endpoint), None, true, None);
    let mut pair = Pair::new_from_endpoint(client, server);
    let client_ch = pair.begin_connect(config);
    pair.drive_client();
    let initial = &pair.server.inbound.front().unwrap().2;
    let scid = &initial[6 + initial[5] as usize..];
    let scid = scid[1..1 + scid[0] as usize].to_vec();
    assert_eq!(scid.len(), cid_len);
    (pair, client_ch, scid)
}

/// XRAY-PATCH 26: clients that issue connection IDs: quinn's (8 bytes),
/// quic-go's (`disableChromeParrot`, 4 bytes) and Firefox's (3 bytes).
fn clients_with_cids() -> [(&'static str, ClientConfig, usize); 3] {
    let mut quic_go = TransportConfig::default();
    quic_go.client_shape(ClientShape::QuicGo);
    let mut quic_go_config = client_config();
    quic_go_config.transport_config(Arc::new(quic_go));
    [
        ("quinn", client_config(), 8),
        ("quic-go", quic_go_config, 4),
        ("firefox", firefox_client_config(None), 3),
    ]
}

/// XRAY-PATCH 26: drives the pair; returns the destination connection IDs
/// of the server's short-header packets in the order sent.
fn drive_for_server_dcids(pair: &mut Pair, len: usize) -> Vec<Vec<u8>> {
    let mut dcids = Vec::new();
    loop {
        let more = pair.step();
        for (_, _, datagram) in &pair.client.inbound {
            dcids.extend(short_header_dcid(datagram, len).map(<[u8]>::to_vec));
        }
        if !more {
            return dcids;
        }
    }
}

/// XRAY-PATCH 26: a server shaped like nginx keeps sending to the client's
/// Initial source connection ID after the client's NEW_CONNECTION_ID
/// (retire_prior_to 0) and retires nothing; quinn's own server switches to
/// the new ID at once and retires the Initial one.
#[test]
fn nginx_server_keeps_the_client_initial_cid() {
    let _guard = subscribe();
    for shape in [ServerShape::Quinn, ServerShape::Nginx] {
        for (name, config, cid_len) in clients_with_cids() {
            let what = format!("{shape:?}, {name} client");
            let (mut pair, client_ch, scid) = begin_connect_to_shape(shape, config, cid_len);
            let mut dcids = drive_for_server_dcids(&mut pair, cid_len);
            let server_ch = pair.server.assert_accept();
            pair.server_conn_mut(server_ch).ping();
            let after_ping = drive_for_server_dcids(&mut pair, cid_len);
            assert!(!after_ping.is_empty(), "{what}: the PING");
            dcids.extend(after_ping);
            let nginx = shape == ServerShape::Nginx;
            let server = pair.server_conn_mut(server_ch);
            assert!(server.stats().frame_rx.new_connection_id > 0, "{what}");
            assert_eq!(server.active_rem_cid_seq(), !nginx as u64, "{what}");
            assert_eq!(dcids.last() == Some(&scid), nginx, "{what}: {dcids:x?}");
            if nginx {
                assert!(dcids.iter().all(|dcid| *dcid == scid), "{what}: {dcids:x?}");
            }
            let client = pair.client_conn_mut(client_ch);
            let retired = client.stats().frame_rx.retire_connection_id;
            assert_eq!(retired, !nginx as u64, "{what}");
            assert!(!client.is_closed(), "{what}");
        }
    }
}

/// XRAY-PATCH 30: to a client whose one Initial is 1252 bytes, a server
/// shaped like nginx sends exactly 3x that before the address is validated,
/// the last datagram cut short (nginx: 1200, 1200, 1200, 156); quinn's own
/// sends whole datagrams past the limit. The certificate makes the flight
/// larger than the limit.
#[test]
fn nginx_server_sends_exactly_three_times_to_an_unvalidated_address() {
    let _guard = subscribe();
    let (cert, key) = big_cert_and_key();
    for shape in [ServerShape::Quinn, ServerShape::Nginx] {
        let mut cfg = server_config_with_cert(cert.clone(), key.clone_key());
        let mut transport = TransportConfig::default();
        transport.server_shape(shape);
        cfg.transport = Arc::new(transport);
        let mut pair = Pair::new(Default::default(), cfg);
        pair.begin_connect(firefox_client_config(None));
        pair.drive_client();
        let received: Vec<usize> = pair
            .server
            .inbound
            .iter()
            .map(|(_, _, d)| d.len())
            .collect();
        assert_eq!(received, [1252], "{shape:?}: the client's Initial");
        pair.server.drive(pair.time, pair.client.addr);
        let sent: Vec<usize> = pair.server.outbound.iter().map(|(_, d)| d.len()).collect();
        let total: usize = sent.iter().sum();
        match shape {
            ServerShape::Nginx => assert_eq!(sent, [1200, 1200, 1200, 156], "{shape:?}"),
            _ => assert!(total > 3 * 1252, "{shape:?}: {sent:?}"),
        }
    }
}

/// XRAY-PATCH 30: the datagram cut to the anti-amplification limit of a new
/// client address carries a PATH_CHALLENGE, which asks for padding to 1200
/// bytes. Its STREAM frame may have no length and reach to the packet's end,
/// so padding would arrive as stream data.
#[test]
fn a_datagram_cut_to_the_limit_is_not_padded_into_stream_data() {
    let _guard = subscribe();
    let (mut zeros, mut excess) = (0, 0);
    for size in 1..100 {
        let mut cfg = server_config();
        let mut transport = TransportConfig::default();
        transport.server_shape(ServerShape::Nginx);
        cfg.transport = Arc::new(transport);
        let mut pair = Pair::new(Default::default(), cfg);
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
        pair.client_send(client_ch, s).write(b"get").unwrap();
        pair.drive();
        pair.client
            .addr
            .set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
        pair.client_send(client_ch, s)
            .write(&vec![1; size])
            .unwrap();
        pair.drive_client();
        let data = vec![0xAB; 20_000];
        assert_eq!(
            pair.server_send(server_ch, s).write(&data).unwrap(),
            data.len()
        );
        let received: usize = pair.server.inbound.iter().map(|(_, _, d)| d.len()).sum();
        pair.server.drive(pair.time, pair.client.addr);
        let sent: usize = (pair.server.outbound.iter())
            .filter(|(transmit, _)| transmit.destination == pair.client.addr)
            .map(|(_, d)| d.len())
            .sum();
        excess = excess.max(sent.saturating_sub(3 * received));
        pair.drive();
        let mut recv = pair.client_recv(client_ch, s);
        let mut chunks = recv.read(true).unwrap();
        let mut got = Vec::new();
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            got.extend_from_slice(&chunk.bytes);
        }
        let _ = chunks.finalize();
        assert_eq!(got.len(), data.len());
        zeros = zeros.max(got.iter().filter(|b| **b == 0).count());
    }
    assert_eq!((zeros, excess), (0, 0), "zeros, bytes past the limit");
}

/// XRAY-PATCH 28: the first byte of a datagram's short-header packet.
fn short_header_first_byte(mut datagram: &[u8]) -> Option<u8> {
    use crate::coding::Codec;
    while datagram.first()? & 0x80 != 0 {
        let ty = (datagram[0] >> 4) & 3;
        let mut rest = &datagram[5..];
        for _ in 0..2 {
            rest = &rest[1 + rest[0] as usize..];
        }
        if ty == 0 {
            let token = VarInt::decode(&mut rest).unwrap().into_inner();
            rest = &rest[token as usize..];
        }
        let length = VarInt::decode(&mut rest).unwrap().into_inner();
        datagram = &rest[length as usize..];
    }
    datagram.first().copied()
}

/// XRAY-PATCH 28: the spin bits of the short-header packets each side sends
/// while both upload, as (client's, server's). XRAY-PATCH 32: neither side
/// clears the fixed bit, though quinn's endpoints both offer `grease_quic_bit`.
fn spin_bits(shape: ServerShape, config: ClientConfig) -> (Vec<bool>, Vec<bool>) {
    let mut cfg = server_config();
    let mut transport = TransportConfig::default();
    transport.server_shape(shape);
    cfg.transport = Arc::new(transport);
    let mut pair = Pair::new(Default::default(), cfg);
    let client_ch = pair.begin_connect(config);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(&[0; 300_000]).unwrap();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(&[0; 300_000]).unwrap();
    let spin = |datagram: &[u8]| {
        short_header_first_byte(datagram).map(|b| {
            assert!(b & 0x40 != 0, "a greased fixed bit");
            b & 0x20 != 0
        })
    };
    let (mut client, mut server) = (Vec::new(), Vec::new());
    // `Pair::step`, reading each side's datagrams before the other takes them
    loop {
        let queued = pair.server.inbound.len();
        pair.drive_client();
        client.extend(
            pair.server
                .inbound
                .iter()
                .skip(queued)
                .filter_map(|d| spin(&d.2)),
        );
        let queued = pair.client.inbound.len();
        pair.drive_server();
        server.extend(
            pair.client
                .inbound
                .iter()
                .skip(queued)
                .filter_map(|d| spin(&d.2)),
        );
        if pair.client.is_idle() && pair.server.is_idle() {
            return (client, server);
        }
        let next = [pair.client.next_wakeup(), pair.server.next_wakeup()];
        match next.into_iter().flatten().min() {
            Some(t) => pair.time = pair.time.max(t),
            None => return (client, server),
        }
    }
}

/// XRAY-PATCH 28: nginx and quic-go never set the spin bit, neqo sets a
/// random one in each packet; quinn's own shapes still run it.
#[test]
fn spin_bit_follows_the_shape() {
    let _guard = subscribe();
    let mut quic_go = TransportConfig::default();
    quic_go.client_shape(ClientShape::QuicGo);
    let mut quic_go_config = client_config();
    quic_go_config.transport_config(Arc::new(quic_go));
    let mut chrome = TransportConfig::default();
    chrome.client_shape(ClientShape::Chrome);
    let mut chrome_config = client_config();
    chrome_config.transport_config(Arc::new(chrome));
    let clients = [
        ("quinn", client_config()),
        ("quic-go", quic_go_config),
        ("chrome", chrome_config),
        ("firefox", firefox_client_config(None)),
    ];
    for ((name, config), shape) in clients
        .into_iter()
        .flat_map(|c| [(c.clone(), ServerShape::Nginx), (c, ServerShape::Quinn)])
    {
        let (client, server) = spin_bits(shape, config.clone());
        let sizes = (client.len(), server.len());
        assert!(
            sizes.0 > 10 && sizes.1 > 10,
            "{name}: {sizes:?} short packets"
        );
        assert!(
            server.iter().all(|spin| !spin),
            "{shape:?} server, {name} client: {server:?}"
        );
        match name {
            "quic-go" | "chrome" => assert!(client.iter().all(|spin| !spin), "{name}: {client:?}"),
            // a random bit per packet: both values, and no long runs
            // (ten connections: one sends about 19 packets, where chance alone makes such runs)
            "firefox" => {
                let client: Vec<bool> = (0..10)
                    .flat_map(|_| spin_bits(shape, config.clone()).0)
                    .collect();
                assert!(
                    client.contains(&true) && client.contains(&false),
                    "{client:?}"
                );
                let changes = client.windows(2).filter(|w| w[0] != w[1]).count();
                assert!(changes * 5 > client.len(), "{changes} changes: {client:?}");
            }
            _ => {}
        }
    }
}

/// XRAY-PATCH 26: a server shaped like nginx still switches, and retires the
/// Initial ID, once the client's retire_prior_to retires it.
#[test]
fn nginx_server_switches_when_the_client_retires_its_initial_cid() {
    let _guard = subscribe();
    let (mut pair, client_ch, scid) =
        begin_connect_to_shape(ServerShape::Nginx, client_config(), 8);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_eq!(pair.server_conn_mut(server_ch).active_rem_cid_seq(), 0);
    let now = pair.time;
    pair.client_conn_mut(client_ch).rotate_local_cid(1, now);
    pair.drive();
    pair.server_conn_mut(server_ch).ping();
    let dcids = drive_for_server_dcids(&mut pair, scid.len());
    assert!(!dcids.is_empty(), "the PING");
    assert!(dcids.iter().all(|dcid| *dcid != scid), "{dcids:x?}");
    let server = pair.server_conn_mut(server_ch);
    assert_eq!(server.active_rem_cid_seq(), 1);
    assert!(!server.is_closed());
    let client = pair.client_conn_mut(client_ch);
    assert_eq!(client.stats().frame_rx.retire_connection_id, 1);
    assert!(!client.is_closed());
}

/// XRAY-PATCH 26: a server shaped like nginx still switches, and retires the
/// Initial ID, when the client moves to a new address.
#[test]
fn nginx_server_switches_when_the_client_migrates() {
    let _guard = subscribe();
    let (mut pair, client_ch, scid) =
        begin_connect_to_shape(ServerShape::Nginx, client_config(), 8);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_eq!(pair.server_conn_mut(server_ch).active_rem_cid_seq(), 0);
    let moved = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    pair.client.addr = moved;
    pair.client_conn_mut(client_ch).ping();
    let dcids = drive_for_server_dcids(&mut pair, scid.len());
    assert!(!dcids.is_empty(), "the PATH_CHALLENGE");
    assert!(dcids.iter().all(|dcid| *dcid != scid), "{dcids:x?}");
    let server = pair.server_conn_mut(server_ch);
    assert_eq!(server.remote_address(), moved);
    assert_eq!(server.active_rem_cid_seq(), 1);
    assert!(!server.is_closed());
    let client = pair.client_conn_mut(client_ch);
    assert_eq!(client.stats().frame_rx.retire_connection_id, 1);
    assert!(!client.is_closed());
}

#[test]
fn a_download_stays_whole_while_the_client_migrates() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = begin_connect_to_shape(ServerShape::Nginx, client_config(), 8);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let whole: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8 + 1).collect();
    let (mut written, mut read, mut moves) = (0, 0, 0);
    for _ in 0..4000 {
        if read >= moves * 20_000 {
            let port = CLIENT_PORTS.lock().unwrap().next().unwrap();
            pair.client.addr.set_port(port);
            pair.client_conn_mut(client_ch).ping();
            moves += 1;
        }
        if written < whole.len() {
            if let Ok(n) = pair.server_send(server_ch, s).write(&whole[written..]) {
                written += n;
            }
        }
        pair.step();
        let mut recv = pair.client_recv(client_ch, s);
        let Ok(mut chunks) = recv.read(true) else {
            continue;
        };
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            let end = read + chunk.bytes.len();
            assert!(chunk.bytes == whole[read..end], "bytes {read}..{end}");
            read = end;
        }
        let _ = chunks.finalize();
        if read == whole.len() {
            return;
        }
    }
    panic!("{read} bytes read of {written}");
}

#[test]
fn lifecycle() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert!(pair.client_conn_mut(client_ch).using_ecn());
    assert!(pair.server_conn_mut(server_ch).using_ecn());

    const REASON: &[u8] = b"whee";
    info!("closing");
    pair.client.connections.get_mut(&client_ch).unwrap().close(
        pair.time,
        VarInt(42),
        REASON.into(),
    );
    pair.drive();
    assert_matches!(pair.server_conn_mut(server_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::ApplicationClosed(
                        ApplicationClose { error_code: VarInt(42), ref reason }
                    )}) if reason == REASON);
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(pair.client.known_connections(), 0);
    assert_eq!(pair.client.known_cids(), 0);
    assert_eq!(pair.server.known_connections(), 0);
    assert_eq!(pair.server.known_cids(), 0);
}

#[test]
fn draft_version_compat() {
    let _guard = subscribe();

    let mut client_config = client_config();
    client_config.version(0xff00_0020);

    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect_with(client_config);

    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert!(pair.client_conn_mut(client_ch).using_ecn());
    assert!(pair.server_conn_mut(server_ch).using_ecn());

    const REASON: &[u8] = b"whee";
    info!("closing");
    pair.client.connections.get_mut(&client_ch).unwrap().close(
        pair.time,
        VarInt(42),
        REASON.into(),
    );
    pair.drive();
    assert_matches!(pair.server_conn_mut(server_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::ApplicationClosed(
                        ApplicationClose { error_code: VarInt(42), ref reason }
                    )}) if reason == REASON);
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(pair.client.known_connections(), 0);
    assert_eq!(pair.client.known_cids(), 0);
    assert_eq!(pair.server.known_connections(), 0);
    assert_eq!(pair.server.known_cids(), 0);
}

#[test]
fn server_stateless_reset() {
    let _guard = subscribe();
    let mut key_material = vec![0; 64];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut key_material);
    let reset_key = hmac::Key::new(hmac::HMAC_SHA256, &key_material);
    rng.fill_bytes(&mut key_material);

    let mut endpoint_config = EndpointConfig::new(Arc::new(reset_key));
    endpoint_config.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(0)));
    let endpoint_config = Arc::new(endpoint_config);

    let mut pair = Pair::new(endpoint_config.clone(), server_config());
    let (client_ch, _) = pair.connect();
    pair.drive(); // Flush any post-handshake frames
    pair.server.endpoint =
        Endpoint::new(endpoint_config, Some(Arc::new(server_config())), true, None);
    // Force the server to generate the smallest possible stateless reset
    pair.client.connections.get_mut(&client_ch).unwrap().ping();
    info!("resetting");
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::Reset
        })
    );
}

#[test]
fn client_stateless_reset() {
    let _guard = subscribe();
    let mut key_material = vec![0; 64];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut key_material);
    let reset_key = hmac::Key::new(hmac::HMAC_SHA256, &key_material);
    rng.fill_bytes(&mut key_material);

    let mut endpoint_config = EndpointConfig::new(Arc::new(reset_key));
    endpoint_config.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(0)));
    let endpoint_config = Arc::new(endpoint_config);

    let mut pair = Pair::new(endpoint_config.clone(), server_config());
    let (_, server_ch) = pair.connect();
    pair.client.endpoint =
        Endpoint::new(endpoint_config, Some(Arc::new(server_config())), true, None);
    // Send something big enough to allow room for a smaller stateless reset.
    pair.server.connections.get_mut(&server_ch).unwrap().close(
        pair.time,
        VarInt(42),
        (&[0xab; 128][..]).into(),
    );
    info!("resetting");
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::Reset
        })
    );
}

/// XRAY-PATCH 29: an endpoint with no server side (a client) answers no
/// packet of an unknown connection, short or Initial; one with a server side
/// still resets the short one.
#[test]
fn client_endpoint_answers_no_unknown_packet() {
    let _guard = subscribe();
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let mut short = vec![0x41];
    short.extend((1..100).map(|i| i as u8 ^ 0x5a));
    let mut initial = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0];
    let len = 1200 - initial.len() - 2;
    initial.extend([0x40 | (len >> 8) as u8, len as u8]);
    initial.resize(1200, 0);
    for server in [false, true] {
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(3)));
        let server_config = server.then(|| Arc::new(server_config()));
        let mut endpoint = Endpoint::new(Arc::new(endpoint_config), server_config, true, None);
        let mut buf = Vec::new();
        let time = Instant::now();
        let event = endpoint.handle(time, remote, None, None, short[..].into(), &mut buf);
        assert_eq!(
            matches!(event, Some(DatagramEvent::Response(_))),
            server,
            "short"
        );
        if !server {
            let later = time + Duration::from_secs(1);
            let event = endpoint.handle(later, remote, None, None, initial[..].into(), &mut buf);
            assert!(event.is_none(), "initial");
        }
    }
}

/// Verify that stateless resets are rate-limited
#[test]
fn stateless_reset_limit() {
    let _guard = subscribe();
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42);
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(8)));
    let endpoint_config = Arc::new(endpoint_config);
    let mut endpoint = Endpoint::new(
        endpoint_config.clone(),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let time = Instant::now();
    let mut buf = Vec::new();
    let event = endpoint.handle(time, remote, None, None, [0u8; 1024][..].into(), &mut buf);
    assert!(matches!(event, Some(DatagramEvent::Response(_))));
    let event = endpoint.handle(time, remote, None, None, [0u8; 1024][..].into(), &mut buf);
    assert!(event.is_none());
    let event = endpoint.handle(
        time + endpoint_config.min_reset_interval - Duration::from_nanos(1),
        remote,
        None,
        None,
        [0u8; 1024][..].into(),
        &mut buf,
    );
    assert!(event.is_none());
    let event = endpoint.handle(
        time + endpoint_config.min_reset_interval,
        remote,
        None,
        None,
        [0u8; 1024][..].into(),
        &mut buf,
    );
    assert!(matches!(event, Some(DatagramEvent::Response(_))));
}

/// XRAY-PATCH 25: an nginx-like endpoint answers an unsupported version
/// with nginx's Version Negotiation packet (first byte `0xc0`, its versions
/// alone) whatever the datagram's size; quinn's has `0xc0` with 6 random
/// bits and a GREASE version, and only for a datagram that could start a
/// connection.
#[test]
fn nginx_version_negotiation() {
    let _guard = subscribe();
    let client_addr = "[::2]:7890".parse().unwrap();
    // Reserved version, DCID 01020304, SCID 0506070809101112.
    let header = hex!("c0 1a2a3a4a 04 01020304 08 0506070809101112");
    for nginx in [false, true] {
        let mut config = EndpointConfig::default();
        config.supported_versions(vec![1]).nginx_stateless(nginx);
        let mut server = Endpoint::new(
            Arc::new(config),
            Some(Arc::new(server_config())),
            true,
            None,
        );
        let now = Instant::now();
        let mut buf = Vec::new();
        let event = server.handle(now, client_addr, None, None, header[..].into(), &mut buf);
        assert_eq!(event.is_some(), nginx, "nginx={nginx}: a short datagram");
        buf.clear();
        let mut packet = header.to_vec();
        packet.resize(MIN_INITIAL_SIZE as usize, 0);
        let event = server.handle(now, client_addr, None, None, packet[..].into(), &mut buf);
        assert!(matches!(event, Some(DatagramEvent::Response(_))));
        assert_eq!(
            &buf[1..19],
            hex!("00000000 08 0506070809101112 04 01020304")
        );
        match nginx {
            true => assert_eq!(buf[0], 0xc0),
            false => assert_eq!(buf[0] & 0xc0, 0xc0),
        }
        let versions = match nginx {
            true => &hex!("00000001")[..],
            false => &hex!("0a1a2a3a 00000001")[..],
        };
        assert_eq!(&buf[19..], versions, "nginx={nginx}");
    }
}

/// XRAY-PATCH 25: an nginx-like endpoint's stateless resets take nginx
/// 1.30's sizes (none up to 41 bytes, one byte less up to 43, else 43 bytes
/// to one under the inciting datagram, at most 1199) and go to an address
/// and port once a second; quinn's start at 22 bytes, are one byte smaller
/// up to 42 bytes and at most two under the datagram after that, and answer
/// each packet (with `min_reset_interval` 0). Both end in the connection
/// ID's token.
#[test]
fn nginx_stateless_reset_sizes() {
    let _guard = subscribe();
    let key = [7u8; 64];
    let cid = ConnectionId::new(&[0x40; MAX_CID_SIZE]);
    let token = ResetToken::new(&hmac::Key::new(hmac::HMAC_SHA256, &key), cid);
    for nginx in [false, true] {
        let mut config = EndpointConfig::new(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &key)));
        config
            .cid_generator(|| Box::new(RandomConnectionIdGenerator::new(MAX_CID_SIZE)))
            .min_reset_interval(Duration::ZERO)
            .nginx_stateless(nginx);
        let mut endpoint = Endpoint::new(
            Arc::new(config),
            Some(Arc::new(server_config())),
            true,
            None,
        );
        // A short-header packet of `len` bytes for the connection ID `cid`
        // from `port` of 127.0.0.1.
        let mut reset = |port: u16, len: usize| {
            let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut buf = Vec::new();
            let packet = vec![0x40u8; len];
            let now = Instant::now();
            endpoint.handle(now, remote, None, None, packet[..].into(), &mut buf)?;
            assert_eq!(buf[0] & 0xc0, 0x40, "nginx={nginx}: a short header");
            assert_eq!(buf[buf.len() - RESET_TOKEN_SIZE..], token[..]);
            Some(buf.len())
        };
        // (inciting length, reset length)
        let (exact, sizes_50, sizes_1300) = match nginx {
            true => (
                [(41, None), (42, Some(41)), (43, Some(42)), (44, Some(43))],
                43..=49,
                43..=1199,
            ),
            false => (
                [(21, None), (22, Some(21)), (42, Some(41)), (43, Some(41))],
                41..=48,
                41..=1298,
            ),
        };
        let mut ports = 1000..;
        for (len, size) in exact {
            let port = ports.next().unwrap();
            assert_eq!(reset(port, len), size, "nginx={nginx}: {len} bytes");
        }
        let mut largest = 0;
        for _ in 0..300 {
            let size = reset(ports.next().unwrap(), 50).unwrap();
            assert!(sizes_50.contains(&size), "nginx={nginx}: {size}");
            let size = reset(ports.next().unwrap(), 1300).unwrap();
            assert!(sizes_1300.contains(&size), "nginx={nginx}: {size}");
            largest = largest.max(size);
        }
        // quinn's go past nginx's 1199 (each with odds 99/1258).
        assert_eq!(largest > 1199, !nginx, "nginx={nginx}: {largest}");
        // Two packets from one port within a wall-clock second.
        let second = || {
            let now = crate::SystemTime::now();
            now.duration_since(crate::UNIX_EPOCH).unwrap().as_secs()
        };
        loop {
            let (start, port) = (second(), ports.next().unwrap());
            let (first, again) = (reset(port, 50), reset(port, 50));
            if second() == start {
                assert!(first.is_some(), "nginx={nginx}");
                assert_eq!(again.is_some(), !nginx, "nginx={nginx}: a second reset");
                break;
            }
        }
    }
}

#[test]
fn export_keying_material() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    const LABEL: &[u8] = b"test_label";
    const CONTEXT: &[u8] = b"test_context";

    // client keying material
    let mut client_buf = [0u8; 64];
    pair.client_conn_mut(client_ch)
        .crypto_session()
        .export_keying_material(&mut client_buf, LABEL, CONTEXT)
        .unwrap();

    // server keying material
    let mut server_buf = [0u8; 64];
    pair.server_conn_mut(server_ch)
        .crypto_session()
        .export_keying_material(&mut server_buf, LABEL, CONTEXT)
        .unwrap();

    assert_eq!(&client_buf[..], &server_buf[..]);
}

#[test]
fn finish_stream_simple() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 1);
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();

    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == s
    );
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
    assert_eq!(pair.server_conn_mut(client_ch).streams().send_streams(), 0);
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    // Receive-only streams do not get `StreamFinished` events
    assert_eq!(pair.server_conn_mut(client_ch).streams().send_streams(), 0);
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    assert_matches!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();
}

#[test]
fn reset_stream() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    info!("resetting stream");
    const ERROR: VarInt = VarInt(42);
    pair.client_send(client_ch, s).reset(ERROR).unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Err(ReadError::Reset(ERROR)));
    let _ = chunks.finalize();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
}

#[test]
fn stop_stream() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    info!("stopping stream");
    const ERROR: VarInt = VarInt(42);
    pair.server_recv(server_ch, s).stop(ERROR).unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);

    assert_matches!(
        pair.client_send(client_ch, s).write(b"foo"),
        Err(WriteError::Stopped(ERROR))
    );
    assert_matches!(
        pair.client_send(client_ch, s).finish(),
        Err(FinishError::Stopped(ERROR))
    );
}

#[test]
fn a_stop_is_told_past_a_full_connection_window() {
    let _guard = subscribe();
    let mut server = server_config();
    server.transport = Arc::new(TransportConfig {
        receive_window: VarInt(100),
        ..TransportConfig::default()
    });
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    let stopped = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let full = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(pair.client_send(client_ch, stopped).write(b"1"), Ok(1));
    assert_eq!(pair.client_send(client_ch, full).write(&[0; 200]), Ok(99));
    assert_eq!(
        pair.client_send(client_ch, stopped).write(b"2"),
        Err(WriteError::Blocked)
    );
    pair.drive();

    const ERROR: VarInt = VarInt(42);
    pair.server_recv(server_ch, stopped).stop(ERROR).unwrap();
    pair.drive_server();
    pair.drive_client();

    assert_eq!(
        pair.client_send(client_ch, full).write(b"2"),
        Err(WriteError::Blocked)
    );
    assert_eq!(
        pair.client_send(client_ch, stopped).write(b"2"),
        Err(WriteError::Stopped(ERROR))
    );
}

#[test]
fn reject_self_signed_server_cert() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    info!("connecting");

    // Create a self-signed certificate with a different distinguished name than the default one,
    // such that path building cannot confuse the default root the server is using and the one
    // the client is trusting (in which case we'd get a different error).
    let mut cert = rcgen::CertificateParams::new(["localhost".into()]).unwrap();
    let mut issuer = rcgen::DistinguishedName::new();
    issuer.push(
        rcgen::DnType::OrganizationName,
        "Crazy Quinn's House of Certificates",
    );
    cert.distinguished_name = issuer;
    let cert = cert
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let client_ch = pair.begin_connect(client_config_with_certs(vec![cert.into()]));

    pair.drive();

    assert_matches!(pair.client_conn_mut(client_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::TransportError(ref error)})
                    if error.code == TransportErrorCode::crypto(AlertDescription::UnknownCA.into()));
}

#[test]
fn reject_missing_client_cert() {
    let _guard = subscribe();

    let mut store = RootCertStore::empty();
    // `WebPkiClientVerifier` requires a non-empty store, so we stick our own certificate into it
    // because it's convenient.
    store.add(CERTIFIED_KEY.cert.der().clone()).unwrap();

    let key = PrivatePkcs8KeyDer::from(CERTIFIED_KEY.signing_key.serialize_der());
    let cert = CERTIFIED_KEY.cert.der().clone();

    let provider = Arc::new(default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![cert], PrivateKeyDer::from(key))
        .unwrap();
    let config = QuicServerConfig::try_from(config).unwrap();

    let mut pair = Pair::new(
        Default::default(),
        ServerConfig::with_crypto(Arc::new(config)),
    );

    info!("connecting");
    let client_ch = pair.begin_connect(client_config());
    pair.drive();

    // The client completes the connection, but finds it immediately closed
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(pair.client_conn_mut(client_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(ref close)})
                    if close.error_code == TransportErrorCode::crypto(AlertDescription::CertificateRequired.into()));

    // The server never completes the connection
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::TransportError(ref error)})
                    if error.code == TransportErrorCode::crypto(AlertDescription::CertificateRequired.into()));
}

#[test]
fn congestion() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    const TARGET: u64 = 2048;
    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    // Send data without receiving ACKs until the congestion state falls below target
    while pair.client_conn_mut(client_ch).congestion_window() > TARGET {
        let n = pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
        assert_eq!(n, 1024);
        pair.drive_client();
    }
    // Ensure that the congestion state recovers after receiving the ACKs
    pair.drive();
    assert!(pair.client_conn_mut(client_ch).congestion_window() >= TARGET);
    pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
}

#[test]
fn high_latency_handshake() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.latency = Duration::from_micros(200 * 1000);
    let (client_ch, server_ch) = pair.connect();
    assert_eq!(pair.client_conn_mut(client_ch).bytes_in_flight(), 0);
    assert_eq!(pair.server_conn_mut(server_ch).bytes_in_flight(), 0);
    assert!(pair.client_conn_mut(client_ch).using_ecn());
    assert!(pair.server_conn_mut(server_ch).using_ecn());
}

#[test]
fn zero_rtt_happypath() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(validate_incoming);
    let config = client_config();

    // Establish normal connection
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    pair.server.assert_accept();
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), [][..].into());
    pair.drive();

    pair.client.addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    info!("resuming session");
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"Hello, 0-RTT!";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );

    assert!(pair.client_conn_mut(client_ch).accepted_0rtt());
    let server_ch = pair.server.assert_accept();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    // We don't currently preserve stream event order wrt. connection events
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();
    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
}

#[test]
fn zero_rtt_rejection() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
    ])));
    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let mut client_crypto = Arc::new(client_crypto_with_alpn(vec!["foo".into()]));
    let client_config = ClientConfig::new(client_crypto.clone());

    // Establish normal connection
    let client_ch = pair.begin_connect(client_config);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), [][..].into());
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost { .. })
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    pair.client.connections.clear();
    pair.server.connections.clear();

    // We want to have a TLS client config with the existing session cache (so resumption could
    // happen), but with different ALPN protocols (so that the server must reject it). Reuse
    // the existing `ClientConfig` and change the ALPN protocols to make that happen.
    let this = Arc::get_mut(&mut client_crypto).expect("QuicClientConfig is shared");
    let inner = Arc::get_mut(&mut this.inner).expect("QuicClientConfig.inner is shared");
    inner.alpn_protocols = vec!["bar".into()];

    // Changing protocols invalidates 0-RTT
    let client_config = ClientConfig::new(client_crypto);
    info!("resuming session");
    let client_ch = pair.begin_connect(client_config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"Hello, 0-RTT!";
    pair.client_conn_mut(client_ch)
        .set_send_window(MSG.len() as u64);
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).accepted_0rtt());
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let s2 = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(s, s2);

    let mut recv = pair.server_recv(server_ch, s2);
    let mut chunks = recv.read(false).unwrap();
    assert_eq!(chunks.next(usize::MAX), Err(ReadError::Blocked));
    let _ = chunks.finalize();
    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);

    // Rejecting early data must release the entire send window for 1-RTT traffic.
    assert_eq!(
        pair.client_send(client_ch, s2).write(MSG).unwrap(),
        MSG.len()
    );
    pair.client_send(client_ch, s2).finish().unwrap();
    pair.drive();
    let mut recv = pair.server_recv(server_ch, s2);
    let mut chunks = recv.read(false).unwrap();
    assert_eq!(chunks.next(usize::MAX).unwrap().unwrap().bytes, MSG);
    assert_eq!(chunks.next(usize::MAX).unwrap(), None);
    let _ = chunks.finalize();
}

fn test_zero_rtt_incoming_limit<F: FnOnce(&mut ServerConfig)>(configure_server: F) {
    // caller sets the server limit to 4000 bytes
    // the client writes 8000 bytes
    const CLIENT_WRITES: usize = 8000;
    // this gets split across 8 packets
    // the first packet is stored in the Incoming
    // the next three are incoming-buffered, bringing the incoming buffer size to 3600 bytes
    // the last four are dropped due to the buffering limit and must be retransmitted
    const EXPECTED_DROPPED: u64 = 4;

    let _guard = subscribe();
    let mut server_config = server_config();
    configure_server(&mut server_config);
    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let config = client_config();

    // Establish normal connection
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    pair.server.assert_accept();
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), [][..].into());
    pair.drive();

    pair.client.addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    info!("resuming session");
    pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehavior::Wait);
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s)
        .write(&vec![0; CLIENT_WRITES])
        .unwrap();
    pair.drive();
    let incoming = pair.server.waiting_incoming.pop().unwrap();
    assert!(pair.server.waiting_incoming.is_empty());
    let _ = pair.server.try_accept(incoming, pair.time);
    pair.drive();

    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );

    assert!(pair.client_conn_mut(client_ch).accepted_0rtt());
    let server_ch = pair.server.assert_accept();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    // We don't currently preserve stream event order wrt. connection events
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    let mut offset = 0;
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => {
                assert_eq!(chunk.offset as usize, offset);
                offset += chunk.bytes.len();
            }
            Err(ReadError::Blocked) => break,
            Ok(None) => panic!("unexpected stream end"),
            Err(e) => panic!("{}", e),
        }
    }
    assert_eq!(offset, CLIENT_WRITES);
    let _ = chunks.finalize();
    assert_eq!(
        pair.client_conn_mut(client_ch).stats().path.lost_packets,
        EXPECTED_DROPPED
    );
}

#[test]
fn zero_rtt_incoming_buffer_size() {
    test_zero_rtt_incoming_limit(|config| {
        config.incoming_buffer_size(4000);
    });
}

#[test]
fn zero_rtt_incoming_buffer_size_total() {
    test_zero_rtt_incoming_limit(|config| {
        config.incoming_buffer_size_total(4000);
    });
}

#[test]
fn alpn_success() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_config = ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![
        "bar".into(),
        "quux".into(),
        "corge".into(),
    ])));

    // Establish normal connection
    let client_ch = pair.begin_connect(client_config);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );

    let hd = pair
        .client_conn_mut(client_ch)
        .crypto_session()
        .handshake_data()
        .unwrap()
        .downcast::<crate::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(hd.protocol.unwrap(), &b"bar"[..]);
}

#[test]
fn server_alpn_unset() {
    let _guard = subscribe();
    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config());
    let client_config = ClientConfig::new(Arc::new(client_crypto_with_alpn(vec!["foo".into()])));

    let client_ch = pair.begin_connect(client_config);
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn client_alpn_unset() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_ch = pair.begin_connect(client_config());
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn alpn_mismatch() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_ch = pair.begin_connect(ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![
        "quux".into(),
        "corge".into(),
    ]))));

    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn stream_id_limit() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            max_concurrent_uni_streams: 1u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    let s = pair
        .client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .streams()
        .open(Dir::Uni)
        .expect("couldn't open first stream");
    assert_eq!(
        pair.client_streams(client_ch).open(Dir::Uni),
        None,
        "only one stream is permitted at a time"
    );
    // Generate some activity to allow the server to see the stream
    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == s
    );
    assert_eq!(
        pair.client_streams(client_ch).open(Dir::Uni),
        None,
        "server does not immediately grant additional credit"
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    assert_eq!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();

    // Server will only send MAX_STREAM_ID now that the application's been notified
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Available { dir: Dir::Uni }))
    );
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);

    // Try opening the second stream again, now that we've made room
    let s = pair
        .client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .streams()
        .open(Dir::Uni)
        .expect("didn't get stream id budget");
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();
    // Make sure the server actually processes data on the newly-available stream
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();
}

#[test]
fn data_blocked() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            receive_window: 10u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    // Fill the connection-level window, then run into the limit
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .data_blocked,
        1
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .data_blocked,
        1
    );

    // Being refused again at the same limit does not repeat the frame
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .data_blocked,
        1
    );

    // Running into the raised limit is reported again
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes.len() == 10);
    let _ = chunks.finalize();
    pair.drive();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.data_blocked, 2);
    assert_eq!(stats.frame_tx.stream_data_blocked, 0);
}

#[test]
fn stream_data_blocked() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            stream_receive_window: 10u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    // Fill the stream-level window, then run into the limit
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .stream_data_blocked,
        1
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .stream_data_blocked,
        1
    );

    // Being refused again at the same limit does not repeat the frame
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .stream_data_blocked,
        1
    );

    // Running into the raised limit is reported again
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes.len() == 10);
    let _ = chunks.finalize();
    pair.drive();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive();
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.stream_data_blocked, 2);
    assert_eq!(stats.frame_tx.data_blocked, 0);
}

#[test]
fn data_blocked_not_sent_under_limit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _server_ch) = pair.connect();

    // Default windows are far larger than this write, so nothing is blocked
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(b"hi").unwrap();
    pair.drive();

    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.data_blocked, 0);
    assert_eq!(stats.frame_tx.stream_data_blocked, 0);
}

#[test]
fn data_blocked_not_sent_for_local_send_window() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _server_ch) = pair.connect();

    // Running out of our own send window is not the peer's flow control limit
    pair.client_conn_mut(client_ch).set_send_window(5);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s).write(b"0123456789").unwrap(),
        5
    );
    // XRAY-PATCH §1: past the send window a stream may still hold 16 KiB of its own.
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(&[0; 32 * 1024])
            .unwrap(),
        16 * 1024 - 5
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"x"),
        Err(WriteError::Blocked)
    );
    pair.drive();

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .data_blocked,
        0
    );
}

#[test]
fn data_blocked_dropped_when_limit_raised() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            receive_window: 10u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );

    // The peer raises the limit before the queued frame gets transmitted
    pair.server_conn_mut(server_ch)
        .set_receive_window(100u32.into());
    pair.drive_server();
    pair.drive();

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .data_blocked,
        0
    );
}

#[test]
fn stream_data_blocked_not_sent_after_reset() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            stream_receive_window: 10u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, _server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );

    // Resetting the stream before the queued frame gets transmitted discards it
    pair.client_send(client_ch, s).reset(0u32.into()).unwrap();
    pair.drive();

    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.stream_data_blocked, 0);
    assert_eq!(stats.frame_tx.reset_stream, 1);
}

#[test]
fn data_blocked_retransmit() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            receive_window: 10u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(b"0123456789ab")
            .unwrap(),
        10
    );
    assert_matches!(
        pair.client_send(client_ch, s).write(b"c"),
        Err(WriteError::Blocked)
    );
    pair.drive_client();
    pair.server.inbound.clear(); // Lose the packet carrying the frame
    pair.drive();

    // Still blocked at the same limit, so the frame is sent again. A PTO may send several probes,
    // each carrying the frame, so only check that it was repeated and got through.
    assert!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .data_blocked
            > 1
    );
    assert!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .data_blocked
            > 0
    );
}

#[test]
fn key_update_simple() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    let s = pair
        .client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .streams()
        .open(Dir::Bi)
        .expect("couldn't open first stream");

    const MSG1: &[u8] = b"hello1";
    pair.client_send(client_ch, s).write(MSG1).unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG1
    );
    let _ = chunks.finalize();

    info!("initiating key update");
    pair.client_conn_mut(client_ch).force_key_update();

    const MSG2: &[u8] = b"hello2";
    pair.client_send(client_ch, s).write(MSG2).unwrap();
    pair.drive();

    assert_matches!(pair.server_conn_mut(server_ch).poll(), Some(Event::Stream(StreamEvent::Readable { id })) if id == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 6 && chunk.bytes == MSG2
    );
    let _ = chunks.finalize();

    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
    assert_eq!(pair.server_conn_mut(server_ch).stats().path.lost_packets, 0);
}

#[test]
fn key_update_reordered() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    let s = pair
        .client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .streams()
        .open(Dir::Bi)
        .expect("couldn't open first stream");

    const MSG1: &[u8] = b"1";
    pair.client_send(client_ch, s).write(MSG1).unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    assert!(!pair.client.outbound.is_empty());
    pair.client.delay_outbound();

    pair.client_conn_mut(client_ch).force_key_update();
    info!("updated keys");

    const MSG2: &[u8] = b"two";
    pair.client_send(client_ch, s).write(MSG2).unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.finish_delay();
    pair.drive();

    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    let buf1 = chunks.next(usize::MAX).unwrap().unwrap();
    assert_matches!(&*buf1.bytes, MSG1);
    let buf2 = chunks.next(usize::MAX).unwrap().unwrap();
    assert_eq!(buf2.bytes, MSG2);
    let _ = chunks.finalize();

    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
    assert_eq!(pair.server_conn_mut(server_ch).stats().path.lost_packets, 0);
}

#[test]
fn initial_retransmit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.outbound.clear(); // Drop initial
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
fn instant_close_1() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    info!("connecting");
    let client_ch = pair.begin_connect(client_config());
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), Bytes::new());
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: TransportErrorCode::APPLICATION_ERROR,
                ..
            }),
        })
    );
}

#[test]
fn instant_close_2() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    info!("connecting");
    let client_ch = pair.begin_connect(client_config());
    // Unlike `instant_close`, the server sees a valid Initial packet first.
    pair.drive_client();
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(42), Bytes::new());
    pair.drive();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: TransportErrorCode::APPLICATION_ERROR,
                ..
            }),
        })
    );
}

#[test]
fn instant_server_close() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    info!("connecting");
    pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive_incoming(pair.time, pair.client.addr);
    let server_ch = pair.server.assert_accept();
    info!("closing");
    pair.server
        .connections
        .get_mut(&server_ch)
        .unwrap()
        .close(pair.time, VarInt(42), Bytes::new());
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: TransportErrorCode::APPLICATION_ERROR,
                ..
            }),
        })
    );
}

#[test]
fn idle_timeout() {
    let _guard = subscribe();
    const IDLE_TIMEOUT: u64 = 100;
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            max_idle_timeout: Some(VarInt(IDLE_TIMEOUT)),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    pair.client_conn_mut(client_ch).ping();
    let start = pair.time;

    while !pair.client_conn_mut(client_ch).is_closed()
        || !pair.server_conn_mut(server_ch).is_closed()
    {
        if !pair.step() {
            if let Some(t) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = t;
            }
        }
        pair.client.inbound.clear(); // Simulate total S->C packet loss
    }

    assert!(pair.time - start < Duration::from_millis(2 * IDLE_TIMEOUT));
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TimedOut,
        })
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TimedOut,
        })
    );
}

#[test]
fn handshake_idle_timeout_ends_an_unanswered_handshake_like_quic_go() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let start = pair.time;
    let client_ch = pair.begin_connect(client_config());
    loop {
        pair.drive_client();
        pair.server.inbound.clear(); // a black hole
        if pair.client_conn_mut(client_ch).is_closed() {
            break;
        }
        pair.time = pair.client.next_wakeup().unwrap();
    }
    // The first Initial starts the idle timer; probes do not restart it.
    assert_eq!(pair.time - start, Duration::from_secs(5));
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TimedOut,
        })
    );
}

/// The server's side: a client that sent its Initial and left is dropped
/// 5 s after the server's first flight, without a CONNECTION_CLOSE.
#[test]
fn a_server_drops_a_handshake_its_client_left_like_quic_go() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let start = pair.time;
    pair.begin_connect(client_config());
    pair.drive_client(); // its first flight; then the client is silent
    loop {
        pair.drive_server();
        let sent = mem::take(&mut pair.client.inbound);
        let server_ch = *pair.server.connections.keys().next().unwrap();
        if pair.server_conn_mut(server_ch).is_closed() {
            assert!(sent.is_empty(), "a CONNECTION_CLOSE went out");
            let server = pair.server_conn_mut(server_ch);
            let lost = iter::from_fn(|| server.poll()).last();
            assert_matches!(
                lost,
                Some(Event::ConnectionLost {
                    reason: ConnectionError::TimedOut,
                })
            );
            break;
        }
        pair.time = pair.server.next_wakeup().unwrap();
    }
    assert_eq!(pair.time - start, Duration::from_secs(5));
}

#[test]
fn a_lost_finished_is_sent_again_after_one_probe_timeout() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.latency = Duration::from_millis(300);
    let client_ch = pair.begin_connect(client_config());
    while pair.client_conn_mut(client_ch).is_handshaking() {
        assert!(pair.step());
    }
    pair.server.inbound.clear();
    let lost = pair.time;
    let server_ch = pair.server.assert_accept();
    while pair.server_conn_mut(server_ch).is_handshaking() {
        pair.client.inbound.clear();
        assert!(pair.step());
    }
    let took = pair.time - lost;
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

#[test]
fn a_repeated_server_flight_brings_the_finished_again() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.latency = Duration::from_millis(300);
    let client_ch = pair.begin_connect(client_config());
    while pair.client_conn_mut(client_ch).is_handshaking() {
        assert!(pair.step());
    }
    pair.server.inbound.clear();
    let lost = pair.time;
    let server_ch = pair.server.assert_accept();
    while pair.server_conn_mut(server_ch).is_handshaking() {
        assert!(pair.step());
    }
    let took = pair.time - lost;
    assert!(took < Duration::from_millis(1000), "{took:?}");
}

#[test]
fn handshake_ends_twice_its_idle_timeout_after_the_start_like_quic_go() {
    let _guard = subscribe();
    let (cert, key) = big_cert_and_key();
    let mut pair = Pair::new(
        Default::default(),
        server_config_with_cert(cert.clone(), key),
    );
    let start = pair.time;
    let client_ch = pair.begin_connect(client_config_with_certs(vec![cert]));
    // The server's datagrams reach the client one every 4 s: never idle for
    // 5 s, but its certificate needs more datagrams than arrive in 10 s.
    let mut held = std::collections::VecDeque::new();
    let mut release = start;
    loop {
        pair.drive_client();
        if pair.client_conn_mut(client_ch).is_closed() {
            break;
        }
        pair.drive_server();
        held.extend(pair.client.inbound.drain(..));
        if pair.time >= release {
            if let Some((_, ecn, packet)) = held.pop_front() {
                pair.client.inbound.push_back((pair.time, ecn, packet));
                release = pair.time + Duration::from_secs(4);
                continue;
            }
        }
        let next = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup());
        let release = (!held.is_empty()).then_some(release);
        pair.time = min_opt(next, release).unwrap().max(pair.time);
    }
    assert_eq!(pair.time - start, Duration::from_secs(10));
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TimedOut,
        })
    );
}

/// XRAY-PATCH 19: a server fails a handshake twice its idle timeout after the
/// start, as quic-go, and an nginx-shaped one once (nginx's
/// `client_header_timeout`), however many packets arrive.
#[test]
fn server_handshake_deadline_follows_the_shape() {
    let _guard = subscribe();
    for (shape, deadline) in [(ServerShape::Quinn, 10), (ServerShape::Nginx, 5)] {
        let (cert, key) = big_cert_and_key();
        let mut cfg = server_config_with_cert(cert.clone(), key);
        let mut transport = TransportConfig::default();
        transport.server_shape(shape);
        cfg.transport = Arc::new(transport);
        let mut pair = Pair::new(Default::default(), cfg);
        let mut client_transport = TransportConfig::default();
        client_transport.handshake_idle_timeout(None);
        let mut client_cfg = client_config_with_certs(vec![cert]);
        client_cfg.transport_config(Arc::new(client_transport));
        let start = pair.time;
        pair.begin_connect(client_cfg);
        // The client's datagrams reach the server one every 4 s: never idle
        // for 5 s, and too few for the server's certificate to get through.
        let mut held = std::collections::VecDeque::new();
        let mut release = start;
        loop {
            pair.drive_server();
            let server_ch = pair.server.connections.keys().next().copied();
            if server_ch.is_some_and(|ch| pair.server_conn_mut(ch).is_closed()) {
                break;
            }
            pair.drive_client();
            held.extend(pair.server.inbound.drain(..));
            if pair.time >= release {
                if let Some((_, ecn, packet)) = held.pop_front() {
                    pair.server.inbound.push_back((pair.time, ecn, packet));
                    release = pair.time + Duration::from_secs(4);
                    continue;
                }
            }
            let next = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup());
            let release = (!held.is_empty()).then_some(release);
            pair.time = min_opt(next, release).unwrap().max(pair.time);
        }
        assert_eq!(
            pair.time - start,
            Duration::from_secs(deadline),
            "{shape:?}"
        );
    }
}

fn nginx_server_config() -> ServerConfig {
    let mut transport = TransportConfig::default();
    transport
        .server_shape(ServerShape::Nginx)
        .handshake_idle_timeout(Some(Duration::from_secs(60)))
        .max_idle_timeout(Some(Duration::from_secs(75).try_into().unwrap()))
        .initial_rtt(Duration::from_millis(500));
    let mut config = server_config();
    config.transport = Arc::new(transport);
    config
}

fn sent_to_an_abandoned_handshake(client_idle: Duration) -> (Vec<(u64, usize)>, Duration, Pair) {
    let mut pair = Pair::new(Default::default(), nginx_server_config());
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(client_idle.try_into().unwrap()))
        .handshake_idle_timeout(None);
    let mut client = client_config();
    client.transport_config(Arc::new(transport));
    let start = pair.time;
    pair.begin_connect(client);
    pair.drive_client();
    let mut sent = Vec::new();
    loop {
        pair.client.inbound.clear();
        pair.drive_server();
        let at = (pair.time - start).as_secs();
        sent.extend(
            pair.client
                .inbound
                .iter()
                .map(|(.., sent)| (at, sent.len())),
        );
        let server = pair.server.connections.values().next();
        if server.is_none_or(|server| server.is_closed()) {
            return (sent, pair.time - start, pair);
        }
        pair.time = pair.server.next_wakeup().unwrap().max(pair.time);
    }
}

#[test]
fn an_abandoned_handshake_ends_like_nginx_s() {
    let _guard = subscribe();
    let (sent, _, mut pair) = sent_to_an_abandoned_handshake(Duration::from_secs(600));
    let late: Vec<_> = sent.iter().filter(|(at, _)| *at > 0).collect();
    let times: Vec<_> = late.iter().map(|(at, _)| *at).collect();
    let probes = [1, 3, 7, 15, 31].map(|at| [at; 4]).concat();
    assert_eq!(times, [probes, vec![60; 3]].concat());
    assert!(late.iter().all(|(_, size)| *size < 60), "{late:?}");
    let client_ch = *pair.client.connections.keys().next().unwrap();
    pair.drive_client();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(frame::ConnectionClose {
                error_code: TransportErrorCode::NO_ERROR,
                ..
            }),
        })
    );

    let (sent, took, _) = sent_to_an_abandoned_handshake(Duration::from_secs(30));
    assert_eq!(sent.last().unwrap().0, 15);
    assert_eq!(took, Duration::from_secs(30));
}

#[test]
fn a_client_that_misses_the_server_flight_gets_it_again_on_its_first_probe() {
    let _guard = subscribe();
    let mut pair = Pair::new(Default::default(), nginx_server_config());
    pair.latency = Duration::from_millis(25);
    let start = pair.time;
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.time += pair.latency;
    pair.drive_server();
    assert!(!pair.client.inbound.is_empty());
    pair.client.inbound.clear();
    while pair.client_conn_mut(client_ch).is_handshaking() {
        assert!(pair.step());
    }
    let took = pair.time - start;
    assert!(took < Duration::from_millis(300), "{took:?}");
}

#[test]
fn a_flight_about_to_be_repeated_is_not_probed_for() {
    let _guard = subscribe();
    let mut pair = Pair::new(Default::default(), nginx_server_config());
    pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    pair.client.inbound.clear();
    pair.time = pair.client.next_wakeup().unwrap();
    pair.drive_client();
    let (server, now) = (pair.client.addr, pair.time);
    pair.server.drive_incoming(now, server);
    let (ch, conn) = pair.server.connections.iter_mut().next().unwrap();
    for (_, event) in pair.server.conn_events.remove(ch).unwrap() {
        conn.handle_event(event);
    }
    assert_eq!(conn.stats().path.sent_packets, 2);
    let late = now + Duration::from_secs(2);
    conn.handle_timeout(late);
    assert!(conn.poll_transmit(late, 1, &mut Vec::new()).is_some());
}

#[test]
fn handshake_idle_timeout_gives_way_to_the_idle_timeout_once_connected() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    let connected = pair.time;
    loop {
        pair.drive_client();
        pair.server.inbound.clear();
        if pair.client_conn_mut(client_ch).is_closed() {
            break;
        }
        pair.time = pair.client.next_wakeup().unwrap();
    }
    // quinn's 30 s default, not the handshake's 5 s or 10 s.
    assert!(pair.time - connected >= Duration::from_secs(30));
}

#[test]
fn connection_close_sends_acks() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _server_ch) = pair.connect();

    let client_acks = pair.client_conn_mut(client_ch).stats().frame_rx.acks;

    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    let time = pair.time;
    pair.server_conn_mut(client_ch)
        .close(time, VarInt(42), Bytes::new());

    pair.drive();

    let client_acks_2 = pair.client_conn_mut(client_ch).stats().frame_rx.acks;
    assert!(
        client_acks_2 > client_acks,
        "Connection close should send pending ACKs"
    );
}

/// A connection closed while its congestion window is saturated must still deliver
/// CONNECTION_CLOSE to the peer promptly, rather than leaving the peer to discover the close via
/// its idle timeout (see https://github.com/quinn-rs/quinn/issues/2785)
#[test]
fn connection_close_while_congestion_blocked() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // Saturate the congestion window with unacknowledged stream data by transmitting from the
    // client without driving the server, so no ACKs come back and in-flight bytes stay pinned at
    // the window
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s)
        .write(&[42; 1024 * 1024])
        .unwrap();
    pair.drive_client();

    // Close while the window is full and stream data is still pending
    const REASON: &[u8] = b"whee";
    let close_time = pair.time;
    pair.client.connections.get_mut(&client_ch).unwrap().close(
        pair.time,
        VarInt(42),
        REASON.into(),
    );

    // Step the simulation by hand so we can catch the exact moment the server hears about the
    // close: check for the event after each packet exchange, before the clock jumps ahead
    let mut result = None;
    loop {
        pair.drive_client();
        pair.drive_server();
        while let Some(event) = pair.server_conn_mut(server_ch).poll() {
            if let Event::ConnectionLost { reason } = event {
                result = Some((reason, pair.time));
            }
        }
        if result.is_some() || !pair.step() {
            break;
        }
    }
    let (reason, delivered_at) = result.expect("server never learned of the close");
    assert_matches!(reason, ConnectionError::ApplicationClosed(
        ApplicationClose { error_code: VarInt(42), ref reason }
    ) if reason == REASON);
    // Close packets aren't congestion controlled and the test link has no latency, so the close
    // should arrive the moment it was issued — any delay means a timer had to rescue it
    assert_eq!(delivered_at, close_time);
}

#[test]
fn lost_close_is_sent_again_past_a_full_window() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let window = pair.server_conn_mut(server_ch).congestion_window() as usize;
    pair.server_send(server_ch, s)
        .write(&vec![7; 4 * window])
        .unwrap();
    let mut now = pair.time;
    let mut buf = Vec::new();
    loop {
        let server = pair.server_conn_mut(server_ch);
        while server.poll_transmit(now, 1, &mut buf).is_some() {
            buf.clear();
        }
        match server.poll_timeout() {
            Some(at) if at < now + Duration::from_millis(10) => {
                now = now.max(at);
                server.handle_timeout(now);
            }
            _ => break,
        }
    }

    pair.time = now;
    pair.server_conn_mut(server_ch)
        .close(now, VarInt(42), Bytes::new());
    pair.server.drive_outgoing(now);
    assert_eq!(pair.server.outbound.len(), 1, "no CONNECTION_CLOSE");
    pair.server.outbound.clear();

    pair.client_conn_mut(client_ch).ping();
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt(42),
                ..
            })
        })
    );
}

#[test]
fn server_hs_retransmit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.step();
    assert!(!pair.client.inbound.is_empty()); // Initial + Handshakes
    pair.client.inbound.clear();
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
fn migration() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();

    let client_stats_after_connect = pair.client_conn_mut(client_ch).stats();

    pair.client.addr = SocketAddr::new(
        Ipv4Addr::new(127, 0, 0, 1).into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).ping();

    // Assert that just receiving the ping message is accounted into the servers
    // anti-amplification budget
    pair.drive_client();
    pair.drive_server();
    assert_ne!(pair.server_conn_mut(server_ch).total_recvd(), 0);

    pair.drive();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );

    // Assert that the client's response to the PATH_CHALLENGE was an IMMEDIATE_ACK, instead of a
    // second ping
    let client_stats_after_migrate = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        client_stats_after_migrate.frame_tx.ping - client_stats_after_connect.frame_tx.ping,
        1
    );
    assert_eq!(
        client_stats_after_migrate.frame_tx.immediate_ack
            - client_stats_after_connect.frame_tx.immediate_ack,
        1
    );
}

/// XRAY-PATCH §13: a peer that only changed its port (NAT rebinding, a Hysteria port hop) keeps
/// the path's RTT estimate, also on IPv6 and as a v4-mapped address of a dual-stack socket; the
/// new path is still validated.
#[test]
fn port_only_migration_keeps_the_path_state() {
    let _guard = subscribe();
    for ip in [
        Ipv6Addr::LOCALHOST,
        Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped(),
    ] {
        let mut pair = Pair::default();
        pair.client.addr = SocketAddr::new(ip.into(), CLIENT_PORTS.lock().unwrap().next().unwrap());
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        let rtt = pair.server_conn_mut(server_ch).rtt();
        let challenges = pair
            .server_conn_mut(server_ch)
            .stats()
            .frame_tx
            .path_challenge;
        assert!(rtt < Duration::from_millis(10), "{ip}: {rtt:?}");

        pair.client
            .addr
            .set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.drive_server();
        assert_eq!(
            pair.server_conn_mut(server_ch).remote_address(),
            pair.client.addr
        );
        assert_eq!(pair.server_conn_mut(server_ch).rtt(), rtt, "{ip}");
        assert!(
            pair.server_conn_mut(server_ch)
                .stats()
                .frame_tx
                .path_challenge
                > challenges,
            "{ip}: the new path is validated"
        );
    }
}

fn test_flow_control(config: TransportConfig, window_size: usize) {
    let _guard = subscribe();
    let mut pair = Pair::new(
        Default::default(),
        ServerConfig {
            transport: Arc::new(config),
            ..server_config()
        },
    );
    let (client_ch, server_ch) = pair.connect();
    let msg = vec![0xAB; window_size + 10];

    // Stream reset before read
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    info!("writing");
    assert_eq!(pair.client_send(client_ch, s).write(&msg), Ok(window_size));
    assert_eq!(
        pair.client_send(client_ch, s).write(&msg[window_size..]),
        Err(WriteError::Blocked)
    );
    pair.drive();
    info!("resetting");
    pair.client_send(client_ch, s).reset(VarInt(42)).unwrap();
    pair.drive();

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert_eq!(
        chunks.next(usize::MAX).err(),
        Some(ReadError::Reset(VarInt(42)))
    );
    let _ = chunks.finalize();

    // Happy path
    info!("writing");
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(pair.client_send(client_ch, s).write(&msg), Ok(window_size));
    assert_eq!(
        pair.client_send(client_ch, s).write(&msg[window_size..]),
        Err(WriteError::Blocked)
    );

    pair.drive();
    let mut cursor = 0;
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => {
                cursor += chunk.bytes.len();
            }
            Ok(None) => {
                panic!("end of stream");
            }
            Err(ReadError::Blocked) => {
                break;
            }
            Err(e) => {
                panic!("{}", e);
            }
        }
    }
    let _ = chunks.finalize();

    info!("finished reading");
    assert_eq!(cursor, window_size);
    pair.drive();
    info!("writing");
    assert_eq!(pair.client_send(client_ch, s).write(&msg), Ok(window_size));
    assert_eq!(
        pair.client_send(client_ch, s).write(&msg[window_size..]),
        Err(WriteError::Blocked)
    );

    pair.drive();
    let mut cursor = 0;
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(true).unwrap();
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => {
                cursor += chunk.bytes.len();
            }
            Ok(None) => {
                panic!("end of stream");
            }
            Err(ReadError::Blocked) => {
                break;
            }
            Err(e) => {
                panic!("{}", e);
            }
        }
    }
    assert_eq!(cursor, window_size);
    let _ = chunks.finalize();
    info!("finished reading");
}

#[test]
fn stream_flow_control() {
    test_flow_control(
        TransportConfig {
            stream_receive_window: 2000u32.into(),
            ..TransportConfig::default()
        },
        2000,
    );
}

#[test]
fn conn_flow_control() {
    test_flow_control(
        TransportConfig {
            receive_window: 2000u32.into(),
            ..TransportConfig::default()
        },
        2000,
    );
}

#[test]
fn stop_opens_bidi() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 0);
    let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    assert_eq!(pair.client_streams(client_ch).send_streams(), 1);
    const ERROR: VarInt = VarInt(42);
    pair.client
        .connections
        .get_mut(&server_ch)
        .unwrap()
        .recv_stream(s)
        .stop(ERROR)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_eq!(pair.server_conn_mut(client_ch).streams().send_streams(), 0);
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);
    // XRAY-PATCH §2, §37: the reset sent at once is acknowledged, its send half freed and
    // not counted (upstream: 1 until the application writes; the count wrapped below 0).
    assert_eq!(pair.server_conn_mut(client_ch).streams().send_streams(), 0);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Err(ReadError::Blocked));
    let _ = chunks.finalize();

    assert_matches!(
        pair.server_send(server_ch, s).write(b"foo"),
        Err(WriteError::Stopped(ERROR))
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Stopped {
            id: _,
            error_code: ERROR
        }))
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
}

#[test]
fn implicit_open() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    let s1 = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let s2 = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s2).write(b"hello").unwrap();
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s1));
    assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s2));
    assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), None);
}

#[test]
fn zero_length_cid() {
    let _guard = subscribe();
    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(RandomConnectionIdGenerator::new(0));
    let mut pair = Pair::new(
        Arc::new(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..EndpointConfig::default()
        }),
        server_config(),
    );
    let (client_ch, server_ch) = pair.connect();
    // Ensure we can reconnect after a previous connection is cleaned up
    info!("closing");
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(42), Bytes::new());
    pair.drive();
    pair.server
        .connections
        .get_mut(&server_ch)
        .unwrap()
        .close(pair.time, VarInt(42), Bytes::new());
    pair.connect();
}

#[test]
fn keep_alive() {
    let _guard = subscribe();
    const IDLE_TIMEOUT: u64 = 10;
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            keep_alive_interval: Some(Duration::from_millis(IDLE_TIMEOUT / 2)),
            max_idle_timeout: Some(VarInt(IDLE_TIMEOUT)),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    // Run a good while longer than the idle timeout
    let end = pair.time + Duration::from_millis(20 * IDLE_TIMEOUT);
    while pair.time < end {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        assert!(!pair.client_conn_mut(client_ch).is_closed());
        assert!(!pair.server_conn_mut(server_ch).is_closed());
    }
}

#[test]
fn cid_rotation() {
    let _guard = subscribe();
    const CID_TIMEOUT: Duration = Duration::from_secs(2);

    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(*RandomConnectionIdGenerator::new(8).set_lifetime(CID_TIMEOUT));

    // Only test cid rotation on server side to have a clear output trace
    let server = Endpoint::new(
        Arc::new(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..EndpointConfig::default()
        }),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let client = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    let (_, server_ch) = pair.connect();

    let mut round: u64 = 1;
    let mut stop = pair.time;
    let end = pair.time + 5 * CID_TIMEOUT;

    use crate::LOC_CID_COUNT;
    use crate::cid_queue::CidQueue;
    let mut active_cid_num = CidQueue::LEN as u64 + 1;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);
    let mut left_bound = 0;
    let mut right_bound = active_cid_num - 1;

    while pair.time < end {
        stop += CID_TIMEOUT;
        // Run a while until PushNewCID timer fires
        while pair.time < stop {
            if !pair.step() {
                if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                    pair.time = time;
                }
            }
        }
        info!(
            "Checking active cid sequence range before {:?} seconds",
            round * CID_TIMEOUT.as_secs()
        );
        let _bound = (left_bound, right_bound);
        assert_matches!(
            pair.server_conn_mut(server_ch).active_local_cid_seq(),
            _bound
        );
        round += 1;
        left_bound += active_cid_num;
        right_bound += active_cid_num;
        pair.drive_server();
    }
}

#[test]
fn cid_retirement() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // Server retires current active remote CIDs
    pair.server_conn_mut(server_ch)
        .rotate_local_cid(1, Instant::now());
    pair.drive();
    // Any unexpected behavior may trigger TransportError::CONNECTION_ID_LIMIT_ERROR
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());
    assert_matches!(pair.client_conn_mut(client_ch).active_rem_cid_seq(), 1);

    use crate::LOC_CID_COUNT;
    use crate::cid_queue::CidQueue;
    let mut active_cid_num = CidQueue::LEN as u64;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);

    let next_retire_prior_to = active_cid_num + 1;
    pair.client_conn_mut(client_ch).ping();
    // Server retires all valid remote CIDs
    pair.server_conn_mut(server_ch)
        .rotate_local_cid(next_retire_prior_to, Instant::now());
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    assert_eq!(
        pair.client_conn_mut(client_ch).active_rem_cid_seq(),
        next_retire_prior_to,
    );
}

#[test]
fn finish_stream_flow_control_reordered() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive_client(); // Send stream data
    pair.server.drive(pair.time, pair.client.addr); // Receive

    // Issue flow control credit
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    pair.server.drive(pair.time, pair.client.addr);
    pair.server.delay_outbound(); // Delay it

    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive_client(); // Send FIN
    pair.server.drive(pair.time, pair.client.addr); // Acknowledge
    pair.server.finish_delay(); // Add flow control packets after
    pair.drive();

    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == s
    );
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();
}

#[test]
fn handshake_1rtt_handling() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    // Server now has 1-RTT keys, but remains in Handshake state until the TLS CFIN has
    // authenticated the client. Delay the final client handshake flight so that doesn't happen yet.
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.delay_outbound();

    // Send some 1-RTT data which will be received first.
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.client_send(client_ch, s).finish().unwrap();
    pair.client.drive(pair.time, pair.server.addr);

    // Add the handshake flight back on.
    pair.client.finish_delay();

    // XRAY-PATCH §20: the server queues the early 1-RTT packet and reads it once the
    // handshake flight completed the handshake, in the same step, so nothing is lost (upstream
    // dropped it and the client sent it again).
    pair.drive_client();
    pair.drive_server();
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();
    pair.drive();
    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
}

/// XRAY-PATCH §20: a client queues the server's Handshake packets that arrive before the
/// Initial packet with its keys, and completes the handshake when that one arrives.
#[test]
fn handshake_packets_before_their_keys_are_queued() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive(pair.time, pair.client.addr);
    let server_ch = pair.server.assert_accept();
    // The server's first flight spans several datagrams: the Initial with the ServerHello
    // comes first; deliver it last.
    assert!(pair.server.outbound.len() > 1);
    pair.server.outbound.rotate_left(1);
    pair.drive_server();
    pair.drive_client();
    assert!(!pair.client_conn_mut(client_ch).is_handshaking());
    pair.drive();
    assert_eq!(pair.server_conn_mut(server_ch).stats().path.lost_packets, 0);
}

#[test]
fn stop_before_finish() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    info!("stopping stream");
    const ERROR: VarInt = VarInt(42);
    pair.server_recv(server_ch, s).stop(ERROR).unwrap();
    pair.drive();

    assert_matches!(
        pair.client_send(client_ch, s).finish(),
        Err(FinishError::Stopped(ERROR))
    );
}

#[test]
fn a_repeated_stop_sending_keeps_the_stop_code() {
    let _guard = subscribe();
    const ERROR: VarInt = VarInt(42);
    for late in [false, true] {
        let mut pair = Pair::default();
        let (client_ch, server_ch) = pair.connect();
        let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
        pair.client_send(client_ch, s).write(b"hello").unwrap();
        pair.drive();

        // The first copy is held back until the probes have sent two more.
        pair.server_recv(server_ch, s).stop(ERROR).unwrap();
        pair.server.drive(pair.time, pair.client.addr);
        pair.server.delay_outbound();
        while pair
            .server_conn_mut(server_ch)
            .stats()
            .frame_tx
            .stop_sending
            < 2
        {
            pair.time = pair.server.next_wakeup().unwrap();
            pair.server.drive(pair.time, pair.client.addr);
        }
        if late {
            pair.drive();
            assert_eq!(
                pair.client_streams(client_ch).send_streams(),
                0,
                "freed before the late copy"
            );
        }
        pair.server.finish_delay();
        pair.drive_server();
        pair.drive();

        let received = pair.client_conn_mut(client_ch).stats().frame_rx;
        assert_eq!(received.stop_sending, 3, "late: {late}");
        assert_matches!(
            pair.client_send(client_ch, s).write(b"foo"),
            Err(WriteError::Stopped(ERROR))
        );
        assert_matches!(
            pair.client_send(client_ch, s).finish(),
            Err(FinishError::Stopped(ERROR))
        );
    }
}

#[test]
fn stop_during_finish() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
    info!("stopping and finishing stream");
    const ERROR: VarInt = VarInt(42);
    pair.server_recv(server_ch, s).stop(ERROR).unwrap();
    pair.drive_server();
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive_client();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Stopped { id, error_code: ERROR })) if id == s
    );
}

// Ensure we can recover from loss of tail packets when the congestion window is full
#[test]
fn congested_tail_loss() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    const TARGET: u64 = 2048;
    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    // Send data without receiving ACKs until the congestion state falls below target
    while pair.client_conn_mut(client_ch).congestion_window() > TARGET {
        let n = pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
        assert_eq!(n, 1024);
        pair.drive_client();
    }
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();
    // Ensure that the congestion state recovers after retransmits occur and are ACKed
    info!("recovering");
    pair.drive();
    assert!(pair.client_conn_mut(client_ch).congestion_window() > TARGET);
    pair.client_send(client_ch, s).write(&[42; 1024]).unwrap();
}

// Send a tail-loss probe when GSO segment_size is less than INITIAL_MTU
#[test]
fn tail_loss_small_segment_size() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // No datagrams frames received in the handshake.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, 0);

    const DGRAM_LEN: usize = 1000; // Below INITIAL_MTU after packet overhead.
    const DGRAM_NUM: u64 = 5; // Enough to build a GSO batch.

    info!("Sending an ack-eliciting datagram");
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Drop these packets on the server side.
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();

    // Doing one step makes the client advance time to the PTO fire time.
    info!("stepping forward to PTO");
    pair.step();

    // Still no datagrams frames received by the server.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, 0);

    // Now we can send another batch of datagrams, so the PTO can send them instead of
    // sending a ping.  These are small enough that the segment_size is less than the
    // INITIAL_MTU.
    info!("Sending datagram batch");
    for _ in 0..DGRAM_NUM {
        pair.client_datagrams(client_ch)
            .send(vec![0; DGRAM_LEN].into(), false)
            .unwrap();
    }

    // If this succeeds the datagrams are received by the server and the client did not
    // crash.
    pair.drive();

    // Finally the server should have received some datagrams.
    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_rx.datagram, DGRAM_NUM);
}

// Respect max_datagrams when TLP happens
#[test]
fn tail_loss_respect_max_datagrams() {
    let _guard = subscribe();
    let client_config = {
        let mut c_config = client_config();
        let mut t_config = TransportConfig::default();
        //Disabling GSO, so only a single segment should be sent per iops
        t_config.enable_segmentation_offload(false);
        c_config.transport_config(t_config.into());
        c_config
    };
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect_with(client_config);

    const DGRAM_LEN: usize = 1000; // High enough so GSO batch could be built
    const DGRAM_NUM: u64 = 5; // Enough to build a GSO batch.

    info!("Sending an ack-eliciting datagram");
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Drop these packets on the server side.
    assert!(!pair.server.inbound.is_empty());
    pair.server.inbound.clear();

    // Doing one step makes the client advance time to the PTO fire time.
    info!("stepping forward to PTO");
    pair.step();

    // start sending datagram batches but the first should be a TLP
    info!("Sending datagram batch");
    for _ in 0..DGRAM_NUM {
        pair.client_datagrams(client_ch)
            .send(vec![0; DGRAM_LEN].into(), false)
            .unwrap();
    }

    pair.drive();

    // Finally checking the number of sent udp datagrams match the number of iops
    let client_stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(client_stats.udp_tx.ios, client_stats.udp_tx.datagrams);
}

#[test]
fn datagram_send_recv() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    assert_matches!(pair.client_datagrams(client_ch).max_size(), Some(x) if x > 0);

    const DATA: &[u8] = b"whee";
    pair.client_datagrams(client_ch)
        .send(DATA.into(), true)
        .unwrap();
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::DatagramReceived)
    );
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), DATA);
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

#[test]
fn datagram_recv_buffer_overflow() {
    let _guard = subscribe();
    const PAYLOAD_WINDOW: usize = 100;
    const METADATA_WINDOW: usize = 2 * size_of::<Datagram>();
    const WINDOW: usize = PAYLOAD_WINDOW + METADATA_WINDOW;
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            // Account for exactly two datagrams of metadata space
            datagram_receive_buffer_size: Some(WINDOW),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    assert_eq!(
        pair.client_conn_mut(client_ch).datagrams().max_size(),
        Some(WINDOW - Datagram::SIZE_BOUND)
    );

    const DATA1: &[u8] = &[0xAB; (PAYLOAD_WINDOW / 3) + 1];
    const DATA2: &[u8] = &[0xBC; (PAYLOAD_WINDOW / 3) + 1];
    const DATA3: &[u8] = &[0xCD; (PAYLOAD_WINDOW / 3) + 1];
    pair.client_datagrams(client_ch)
        .send(DATA1.into(), true)
        .unwrap();
    pair.client_datagrams(client_ch)
        .send(DATA2.into(), true)
        .unwrap();
    pair.client_datagrams(client_ch)
        .send(DATA3.into(), true)
        .unwrap();
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::DatagramReceived)
    );
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), DATA2);
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), DATA3);
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);

    pair.client_datagrams(client_ch)
        .send(DATA1.into(), true)
        .unwrap();
    pair.drive();
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), DATA1);
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

/// Ferrum patch 11: the advertised `max_datagram_frame_size` is the configured
/// one, while the receive buffer still queues several such datagrams.
#[test]
fn datagram_advertised_frame_size_is_separate_from_the_receive_buffer() {
    let _guard = subscribe();
    const ADVERTISED: u64 = 1200;
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            max_datagram_frame_size: Some(ADVERTISED),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    let max = ADVERTISED as usize - Datagram::SIZE_BOUND;
    assert_eq!(
        pair.client_conn_mut(client_ch).datagrams().max_size(),
        Some(max)
    );
    let data: Vec<Bytes> = (0..4u8).map(|i| vec![i; max].into()).collect();
    for datagram in &data {
        pair.client_datagrams(client_ch)
            .send(datagram.clone(), false)
            .unwrap();
    }
    pair.drive();
    for datagram in &data {
        assert_eq!(&pair.server_datagrams(server_ch).recv().unwrap(), datagram);
    }
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

#[test]
fn datagram_send_buffer_overflow() {
    let _guard = subscribe();
    const PAYLOAD_WINDOW: usize = 100;
    const METADATA_WINDOW: usize = 2 * size_of::<Datagram>();
    const WINDOW: usize = PAYLOAD_WINDOW + METADATA_WINDOW;
    let client_config = {
        let mut config = client_config();
        let mut transport = TransportConfig::default();
        transport.datagram_send_buffer_size(WINDOW);
        config.transport_config(transport.into());
        config
    };
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect_with(client_config);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);

    // Keep the send buffer full so most sends evict the oldest queued datagram;
    // `payload_bytes` bookkeeping must survive sustained eviction
    const LEN: usize = (PAYLOAD_WINDOW / 3) + 1;
    for i in 0..10u8 {
        pair.client_datagrams(client_ch)
            .send(vec![i; LEN].into(), true)
            .unwrap();
    }
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::DatagramReceived)
    );
    // The window holds two datagrams, including their metadata.
    for i in 8..10u8 {
        assert_eq!(
            pair.server_datagrams(server_ch).recv().unwrap(),
            vec![i; LEN]
        );
    }
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

#[test]
fn datagram_send_buffer_space_preserves_queued_datagrams() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let mut client_config = client_config();
    let mut transport_config = TransportConfig::default();
    transport_config.datagram_send_buffer_size(100 + 3 * size_of::<Datagram>());
    client_config.transport_config(transport_config.into());
    let (client_ch, server_ch) = pair.connect_with(client_config);

    let first = Bytes::from_static(&[1; 7]);
    let second = Bytes::from_static(&[2; 2]);
    for data in [&first, &second] {
        pair.client_datagrams(client_ch)
            .send(data.clone(), true)
            .unwrap();
    }
    let available = pair.client_datagrams(client_ch).send_buffer_space();
    assert!(available > 0);
    let third = Bytes::from(vec![3; available]);
    pair.client_datagrams(client_ch)
        .send(third.clone(), true)
        .unwrap();
    pair.drive();

    for data in [first, second, third] {
        assert_eq!(pair.server_datagrams(server_ch).recv(), Some(data));
    }
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

#[test]
fn datagram_larger_than_send_buffer_is_too_large() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let mut client_config = client_config();
    let mut transport_config = TransportConfig::default();
    transport_config.datagram_send_buffer_size(1 + size_of::<Datagram>());
    client_config.transport_config(transport_config.into());
    let (client_ch, _) = pair.connect_with(client_config);

    assert_matches!(
        pair.client_datagrams(client_ch)
            .send(Bytes::from_static(&[0; 2]), true),
        Err(SendDatagramError::TooLarge)
    );
    assert_matches!(
        pair.client_datagrams(client_ch)
            .send(Bytes::from_static(&[0; 2]), false),
        Err(SendDatagramError::TooLarge)
    );
}

#[test]
fn datagram_send_buffer_metadata_boundaries() {
    let _guard = subscribe();
    for window in [
        0,
        size_of::<Datagram>() - 1,
        size_of::<Datagram>(),
        size_of::<Datagram>() + 1,
    ] {
        for drop in [true, false] {
            let mut pair = Pair::default();
            let mut client_config = client_config();
            let mut transport_config = TransportConfig::default();
            transport_config.datagram_send_buffer_size(window);
            client_config.transport_config(transport_config.into());
            let (client_ch, server_ch) = pair.connect_with(client_config);

            let Some(payload_capacity) = window.checked_sub(size_of::<Datagram>()) else {
                assert_matches!(
                    pair.client_datagrams(client_ch).send(Bytes::new(), drop),
                    Err(SendDatagramError::TooLarge)
                );
                continue;
            };

            // An exact fit succeeds, and rejecting a larger datagram preserves the queued one.
            let data = Bytes::from(vec![0xAB; payload_capacity]);
            pair.client_datagrams(client_ch)
                .send(data.clone(), drop)
                .unwrap();
            assert_matches!(
                pair.client_datagrams(client_ch)
                    .send(vec![0; payload_capacity + 1].into(), drop),
                Err(SendDatagramError::TooLarge)
            );
            pair.drive();
            assert_eq!(pair.server_datagrams(server_ch).recv(), Some(data));
            assert_matches!(pair.server_datagrams(server_ch).recv(), None);
        }
    }
}

#[test]
fn datagram_send_buffer_blocks_until_drained() {
    let _guard = subscribe();
    const LEN: usize = 4;
    let mut pair = Pair::default();
    let mut client_config = client_config();
    let mut transport_config = TransportConfig::default();
    transport_config.datagram_send_buffer_size(2 * (LEN + size_of::<Datagram>()));
    client_config.transport_config(transport_config.into());
    let (client_ch, server_ch) = pair.connect_with(client_config);

    for i in 0..2u8 {
        pair.client_datagrams(client_ch)
            .send(vec![i; LEN].into(), false)
            .unwrap();
    }
    let data = Bytes::from_static(&[2; LEN]);
    assert_eq!(
        pair.client_datagrams(client_ch).send(data.clone(), false),
        Err(SendDatagramError::Blocked(data.clone()))
    );
    pair.drive();
    for i in 0..2u8 {
        assert_eq!(
            pair.server_datagrams(server_ch).recv().unwrap(),
            vec![i; LEN]
        );
    }
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);

    pair.client_datagrams(client_ch)
        .send(data.clone(), false)
        .unwrap();
    pair.drive();
    assert_eq!(pair.server_datagrams(server_ch).recv(), Some(data));
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);
}

#[test]
fn datagram_unsupported() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            datagram_receive_buffer_size: None,
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    assert_matches!(pair.client_datagrams(client_ch).max_size(), None);

    match pair.client_datagrams(client_ch).send(Bytes::new(), true) {
        Err(SendDatagramError::UnsupportedByPeer) => {}
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("unexpected success"),
    }
}

#[test]
fn large_initial() {
    let _guard = subscribe();
    let server_config =
        ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![vec![0, 0, 0, 42]])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_crypto =
        client_crypto_with_alpn((0..1000u32).map(|x| x.to_be_bytes().to_vec()).collect());
    let cfg = ClientConfig::new(Arc::new(client_crypto));
    let client_ch = pair.begin_connect(cfg);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
/// Ensure that we don't yield a finish event before the actual FIN is acked so the peer isn't left
/// hanging
fn finish_acked() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    info!("client sends data to server");
    pair.drive_client(); // send data to server
    info!("server acknowledges data");
    pair.drive_server(); // process data and send data ack

    // Receive data
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);

    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    assert_matches!(chunks.next(usize::MAX), Err(ReadError::Blocked));
    let _ = chunks.finalize();

    // Finish before receiving data ack
    pair.client_send(client_ch, s).finish().unwrap();
    // Send FIN, receive data ack
    info!("client receives ACK, sends FIN");
    pair.drive_client();
    // Check for premature finish from data ack
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    // Process FIN ack
    info!("server ACKs FIN");
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == s
    );

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();
}

#[test]
/// Ensure that we don't yield a finish event while there's still unacknowledged data
fn finish_retransmit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive_client(); // send data to server
    pair.server.inbound.clear(); // Lose it

    // Send FIN
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive_client();
    // Process FIN
    pair.drive_server();
    // Receive FIN ack, but no data ack
    pair.drive_client();
    // Check for premature finish from FIN ack
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    // Recover
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == s
    );

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );

    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);

    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    assert_matches!(chunks.next(usize::MAX), Ok(None));
    let _ = chunks.finalize();
}

/// Ensures that exchanging data on a client-initiated bidirectional stream works past the initial
/// stream window.
#[test]
fn repeated_request_response() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: Arc::new(TransportConfig {
            max_concurrent_bidi_streams: 1u32.into(),
            ..TransportConfig::default()
        }),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    const REQUEST: &[u8] = b"hello";
    const RESPONSE: &[u8] = b"world";
    for _ in 0..3 {
        let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();

        pair.client_send(client_ch, s).write(REQUEST).unwrap();
        pair.client_send(client_ch, s).finish().unwrap();

        pair.drive();

        assert_eq!(pair.server_streams(server_ch).accept(Dir::Bi), Some(s));
        let mut recv = pair.server_recv(server_ch, s);
        let mut chunks = recv.read(false).unwrap();
        assert_matches!(
            chunks.next(usize::MAX),
            Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == REQUEST
        );

        assert_matches!(chunks.next(usize::MAX), Ok(None));
        let _ = chunks.finalize();
        pair.server_send(server_ch, s).write(RESPONSE).unwrap();
        pair.server_send(server_ch, s).finish().unwrap();

        pair.drive();

        let mut recv = pair.client_recv(client_ch, s);
        let mut chunks = recv.read(false).unwrap();
        assert_matches!(
            chunks.next(usize::MAX),
            Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == RESPONSE
        );
        assert_matches!(chunks.next(usize::MAX), Ok(None));
        let _ = chunks.finalize();
    }
}

/// Ensures that the client sends an anti-deadlock probe after an incomplete server's first flight
#[test]
fn handshake_anti_deadlock_probe() {
    let _guard = subscribe();

    let (cert, key) = big_cert_and_key();
    let server = server_config_with_cert(cert.clone(), key);
    let client = client_config_with_certs(vec![cert]);
    let mut pair = Pair::new(Default::default(), server);

    let client_ch = pair.begin_connect(client);
    // Client sends initial
    pair.drive_client();
    // Server sends first flight, gets blocked on anti-amplification
    pair.drive_server();
    // Client acks...
    pair.drive_client();
    // ...but it's lost, so the server doesn't get anti-amplification credit from it
    pair.server.inbound.clear();
    // Client sends an anti-deadlock probe, and the handshake completes as usual.
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

/// Ensures that the server can respond with 3 initial packets during the handshake
/// before the anti-amplification limit kicks in when MTUs are similar.
#[test]
fn server_can_send_3_inital_packets() {
    let _guard = subscribe();

    let (cert, key) = big_cert_and_key();
    let server = server_config_with_cert(cert.clone(), key);
    let client = client_config_with_certs(vec![cert]);
    let mut pair = Pair::new(Default::default(), server);

    let client_ch = pair.begin_connect(client);
    // Client sends initial
    pair.drive_client();
    // Server sends first flight, gets blocked on anti-amplification
    pair.drive_server();
    // Server should have queued 3 packets at this time
    assert_eq!(pair.client.inbound.len(), 3);

    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

/// Generate a big fat certificate that can't fit inside the initial anti-amplification limit
fn big_cert_and_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(
        Some("localhost".into())
            .into_iter()
            .chain((0..1000).map(|x| format!("foo_{x}")))
            .collect::<Vec<_>>(),
    )
    .unwrap();

    (
        cert.cert.into(),
        PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
    )
}

#[test]
fn malformed_token_len() {
    let _guard = subscribe();
    let client_addr = "[::2]:7890".parse().unwrap();
    let mut server = Endpoint::new(
        Default::default(),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let mut buf = Vec::with_capacity(server.config().get_max_udp_payload_size() as usize);
    server.handle(
        Instant::now(),
        client_addr,
        None,
        None,
        hex!("8900 0000 0101 0000 1b1b 841b 0000 0000 3f00")[..].into(),
        &mut buf,
    );
}

#[test]
fn loss_probe_requests_immediate_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();

    let stats_after_connect = pair.client_conn_mut(client_ch).stats();

    // Lose a ping
    let default_mtu = mem::replace(&mut pair.mtu, 0);
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.mtu = default_mtu;

    // Drive the connection further so a loss probe is sent
    pair.drive();

    // Assert that two IMMEDIATE_ACKs were sent (two loss probes)
    let stats_after_recovery = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        stats_after_recovery.frame_tx.immediate_ack - stats_after_connect.frame_tx.immediate_ack,
        2
    );
}

#[test]
/// This is mostly a sanity check to ensure our testing code is correctly dropping packets above the
/// pmtu
fn connect_too_low_mtu() {
    let _guard = subscribe();
    let mut pair = Pair::default();

    // The maximum payload size is lower than 1200, so no packages will get through!
    pair.mtu = 1000;

    pair.begin_connect(client_config());
    pair.drive();
    pair.server.assert_no_accept();
}

#[test]
fn connect_lost_mtu_probes_do_not_trigger_congestion_control() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.mtu = 1200;

    let (client_ch, server_ch) = pair.connect();
    pair.drive();

    let client_stats = pair.client_conn_mut(client_ch).stats();
    let server_stats = pair.server_conn_mut(server_ch).stats();

    // Sanity check (all MTU probes should have been lost)
    assert_eq!(client_stats.path.sent_plpmtud_probes, 6);
    assert_eq!(client_stats.path.lost_plpmtud_probes, 6);
    assert_eq!(server_stats.path.sent_plpmtud_probes, 6);
    assert_eq!(server_stats.path.lost_plpmtud_probes, 6);

    // No congestion events
    assert_eq!(client_stats.path.congestion_events, 0);
    assert_eq!(server_stats.path.congestion_events, 0);
}

#[test]
fn connect_detects_mtu() {
    let _guard = subscribe();
    let max_udp_payload_and_expected_mtu = &[(1200, 1200), (1400, 1400), (1500, 1436)];

    for &(pair_max_udp, expected_mtu) in max_udp_payload_and_expected_mtu {
        let mut pair = Pair::default();
        pair.mtu = pair_max_udp;
        let (client_ch, server_ch) = pair.connect();
        pair.drive();

        assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), expected_mtu);
        assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), expected_mtu);
    }
}

#[test]
fn migrate_detects_new_mtu_and_respects_original_peer_max_udp_payload_size() {
    let _guard = subscribe();

    let client_max_udp_payload_size: u16 = 1400;

    // Set up a client with a max payload size of 1400 (and use the defaults for the server)
    let server_endpoint_config = EndpointConfig::default();
    let server = Endpoint::new(
        Arc::new(server_endpoint_config),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let client_endpoint_config = EndpointConfig {
        max_udp_payload_size: VarInt::from(client_max_udp_payload_size),
        ..EndpointConfig::default()
    };
    let client = Endpoint::new(Arc::new(client_endpoint_config), None, true, None);
    let mut pair = Pair::new_from_endpoint(client, server);
    pair.mtu = 1300;

    // Connect
    let (client_ch, server_ch) = pair.connect();
    pair.drive();

    // Sanity check: MTUD ran to completion (the numbers differ because binary search stops when
    // changes are smaller than 20, otherwise both endpoints would converge at the same MTU of 1300)
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1298);
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), 1300);

    // Migrate client to a different port (and simulate a higher path MTU)
    pair.mtu = 1500;
    pair.client.addr = SocketAddr::new(
        Ipv4Addr::new(127, 0, 0, 1).into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).ping();
    pair.drive();

    // Sanity check: the server saw that the client address was updated
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );

    // MTU detection has successfully run after migrating, within quic-go's 21 bytes of the
    // client's max_udp_payload_size
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), 1387);

    // Sanity check: the client keeps the old MTU, because migration is triggered by incoming
    // packets from a different address
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1298);
}

#[test]
fn migration_mtu_probes_respect_anti_amplification_limit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    // XRAY-PATCH §17: the search ends at quic-go's size, not at `DEFAULT_MTU`
    let found_mtu = pair.server_conn_mut(server_ch).path_mtu();
    assert_eq!(found_mtu, 1436);

    // The server's own counters. From here on everything it receives comes from the client's new
    // address, and everything it sends goes there too, bar the single padded PATH_CHALLENGE it
    // sends to the old address when it migrates.
    let server_stats = |pair: &mut Pair| pair.server_conn_mut(server_ch).stats();
    let before = server_stats(&mut pair);

    let path_responses = |pair: &mut Pair| {
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .path_response
    };
    let path_responses_before = path_responses(&mut pair);

    // The client shows up at a new IP address, as after a NAT rebinding that changed its public
    // address. The server starts MTU discovery from scratch for the new path.
    pair.client.addr = SocketAddr::new(
        Ipv4Addr::new(127, 0, 0, 1).into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(&[0xab; 700]).unwrap();

    // Until the new path is validated, the server includes a PATH_CHALLENGE in every packet it
    // sends there, padded to `INITIAL_MTU`; only MTU probes are larger. Lose the datagrams of up to
    // `INITIAL_MTU` so the path stays unvalidated, and deliver the probes.
    let lose = |datagram: &[u8]| datagram.len() <= usize::from(INITIAL_MTU);

    // Delivering the client's data from its new address migrates the server onto the new path,
    // where MTU discovery starts over from `INITIAL_MTU`
    assert!(step_losing_server_datagrams(&mut pair, lose));
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), INITIAL_MTU);

    // Hold the path unvalidated for as long as the server keeps trying to validate it, which ends
    // when its path validation timer expires, because every PATH_CHALLENGE is lost
    while pair.server_conn_mut(server_ch).remote_address() == pair.client.addr {
        let now = server_stats(&mut pair);
        let sent = now.udp_tx.bytes - before.udp_tx.bytes;
        let received = now.udp_rx.bytes - before.udp_rx.bytes;
        info!(
            sent,
            received, "bytes exchanged with the unvalidated address"
        );
        // The anti-amplification limit is three times the bytes received on the path.
        // `poll_transmit` still starts a full-size datagram while any of that budget is left, and
        // the PATH_CHALLENGE to the old address is counted here too, so allow two more datagrams
        // of the unvalidated path's `INITIAL_MTU` on top.
        assert!(
            sent < 3 * received + 2 * u64::from(INITIAL_MTU),
            "server sent {sent} bytes to an unvalidated address it received {received} bytes from"
        );
        // MTU probes are not subject to the limit above, so they must wait for validation
        assert_eq!(
            now.path.sent_plpmtud_probes, before.path.sent_plpmtud_probes,
            "server sent an MTU probe to an unvalidated address"
        );
        assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), INITIAL_MTU);
        if !step_losing_server_datagrams(&mut pair, lose) {
            break;
        }
    }
    assert_eq!(
        path_responses(&mut pair),
        path_responses_before,
        "no PATH_CHALLENGE should have reached the client yet"
    );

    // More data from the client lifts the limit, a PATH_CHALLENGE gets through, the path is
    // validated, and MTU discovery runs on it, back up from `INITIAL_MTU`
    pair.client_send(client_ch, s).write(&[0xab; 700]).unwrap();
    pair.drive();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
    assert!(path_responses(&mut pair) > path_responses_before);
    assert!(server_stats(&mut pair).path.sent_plpmtud_probes > before.path.sent_plpmtud_probes);
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), found_mtu);
}

/// Like [`Pair::step`], but drops the server's datagrams to the client's current address for which
/// `lose` returns true, and all of its datagrams to any other address
///
/// Returns false once neither endpoint has anything scheduled.
fn step_losing_server_datagrams(pair: &mut Pair, lose: impl Fn(&[u8]) -> bool) -> bool {
    pair.drive_client();

    pair.server.drive(pair.time, pair.client.addr);
    for (transmit, datagram) in pair.server.outbound.drain(..) {
        if transmit.destination != pair.client.addr || lose(&datagram) || datagram.len() > pair.mtu
        {
            continue;
        }
        let arrival = pair.time + pair.latency;
        let datagram = datagram.as_ref().into();
        pair.client
            .inbound
            .push_back((arrival, transmit.ecn, datagram));
    }

    match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
        Some(t) => {
            pair.time = pair.time.max(t);
            true
        }
        None => false,
    }
}

#[test]
fn connect_never_runs_mtud_again() {
    let _guard = subscribe();
    let mut server_config = server_config();
    let mut client_config = client_config();

    // Note: we use an infinite idle timeout to ensure we can wait 600 seconds without the
    // connection closing
    Arc::get_mut(&mut server_config.transport)
        .unwrap()
        .max_idle_timeout(None);
    Arc::get_mut(&mut client_config.transport)
        .unwrap()
        .max_idle_timeout(None);

    let mut pair = Pair::new(Default::default(), server_config);
    pair.mtu = 1400;
    let (client_ch, server_ch) = pair.connect_with(client_config);
    pair.drive();

    // Sanity check: the mtu has been discovered
    let client_conn = pair.client_conn_mut(client_ch);
    assert_eq!(client_conn.path_mtu(), 1400);
    assert_eq!(client_conn.stats().path.sent_plpmtud_probes, 8);
    assert_eq!(client_conn.stats().path.lost_plpmtud_probes, 4);
    let server_conn = pair.server_conn_mut(server_ch);
    assert_eq!(server_conn.path_mtu(), 1400);
    assert_eq!(server_conn.stats().path.sent_plpmtud_probes, 8);
    assert_eq!(server_conn.stats().path.lost_plpmtud_probes, 4);

    // Sanity check: the mtu does not change after the fact, even though the link now supports a
    // higher udp payload size
    pair.mtu = 1500;
    pair.drive();
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1400);
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), 1400);

    // XRAY-PATCH §18: like quic-go, MTUD does not run again, not even after 600 seconds
    pair.time += Duration::from_secs(600);
    pair.client_conn_mut(client_ch).ping();
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(client_ch).is_closed());
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1400);
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), 1400);
}

#[test]
fn blackhole_after_mtu_change_repairs_itself() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.mtu = 1500;
    let (client_ch, server_ch) = pair.connect();
    pair.drive();

    // Sanity check
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1436);
    assert_eq!(pair.server_conn_mut(server_ch).path_mtu(), 1436);

    // Back to the base MTU
    pair.mtu = 1200;

    // The payload will be sent in a single packet, because the detected MTU was 1444, but it will
    // be dropped because the link no longer supports that packet size!
    let payload = vec![42; 1300];
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(&payload).unwrap();
    let out_of_bounds = pair.drive_bounded();

    if out_of_bounds {
        panic!("Connections never reached an idle state");
    }

    let recv = pair.server_recv(server_ch, s);
    let buf = stream_chunks(recv);

    // The whole packet arrived in the end
    assert_eq!(buf.len(), 1300);

    // Sanity checks (black hole detected after 3 lost packets)
    let client_stats = pair.client_conn_mut(client_ch).stats();
    assert!(client_stats.path.lost_packets >= 3);
    assert!(client_stats.path.congestion_events >= 3);
    assert_eq!(client_stats.path.black_holes_detected, 1);
}

/// Bytes of `payload` that arrive over a stream of the client's while `pair` runs
fn upload(
    pair: &mut Pair,
    client_ch: ConnectionHandle,
    server_ch: ConnectionHandle,
    payload: &[u8],
    mut on_step: impl FnMut(&mut Pair, usize),
) -> usize {
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let (mut written, mut received) = (0, 0);
    for _ in 0..200_000 {
        if received == payload.len() {
            break;
        }
        while written < payload.len() {
            match pair.client_send(client_ch, s).write(&payload[written..]) {
                Ok(n) => written += n,
                Err(WriteError::Blocked) => break,
                Err(e) => panic!("{e}"),
            }
        }
        on_step(pair, received);
        if !pair.step() {
            // Idle, but for what is on the way
            let next = [pair.client.next_wakeup(), pair.server.next_wakeup()];
            if let Some(next) = next.into_iter().flatten().min() {
                pair.time = pair.time.max(next);
            }
        }
        let mut recv = pair.server_recv(server_ch, s);
        let Ok(mut chunks) = recv.read(true) else {
            continue;
        };
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            received += chunk.bytes.len();
        }
        let _ = chunks.finalize();
    }
    received
}

/// A 1500-byte path with 40 ms of RTT, its MTU found; the connection never idles out
fn wide_path() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut transport = TransportConfig::default();
    transport.initial_mtu(1280).min_mtu(1280);
    transport.max_idle_timeout(None);
    // Fills the path whatever it loses
    transport.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
    let transport = Arc::new(transport);
    let mut server = server_config();
    server.transport_config(transport.clone());
    let mut client = client_config();
    client.transport_config(transport);
    let mut pair = Pair::new(Default::default(), server);
    pair.latency = Duration::from_millis(20);
    pair.mtu = 1472;
    let (client_ch, server_ch) = pair.connect_with(client);
    pair.drive();
    assert_eq!(pair.client_conn_mut(client_ch).path_mtu(), 1441);
    (pair, client_ch, server_ch)
}

/// The path narrows from 1500 to 1350 bytes (1322 of UDP payload) under an upload
#[test]
fn an_upload_outlives_a_narrower_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = wide_path();

    let payload = vec![42; 1 << 20];
    let mut narrowed = None;
    let received = upload(
        &mut pair,
        client_ch,
        server_ch,
        &payload,
        |pair, received| {
            if received > payload.len() / 3 && narrowed.is_none() {
                pair.mtu = 1322;
                narrowed = Some(pair.time);
            }
        },
    );
    assert_eq!(received, payload.len());
    let took = pair.time - narrowed.unwrap();
    assert!(took < Duration::from_secs(5), "{took:?}");
    let stats = pair.client_conn_mut(client_ch).stats().path;
    assert_eq!((stats.black_holes_detected, stats.current_mtu), (1, 1280));

    // A minute later the search finds what the path carries now
    let probes = stats.sent_plpmtud_probes;
    pair.time += Duration::from_secs(59);
    assert_eq!(
        upload(&mut pair, client_ch, server_ch, &[1; 100], |_, _| ()),
        100
    );
    pair.drive();
    let stats = pair.client_conn_mut(client_ch).stats().path;
    assert_eq!(stats.sent_plpmtud_probes, probes);
    pair.time += Duration::from_secs(2);
    assert_eq!(
        upload(&mut pair, client_ch, server_ch, &[1; 100], |_, _| ()),
        100
    );
    pair.drive();
    let stats = pair.client_conn_mut(client_ch).stats().path;
    assert!(stats.sent_plpmtud_probes > probes);
    assert!((1300..=1322).contains(&stats.current_mtu), "{stats:?}");
}

/// Nor while the MTU search runs under the upload: packets of the sizes it left
/// behind are still lost and delivered then
#[test]
fn random_loss_is_no_black_hole() {
    for (loss, uploads) in [(0.01, 5), (0.03, 5), (0.05, 40)] {
        for seed in 0..uploads {
            let (mut pair, client_ch, server_ch) = wide_path();
            // Fast before the search starts over: an ACK then tells of many losses
            upload(&mut pair, client_ch, server_ch, &[42; 4 << 20], |_, _| ());
            let now = pair.time;
            pair.client_conn_mut(client_ch).path_changed(now);
            pair.lose(loss, seed);
            let payload = vec![42; 2 << 20];
            let received = upload(&mut pair, client_ch, server_ch, &payload, |_, _| ());
            assert_eq!(received, payload.len());
            let stats = pair.client_conn_mut(client_ch).stats().path;
            assert!(stats.lost_packets > 5, "{stats:?}");
            assert_eq!(
                stats.black_holes_detected, 0,
                "{loss}, seed {seed}: {stats:?}"
            );
        }
    }
}

#[test]
fn mtud_probes_include_immediate_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();

    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.path.sent_plpmtud_probes, 4);

    // Each probe contains a ping and an immediate ack
    assert_eq!(stats.frame_tx.ping, 4);
    assert_eq!(stats.frame_tx.immediate_ack, 4);
}

#[test]
fn packet_splitting_with_default_mtu() {
    let _guard = subscribe();

    // The payload needs to be split in 2 in order to be sent, because it is higher than the max MTU
    let payload = vec![42; 1300];

    let mut pair = Pair::default();
    pair.mtu = 1200;
    let (client_ch, _) = pair.connect();
    pair.drive();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    pair.client_send(client_ch, s).write(&payload).unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    assert_eq!(pair.client.outbound.len(), 2);

    pair.drive_client();
    assert_eq!(pair.server.inbound.len(), 2);
}

#[test]
fn packet_splitting_not_necessary_after_higher_mtu_discovered() {
    let _guard = subscribe();
    let payload = vec![42; 1300];

    let mut pair = Pair::default();
    pair.mtu = 1500;

    let (client_ch, _) = pair.connect();
    pair.drive();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    pair.client_send(client_ch, s).write(&payload).unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    assert_eq!(pair.client.outbound.len(), 1);

    pair.drive_client();
    assert_eq!(pair.server.inbound.len(), 1);
}

#[test]
fn single_ack_eliciting_packet_triggers_ack_after_delay() {
    let _guard = subscribe();
    let mut pair = Pair::default_with_deterministic_pns();
    let (client_ch, _) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();

    let stats_after_connect = pair.client_conn_mut(client_ch).stats();

    let start = pair.time;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client(); // Send ping
    pair.drive_server(); // Process ping
    pair.drive_client(); // Give the client a chance to process an ack, so our assertion can fail

    // Sanity check: the time hasn't advanced in the meantime)
    assert_eq!(pair.time, start);

    let stats_after_ping = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        stats_after_ping.frame_tx.ping - stats_after_connect.frame_tx.ping,
        1
    );
    assert_eq!(
        stats_after_ping.frame_rx.acks - stats_after_connect.frame_rx.acks,
        0
    );

    pair.client.capture_inbound_packets = true;
    pair.drive();
    let stats_after_drive = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        stats_after_drive.frame_rx.acks - stats_after_ping.frame_rx.acks,
        1
    );

    // The time is start + max_ack_delay
    let default_max_ack_delay_ms = TransportParameters::default().max_ack_delay.into_inner();
    assert_eq!(
        pair.time,
        start + Duration::from_millis(default_max_ack_delay_ms)
    );

    // The ACK delay is properly calculated
    assert_eq!(pair.client.captured_packets.len(), 1);
    let mut frames = frame::Iter::new(pair.client.captured_packets.remove(0).into())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(frames.len(), 1);
    if let Frame::Ack(ack) = frames.remove(0) {
        let ack_delay_exp = TransportParameters::default().ack_delay_exponent;
        let delay = ack.delay << ack_delay_exp.into_inner();
        assert_eq!(delay, default_max_ack_delay_ms * 1_000);
    } else {
        panic!("Expected ACK frame");
    }

    // Sanity check: no loss probe was sent, because the delayed ACK was received on time
    assert_eq!(
        stats_after_drive.frame_tx.ping - stats_after_connect.frame_tx.ping,
        1
    );
}

/// XRAY-PATCH 40: a server with `local_ack_delay` advertises that
/// `max_ack_delay` and `ack_delay_exponent`, acknowledges within the delay
/// and encodes the ACK delay with the exponent, so the client reads it right.
#[test]
fn local_ack_delay_is_advertised_and_kept() {
    let _guard = subscribe();
    let max_ack_delay = Duration::from_millis(40);
    let mut cfg = server_config();
    let mut transport = TransportConfig::default();
    transport
        .deterministic_packet_numbers(true)
        .local_ack_delay(Some((max_ack_delay, 8)));
    cfg.transport = Arc::new(transport);
    let mut pair = Pair::new(Default::default(), cfg);
    let (client_ch, _) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();
    let params = (pair.client_conn_mut(client_ch).crypto_session())
        .transport_parameters()
        .unwrap()
        .unwrap();
    assert_eq!(params.max_ack_delay, VarInt(40));
    assert_eq!(params.ack_delay_exponent, VarInt(8));

    let start = pair.time;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.drive_server();
    pair.client.capture_inbound_packets = true;
    pair.drive();
    assert_eq!(pair.time, start + max_ack_delay);
    assert_eq!(pair.client.captured_packets.len(), 1);
    let frames = frame::Iter::new(pair.client.captured_packets.remove(0).into())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let [Frame::Ack(ack)] = &frames[..] else {
        panic!("expected one ACK frame: {frames:?}");
    };
    assert_eq!(ack.delay << 8, 40_000 / 256 * 256);
}

#[test]
fn immediate_ack_triggers_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default_with_deterministic_pns();
    let (client_ch, _) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();

    let acks_after_connect = pair.client_conn_mut(client_ch).stats().frame_rx.acks;

    pair.client_conn_mut(client_ch).immediate_ack();
    pair.drive_client(); // Send immediate ack
    pair.drive_server(); // Process immediate ack
    pair.drive_client(); // Give the client a chance to process the ack

    let acks_after_ping = pair.client_conn_mut(client_ch).stats().frame_rx.acks;

    assert_eq!(acks_after_ping - acks_after_connect, 1);
}

#[test]
fn out_of_order_ack_eliciting_packet_triggers_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default_with_deterministic_pns();
    let (client_ch, server_ch) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();

    let default_mtu = pair.mtu;

    let client_stats_after_connect = pair.client_conn_mut(client_ch).stats();
    let server_stats_after_connect = pair.server_conn_mut(server_ch).stats();

    // Send a packet that won't arrive right away (it will be dropped and be re-sent later)
    pair.mtu = 0;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Sanity check (ping sent, no ACK received)
    let client_stats_after_first_ping = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        client_stats_after_first_ping.frame_tx.ping - client_stats_after_connect.frame_tx.ping,
        1
    );
    assert_eq!(
        client_stats_after_first_ping.frame_rx.acks - client_stats_after_connect.frame_rx.acks,
        0
    );

    // Restore the default MTU and send another ping, which will arrive earlier than the dropped one
    pair.mtu = default_mtu;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.drive_server();
    pair.drive_client();

    // Client sanity check (ping sent, one ACK received)
    let client_stats_after_second_ping = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        client_stats_after_second_ping.frame_tx.ping - client_stats_after_connect.frame_tx.ping,
        2
    );
    assert_eq!(
        client_stats_after_second_ping.frame_rx.acks - client_stats_after_connect.frame_rx.acks,
        1
    );

    // Server checks (single ping received, ACK sent)
    let server_stats_after_second_ping = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after_second_ping.frame_rx.ping - server_stats_after_connect.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after_second_ping.frame_tx.acks - server_stats_after_connect.frame_tx.acks,
        1
    );
}

#[test]
fn single_ack_eliciting_packet_with_ce_bit_triggers_immediate_ack() {
    let _guard = subscribe();
    let mut pair = Pair::default_with_deterministic_pns();
    let (client_ch, _) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();

    let stats_after_connect = pair.client_conn_mut(client_ch).stats();

    let start = pair.time;

    pair.client_conn_mut(client_ch).ping();

    pair.congestion_experienced = true;
    pair.drive_client(); // Send ping
    pair.congestion_experienced = false;

    pair.drive_server(); // Process ping, send ACK in response to congestion
    pair.drive_client(); // Process ACK

    // Sanity check: the time hasn't advanced in the meantime)
    assert_eq!(pair.time, start);

    let stats_after_ping = pair.client_conn_mut(client_ch).stats();
    assert_eq!(
        stats_after_ping.frame_tx.ping - stats_after_connect.frame_tx.ping,
        1
    );
    assert_eq!(
        stats_after_ping.frame_rx.acks - stats_after_connect.frame_rx.acks,
        1
    );
    assert_eq!(
        stats_after_ping.path.congestion_events - stats_after_connect.path.congestion_events,
        1
    );
}

fn setup_ack_frequency_test(max_ack_delay: Duration) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut client_config = client_config_with_deterministic_pns();
    let mut ack_freq_config = AckFrequencyConfig::default();
    ack_freq_config
        .ack_eliciting_threshold(10u32.into())
        .max_ack_delay(Some(max_ack_delay));
    Arc::get_mut(&mut client_config.transport)
        .unwrap()
        .ack_frequency_config(Some(ack_freq_config))
        .mtu_discovery_config(None); // To keep traffic cleaner

    let mut pair = Pair::default_with_deterministic_pns();
    pair.latency = Duration::from_millis(10); // Need latency to avoid an RTT = 0
    let (client_ch, server_ch) = pair.connect_with(client_config);
    pair.drive();

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .ack_frequency,
        1
    );
    assert_eq!(pair.client_conn_mut(client_ch).stats().frame_tx.ping, 0);
    (pair, client_ch, server_ch)
}

/// Verify that max ACK delay is counted from the first ACK-eliciting packet
#[test]
fn ack_frequency_ack_delayed_from_first_of_flight() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(Duration::from_millis(30));

    // The client sends the following frames:
    //
    // * 0 ms: ping
    // * 5 ms: ping x2
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    pair.time += Duration::from_millis(5);
    for _ in 0..2 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }

    pair.time += Duration::from_millis(5);
    // Server: receive the first ping and send no ACK
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: receive the second and third pings and send no ACK
    pair.time += Duration::from_millis(10);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        2
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: Send an ACK after ACK delay expires
    pair.time += Duration::from_millis(20);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        1
    );
}

#[test]
fn ack_frequency_ack_sent_after_max_ack_delay() {
    let _guard = subscribe();
    let max_ack_delay = Duration::from_millis(30);
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(max_ack_delay);

    // Client sends a ping
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Server: receive the ping, send no ACK
    pair.time += pair.latency;
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: send an ack after max_ack_delay has elapsed
    pair.time += max_ack_delay;
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        0
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        1
    );
}

#[test]
fn ack_frequency_ack_sent_after_packets_above_threshold() {
    let _guard = subscribe();
    let max_ack_delay = Duration::from_millis(30);
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(max_ack_delay);

    // The client sends the following frames:
    //
    // * 0 ms: ping
    // * 5 ms: ping (11x)
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    pair.time += Duration::from_millis(5);
    for _ in 0..11 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }

    // Server: receive the first ping, send no ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: receive the remaining pings, send ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        11
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        1
    );
}

#[test]
fn ack_frequency_ack_sent_after_reordered_packets_below_threshold() {
    let _guard = subscribe();
    let max_ack_delay = Duration::from_millis(30);
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(max_ack_delay);

    // The client sends the following frames:
    //
    // * 0 ms: ping
    // * 5 ms: ping (lost)
    // * 5 ms: ping
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    pair.time += Duration::from_millis(5);

    // Send and lose an ack-eliciting packet
    pair.mtu = 0;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Restore the default MTU and send another ping, which will arrive earlier than the dropped one
    pair.mtu = DEFAULT_MTU;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Server: receive first ping, send no ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: receive second ping, send no ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );
}

#[test]
fn ack_frequency_ack_sent_after_reordered_packets_above_threshold() {
    let _guard = subscribe();
    let max_ack_delay = Duration::from_millis(30);
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(max_ack_delay);

    // Send a ping
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Send and lose two ack-eliciting packets
    pair.time += Duration::from_millis(5);
    pair.mtu = 0;
    for _ in 0..2 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }

    // Restore the default MTU and send another ping, which will arrive earlier than the dropped ones
    pair.mtu = DEFAULT_MTU;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();

    // Server: receive first ping, send no ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        0
    );

    // Server: receive remaining ping, send ACK
    pair.time += Duration::from_millis(5);
    let server_stats_before = pair.server_conn_mut(server_ch).stats();
    pair.drive_server();
    let server_stats_after = pair.server_conn_mut(server_ch).stats();
    assert_eq!(
        server_stats_after.frame_rx.ping - server_stats_before.frame_rx.ping,
        1
    );
    assert_eq!(
        server_stats_after.frame_tx.acks - server_stats_before.frame_tx.acks,
        1
    );
}

#[test]
fn ack_frequency_update_max_delay() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = setup_ack_frequency_test(Duration::from_millis(200));

    // Ack frequency was sent initially
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .ack_frequency,
        1
    );

    // Client sends a PING
    info!("first ping");
    pair.client_conn_mut(client_ch).ping();
    pair.drive();

    // No change in ACK frequency
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .ack_frequency,
        1
    );

    // RTT jumps, client sends another ping
    info!("delayed ping");
    pair.latency *= 10;
    pair.client_conn_mut(client_ch).ping();
    pair.drive();

    // ACK frequency updated
    assert!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .ack_frequency
            >= 2
    );
}

fn stream_chunks(mut recv: RecvStream) -> Vec<u8> {
    let mut buf = Vec::new();

    let mut chunks = recv.read(true).unwrap();
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        buf.extend(chunk.bytes);
    }

    let _ = chunks.finalize();

    buf
}

/// Verify that an endpoint which receives but does not send ACK-eliciting data still receives ACKs
/// occasionally. This is not required for conformance, but makes loss detection more responsive and
/// reduces receiver memory use.
#[test]
fn pure_sender_voluntarily_acks() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let receiver_acks_initial = pair.server_conn_mut(server_ch).stats().frame_rx.acks;

    for _ in 0..100 {
        const MSG: &[u8] = b"hello";
        pair.client_datagrams(client_ch)
            .send(Bytes::from_static(MSG), true)
            .unwrap();
        pair.drive();
        assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), MSG);
    }

    let receiver_acks_final = pair.server_conn_mut(server_ch).stats().frame_rx.acks;
    assert!(receiver_acks_final > receiver_acks_initial);
}

/// Initials rejected under saturation (here via `max_incoming(0)`) are dropped without
/// sending a response: the client times out rather than receiving a CONNECTION_REFUSED.
#[test]
fn silently_drop_rejected_initials() {
    let _guard = subscribe();
    let mut server_config = server_config();
    server_config.max_incoming(0);
    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);

    let client_ch = pair.begin_connect(client_config());
    pair.drive();
    pair.server.assert_no_accept();
    // `drive()` stops once the client's only remaining timer is its idle timeout; advance
    // past it so the unanswered attempt gives up.
    pair.time += Duration::from_secs(60);
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TimedOut,
        })
    );
}

#[test]
fn reject_manually() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(|_| IncomingConnectionBehavior::Reject);

    // The server should now reject incoming connections.
    let client_ch = pair.begin_connect(client_config());
    pair.drive();
    pair.server.assert_no_accept();
    let client = pair.client.connections.get_mut(&client_ch).unwrap();
    assert!(client.is_closed());
    assert!(matches!(
        client.poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(close)
        }) if close.error_code == TransportErrorCode::CONNECTION_REFUSED
    ));
}

#[test]
fn validate_then_reject_manually() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new({
        let mut i = 0;
        move |incoming| {
            if incoming.remote_address_validated() {
                assert_eq!(i, 1);
                i += 1;
                IncomingConnectionBehavior::Reject
            } else {
                assert_eq!(i, 0);
                i += 1;
                IncomingConnectionBehavior::Retry
            }
        }
    });

    // The server should now retry and reject incoming connections.
    let client_ch = pair.begin_connect(client_config());
    pair.drive();
    pair.server.assert_no_accept();
    let client = pair.client.connections.get_mut(&client_ch).unwrap();
    assert!(client.is_closed());
    assert!(matches!(
        client.poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(close)
        }) if close.error_code == TransportErrorCode::CONNECTION_REFUSED
    ));
    pair.drive();
    assert_matches!(pair.client_conn_mut(client_ch).poll(), None);
    assert_eq!(pair.client.known_connections(), 0);
    assert_eq!(pair.client.known_cids(), 0);
    assert_eq!(pair.server.known_connections(), 0);
    assert_eq!(pair.server.known_cids(), 0);
}

#[test]
fn endpoint_and_connection_impl_send_sync() {
    const fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<Endpoint>();
    is_send_sync::<Connection>();
}

#[test]
fn stream_gso() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();

    let initial_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;

    // Send 20KiB of stream data, which comfortably fits inside two `tests::util::MAX_DATAGRAMS`
    // datagram batches
    info!("sending");
    for _ in 0..20 {
        pair.client_send(client_ch, s).write(&[0; 1024]).unwrap();
    }
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();
    let final_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    assert_eq!(final_ios - initial_ios, 2);
}

#[test]
fn datagram_gso() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // Sending ack-eliciting packet from server let client send ACK, which prevents
    // sending bundled ACK for a while.
    pair.server_datagrams(server_ch)
        .send(Bytes::new(), false)
        .unwrap();
    pair.drive();

    let initial_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    let initial_bytes = pair.client_conn_mut(client_ch).stats().udp_tx.bytes;

    // Send 10 datagrams above half the MTU, which fits inside a `tests::util::MAX_DATAGRAMS`
    // datagram batch
    info!("sending");
    const DATAGRAM_LEN: usize = 1024;
    const DATAGRAMS: usize = 10;
    for _ in 0..DATAGRAMS {
        pair.client_datagrams(client_ch)
            .send(Bytes::from_static(&[0; DATAGRAM_LEN]), false)
            .unwrap();
    }
    pair.drive();
    let final_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    let final_bytes = pair.client_conn_mut(client_ch).stats().udp_tx.bytes;
    assert_eq!(final_ios - initial_ios, 1);
    // Expected overhead: flags + CID + PN + tag + frame type + frame length = 1 + 8 + 1 + 16 + 1 + 2 = 29
    assert_eq!(
        final_bytes - initial_bytes,
        ((29 + DATAGRAM_LEN) * DATAGRAMS) as u64
    );
}

#[test]
fn gso_truncation() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    let initial_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;

    // Send three application datagrams such that each is large to be combined with another in a
    // single MTU, and the second datagram would require an unreasonably large amount of padding to
    // produce a QUIC packet of the same length as the first.
    info!("sending");
    const SIZES: [usize; 3] = [1024, 768, 768];
    for len in SIZES {
        pair.client_datagrams(client_ch)
            .send(vec![0; len].into(), false)
            .unwrap();
    }
    pair.drive();
    let final_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    assert_eq!(final_ios - initial_ios, 2);
    for len in SIZES {
        assert_eq!(
            pair.server_datagrams(server_ch)
                .recv()
                .expect("datagram lost")
                .len(),
            len
        );
    }
}

#[test]
fn pad_initial_to_min_mtu() {
    let _guard = subscribe();
    for min_mtu in [INITIAL_MTU, 1280, 1333] {
        let mut transport = TransportConfig::default();
        transport
            .initial_mtu(1452)
            .min_mtu(min_mtu)
            .mtu_discovery_config(None);
        let mut config = client_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();
        let client_ch = pair.begin_connect(config);
        let expected_size = usize::from(min_mtu);

        // Check the first Initial and two PTO retransmissions after dropping it.
        for attempt in 0..3 {
            pair.client.drive(pair.time, pair.server.addr);
            assert!(!pair.client.outbound.is_empty());
            for (transmit, data) in &pair.client.outbound {
                assert_eq!(transmit.size, expected_size);
                assert_eq!(data.len(), expected_size);
            }
            if attempt < 2 {
                pair.client.outbound.clear();
                pair.time = pair.client.next_wakeup().unwrap();
            }
        }

        pair.drive();
        let server_ch = pair.server.assert_accept();
        pair.finish_connect(client_ch, server_ch);
    }
}

#[test]
fn min_mtu_does_not_pad_application_data() {
    let _guard = subscribe();
    const MTU: u16 = 1333;
    let mut transport = TransportConfig::default();
    transport.min_mtu(MTU).mtu_discovery_config(None);
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect_with(config);

    let message = Bytes::from_static(b"hello");
    pair.client_datagrams(client_ch)
        .send(message.clone(), false)
        .unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    assert_eq!(pair.client.outbound.len(), 1);
    assert!(pair.client.outbound[0].0.size < usize::from(MTU));
    assert!(pair.client.outbound[0].1.len() < usize::from(MTU));
    pair.drive();
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), message);
}

#[test]
fn min_mtu_does_not_pad_zero_rtt_batch_tail() {
    let _guard = subscribe();
    const MTU: u16 = 1333;
    for pad_to_mtu in [false, true] {
        let mut transport = TransportConfig::default();
        transport
            // Allow the Initial and 0-RTT data to be sent in one GSO batch without pacing delays.
            .initial_rtt(Duration::from_millis(10))
            .min_mtu(MTU)
            .mtu_discovery_config(None)
            .pad_to_mtu(pad_to_mtu);
        let mut config = client_config();
        config.transport_config(Arc::new(transport));
        let mut pair = Pair::default();

        // Establish a session to resume with 0-RTT.
        let (client_ch, _) = pair.connect_with(config.clone());
        let now = pair.time;
        pair.client_conn_mut(client_ch)
            .close(now, VarInt(0), Bytes::new());
        pair.drive();

        let client_ch = pair.begin_connect(config);
        assert!(pair.client_conn_mut(client_ch).has_0rtt());
        let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
        let data = vec![42; 3_000];
        assert_eq!(
            pair.client_send(client_ch, stream).write(&data),
            Ok(data.len())
        );
        pair.client_send(client_ch, stream).finish().unwrap();
        pair.client.drive(pair.time, pair.server.addr);

        // The first datagram contains the Initial; the last contains only 0-RTT data.
        assert_eq!(pair.client_conn_mut(client_ch).stats().udp_tx.ios, 1);
        assert!(pair.client.outbound.len() > 1);
        assert_eq!(
            pair.client.outbound.front().unwrap().0.size,
            usize::from(MTU)
        );
        let (transmit, buffer) = pair.client.outbound.back().unwrap();
        assert_eq!(transmit.size, buffer.len());
        if pad_to_mtu {
            assert_eq!(transmit.size, usize::from(MTU));
        } else {
            assert!(transmit.size < usize::from(MTU));
        }

        pair.drive();
        assert!(pair.client_conn_mut(client_ch).accepted_0rtt());
        let server_ch = pair.server.assert_accept();
        let mut recv = pair.server_recv(server_ch, stream);
        let mut chunks = recv.read(true).unwrap();
        let mut received = Vec::new();
        while let Some(chunk) = chunks.next(usize::MAX).unwrap() {
            received.extend_from_slice(&chunk.bytes);
        }
        let _ = chunks.finalize();
        assert_eq!(received, data);
    }
}

#[test]
fn min_mtu_limits_application_loss_probes() {
    let _guard = subscribe();
    const MIN_MTU: u16 = 1280;
    const MTU: u16 = 1452;
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(MTU)
        .min_mtu(MIN_MTU)
        .mtu_discovery_config(None)
        .pad_to_mtu(true);
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect_with(config);

    pair.client_conn_mut(client_ch).ping();
    pair.client.drive(pair.time, pair.server.addr);
    assert_eq!(pair.client.outbound.len(), 1);
    assert_eq!(pair.client.outbound[0].0.size, usize::from(MTU));
    pair.client.outbound.clear();

    // Fill the loss probe with stream data to check the configured minimum MTU is the limit.
    pair.time = pair.client.next_wakeup().unwrap();
    let now = pair.time;
    let client = pair.client_conn_mut(client_ch);
    client.handle_timeout(now);
    let stream = client.streams().open(Dir::Uni).unwrap();
    client.send_stream(stream).write(&[42; 3000]).unwrap();
    let mut buf = Vec::new();
    let transmit = client.poll_transmit(now, 1, &mut buf).unwrap();
    assert_eq!(transmit.size, usize::from(MIN_MTU));
    assert_eq!(buf.len(), usize::from(MIN_MTU));
    pair.drive();
}

#[test]
fn pad_server_initial_to_min_mtu() {
    let _guard = subscribe();
    const MIN_MTU: u16 = 1333;
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(1452)
        .min_mtu(MIN_MTU)
        .mtu_discovery_config(None);
    let mut config = server_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::new(Default::default(), config);
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive(pair.time, pair.client.addr);
    let (transmit, data) = pair.server.outbound.front().unwrap();
    assert_eq!(transmit.size, usize::from(MIN_MTU));
    assert_eq!(data.len(), usize::from(MIN_MTU));

    pair.drive();
    let server_ch = pair.server.assert_accept();
    pair.finish_connect(client_ch, server_ch);
}

#[test]
fn min_mtu_respects_peer_max_udp_payload_size() {
    let _guard = subscribe();
    const PEER_MAX: u16 = 1280;
    let mut transport = TransportConfig::default();
    transport.min_mtu(1452).mtu_discovery_config(None);
    let mut config = server_config();
    config.transport_config(Arc::new(transport));
    let server = Endpoint::new(Default::default(), Some(Arc::new(config)), true, None);
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config.max_udp_payload_size(PEER_MAX).unwrap();
    let client = Endpoint::new(Arc::new(endpoint_config), None, true, None);
    let mut pair = Pair::new_from_endpoint(client, server);
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive(pair.time, pair.client.addr);
    let (transmit, data) = pair.server.outbound.front().unwrap();
    assert_eq!(transmit.size, usize::from(PEER_MAX));
    assert_eq!(data.len(), usize::from(PEER_MAX));

    pair.drive();
    let server_ch = pair.server.assert_accept();
    pair.finish_connect(client_ch, server_ch);
}

/// Verify that UDP datagrams are padded to MTU if specified in the transport config.
#[test]
fn pad_to_mtu() {
    let _guard = subscribe();
    const MTU: u16 = 1333;
    let client_config = {
        let mut c_config = client_config();
        let t_config = TransportConfig {
            initial_mtu: MTU,
            mtu_discovery_config: None,
            pad_to_mtu: true,
            ..TransportConfig::default()
        };
        c_config.transport_config(t_config.into());
        c_config
    };
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect_with(client_config);

    let initial_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    pair.server.capture_inbound_packets = true;

    info!("sending");
    // Send two datagrams significantly smaller than MTU, but large enough to require two UDP datagrams.
    const LEN_1: usize = 800;
    const LEN_2: usize = 600;
    pair.client_datagrams(client_ch)
        .send(vec![0; LEN_1].into(), false)
        .unwrap();
    pair.client_datagrams(client_ch)
        .send(vec![0; LEN_2].into(), false)
        .unwrap();
    pair.client.drive(pair.time, pair.server.addr);

    // Check padding
    assert_eq!(pair.client.outbound.len(), 2);
    assert_eq!(pair.client.outbound[0].0.size, usize::from(MTU));
    assert_eq!(pair.client.outbound[0].1.len(), usize::from(MTU));
    assert_eq!(pair.client.outbound[1].0.size, usize::from(MTU));
    assert_eq!(pair.client.outbound[1].1.len(), usize::from(MTU));
    pair.drive_client();
    assert_eq!(pair.server.inbound.len(), 2);
    assert_eq!(pair.server.inbound[0].2.len(), usize::from(MTU));
    assert_eq!(pair.server.inbound[1].2.len(), usize::from(MTU));
    pair.drive();

    // Check that both datagrams ended up in the same GSO batch
    let final_ios = pair.client_conn_mut(client_ch).stats().udp_tx.ios;
    assert_eq!(final_ios - initial_ios, 1);

    assert_eq!(
        pair.server_datagrams(server_ch)
            .recv()
            .expect("datagram lost")
            .len(),
        LEN_1
    );
    assert_eq!(
        pair.server_datagrams(server_ch)
            .recv()
            .expect("datagram lost")
            .len(),
        LEN_2
    );
}

/// Verify that a large application datagram is sent successfully when an ACK frame too large to fit
/// alongside it is also queued, in exactly 2 UDP datagrams.
#[test]
fn large_datagram_with_acks() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // Force the client to generate a large ACK frame by dropping several packets
    for _ in 0..10 {
        pair.server_conn_mut(server_ch).ping();
        pair.drive_server();
        pair.client.inbound.pop_back();
        pair.server_conn_mut(server_ch).ping();
        pair.drive_server();
    }

    let max_size = pair.client_datagrams(client_ch).max_size().unwrap();
    let msg = Bytes::from(vec![0; max_size]);
    pair.client_datagrams(client_ch)
        .send(msg.clone(), true)
        .unwrap();
    let initial_datagrams = pair.client_conn_mut(client_ch).stats().udp_tx.datagrams;
    pair.drive();
    let final_datagrams = pair.client_conn_mut(client_ch).stats().udp_tx.datagrams;
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), msg);
    assert_eq!(final_datagrams - initial_datagrams, 2);
}

/// Verify that an ACK prompted by receipt of many non-ACK-eliciting packets is sent alongside
/// outgoing application datagrams too large to coexist in the same packet with it.
#[test]
fn voluntary_ack_with_large_datagrams() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();

    // Prompt many large ACKs from the server
    let initial_datagrams = pair.client_conn_mut(client_ch).stats().udp_tx.datagrams;
    // Send enough packets that we're confident some packet numbers will be skipped, ensuring that
    // larger ACKs occur
    const COUNT: usize = 256;
    for _ in 0..COUNT {
        let max_size = pair.client_datagrams(client_ch).max_size().unwrap();
        pair.client_datagrams(client_ch)
            .send(vec![0; max_size].into(), true)
            .unwrap();
        pair.drive();
    }
    let final_datagrams = pair.client_conn_mut(client_ch).stats().udp_tx.datagrams;
    // Failure may indicate `max_size` is too small and ACKs are reliably being packed into the same
    // datagram, which is reasonable behavior but makes this test ineffective.
    assert_ne!(
        final_datagrams - initial_datagrams,
        COUNT as u64,
        "client should have sent some ACK-only packets"
    );
}

#[test]
fn path_changes_unblock_oversized_datagrams() {
    let _guard = subscribe();
    for migrate in [false, true] {
        let mut pair = Pair::default();
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        let old_max = pair.server_datagrams(server_ch).max_size().unwrap();
        assert!(old_max > 1200);
        let empty_space = pair.server_datagrams(server_ch).send_buffer_space();
        let data = Bytes::from(vec![42; old_max]);
        loop {
            match pair.server_datagrams(server_ch).send(data.clone(), false) {
                Ok(()) => {}
                Err(SendDatagramError::Blocked(_)) => break,
                Err(error) => panic!("unexpected send error: {error}"),
            }
        }
        while pair.server_conn_mut(server_ch).poll().is_some() {}

        pair.mtu = 1200;
        if migrate {
            // XRAY-PATCH §13: a new address, as a port-only change keeps the path's MTU.
            pair.client.addr = SocketAddr::new(
                Ipv4Addr::new(127, 0, 0, 1).into(),
                CLIENT_PORTS.lock().unwrap().next().unwrap(),
            );
            pair.client_conn_mut(client_ch).ping();
            pair.drive_client();
            // Process migration without transmitting, so sends cannot free the buffer first.
            let mut buf = Vec::new();
            while let Some((received, ecn, packet)) = pair.server.inbound.pop_front() {
                let Some(DatagramEvent::ConnectionEvent(ch, event)) =
                    pair.server
                        .handle(received, pair.client.addr, None, ecn, packet, &mut buf)
                else {
                    panic!("expected a connection event");
                };
                assert_eq!(ch, server_ch);
                pair.server_conn_mut(ch).handle_event(event);
            }
            assert_eq!(
                pair.server_conn_mut(server_ch).remote_address(),
                pair.client.addr
            );
        } else {
            let now = pair.time;
            pair.server_conn_mut(server_ch).path_changed(now);
        }

        assert!(pair.server_datagrams(server_ch).max_size().unwrap() < old_max);
        assert_eq!(
            pair.server_datagrams(server_ch).send_buffer_space(),
            empty_space
        );
        assert!(
            iter::from_fn(|| pair.server_conn_mut(server_ch).poll())
                .any(|event| matches!(event, Event::DatagramsUnblocked))
        );

        let small = Bytes::from_static(b"small");
        pair.server_datagrams(server_ch)
            .send(small.clone(), false)
            .unwrap();
        pair.drive();
        assert_eq!(pair.client_datagrams(client_ch).recv(), Some(small));
        assert_eq!(pair.client_datagrams(client_ch).recv(), None);
    }
}

/// Verify that dropping oversized datagrams will trigger a DatagramsUnblocked event.
/// Verify that dropping oversized datagrams will trigger a DatagramsUnblocked event.
#[test]
fn oversized_datagrams_trigger_unblock() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    // Start the connection with a large MTU.
    const INITIAL_MTU: usize = 1300;
    pair.mtu = INITIAL_MTU;

    let mut client_config = client_config();
    let mut transport_config = TransportConfig::default();
    let send_buffer_size = transport_config.datagram_send_buffer_size;
    transport_config.initial_mtu(INITIAL_MTU as u16);
    client_config.transport_config(transport_config.into());

    let (client_ch, _) = pair.connect_with(client_config);

    // Send datagrams until the send buffer is full.
    let max_size = pair.client_datagrams(client_ch).max_size().unwrap();
    let data = vec![0; max_size];
    loop {
        match pair
            .client_datagrams(client_ch)
            .send(data.clone().into(), false)
        {
            Ok(_) => {}
            Err(SendDatagramError::Blocked(_)) => {
                break;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    // Set the MTU to a smaller value so the queued datagrams cannot be sent.
    pair.mtu = 1200;

    // Drive the pair until black hole detection kicks in and the path MTU is adjusted.
    while pair.step() {
        let err = loop {
            if let Err(e) = pair
                .client_datagrams(client_ch)
                .send(data.clone().into(), false)
            {
                break e;
            }
        };
        match err {
            SendDatagramError::Blocked(_) => {
                // continue with the next step but drain the DatagramsUnblocked events
                // emitted datagrams were sent out.
                while let Some(event) = pair.client_conn_mut(client_ch).poll() {
                    tracing::info!("ignoring connection event: {event:?}");
                }
            }
            SendDatagramError::TooLarge => {
                // mtu adjusted, break the loop
                break;
            }
            _ => panic!("unexpected error: {err}"),
        }
    }

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .path
            .black_holes_detected,
        1,
        "expected a black hole to have been detected",
    );

    assert_eq!(
        pair.client_datagrams(client_ch).send_buffer_space(),
        send_buffer_size - size_of::<Datagram>(),
        "expected the send buffer to be empty after too large datagrams were dropped",
    );
    match pair.client_conn_mut(client_ch).poll() {
        Some(Event::DatagramsUnblocked) => {}
        _ => panic!("expected DatagramsUnblocked event"),
    }
}

#[test]
fn ack_bundled_with_datagrams() {
    let _guard = subscribe();
    let mut pair = Pair::default_with_deterministic_pns();
    let (client_ch, server_ch) = pair.connect_with(client_config_with_deterministic_pns());

    // Send packet from client and then send from server. the packet from server should include ACKs
    pair.client_datagrams(client_ch)
        .send(vec![0; 1].into(), false)
        .unwrap();
    pair.drive_client();
    pair.drive_server();

    let server_tx_acks_before_datagram = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
    let server_tx_packets_before_datagram =
        pair.server_conn_mut(server_ch).stats().udp_tx.datagrams;

    pair.server_datagrams(server_ch)
        .send(vec![0; 1].into(), false)
        .unwrap();
    pair.drive_server();

    let server_tx_acks_after_datagram = pair.server_conn_mut(server_ch).stats().frame_tx.acks;

    assert_eq!(
        server_tx_acks_before_datagram + 1,
        server_tx_acks_after_datagram,
        "server should have sent ACK frame along with DATAGRAM frame"
    );
    assert_eq!(
        server_tx_packets_before_datagram + 1,
        pair.server_conn_mut(server_ch).stats().udp_tx.datagrams,
        "server should not have sent two or more QUIC packets"
    );

    pair.drive();

    // No more acks should be sent from server since ACK to the first packet has been sent with the datagram
    assert_eq!(
        server_tx_acks_after_datagram,
        pair.server_conn_mut(server_ch).stats().frame_tx.acks,
        "server should not sent ACK frames"
    );
}

#[test]
fn reject_short_idcid() {
    let _guard = subscribe();
    let client_addr = "[::2]:7890".parse().unwrap();
    let mut server = Endpoint::new(
        Default::default(),
        Some(Arc::new(server_config())),
        true,
        None,
    );
    let now = Instant::now();
    let mut buf = Vec::with_capacity(server.config().get_max_udp_payload_size() as usize);
    // Initial header that has an empty DCID but is otherwise well-formed
    let mut initial = BytesMut::from(hex!("c4 00000001 00 00 00 3f").as_ref());
    initial.resize(MIN_INITIAL_SIZE.into(), 0);
    let event = server.handle(now, client_addr, None, None, initial, &mut buf);
    let Some(DatagramEvent::Response(Transmit { .. })) = event else {
        panic!("expected an initial close");
    };
}

/// Ensure that a connection can be made when a preferred address is advertised by the server,
/// regardless of whether the address is actually used.
#[test]
fn preferred_address() {
    let _guard = subscribe();
    let mut server_config = server_config();
    server_config.preferred_address_v6(Some("[::1]:65535".parse().unwrap()));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    pair.connect();
}

/// XRAY-PATCH §22: a client of [`ClientShape::Firefox`] as xray-quic
/// configures it (Firefox 156's windows, 1252-byte IPv4 packets).
fn firefox_client_config(alpn: Option<Vec<Vec<u8>>>) -> ClientConfig {
    firefox_client_config_for(alpn, ClientShape::Firefox)
}

fn firefox_client_config_for(alpn: Option<Vec<Vec<u8>>>, shape: ClientShape) -> ClientConfig {
    let mut transport = TransportConfig::default();
    transport
        .client_shape(shape)
        .max_idle_timeout(Some(VarInt::from_u32(30_000).into()))
        .initial_mtu(1252)
        .min_mtu(1252)
        .stream_receive_window(VarInt::from_u32(12_582_912))
        .receive_window(VarInt::from_u32(25_165_824))
        .max_concurrent_bidi_streams(100u32.into())
        .max_concurrent_uni_streams(100u32.into());
    let crypto = match alpn {
        Some(alpn) => client_crypto_with_alpn(alpn),
        None => client_crypto(),
    };
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    config
}

/// A pair whose endpoints issue Firefox's 3-byte connection IDs.
fn firefox_pair(server_config: ServerConfig) -> Pair {
    let mut endpoint = EndpointConfig::default();
    endpoint.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(3)));
    Pair::new(Arc::new(endpoint), server_config)
}

/// One client Initial decrypted.
struct ClientInitial {
    dcid: ConnectionId,
    scid: ConnectionId,
    number: u64,
    /// The packet number's encoded length
    number_len: usize,
    /// The packet's length
    len: usize,
    /// Its CRYPTO frames, `(offset, data)`; any other frame fails
    crypto: Vec<(u64, Bytes)>,
}

/// The client Initial a datagram starts with, and the bytes after it.
fn decrypt_client_initial(datagram: &[u8]) -> (ClientInitial, Bytes) {
    let parser = crate::packet::FixedLengthConnectionIdParser::new(0);
    let (partial, rest) = PartialDecode::new(datagram.into(), &parser, &[1], false).unwrap();
    let len = partial.len();
    let dcid = *partial.dst_cid();
    let keys = crypto::ServerConfig::initial_keys(&server_crypto(), 1, &dcid).unwrap();
    let mut packet = partial.finish(Some(&*keys.header.remote)).unwrap();
    let crate::packet::Header::Initial(header) = &packet.header else {
        panic!("not an Initial");
    };
    let (scid, number_len) = (header.src_cid, header.number.len());
    let number = header.number.expand(0);
    keys.packet
        .remote
        .decrypt(number, &packet.header_data, &mut packet.payload)
        .unwrap();
    let crypto = frame::Iter::new(packet.payload.freeze())
        .unwrap()
        .map(|frame| match frame.unwrap() {
            frame::Frame::Crypto(c) => (c.offset, c.data),
            other => panic!("a Firefox client's first Initials carry only CRYPTO: {other:?}"),
        })
        .collect();
    let initial = ClientInitial {
        dcid,
        scid,
        number,
        number_len,
        len,
        crypto,
    };
    (initial, rest.map(BytesMut::freeze).unwrap_or_default())
}

/// The `(offset, len)` of each CRYPTO frame.
fn chunks(initial: &ClientInitial) -> Vec<(usize, usize)> {
    (initial.crypto.iter())
        .map(|(offset, data)| (*offset as usize, data.len()))
        .collect()
}

/// The ClientHello the Initials carry, which must be whole, and the
/// transport parameters in it.
fn client_hello(initials: &[&ClientInitial]) -> (Vec<u8>, TransportParameters) {
    let mut hello = Vec::new();
    for (offset, data) in initials.iter().flat_map(|i| i.crypto.iter()) {
        let end = *offset as usize + data.len();
        if hello.len() < end {
            hello.resize(end, 0);
        }
        hello[*offset as usize..end].copy_from_slice(data);
    }
    let covered: usize = initials
        .iter()
        .flat_map(|i| chunks(i))
        .map(|(_, n)| n)
        .sum();
    assert_eq!(covered, hello.len(), "each byte once");
    assert_eq!(hello[0], 1);
    let len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize;
    assert_eq!(hello.len(), 4 + len, "the whole hello");
    let mut at = 4 + 2 + 32;
    at += 1 + hello[at] as usize;
    at += 2 + u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
    at += 1 + hello[at] as usize;
    at += 2;
    while at < hello.len() {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let n = u16::from_be_bytes([hello[at + 2], hello[at + 3]]) as usize;
        let body = &hello[at + 4..at + 4 + n];
        if kind == 57 {
            let params = TransportParameters::read(Side::Server, &mut &body[..]).unwrap();
            return (hello, params);
        }
        at += 4 + n;
    }
    panic!("no quic_transport_parameters");
}

/// The client's first-flight datagrams.
fn first_flight(pair: &mut Pair, config: ClientConfig) -> (ConnectionHandle, Vec<Bytes>) {
    pair.client.outbound.clear();
    let ch = pair.begin_connect(config);
    pair.client.drive(pair.time, pair.server.addr);
    let datagrams = pair
        .client
        .outbound
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    (ch, datagrams)
}

/// XRAY-PATCH §22: neqo's first flight. One Initial per datagram, padded
/// with zeros after the packet to 1252 bytes; the ClientHello in two CRYPTO
/// frames cut in the middle of the server name, the part after the cut
/// first; a 3-byte source and 8 to 20-byte destination connection ID; a
/// random first packet number; neqo's transport parameters. The quinn
/// server takes it and the handshake completes.
#[test]
fn firefox_first_flight_is_neqos() {
    let _guard = subscribe();
    for shape in [ClientShape::Firefox, ClientShape::Firefox148] {
        let mut pair = firefox_pair(server_config());
        let (client_ch, datagrams) =
            first_flight(&mut pair, firefox_client_config_for(None, shape));
        assert_eq!(datagrams.len(), 1, "rustls's hello fits one packet");
        let (initial, rest) = decrypt_client_initial(&datagrams[0]);
        assert_eq!(datagrams[0].len(), 1252);
        assert_eq!(initial.len + rest.len(), 1252);
        assert!(
            !rest.is_empty() && rest.iter().all(|b| *b == 0),
            "zeros after the packet"
        );
        assert!((8..=20).contains(&initial.dcid.len()));
        assert_eq!(initial.scid.len(), 3);
        assert!((1..=1024).contains(&initial.number));
        let (hello, params) = client_hello(&[&initial]);
        let chunks = chunks(&initial);
        assert_eq!(chunks.len(), 2, "{chunks:?}");
        let (right, left) = (chunks[0], chunks[1]);
        assert_eq!(left.0, 0);
        assert_eq!(left.1, right.0, "the cut joins the halves");
        let name = b"localhost";
        let at = hello.windows(name.len()).position(|w| w == name).unwrap();
        assert_eq!(
            right.0,
            at + name.len() / 2,
            "cut in the middle of the name"
        );
        assert_eq!(params.max_ack_delay, VarInt(20));
        assert_eq!(params.active_connection_id_limit, VarInt(8));
        assert_eq!(
            params.initial_max_stream_data_bidi_local,
            VarInt(12_582_912)
        );
        assert_eq!(params.initial_max_stream_data_bidi_remote, VarInt(1 << 20));
        assert_eq!(params.initial_max_stream_data_uni, VarInt(1 << 20));
        assert_eq!(params.max_idle_timeout, VarInt(30_000));
        assert_eq!(params.initial_src_cid, Some(initial.scid));

        pair.drive();
        let server_ch = pair.server.assert_accept();
        pair.finish_connect(client_ch, server_ch);
        // quinn's server issues as many IDs as the client allows (8): the client
        // keeps them all.
        pair.drive();
        assert_eq!(
            pair.client_conn_mut(client_ch)
                .stats()
                .frame_rx
                .new_connection_id,
            7
        );
        assert!(!pair.client_conn_mut(client_ch).is_handshaking());
        assert_eq!(pair.client.connections.len(), 1);
    }
}

/// XRAY-PATCH §22: a hello of more than one packet goes out like Firefox
/// 156's 1899-byte one: the first packet carries half of it, the part after
/// the server name's middle first, the second packet the rest; each
/// datagram 1252 bytes with zeros after the packet.
#[test]
fn firefox_slices_a_two_packet_hello_like_neqo() {
    let _guard = subscribe();
    // Long ALPN names make rustls's hello about 1900 bytes, after its SNI.
    let mut alpn: Vec<Vec<u8>> = (0..7u8).map(|i| vec![b'a' + i; 230]).collect();
    alpn.push(b"h3".to_vec());
    let server = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn.clone())));
    let mut pair = firefox_pair(server);
    let (client_ch, datagrams) = first_flight(&mut pair, firefox_client_config(Some(alpn)));
    assert_eq!(datagrams.len(), 2);
    let (first, first_rest) = decrypt_client_initial(&datagrams[0]);
    let (second, second_rest) = decrypt_client_initial(&datagrams[1]);
    for (datagram, rest) in [(&datagrams[0], &first_rest), (&datagrams[1], &second_rest)] {
        assert_eq!(datagram.len(), 1252);
        assert!(!rest.is_empty() && rest.iter().all(|b| *b == 0));
    }
    assert_eq!(second.number, first.number + 1);
    assert_eq!((first.dcid, first.scid), (second.dcid, second.scid));
    let (hello, _) = client_hello(&[&first, &second]);
    let total = hello.len();
    assert!(total > 1236 && total < 2 * 1236, "{total}");
    let (one, two) = (chunks(&first), chunks(&second));
    // The share of the first packet is half the hello (neqo `limit`), cut
    // in the middle of the name: the chunk after the cut first, then the
    // one before it; the second packet carries what is left. Where the
    // name falls depends on the hello's extension order, which varies.
    let name = b"localhost";
    let mid = hello.windows(name.len()).position(|w| w == name).unwrap() + name.len() / 2;
    let limit = total / 2;
    let (left, right) = crate::connection::sni_slicing::first_packet_chunks(total, mid, limit);
    let sent: Vec<_> = [right, left].into_iter().filter(|c| c.1 > 0).collect();
    assert_eq!(one, sent, "{mid} {total}");
    let rest: Vec<_> = crate::connection::sni_slicing::unsent(total, &[left, right])
        .into_iter()
        .map(|gap| (gap.start, gap.len()))
        .collect();
    assert_eq!(two, rest, "{mid} {total}");
    // The name is never whole in one CRYPTO frame.
    for (offset, len) in one.iter().chain(&two) {
        let pos = mid - name.len() / 2;
        assert!(
            !(*offset <= pos && pos + name.len() <= offset + len),
            "{offset} {len}"
        );
    }

    pair.drive();
    let server_ch = pair.server.assert_accept();
    pair.finish_connect(client_ch, server_ch);
}

/// XRAY-PATCH §22: the server's streams start with Firefox's 1 MiB credit,
/// which grows once the client reads: more than that arrives whole on
/// server-opened uni and bidi streams.
#[test]
fn firefox_peer_streams_get_more_than_their_initial_credit() {
    let _guard = subscribe();
    let mut pair = firefox_pair(server_config());
    let (client_ch, server_ch) = pair.connect_with(firefox_client_config(None));
    const LEN: usize = 3 << 20;
    let data: Vec<u8> = (0..LEN).map(|i| i as u8).collect();
    for dir in [Dir::Uni, Dir::Bi] {
        let s = pair.server_streams(server_ch).open(dir).unwrap();
        let mut sent = 0;
        let mut received = Vec::new();
        for _ in 0..1000 {
            if sent < LEN {
                sent += pair
                    .server_send(server_ch, s)
                    .write(&data[sent..])
                    .unwrap_or(0);
                if sent == LEN {
                    pair.server_send(server_ch, s).finish().unwrap();
                }
            }
            pair.drive();
            let mut recv = pair.client_recv(client_ch, s);
            if let Ok(mut chunks) = recv.read(true) {
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    received.extend_from_slice(&chunk.bytes);
                }
                let _ = chunks.finalize();
            }
            if received.len() == LEN {
                break;
            }
        }
        assert_eq!(received.len(), LEN, "{dir:?}");
        assert!(received == data, "{dir:?}");
    }
    assert_eq!(pair.client.connections.len(), 1);
}

/// XRAY-PATCH 33: with `raised_stream_receive_window` a stream's window
/// stays the advertised 64 KiB while it is read, until the server raises the
/// limits; then it grows to the raised window once read.
#[test]
fn held_stream_window_grows_only_once_raised() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(VarInt::from_u32(65_536))
        .receive_window(VarInt::from_u32(8_585_216))
        .raised_stream_receive_window(Some(VarInt::from_u32(8 << 20)))
        .max_stream_receive_window(VarInt::from_u32(8 << 20))
        .max_receive_window(VarInt::from_u32(20 << 20));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = vec![7; 4 << 20];
    let mut sent = 0;
    let mut accepted = false;
    // Writes what the credit allows, then the server reads it all.
    let mut round = |pair: &mut Pair| {
        let before = sent;
        for _ in 0..20 {
            sent += pair
                .client_send(client_ch, s)
                .write(&data[sent..])
                .unwrap_or(0);
            pair.drive();
        }
        if !accepted {
            assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s));
            accepted = true;
        }
        let mut recv = pair.server_recv(server_ch, s);
        let mut chunks = recv.read(false).unwrap();
        while let Ok(Some(_)) = chunks.next(usize::MAX) {}
        let _ = chunks.finalize();
        pair.drive();
        sent - before
    };
    for _ in 0..3 {
        assert_eq!(round(&mut pair), 65_536, "held at the advertised window");
    }
    pair.server_conn_mut(server_ch)
        .set_receive_window(VarInt::from_u32(20 << 20));
    pair.drive();
    assert_eq!(round(&mut pair), 65_536, "the credit already granted");
    assert!(round(&mut pair) > 1 << 20, "the raised window once read");
}

/// XRAY-PATCH 33: a stream of which little was read (a request's headers)
/// keeps its advertised credit after the raise, so many such streams leave
/// the connection's window to the one that is read.
#[test]
fn raised_window_waits_for_more_than_a_request_head() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(VarInt::from_u32(65_536))
        .receive_window(VarInt::from_u32(8_585_216))
        .raised_stream_receive_window(Some(VarInt::from_u32(8 << 20)))
        .max_stream_receive_window(VarInt::from_u32(8 << 20))
        .max_receive_window(VarInt::from_u32(20 << 20));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client_ch, server_ch) = pair.connect();
    pair.server_conn_mut(server_ch)
        .set_receive_window(VarInt::from_u32(8_585_216));
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = vec![7; 1 << 20];
    let send = |pair: &mut Pair| {
        let mut sent = 0;
        for _ in 0..20 {
            let written = pair.client_send(client_ch, s).write(&data);
            sent += written.unwrap_or(0);
            pair.drive();
        }
        sent
    };
    let read = |pair: &mut Pair, most: usize| {
        let mut left = most;
        let mut recv = pair.server_recv(server_ch, s);
        let mut chunks = recv.read(true).unwrap();
        while left > 0 {
            let Ok(Some(chunk)) = chunks.next(left) else {
                break;
            };
            left -= chunk.bytes.len();
        }
        let _ = chunks.finalize();
        pair.drive();
        most - left
    };
    assert_eq!(send(&mut pair), 65_536);
    assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s));
    assert_eq!(read(&mut pair, 1279), 1279);
    assert_eq!(send(&mut pair), 0, "still the advertised credit");
    assert_eq!(read(&mut pair, 1), 1);
    assert!(send(&mut pair) > 1 << 20, "the raised window");
}

/// XRAY-PATCH 48: a blocked writer is woken once a sixteenth of the queue went
/// out: neither for every packet nor when the next request would come too late.
#[test]
fn a_blocked_writer_wakes_when_a_sixteenth_of_its_queue_is_sent() {
    let _guard = subscribe();
    let mut server = server_config();
    Arc::get_mut(&mut server.transport)
        .unwrap()
        .stream_receive_window(VarInt::from_u32(8 << 20));
    let mut congestion = congestion::CubicConfig::default();
    congestion.initial_window(4 << 20);
    let mut client = client_config();
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(congestion));
    client.transport_config(Arc::new(transport));
    let mut pair = Pair::new(Default::default(), server);
    let (client, _) = pair.connect_with(client);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    let queue = pair
        .client_send(client, s)
        .write(&vec![7; 8 << 20])
        .unwrap();
    assert_eq!(
        pair.client_send(client, s).write(b"x"),
        Err(WriteError::Blocked)
    );
    let mut now = pair.time;
    let conn = pair.client_conn_mut(client);
    let mut sent = 0;
    while !std::iter::from_fn(|| conn.poll())
        .any(|event| matches!(event, Event::Stream(StreamEvent::Writable { .. })))
    {
        match conn.poll_transmit(now, 1, &mut Vec::new()) {
            Some(transmit) => sent += transmit.size,
            None => {
                now += Duration::from_millis(1);
                conn.handle_timeout(now);
            }
        }
    }
    assert!(
        (queue / 17..queue / 14).contains(&sent),
        "{sent} of {queue}"
    );
}

#[test]
fn a_connection_wants_stream_data_when_a_stream_waits_for_credit() {
    let _guard = subscribe();
    let mut server = server_config();
    Arc::get_mut(&mut server.transport)
        .unwrap()
        .stream_receive_window(VarInt::from_u32(4000));
    let mut pair = Pair::new(Default::default(), server);
    let (client, _) = pair.connect();
    assert!(pair.client_conn_mut(client).wants_stream_data());
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    let written = pair.client_send(client, s).write(&[7; 8000]);
    assert_eq!(written, Ok(4000));
    assert!(!pair.client_conn_mut(client).wants_stream_data());
    pair.drive_client();
    assert!(pair.client_conn_mut(client).wants_stream_data());
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    pair.client_send(client, s).write(&[7; 4000]).unwrap();
    pair.drive_client();
    assert!(!pair.client_conn_mut(client).wants_stream_data());
}

#[test]
fn a_connection_out_of_the_peers_credit_wants_no_stream_data() {
    let _guard = subscribe();
    let mut server = server_config();
    Arc::get_mut(&mut server.transport)
        .unwrap()
        .receive_window(VarInt::from_u32(4000));
    let mut pair = Pair::new(Default::default(), server);
    let (client, _) = pair.connect();
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    let written = pair.client_send(client, s).write(&[7; 8000]);
    assert_eq!(written, Ok(4000));
    pair.drive_client();
    assert!(!pair.client_conn_mut(client).wants_stream_data());
}

#[test]
fn writers_blocked_by_the_connection_wake_in_turn() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client, _) = pair.connect();
    let streams: Vec<_> = (0..3)
        .map(|_| pair.client_streams(client).open(Dir::Uni).unwrap())
        .collect();
    let fill = vec![7; 1 << 20];
    for &s in &streams {
        while pair.client_send(client, s).write(&fill).is_ok() {}
    }
    pair.drive();
    let conn = pair.client_conn_mut(client);
    let woken: Vec<_> = std::iter::from_fn(|| conn.poll())
        .filter_map(|event| match event {
            Event::Stream(StreamEvent::Writable { id }) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(woken, streams);
}

/// XRAY-PATCH 27: the ECN codepoint of each datagram a client of `shape`
/// sends to a server of `server` while connecting and uploading 64 KiB, in
/// runs of (codepoint, datagrams, those starting with a long header).
fn client_ecn_runs(
    shape: ClientShape,
    server: ServerShape,
) -> Vec<(Option<EcnCodepoint>, usize, usize)> {
    let mut cfg = server_config();
    let mut transport = TransportConfig::default();
    transport.server_shape(server);
    cfg.transport = Arc::new(transport);
    let mut pair = firefox_pair(cfg);
    pair.client_ecn = Some(Vec::new());
    let client_cfg = match shape {
        ClientShape::Firefox | ClientShape::Firefox148 => firefox_client_config_for(None, shape),
        _ => {
            let mut transport = TransportConfig::default();
            transport.client_shape(shape);
            let mut config = client_config();
            config.transport_config(Arc::new(transport));
            config
        }
    };
    let (client_ch, _) = pair.connect_with(client_cfg);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = vec![0; 64 << 10];
    let mut sent = 0;
    for _ in 0..1000 {
        if sent == data.len() {
            break;
        }
        sent += pair
            .client_send(client_ch, s)
            .write(&data[sent..])
            .unwrap_or(0);
        pair.drive();
    }
    assert_eq!(sent, data.len(), "{shape:?}");
    let mut runs: Vec<(Option<EcnCodepoint>, usize, usize)> = Vec::new();
    for (long, ecn) in pair.client_ecn.take().unwrap() {
        match runs.last_mut() {
            Some((last, n, longs)) if *last == ecn => {
                *n += 1;
                *longs += usize::from(long);
            }
            _ => runs.push((ecn, 1, usize::from(long))),
        }
    }
    runs
}

/// XRAY-PATCH 27: a Firefox client marks ECN as neqo does: no mark until
/// the server's HANDSHAKE_DONE (Initials, Handshake and the first 1-RTT
/// datagrams Not-ECT), ECT(0) on the next 10, then none until an ACK's ECN
/// counts validate the path: for good when the server reports none (nginx),
/// ECT(0) again when it does (quinn). The other shapes mark from the first
/// short-header datagram (XRAY-PATCH 31, as quic-go) and stop at an ACK
/// without counts.
#[test]
fn firefox_client_marks_ecn_like_neqo() {
    let _guard = subscribe();
    const ECT0: Option<EcnCodepoint> = Some(EcnCodepoint::Ect0);
    for server in [ServerShape::Quinn, ServerShape::Nginx] {
        let runs = client_ecn_runs(ClientShape::Firefox, server);
        let codepoints: Vec<_> = runs.iter().map(|r| r.0).collect();
        let reported = server == ServerShape::Quinn;
        match reported {
            true => assert_eq!(codepoints, [None, ECT0, None, ECT0], "{server:?}: {runs:?}"),
            false => assert_eq!(codepoints, [None, ECT0, None], "{server:?}: {runs:?}"),
        }
        // Not-ECT until confirmed: all long-header datagrams and the first
        // short-header ones.
        assert!(runs[0].1 > runs[0].2, "{server:?}: {runs:?}");
        assert!(runs[1..].iter().all(|r| r.2 == 0), "{server:?}: {runs:?}");
        assert_eq!(runs[1].1, 10, "{server:?}: {runs:?}");

        for shape in [ClientShape::Quinn, ClientShape::QuicGo, ClientShape::Chrome] {
            let runs = client_ecn_runs(shape, server);
            let codepoints: Vec<_> = runs.iter().map(|r| r.0).collect();
            match reported {
                true => assert_eq!(codepoints, [None, ECT0], "{shape:?} {server:?}: {runs:?}"),
                false => assert_eq!(
                    codepoints,
                    [None, ECT0, None],
                    "{shape:?} {server:?}: {runs:?}"
                ),
            }
            // every long-header datagram and no other is Not-ECT at first
            assert_eq!(runs[0].1, runs[0].2, "{shape:?} {server:?}: {runs:?}");
            assert!(
                runs[1..].iter().all(|r| r.2 == 0),
                "{shape:?} {server:?}: {runs:?}"
            );
        }
    }
}

/// XRAY-PATCH §22: neqo's first packet numbers and Initial destination
/// connection ID lengths over many connections.
#[test]
fn firefox_first_packet_numbers_and_initial_cids_vary_like_neqo() {
    let _guard = subscribe();
    let mut pair = firefox_pair(server_config());
    let (mut numbers, mut lengths) = (Vec::new(), Vec::new());
    for _ in 0..200 {
        let (_, datagrams) = first_flight(&mut pair, firefox_client_config(None));
        let (initial, _) = decrypt_client_initial(&datagrams[0]);
        numbers.push(initial.number);
        lengths.push(initial.dcid.len());
        // neqo encodes the first number in the bytes `pn + 1` takes.
        let expected = if initial.number < 255 { 1 } else { 2 };
        assert_eq!(initial.number_len, expected, "pn {}", initial.number);
    }
    assert!(numbers.iter().all(|n| (1..=1024).contains(n)));
    assert!(
        numbers.iter().filter(|n| **n <= 32).count() > 150,
        "{numbers:?}"
    );
    assert!(
        numbers.iter().any(|n| *n > 32),
        "one time in eight above 32"
    );
    assert!(lengths.iter().all(|l| (8..=20).contains(l)));
    // 9 in 16 are 8 bytes long: 112 of 200, give or take 7; an even choice would make 15.
    // `firefox_initial_cid_lengths_are_neqos` checks the exact distribution.
    assert!(
        lengths.iter().filter(|l| **l == 8).count() > 75,
        "{lengths:?}"
    );
    assert!(lengths.iter().any(|l| *l > 8));
}

/// XRAY-PATCH §36: a full GSO batch leaves the caller's buffer (quinn keeps
/// one per connection, cleared and reused) at one batch: `max_datagrams`
/// segments, not 11 or more.
#[test]
fn transmit_buffer_holds_one_batch() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s)
        .write(&[0x42; 64 * 1024])
        .unwrap();
    const BATCH: usize = 10;
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    let mut buf = Vec::new();
    let mut batches = 0;
    let mut largest = 0;
    for _ in 0..20 {
        // quinn's `drive_transmit`
        buf.clear();
        buf.reserve(conn.current_mtu() as usize);
        let Some(transmit) = conn.poll_transmit(now, BATCH, &mut buf) else {
            break;
        };
        batches += 1;
        largest = largest.max(transmit.size);
    }
    let mtu = pair.client_conn_mut(client_ch).current_mtu() as usize;
    assert!(
        batches > 0 && largest > mtu,
        "{batches} batches, largest {largest}"
    );
    assert!(
        buf.capacity() <= BATCH * mtu,
        "capacity {} for batches of {BATCH} x {mtu}",
        buf.capacity()
    );
}

#[test]
fn packet_ending_just_past_a_boundary_ends_the_gso_batch() {
    let _guard = subscribe();
    const BOUNDARY: usize = 32 * 1024;
    const REST: usize = 8 * 1024;
    for prefix in 1..=100 {
        let credit = BOUNDARY - prefix;
        let mut server = TransportConfig::default();
        server.stream_packet_boundary(Some(BOUNDARY as u64));
        let mut server_config = server_config();
        server_config.transport = Arc::new(server);
        let mut client = TransportConfig::default();
        client.stream_receive_window((credit as u32).into());
        let mut client_config = client_config();
        client_config.transport_config(Arc::new(client));
        let mut pair = Pair::new(Default::default(), server_config);
        let (client_ch, server_ch) = pair.connect_with(client_config);

        let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
        pair.client_send(client_ch, s).write(b"x").unwrap();
        pair.drive();
        assert_eq!(pair.server_streams(server_ch).accept(Dir::Bi), Some(s));
        let mut written = 0;
        while written < credit {
            written += pair
                .server_send(server_ch, s)
                .write(&vec![7; credit - written])
                .unwrap();
            pair.drive();
        }
        let mut read = 0;
        let mut receive = |pair: &mut Pair| {
            let mut recv = pair.client_recv(client_ch, s);
            let mut chunks = recv.read(true).unwrap();
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                assert!(chunk.bytes.iter().all(|&b| b == 7));
                read += chunk.bytes.len();
            }
            let _ = chunks.finalize();
            read
        };
        assert_eq!(receive(&mut pair), credit);
        pair.drive();

        let before = pair.server_conn_mut(server_ch).stats().udp_tx;
        let rest = prefix + REST;
        let sent = pair
            .server_send(server_ch, s)
            .write(&vec![7; rest])
            .unwrap();
        assert_eq!(sent, rest);
        pair.drive();
        assert_eq!(receive(&mut pair), credit + rest);
        let after = pair.server_conn_mut(server_ch).stats().udp_tx;
        let sizes = (
            after.datagrams - before.datagrams,
            after.bytes - before.bytes,
        );
        if prefix <= 32 {
            assert_eq!(sizes.0, 7, "prefix {prefix}");
            assert!(sizes.1 < rest as u64 + 7 * 40, "prefix {prefix}: {sizes:?}");
        }
    }
}

#[test]
fn a_late_packet_is_not_counted_as_lost() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();

    let c = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, c).write(&[0; 1000]).unwrap();
    pair.drive_client();
    let held: Vec<_> = pair.server.inbound.drain(..).collect();
    assert!(!held.is_empty());

    pair.client_send(client_ch, c).write(&[0; 8000]).unwrap();
    while pair.client_conn_mut(client_ch).stats().path.lost_bytes == 0 {
        assert!(pair.step());
    }

    pair.server.inbound.extend(held);
    pair.client_send(client_ch, c).write(&[0; 2000]).unwrap();
    pair.drive();
    let path = pair.client_conn_mut(client_ch).stats().path;
    assert_eq!((path.lost_packets, path.lost_bytes), (0, 0));
}

/// The client's packets, 1 ms apart, on a path of 50 ms each way. `shift` tells by how much later or
/// earlier the n-th of them arrives. Returns how often the client believed that some were lost.
fn send_unevenly(
    pair: &mut Pair,
    client: (ConnectionHandle, StreamId),
    packets: u64,
    shift: impl Fn(u64) -> i64,
) -> u64 {
    send_and_answer_unevenly(pair, client, packets, shift, |_| 0)
}

fn send_and_answer_unevenly(
    pair: &mut Pair,
    (client_ch, c): (ConnectionHandle, StreamId),
    packets: u64,
    shift: impl Fn(u64) -> i64,
    shift_answers: impl Fn(u64) -> i64,
) -> u64 {
    let before = pair.client_conn_mut(client_ch).stats().path;
    let start = pair.time;
    for ms in 0..packets + 1000 {
        pair.time = start + Duration::from_millis(ms);
        if ms < packets {
            pair.client_send(client_ch, c).write(&[0; 100]).unwrap();
        }
        let shift = |ms| if ms < packets { shift(ms) } else { 0 };
        put_shifted(pair.hold(), &mut pair.server.inbound, shift(ms));
        let answers = pair.hold_answers();
        put_shifted(answers, &mut pair.client.inbound, shift_answers(ms));
    }
    pair.client_conn_mut(client_ch)
        .stats()
        .path
        .congestion_events
        - before.congestion_events
}

fn put_shifted(
    datagrams: Vec<util::OnItsWay>,
    inbound: &mut std::collections::VecDeque<util::OnItsWay>,
    shift: i64,
) {
    let by = Duration::from_millis(shift.unsigned_abs());
    for (at, ecn, datagram) in datagrams {
        let at = if shift < 0 { at - by } else { at + by };
        let place = inbound.partition_point(|x| x.0 <= at);
        inbound.insert(place, (at, ecn, datagram));
    }
}

type Heard = (usize, Option<Duration>);

/// Never holds a packet back
#[derive(Clone, Default)]
struct WideOpen {
    oldest: u64,
    most_after_the_oldest: Arc<AtomicU64>,
    /// How many packets each ACK told of, and the round trip it measured in order
    heard: Arc<Mutex<Vec<Heard>>>,
}

impl congestion::Controller for WideOpen {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_packets_acked_and_lost(
        &mut self,
        _: Instant,
        in_flight: u64,
        acked: &[(u64, u64)],
        _: &[(u64, u64)],
        rtt: Option<congestion::RttSample>,
        oldest: Option<u64>,
    ) {
        assert!(in_flight >= acked.iter().map(|(_, size)| size).sum());
        assert!(acked.iter().all(|&(number, _)| number >= self.oldest));
        self.oldest = oldest.unwrap_or(self.oldest);
        let heard = rtt.map(|rtt| (acked.len(), rtt.in_order));
        self.heard.lock().unwrap().extend(heard);
        if let (Some(&(last, _)), Some(oldest)) = (acked.last(), oldest) {
            let after = last.saturating_sub(oldest);
            self.most_after_the_oldest.fetch_max(after, Relaxed);
        }
    }
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        1 << 20
    }
    fn clone_box(&self) -> Box<dyn congestion::Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

impl congestion::ControllerFactory for WideOpen {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn congestion::Controller> {
        Box::new((*self).clone())
    }
}

fn connect_over_50_ms() -> (Pair, (ConnectionHandle, StreamId)) {
    connect_over_50_ms_with(WideOpen::default())
}

fn connect_over_50_ms_with(congestion: WideOpen) -> (Pair, (ConnectionHandle, StreamId)) {
    connect_over_50_ms_as(ClientShape::Quinn, congestion)
}

fn connect_over_50_ms_as(
    shape: ClientShape,
    congestion: WideOpen,
) -> (Pair, (ConnectionHandle, StreamId)) {
    let mut transport = TransportConfig::default();
    transport
        .client_shape(shape)
        .congestion_controller_factory(Arc::new(congestion))
        .mtu_discovery_config(None);
    let mut client = client_config();
    client.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    pair.latency = Duration::from_millis(50);
    let (client_ch, _) = pair.connect_with(client);
    pair.drive();
    let c = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    (pair, (client_ch, c))
}

#[test]
fn a_path_that_reorders_has_only_late_packets_declared_lost() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    let late = |by| move |n| if n % 40 == 20 { by } else { 0 };
    assert_eq!(send_unevenly(&mut pair, client, 60, late(8)), 1);
    assert_eq!(send_unevenly(&mut pair, client, 400, late(8)), 0);
    send_unevenly(&mut pair, client, 120, late(60));
    assert_eq!(send_unevenly(&mut pair, client, 400, late(60)), 0);

    pair.time += Duration::from_secs(22);
    send_unevenly(&mut pair, client, 1, |_| 0);
    assert_eq!(send_unevenly(&mut pair, client, 60, late(8)), 1);
}

#[test]
fn a_loss_is_declared_early_on_a_path_that_reorders_a_little() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    let late = |n| if n == 20 { 8 } else { 0 };
    send_unevenly(&mut pair, client, 60, late);
    let ms = declares_a_loss_after_ms(&mut pair, client);
    assert!((108..=112).contains(&ms), "{ms}");
}

#[test]
fn a_pause_after_an_ack_that_overtook_others_is_no_round_trip() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    send_unevenly(&mut pair, client, 60, |n| if n == 20 { 8 } else { 0 });
    let (client_ch, c) = client;
    for is_lost in [true, false] {
        for _ in 0..2 {
            pair.client_send(client_ch, c).write(&[0; 100]).unwrap();
            pair.drive_client();
        }
        pair.time += pair.latency;
        let mut answers = pair.hold_answers();
        assert!(!answers.is_empty());
        if !is_lost {
            pair.client.inbound.extend(answers.drain(..));
        }
        pair.time += pair.latency;
        pair.drive_client();
    }
    pair.time += Duration::from_secs(1);
    send_unevenly(&mut pair, client, 2, |_| 0);
    let rtt = pair.client_conn_mut(client_ch).rtt();
    assert!(rtt < Duration::from_millis(110), "{rtt:?}");
}

#[test]
fn a_loss_waits_three_round_trips_at_most_after_a_very_late_packet() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    pair.latency = Duration::from_millis(5);
    for _ in 0..5 {
        send_unevenly(&mut pair, client, 400, |_| 0);
    }
    send_unevenly(&mut pair, client, 400, |n| if n == 20 { 60 } else { 0 });
    let ms = declares_a_loss_after_ms(&mut pair, client);
    assert!((30..=45).contains(&ms), "{ms}");
}

fn declares_a_loss_after_ms(pair: &mut Pair, (client_ch, c): (ConnectionHandle, StreamId)) -> u64 {
    let lost = |pair: &mut Pair| pair.client_conn_mut(client_ch).stats().path.lost_packets;
    let before = lost(pair);
    let start = pair.time;
    pair.client_send(client_ch, c).write(&[0; 100]).unwrap();
    assert!(!pair.hold().is_empty());
    (1..1000)
        .find(|&ms| {
            pair.time = start + Duration::from_millis(ms);
            pair.client_send(client_ch, c).write(&[0; 100]).unwrap();
            pair.drive_client();
            pair.drive_server();
            lost(pair) > before
        })
        .unwrap()
}

#[test]
fn losses_do_not_pass_for_reordering() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    pair.lose(0.1, 7);
    send_unevenly(&mut pair, client, 500, |_| 0);
    pair.lose(0.0, 7);
    let late = |n| if n == 20 { 8 } else { 0 };
    assert_eq!(send_unevenly(&mut pair, client, 60, late), 1);
}

#[test]
fn a_packet_that_overtakes_others_measures_no_round_trip() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    let early = |n| if n % 20 == 10 { -50 } else { 0 };
    send_unevenly(&mut pair, client, 400, early);
    send_unevenly(&mut pair, client, 1, |_| -50);
    let path = pair.client_conn_mut(client.0).stats().path;
    assert!(
        path.min_rtt > Duration::from_millis(99),
        "{:?}",
        path.min_rtt
    );
    assert!(path.rtt > Duration::from_millis(99), "{:?}", path.rtt);

    pair.latency = Duration::from_millis(10);
    let early = |n| if n % 20 == 10 { -10 } else { 0 };
    send_unevenly(&mut pair, client, 400, early);
    let path = pair.client_conn_mut(client.0).stats().path;
    let shorter = Duration::from_millis(20)..Duration::from_millis(25);
    assert!(shorter.contains(&path.min_rtt), "{:?}", path.min_rtt);
    assert!(shorter.contains(&path.rtt), "{:?}", path.rtt);
}

#[test]
fn a_controller_hears_which_packet_is_the_oldest_unanswered() {
    let _guard = subscribe();
    let congestion = WideOpen::default();
    let (mut pair, client) = connect_over_50_ms_with(congestion.clone());
    let late = |n| if n % 40 == 20 { 20 } else { 0 };
    send_unevenly(&mut pair, client, 100, late);
    let after = congestion.most_after_the_oldest.load(Relaxed);
    assert!((15..=20).contains(&after), "{after}");
}

#[test]
fn packets_that_change_places_leave_the_least_round_trip() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    send_unevenly(&mut pair, client, 40, |_| 0);
    pair.latency = Duration::from_millis(100);
    send_unevenly(&mut pair, client, 400, |n| if n % 40 == 20 { 5 } else { 0 });
    let min_rtt = pair.client_conn_mut(client.0).stats().path.min_rtt;
    let least = Duration::from_millis(100);
    let range = least..=least + Duration::from_millis(5);
    assert!(range.contains(&min_rtt), "{min_rtt:?}");
}

#[test]
fn a_controller_hears_of_packets_as_the_acks_in_order_tell_of_them() {
    let _guard = subscribe();
    let congestion = WideOpen::default();
    let (mut pair, client) = connect_over_50_ms_with(congestion.clone());
    let early = |n| if n % 20 < 4 { -50 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 100, |_| 0, early);
    congestion.heard.lock().unwrap().clear();
    send_and_answer_unevenly(&mut pair, client, 400, |_| 0, early);
    let heard = congestion.heard.lock().unwrap();
    assert!((400..=410).contains(&heard.iter().map(|(acked, _)| acked).sum::<usize>()));
    let most_at_once = heard.iter().map(|(acked, _)| acked).max().unwrap();
    assert!(*most_at_once <= 10, "{most_at_once}");
    drop(heard);

    let overtaking = |n| if n % 5 == 3 { -50 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 400, overtaking, early);
    let heard = congestion.heard.lock().unwrap();
    let least = heard.iter().filter_map(|(_, in_order)| *in_order).min();
    assert!(least >= Some(Duration::from_millis(100)), "{least:?}");
}

#[test]
fn a_path_that_jitters_is_measured_as_often_as_acks_come_in_order() {
    let _guard = subscribe();
    let congestion = WideOpen::default();
    let (mut pair, client) = connect_over_50_ms_with(congestion.clone());
    let early = |n| if n % 4 > 1 { -3 } else { 0 };
    send_unevenly(&mut pair, client, 60, |n| if n == 20 { 8 } else { 0 });
    congestion.heard.lock().unwrap().clear();
    send_and_answer_unevenly(&mut pair, client, 400, |_| 0, early);
    let heard = congestion.heard.lock().unwrap();
    let measured = heard.iter().filter(|(_, in_order)| in_order.is_some());
    let measured = measured.count();
    assert!(measured >= 90, "{measured} of {}", heard.len());
}

#[test]
fn what_an_early_ack_told_of_is_not_measured_by_a_later_one() {
    let _guard = subscribe();
    let congestion = WideOpen::default();
    let (mut pair, client) = connect_over_50_ms_with(congestion.clone());
    send_unevenly(&mut pair, client, 60, |n| if n == 20 { 8 } else { 0 });
    congestion.heard.lock().unwrap().clear();
    let early = |n| if (100..104).contains(&n) { -50 } else { 0 };
    let lost = |n| if (104..160).contains(&n) { 400 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 300, |_| 0, |n| early(n) + lost(n));
    let heard = congestion.heard.lock().unwrap();
    let most = heard.iter().filter_map(|(_, in_order)| *in_order).max();
    assert!(most < Some(Duration::from_millis(150)), "{most:?}");
}

#[test]
fn acks_that_overtook_others_measure_no_round_trip() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    send_unevenly(&mut pair, client, 60, |n| if n == 20 { 8 } else { 0 });
    let early = |n| if (60..64).contains(&n) { -50 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 40, |_| 0, early);
    let path = pair.client_conn_mut(client.0).stats().path;
    let least = Duration::from_millis(100);
    assert!(path.min_rtt >= least, "{:?}", path.min_rtt);
}

#[test]
fn an_ack_delay_is_not_taken_off_a_packet_older_than_the_largest() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    pair.latency = Duration::from_millis(5);
    let early = |n| if n % 5 == 3 { -4 } else { 0 };
    let early_answers = |n| if n % 5 < 2 { -4 } else { 0 };
    for _ in 0..5 {
        send_and_answer_unevenly(&mut pair, client, 401, early, early_answers);
    }
    let rtt = pair.client_conn_mut(client.0).stats().path.rtt;
    assert!(rtt > Duration::from_millis(9), "{rtt:?}");
}

#[test]
fn a_controller_hears_of_packets_whatever_numbers_the_peer_skips() {
    let _guard = subscribe();
    let congestion = WideOpen::default();
    let (mut pair, client) = connect_over_50_ms_with(congestion.clone());
    send_unevenly(&mut pair, client, 60, |n| if n == 20 { 8 } else { 0 });
    let server = *pair.server.connections.keys().next().unwrap();
    let heard = || -> usize {
        let heard = congestion.heard.lock().unwrap();
        heard.iter().map(|(acked, _)| acked).sum()
    };
    let before = heard();
    let sent = 12_000;
    for n in 0..sent + 400 {
        pair.time += Duration::from_millis(1);
        if n < sent {
            pair.client_conn_mut(client.0).skip_packet_number();
        }
        pair.client_send(client.0, client.1)
            .write(&[0; 100])
            .unwrap();
        pair.drive_client();
        if n < sent {
            pair.server_conn_mut(server).skip_packet_number();
        }
        pair.drive_server();
        let unheard = (n + before).saturating_sub(heard());
        assert!(unheard < 2048 + 200, "{unheard}");
    }
    let unheard = sent + 400 + before - heard();
    assert!(unheard <= 102, "{unheard}");
}

#[test]
fn a_packet_number_after_an_early_ack_is_long_enough_for_a_late_packet() {
    let _guard = subscribe();
    let (mut pair, client) = connect_over_50_ms();
    pair.latency = Duration::from_millis(200);
    let early = |n| if n == 500 || n == 700 { -195 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 1200, early, early);
    let lost = |pair: &mut Pair| pair.client_conn_mut(client.0).stats().path.lost_packets;
    let before = lost(&mut pair);
    let early_answer = |n| if (500..510).contains(&n) { -195 } else { 0 };
    send_and_answer_unevenly(&mut pair, client, 1200, early, early_answer);
    assert_eq!(lost(&mut pair), before);
}

#[test]
fn a_packet_number_is_as_long_as_nginx_s_after_reordering() {
    let _guard = subscribe();
    let late = |by| move |n| if n == 150 { by } else { 0 };
    let size = |pair: &mut Pair, (client_ch, c): (ConnectionHandle, StreamId)| {
        let sizes = (0..3).map(|_| {
            pair.time += Duration::from_millis(500);
            pair.client_send(client_ch, c).write(&[0; 100]).unwrap();
            let sent = pair.hold();
            let size = sent[0].2.len();
            put_shifted(sent, &mut pair.server.inbound, 0);
            pair.drive();
            size
        });
        sizes.min()
    };

    let (mut pair, client) = connect_over_50_ms();
    send_unevenly(&mut pair, client, 200, |_| 0);
    let (flags, cid, number, ack, stream, tag) = (1, 8, 1, 13, 8, 16);
    let by_nginx = flags + cid + number + ack + stream + 100 + tag;
    assert_eq!(size(&mut pair, client), Some(by_nginx));
    send_unevenly(&mut pair, client, 400, late(100));
    send_unevenly(&mut pair, client, 400, late(140));
    assert_eq!(size(&mut pair, client), Some(by_nginx));

    let (mut pair, client) = connect_over_50_ms_as(ClientShape::Chrome, WideOpen::default());
    send_unevenly(&mut pair, client, 400, late(140));
    let path = pair.client_conn_mut(client.0).stats().path;
    assert_eq!(path.lost_packets, 0);
}

fn connect_with_max_pto(max_pto: Option<Duration>, latency: Duration) -> (Pair, ConnectionHandle) {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(None)
        .handshake_idle_timeout(None)
        .deterministic_packet_numbers(true);
    let transport = Arc::new(transport);
    let mut client = client_config();
    client.transport_config(transport.clone());
    let mut pair = Pair::new(
        Default::default(),
        ServerConfig {
            transport,
            ..server_config()
        },
    );
    pair.latency = latency;
    let (client_ch, _) = pair.connect_with(client);
    pair.drive();
    if let Some(max_pto) = max_pto {
        pair.client_conn_mut(client_ch).set_max_pto(max_pto);
    }
    (pair, client_ch)
}

/// Lets the client alone run until it sends, and loses what it sent
fn next_client_packet(pair: &mut Pair) -> Instant {
    loop {
        pair.time = pair.time.max(pair.client.next_wakeup().unwrap());
        pair.drive_client();
        if !pair.server.inbound.is_empty() {
            pair.server.inbound.clear();
            return pair.time;
        }
    }
}

#[test]
fn the_pause_between_unanswered_probes_grows_to_max_pto() {
    let _guard = subscribe();
    for (max_pto, longest) in [(Some(4), 4), (None, 60)] {
        let (mut pair, client_ch) =
            connect_with_max_pto(max_pto.map(Duration::from_secs), Duration::ZERO);
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.server.inbound.clear();
        let sent: Vec<_> = (0..16).map(|_| next_client_packet(&mut pair)).collect();
        let pauses: Vec<_> = sent.windows(2).map(|two| two[1] - two[0]).collect();
        let longest = Duration::from_secs(longest);
        for two in pauses[1..].windows(2) {
            assert_eq!(two[1], (2 * two[0]).min(longest), "{pauses:?}");
        }
        assert_eq!(pauses.last(), Some(&longest));
    }
}

#[test]
fn an_ack_held_back_by_an_outage_does_not_put_the_next_probe_off() {
    let _guard = subscribe();
    const OUTAGE: Duration = Duration::from_secs(12);
    const MAX_PTO: Duration = Duration::from_secs(4);
    for (max_pto, is_soon) in [(Some(MAX_PTO), true), (None, false)] {
        let (mut pair, client_ch) = connect_with_max_pto(max_pto, Duration::ZERO);
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.drive_server();
        pair.time = pair.time.max(pair.server.next_wakeup().unwrap());
        pair.drive_server();
        let held: Vec<_> = pair.client.inbound.drain(..).collect();
        assert!(!held.is_empty());
        let cut = pair.time;
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.server.inbound.clear();
        while pair.client.next_wakeup().unwrap() < cut + OUTAGE {
            next_client_packet(&mut pair);
        }

        pair.time = cut + OUTAGE;
        for (_, ecn, packet) in held {
            pair.client.inbound.push_back((pair.time, ecn, packet));
        }
        pair.drive_client();
        assert!(pair.client_conn_mut(client_ch).rtt() > Duration::from_secs(1));
        let silent = match pair.server.inbound.is_empty() {
            true => next_client_packet(&mut pair) - (cut + OUTAGE),
            false => Duration::ZERO,
        };
        assert_eq!(silent <= MAX_PTO, is_soon, "{silent:?}");
    }
}

#[test]
fn a_round_trip_longer_than_max_pto_is_not_probed_for_ever() {
    let _guard = subscribe();
    let max_pto = Duration::from_secs(4);
    let (mut pair, client_ch) = connect_with_max_pto(Some(max_pto), Duration::from_millis(2500));
    let rtt = pair.client_conn_mut(client_ch).rtt();
    assert!(rtt >= Duration::from_secs(5), "{rtt:?}");
    let sent = |pair: &mut Pair| pair.client_conn_mut(client_ch).stats().udp_tx.datagrams;
    let before = sent(&mut pair);
    pair.client_conn_mut(client_ch).ping();
    for _ in 0..100 {
        if !pair.step() {
            break;
        }
    }
    assert_eq!(sent(&mut pair) - before, 1);
}

#[test]
fn a_failed_migration_does_not_stall_what_was_lost_before() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    for part in [b"one", b"two"] {
        pair.server_send(server_ch, s).write(part).unwrap();
        pair.drive_server();
    }
    assert_eq!(pair.client.inbound.len(), 2);
    pair.client.inbound.pop_back();
    let first = pair.client.inbound.pop_back().unwrap();

    let home = pair.client.addr;
    pair.client
        .addr
        .set_ip(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped().into());
    let elsewhere = pair.client.addr;
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.drive_server();
    let remote = |pair: &mut Pair| pair.server_conn_mut(server_ch).remote_address();
    assert_eq!(remote(&mut pair), elsewhere);
    pair.client.inbound.clear();
    pair.client.inbound.push_back(first);
    pair.drive_client();
    while pair.server.inbound.is_empty() {
        pair.time = pair.client.next_wakeup().expect("a delayed ACK");
        pair.drive_client();
    }
    while remote(&mut pair) == elsewhere {
        pair.drive_server();
        pair.client.inbound.clear();
        if remote(&mut pair) == elsewhere {
            pair.time = pair.server.next_wakeup().expect("path validation");
        }
    }
    pair.client.addr = home;

    let deadline = pair.time + Duration::from_secs(5);
    while pair.client.inbound.is_empty() {
        let wakeup = pair.server.next_wakeup().filter(|&at| at < deadline);
        pair.time = wakeup.expect("the server fell silent");
        pair.drive_server();
    }
    pair.drive();
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(true).unwrap();
    let mut got = Vec::new();
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        got.extend_from_slice(&chunk.bytes);
    }
    let _ = chunks.finalize();
    assert_eq!(got, b"onetwo");
}

#[test]
fn a_migrated_path_has_no_probe_timeout_of_the_old_one() {
    let _guard = subscribe();
    let mut cfg = server_config();
    let mut transport = TransportConfig::default();
    transport.server_shape(ServerShape::Nginx);
    cfg.transport = Arc::new(transport);
    let mut pair = Pair::new(Default::default(), cfg);
    pair.latency = Duration::from_millis(50);
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(&[7; 5000]).unwrap();
    pair.drive_server();
    pair.client.inbound.clear();

    pair.client
        .addr
        .set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    pair.time += pair.latency;
    pair.drive_server();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
    assert!(pair.client.inbound.is_empty(), "no room for a packet yet");
    let moved = pair.time;
    let deadline = moved + Duration::from_secs(1);
    while let Some(at) = pair.server.next_wakeup().filter(|&at| at < deadline) {
        let after = (at - moved).as_millis();
        assert!(!(26..300).contains(&after), "woke up after {after} ms");
        pair.time = at;
        pair.drive_server();
    }

    pair.drive();
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(true).unwrap();
    let mut got = 0;
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        got += chunk.bytes.len();
    }
    let _ = chunks.finalize();
    assert_eq!(got, 5000);
}

#[test]
fn a_client_speaks_from_its_new_address_at_once() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s)
        .write(&vec![1; 500_000])
        .unwrap();
    let start = pair.time;
    while pair.time < start + Duration::from_secs(3) {
        pair.drive_client();
        pair.server.inbound.clear();
        pair.time = pair.client.next_wakeup().expect("a probe timeout");
    }
    pair.drive_client();
    pair.server.inbound.clear();

    pair.client
        .addr
        .set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
    pair.client_conn_mut(client_ch).local_address_changed();
    pair.drive_client();
    assert!(!pair.server.inbound.is_empty(), "a packet leaves now");
    pair.drive();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
}

#[test]
fn a_peer_heard_again_is_answered_at_once() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s)
        .write(&vec![1; 500_000])
        .unwrap();
    let start = pair.time;
    while pair.time < start + Duration::from_secs(4) {
        pair.drive_server();
        pair.client.inbound.clear();
        pair.time = pair.server.next_wakeup().expect("a probe timeout");
    }
    pair.drive_server();
    pair.client.inbound.clear();

    pair.client_conn_mut(client_ch).ping();
    let sent = pair.server_conn_mut(server_ch).stats().udp_tx.datagrams;
    pair.drive_client();
    pair.time += pair.latency;
    pair.drive_server();
    let answer = pair.server_conn_mut(server_ch).stats().udp_tx.datagrams - sent;
    assert_eq!(answer, 1);
}

#[test]
fn early_data_brings_no_probe_before_the_handshake_is_done() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let config = client_config();
    let client_ch = pair.begin_connect(config.clone());
    pair.drive();
    pair.server.assert_accept();
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close(now, VarInt(0), [][..].into());
    pair.drive();

    pair.client
        .addr
        .set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(b"early").unwrap();
    pair.drive_client();
    pair.time += pair.latency;
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    let start = pair.time;
    while pair.time < start + Duration::from_secs(2) {
        pair.client.inbound.clear();
        pair.time = pair.server.next_wakeup().expect("a probe timeout");
        pair.drive_server();
    }
    pair.client.inbound.clear();

    let asked = |pair: &mut Pair| {
        let sent = pair.server_conn_mut(server_ch).stats().frame_tx;
        sent.ping + sent.immediate_ack
    };
    let (before, heard) = (
        asked(&mut pair),
        pair.server_conn_mut(server_ch).stats().udp_rx.datagrams,
    );
    pair.client_send(client_ch, s).write(b" data").unwrap();
    pair.drive_client();
    pair.time += pair.latency;
    pair.drive_server();
    assert!(pair.server_conn_mut(server_ch).stats().udp_rx.datagrams > heard);
    assert_eq!(asked(&mut pair), before);
}

#[test]
fn a_peer_heard_by_its_ack_gets_no_probe() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();
    pair.client_conn_mut(client_ch).ping();
    let stats = |pair: &mut Pair| pair.client_conn_mut(client_ch).stats();
    let before = stats(&mut pair).path.sent_packets;
    loop {
        pair.drive_client();
        if stats(&mut pair).path.sent_packets - before > 3 {
            break;
        }
        pair.server.inbound.clear();
        pair.time = pair.client.next_wakeup().expect("a probe timeout");
    }
    let outage = stats(&mut pair);
    pair.drive();
    let after = stats(&mut pair);
    assert_eq!(after.frame_tx.ping, outage.frame_tx.ping);
    assert_eq!(after.frame_tx.immediate_ack, outage.frame_tx.immediate_ack);
}

#[test]
fn a_peer_that_does_not_hear_is_not_flooded_with_probes() {
    let _guard = subscribe();
    let mut server = server_config();
    let mut transport = TransportConfig::default();
    let mut cubic = congestion::CubicConfig::default();
    cubic.initial_window(100_000_000);
    transport.congestion_controller_factory(Arc::new(cubic));
    server.transport = Arc::new(transport);
    let mut pair = Pair::new(Default::default(), server);
    pair.latency = Duration::from_millis(30);
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    pair.client_conn_mut(client_ch).ping();
    let before = pair.client_conn_mut(client_ch).stats().frame_tx;
    let start = pair.time;
    for i in 0..1000 {
        pair.time = start + Duration::from_millis(20) * i;
        let voice = Bytes::from_static(&[7; 160]);
        pair.server_datagrams(server_ch).send(voice, true).unwrap();
        pair.drive_server();
        pair.drive_client();
        pair.server.inbound.clear();
    }
    let after = pair.client_conn_mut(client_ch).stats().frame_tx;
    assert!(after.datagram == before.datagram && !pair.client_conn_mut(client_ch).is_closed());
    let probes = after.ping + after.immediate_ack - before.ping - before.immediate_ack;
    assert!((5..=20).contains(&probes), "{probes}");
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum OldPath {
    Dead,
    DeadLikeTheNextOne,
    Away(Duration),
}

struct Moved {
    degraded_after: Duration,
    moved: bool,
    probes: usize,
    probe_ids: Vec<Vec<u8>>,
}

fn voice_over_a_path_that_dies(
    pair: &mut Pair,
    client_ch: ConnectionHandle,
    old: OldPath,
) -> Moved {
    let away = pair.time;
    let (home, mut new) = (pair.client.addr, pair.client.addr);
    new.set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
    let mut moved = Moved {
        degraded_after: Duration::MAX,
        moved: false,
        probes: 0,
        probe_ids: Vec::new(),
    };
    let mut addresses = 0;
    let mut to_new_path = std::collections::VecDeque::new();
    let mut from_new_path = std::collections::VecDeque::new();
    while pair.time < away + Duration::from_secs(6) && !moved.moved {
        let works = matches!(old, OldPath::Away(until) if pair.time >= away + until);
        let new_works = match old {
            OldPath::Dead => true,
            OldPath::DeadLikeTheNextOne => addresses > 1,
            OldPath::Away(_) => works,
        };
        let voice = Bytes::from_static(&[7; 160]);
        let _ = pair.client_datagrams(client_ch).send(voice, true);
        pair.drive_client();
        if !works {
            pair.server.inbound.clear();
        }
        pair.drive_server();
        if !works {
            pair.client.inbound.clear();
        }
        let now = pair.time;
        let home_remote = pair.server.addr;
        mem::swap(&mut pair.client.inbound, &mut from_new_path);
        pair.client.over_new_path = true;
        pair.client.drive_incoming(now, home_remote);
        pair.client.over_new_path = false;
        mem::swap(&mut pair.client.inbound, &mut from_new_path);
        let conn = pair.client_conn_mut(client_ch);
        if conn.take_path_degraded(now) {
            moved.degraded_after = moved.degraded_after.min(now - away);
            conn.probe_new_path(now);
            addresses += 1;
            if addresses > 1 {
                new.set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
            }
        }
        let mut buf = Vec::new();
        if conn.poll_new_path_transmit(now, &mut buf).is_some() {
            moved.probes += 1;
            moved.probe_ids.push(buf[1..9].to_vec());
            if new_works {
                to_new_path.push_back((now + pair.latency, None, buf.as_slice().into()));
            }
        }
        if to_new_path.front().is_some_and(|&(at, ..)| at <= now) {
            let regular = mem::replace(&mut pair.server.inbound, mem::take(&mut to_new_path));
            let old = mem::replace(&mut pair.client.inbound, mem::take(&mut from_new_path));
            pair.client.addr = new;
            pair.drive_server();
            pair.client.addr = home;
            from_new_path = mem::replace(&mut pair.client.inbound, old);
            pair.server.inbound = regular;
        }
        moved.moved = mem::take(&mut pair.client.moved);
        pair.time += Duration::from_millis(5);
    }
    if moved.moved {
        pair.client.addr = new;
    }
    moved
}

fn watched_pair(server: ServerConfig) -> (Pair, ConnectionHandle, ConnectionHandle) {
    watched_pair_with(client_config(), server)
}

fn watched_pair_with(
    client: ClientConfig,
    server: ServerConfig,
) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut pair = Pair::new(Default::default(), server);
    pair.latency = Duration::from_millis(30);
    let (client_ch, server_ch) = pair.connect_with(client);
    let conn = pair.client_conn_mut(client_ch);
    conn.watch_path();
    conn.set_max_pto(Duration::from_secs(4));
    for _ in 0..20 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive();
    }
    (pair, client_ch, server_ch)
}

#[test]
fn a_dead_path_is_left_for_one_that_answers() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let home = pair.client.addr;
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(&[1; 500_000]).unwrap();
    let died = pair.time;
    let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
    assert!(moved.moved);
    assert_eq!(moved.probes, 1, "a full window holds no answer back");
    assert!(moved.degraded_after > Duration::from_millis(4 * 60));
    assert!(pair.time - died < Duration::from_millis(700));
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), home);
    pair.drive();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert!(chunks.next(usize::MAX).unwrap().is_some());
    let _ = chunks.finalize();
}

#[test]
fn a_path_that_dies_while_it_is_asked_is_given_up_for_another_one() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let died = pair.time;
    let next_dies_too = OldPath::DeadLikeTheNextOne;
    let moved = voice_over_a_path_that_dies(&mut pair, client_ch, next_dies_too);
    assert!(moved.moved);
    let took = pair.time - died;
    assert!(took < Duration::from_secs(2), "{took:?}");
    let [first, second, third, others @ ..] = &moved.probe_ids[..] else {
        panic!("{} probes", moved.probes);
    };
    assert_eq!((first, first), (second, third));
    assert!(!others.is_empty() && !others.contains(first));
    pair.drive();
    let remote = pair.server_conn_mut(server_ch).remote_address();
    assert_eq!(remote, pair.client.addr);
}

#[test]
fn an_ack_that_a_challenge_brought_measures_no_round_trip() {
    let _guard = subscribe();
    for over_new_path in [false, true] {
        let (mut pair, client_ch, _) = watched_pair(server_config());
        let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
        let late = |n| if over_new_path && n == 20 { 8 } else { 0 };
        send_unevenly(&mut pair, (client_ch, s), 60, late);
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
        pair.time += pair.latency;
        pair.drive_server();
        pair.client.inbound.clear();
        pair.time += Duration::from_secs(8);
        let now = pair.time;
        let conn = pair.client_conn_mut(client_ch);
        conn.probe_new_path(now);
        let mut probe = Vec::new();
        assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
        let probe = (now, None, probe.as_slice().into());
        pair.server.inbound.push_back(probe);
        let mut new = pair.client.addr;
        new.set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
        pair.server.drive(now, new);
        pair.time += pair.latency;
        let answers = (pair.server.outbound.drain(..))
            .map(|(_, answer)| (pair.time, None, answer.as_ref().into()));
        pair.client.inbound.extend(answers);
        let acks = pair.client_conn_mut(client_ch).stats().frame_rx.acks;
        pair.client.over_new_path = over_new_path;
        pair.client.drive(pair.time, pair.server.addr);
        pair.client.over_new_path = false;
        let conn = pair.client_conn_mut(client_ch);
        assert!(conn.stats().frame_rx.acks > acks);
        let rtt = conn.rtt();
        assert!(rtt < Duration::from_millis(100), "{rtt:?} {over_new_path}");
    }
}

#[test]
fn the_silence_of_a_dead_path_is_no_round_trip_of_the_next_one() {
    let _guard = subscribe();
    for reorders in [false, true] {
        let (mut pair, client_ch, server_ch) = watched_pair(server_config());
        let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
        let late = |n| if reorders && n == 20 { 8 } else { 0 };
        send_unevenly(&mut pair, (client_ch, s), 60, late);
        pair.client_conn_mut(client_ch).ping();
        pair.server_conn_mut(server_ch).ping();
        pair.drive_client();
        pair.drive_server();
        pair.time += pair.latency;
        pair.drive_client();
        pair.drive_server();
        pair.client.inbound.clear();
        pair.server.inbound.clear();
        pair.time += Duration::from_secs(8);
        pair.latency = Duration::from_millis(50);
        for _ in 0..2 {
            let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
            assert!(moved.moved);
            let noticed = moved.degraded_after;
            assert!(noticed < Duration::from_millis(800), "{noticed:?}");
            let rtt = pair.client_conn_mut(client_ch).rtt();
            let measured = Duration::from_millis(95)..Duration::from_millis(115);
            assert!(measured.contains(&rtt), "{rtt:?}, {reorders}");
            pair.drive();
            let client = pair.client_conn_mut(client_ch).rtt();
            let server = pair.server_conn_mut(server_ch).rtt();
            assert!(client.max(server) < measured.end, "{client:?}, {server:?}");
        }
    }
}

#[test]
fn a_client_and_its_server_agree_on_the_path_after_an_outage() {
    let _guard = subscribe();
    for away in [700, 2000, 4000].map(Duration::from_millis) {
        let (mut pair, client_ch, server_ch) = watched_pair(server_config());
        let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
        pair.server_send(server_ch, s).write(&[1; 500_000]).unwrap();
        let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Away(away));
        assert!((2..7).contains(&moved.probes), "{} probes", moved.probes);
        pair.drive();
        let rtt = pair.client_conn_mut(client_ch).rtt();
        assert!(rtt < Duration::from_millis(200), "{rtt:?} after {away:?}");
        let at = pair.client.addr;
        assert_eq!(pair.server_conn_mut(server_ch).remote_address(), at);
    }
}

#[test]
fn every_new_port_gets_a_connection_id_of_its_own() {
    let _guard = subscribe();
    let id = |packet: &[u8]| packet[1..9].to_vec();
    for shape in [ClientShape::QuicGo, ClientShape::Chrome] {
        let mut transport = TransportConfig::default();
        transport.client_shape(shape);
        let mut client = client_config();
        client.transport_config(Arc::new(transport));
        let (mut pair, client_ch, _) = watched_pair_with(client, server_config());
        let mut seen = Vec::new();
        for _ in 0..6 {
            let now = pair.time;
            let conn = pair.client_conn_mut(client_ch);
            conn.probe_new_path(now);
            let mut probe = Vec::new();
            assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
            assert_eq!(probe.len(), 1200);
            let mut buf = Vec::new();
            assert!(
                conn.poll_transmit(now, 1, &mut buf).is_some(),
                "{shape:?} {}",
                seen.len()
            );
            seen.push(id(&probe));
            assert!(
                !seen.contains(&id(&buf)),
                "{shape:?}: the old port keeps its own"
            );
            pair.server
                .inbound
                .push_back((now, None, buf.as_slice().into()));
            pair.drive();
            pair.time += Duration::from_secs(1);
            pair.drive();
        }
        let conn = pair.client_conn_mut(client_ch);
        assert!(!conn.is_closed());
        let distinct: std::collections::HashSet<_> = seen.iter().collect();
        assert_eq!(distinct.len(), seen.len(), "{shape:?}");
        let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
        assert!(moved.moved);
        pair.drive();
        let now = pair.time;
        let mut buf = Vec::new();
        let conn = pair.client_conn_mut(client_ch);
        conn.ping();
        assert!(conn.poll_transmit(now, 1, &mut buf).is_some());
        assert!(!seen.contains(&id(&buf)));
    }
}

#[test]
fn a_server_that_forbids_migration_is_not_asked_elsewhere() {
    let _guard = subscribe();
    let mut server = server_config();
    server.migration(false);
    let (mut pair, client_ch, _) = watched_pair(server);
    let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
    assert_eq!((moved.probes, moved.moved), (0, false));
}

#[test]
fn an_idle_connection_does_not_watch_its_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = watched_pair(server_config());
    pair.time += Duration::from_secs(1);
    pair.drive();
    let idle_since = pair.time;
    let wakeup = pair.client.next_wakeup();
    assert!(wakeup.is_none_or(|at| at > idle_since + Duration::from_secs(2)));
    let now = pair.time;
    assert!(!pair.client_conn_mut(client_ch).take_path_degraded(now));
}

#[test]
fn a_download_of_zeros_goes_on_after_a_move() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = begin_connect_to_shape(ServerShape::Nginx, client_config(), 8);
    pair.latency = Duration::from_millis(30);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let before = pair.client_conn_mut(client_ch).stats().frame_rx.stream;
    pair.client.capture_inbound_packets = true;
    let whole = vec![0; 400_000];
    let (mut written, mut read, mut moves) = (0, 0, 0);
    let start = pair.time;
    let mut steps = 0;
    while read < whole.len() {
        steps += 1;
        assert!(steps < 20_000, "{read} bytes");
        if read >= moves * 100_000 {
            let port = CLIENT_PORTS.lock().unwrap().next().unwrap();
            pair.client.addr.set_port(port);
            pair.client_conn_mut(client_ch).local_address_changed();
            moves += 1;
        }
        if written < whole.len() {
            if let Ok(n) = pair.server_send(server_ch, s).write(&whole[written..]) {
                written += n;
            }
        }
        pair.step();
        assert!(pair.time - start < Duration::from_secs(4), "{read} bytes");
        let mut recv = pair.client_recv(client_ch, s);
        let Ok(mut chunks) = recv.read(true) else {
            continue;
        };
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            read += chunk.bytes.len();
        }
        let _ = chunks.finalize();
    }
    let arrived = (pair.client.captured_packets.iter())
        .flat_map(|p| frame::Iter::new(p.clone().into()).unwrap())
        .filter(|f| matches!(f, Ok(Frame::Stream(_))))
        .count() as u64;
    let taken = pair.client_conn_mut(client_ch).stats().frame_rx.stream - before;
    assert!(taken < arrived, "zeros after a challenge may be padding");
}

#[test]
fn a_client_that_only_downloads_notices_a_dead_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let died = pair.time + Duration::from_secs(1);
    let mut degraded = false;
    while pair.time < died + Duration::from_secs(2) && !degraded {
        let _ = pair.server_send(server_ch, s).write(&[1; 6_000]);
        pair.drive_client();
        pair.drive_server();
        if pair.time > died {
            pair.server.inbound.clear();
            pair.client.inbound.clear();
        }
        let mut recv = pair.client_recv(client_ch, s);
        if let Ok(mut chunks) = recv.read(true) {
            while let Ok(Some(_)) = chunks.next(usize::MAX) {}
            let _ = chunks.finalize();
        }
        let now = pair.time;
        degraded = pair.client_conn_mut(client_ch).take_path_degraded(now);
        assert!(!degraded || now > died, "the path was alive");
        pair.time += Duration::from_millis(5);
    }
    assert!(degraded);
}

#[test]
fn an_answer_moves_a_client_only_while_the_old_path_is_silent() {
    let _guard = subscribe();
    for old_path_answers in [true, false] {
        let (mut pair, client_ch, server_ch) = watched_pair(server_config());
        let (home, mut new) = (pair.client.addr, pair.client.addr);
        new.set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
        let now = pair.time;
        let conn = pair.client_conn_mut(client_ch);
        conn.probe_new_path(now);
        let mut probe = Vec::new();
        assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
        pair.drive_client();
        let over_old_path = mem::take(&mut pair.server.inbound);
        assert!(!over_old_path.is_empty());
        pair.time += pair.latency;
        let probe = (pair.time, None, probe.as_slice().into());
        pair.server.inbound.push_back(probe);
        pair.client.addr = new;
        pair.drive_server();
        let answer = mem::take(&mut pair.client.inbound);
        pair.client.addr = home;
        if old_path_answers {
            pair.server.inbound = over_old_path;
            pair.drive_server();
        }
        let mut late = mem::replace(&mut pair.client.inbound, answer);
        pair.time += pair.latency;
        for (at, ..) in &mut late {
            *at = pair.time + Duration::from_millis(20);
        }
        pair.client.over_new_path = true;
        pair.client.drive_incoming(pair.time, pair.server.addr);
        pair.client.over_new_path = false;
        assert!(!pair.client.moved, "the old path has time to answer");
        pair.client.inbound = late;
        let until = pair.time + Duration::from_secs(1);
        while pair.time < until && !pair.client.moved {
            pair.drive_client();
            if !old_path_answers && !pair.client.moved {
                pair.server.inbound.clear();
            }
            pair.drive_server();
            pair.time += Duration::from_millis(1);
        }
        assert_eq!(pair.client.moved, !old_path_answers);
        if pair.client.moved {
            pair.client.addr = new;
        }
        pair.drive();
        let expected = if old_path_answers { home } else { new };
        let remote = pair.server_conn_mut(server_ch).remote_address();
        assert_eq!(remote, expected);
    }
}

#[test]
fn a_server_that_followed_a_probe_is_heard_and_brought_back() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    let (home, mut new) = (pair.client.addr, pair.client.addr);
    new.set_port(CLIENT_PORTS.lock().unwrap().next().unwrap());
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    conn.probe_new_path(now);
    assert!(conn.poll_new_path_transmit(now, &mut Vec::new()).is_some());
    pair.drive();
    pair.time += Duration::from_secs(2);
    pair.drive();
    assert!(
        !pair.client.moved,
        "the old path is alive, the new one silent"
    );

    let now = pair.time;
    pair.client_conn_mut(client_ch).ping();
    pair.client.drive_outgoing(now);
    let (_, packet) = pair.client.outbound.pop_front().unwrap();
    let packet = (now, None, packet.as_ref().into());
    pair.server.inbound.push_back(packet);
    pair.client.addr = new;
    pair.drive_server();
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), new);
    assert!(!pair.client.inbound.is_empty());
    pair.server_send(server_ch, s).write(&[1; 5000]).unwrap();
    pair.drive_server();
    pair.time += pair.latency;
    let now = pair.time;
    pair.client.addr = home;
    pair.client.over_new_path = true;
    pair.client.drive_incoming(now, pair.server.addr);
    pair.client.over_new_path = false;
    pair.drive();
    assert!(!pair.client.moved, "the probe was called off");
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), home);
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(true).unwrap();
    assert!(chunks.next(usize::MAX).unwrap().is_some());
    let _ = chunks.finalize();
}

fn talk_until(pair: &mut Pair, client_ch: ConnectionHandle, until: Instant) {
    while pair.time < until {
        pair.client_conn_mut(client_ch).ping();
        pair.drive();
        pair.time += Duration::from_millis(500);
    }
}

#[test]
fn who_kills_every_path_gets_four_moves_in_a_row_and_four_a_minute() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = watched_pair(server_config());
    assert!(voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead).moved);
    let healthy = pair.time + Duration::from_secs(300);
    talk_until(&mut pair, client_ch, healthy);
    let first = pair.time;
    for _ in 0..4 {
        assert!(voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead).moved);
        pair.drive();
    }
    let kept = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
    assert_eq!((kept.probes, kept.moved), (0, false));
    talk_until(&mut pair, client_ch, first + Duration::from_secs(16));
    assert!(voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead).moved);
    pair.drive();
    let kept = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
    assert_eq!((kept.probes, kept.moved), (0, false));
}

#[test]
fn a_nat_that_forgets_again_and_again_is_left_each_time_without_a_spare_connection_id() {
    let _guard = subscribe();
    for pause in [6, 30].map(Duration::from_secs) {
        let (mut pair, client_ch, server_ch) = watched_pair(server_config());
        pair.client_conn_mut(client_ch).lose_spare_cids();
        for _ in 0..5 {
            let forgotten = pair.time;
            assert!(voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead).moved);
            talk_until(&mut pair, client_ch, forgotten + pause);
            let remote = pair.server_conn_mut(server_ch).remote_address();
            assert_eq!(remote, pair.client.addr);
        }
    }
}

fn client_whose_server_followed_its_probe() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let port = CLIENT_PORTS.lock().unwrap().next().unwrap();
    pair.client.addr.set_port(port);
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    conn.probe_new_path(now);
    let mut probe = Vec::new();
    assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
    let probe = (now, None, probe.as_slice().into());
    pair.client.drive_outgoing(now);
    let (_, late) = pair.client.outbound.pop_front().unwrap();
    let late = (now, None, late.as_ref().into());
    pair.server.inbound.extend([late, probe]);
    pair.drive_server();
    (pair, client_ch, server_ch)
}

fn hear_over_new_path_alone(pair: &mut Pair) {
    pair.client.over_new_path = true;
    pair.client.drive_incoming(pair.time, pair.server.addr);
    pair.client.over_new_path = false;
    pair.client.drive_outgoing(pair.time);
    pair.client.outbound.clear();
}

#[test]
fn a_server_that_followed_a_probe_is_answered_where_it_asks() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = client_whose_server_followed_its_probe();
    pair.time += pair.latency;
    hear_over_new_path_alone(&mut pair);
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    assert!(conn.poll_new_path_transmit(now, &mut Vec::new()).is_some());
    assert_eq!(conn.stats().frame_tx.path_response, 1);
}

#[test]
fn a_server_heard_at_the_new_address_alone_says_nothing_for_the_old_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = client_whose_server_followed_its_probe();
    let heard = pair.time + pair.latency;
    while pair.time < heard + Duration::from_millis(50) && !pair.client.moved {
        hear_over_new_path_alone(&mut pair);
        let voice = Bytes::from_static(&[7; 160]);
        let _ = pair.server_datagrams(server_ch).send(voice, true);
        pair.drive_server();
        pair.time += Duration::from_millis(5);
    }
    assert!(pair.client.moved);
    assert!(!pair.client_conn_mut(client_ch).is_closed());
}

#[test]
fn a_full_window_holds_no_answer_to_a_challenge_back() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = watched_pair(server_config());
    let s = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, s).write(&[1; 500_000]).unwrap();
    pair.drive_server();
    pair.client.inbound.clear();
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    conn.probe_new_path(now);
    let mut probe = Vec::new();
    assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
    let probe = (now, None, probe.as_slice().into());
    pair.server.inbound.push_back(probe);
    let port = CLIENT_PORTS.lock().unwrap().next().unwrap();
    pair.client.addr.set_port(port);
    pair.drive_server();
    assert!(!pair.client.inbound.is_empty());
}

#[test]
fn an_answer_to_a_challenge_is_no_amplification() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = watched_pair(server_config());
    let port = CLIENT_PORTS.lock().unwrap().next().unwrap();
    pair.client.addr.set_port(port);
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    let bare = conn.bare_path_challenge(now);
    conn.probe_new_path(now);
    let mut whole = Vec::new();
    assert!(conn.poll_new_path_transmit(now, &mut whole).is_some());
    for (challenge, limit) in [(&bare, 3 * bare.len()), (&whole, 1200)] {
        let challenge = (now, None, challenge.as_slice().into());
        pair.server.inbound.push_back(challenge);
        pair.drive_server();
        let answer: usize = pair.client.inbound.drain(..).map(|(.., p)| p.len()).sum();
        assert!(answer > 0 && answer <= limit, "{answer} bytes for {limit}");
        assert!(limit != 1200 || answer == 1200);
    }
}

#[test]
fn a_server_that_did_not_authenticate_is_not_asked_elsewhere() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = watched_pair(server_config());
    pair.client_conn_mut(client_ch)
        .set_max_pto(Duration::from_secs(60));
    let moved = voice_over_a_path_that_dies(&mut pair, client_ch, OldPath::Dead);
    assert_eq!((moved.probes, moved.moved), (0, false));
}

#[test]
fn chrome_probes_with_the_size_its_connections_open_with() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport.client_shape(ClientShape::Chrome);
    transport.initial_mtu(1250);
    let mut client = client_config();
    client.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    pair.mtu = 1452;
    let (client_ch, _) = pair.connect_with(client);
    let conn = pair.client_conn_mut(client_ch);
    conn.watch_path();
    conn.set_max_pto(Duration::from_secs(4));
    for _ in 0..20 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive();
    }
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    assert!(conn.current_mtu() > 1250);
    conn.probe_new_path(now);
    let mut probe = Vec::new();
    assert!(conn.poll_new_path_transmit(now, &mut probe).is_some());
    assert_eq!(probe.len(), 1250);
}
