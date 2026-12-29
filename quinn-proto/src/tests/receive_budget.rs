use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, AtomicU64, Ordering::SeqCst},
};

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::{ReceiveAccount, Unread};

#[derive(Debug, Clone)]
struct Pool {
    size: u64,
    paced_from: Option<u64>,
    promised: Arc<AtomicU64>,
    used: Arc<AtomicU64>,
    held: Arc<AtomicI64>,
    patience: Arc<Mutex<Option<Duration>>>,
}

const LITTLE: i64 = 64 << 10;

impl Pool {
    fn new(size: u64) -> Self {
        Self {
            size,
            paced_from: None,
            promised: Default::default(),
            used: Default::default(),
            held: Default::default(),
            patience: Default::default(),
        }
    }

    fn free(&self) -> u64 {
        self.size - self.used.load(SeqCst)
    }
}

impl ReceiveAccount for Pool {
    fn growth(&self, growth: u64) -> u64 {
        (self.free() + growth) / 2
    }

    fn take_growth(&self, most: u64) -> u64 {
        let taken = most.min(self.free());
        self.used.fetch_add(taken, SeqCst);
        taken
    }

    fn take_unread(&self, most: u64) -> u64 {
        self.take_growth(most)
    }

    fn give(&self, bytes: u64) {
        assert!(self.used.fetch_sub(bytes, SeqCst) >= bytes);
    }

    fn promise(&self, had: u64, wants: u64) -> Option<u64> {
        let promised = match wants {
            0 => 0,
            wants => wants.max(self.paced_from?),
        };
        self.promised.fetch_add(promised.wrapping_sub(had), SeqCst);
        Some(promised)
    }

    fn holds(&self, by: i64) {
        assert!(self.held.fetch_add(by, SeqCst) + by >= 0);
    }

    fn patience(&self) -> Option<Duration> {
        let patience = *self.patience.lock().unwrap();
        patience.filter(|_| self.held.load(SeqCst) > LITTLE)
    }
}

fn pair_on(
    pool: &Pool,
    stream: u32,
    connection: u32,
) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(stream.into())
        .receive_window(connection.into())
        .max_concurrent_uni_streams(200u32.into())
        .receive_account(Some(Arc::new(pool.clone())));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    (pair, client, server)
}

fn pair_that_never_idles_out() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut client = TransportConfig::default();
    client.max_idle_timeout(None);
    let client = Arc::new(client);
    let mut server = TransportConfig::default();
    server
        .stream_receive_window((1u32 << 20).into())
        .max_idle_timeout(None)
        .receive_account(Some(Arc::new(Pool::new(0))));
    let server = ServerConfig {
        transport: Arc::new(server),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let mut config = client_config();
    config.transport_config(client);
    let (client, server) = pair.connect_with(config);
    (pair, client, server)
}

fn write(pair: &mut Pair, client: ConnectionHandle, s: StreamId, most: usize) -> usize {
    let data = vec![7; most];
    let mut sent = 0;
    loop {
        let written = pair.client_send(client, s).write(&data[sent..]);
        pair.drive();
        match written {
            Ok(n) if n > 0 && sent + n < most => sent += n,
            Ok(n) => return sent + n,
            Err(_) => return sent,
        }
    }
}

fn read(pair: &mut Pair, server: ConnectionHandle, s: StreamId, most: usize) -> usize {
    let read = take(pair, server, s, most);
    pair.drive();
    read
}

fn take(pair: &mut Pair, server: ConnectionHandle, s: StreamId, most: usize) -> usize {
    let mut left = most;
    let mut recv = pair.server_recv(server, s);
    if let Ok(mut chunks) = recv.read(true) {
        while left > 0 {
            let Ok(Some(chunk)) = chunks.next(left) else {
                break;
            };
            left -= chunk.bytes.len();
        }
        let _ = chunks.finalize();
    }
    most - left
}

#[test]
fn streams_nobody_reads_stop_no_other_while_the_budget_lasts() {
    let _guard = subscribe();
    let pool = Pool::new(8 << 20);
    let (mut pair, client, server) = pair_on(&pool, 1 << 20, 2 << 20);
    for _ in 0..4 {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(&mut pair, client, s, 2 << 20), 1 << 20);
    }
    let live = pair.client_streams(client).open(Dir::Uni).unwrap();
    let mut got = 0;
    for _ in 0..16 {
        write(&mut pair, client, live, 1 << 20);
        got += read(&mut pair, server, live, usize::MAX);
    }
    assert!(got > 8 << 20, "{got}");
    assert!(pool.free() < 5 << 20);
}

#[test]
fn a_spent_budget_bounds_what_a_connection_holds_and_comes_back_whole() {
    let _guard = subscribe();
    for seed in 0..60 {
        let mut rng = StdRng::seed_from_u64(seed);
        let pool = Pool::new(3 << 20);
        let (mut pair, client, server) = pair_on(&pool, 512 << 10, 1 << 20);
        let mut open = Vec::new();
        let mut held = 0;
        for _ in 0..300 {
            if open.len() < 12 {
                let s = pair.client_streams(client).open(Dir::Uni).unwrap();
                let sent = write(&mut pair, client, s, 1);
                open.push((s, sent, 0));
            }
            let i = rng.random_range(0..open.len());
            let (s, sent, got) = &mut open[i];
            match rng.random_range(0..20) {
                0..=8 => *sent += write(&mut pair, client, *s, rng.random_range(1..700 << 10)),
                9..=16 => *got += read(&mut pair, server, *s, rng.random_range(1..700 << 10)),
                end => {
                    match end {
                        17 => pair.client_send(client, *s).finish().unwrap(),
                        18 => pair.client_send(client, *s).reset(1u32.into()).unwrap(),
                        _ => pair.server_recv(server, *s).stop(1u32.into()).unwrap(),
                    }
                    pair.drive();
                    read(&mut pair, server, *s, usize::MAX);
                    open.swap_remove(i);
                }
            }
            held = open.iter().map(|(_, sent, got)| sent - got).sum::<usize>();
            assert!(held <= 4 << 20, "seed {seed}: {held}");
            assert!(!pair.client_conn_mut(client).is_closed(), "seed {seed}");
            assert!(!pair.server_conn_mut(server).is_closed(), "seed {seed}");
        }
        for (s, sent, got) in open.drain(..) {
            pair.client_send(client, s).finish().unwrap();
            pair.drive();
            assert_eq!(read(&mut pair, server, s, usize::MAX), sent - got);
        }
        assert_eq!(pool.free(), pool.size, "seed {seed}, held {held}");
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(&mut pair, client, s, 512 << 10), 512 << 10);
    }
}

#[test]
fn a_window_doubles_as_it_is_read_and_past_1_mib_only_if_the_network_is_waited_for() {
    let _guard = subscribe();
    for (waits, most) in [(true, 2 << 20), (false, 1 << 20)] {
        let pool = Pool::new(64 << 20);
        let mut transport = TransportConfig::default();
        transport
            .stream_receive_window((64u32 << 10).into())
            .raised_stream_receive_window(Some((2u32 << 20).into()))
            .receive_window((32u32 << 20).into())
            .receive_account(Some(Arc::new(pool.clone())));
        let server = ServerConfig {
            transport: Arc::new(transport),
            ..server_config()
        };
        let mut pair = Pair::new(Default::default(), server);
        let (client, server) = pair.connect();
        (pair.server_conn_mut(server)).set_receive_window((32u32 << 20).into());
        for first in [64 << 10, 1 << 20] {
            let s = pair.client_streams(client).open(Dir::Uni).unwrap();
            assert_eq!(write(&mut pair, client, s, 32 << 20), 64 << 10);
            read(&mut pair, server, s, 64 << 10);
            let mut windows = Vec::new();
            for _ in 0..12 {
                let sent = write(&mut pair, client, s, 32 << 20);
                windows.push(sent);
                let most = if waits { usize::MAX } else { sent };
                assert_eq!(read(&mut pair, server, s, most), sent);
                pair.time += Duration::from_secs(1);
            }
            assert!(windows[0] <= first.max(128 << 10), "{windows:?}");
            assert!(windows.windows(2).all(|w| w[1] <= 2 * w[0]), "{windows:?}");
            assert_eq!(windows.iter().max(), Some(&most), "{windows:?}");
            pair.client_send(client, s).finish().unwrap();
            pair.drive();
            read(&mut pair, server, s, usize::MAX);
        }
    }
}

#[test]
fn many_streams_nobody_reads_leave_most_of_the_connections_window() {
    let _guard = subscribe();
    let pool = Pool::new(256 << 20);
    let (mut pair, client, server) = pair_on(&pool, 1 << 20, 3 << 20);
    for _ in 0..190 {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(&mut pair, client, s, 64 << 10), 64 << 10);
    }
    let live = pair.client_streams(client).open(Dir::Uni).unwrap();
    assert_eq!(write(&mut pair, client, live, 2 << 20), 1 << 20);
    assert_eq!(read(&mut pair, server, live, usize::MAX), 1 << 20);
}

#[test]
fn a_window_is_inherited_from_streams_read_to_their_end_and_streams_nobody_reads_take_it_once() {
    let _guard = subscribe();
    inherit_windows(8 << 20, 4 << 20);
    inherit_windows(16 << 20, 9 << 19);
}

fn inherit_windows(connection: u32, inherited: usize) {
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((FIRST as u32).into())
        .raised_stream_receive_window(Some((2u32 << 20).into()))
        .receive_window(connection.into())
        .max_concurrent_uni_streams(200u32.into())
        .receive_account(Some(Arc::new(Pool::new(256 << 20))));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    (pair.server_conn_mut(server)).set_receive_window(connection.into());
    let upload = |pair: &mut Pair, most: usize| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        let (mut left, mut largest) = (most, 0);
        while left > 0 {
            let sent = write(pair, client, s, left);
            largest = largest.max(sent);
            left -= sent;
            read(pair, server, s, usize::MAX);
        }
        (s, largest)
    };
    let finish = |pair: &mut Pair, s| {
        pair.client_send(client, s).finish().unwrap();
        pair.drive();
        read(pair, server, s, usize::MAX);
    };
    let stop = |pair: &mut Pair| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        write(pair, client, s, 2 << 10);
        read(pair, server, s, 2 << 10);
        write(pair, client, s, 4 << 20) + (2 << 10) - FIRST
    };
    let fast: Vec<_> = (0..4).map(|_| upload(&mut pair, 8 << 20).0).collect();
    for s in fast {
        finish(&mut pair, s);
    }
    let past: Vec<_> = (0..40).map(|_| stop(&mut pair)).collect();
    assert!(past[0] > 900 << 10, "{past:?}");
    let taken = past.iter().sum::<usize>();
    assert!(
        (inherited - FIRST..=inherited + (40 << 11)).contains(&taken),
        "{past:?}"
    );

    let (s, largest) = upload(&mut pair, 1 << 20);
    assert!(largest < 900 << 10, "{largest}");
    finish(&mut pair, s);
    let (_, largest) = upload(&mut pair, 1 << 20);
    assert!(largest > 900 << 10, "{largest}");
    let left = [stop(&mut pair), stop(&mut pair)];
    assert!(left[0] > 900 << 10 && left[1] < 128 << 10, "{left:?}");
}

#[test]
fn an_ordered_read_after_an_unordered_one_fails_and_keeps_the_stream() {
    let _guard = subscribe();
    let pool = Pool::new(64 << 20);
    let (mut pair, client, server) = pair_on(&pool, 1 << 20, 8 << 20);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    assert_eq!(write(&mut pair, client, s, 512 << 10), 512 << 10);
    let unordered = |pair: &mut Pair, most| {
        let mut recv = pair.server_recv(server, s);
        let mut chunks = recv.read(false).unwrap();
        let mut got = 0;
        while got < most {
            let Ok(Some(chunk)) = chunks.next(most - got) else {
                break;
            };
            got += chunk.bytes.len();
        }
        let _ = chunks.finalize();
        got
    };
    let first = unordered(&mut pair, 1000);

    assert_matches!(
        pair.server_recv(server, s).read(true).err(),
        Some(ReadableError::IllegalOrderedRead)
    );
    pair.client_send(client, s).finish().unwrap();
    pair.drive();
    assert_eq!(first + unordered(&mut pair, usize::MAX), 512 << 10);
    assert_eq!(pool.free(), pool.size);
}

fn raised_pair(latency: Duration) -> (Pair, ConnectionHandle, ConnectionHandle) {
    raised_pair_on(&Pool::new(64 << 20), latency)
}

fn raised_pair_on(pool: &Pool, latency: Duration) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((64u32 << 10).into())
        .raised_stream_receive_window(Some((2u32 << 20).into()))
        .receive_window((32u32 << 20).into())
        .receive_account(Some(Arc::new(pool.clone())));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    pair.latency = latency;
    let mut cubic = congestion::CubicConfig::default();
    cubic.initial_window(1 << 20);
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(cubic));
    let mut client = client_config();
    client.transport_config(Arc::new(transport));
    let (client, server) = pair.connect_with(client);
    (pair.server_conn_mut(server)).set_receive_window((32u32 << 20).into());
    (pair, client, server)
}

#[test]
fn a_window_full_past_a_lost_packet_grows_before_the_loss_is_repaired() {
    let _guard = subscribe();
    for (is_read_dry, most) in [(true, 1 << 20), (false, 64 << 10)] {
        let (mut pair, client, server) = raised_pair(Duration::from_millis(300));
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        write(&mut pair, client, s, 4 << 10);
        let first = if is_read_dry { usize::MAX } else { 2 << 10 };
        let got = read(&mut pair, server, s, first);
        let data = vec![7; 60 << 10];
        assert_eq!(pair.client_send(client, s).write(&data), Ok(data.len()));
        pair.drive_client();
        pair.server.inbound.pop_front().unwrap();
        pair.drive();
        let sent = (64 << 10) + write(&mut pair, client, s, 4 << 20);
        assert_eq!(sent - got, most - if is_read_dry { 0 } else { got });
    }
}

const FIRST: usize = 64 << 10;

fn windows_around_pauses(latency: u64, pauses: usize) -> [usize; 2] {
    let (mut pair, client, server) = raised_pair(Duration::from_millis(latency));
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    assert_eq!(write(&mut pair, client, s, FIRST), FIRST);
    read(&mut pair, server, s, usize::MAX);
    let grown = write(&mut pair, client, s, 32 << 20);
    for _ in 0..pauses {
        read(&mut pair, server, s, 1 << 10);
        std::thread::sleep(Duration::from_millis(1100));
    }
    read(&mut pair, server, s, usize::MAX);
    [grown, write(&mut pair, client, s, 32 << 20)]
}

#[test]
fn a_reader_that_stopped_once_keeps_its_window() {
    let _guard = subscribe();
    assert_eq!(windows_around_pauses(20, 1), [2 * FIRST; 2]);
}

#[test]
fn a_stream_keeps_the_window_it_inherited_when_its_reader_stops_once() {
    let _guard = subscribe();
    let (mut pair, client, server) = raised_pair(Duration::from_millis(20));
    let open = |pair: &mut Pair| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(pair, client, s, 2 << 10), 2 << 10);
        read(pair, server, s, usize::MAX);
        s
    };
    let last = open(&mut pair);
    for _ in 0..4 {
        write(&mut pair, client, last, 32 << 20);
        read(&mut pair, server, last, usize::MAX);
    }
    pair.client_send(client, last).finish().unwrap();
    pair.drive();
    read(&mut pair, server, last, usize::MAX);
    let next = open(&mut pair);
    let inherited = write(&mut pair, client, next, 32 << 20);
    assert!(inherited > 2 * FIRST, "{inherited}");
    std::thread::sleep(Duration::from_millis(1100));
    read(&mut pair, server, next, usize::MAX);
    assert_eq!(write(&mut pair, client, next, 32 << 20), inherited);
}

#[test]
fn a_window_read_within_four_long_round_trips_doubles() {
    let _guard = subscribe();
    for (latency, window) in [(500, 4 * FIRST), (20, FIRST)] {
        assert_eq!(windows_around_pauses(latency, 2), [2 * FIRST, window]);
    }
}

#[test]
fn a_stream_opened_beside_one_that_grew_past_a_lost_packet_inherits_its_window() {
    let _guard = subscribe();
    const HEAD: usize = 2 << 10;
    let (mut pair, client, server) = raised_pair(Duration::from_millis(300));
    for _ in 0..3 {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        for part in [FIRST, HEAD] {
            assert_eq!(write(&mut pair, client, s, part), part);
            read(&mut pair, server, s, usize::MAX);
        }
        pair.client_send(client, s).finish().unwrap();
        pair.drive();
        read(&mut pair, server, s, usize::MAX);
    }
    let open = |pair: &mut Pair| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(pair, client, s, HEAD), HEAD);
        assert_eq!(read(pair, server, s, usize::MAX), HEAD);
        s
    };
    let lossy = open(&mut pair);
    let data = vec![7; 100 << 10];
    assert_eq!(pair.client_send(client, lossy).write(&data), Ok(data.len()));
    pair.drive_client();
    pair.server.inbound.pop_front().unwrap();
    pair.drive();
    let beside = open(&mut pair);
    assert_eq!(write(&mut pair, client, beside, 4 << 20), 6 * FIRST);
}

#[test]
fn what_is_unread_is_told_by_stream_and_the_window_follows_the_reader() {
    let _guard = subscribe();
    const FIRST: usize = 256 << 10;
    const PART: usize = 60 << 10;
    let pool = Pool {
        paced_from: Some(16 << 10),
        ..Pool::new(0)
    };
    let (mut pair, client, server) = pair_on(&pool, FIRST as u32, 1 << 20);
    let [idle, stopped, slow, live] =
        std::array::from_fn(|_| pair.client_streams(client).open(Dir::Uni).unwrap());
    write(&mut pair, client, idle, 1);
    assert_eq!(read(&mut pair, server, idle, usize::MAX), 1);
    assert_eq!(write(&mut pair, client, stopped, 2 * FIRST), FIRST);
    assert_eq!(write(&mut pair, client, slow, 2 * FIRST), FIRST);
    read(&mut pair, server, slow, FIRST - 4 * PART);

    let now = Instant::now();
    let Unread {
        bytes, mut streams, ..
    } = pair.server_conn_mut(server).unread(now);
    streams.sort_by_key(|stream| stream.per_second);
    assert_eq!(bytes as usize, FIRST + 4 * PART);
    let left = pair.server_conn_mut(server).credit_left();
    assert_eq!(left, (1 << 20) - bytes);
    let told = streams
        .iter()
        .map(|stream| (stream.id, stream.held as usize));
    assert!(told.eq([(stopped, FIRST), (slow, 4 * PART)]));
    let taken = streams.iter().map(|stream| stream.per_second as usize);
    assert!(taken.eq([0, FIRST - 4 * PART]));

    for part in 1..=4 {
        std::thread::sleep(Duration::from_millis(1050));
        for _ in 0..2 {
            assert_eq!(read(&mut pair, server, slow, PART / 2), PART / 2);
        }
        let mut streams = pair.server_conn_mut(server).unread(Instant::now()).streams;
        streams.sort_by_key(|stream| stream.idle_before);
        let before = streams.iter().map(|stream| stream.idle_before.as_secs());
        assert!(before.eq([0, 1].into_iter().take(if part < 4 { 2 } else { 1 })));
    }
    let window = write(&mut pair, client, slow, FIRST);
    assert!((PART..=2 * PART).contains(&window), "{window}");
    for _ in 0..8 {
        assert!(write(&mut pair, client, live, FIRST) >= FIRST / 2);
        read(&mut pair, server, live, usize::MAX);
    }

    pair.server_recv(server, stopped).stop(VarInt(9)).unwrap();
    pair.drive();
    let streams = pair.server_conn_mut(server).unread(Instant::now()).streams;
    assert!(streams.iter().map(|stream| stream.id).eq([slow]));
    assert_matches!(
        pair.client_send(client, stopped).write(b"more"),
        Err(WriteError::Stopped(VarInt(9)))
    );
    assert!(pool.promised.load(SeqCst) > 0);
    for stream in [idle, slow, live] {
        pair.server_recv(server, stream).stop(VarInt(9)).unwrap();
    }
    assert_eq!(pool.promised.load(SeqCst), 0);
}

#[test]
fn data_past_what_is_allowed_is_not_acknowledged_and_comes_again() {
    let _guard = subscribe();
    const ALLOWED: usize = 512 << 10;
    const PACKET: usize = 1500;
    const UPLOAD: usize = 32 << 20;
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    let bulk = pair.client_streams(client).open(Dir::Uni).unwrap();
    write(&mut pair, client, bulk, 1);
    assert_eq!(read(&mut pair, server, bulk, usize::MAX), 1);

    let from = pair.time;
    pair.server_conn_mut(server).allow_receiving(ALLOWED as u64);
    let mut sent = 0;
    for _ in 0..32 {
        sent += (pair.client_send(client, bulk).write(&[7; 32 << 10])).unwrap_or(0);
        pair.drive_bounded();
    }
    assert!(sent > ALLOWED + 4 * PACKET);
    let held = |pair: &mut Pair| {
        let now = pair.time;
        let held = pair.server_conn_mut(server).unread(now).bytes;
        let past_it = (now - from).as_millis() as usize / 50 + 2;
        assert!(held as usize <= ALLOWED + past_it * PACKET, "{held}");
        held as usize
    };
    assert!(held(&mut pair) >= ALLOWED);

    let back = pair.server_streams(server).open(Dir::Uni).unwrap();
    let from = pair.time;
    let mut got = 0;
    while got < UPLOAD {
        let _ = (pair.server_send(server, back)).write(&[7; 64 << 10]);
        pair.step();
        let mut recv = pair.client_recv(client, back);
        let Ok(mut chunks) = recv.read(true) else {
            continue;
        };
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            got += chunk.bytes.len();
        }
        let _ = chunks.finalize();
        let _ = pair
            .client_send(client, bulk)
            .write(&[7; 32 << 10])
            .map(|n| sent += n);
        let took = pair.time - from;
        assert!(took < Duration::from_secs(10), "{got} in {took:?}");
    }
    held(&mut pair);
    assert!(!pair.client_conn_mut(client).is_closed());

    pair.server_conn_mut(server).allow_receiving(u64::MAX);
    pair.drive();
    let whole = read(&mut pair, server, bulk, usize::MAX);
    assert_eq!(whole, sent);
}

#[test]
fn a_packet_let_in_past_what_is_allowed_is_let_in_whole() {
    let _guard = subscribe();
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    let streams = [0; 3].map(|_| pair.client_streams(client).open(Dir::Uni).unwrap());
    for s in streams {
        write(&mut pair, client, s, 1);
        assert_eq!(read(&mut pair, server, s, usize::MAX), 1);
    }
    for s in streams {
        assert_eq!(pair.client_send(client, s).write(&[7; 100]), Ok(100));
    }
    pair.drive();
    pair.time += Duration::from_secs(1);
    pair.server_conn_mut(server).allow_receiving(0);
    let mut held = 300;
    let mut send = |pair: &mut Pair, adds: u64| {
        for s in streams {
            assert_eq!(pair.client_send(client, s).write(&[7; 100]), Ok(100));
        }
        pair.drive_client();
        pair.drive_server();
        let now = pair.time;
        held += adds;
        assert_eq!(pair.server_conn_mut(server).unread(now).bytes, held);
    };
    send(&mut pair, 300);
    send(&mut pair, 0);
}

#[test]
fn a_reader_goes_on_past_what_is_allowed() {
    let _guard = subscribe();
    const UPLOAD: usize = 8 << 20;
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    pair.latency = Duration::from_millis(20);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    write(&mut pair, client, s, 1);
    assert_eq!(read(&mut pair, server, s, usize::MAX), 1);
    pair.server_conn_mut(server).allow_receiving(0);
    let from = pair.time;
    let (mut sent, mut got) = (0, 0);
    while got < UPLOAD {
        sent += (pair.client_send(client, s).write(&[7; 64 << 10])).unwrap_or(0);
        pair.step();
        got += take(&mut pair, server, s, usize::MAX);
        let took = pair.time - from;
        assert!(took < Duration::from_secs(5), "{got} of {sent} in {took:?}");
    }
}

#[test]
fn what_was_lost_before_data_that_arrived_is_let_in_past_what_is_allowed() {
    let _guard = subscribe();
    const LOST: usize = 64;
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    pair.latency = Duration::from_millis(50);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    write(&mut pair, client, s, 256 << 10);
    assert_eq!(read(&mut pair, server, s, usize::MAX), 256 << 10);
    let mut sent = 0;
    for _ in 0..LOST {
        sent += pair.client_send(client, s).write(&[7; 1000]).unwrap();
        pair.drive_client();
        pair.time += Duration::from_millis(1);
    }
    assert!(pair.server.inbound.len() >= LOST / 2);
    pair.server.inbound.clear();
    sent += pair.client_send(client, s).write(&[7; 1000]).unwrap();
    pair.drive_client();
    pair.server_conn_mut(server).allow_receiving(1000);
    let from = pair.time;
    let mut got = 0;
    while got < sent {
        pair.step();
        got += take(&mut pair, server, s, usize::MAX);
        let took = pair.time - from;
        assert!(
            took < Duration::from_millis(500),
            "{got} of {sent} in {took:?}"
        );
    }
}

#[test]
fn a_packet_let_in_far_ahead_does_not_count_the_gap_before_it() {
    let _guard = subscribe();
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    write(&mut pair, client, s, 1);
    assert_eq!(read(&mut pair, server, s, usize::MAX), 1);
    assert_eq!(pair.client_send(client, s).write(&[7; 8000]), Ok(8000));
    pair.drive_client();
    assert!(pair.server.inbound.len() > 4);
    pair.server.inbound.clear();
    pair.time += Duration::from_millis(1);
    assert_eq!(pair.client_send(client, s).write(&[7; 100]), Ok(100));
    pair.drive_client();
    assert_eq!(pair.server.inbound.len(), 1);
    pair.server_conn_mut(server).allow_receiving(0);
    pair.drive_server();
    let now = pair.time;
    assert_eq!(pair.server_conn_mut(server).unread(now).bytes, 100);
}

#[test]
fn a_slow_reader_gives_a_little_credit_long_before_its_first_window_is_read() {
    let _guard = subscribe();
    const FIRST: usize = 4 << 20;
    const LITTLE: usize = 32 << 10;
    let pool = Pool {
        paced_from: Some(16 << 10),
        ..Pool::new(0)
    };
    let (mut pair, client, server) = pair_on(&pool, FIRST as u32, 8 << 20);
    for _ in 0..2 {
        let s = pair.server_streams(server).open(Dir::Bi).unwrap();
        pair.server_send(server, s).write(b"request").unwrap();
        pair.drive();
        assert_eq!(write(&mut pair, client, s, 2 * FIRST), FIRST);
        let mut more = Vec::new();
        for _ in 0..8 {
            read(&mut pair, server, s, 128 << 10);
            pair.drive();
            more.push(write(&mut pair, client, s, FIRST));
        }
        assert_eq!(more, [0, 0, 0, LITTLE, 0, 0, 0, LITTLE]);
        pair.server_recv(server, s).stop(VarInt(9)).unwrap();
        pair.server_send(server, s).finish().unwrap();
        pair.drive();
        let _ = pair.client_send(client, s).reset(VarInt(9));
        pair.drive();
    }
}

#[test]
fn a_connections_window_shrinks_and_grows_as_told() {
    let _guard = subscribe();
    const FIRST: usize = 1 << 20;
    const LIMIT: usize = 256 << 10;
    let (mut pair, client, server) = pair_on(&Pool::new(0), FIRST as u32, FIRST as u32);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    let full = |pair: &mut Pair| {
        let wrote = write(pair, client, s, 4 * FIRST);
        assert_eq!(read(pair, server, s, usize::MAX), wrote);
        wrote
    };
    pair.server_conn_mut(server)
        .limit_receive_window(LIMIT as u64);
    assert_eq!(full(&mut pair), FIRST);
    for _ in 0..3 {
        assert_eq!(full(&mut pair), LIMIT);
    }
    for window in [FIRST, 2 * FIRST] {
        (pair.server_conn_mut(server)).limit_receive_window(window as u64);
        pair.drive();
        for _ in 0..3 {
            assert_eq!(full(&mut pair), FIRST);
        }
        assert_eq!(pair.server_conn_mut(server).credit_left() as usize, window);
    }
}

#[test]
fn a_window_that_was_limited_does_not_tune_itself() {
    let _guard = subscribe();
    const FIRST: u32 = 1 << 20;
    const LIMIT: usize = 256 << 10;
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((4 * FIRST).into())
        .receive_window(FIRST.into())
        .max_receive_window((2 * FIRST).into())
        .receive_account(Some(Arc::new(Pool::new(0))));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    pair.latency = Duration::from_millis(20);
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    let full = |pair: &mut Pair| {
        let wrote = write(pair, client, s, 8 * FIRST as usize);
        assert_eq!(read(pair, server, s, usize::MAX), wrote);
        wrote
    };
    full(&mut pair);
    for _ in 0..4 {
        (pair.server_conn_mut(server)).limit_receive_window(LIMIT as u64);
        for _ in 0..8 {
            full(&mut pair);
        }
        assert_eq!(full(&mut pair), LIMIT);
        (pair.server_conn_mut(server)).limit_receive_window(2 * LIMIT as u64);
        pair.drive();
        assert_eq!(full(&mut pair), 2 * LIMIT);
    }
}

fn packets_with_data_nobody_takes(is_another_awaited: bool) -> u64 {
    const PAUSE: Duration = Duration::from_secs(40);
    const DATA: usize = 1 << 20;
    let (mut pair, client, server) = pair_that_never_idles_out();
    pair.latency = Duration::from_millis(20);
    if is_another_awaited {
        let s = pair.client_streams(client).open(Dir::Bi).unwrap();
        write(&mut pair, client, s, 9);
        assert_eq!(read(&mut pair, server, s, usize::MAX), 9);
    }
    let now = pair.time;
    let awaited_after = pair.server_conn_mut(server).unread(now).awaited_after;
    assert_eq!(awaited_after, is_another_awaited.then_some(9));
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    write(&mut pair, client, s, 1);
    assert_eq!(read(&mut pair, server, s, usize::MAX), 1);
    pair.server_conn_mut(server).allow_receiving(0);
    let mut sent = 0;
    let mut step = |pair: &mut Pair| {
        while sent < DATA {
            let wrote = pair.client_send(client, s).write(&vec![7; DATA - sent]);
            let Ok(wrote) = wrote else { break };
            sent += wrote;
        }
        assert!(pair.step());
    };
    let from = pair.time;
    while pair.time - from < PAUSE / 4 {
        step(&mut pair);
    }
    let received = |pair: &mut Pair| pair.server_conn_mut(server).stats().udp_rx.datagrams;
    let before = received(&mut pair);
    while pair.time - from < PAUSE {
        step(&mut pair);
    }
    let packets = received(&mut pair) - before;
    pair.server_conn_mut(server).allow_receiving(u64::MAX);
    let from = pair.time;
    let mut got = 0;
    while got < DATA {
        step(&mut pair);
        got += take(&mut pair, server, s, usize::MAX);
        let took = pair.time - from;
        assert!(took < PAUSE, "{got} in {took:?}");
    }
    packets
}

#[test]
fn a_peer_with_data_nobody_takes_falls_quiet_and_goes_on_once_someone_does() {
    let _guard = subscribe();
    let packets = packets_with_data_nobody_takes(false);
    assert!(packets < 80, "{packets}");
    let packets = packets_with_data_nobody_takes(true);
    assert!((100..400).contains(&packets), "{packets}");
}

#[test]
fn a_lost_connection_keeps_what_came_whole_and_nothing_else() {
    let _guard = subscribe();
    const DATA: usize = 100 << 10;
    let (mut pair, client, server) = pair_on(&Pool::new(0), 1 << 20, 4 << 20);
    let [whole, unfinished] = [0; 2].map(|_| pair.client_streams(client).open(Dir::Uni).unwrap());
    for s in [whole, unfinished] {
        write(&mut pair, client, s, 1);
        assert_eq!(read(&mut pair, server, s, usize::MAX), 1);
        write(&mut pair, client, s, DATA);
    }
    pair.client_send(client, whole).finish().unwrap();
    pair.drive();
    let now = pair.time;
    let unread = |pair: &mut Pair| pair.server_conn_mut(server).unread(now).bytes as usize;
    assert_eq!(unread(&mut pair), 2 * DATA);
    let mut streams = pair.server_conn_mut(server).unread(now).streams;
    streams.sort_by_key(|stream| stream.id);
    let may_come = streams.iter().map(|stream| stream.may_come as usize);
    assert!(may_come.eq([0, (1 << 20) - DATA - 1]));
    pair.server_conn_mut(server).forget_unfinished();
    assert_eq!(unread(&mut pair), DATA);
    assert_eq!(read(&mut pair, server, unfinished, usize::MAX), 0);
    assert_eq!(read(&mut pair, server, whole, usize::MAX), DATA);
}

#[test]
fn what_uploads_keep_is_told_until_the_peer_has_it() {
    let _guard = subscribe();
    let pool = Pool::new(0);
    let (mut pair, client, _) = pair_on(&pool, 256 << 10, 1 << 20);
    let stream = pair.client_streams(client).open(Dir::Uni).unwrap();
    let left = pair.client_conn_mut(client).send_credit_left();
    let written = pair.client_send(client, stream).write(&[7; 5000]);
    assert_eq!(written, Ok(5000));
    let now_left = pair.client_conn_mut(client).send_credit_left();
    assert_eq!(left - now_left, 5000);
    assert_eq!(pair.client_conn_mut(client).unacknowledged(), 5000);
    pair.drive();
    assert_eq!(pair.client_conn_mut(client).unacknowledged(), 0);
}

#[test]
fn a_stream_is_told_past_a_gap_only_while_its_next_byte_is_missing() {
    let _guard = subscribe();
    const FIRST: usize = 64 << 10;
    let stands = Duration::from_millis(200);
    let (mut pair, client, server) = raised_pair(Duration::ZERO);
    let gaps = |pair: &mut Pair| {
        let gaps = pair.server_conn_mut(server).held_past_gaps(stands);
        gaps.into_iter().map(|(id, _)| id).collect::<Vec<_>>()
    };
    let wait = |pair: &mut Pair| {
        std::thread::sleep(2 * stands);
        pair.time = Instant::now();
    };
    let [unread, lossy] = [0; 2].map(|_| pair.client_streams(client).open(Dir::Bi).unwrap());
    for s in [unread, lossy] {
        for part in [FIRST, 2 << 10] {
            write(&mut pair, client, s, part);
            read(&mut pair, server, s, usize::MAX);
        }
    }
    pair.client_conn_mut(client).force_key_update();
    pair.drive();
    assert!(write(&mut pair, client, unread, 2 * FIRST) > FIRST);
    wait(&mut pair);
    let data = vec![7; 100 << 10];
    assert_eq!(pair.client_send(client, lossy).write(&data), Ok(data.len()));
    pair.drive_client();
    let mut lost: Vec<_> = pair.server.inbound.drain(..4).collect();
    let last = lost.pop().unwrap();
    pair.drive_server();
    assert_eq!(gaps(&mut pair), [], "the gap has just opened");
    wait(&mut pair);
    assert_eq!(gaps(&mut pair), [lossy]);
    pair.server.inbound.extend(lost);
    pair.drive_server();
    assert!(take(&mut pair, server, lossy, usize::MAX) > 0);
    assert_eq!(gaps(&mut pair), [lossy], "a part of it changes nothing");
    pair.server.inbound.push_front(last);
    pair.drive_server();
    assert_eq!(gaps(&mut pair), [], "nothing is missing");
    assert!(read(&mut pair, server, lossy, usize::MAX) > FIRST);
}

#[test]
fn a_full_account_leaves_what_nobody_waits_for_to_the_peer_and_loses_nothing() {
    let _guard = subscribe();
    const FIRST: usize = 64 << 10;
    const PART: usize = 128 << 10;
    let pool = Pool::new(64 << 20);
    let (mut pair, client, server) = raised_pair_on(&pool, Duration::ZERO);
    let [lossy, other] = [0; 2].map(|_| pair.client_streams(client).open(Dir::Bi).unwrap());
    for s in [lossy, other] {
        write(&mut pair, client, s, FIRST);
        read(&mut pair, server, s, usize::MAX);
    }
    let held = || pool.held.load(SeqCst);
    let empty = held();
    let data = vec![7; PART];
    let lose = |pair: &mut Pair| {
        assert_eq!(pair.client_send(client, lossy).write(&data), Ok(PART));
        pair.drive_client();
        let lost = pair.server.inbound.pop_front();
        pair.drive_server();
        lost
    };
    *pool.patience.lock().unwrap() = Some(Duration::ZERO);
    lose(&mut pair);
    assert!(held() <= empty + LITTLE + (32 << 10), "{}", held());
    let mut got = [0; 2];
    assert_eq!(pair.client_send(client, other).write(&data), Ok(PART));
    while got != [PART; 2] && pair.step() {
        for (s, got) in [lossy, other].into_iter().zip(&mut got) {
            *got += take(&mut pair, server, s, usize::MAX);
        }
    }
    assert_eq!(got, [PART; 2], "what the reader waits for is taken");
    *pool.patience.lock().unwrap() = None;
    lose(&mut pair);
    assert!(held() > empty + PART as i64 / 2, "{}", held());
    pair.drive();
    assert_eq!(read(&mut pair, server, lossy, usize::MAX), PART);
    drop(pair);
    assert_eq!(held(), 0);
}

#[test]
fn an_account_with_patience_refuses_only_streams_that_stand() {
    let _guard = subscribe();
    const PART: usize = 32 << 10;
    let patience = Duration::from_millis(200);
    let pool = Pool::new(64 << 20);
    let (mut pair, client, server) = raised_pair_on(&pool, Duration::ZERO);
    let [lossy, stopped] = [0; 2].map(|_| pair.client_streams(client).open(Dir::Bi).unwrap());
    for s in [lossy, stopped] {
        write(&mut pair, client, s, 2 * PART);
        read(&mut pair, server, s, usize::MAX);
    }
    *pool.patience.lock().unwrap() = Some(patience);
    let held = || pool.held.load(SeqCst);
    let grows = |pair: &mut Pair, s, loses: bool| {
        let before = held();
        assert_eq!(pair.client_send(client, s).write(&[7; PART]), Ok(PART));
        pair.drive_client();
        if loses {
            pair.server.inbound.pop_front().unwrap();
        }
        pair.drive_server();
        held() > before
    };
    assert!(grows(&mut pair, lossy, true) && grows(&mut pair, stopped, false));
    assert!(
        grows(&mut pair, lossy, false) && grows(&mut pair, stopped, false),
        "all is young"
    );
    std::thread::sleep(2 * patience);
    pair.time = Instant::now();
    assert!(!grows(&mut pair, lossy, false) && !grows(&mut pair, stopped, false));
    let fresh = pair.client_streams(client).open(Dir::Bi).unwrap();
    assert_eq!(pair.client_send(client, fresh).write(&[7; PART]), Ok(PART));
    let mut got = 0;
    while got < PART && pair.step() {
        got += take(&mut pair, server, fresh, usize::MAX);
    }
    assert_eq!(got, PART, "a stream beside them is taken");
}

#[test]
fn a_stream_that_read_only_a_request_head_gets_no_more_window() {
    let _guard = subscribe();
    const HEAD: usize = 1 << 10;
    let (mut pair, client, server) = raised_pair(Duration::from_millis(300));
    let s = pair.client_streams(client).open(Dir::Uni).unwrap();
    for _ in 0..4 {
        write(&mut pair, client, s, 32 << 20);
        read(&mut pair, server, s, usize::MAX);
    }
    pair.client_send(client, s).finish().unwrap();
    pair.drive();
    read(&mut pair, server, s, usize::MAX);
    let next = pair.client_streams(client).open(Dir::Uni).unwrap();
    assert_eq!(write(&mut pair, client, next, HEAD), HEAD);
    assert_eq!(read(&mut pair, server, next, usize::MAX), HEAD);
    let data = vec![7; 60 << 10];
    assert_eq!(pair.client_send(client, next).write(&data), Ok(data.len()));
    pair.drive_client();
    pair.server.inbound.pop_front().unwrap();
    pair.drive();
    let sent = HEAD + data.len() + write(&mut pair, client, next, 4 << 20);
    assert_eq!(sent, FIRST);
}
