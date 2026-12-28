use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, AtomicU64, Ordering::SeqCst},
};

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::ReceiveAccount;

#[derive(Debug, Clone)]
struct Pool {
    size: u64,
    used: Arc<AtomicU64>,
    held: Arc<AtomicI64>,
    patience: Arc<Mutex<Option<Duration>>>,
}

const LITTLE: i64 = 64 << 10;

impl Pool {
    fn new(size: u64) -> Self {
        Self {
            size,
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
