use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::{ReceiveAccount, UnreadMemory};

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
fn streams_nobody_reads_are_stopped_one_at_a_time_and_only_for_want_of_credit() {
    let _guard = subscribe();
    const AFTER: Duration = Duration::from_secs(5);
    const FULL: usize = 1 << 20;
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((FULL as u32).into())
        .receive_window((2 * FULL as u32).into())
        .stop_unread_after(Some(AFTER));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    let open = |pair: &mut Pair| pair.client_streams(client).open(Dir::Uni).unwrap();
    let is_stopped = |pair: &mut Pair, s| pair.client_send(client, s).stopped() != Ok(None);

    let first = open(&mut pair);
    assert_eq!(write(&mut pair, client, first, 2 * FULL), FULL);
    pair.time += 4 * AFTER;
    pair.drive();
    assert!(!is_stopped(&mut pair, first), "there was credit left");

    let second = open(&mut pair);
    assert_eq!(write(&mut pair, client, second, 2 * FULL), FULL);
    pair.drive();
    assert!(is_stopped(&mut pair, first));

    let third = open(&mut pair);
    assert_eq!(write(&mut pair, client, third, 2 * FULL), FULL);
    let live = open(&mut pair);
    assert_eq!(write(&mut pair, client, live, FULL), 0);
    pair.time += AFTER - Duration::from_secs(1);
    pair.drive();
    assert!(!is_stopped(&mut pair, second), "it was full for 4 s only");
    pair.time += Duration::from_secs(1);
    pair.drive();
    assert!(is_stopped(&mut pair, second));
    assert!(!is_stopped(&mut pair, third));
    assert_eq!(write(&mut pair, client, live, FULL / 2), FULL / 2);
    assert_eq!(read(&mut pair, server, live, usize::MAX), FULL / 2);
    assert_eq!(read(&mut pair, server, third, usize::MAX), FULL);
}

const STREAM: usize = 1 << 20;
const GIVES_UP_AFTER: Duration = Duration::from_secs(5);

fn sparing(memory: &Arc<UnreadMemory>, connection: usize) -> (Pair, [ConnectionHandle; 2]) {
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((STREAM as u32).into())
        .receive_window((connection as u32).into())
        .stop_unread_after(Some(GIVES_UP_AFTER))
        .unread_memory(Some(memory.clone()));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    (pair, [client, server])
}

fn unread_memory(streams: usize) -> Arc<UnreadMemory> {
    Arc::new(UnreadMemory::new((streams * STREAM) as u64))
}

fn unread(pair: &mut Pair, client: ConnectionHandle) -> (StreamId, usize) {
    let s = pair.client_streams(client).open(Dir::Bi).unwrap();
    (s, write(pair, client, s, STREAM))
}

fn unread_of(streams: usize, pair: &mut Pair, client: ConnectionHandle) -> usize {
    (0..streams).map(|_| unread(pair, client).1).sum()
}

fn wait(pair: &mut Pair, seconds: u64) {
    for _ in 0..seconds {
        pair.time += Duration::from_secs(1);
        pair.drive();
    }
}

fn is_stopped(pair: &mut Pair, client: ConnectionHandle, s: StreamId) -> bool {
    pair.client_send(client, s).stopped() != Ok(None)
}

#[test]
fn unread_data_takes_credit_only_as_memory_runs_out() {
    let _guard = subscribe();
    let memory = unread_memory(16);
    let (mut pair, [client, server]) = sparing(&memory, 4 * STREAM);
    let (_other, _) = sparing(&memory, 4 * STREAM);
    let stopped: Vec<_> = (0..16).map(|_| unread(&mut pair, client)).collect();
    let whole = stopped.iter().take_while(|&&(_, got)| got == STREAM);
    assert_eq!(whole.count(), 15);
    let all: usize = stopped.iter().map(|&(_, got)| got).sum();
    assert!(all < 16 * STREAM, "{all}");
    assert_eq!(memory.left() as usize, 16 * STREAM - all);
    let part = STREAM / 4;
    assert_eq!(read(&mut pair, server, stopped[0].0, part), part);
    assert!(unread(&mut pair, client).1 >= part);
    for &(s, got) in &stopped[1..3] {
        assert_eq!(read(&mut pair, server, s, STREAM), got);
    }
    let (live, mut got) = unread(&mut pair, client);
    for _ in 0..16 {
        assert_eq!(read(&mut pair, server, live, STREAM), got);
        got = write(&mut pair, client, live, STREAM);
        assert!(got >= STREAM / 4, "{got}");
    }
}

#[test]
fn a_stream_reset_or_stopped_gives_its_memory_back() {
    let _guard = subscribe();
    let memory = unread_memory(16);
    let (mut pair, [client, server]) = sparing(&memory, 8 * STREAM);
    let [(reset, _), (stopped, _)] = [(); 2].map(|()| unread(&mut pair, client));
    assert_eq!(memory.left() as usize, 14 * STREAM);
    pair.client_send(client, reset).reset(0u32.into()).unwrap();
    pair.drive();
    assert_eq!(memory.left() as usize, 15 * STREAM);
    pair.server_recv(server, stopped).stop(0u32.into()).unwrap();
    pair.drive();
    assert_eq!(memory.left() as usize, 16 * STREAM);
    let lost = pair.client_streams(client).open(Dir::Bi).unwrap();
    pair.client_send(client, lost).write(&[7; 1000]).unwrap();
    pair.drive_client();
    pair.server.inbound.clear();
    pair.client_send(client, lost).reset(0u32.into()).unwrap();
    pair.drive();
    assert_eq!(memory.left() as usize, 16 * STREAM);
}

#[test]
fn a_stream_read_slowly_gets_back_part_of_what_is_read() {
    let _guard = subscribe();
    let (mut pair, [client, server]) = sparing(&unread_memory(32), 8 * STREAM);
    let (s, _) = unread(&mut pair, client);
    let mut given = 0;
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(read(&mut pair, server, s, STREAM / 16), STREAM / 16);
        given += write(&mut pair, client, s, STREAM);
    }
    assert!((STREAM / 16..=STREAM / 4).contains(&given), "{given}");
}

#[test]
fn streams_nobody_reads_are_stopped_heaviest_first_in_any_connection_for_want_of_memory() {
    let _guard = subscribe();
    let memory = unread_memory(12);
    let (mut light, [light_client, _]) = sparing(&memory, 8 * STREAM);
    let (mut heavy, [heavy_client, heavy_server]) = sparing(&memory, 8 * STREAM);
    let small = light.client_streams(light_client).open(Dir::Bi).unwrap();
    write(&mut light, light_client, small, STREAM / 8);
    let old = [(); 8].map(|()| {
        let s = heavy.client_streams(heavy_client).open(Dir::Bi).unwrap();
        write(&mut heavy, heavy_client, s, STREAM / 4 * 3);
        s
    });
    let mut wait_both = |heavy: &mut Pair, seconds| {
        for _ in 0..seconds {
            wait(&mut light, 1);
            wait(heavy, 1);
        }
        is_stopped(&mut light, light_client, small)
    };
    assert!(!wait_both(&mut heavy, 14));
    let (late, _) = unread(&mut heavy, heavy_client);
    assert!(!wait_both(&mut heavy, 6));
    let stopped = |heavy: &mut Pair| old.map(|s| is_stopped(heavy, heavy_client, s));
    assert_eq!(stopped(&mut heavy), [false; 8], "there was memory");
    unread(&mut heavy, heavy_client);
    assert!(memory.left() < 4 << 20);
    assert!(!wait_both(&mut heavy, 2));
    assert!(!is_stopped(&mut heavy, heavy_client, late));
    let of_old = stopped(&mut heavy);
    assert_eq!(of_old.iter().filter(|&&is| is).count(), 1, "one was enough");
    let kept = of_old.iter().position(|is| !is).unwrap();
    assert_eq!(
        read(&mut heavy, heavy_server, old[kept], STREAM),
        STREAM / 4 * 3
    );
}

#[test]
fn a_connection_out_of_credit_goes_on_once_another_gives_memory_back() {
    let _guard = subscribe();
    let memory = unread_memory(8);
    let (mut first, [first_client, _]) = sparing(&memory, 8 * STREAM);
    let (mut pair, [client, server]) = sparing(&memory, 6 * STREAM);
    unread_of(8, &mut first, first_client);
    for _ in 0..4 {
        let (s, _) = unread(&mut pair, client);
        assert_eq!(read(&mut pair, server, s, STREAM), STREAM);
    }
    let (held, _) = unread(&mut pair, client);
    assert_eq!(unread_of(8, &mut pair, client), 3 * STREAM, "what is spare");
    wait(&mut pair, 2);
    assert_eq!(unread_of(8, &mut pair, client), 0);
    assert_eq!(read(&mut pair, server, held, STREAM / 2), STREAM / 2);
    assert_eq!(unread_of(1, &mut pair, client), STREAM / 2);
    drop(first);
    wait(&mut pair, 1);
    assert_eq!(
        unread_of(8, &mut pair, client),
        4 * STREAM,
        "all that is left"
    );
}

#[derive(Default)]
struct IsWoken(AtomicBool);

impl Wake for IsWoken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Relaxed);
    }
}

fn close(pair: &mut Pair, server: ConnectionHandle) {
    let now = pair.time;
    while pair.server_streams(server).accept(Dir::Bi).is_some() {}
    (pair.server_conn_mut(server)).close(now, 0u32.into(), Bytes::new());
}

fn is_over_for(pair: &mut Pair, server: ConnectionHandle, now: Instant) -> Option<Instant> {
    let over = pair.server_conn_mut(server);
    while over.poll_timeout().is_some_and(|due| due <= now) {
        over.handle_timeout(now);
    }
    assert!(over.is_drained());
    over.poll_timeout()
}

fn is_cut_off(pair: &mut Pair, server: ConnectionHandle, s: StreamId) -> bool {
    pair.server_recv(server, s).read(true).is_err()
}

#[test]
fn a_connection_that_is_over_holds_all_that_came_and_sleeps_while_there_is_memory() {
    let _guard = subscribe();
    let memory = unread_memory(16);
    let (mut pair, [client, server]) = sparing(&memory, 8 * STREAM);
    let [(whole, _), (kept, _)] = [(); 2].map(|()| unread(&mut pair, client));
    pair.client_send(client, whole).finish().unwrap();
    wait(&mut pair, 6);
    close(&mut pair, server);
    let now = pair.time + Duration::from_secs(3600);
    assert_eq!(is_over_for(&mut pair, server, now), None);
    assert_eq!(memory.left() as usize, 14 * STREAM);
    let mut has_ended = |s, most| {
        let mut recv = pair.server_recv(server, s);
        let mut chunks = recv.read(true).unwrap();
        let mut left = most;
        while let Ok(Some(chunk)) = chunks.next(left) {
            left -= chunk.bytes.len();
            if left == 0 {
                break;
            }
        }
        chunks.finalize().should_transmit()
    };
    assert!(!has_ended(whole, 1000), "the driver sleeps on");
    assert!(!has_ended(whole, STREAM));
    assert!(has_ended(kept, STREAM));
    assert_eq!(memory.left() as usize, 16 * STREAM);
    assert!(!(pair.server_conn_mut(server)).hold_for_readers(now, None));
}

#[test]
fn a_connection_that_is_over_stops_what_is_not_read_heaviest_first_for_want_of_memory() {
    let _guard = subscribe();
    let memory = unread_memory(12);
    let (mut over, [client, server]) = sparing(&memory, 8 * STREAM);
    let (mut other, [other_client, _]) = sparing(&memory, 8 * STREAM);
    let small = over.client_streams(client).open(Dir::Bi).unwrap();
    write(&mut over, client, small, STREAM / 2);
    let (large, _) = unread(&mut over, client);
    close(&mut over, server);
    let is_woken = Arc::new(IsWoken::default());
    let driver = Waker::from(is_woken.clone());
    let died = over.time;
    let hold = |over: &mut Pair, now| {
        assert!((over.server_conn_mut(server)).hold_for_readers(now, Some(&driver)));
    };
    hold(&mut over, died);
    assert_eq!(unread_of(6, &mut other, other_client), 6 * STREAM);
    assert!(!is_woken.0.load(Relaxed), "there was memory");
    unread(&mut other, other_client);
    assert!(is_woken.0.swap(false, Relaxed));
    hold(&mut over, died);
    let due = is_over_for(&mut over, server, died + GIVES_UP_AFTER / 2).unwrap();
    assert!(due <= died + GIVES_UP_AFTER);
    let little = other.client_streams(other_client).open(Dir::Bi).unwrap();
    write(&mut other, other_client, little, STREAM / 4);
    assert!(!is_woken.0.load(Relaxed), "it waits for its time");
    let now = died + 2 * GIVES_UP_AFTER;
    is_over_for(&mut over, server, now);
    assert_eq!(memory.left() as usize, 17 * STREAM / 4);
    assert!(is_cut_off(&mut over, server, large));
    assert_eq!(take(&mut over, server, small, STREAM / 4), STREAM / 4);
}

#[test]
fn a_connection_that_is_over_gives_up_what_came_past_a_gap_for_want_of_memory() {
    let _guard = subscribe();
    let memory = unread_memory(4);
    let (mut pair, [client, server]) = sparing(&memory, 8 * STREAM);
    let s = pair.client_streams(client).open(Dir::Bi).unwrap();
    pair.client_send(client, s).write(&[7; 8000]).unwrap();
    pair.drive_client();
    pair.server.inbound.pop_front();
    pair.drive_server();
    assert!((memory.left() as usize) < 4 * STREAM);
    assert_eq!(take(&mut pair, server, s, 1), 0);
    close(&mut pair, server);
    let now = pair.time + 2 * GIVES_UP_AFTER;
    is_over_for(&mut pair, server, now);
    assert_eq!(memory.left() as usize, 4 * STREAM);
}

#[test]
fn what_others_take_has_a_stream_nobody_reads_stopped_while_connected_and_after() {
    let _guard = subscribe();
    let others = Arc::new(AtomicU64::new(0));
    let taken = others.clone();
    let most = (16 * STREAM) as u64;
    let memory = Arc::new(UnreadMemory::with_others(most, move || taken.load(Relaxed)));
    let (mut pair, [client, server]) = sparing(&memory, 8 * STREAM);
    let [left, kept] = [(); 2].map(|()| {
        let (s, _) = unread(&mut pair, client);
        wait(&mut pair, 1);
        s
    });
    wait(&mut pair, 20);
    assert!(!is_stopped(&mut pair, client, left), "there was memory");
    others.store((11 * STREAM) as u64, Relaxed);
    assert_eq!(memory.left() as usize, 3 * STREAM);
    wait(&mut pair, 2);
    assert!(is_stopped(&mut pair, client, left));
    assert!(!is_stopped(&mut pair, client, kept), "one was enough");
    close(&mut pair, server);
    let now = pair.time + Duration::from_secs(60);
    is_over_for(&mut pair, server, now);
    assert_eq!(memory.left() as usize, 4 * STREAM);
    others.store((12 * STREAM) as u64, Relaxed);
    is_over_for(&mut pair, server, now + Duration::from_secs(1));
    assert!(is_cut_off(&mut pair, server, kept));
    others.store(most, Relaxed);
    assert_eq!(memory.left(), 0);
}

fn light_and_heavy(apart: u64) -> (Arc<UnreadMemory>, [(Pair, ConnectionHandle); 2], StreamId) {
    let memory = unread_memory(8);
    let (mut light, [light_client, light_server]) = sparing(&memory, 8 * STREAM);
    let (mut heavy, [heavy_client, heavy_server]) = sparing(&memory, 8 * STREAM);
    let small = light.client_streams(light_client).open(Dir::Bi).unwrap();
    write(&mut light, light_client, small, STREAM / 8);
    close(&mut light, light_server);
    wait(&mut heavy, apart);
    unread_of(4, &mut heavy, heavy_client);
    let now = heavy.time;
    (light.server_conn_mut(light_server)).hold_for_readers(now, None);
    close(&mut heavy, heavy_server);
    (
        memory,
        [(light, light_server), (heavy, heavy_server)],
        small,
    )
}

#[test]
fn a_connection_that_is_over_leaves_the_memory_to_a_heavier_one() {
    let _guard = subscribe();
    let (memory, mut both, small) = light_and_heavy(0);
    let now = both[1].0.time + 2 * GIVES_UP_AFTER;
    let mut looks = |now| {
        let [light, heavy] = &mut both;
        [light, heavy].map(|(pair, server)| is_over_for(pair, *server, now))
    };
    for tick in 0..3 {
        looks(now + tick * Duration::from_secs(1));
    }
    assert_eq!(memory.left() as usize, 39 * STREAM / 8);
    assert_eq!(looks(now + Duration::from_secs(3600)), [None; 2]);
    let (light, server) = &mut both[0];
    assert_eq!(take(light, *server, small, STREAM), STREAM / 8);
}

#[test]
fn a_connection_that_is_over_does_not_wait_for_a_heavier_one_read_lately() {
    let _guard = subscribe();
    let (memory, mut both, small) = light_and_heavy(6);
    let now = both[1].0.time + Duration::from_secs(2);
    let (light, server) = &mut both[0];
    is_over_for(light, *server, now);
    assert_eq!(memory.left() as usize, 4 * STREAM);
    assert!(is_cut_off(light, *server, small));
}

#[test]
fn a_connection_that_is_over_stops_as_many_streams_at_once_as_others_need() {
    let _guard = subscribe();
    let memory = unread_memory(8);
    let (mut over, [client, server]) = sparing(&memory, 8 * STREAM);
    let (mut other, [other_client, _]) = sparing(&memory, 7 * STREAM);
    for _ in 0..4 {
        let s = over.client_streams(client).open(Dir::Bi).unwrap();
        write(&mut over, client, s, STREAM / 8 * 3);
    }
    close(&mut over, server);
    assert_eq!(unread_of(7, &mut other, other_client), 7 * STREAM);
    assert_eq!(memory.left(), 0);
    let now = other.time;
    assert!((over.server_conn_mut(server)).hold_for_readers(now, None));
    assert_eq!(memory.left() as usize, STREAM / 4);
}

#[test]
fn connections_that_are_over_stay_within_the_memory_however_lately_they_were_read() {
    let _guard = subscribe();
    let memory = unread_memory(8);
    let (mut over, [client, server]) = sparing(&memory, 8 * STREAM);
    let (mut other, [other_client, _]) = sparing(&memory, 7 * STREAM);
    let small = over.client_streams(client).open(Dir::Bi).unwrap();
    write(&mut over, client, small, STREAM / 2);
    let (large, _) = unread(&mut over, client);
    close(&mut over, server);
    let is_woken = Arc::new(IsWoken::default());
    let driver = Waker::from(is_woken.clone());
    let now = other.time;
    let mut hold = |now| (over.server_conn_mut(server)).hold_for_readers(now, Some(&driver));
    assert_eq!(unread_of(6, &mut other, other_client), 6 * STREAM);
    assert!(hold(now));
    assert!(!is_woken.0.swap(false, Relaxed), "there was memory");
    unread(&mut other, other_client);
    assert!(is_woken.0.load(Relaxed));
    assert!(hold(now));
    assert_eq!(memory.left() as usize, STREAM / 2);
    assert!(is_cut_off(&mut over, server, large));
    assert_eq!(take(&mut over, server, small, STREAM), STREAM / 2);
}

#[test]
fn a_reader_that_takes_seldom_is_not_given_up_for_one_that_takes_nothing() {
    let _guard = subscribe();
    const AFTER: Duration = Duration::from_secs(5);
    const FULL: usize = 1 << 20;
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((FULL as u32).into())
        .receive_window((2 * FULL as u32).into())
        .stop_unread_after(Some(AFTER));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    let taken = [(); 3].map(|()| Arc::new(AtomicU64::new(0)));
    let open = |pair: &mut Pair, reader: usize| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(pair, client, s, FULL / 2), FULL / 2);
        let taken = taken[reader].clone();
        let taken = Box::new(move || taken.load(Relaxed));
        pair.server_recv(server, s).set_taker(taken);
        s
    };
    let is_stopped = |pair: &mut Pair, s| pair.client_send(client, s).stopped() != Ok(None);
    let wait = |pair: &mut Pair, seconds: u64, reader: usize| {
        for second in 0..seconds {
            if second % 4 == 0 {
                taken[reader].fetch_add(1, Relaxed);
            }
            pair.time += Duration::from_secs(1);
            pair.client_conn_mut(client).ping();
            pair.drive();
        }
    };

    let (slow, left) = (open(&mut pair, 0), open(&mut pair, 1));
    pair.time += 4 * AFTER;
    write(&mut pair, client, slow, FULL / 2);
    write(&mut pair, client, left, FULL / 2);
    wait(&mut pair, 11, 0);
    assert!(is_stopped(&mut pair, left));
    assert!(!is_stopped(&mut pair, slow));

    let other = open(&mut pair, 2);
    write(&mut pair, client, other, FULL / 2);
    wait(&mut pair, 1, 2);
    assert!(!is_stopped(&mut pair, slow));
    wait(&mut pair, 7, 2);
    assert!(is_stopped(&mut pair, slow));
    assert!(!is_stopped(&mut pair, other));
}

#[test]
fn a_connection_whose_credit_is_all_unread_lives_until_a_stream_is_stopped() {
    let _guard = subscribe();
    const AFTER: Duration = Duration::from_secs(120);
    const FULL: usize = 1 << 20;
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((FULL as u32).into())
        .receive_window((FULL as u32).into())
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
        .stop_unread_after(Some(AFTER));
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let mut pair = Pair::default();
    let (client, server) = pair.connect_with(config);
    let left = pair.server_streams(server).open(Dir::Uni).unwrap();
    let since = pair.time;
    while pair.server_send(server, left).write(&[0; 1 << 10]).is_ok() {
        pair.drive();
    }
    while pair.server_send(server, left).stopped() == Ok(None) {
        assert!(!pair.client_conn_mut(client).is_closed());
        assert!(pair.time < since + 2 * AFTER);
        pair.time += Duration::from_secs(1);
        pair.drive();
    }
    assert!(pair.time >= since + AFTER);
    assert!(!pair.client_conn_mut(client).is_closed());
}

#[test]
fn a_client_that_is_gone_gives_the_account_its_unread_uploads_back() {
    let _guard = subscribe();
    const FULL: usize = 1 << 20;
    for says_goodbye in [false, true] {
        let pool = Pool::new(64 << 20);
        let mut transport = TransportConfig::default();
        transport
            .stream_receive_window((FULL as u32).into())
            .receive_window((2 * FULL as u32).into())
            .receive_account(Some(Arc::new(pool.clone())))
            .stop_unread_after(Some(Duration::from_secs(120)))
            .whole_windows(16);
        let server = ServerConfig {
            transport: Arc::new(transport),
            ..server_config()
        };
        let mut pair = Pair::new(Default::default(), server);
        let (client, server) = pair.connect();
        let left = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(&mut pair, client, left, 2 * FULL), FULL);
        let whole = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(&mut pair, client, whole, FULL / 2), FULL / 2);
        pair.client_send(client, whole).finish().unwrap();
        pair.drive();
        let held = || (pool.size - pool.free()) as usize;
        assert!(held() >= FULL - FIRST + FULL / 2 - FIRST - 2 * FULL / 4);

        pair.time += Duration::from_secs(2);
        if says_goodbye {
            pair.client.connections.get_mut(&client).unwrap().close(
                pair.time,
                VarInt(0),
                Bytes::new(),
            );
            pair.drive();
        } else {
            pair.time += Duration::from_secs(60);
            pair.drive_server();
        }
        assert!(pair.server_conn_mut(server).is_closed());
        assert_eq!(held(), FULL / 2 - 2 * FULL / 512);
        assert_eq!(read(&mut pair, server, whole, usize::MAX), FULL / 2);
    }
}

#[test]
fn a_few_streams_get_the_whole_window_at_once_and_the_rest_earn_it() {
    let _guard = subscribe();
    const WHOLE: usize = 2 << 20;
    const CONNECTION: usize = 4 << 20;
    let pool = Pool::new(64 << 20);
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((FIRST as u32).into())
        .raised_stream_receive_window(Some((WHOLE as u32).into()))
        .receive_window((CONNECTION as u32).into())
        .receive_account(Some(Arc::new(pool.clone())))
        .whole_windows(2);
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    (pair.server_conn_mut(server)).set_receive_window((CONNECTION as u32).into());
    let begin = |pair: &mut Pair| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(pair, client, s, 32 << 20), FIRST);
        assert_eq!(read(pair, server, s, FIRST), FIRST);
        (s, write(pair, client, s, 32 << 20))
    };

    let (first, window) = begin(&mut pair);
    assert_eq!(window, WHOLE);
    let (_, window) = begin(&mut pair);
    assert_eq!(window, WHOLE);
    let held = (pool.size - pool.free()) as usize;
    let uncounted = CONNECTION / 4;
    assert!((2 * (WHOLE - FIRST) - uncounted..=2 * WHOLE).contains(&held));
    let (_, window) = begin(&mut pair);
    assert_eq!(window, 2 * FIRST);

    assert_eq!(read(&mut pair, server, first, usize::MAX), WHOLE);
    pair.client_send(client, first).finish().unwrap();
    pair.drive();
    read(&mut pair, server, first, usize::MAX);
    let (_, window) = begin(&mut pair);
    assert_eq!(window, WHOLE);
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

#[test]
fn unread_data_is_counted_only_once_it_takes_a_quarter_of_the_connections_window() {
    let _guard = subscribe();
    const WHOLE: usize = 2 << 20;
    const CONNECTION: usize = 8 << 20;
    let pool = Pool::new(64 << 20);
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((WHOLE as u32).into())
        .receive_window((CONNECTION as u32).into())
        .receive_account(Some(Arc::new(pool.clone())))
        .whole_windows(16);
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    let fill = |pair: &mut Pair| {
        let s = pair.client_streams(client).open(Dir::Uni).unwrap();
        assert_eq!(write(pair, client, s, 2 * WHOLE), WHOLE);
        s
    };
    let held = || (pool.size - pool.free()) as usize;

    let mut unread = vec![fill(&mut pair)];
    assert_eq!(held(), 0);
    unread.extend((0..9).map(|_| fill(&mut pair)));
    assert!(held() >= 10 * (WHOLE - FIRST) - CONNECTION / 4);
    for s in unread {
        assert_eq!(read(&mut pair, server, s, usize::MAX), WHOLE);
    }
    assert_eq!(held(), 0);
}
