use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::SeqCst},
};

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::ReceiveAccount;

#[derive(Debug, Clone)]
struct Pool {
    size: u64,
    used: Arc<AtomicU64>,
}

impl Pool {
    fn new(size: u64) -> Self {
        Self {
            size,
            used: Default::default(),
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
    pair.drive();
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

fn held_as_nginx(pool: &Pool) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((64u32 << 10).into())
        .raised_stream_receive_window(Some((2u32 << 20).into()))
        .receive_window((8u32 << 20).into())
        .receive_account(Some(Arc::new(pool.clone())));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    let mut pair = Pair::new(Default::default(), server);
    let (client, server) = pair.connect();
    (pair.server_conn_mut(server)).set_receive_window((8u32 << 20).into());
    (pair, client, server)
}

fn read_whole(pair: &mut Pair, client: ConnectionHandle, server: ConnectionHandle, s: StreamId) {
    let mut got = 0;
    while got < 1 << 20 {
        write(pair, client, s, 1 << 20);
        got += read(pair, server, s, usize::MAX);
    }
    pair.client_send(client, s).finish().unwrap();
    pair.drive();
    read(pair, server, s, usize::MAX);
}

#[test]
fn a_request_after_a_read_one_gets_its_window_with_its_headers() {
    let _guard = subscribe();
    let pool = Pool::new(64 << 20);
    let (mut pair, client, server) = held_as_nginx(&pool);
    let first = pair.client_streams(client).open(Dir::Bi).unwrap();
    read_whole(&mut pair, client, server, first);
    for _ in 0..4 {
        let next = pair.client_streams(client).open(Dir::Bi).unwrap();
        assert_eq!(write(&mut pair, client, next, 4 << 20), 64 << 10);
        assert_eq!(read(&mut pair, server, next, 200), 200);
        assert!(write(&mut pair, client, next, 4 << 20) >= 960 << 10);
    }
    let unlike = pair.client_streams(client).open(Dir::Uni).unwrap();
    assert_eq!(write(&mut pair, client, unlike, 4 << 20), 64 << 10);
    assert_eq!(read(&mut pair, server, unlike, 200), 200);
    assert_eq!(write(&mut pair, client, unlike, 4 << 20), 0);
}

#[test]
fn requests_that_wait_get_the_window_the_one_before_them_earned_and_keep_it() {
    let _guard = subscribe();
    let pool = Pool::new(64 << 20);
    let (mut pair, client, server) = held_as_nginx(&pool);
    let posts: Vec<_> = (0..4)
        .map(|_| {
            let post = pair.client_streams(client).open(Dir::Bi).unwrap();
            assert_eq!(write(&mut pair, client, post, 4 << 20), 64 << 10);
            assert_eq!(read(&mut pair, server, post, 200), 200);
            post
        })
        .collect();
    let idle = pair.client_streams(client).open(Dir::Bi).unwrap();
    assert_eq!(write(&mut pair, client, idle, 300), 300);
    assert_eq!(read(&mut pair, server, idle, 200), 200);
    read_whole(&mut pair, client, server, posts[0]);
    for &post in &posts[1..] {
        assert!(write(&mut pair, client, post, 4 << 20) >= 960 << 10);
        read_whole(&mut pair, client, server, post);
    }
    let late = pair.client_streams(client).open(Dir::Bi).unwrap();
    assert_eq!(write(&mut pair, client, late, 1 << 20), 64 << 10);
    assert_eq!(read(&mut pair, server, late, 200), 200);
    std::thread::sleep(Duration::from_millis(1100));
    read_whole(&mut pair, client, server, late);
    let next = pair.client_streams(client).open(Dir::Bi).unwrap();
    assert_eq!(write(&mut pair, client, next, 4 << 20), 64 << 10);
    assert_eq!(read(&mut pair, server, next, 200), 200);
    assert!(write(&mut pair, client, next, 4 << 20) >= 960 << 10);
    assert_eq!(write(&mut pair, client, idle, 4 << 20), (64 << 10) - 300);
}
