# quinn-proto 0.11.19 local patch

Upstream: https://github.com/quinn-rs/quinn, crates.io quinn-proto 0.11.19,
MIT/Apache-2.0 licenses retained. Branch `ferrum/quinn-proto-0.11.19` starts
at upstream commit 8192ed3, the one crates.io quinn-proto 0.11.19 was
published from; `quinn-proto` is patched, and `quinn` in one place (§10).
ferrum applies both workspace-wide through its root `[patch.crates-io]`, so every quinn user
(Hysteria, XHTTP/3, MASQUE, DNS over QUIC) links it. Diff against upstream:
`git diff 8192ed3 -- quinn quinn-proto ':!quinn-proto/XRAY-PATCH.md'`.

`quinn` at 8192ed3 is ahead of crates.io quinn 0.11.12 (eaec0db4), so four
upstream fixes come with it that a build from crates.io lacks:

- bcd86796: `Connecting::handshake_data` may be cancelled and called again; it
  panicked.
- 12d7f077: a connection whose transmit failed is closed and its state cleaned
  before the driver returns the error.
- 16ecc700: a receive stream read to its end or reset leaves no stale waker in
  `blocked_readers`.
- f97fb5aa: `Endpoint::wait_idle` wakes when the endpoint driver is dropped.

`git diff eaec0db4 -- quinn` shows them together with §10.

## 1. Idle streams may write past the shared send window

`connection/streams/mod.rs` (`write_source`, `IDLE_STREAM_WRITE`): quinn caps
the unacknowledged data of *all* streams of a connection at one `send_window`
(10 MB). Bulk relays keep that window full, so a small write on another stream
(an echo reply, an HTTP response) waits until bulk data is acknowledged and
then races the bulk writers for the freed space; with 4 bulk downloads on one
Hysteria connection that added ~0.3 ms to the echo p50. quic-go has no shared
budget: each stream buffers its own pending write.

A stream that holds less than 16 KiB of its own data (`pending.buffered()`:
unacknowledged, or acknowledged but held behind a gap; no FIN pending) may
now write up to that 16 KiB even when the send window is exhausted, so the
overshoot is bounded by 16 KiB per open stream; a peer that withholds ACKs
cannot make us buffer up to its MAX_DATA. The first version allowed it only
to a stream with *nothing* unacknowledged. A Hysteria server writes the
TCPResponse (with its 128-1024 byte padding) before the reply, so under loss
the reply waited for that header's ACK: chaos2 `loss --transport hy2 --pair
gf` (3 % loss, 150 ms RTT, two downloads on the connection) measured 212
blocked replies per run, waiting 231 ms p50 / 613 ms p90, and new-request
p50 0.52 s against quic-go's 0.27 s; with the 16 KiB per-stream bound 0.26 s.
A bulk stream whose share of a full window is below 16 KiB is topped up to
16 KiB too, so with N streams writing, up to N x 16 KiB may sit past the
window (quic-go: each stream holds its pending write, with no shared bound). The peer's connection
and stream flow control still apply (`max_data - data_sent`, `Send::write`).
Tests: `xray-quic` `idle_stream_writes_past_a_full_send_window`,
`unacked_data_stops_the_idle_stream_overshoot`.

## 2. STOP_SENDING is answered with RESET_STREAM at once

`connection/mod.rs` (`Frame::StopSending`): quinn-proto only reports the
stop to the application, which resets the stream on its next write or when
it drops the `SendStream`. A relay waiting for its own idle timer kept the
stream, and so the peer's stream credit (MAX_STREAMS), until then: the
Hysteria connection-rate benchmark (1024 streams, client stops them after its
1 s idle timeout) lost ~5% against quic-go, which resets immediately
(RFC 9000 §3.5: an endpoint that receives STOP_SENDING MUST send
RESET_STREAM). Once the reset is acknowledged the stream is freed, but its stop
code is kept (`StreamsState::stopped`) until the application lets go of the
stream: `write` and `finish` report `Stopped`, as upstream, so
`quinn::SendStream::finish` stays harmless on a stream whose peer answered
early. A stream the application had finished leaves nothing behind. Only the
first STOP_SENDING resets: a copy that a probe sent changes nothing. Tests:
`xray-quic` `stop_sending_is_answered_with_reset_stream_at_once`,
`a_repeated_stop_sending_keeps_the_stop_code`,
`a_stop_is_remembered_only_while_the_application_holds_the_stream`.

## 3. MAX_STREAMS for every freed stream

`connection/streams/state.rs` (`queue_max_stream_id`): upstream announces new
stream credit only after 1/8 of the limit was freed (128 of Hysteria's 1024
streams), so a client opening streams at the limit waited ~60 ms on average
for credit; quic-go queues MAX_STREAMS on every stream it deletes. The frames
ride in the next packet with whatever else is pending.

## 4. A controller may set the pacing rate

`congestion.rs` (`Controller::pacing_rate`, default `None`) and
`connection/pacing.rs` (`Pacer::delay`, `Pacer::on_transmit`): upstream
refills the pacer at 1.25 congestion windows per RTT. Hysteria's Brutal keeps
a window of twice its rate times the RTT as headroom (Go `brutal.go`), so it
sent at about 2x the configured rate. When the controller returns a rate, the
pacer is Hysteria's `common/pacer.go`: the budget refills at that rate since
the last packet, at most `maxBurstSize` (4 ms at the rate, at least 10
packets); a packet waits until its bytes have accrued, and at least quic-go's
`MinPacingDelay` (1 ms) after the last. The budget is asked for twice per packet, so
it divides in u128 only when the product does not fit in u64. Measured through Hysteria on a 40 ms
loopback: 1.03x the configured rate at 16, 80 and 200 Mbit/s, like Go (2.0x
before). Tests: `xray-quic` `brutal_sends_at_the_configured_rate`,
`connection::pacing::tests::controller_rate_paces_like_go`.

## 5. Writes buffer at most two congestion windows

`connection/streams/state.rs` (`congestion_limit`, `write_limit`) and
`connection/mod.rs` (`sync_congestion_limit`, called from `poll` and
`send_stream`): upstream lets writes queue up to the whole `send_window`
(10 MB) of unacknowledged data per connection, bounded only by the peer's
credit (quic-go grants up to 15 MB). A relay that reads its target faster than
the path drains kept those bytes, plus their buffers, alive: XHTTP/3 and
Hysteria servers grew 10-29 MiB of live heap on a 20 Mbit/s path with 16
downloads. quic-go's `Write` returns once the packer took the data, so it holds
about one window in flight. Writes now stop at twice the congestion window
(one window in flight, one queued behind it) or `send_window`, whichever is
smaller. The two windows count only unacknowledged bytes
(`SendBuffer::unacked`): the send buffer also keeps what the peer acknowledged
past a lost packet, and counting that too stopped the writer until the
retransmission was acknowledged; the connection then was application-limited
and its congestion window did not grow. NewReno on a 0.2 ms path with 3% loss
sent at 124 Mbit/s, upstream at 165, now at 162. `send_window` still counts
all kept bytes. Tests: `connection::streams::state::tests`
`data_acked_past_a_hole_makes_room_under_the_congestion_limit`,
`connection::send_buffer::tests` `unacked_leaves_out_ranges_acked_past_a_hole`. §48 narrows the queued part.

## 6. Receive windows auto-tune like quic-go's

`config/transport.rs` (`max_stream_receive_window`, `max_receive_window`),
`connection/streams/recv.rs` (`WindowTuning`, `Recv::tune_window`, the calls
in `Chunks::finalize_inner`), `connection/streams/state.rs`
(`tune_stream_window`, `tune_receive_window`) and `connection/mod.rs`
(ceilings copied in `Connection::new`, RTT kept in `recv_stream`): upstream
windows are fixed, so ferrum advertised 4 MiB per stream and 16 MiB per
connection where Go's XHTTP/3 and MASQUE (quic-go defaults) advertise 2 MiB
and 3 MiB and grow them to 6 MiB and 15 MiB while the reader keeps up. A
fixed window either caps throughput on long paths or lets a slow reader's
peer park the whole window in memory. quic-go's `maybeAdjustWindowSize`:
whenever a window update is due and more than half the window was read in
the current epoch, the window doubles (up to the ceiling) if that took less
than 4 RTTs times the fraction read; then a new epoch starts. The RTT counts
as at least the 1 ms timer granularity: with quic-go's rule on a loopback RTT
the window never grew and XHTTP/3 uploads lost 17% (600 vs 760 MB/s). A stream window
that grows raises the connection window to 1.5x it (`EnsureMinimumWindowSize`).
Without a ceiling above the configured window nothing changes. Tests:
`xray-quic` `a_fast_reader_grows_the_receive_window_to_its_ceiling`,
`a_slow_reader_keeps_the_initial_receive_window`.

## 7. A client's first flight takes quic-go's or Chrome's shape

`config/transport.rs` (`ClientShape`, `TransportConfig::client_shape`,
`omit_max_datagram_frame_size`), `transport_parameters.rs`
(`TransportParameters::shaped`, `write_quic_go`, `write_chrome`,
`ChromeDraw`), `endpoint.rs` (`connect`'s Initial destination connection ID)
and `connection/mod.rs` (the client's first Initial packet number): Go's
XHTTP/3, Hysteria and MASQUE clients are apernet/quic-go, so an observer of
the (public-key) Initial packets saw quinn's transport parameters, order and
connection IDs where Go's clients send quic-go's or, with `ChromeParrot`,
Chrome's. `ClientShape::QuicGo` advertises quic-go's values
(`max_udp_payload_size` 1452, `max_ack_delay` 26 ms,
`active_connection_id_limit` 4, `max_datagram_frame_size` 16383 unless
omitted, no `min_ack_delay` or `grease_quic_bit`) in `Marshal`'s order behind
its short GREASE parameter, and an Initial destination connection ID of 8 to
20 bytes (`GenerateConnectionIDForInitial`). `ClientShape::Chrome` is
`marshalChrome`: Chrome's set (`version_information` with a GREASE version,
`google_connection_options` `ORIG`, `max_datagram_frame_size` 65536, an
8-byte-varint GREASE id) shuffled per connection, the first Initial numbered
1 and an 8-byte destination connection ID. Each advertised value is at most
what quinn honours. Servers and `ClientShape::Quinn` (the default) are
unchanged. Test: `xray-server` e2e `quic_initial_go_parity` (Go's and
ferrum's Initials decrypted and compared).

## 8. A server may assume the peer's datagram frame size

`config/transport.rs` (`assume_peer_max_datagram_frame_size`) and
`connection/datagrams.rs` (`Datagrams::max_size`): quinn refuses to send a
datagram to a peer that advertised no `max_datagram_frame_size`. quic-go's
`AssumePeerMaxDatagramFrameSize` takes the configured size instead, and Go's
Hysteria server sets it, because quic-go-shaped clients (`disableChromeParrot`,
patch 7's `omit_max_datagram_frame_size`) omit the parameter. Test:
`xray-proxy-hysteria` `quic_go_shaped_dialer_udp_round_trips_through_rust_listener`.

## 9. (dropped)

quinn's own BBR is upstream's again: Hysteria runs `xray-quic`'s port of the
original Hysteria BBR (§14), and nothing else selects quinn's BBR.

## 10. A received batch is stamped after it is read

`quinn/src/endpoint.rs` (`drive_recv`, `poll_socket`): upstream's 40aeb834
(#3096, 0.11.x), not in quinn 0.11.12. The endpoint driver took one `now` per
poll before its first receive syscall. When the thread lost the CPU between the
two, the ACKs that arrived meanwhile were read with the old stamp, and the
packets they acknowledge had been sent by connection tasks after it or just
before it: RTT samples of 0 or a few microseconds on a 200 us path. BBR's
`min_rtt` keeps the smallest sample for 10 s, so its bandwidth-delay product
vanished, the window floated on the ack-aggregation estimate alone, and a
Hysteria 2 download on a path without a rate limit fell from gigabits to
30-100 Mbit/s for the rest of a 10 s window. ferrum patches `quinn` as well as
`quinn-proto` for this; an older patch here only dropped samples below 0.
Test: `quinn` `tests::an_ack_is_stamped_after_it_is_read`.

## 11. The advertised datagram frame size may differ from the receive buffer

`config/transport.rs` (`max_datagram_frame_size`) and `transport_parameters.rs`
(`TransportParameters::new`, `shaped`): quinn advertised its datagram receive
buffer size (capped at 65535) as `max_datagram_frame_size`, so a server could
only match Go's Hysteria (quic-go `MaxDatagramFrameSize` 1200) by shrinking
the whole datagram queue to one frame. The knob sets the advertised value
alone, for servers and both quinn- and quic-go-shaped clients (`ClientShape::Chrome`
keeps Chrome's 65536); incoming frames are still bounded by
`datagram_receive_buffer_size`, as quic-go accepts any frame up to its own
`MaxDatagramSize` whatever it advertised. Tests: `tests::datagram_advertised_frame_size_is_separate_from_the_receive_buffer`,
`xray-transport-hysteria` `tuning_advertises_and_assumes_gos_datagram_frame_size`,
`xray-server` e2e `quic_ticket_go_parity` (Hysteria resumes with Go's client).

## 12. (dropped)

Delivery-rate samples for quinn's BBR are gone with it (§9, §14).

## 13. A port-only migration keeps the path state

`connection/mod.rs` (`migrate`): quinn kept the RTT estimate, congestion
controller and MTU of a migrating peer only when it was IPv4 with the same
address. A server on the default `0.0.0.0`, which listens dual-stack on `[::]`,
sees IPv4 clients as `::ffff:a.b.c.d`, so every NAT rebinding and every
Hysteria port hop (udphop) restarted the path: RTT back to 333 ms, BBR in
STARTUP (Brutal at a 10 KiB window until an RTT sample), MTU back to 1200 and
discovered again. Native IPv6 peers that changed only their port did the
same. Now any change of the port alone, compared on canonical addresses, keeps
the path state (RFC 9000 §9.4 allows it; Go's Hysteria server swaps only the
remote address); the new path is still validated with PATH_CHALLENGE. Tests:
`tests::port_only_migration_keeps_the_path_state` (fails with the old check);
upstream's `tests::path_changes_unblock_oversized_datagrams` now migrates to
a new address, as a port-only change keeps the MTU.

## 14. A controller sees each packet it sent, acked and lost

`congestion.rs` (`Controller::on_packet_sent`, `on_packets_acked_and_lost`,
`RttSample`), `connection/packet_builder.rs` (`PacketBuilder::finish_and_track`),
`connection/mod.rs` (`on_ack_received`, `detect_lost_packets`) and
`connection/paths.rs` (`PathData::rtt_sample`): quinn tells a controller only
aggregate bytes acked and one loss event per ACK, while Hysteria's congestion
control (Chromium's BBRv1 in `core/internal/congestion/bbr`, and Brutal's
ack rate) is driven by quic-go's per-packet `OnPacketSent` and
`OnCongestionEventEx`. Every data-space packet is reported when sent (number,
size, bytes in flight including it, ack-eliciting), and each ACK reports the
ack-eliciting data-space packets it acknowledged and declared lost as
`(number, bytes)` with the bytes in flight before it and the RTT estimate after
it; losses found by the loss timer are reported alone. Packets of an earlier
path generation are left out. Two reused `Vec`s per connection hold the lists;
upstream controllers ignore the hooks. Tests: `xray-quic` `bbr::tests`,
`brutal::tests`, `tests::bbr_fills_a_bottleneck_with_a_bounded_queue`.

## 15. A credit-limited stream's packets may end at fixed offsets

`config/transport.rs` (`TransportConfig::stream_packet_boundary`, default
`None`), `connection/send_buffer.rs` (`SendBuffer::poll_transmit_bounded`),
`connection/streams/send.rs` (`Send::credit_limited`, set in
`increase_max_data`) and `connection/streams/state.rs` (`write_stream_frames`):
quinn fills each packet with a stream's buffered data across the
application's writes, while quic-go sends what the application wrote, so a Go
relay's packets end at its 32 KiB `io.Copy` boundaries. A quic-go receiver
sends MAX_STREAM_DATA when a read crosses a quarter of its window (2 MiB of
Hysteria's 8 MiB). When that credit limits the transfer, behind the original
server the reads land exactly on the threshold, every credit is exactly 2 MiB
and it leaves as the last packet of a credit-limited burst arrives. Behind
quinn, the read overshoots the threshold by part of a packet, the next
threshold then lies just past the end of a burst, and the credit waits for the
first packet of the next burst: at 500 Mbit/s and 150 ms every third credit
took one burst gap longer (231 vs 186 ms) and an original Hysteria client
downloaded 295 Mbit/s from ferrum against 316 from the original server.

With a boundary, a stream whose data was all sent when the peer last raised
its MAX_STREAM_DATA (the peer's credit, not the congestion window or the
application, limits it) carries no new data past a multiple of the boundary
in one packet (the frame's length is encoded, and the GSO batch ends with that
shorter packet). When that packet opens a batch, its size becomes the batch's
segment size: one smaller than `MIN_PACKET_SPACE` (87 bytes) ends the batch
(upstream 2c575013, in `main` and not in 0.11.x), and the data after the
boundary leaves in full packets. Without it the rest of the batch went out in
up to 9 packets of that size, some with PADDING alone, and a debug build
panicked in `poll_transmit`. Hysteria sets 32 KiB (`xray_quic::GO_COPY_BUFFER`): 317
Mbit/s. Not credit-limited streams keep full packets: with the boundary on
every stream a 500 Mbit/s download cost the server 18 instead of 11.6 G
instructions per GB, as the quic-go client acknowledged 2.4x as many packets.
Tests: `xray-quic` `credit_limited_stream_packets_end_at_the_boundary`;
quinn-proto's own `bounded_transmit_stops_at_each_boundary`,
`stream_packet_boundary_ends_the_packet_data`,
`packet_ending_just_past_a_boundary_ends_the_gso_batch`.

## 16. quic-go's initial RTT and probe timeout

`config/transport.rs` (`initial_rtt` default), `connection/paths.rs`
(`RttEstimator::pto_base`) and `connection/mod.rs` (`pto_time_and_space`,
`MAX_PTO`): quinn starts from RFC 9002's 333 ms and its probe timeout before
an RTT sample is three times that, so an unanswered Initial went again after
1 s (300 ms with ferrum's 100 ms clients). quic-go (`RTTStats.PTO`) starts
from 100 ms and probes after twice it before a sample, then doubles each
time up to 60 s (`maxPTODuration`): Initials at 0, 200, 600, 1400, 3000 ms.
Every Go Xray QUIC endpoint is quic-go, so the default now is its, for
servers too (a server's first flight also goes again after 200 ms). Tests:
`connection::paths::tests::pto_before_a_sample_is_twice_the_initial_rtt`,
`xray-server` e2e `unanswered_initials_are_sent_again_like_go` (Go's and
ferrum's XHTTP/3, Hysteria and MASQUE clients timed against a silent port).

## 17. MTU discovery searches like quic-go's

`connection/mtud.rs` (`SearchState`, `MtuDiscovery::next_probe_time`),
`connection/timer.rs` (`Timer::MtuProbe`) and `connection/mod.rs` (the probe
in `poll_transmit`): quinn probed at once after the handshake, one probe
right after the other, tried a lost size three times and ended on the upper
bound, so its packets grew to 1452 bytes where quic-go's (`mtuFinder`) stop
at 1441 from 1280 (1439 from Chrome's 1250). The search is now quic-go's:
a probe 5 RTTs after the search started or the last probe (a timer wakes the
connection for it, as quic-go's send loop), halfway to the largest of the
three smallest lost sizes kept (to the smallest after a loss), done within
`minimum_change + 1` bytes (quic-go's `maxMTUDiff` 20). Tests:
`connection::mtud::tests::mtu_discovery_probes_like_quic_go`,
`mtu_discovery_waits_five_rtts_between_probes` (upstream's search tests take
quic-go's sizes), `xray-server` e2e `hysteria_datagram_sizes_match_go`.

## 18. One MTU search per path, unless a black hole is found

`connection/mtud.rs` (`EnabledMtuDiscovery::poll_transmit`,
`Phase::Complete`) and `config/transport.rs` (`MtuDiscoveryConfig`): quinn
searched again 600 s after a search ended (`interval`). quic-go's `mtuFinder`
searches once per path, so `interval` is gone and a finished search is final.

Upstream's black hole detection stays, `black_hole_cooldown` included: four
loss bursts that a smaller path MTU would explain drop the MTU to `min_mtu`,
and a minute later the path is searched again, with §17's probes. quic-go
never lowers what it found, so when the path's MTU fell in the middle of a
transfer every full packet was lost for good and the connection stood until
it was closed. Nothing on the wire differs until the detection.

With upstream's open PR 2921 (4d6a01ad, entrophis): a delivery smaller than
the last probe counts against the losses before it too. Without it an ACK that
told of a successful probe and of four ordinary losses was taken for a black
hole; §17's search runs under traffic, so 5% loss was enough. The PR keeps
only the newest delivery, so a stream's short last packet hid the larger ones
delivered just before it; here every delivery counts that no newer one matches
in size (`deliveries`, at most one per size above `min_mtu`). Tests:
`connection::mtud::tests::smaller_delivery_keeps_larger_evidence`,
`connection::mtud::tests::deliveries_are_bounded_and_complete`,
`connection::mtud::tests::mtu_discovery_never_runs_again`,
`tests::connect_never_runs_mtud_again`,
`tests::an_upload_outlives_a_narrower_path`,
`tests::random_loss_is_no_black_hole`, and upstream's own.

## 19. quic-go's handshake idle timeout

`config/transport.rs` (`handshake_idle_timeout`) and `connection/mod.rs`
(`reset_idle_timeout`, `handshake_deadline`): quinn applies
`max_idle_timeout` (at least 3 PTOs) during the handshake too, so a client
dialing a black hole gave up after its idle timeout (30 s or more), and a
server kept answering a client that sent one Initial and left for 30 s.
quic-go uses `HandshakeIdleTimeout` (5 s by default) as the idle timeout
until the handshake completes, without the PTO floor, and fails it twice
that after the connection started however many packets arrive; neither side
sends a CONNECTION_CLOSE. The idle timer now runs to the earlier of the two
while handshaking, and to the negotiated idle timeout once established.
Every Go Xray QUIC endpoint is quic-go and only DNS over QUIC sets its own
(8 s), so quic-go's 5 s is the default, for servers too; `None` keeps
quinn's behaviour. A server with `ServerShape::Nginx` fails the handshake
once the idle timeout after the start, not twice: nginx bounds it by
`client_header_timeout` alone, and the Hysteria listener sets 60 s, its
default. Tests:
`tests::server_handshake_deadline_follows_the_shape`,
`handshake_idle_timeout_ends_an_unanswered_handshake_like_quic_go`,
`a_server_drops_a_handshake_its_client_left_like_quic_go`,
`handshake_ends_twice_its_idle_timeout_after_the_start_like_quic_go`,
`handshake_idle_timeout_gives_way_to_the_idle_timeout_once_connected`,
`xray-server` e2e `servers_drop_a_silent_handshake_like_go_or_nginx`.

## 20. Packets that arrive before their keys wait for them

`connection/mod.rs` (`is_undecryptable_yet`, `replay_undecryptable`,
`handle_decode`, `MAX_UNDECRYPTABLE_PACKETS`) and `packet.rs`
(`PartialDecode::into_owned`): quinn dropped a packet whose keys it did not
have yet (a client's Handshake packet before the server's Initial with the
ServerHello) and every 1-RTT packet that reached a server before the
client's Finished, so a reordered first flight (a Hysteria client's auth
request or first TCP request overtaking its Finished, a certificate
datagram overtaking the ServerHello) waited for the peer's probe timeout and
a retransmission. quic-go (`tryQueueingUndecryptablePacket`) queues up to 32
such packets per connection until the handshake completes and handles them
once their keys are there. Now so does quinn: during the handshake a packet
of a space above the highest one with keys, or any 1-RTT packet (RFC 9001
§5.7: a server must not process them before the handshake completes), is
copied out of its receive batch and queued (at most 32, more are dropped);
after each datagram the queue is handled again while that makes progress.
Tests: `tests::handshake_1rtt_handling` (upstream's, which asserted the
loss), `tests::handshake_packets_before_their_keys_are_queued`.

## 21. Received datagrams own their payload

`connection/datagrams.rs` (`DatagramState::received`): a DATAGRAM frame's
payload is a slice of its packet, which is a slice of one copy of the whole
receive batch (up to 64 KiB with GRO), while the receive budget counts only
the payload plus 32 bytes. A peer whose datagrams nobody reads (a Hysteria
client before auth) could hold about 1.4 KiB per 1-byte datagram of a padded
packet, some 55 MB under the default 1.25 MB budget, and a whole batch per
datagram past that. quic-go copies each datagram into its queue. The queued
payload is now a copy, so the budget bounds what is held.
Test: `tests::received_datagrams_own_their_payload`.

## 22. A client's first flight may take Firefox's shape

`config/transport.rs` (`ClientShape::Firefox`), `transport_parameters.rs`
(`shaped`, `write_firefox`, `FIREFOX_*`), `endpoint.rs` (`connect`'s Initial
destination connection ID, `firefox_initial_cid_len`), `connection/mod.rs`
(the first Initial packet number, `populate_packet`'s SNI slicing,
`poll_transmit`'s zero padding and datagram split, the local ACK delay, the
connection ID queue), `connection/sni_slicing.rs`, `packet.rs`
(`PacketNumber::unacknowledged_like_neqo`), `connection/packet_builder.rs`,
`cid_queue.rs` (`CidQueue::with_limit`) and `connection/streams/`
(`StreamsState::limit_peer_stream_credit`, `initial_recv_max_data`):
ferrum's Hysteria client with the `firefox` fingerprint sends Firefox 156's
first flight (neqo, captured from the browser over HTTP/3), where Go's
clients send Chrome's or quic-go's (patch 7). As neqo does it: its
transport parameters in its fixed order (`max_idle_timeout`, the windows,
the stream limits, `max_ack_delay` 20, `active_connection_id_limit` 8,
`initial_source_connection_id`, `version_information` with a GREASE
version, QUIC v2 and v1, an empty `reset_stream_at` (0x1d), the draft
`min_ack_delay` 0xff02de1a of 1 ms, `max_datagram_frame_size` 65535); an
Initial destination connection ID of `max(8, 5 + (v & v >> 4))` bytes
(`ConnectionId::generate_initial`); a first Initial numbered
`(r0 & 31) + (max(r1 - 224, 0) << 5) + 1` (`randomize_first_pn`), encoded
in the bytes `pn + 1` takes until an ACK; the ClientHello's CRYPTO data cut
in the middle of the server name (`sni_slicing`, `find_sni`,
`limit_chunks`): the first packet carries `len / packets` bytes, the part
from the cut (or the end of the data) first, then the start, and nothing
else, the rest goes in the next datagram; every datagram carrying an Initial
is padded with zeros after its last long-header packet to the path MTU
(`pad_initial`; a short-header packet still gets PADDING frames). Each
advertised value is honoured: the 1 MiB `initial_max_stream_data_bidi_remote`
and `_uni` are the credit of each stream the peer opens until it is read
(then `stream_receive_window` applies, so the peer is not held at 1 MiB),
the ACK delay is 20 ms, and the queue of the peer's connection IDs keeps 8
(quinn's server issues 8 to such a client; quinn's 5 would close the
connection with CONNECTION_ID_LIMIT_ERROR). Servers, the other shapes and
the default (`ClientShape::Quinn`) are unchanged. Tests:
`tests::firefox_first_flight_is_neqos`,
`firefox_slices_a_two_packet_hello_like_neqo`,
`firefox_peer_streams_get_more_than_their_initial_credit`,
`firefox_first_packet_numbers_and_initial_cids_vary_like_neqo`,
`transport_parameters::test::firefox_parameters_are_firefox_156s`,
`connection::sni_slicing::tests`, `cid_queue::tests::a_firefox_queue_keeps_eight_ids`,
`endpoint::firefox_tests`; `xray-quic`
`firefox::tests::firefox_first_flight_is_firefox_160s` (decrypted like an
observer, against a quinn server).

## 23. A server shaped like nginx

`config/transport.rs` (`ServerShape`, `TransportConfig::server_shape`),
`transport_parameters.rs` (`server_shaped`, `write_nginx`): a server with
`ServerShape::Nginx` advertises nginx 1.30's transport parameters (captured
2026-11-02 from nginx 1.30.6 with OpenSSL 3.0.13 QUIC): its order
(initial_max_data, streams_uni, streams_bidi, the three stream data limits,
max_idle_timeout, max_udp_payload_size 65527, active_connection_id_limit
2, max_ack_delay, ack_delay_exponent, the connection IDs, the stateless
reset token), with no GREASE parameter, `grease_quic_bit` or
`min_ack_delay`; `max_datagram_frame_size` comes last when datagrams are on
(nginx has none; Hysteria's UDP needs it). The values not listed stay the
transport config's; the Hysteria listener sets nginx's defaults (patch 33).
quinn's own server shape is unchanged.
Test: `transport_parameters::test::nginx_server_parameters_follow_nginx`.

## 24. An nginx-shaped server sends no 0.5-RTT data and no ECN

`connection/mod.rs` (`nginx_server`, `space_can_send`, the transmit's
`ecn`, `on_packet_authenticated`): a server with `ServerShape::Nginx`
sends nothing in the 1-RTT space before the client's Finished (nginx 1.30
sends no 0.5-RTT data; quinn sent NEW_CONNECTION_ID and HTTP/3 control
streams with the handshake flight), never marks its packets ECT(0) and
ignores the client's ECN marks, so its ACKs carry no ECN counts (nginx
neither reads nor sets ECN: captured 2026-11-03, every nginx datagram
Not-ECT, a quinn server's all ECT(0)). Without ECN feedback the client
stops marking, as with nginx. A long-header packet under 64 bytes gets its
payload length in one byte (`packet.rs` `PartialEncode::shorten_length`,
called from `packet_builder.rs`), as nginx writes it; quinn reserves two:
its ACK-only Initial was 52 bytes to nginx's 51. Other shapes are
unchanged. Tests: `tests::nginx_server_sends_no_half_rtt_data_and_no_ecn`,
`tests::nginx_server_writes_small_lengths_in_one_byte`.
`connection/sni_slicing.rs` is `pub(crate)` so that
`tests::firefox_slices_a_two_packet_hello_like_neqo` checks the cut with
it wherever the hello's (varying) extension order puts the name.

## 25. An nginx-shaped endpoint answers packets of no connection like nginx

`config/mod.rs` (`EndpointConfig::nginx_stateless`), `endpoint.rs`
(`handle`'s version negotiation, `stateless_reset`, `nginx_reset_len`,
`NginxResetFilter`): an endpoint with `nginx_stateless` answers as nginx
1.30 does (`ngx_quic_negotiate_version`, `ngx_quic_send_stateless_reset`,
`ngx_quic_stateless_reset_filter`; the same in nginx 1.30.0 and the
stable-1.30 branch). Its Version Negotiation packet starts with `0xc0` and
lists the supported versions alone, for a datagram of any size (quinn:
`0xc0` with 6 random bits, the GREASE version `0x0a1a2a3a` first, and only
for a datagram of 1200 bytes or more, RFC 9000 §5.2.2). A stateless reset
answers a datagram of more than 41 bytes; it is one byte smaller up to 43
bytes, else `43 + rand16 % (min(len, 1200) - 43)` bytes (quinn: from 22
bytes, one byte smaller up to 42, else 41 bytes to two under the datagram).
A client address and port gets at most one reset a wall-clock second: as
nginx's filter, each second draws a new salt and clears a 64 KiB map, three
salted hashes of the address each set a bit of it, and an address whose
three bits were all set already gets none (quinn has no limit per address,
only the endpoint's `min_reset_interval`, which ferrum sets to zero). The
filter is checked after the 41-byte minimum, as nginx's. Its map is one for
the process, as nginx's is one for a worker, so it stays 64 KiB whatever
the number of endpoints; the hash is SipHash of the `SocketAddr` (nginx:
SHA-1 of the `sockaddr`). The token stays quinn's (HMAC of the reset key),
the first byte `01` and 6 random bits, as nginx's. ferrum also sets
`supported_versions` to v1 on such an endpoint (nginx speaks v1 alone;
`grease_quic_bit` is off on every ferrum server endpoint, see 32). Other
endpoints are unchanged. Tests: `tests::nginx_version_negotiation`,
`tests::nginx_stateless_reset_sizes`, `endpoint::nginx_tests`; `xray-quic`
`tests::an_nginx_shaped_server_answers_probes_like_nginx`,
`tests::an_nginx_shaped_server_resets_an_address_once_a_second`.

## 26. An nginx-shaped server keeps the client's connection ID

`connection/mod.rs` (`Frame::NewConnectionId`): quinn's server switches to
the client's next connection ID as soon as the client's first
NEW_CONNECTION_ID arrives, and retires the Initial one with
RETIRE_CONNECTION_ID (upstream: "to enable clientside stateless resets").
To a client with a non-empty source connection ID (Firefox and ferrum's
`firefox` fingerprint, 3 bytes; Go's and ferrum's quic-go shape under
`disableChromeParrot`, 4 bytes) that showed from the first 1-RTT packet on:
captured 2026-11-03, Firefox's Initial ID was `2e75da`, an nginx-shaped
ferrum sent all 440 of its short-header packets to the client's next ID
`af705a`, the first one with RETIRE_CONNECTION_ID(0), and Firefox answered
with another NEW_CONNECTION_ID; nginx 1.30 sent all 113 to the Initial ID
and retired nothing. A server with `ServerShape::Nginx` now keeps the
client's Initial source connection ID, as nginx does
(`ngx_quic_handle_new_connection_id_frame` only stores a new ID): it
changes it only when the client's `retire_prior_to` retires it
(`CidQueue::insert`, with RETIRE_CONNECTION_ID; nginx
`ngx_quic_retire_client_id`) or on a migration to a new path (nginx
`ngx_quic_set_path`), both unchanged. The cost: the Initial ID has no
stateless reset token, so until such a switch the server recognises no
stateless reset from the client and keeps the connection until its idle
timeout, as nginx (`ngx_quic_handle_stateless_reset` skips sequence 0).
(Go's quic-go clients send no stateless resets: Xray sets no
`StatelessResetKey` on a client's transport.) Chrome-parroting clients, the
default in Go and ferrum, use an empty connection ID and send no
NEW_CONNECTION_ID, so nothing changes for them. Other shapes are
unchanged. Tests: `tests::nginx_server_keeps_the_client_initial_cid` (both
shapes; quinn, quic-go and Firefox clients),
`tests::nginx_server_switches_when_the_client_retires_its_initial_cid`,
`tests::nginx_server_switches_when_the_client_migrates`.

## 27. A Firefox client marks ECN like neqo

`connection/neqo_ecn.rs` (`NeqoEcn`), `connection/paths.rs`
(`PathData::neqo_ecn`), `connection/mod.rs` (`marks_ect0`,
`poll_transmit`'s batch size and `ecn`, `on_ack_received`,
`detect_lost_packets`, `HANDSHAKE_DONE`), `connection/spaces.rs`
(`SentPacket::ect0`), `connection/packet_builder.rs`: a client with
`ClientShape::Firefox` marks its datagrams as neqo's ECN validation does
(`neqo-transport` `ecn.rs`, started at `set_confirmed`): Not-ECT until the
server's HANDSHAKE_DONE (its Initials, Handshake packets and first 1-RTT
packets), ECT(0) on the next 10 datagrams (a GSO batch ends at the tenth),
then Not-ECT until an ACK that raises the largest acknowledged packet is
validated. An ACK without ECN counts, with fewer new ECT(0) and CE marks
than the marked packets it newly acknowledges, or with new ECT(1) marks
stops the marks for good; any other makes the path capable, and every
datagram after is ECT(0), each such ACK validated the same way (new CE
marks are a congestion event). Three marked packets lost before one is
acknowledged also end the test. Captured 2026-11-03 from Firefox 159
(`network.http.http3.ecn_mark` and `ecn_report` on by default): to nginx
and to an nginx-shaped server, 10 ECT(0) datagrams right after
HANDSHAKE_DONE and none before or after; to quinn's server, which reports
the counts, those 10, 14 to 22 Not-ECT, then ECT(0) to the end. quinn marked
every datagram from the first Initial and stops at the first ACK without
counts, so this client's Initials were ECT(0) where Firefox's are Not-ECT
(the other shapes now mark from the first 1-RTT datagram, see 31).
A separate patch: patch 22 shapes the first flight, this the whole
connection, as patch 24 did for the nginx server's ECN. Other shapes and
servers are unchanged. Tests: `tests::firefox_client_marks_ecn_like_neqo`
(every client datagram's codepoint, with `Pair::client_ecn`),
`connection::neqo_ecn::tests`.

## 28. The spin bit follows the shape

`connection/mod.rs` (`Connection::new`: `spin_enabled`, `spin_zero`),
`connection/packet_builder.rs` (the short header's spin bit): quinn runs
the latency spin bit (RFC 9000 §17.4) on 7 of 8 connections and writes a
random bit on the rest; the bit is outside header protection. Only quinn's
own client shape keeps that. Every server, and a client with
`ClientShape::QuicGo` or `ClientShape::Chrome`, always send 0, as nginx 1.30
(`ngx_quic_init_packet` sets only the fixed and key phase bits) and
apernet/quic-go (`AppendShortHeader`) do; a client with
`ClientShape::Firefox` sends a random bit in each packet, as Firefox 159 did
in the 2026-11-03 captures (its client bit changed on 79 of 137 packets).
Before this, the nginx-shaped server echoed a spinning client's bit and
randomized its own on 1 of 8 connections: on the fleet's captures 161 to
240 of about 430 server packets had the bit set against a real Firefox,
where nginx had 0 of 109; a quinn-shaped server (Hysteria without a
profile, where Go's is quic-go) spun the same way. Tests:
`tests::spin_bit_follows_the_shape` (both server shapes).

## 29. A client endpoint answers no packet of an unknown connection

`endpoint.rs` (`stateless_reset`): an endpoint with no server config sends
no stateless reset, for a short-header packet of an unknown connection ID
or for an Initial (quinn's client answered both). That is apernet/quic-go's
transport without a `StatelessResetKey`, which Go Xray's QUIC clients use,
and what Firefox and Chrome do; such an endpoint already dropped packets of
an unsupported version. A forged packet to a ferrum client's port drew a
41 to 98-byte reply within milliseconds where those clients stay silent.
Endpoints with a server config are unchanged. Tests:
`tests::client_endpoint_answers_no_unknown_packet`.

## 30. An nginx-shaped server sends exactly 3x before validation

`connection/mod.rs` (`poll_transmit`, before a new datagram): to an address
it has not validated, a server with `ServerShape::Nginx` cuts its next
datagram to what is left of three times the bytes received, and does not
start an Initial in less than 1200 bytes, nor any packet in less than
`MIN_PACKET_SPACE` plus the tag, as `ngx_quic_path_limit` caps each write.
It also counts the client's first Initial with its AEAD tag, as nginx counts
the whole datagram (quinn counted the opened payload, 16 bytes less).
quinn starts a full datagram while 1 byte of the budget is left
(quinn-rs/quinn#1082). To one 1252-byte Initial (Firefox with x25519 only)
nginx 1.31 sent 1200, 1200, 1200 and 156 bytes, 3756 in all, then the rest
after the client's next datagram; the fleet on c28edb45 sent 1200, 1200,
1200 and about 441, 4041 bytes (RFC 9000 §8.1 allows 3756). To a 1200-byte
Initial both send 3600. Tests:
`tests::nginx_server_sends_exactly_three_times_to_an_unvalidated_address`.

A cut datagram with a PATH_CHALLENGE or PATH_RESPONSE is not padded to 1200
bytes, as in nginx (`ngx_quic_send_path_challenge` asks for no minimum when
`ngx_quic_path_limit` is below 1200). Padding it wrote PADDING past the end of
a STREAM frame that filled the packet and so carried no length: the peer read
the zeros as stream data, and a download went on corrupted after the client's
address changed. `PacketBuilder::pad_to` itself stays within the datagram's
room, for its other callers (an off-path PATH_RESPONSE). Tests:
`tests::a_download_stays_whole_while_the_client_migrates`,
`tests::a_datagram_cut_to_the_limit_is_not_padded_into_stream_data`.

## 31. Long-header packets are Not-ECT

`connection/mod.rs` (`marks_ect0`, `poll_transmit`'s batch, `on_ack_received`),
`connection/packet_builder.rs` (`SentPacket::ect0`): quinn marked every
datagram ECT(0) from the client's first Initial and the server's first
flight on. apernet/quic-go marks no datagram that carries an Initial,
Handshake or 0-RTT packet (`sentPacketHandler.ECNMode(isShortHeaderPacket)`,
called with `IsOnlyShortHeaderPacket()` for coalesced datagrams) and runs
its ECN test on the 1-RTT packets only (`ackhandler/ecn.go`). Now a datagram
whose first packet has a long header (long-header packets come before a
datagram's short one) is Not-ECT for every client and server shape; a GSO
batch of such datagrams ends before a marked 1-RTT one. quinn's own ECN
validation counts only the packets it marked (RFC 9000 13.4.2.1), and an ACK
newly acknowledging none of them neither validates nor fails it (an Initial
ACK from quic-go carries no counts when the Initials were Not-ECT, which had
turned ECN off for the connection). The Firefox shape (27) and the
nginx-shaped server (24) were already Not-ECT there. Tests:
`tests::firefox_client_marks_ecn_like_neqo` (the other client shapes),
`tests::nginx_server_sends_no_half_rtt_data_and_no_ecn` (quinn's server).

## 32. The fixed bit is never greased

`connection/packet_builder.rs`: quinn cleared the fixed bit on about half of
its packets once the peer advertised `grease_quic_bit` (RFC 9287). quic-go
neither advertises nor greases it and drops packets without it, Chrome does
not grease it and Firefox does not advertise it (patch 22), so ferrum's
quic-go, Chrome and Firefox client shapes greased toward any quinn-shaped
peer that offered it, and every quinn-shaped server toward a client that
offered it. No endpoint clears the bit now; `EndpointConfig::grease_quic_bit`
still decides what an endpoint advertises and accepts (ferrum's servers set
it off, `xray-quic` `server_endpoint_config`). Tests:
`tests::spin_bit_follows_the_shape` (no short-header packet without the
fixed bit, with quinn's endpoints offering it).

## 33. Limits held at the advertised ones until the application raises them

`config/transport.rs` (`raised_stream_receive_window`), `connection/mod.rs`
(`Connection::new`, `set_receive_window`), `connection/streams/state.rs`
(`raise_stream_receive_window`). The transport parameters are fixed at the
handshake, before a Hysteria client authenticates, so an nginx-shaped server
must advertise nginx 1.30's defaults (captured 2026-11-04 from nginx 1.30.6,
`listen ... quic` and nothing else: 64 KiB per stream, 131 x 64 KiB per
connection, 128 bidirectional and 3 unidirectional streams, 75 s idle),
which would cap each upload at 64 KiB per round trip. With
`raised_stream_receive_window` set, `stream_receive_window` is each
stream's credit and window and neither window auto-tunes, as nginx's stay;
the first `Connection::set_receive_window` (the listener calls it after
auth, with `set_max_concurrent_bi_streams`) makes the raised value the
stream window, keeps the advertised credit for each new peer stream (patch
22's `limit_peer_stream_credit`: the window applies once the stream is read,
so a new stream's first round trip still carries at most 64 KiB) and turns
auto-tuning on up to the configured ceilings. A stream gets more than its
advertised credit once 1280 bytes were read (`RAISED_CREDIT_AFTER`, or half the
credit if that is less). At a half of the credit the next POST of an upload got
its window only after 32 KiB of it came, and a loss among those cost a round
trip more: the sender ran dry. This tells a stream that carries data from one
that brought only a small request, not a body that is read from one whose turn
has not come: the first read of an XHTTP packet-up POST takes the part of the
body that came in the packet of its headers too (ferrum's client: 1370 bytes at
the median, 1280 or more for 55% of the POSTs), so about half of the POSTs get
their window before anybody asked for the body. What such streams may take
together is bounded in patch 47. Tests:
`tests::held_stream_window_grows_only_once_raised`,
`tests::raised_window_waits_for_more_than_a_request_head`,
`transport_parameters::test::nginx_default_limits_encode_like_the_capture`
(byte for byte the captured parameters up to the connection IDs).

## 34. A freed peer stream's receive state is dropped, not parked

`connection/streams/state.rs` (`insert`, `stream_recv_freed`): upstream
recycles a freed stream's `Recv`, with its assembler's heap capacity, into
`free_recv`, and the credit the freed stream returns pops it at once into
the slot of the next stream ID the peer may open. Those slots exist up
front, one per `max_concurrent_bidi_streams` (1024 on a Hysteria server), so
a connection that had carried a thousand streams kept a thousand `Recv`s
parked in unopened slots for as long as it lived: about 0.4 MB per
connection with small requests, more once its streams had buffered bursts
or slow uploads. quic-go frees its streams. On the RU bridges, where nearly
all traffic is long-lived Hysteria connections, the core grew about 9 MB a
minute after a restart at a steady load and settled near 1.8 GB. A peer's
stream now starts with an empty slot and gets a fresh `Recv` when it opens,
from `initial_recv_max_data`, so §22's credit still applies; only our own
streams reuse freed ones, at most as many as were open at once. Tests:
`connection::streams::state::tests::freed_peer_streams_leave_no_recv_in_unopened_slots`,
`reset_and_stopped_peer_streams_leave_no_recv`,
`own_streams_reuse_at_most_their_peak`.

## 35. The peer's stream entries are made when it opens a stream

`connection/streams/state.rs` (`new`, `ensure_remote_streams`,
`materialize_remote`, called from `validate_receive_id` and
`received_stop_sending`): upstream put a `send` and a `recv` map entry in
place for every stream the peer may open, up front and again for each one the
freed streams give back. A Hysteria server allows 1024 (Go's
`MaxIncomingStreams`), so each connection carried two 2048-bucket maps, about
86 KB, even while idle. The entries of a peer's stream, and of every lower one
it opens implicitly, are now made when a STREAM, RESET_STREAM,
MAX_STREAM_DATA or STOP_SENDING frame first names it, or when the application
first reads, writes, stops or resets it, as quic-go creates its streams. The
limits and the frames and calls on unopened streams behave as before.
Tests: `connection::streams::state::tests::peer_stream_entries_are_made_when_named`,
`remote_stream_capacity`.

## 36. Per-connection buffers give back what a burst grew

`connection/mod.rs` (`poll_transmit`, `release_idle_congestion_list`) and
`connection/streams/state.rs` (`stream_freed`, `shrink_stream_map`): buffers
that live as long as the connection kept the capacity of their largest use.
Hysteria clients keep one connection for hours, so a bridge's connections
ratcheted up to their peaks.

- The transmit buffer: quinn keeps one `Vec` per connection
  (`State::send_buffer`), clears it and passes it to every `poll_transmit`,
  which reserved `max_datagrams * segment_size` bytes *past the bytes already
  written* once a batch outgrew the capacity. `reserve`'s doubling then left
  11 segments after the first GSO batch and 19 (~27 KB) after the MTU search
  raised the segment size, instead of the 10 a batch can hold (14.5 KB at
  1452 bytes). It now reserves exactly one batch.
- §14's acked/lost lists (16 bytes per packet): one that a large ACK or loss
  burst grew shrinks to 64 entries when a packet is sent (an idle server's
  ACKs of the client's keepalives included) after no ack-eliciting packet
  went out for 1 s (`IDLE_RELEASE`, `release_idle_congestion_list` in
  `packet_builder.rs`). Bursts closer together reuse the lists: shrinking
  them after every large ACK cost two allocations each time.
- The `send` and `recv` stream maps keep the buckets of the most streams
  ever open at once (§35 made them start empty): 1000 concurrent streams
  left two 2048-bucket maps, ~86 KB. A map at most a quarter full now shrinks
  to twice its entries when a stream is freed, down to 32.

The `xray-quic` BBR sampler's packet queue (`bbr/sampler.rs`,
`PacketNumberIndexedQueue::release_if_idle`) holds 96 bytes per packet in
flight and kept 96 KiB after a burst of 50 streams and 192 KiB after one
download at 9 MB/s over 80 ms RTT; empty, it shrinks to 32 entries on the
same 1 s idle rule, so request/response bursts do not reallocate it. A
memory audit (12 Hysteria connections kept open through streams, bursts,
downloads, uploads, UDP sessions and idle time; RTT 80 ms, 10 MB/s per
client) measured 256 KB of server heap kept per open connection before and
57 KB after; downloads ran at 8.6-9.0 MB/s either way. Tests:
`tests::transmit_buffer_holds_one_batch`,
`connection::congestion_list_tests::congestion_list_is_given_back_only_when_idle`,
`connection::streams::state::tests::stream_maps_give_back_a_burst`,
`xray-quic` `bbr::sampler::tests::indexed_queue_is_given_back_only_when_idle`.

## 37. `send_streams` counts a peer's stream only from `accept`

`connection/streams/mod.rs` (`accept`), `connection/streams/state.rs`
(`stream_freed`): a peer's bidirectional stream joins `send_streams` when the
application accepts it, but leaves it when its send half is freed. §2 resets
a stream at once on STOP_SENDING, so a peer that opened a stream with
STOP_SENDING (or stopped one not yet accepted) had its send half freed
before `accept`: the counter went below 0, a panic in debug builds and a
wrap to `usize::MAX` in release. Now `accept` counts the stream only if its
send half still exists and `stream_freed` uncounts only streams that are
ours or already accepted. Test: `tests::stop_opens_bidi`.

## 38. Chrome Initials split and shuffle the ClientHello

`connection/chrome_initial.rs`, `connection/chrome_chaos.rs`,
`connection/mod.rs` (`populate_packet`) and `connection/packet_builder.rs`
(`finish`): `ClientShape::Chrome` uses the Initial layout of the pinned Go
fork, in addition to patch 7's headers and transport parameters. Source:
apernet/quic-go a10df75c260c (Xray's go.mod pin), `packet_packer_chaos.go`
(`chromeCryptoSplit`, `appendChaosProtectedPayload`) and `packet_packer.go`
(`noCoalescing`). Go ports Google QUICHE's
[`QuicChaosProtector`](https://github.com/google/quiche/blob/417bcfe3af25a4be858e8c3bd2a9d7cb36e44a53/quiche/quic/core/quic_chaos_protector.cc)
and [`MaybeBuildMultiPacketChaosProtectedInitialPacket`](https://github.com/google/quiche/blob/417bcfe3af25a4be858e8c3bd2a9d7cb36e44a53/quiche/quic/core/quic_packet_creator.cc).
quinn's CRYPTO writer otherwise sends consecutive ranges.

For a multi-packet hello the first Initial carries a 55-86-byte head and
the tail, sized from the minimum packet count to leave room for chaos;
following Initials carry the middle through the normal CRYPTO writer. Like
Go's `noCoalescing`, each client Initial (ACK-only too) occupies its own
padded datagram, including when 0-RTT data is queued. Not ported: Go also
never coalesces Handshake with 1-RTT packets and splits the Handshake ACK
from the Finished (`splitAckFromCrypto`). Immediately before encryption, a packet with CRYPTO
and one positive padding run gets 2-10 random split attempts, 2-10 PING
frames (limited by available padding), random padding runs, and a
Fisher-Yates shuffle. ACK slots and their exact encoding are retained. The
extra headers and PING consume only padding: packet size, CRYPTO bytes and
offsets, and ACK/loss records are preserved. Frame statistics count the
additional wire frames. Retransmitted ranges are randomized again, and a
Retry starts from the complete saved hello. Packets without spare padding
or with other frame types fall back unchanged. Only Chrome clients use
this; servers, Quinn, QuicGo and Firefox keep their existing layouts. The
existing `disableChromeParrot` setting disables it.

Tests: `connection::chrome_chaos::tests` (many seeds, varint boundaries,
ACK/ECN and transactional fallback), `connection::chrome_initial::tests`,
`tests::chrome` (decrypted one/two-packet flights, frame statistics, loss,
Retry, 0-RTT, the lone Initial ACK and other client shapes), and `xray-quic`
`chrome_initial_chaos` (Ferrum's real hybrid ClientHello over a UDP relay,
including a hello of more than two packets and an application round trip).

## 39. Historical Chrome 120 and Firefox 148 client transport parameters

`ClientShape::Chrome120` and `Firefox148` keep their family's Initial framing,
connection IDs, packet numbers, padding, coalescing and ECN behavior. Family
checks use `is_chrome()` / `is_firefox()` so the historical forms do not fall
back to Quinn's defaults.

Chrome 120 writes draft version-information ID `0xff73db` rather than `0x11`,
and `0x4752` with a four-byte value of 1 rather than `0x3128 = ORIG`. The 13
transport parameters remain shuffled. Firefox 148 omits `reset_stream_at`
and QUIC v2 from version_information, retaining the fixed order and draft
min_ack_delay. Other parameters and modern profiles are unchanged.

Sources: stable Chrome 120.0.6099.224 and Firefox 148.0 release (Linux,
BuildID 20260216153405), captured 2026-11-16 with browser updates disabled;
TLS fixtures `chrome-120-quic.json` and `firefox-148-quic.json` in xray-tls.
Tests cover historical TP values/order and both families' decrypted Initial
flights; xray-quic tests cover hello-to-shape mapping and endpoint creation.

## 40. The advertised ACK delay and exponent are kept

`config/transport.rs` (`TransportConfig::local_ack_delay`),
`transport_parameters.rs` (`TransportParameters::new`), `connection/mod.rs`
(`Connection::new`'s `ack_frequency`, `try_populate_acks`): quinn advertised
`max_ack_delay` 25 ms and `ack_delay_exponent` 3 (by omitting them, or, for
the shapes that write them, as the client shape's values) and always encoded
its ACK delay with exponent 3. With `local_ack_delay` set to a delay and an
exponent, the transport parameters carry them, the connection's own ACK
timer uses the delay, and every ACK frame's delay field is encoded with the
exponent, so a peer decoding it with the advertised exponent reads the
real delay. A Hysteria server whose masquerade is an `https` upstream with
HTTP/3 advertises the upstream's (`xray-transport-hysteria`
`upstream_shape`); without it nothing changes. Test:
`tests::local_ack_delay_is_advertised_and_kept`.

## 41. No MTU probes on an unvalidated path

`connection/mod.rs` (the probe in `poll_transmit`): MTU probes skip the
anti-amplification check, so after a peer's address change the server sent
them beyond three times what it had received from the new address, out of the
budget its PATH_CHALLENGE needed. They now wait for the PATH_RESPONSE.
Backport of upstream aea1e538 (Jacob Thrane Lund), which is in `main` and not
in 0.11.x. Test: `tests::migration_mtu_probes_respect_anti_amplification_limit`
(it expects §17's final size).

## 42. A stream keeps up to 16384 spans

`connection/assembler.rs` (`MAX_CHUNKS`): the connection was closed with
`INTERNAL_ERROR` ("too many gaps in stream buffer") once a stream held more
than 1024 spans that compaction cannot merge. A slow start that overshoots a
200 ms path loses every other packet for a round trip, which is several
thousand holes in an 8 MiB stream window, so an honest peer hit it with every
congestion controller. 16384 spans hold a 32 MiB window with every other
packet lost (quic-go allows 20000). A compaction for over-allocation now also
waits until an eighth of the spans are new: its cost grows with their number,
and tiny frames set one off every few packets. So up to 2048 spans may hold a
whole packet each until the next one. Upstream issue: quinn-rs/quinn#2955. Test:
`assembler::test::{every_other_packet_of_a_window_lost_is_not_rejected,
tiny_frames_do_not_compact_a_full_buffer_every_few_packets}`.

## 43. CONNECTION_CLOSE passes a full congestion window

`connection/mod.rs` (`poll_transmit`): a backport of upstream e556fde4
(#2787), which is in main and not in 0.11.x. A connection closed with
stream data pending and its window full never sent CONNECTION_CLOSE, not
even in answer to the peer's packets: a closed connection reads no ACKs,
so the window stayed full. The peer waited for its idle timeout. A closing
connection's packet is now exempt from congestion control and pacing; the
anti-amplification limit still holds. Tests:
`tests::connection_close_while_congestion_blocked` (upstream's) and
`tests::lost_close_is_sent_again_past_a_full_window`.

## 44. Discarded keys end the probe backoff

`connection/mod.rs` (`discard_space`): RFC 9002 (6.2.2, A.11) resets
`pto_count` with the Initial and the Handshake keys, and so does quic-go's
`DropPackets`; quinn did not. A client's Initials back off from a 100 ms RTT
(§16), and an ACK of an Initial does not reset the count, so on a 600 ms path
its Finished started at the third or fourth step: once lost, it went again
after 7 s and then 14 s instead of 1.8 s and 3.6 s. Test:
`tests::a_lost_finished_is_sent_again_after_one_probe_timeout`.

## 45. A repeated server flight brings the client's Finished again

`connection/mod.rs` (`read_crypto`): a server that repeats its Handshake
CRYPTO has not read the client's Finished. The client answered with an ACK
alone and kept the Finished for its own probe timeout (1.8 s on a 600 ms
path); a Go server gives the handshake up after 5 s without a packet it can
read. The repeated flight now queues one loss probe while the client's
Handshake packets are unacknowledged (RFC 9002, 6.2.3), and the Finished
leaves in the datagram of that ACK. Test:
`tests::a_repeated_server_flight_brings_the_finished_again`.

## 46. Padding and in-order ACKs cost one step

`frame.rs` (`Iter::try_next`): every PADDING byte was a frame of its own, about
70 instructions each, so the padding of the Initials was a sixth of a server's
work for a Hysteria session. A run of them is now one `Frame::Padding`.
`connection/send_buffer.rs` (`ack`): an ACK of the oldest bytes with nothing
acked past them releases them without going through the range set.

## 47. Receive windows out of a shared budget

`connection/streams/budget.rs`, `TransportConfig::receive_account` (off by
default; MASQUE leaves it off). The budget itself belongs to the
application, which gives each connection's config its own `ReceiveAccount`, so ferrum's
HTTP/3 connections take from the one its HTTP/2 connections do.

- The transport parameters do not change, and no credit is taken back. The
  configured windows are upper bounds.
- A stream's window grows by the rule ferrum's HTTP/2 streams have, instead of
  quic-go's auto-tuning: one read within a second, or within four round trips
  if those are longer, doubles, past 1 MiB only if
  the reader waited for the network a quarter of that time or more, from the
  read that found nothing to the time the socket gave the packet with the next
  byte. A reader or a CPU that is behind gains only a queue from a larger
  window. The whole configured window, given once half of the first 64 KiB was
  read, took the budget for streams nobody went on reading and left another
  connection a third of its speed.
- A reader that is slow only because of one pause between two reads keeps the
  window it had: it neither halves nor doubles. That holds once it has read a
  whole window in time, or goes on with a window an earlier stream had earned, as
  the POSTs of one upload do; until then a pause counts, as a stream that stops
  for good begins the same way. A target that reads everything at once and then
  stops for a second or two is not slow, and what it left unread is what it goes
  on with; its window was halved at every pause, and an upload to a target that
  reads for a second and stops for one had 98 Mbit/s of 200 at 150 ms, not 134. A
  reader that stops again and again before it has read a window is still slow.
  Tests: `receive_budget::a_reader_that_stopped_once_keeps_its_window`,
  `receive_budget::a_stream_keeps_the_window_it_inherited_when_its_reader_stops_once`.
- Data past a lost packet fills the window while the reader, who has read all
  before the gap, waits for the network. Once it takes more than half of the
  window, the window doubles, to 1 MiB at least, without waiting for the repair.
  Counted by what was read alone, the repair made such a reader a slow one, and
  its window stayed at 64 KiB: an XHTTP upload at 600 ms and 10% loss each way
  had 0.5 Mbit/s, not 7. The limit of a second alone left it 5.
  The streams beside it may inherit that window at once, out of the same `legacy`.
- A stream goes on with the window the last one read to its end had earned, up
  to 1 MiB: the POSTs of one upload do not each start over.
- Windows inherited so are credit nobody has earned yet, so how far past their
  own the next streams' may be is counted (`legacy`): a stream read to its end
  leaves what its window had grown by for two streams, all together no more than
  half the connection's window and 4.5 MiB, and what a stream inherits is taken
  from that. A stream whose window grew to 16 MiB takes the connection's to its
  most, 15 MiB for an XHTTP server, and half of that let 1000 stopped uploads
  hold 275 MB, not 259. Streams nobody reads take
  it once and leave nothing, so beside them an upload that is read gets its
  windows back after a POST or two. While their part stayed taken until they were
  closed, 8 of them left it 47 Mbit/s of 200 at 40 ms, not 146. Left for one
  stream only, it runs short under loss: 166 instead of 171 at 40 ms and 3%.
  Without any bound 1000 uploads whose target reads nothing, after fast ones on
  the same 7 connections, held 720 MiB at 20 ms instead of 190. At three eighths
  of the window an upload at 200 Mbit/s, 40 ms and 3% loss is 7% slower, at a
  quarter 43%.
- A stream's first 64 KiB (less if the connection's window is under 32 MiB: a
  512th of it) are its own, so a few hundred streams nobody reads leave the
  window to the others. Past them its window is renewed only as far as the
  account lends; a window already promised stays until it is used.
- Unread data past that is counted in the account, and what the
  account took gives its connection credit back on receipt. So streams nobody
  reads leave the connection's window to the others.
- Once the budget has no room, that credit waits. It is asked for again
  whenever the connection's streams are read, and by
  `Connection::set_receive_window`, which the application calls when the budget
  has room again: a connection out of credit receives nothing that would.
  With an account that call only raises the window.
- Connection credit is announced also when no less is due than the peer has
  left, not only at an eighth of the window: streams nobody reads may leave the
  one that is read less than that, and it would wait for ever.
- A stream is charged its growth or its unread bytes, whichever is more. All of
  it goes back when the stream is read, stopped, reset or dropped.
- What came past a lost piece of a stream stays counted until the piece comes. A
  peer that never sends it again held its part of the budget for as long as the
  connection lived, so the application may ask which streams wait
  (`Connection::held_past_gaps`): those that have missed a piece for that long, with
  the memory or the credit each holds, whichever is more. The time runs from when the
  first data not read yet came, and starts anew only once all
  that had come by then is read: a peer that sends the missing bytes one by one gains
  nothing. A stream with data nobody reads is not among them. quinn's
  `Connection::give_up` ends one from outside: STOP_SENDING, RESET_STREAM and
  both halves find themselves closed. No window depends on this. Test:
  `a_stream_is_told_past_a_gap_only_while_its_next_byte_is_missing`.
- `ReceiveAccount::holds` tells the memory of all unread data as it changes: the
  buffers, their unused ends, what a small piece keeps of a larger buffer, and the
  records of the pieces (`Assembler::memory`), promised windows and the first 64 KiB of
  a stream included. Never less than the allocator was asked for, whatever the size
  and the overlap of the pieces, and up to twice that for pieces of a few bytes. What
  the allocator adds by rounding up is not in it. A piece of 2 bytes weighs about 170. A connection sums it up and tells it in steps of 16 KiB, up
  to 32 KiB too much and never too little: told for every packet it cost an upload
  1.7% of its CPU.
  Test: `memory_is_what_the_buffers_take`.
- What the transport parameters promise cannot be refused by credit: a client may fill
  `initial_max_data` on every connection whatever the budget has left. So a STREAM
  frame its reader does not wait for is dropped once what the stream holds has stood
  for `ReceiveAccount::patience` (zero: from any stream), and its packet is not
  acknowledged: the peer sends it again, no stream breaks and no
  byte is lost. The account is asked when a stream tells more, and at every frame only
  after it has named a patience. The next byte of a stream that is being read, what was read before and
  the rest of the packet are taken as ever. The peer takes it for loss and slows down,
  so who only repairs a loss must not meet it: with a patience of zero for all who held
  2 MiB an upload at 600 ms and 3% loss fell from 4.9 to 0.3 Mbit/s and broke; its
  longest wait for a lost piece is 2 to 4 s.
  Nor may who holds next to nothing meet a patience of zero: of each flight only the
  first packet was taken, the timer of the peer grew, and in 12% of the runs the upload
  stood still for good.
  Tests: `a_full_account_leaves_what_nobody_waits_for_to_the_peer_and_loses_nothing`,
  `an_account_with_patience_refuses_only_streams_that_stand`.
- A compaction gives every span a buffer of its own. One buffer for all the spans of a
  compaction lived as long as the last of them, 13 times what was counted; one of 4 KiB
  for the small ones was not counted either, 89 KB where 18 were. A piece whose start
  others covered is copied once it keeps more than it has. Tests:
  `a_span_that_compactions_keep_does_not_keep_the_buffers_of_others`,
  `small_spans_left_by_a_compaction_do_not_keep_a_buffer_uncounted`,
  `a_piece_cut_by_those_before_it_does_not_keep_its_buffer_uncounted`.
- A stream stopped or reset gives back the records of its pieces too, and one read to
  the end all but 64 of them. `clear()` kept their room, 1.75 MB after 16,000 pieces, and
  it was counted as nothing until the peer ended the stream. Test:
  `what_is_dropped_takes_no_memory`.
- CRYPTO data is copied out of its packets and may have 256 gaps. No account counts it,
  the window of 16 KiB is open for as long as the connection is, and a piece of one byte
  kept its packet: 2.4 MB for a connection. More gaps than that end the connection with
  CRYPTO_BUFFER_EXCEEDED. Test: `what_no_account_counts_takes_little_whatever_its_gaps`.
- An ordered read after an unordered one fails and leaves the stream. It took the
  stream away before, and what it held was never given back.

Tests: `tests::receive_budget`.

## 48. Half a window queued, found without a walk

`connection/mod.rs` (`sync_congestion_limit`), `connection/send_buffer.rs`
(`get`), `connection/streams/state.rs` (`poll`): since §5 counts unacknowledged
bytes only, a path with loss kept more: the data acknowledged past each hole on
top of two windows. BBR's window is already twice the path, so the
second window was two round trips of queue, and every packet of new data walked
all segments before it, more and smaller ones than before. Writes now stop at
two windows or at what is in flight plus half a window (at least 128 KiB),
whichever is smaller. A blocked writer wakes when a sixteenth of that queue is
free, not on every ACK (at a half, the last bytes of an XHTTP POST were taken too
late for the next one to get its window before the queue was empty); the last
128 KiB never wait, so a small window on a short path does not run dry. `get`
finds the segment by its end offset with a binary search. Test:
`tests::a_blocked_writer_wakes_when_a_sixteenth_of_its_queue_is_sent`.

## 49. A late packet is taken back from the lost ones

`connection/mod.rs` (`take_back_late`), `connection/spaces.rs`: a packet deemed
lost was forgotten, so one that was only overtaken stayed in
`PathStats::lost_bytes` for good, and on a path that reorders the count grew
without a loss. MASQUE's inner TCP leaves its window as it is for that many
bytes. Packets deemed lost are now remembered until two probe timeouts after
they were sent (as upstream's `detect_spurious_loss`), and an ACK of one takes
it out of `lost_packets` and `lost_bytes`. Congestion control is as before.
Test: `tests::a_late_packet_is_not_counted_as_lost`.

## 50. A connection can bound the pause between probes

`connection/mod.rs` (`set_max_pto`, `pto_time_and_space`) and quinn's
`Connection::set_max_pto`: after an outage of 12 s a connection could stay
silent for 14 s more, or until its peer's idle timeout ended it. The probe
timeout doubles up to 60 s (§16). Besides, an ACK that the outage held back is a
round-trip sample as long as the outage (RFC 9002 takes it), and four deviations
of it make the next probe timeout longer than the outage was. `set_max_pto`
bounds both. A connection starts with 60 s and is given less only once its peer
has authenticated: until then the pauses show an observer who the server is.

The bound is never below three times the path's least round trip. Below one
round trip every probe is sent before the last one's ACK, for ever. The
smoothed round trip cannot serve here, an outage inflates it. Tests:
`tests::the_pause_between_unanswered_probes_grows_to_max_pto`,
`tests::an_ack_held_back_by_an_outage_does_not_put_the_next_probe_off`,
`tests::a_round_trip_longer_than_max_pto_is_not_probed_for_ever`.

## 51. An abandoned handshake ends like nginx's

`connection/mod.rs` (`handle_timeout`, `reset_idle_timeout`,
`on_loss_detection_timeout`, `repeat_handshake_flight`, `poll_transmit`) and
`connection/spaces.rs` (`maybe_queue_probe`), for a server with
`ServerShape::Nginx` and only until the handshake completes. A client that left
could tell such a server from nginx 1.30:

- it kept the handshake for 60 s whatever idle timeout the client advertised;
  nginx forgets it silently after the shorter of the two idle timeouts, and
  after 60 s (`client_header_timeout`) sends CONNECTION_CLOSE with code 0, one
  datagram per encryption level. So does the server now, without an ACK in it;
- it answered silence with its flight again, datagrams of 960-1200 bytes that
  used up what an unvalidated address may be sent, and then said nothing. nginx
  sends two PINGs per level (`ngx_quic_pto_handler`), 57 bytes each, and so does
  the server now. The first come after 1 s with an `initial_rtt` of 500 ms.

PINGs alone would cost a client whose flight was lost a round trip. nginx makes
up for it by sending the flight again once the client repeats its ClientHello
(`ngx_quic_handle_crypto_frame`, "speeding up handshake completion"), what was
sent before leaving the congestion window. The server does the same, and, unlike
nginx, also when the client's probe is a PING: a client whose ClientHello was
acknowledged has nothing else to send. The flight that left the window takes its
probe timer along: fired before the flight was sent again, the timer counted a
probe with nothing in flight and failed a `debug_assert` in `pto_time_and_space`.

Handshakes of 1500 connections, 50 ms round trip, both ways losing, before and
after: 5% p95 381 and 300 ms; 15% p95 700 and 668 ms, none failed; 30% mean 661
and 640 ms, p95 1975 and 1756 ms, 0 and 7 failed (250 ms round trip: 28 and 17).
Tests: `tests::an_abandoned_handshake_ends_like_nginx_s`,
`tests::a_client_that_misses_the_server_flight_gets_it_again_on_its_first_probe`.

## 52. Late packets are waited for as long as they lately took

`connection/paths.rs` (`Reordering`, `Late`, `PathData::came_late`),
`connection/mod.rs` (`on_ack_received`, `take_back_late`, `detect_lost_packets`):
RFC 9002 deems a packet lost once three later ones are acknowledged. On a path
that reorders (1% of the packets overtake the others by half a round trip)
every loss declared was a late packet, and the congestion window stayed at
18-30 KB where 2 MB fitted.

A packet acknowledged after one sent three or more later is proof that the path
reorders, whether it was deemed lost before (§49) or not, and so is an ACK that
comes after a newer one. A loss proves nothing. What such a packet shows is
remembered: how much later the packet was sent that overtook it, and how long
its answer took. A packet is then lost once three later ones are acknowledged
of which the last was sent 9/8 of that later, or after 9/8 of that round trip,
at most three round trips: at 10 ms, after packets 60 ms late, a loss is repaired
in 38 ms and not in 79. 10 to 20 s without proof and all is as before; a path
to another host starts anew. Until the first proof nothing differs from RFC 9002.

The wait grows with what was seen and is not switched on as a whole: a few
packets in 100 000 change places with their neighbours on any path (a sender
moved to another CPU is enough), and time alone after one of them cost XHTTP 3%
at 0.5-2% loss. Answers that came in order do not count either: under loss they
lengthen the wait (-15% at 1% loss and 100 ms). Tests:
`tests::a_path_that_reorders_has_only_late_packets_declared_lost`,
`tests::a_loss_is_declared_early_on_a_path_that_reorders_a_little`,
`tests::a_loss_waits_three_round_trips_at_most_after_a_very_late_packet`,
`tests::losses_do_not_pass_for_reordering`.

## 53. Packets and ACKs that overtook others measure nothing

`connection/mod.rs` (`on_ack_received`), `connection/spaces.rs`
(`came_before_most`, `Dedup::overtook`, `PacketSpace::overtook`),
`connection/paths.rs` (`PathData::told_early`, `tell_in_order`, `came_late`,
`rtt_sample`, `Reordering::confirmed`), `congestion.rs` (`RttSample::in_order`, `reorders`):
the round trip is measured on the largest packet of an ACK, and where packets
overtake each other that is the one that did. The smoothed round trip fell by up
to half, late packets passed for lost ones, and the least one was as short as
0.1 ms.

A packet overtook others if of those sent just before it, of the last 32 at
most, most are still on their way. For our packets these are the unanswered
ones, for an ACK the packet numbers of the peer that have not come. The order
decides, not how short the round trip is, so a path that has become shorter is
followed at once. A packet with none before it on their way shows no order: the
longer one of two measurements in a row is taken.

While §52 has proof of reordering only the oldest packet that an ACK newly
acknowledges is measured, if neither it nor the ACK overtook others. Without
proof the largest one is, as before, but the least round trip in order is kept
beside it (`Reordering::least_in_order`, `RttSample::in_order` for a controller)
and takes its place when the proof comes. The delay
an ACK reports is the largest packet's and is taken off no other. Nothing is added
to a round trip and none is measured anew: behind a full queue a new least one took that queue for
the path.

An ACK that overtook others tells of packets sooner than they came in order. A
controller that measures the rate took 20 ms of packets acknowledged at once for
a faster line and for ACKs that come in bunches: BBR believed in 255 Mbit/s on a
line of 200, its window grew by 0.5 MB, and the line lost 8.7% where 1% is lost
without reordering. Such packets leave the bytes in flight at once, but the
controller hears of them when the ACKs in order tell of them too (`told_early`).
An ACK in order sent after the last early one tells of all of them, whatever it
still lists. Such an ACK measures nothing on them: the peer had told of them before,
and the pause since then passed for a round trip (1 s instead of 60 ms after a
lost ACK, and a client left a dead path after 3.7 s instead of 0.8 s). Only an
ACK sent before the early one, and overtaken by it, still measures them. There may be no ACK in order at all: a peer that skips a packet
number per packet makes every ACK look early, and the server kept a record of
every packet it ever sent. So once 2048 packets wait (`MAX_TOLD_EARLY`), the next ACK counts as one in order
and the controller hears of them. Such a peer costs a Hysteria server up to 1.5 MB
per connection, most of it BBR's record of the packets it has not heard of (100
connections that skip numbers: 212-247 MB, honest ones: 86-104). Packets that come 50 ms early at
200 Mbit/s ask for about 900. With 1% and 5% reordered at 400 Mbit/s, 1% at
1 Gbit/s, all at 100 ms, 2048 is as fast as 8192, and 1024 is 15-20% slower at 400.

Whether such a packet overtook others itself is judged when its ACK comes: later
those before it may have been deemed lost. Leaving them out instead starved the
controller: at 5% and 100 ms nearly all news comes early, and Hysteria had
41 Mbit/s instead of 155.

Tests: `tests::a_packet_that_overtakes_others_measures_no_round_trip`,
`tests::packets_that_change_places_leave_the_least_round_trip`,
`tests::acks_that_overtook_others_measure_no_round_trip`,
`tests::what_an_early_ack_told_of_is_not_measured_by_a_later_one`,
`tests::a_path_that_jitters_is_measured_as_often_as_acks_come_in_order`,
`tests::an_ack_delay_is_not_taken_off_a_packet_older_than_the_largest`,
`tests::a_controller_hears_of_packets_whatever_numbers_the_peer_skips`,
`tests::a_controller_hears_of_packets_as_the_acks_in_order_tell_of_them`,
`tests::a_pause_after_an_ack_that_overtook_others_is_no_round_trip`.

## 54. A packet is taken however many overtook it

`connection/spaces.rs` (`Dedup`): the receiver kept the last 129 packet numbers
and dropped what was older as a possible repeat. At 200 Mbit/s that is 8 ms, and
a packet overtaken by more was lost for good. `Dedup` now keeps the ranges of
numbers that have not come: nothing beside the largest number while packets
come in order, one range for any number of packets overtaken at once. At most
64 are kept (1 KiB), the latest ones; the numbers of a forgotten range count as
received, so no packet is ever taken twice. Tests:
`connection::spaces::test::a_packet_is_taken_once_however_many_overtook_it`,
`connection::spaces::test::what_is_forgotten_of_many_losses_is_not_taken`.

## 55. A Chrome-shaped client writes packet numbers as Chrome does

`connection/paths.rs` (`PathData::packet_number`, `window_in_packets`),
`connection/spaces.rs` (`PacketSpace::awaited`), `packet.rs`
(`PacketNumber::like_chrome`), `connection/packet_builder.rs`,
`connection/mod.rs` (`predict_1rtt_overhead`). The bytes that 0-RTT and 1-RTT
packet numbers take:

| | by |
|---|---|
| nginx | sent since the largest one acknowledged: 1 up to 127, 2 up to 32767, 3, 4 |
| a server here, and a client that is not Chrome | the same, since the one before the oldest unanswered if that is older |
| Chrome (QUICHE `UpdatePacketNumberLength`), and a client here in Chrome's shape | four times the packets unanswered or the window in packets, whichever is more: 1 below 256, 2 below 65536, then 4 |

While packets are acknowledged in order the oldest unanswered one follows the
largest acknowledged one, and a server here writes what nginx writes. Behind a
hole, until it is filled or declared lost, a number may be a byte longer. By
nginx's own rule an ACK of a packet that overtook others makes the next numbers
one byte long, the 128 and more on their way before them notwithstanding, and
when a later one overtakes these they cannot be read: with 1% reordered at
200 Mbit/s and 100 ms XHTTP/3 had 108-128 Mbit/s and not 188.

What a number counts from and the window change with an ACK or a loss only, so
they are found then (`Connection::update_packet_numbers`) and not for each packet:
a length is asked for more than twice per packet sent, and looking for the
oldest unanswered packet each time was 0.9% of a Hysteria download.

Nothing is remembered: a length that kept the depth of the reordering seen told
of it for 10 to 20 s, as a byte more in a packet that is not full (header
protection hides the length itself). A packet that more than about 127 others
overtake when fewer were on their way still may not be read and is sent again,
as nginx's is.
Tests: `tests::a_packet_number_is_as_long_as_nginx_s_after_reordering`,
`tests::a_packet_number_after_an_early_ack_is_long_enough_for_a_late_packet`.

## 56. A controller hears which packet is the oldest unanswered

`congestion.rs` (`Controller::on_packets_acked_and_lost`), `connection/mod.rs`,
`connection/paths.rs` (`PathData::oldest_untold`): a controller that
keeps a record per packet (§14) had to guess when to drop it. ferrum's BBR took
all but two packets below the largest acknowledged one for done, as Go's does,
and a packet that came late counted for nothing in the bandwidth. Test:
`tests::a_controller_hears_which_packet_is_the_oldest_unanswered`.

## 57. The loss timer is set again after a failed path validation

`connection/mod.rs` (`on_path_validation_failed`): back on the old path the
timer still belonged to the new one, so what had been lost before the move
waited for something else to set it. Backport of upstream 31f7f12f, which is
in `main` and not in 0.11.x. A debug build failed an assertion there, 255 times
in 3000 random series of moves. Test:
`tests::a_failed_migration_does_not_stall_what_was_lost_before`.

## 58. A migrated path starts without the old one's probe timeout

`connection/mod.rs` (`migrate`): the old path's loss detection timer fired
with nothing in flight on the new one, which failed a debug assertion; a
release build woke once for nothing. A server whose anti-amplification budget
has no room for a packet to the new address gets there every time. The timer is
set again for the new path. Test:
`tests::a_migrated_path_has_no_probe_timeout_of_the_old_one`.

## 59. A client is heard from its new address at once

`connection/mod.rs` (`local_address_changed`): the PING of an address change
waited for the congestion window, still full of what the old address lost, so
for a backed-off probe timeout. It goes as a probe, and the back-off starts
over: one probe however often it is called before the next packet. The probe
goes past the window, as every probe may (RFC 9002 section 7.5). Test:
`tests::a_client_speaks_from_its_new_address_at_once`.

## 60. A peer heard again after an outage is answered at once

`connection/mod.rs` (`process_payload`): with the window full of what an outage
lost, data that waits holds back even the ACK of what comes in, and the probe
timeout has backed off by seconds, so a server that heard its client again
stayed silent until that timeout. The first 1-RTT packet after two or more
unanswered probe timeouts, if it acknowledges nothing new itself, now lets one
probe go, which takes the ACK with it. The back-off stays, and there is no
second such probe before something is acknowledged: a peer that is heard but
does not hear gets one probe more. Not before the handshake is done: early
data asks for no 1-RTT probe (RFC 9002 section 6.2.1). Tests:
`tests::a_peer_heard_again_is_answered_at_once`,
`tests::a_peer_heard_by_its_ack_gets_no_probe`,
`tests::a_peer_that_does_not_hear_is_not_flooded_with_probes`,
`tests::early_data_brings_no_probe_before_the_handshake_is_done`.

## 61. A client leaves a path that died without a word

`connection/path_watch.rs` (`watch_path`, `take_path_degraded`,
`probe_new_path`, `poll_new_path_transmit`, `handle_event_over_new_path`,
`take_moved`),
`cid_queue.rs` and quinn's `Connection::path_degraded` and
`Endpoint::probe_new_path`. When a NAT forgets
a flow, a client learned it at the idle timeout. Off unless `watch_path` is
called.

- Four probe timeouts without anything newly acknowledged, the first after
  sending an ack-eliciting packet, and the path counts as degraded (QUICHE's
  `kNumProbeTimeoutsForPathDegradingDelay`). An idle connection has nothing
  unanswered and no timer.
- The client then asks from another socket with a PATH_CHALLENGE alone in a
  packet under a fresh connection ID, padded to 1200 bytes, or a Chrome-shaped
  client's to the size its connections open with, whatever MTU it has found
  since, as Chrome's port migration and quic-go's `Path.Probe` do, and with a
  probe over the current path at the same time. It asks again after one probe
  timeout, twice that, and so on. After three questions without an answer, as many as
  Chrome asks from one port, `take_path_degraded` is true again and the next ones go
  from another socket under another fresh ID: a flow can be dropped while it is asked
  too. Without another ID they keep the last one's.
- Any packet of the connection on the new socket is an answer. After the first one
  the old path has what is left of a probe timeout past a round trip to answer
  the probe that went out together with the challenge. If it stays silent, the
  client moves; if anything is acknowledged over it, before or after the answer,
  the probe is over and the client stays. A move costs a server its estimates of
  the path, and with a jitter of 30 ms and 1% loss a client that moved at the first
  answer moved without need. The server's own challenges on the new socket are
  answered there.
- What was sent before a move, or answered over another path than the current one,
  measures no round trip, on a server neither: a packet that lay unanswered in the
  silence made 15 s the round trip of the new path, its probe timeout went from 87 ms
  to 14.8 s, and the next dead path was not noticed. The new path starts with the
  round trip of its PATH_CHALLENGE and the old one's spread: half a round trip, as
  after any first sample, would double the time to notice that this one died too. An ACK whose largest packet is not tracked (a
  challenge is not) measures nothing: quinn took the time of the packet before it.
- Go's Hysteria and MASQUE servers (`DisablePathManager`) send everything to
  wherever the last packet came from. A probe that came after the old path's
  packets took such a server to the new port, and a client that had gone back to
  the old one and only downloaded sat in silence, up to the idle timeout. So both
  sides of a probe are heard: the new socket until another one takes its place,
  also when the client stays, and after a move the one it left. The client's ACK
  then brings the server to where the client is. Every socket heard is read to its
  end: upstream leaves an old one half read when a cycle's work is spent, and then
  nothing wakes the driver for the rest.
- Every new port gets a connection ID that no other port carried. The ID of the
  probes is kept apart from the active one and from the unused ones; the move
  takes it on, and a client that stops asking retires it, so that the server
  gives another. A Chrome-shaped client may hold two at a time.
- Without a spare ID it asks and moves under the one it has, as after
  `local_address_changed`: on the wire a NAT that gave the flow another port.
  quic-go gives none for the ID with sequence number 0, so with a Go server a
  Chrome-shaped client has no spare left after its first move, and used to stay on
  the next path that died.
- It moves four times in a row at most, as Chrome does in a session's whole life
  (`kMaxReadersPerQuicSession`), and gets one move back every 15 s, so four a
  minute. The limit is on moves, not on the sockets it asks from: a path that comes
  back before the client has moved costs nothing of it. Who drops every flow for good
  would otherwise get a new port from it each time;
  a NAT that forgets the flow every 15 s or more rarely is left every time.
- It neither watches nor asks before `set_max_pto` (§50) told that the server has
  authenticated: a stranger's server gets no other packets than a browser's.
- It does not ask with `disable_active_migration`.
- A client that only downloads sends nothing that is acknowledged. Every fifth
  packet with an ACK alone takes a PING if nothing else is in flight. quic-go
  (`MaxNonAckElicitingAcks`) and QUICHE do so every 20th, too seldom here: with
  30 ms and 5 or 10 Mbit/s XHTTP/3 then noticed only at its keep-alive, after
  10 s, in most runs. Below about 2 Mbit/s such a client can still have nothing
  unanswered when the path dies, and then waits for its keep-alive, or for the
  idle timeout if it has none.
- A server answers a PATH_CHALLENGE from another address past a full congestion
  window. The answer is expanded to 1200 bytes only if the challenge came in at
  least a third of that (RFC 9000 section 8.2.2), as nginx does: 35 bytes from a
  forged address took 1200 to it.

Tests: `tests::a_dead_path_is_left_for_one_that_answers`,
`tests::an_answer_moves_a_client_only_while_the_old_path_is_silent`,
`tests::a_server_that_followed_a_probe_is_heard_and_brought_back`,
`tests::a_client_and_its_server_agree_on_the_path_after_an_outage`,
`tests::a_path_that_dies_while_it_is_asked_is_given_up_for_another_one`,
`tests::the_silence_of_a_dead_path_is_no_round_trip_of_the_next_one`,
`tests::an_ack_that_a_challenge_brought_measures_no_round_trip`,
`tests::every_new_port_gets_a_connection_id_of_its_own`,
`tests::a_server_that_forbids_migration_is_not_asked_elsewhere`,
`tests::a_server_that_did_not_authenticate_is_not_asked_elsewhere`,
`tests::an_idle_connection_does_not_watch_its_path`,
`tests::a_client_that_only_downloads_notices_a_dead_path`,
`tests::who_kills_every_path_gets_four_moves_in_a_row_and_four_a_minute`,
`tests::a_nat_that_forgets_again_and_again_is_left_each_time_without_a_spare_connection_id`,
`tests::a_server_that_followed_a_probe_is_answered_where_it_asks`,
`tests::a_server_heard_at_the_new_address_alone_says_nothing_for_the_old_path`,
`tests::a_full_window_holds_no_answer_to_a_challenge_back`,
`tests::an_answer_to_a_challenge_is_no_amplification`, and quinn's
`tests::a_client_is_heard_at_the_address_it_left`.

## 62. A client that moved takes no padding for stream data

`connection/mod.rs` (`process_payload`): a ferrum server up to 0.30.0 pads a
datagram cut to the anti-amplification limit past the end of a STREAM frame
without a length (§30), so after a client's move the zeros came out as data. A
client does not take, nor acknowledge, a packet with a PATH_CHALLENGE that ends in a
STREAM frame whose last byte is 0: the server sends its data again. That is at
most what the server may send before the new path is validated. Test:
`tests::a_download_of_zeros_goes_on_after_a_move`.

## 63. A stream without a buffer of its own does not split one

`connection/assembler.rs`. Every read first moves what `insert_copy` gathered
(patch 47) into the queue. With nothing gathered, `BytesMut::split` still
allocated a reference count for the empty buffer and freed it again. Streams of
a connection without a `receive_account` (Hysteria) never gather anything and
paid one allocation for every read of data and the empty read after it. Now none.

Test: `connection::assembler::test::a_read_without_a_tail_allocates_nothing`.

## 64. A connection tells when it wants more stream data

`connection/mod.rs` (`wants_stream_data`), `connection/streams/state.rs`
(`wants_data`, `connection_blocked`), `quinn/src/connection.rs`
(`stream_data_wanted`). An XHTTP upload is a row of POSTs, each a stream that a
server like nginx lets carry 64 KiB until a round trip later. Which stream waits
for credit only quinn knows, so the sender could not tell when the next POST
would fill time nothing else fills. A connection wants stream data when no
stream has any to send, the peer's connection credit is not spent and less than
half the congestion window is in flight. BBR's window is two of the path's
round trips, so with half of it in flight the path is still busy.
The driver asks after each pass, under the lock it holds already, and wakes the
waiting writers only then.

Writers that wait for room under §5's limit are now woken in the order they
began to wait. Upstream wakes the last one first: with several streams writing,
the oldest got its last bytes in when the others had none left.

Tests: `tests::a_connection_wants_stream_data_when_a_stream_waits_for_credit`,
`tests::a_connection_out_of_the_peers_credit_wants_no_stream_data`,
`tests::writers_blocked_by_the_connection_wake_in_turn`.

## 65. A datagram flow that sends little goes ahead

`connection/datagrams.rs` (`Datagrams::send_message`, `DatagramFlow`,
`DatagramQueue`), quinn's `Connection::send_datagram_message`. All datagrams of
a connection waited in one queue, and a full one dropped its oldest, whoever
sent it: a bulk flow took a call's packets with it and made the rest wait
behind its own.

- A flow whose last 8 KiB took 500 ms or more, or that has not sent that much
  yet, goes ahead of the others, which wait in one queue as before. A packet's
  worth from ahead, then a datagram of the others, so that neither starves:
  strict turns gave half of a window of four packets to the bulk.
- A flow that starts to send much takes what it has ahead along to the others,
  or its new datagrams would overtake them, which QUIC inside takes for loss.
- A full queue drops the oldest message of the flow that sends, if that has held
  over three quarters of it for 100 ms, else the oldest of the longer side. The
  quarter is what a frame of a video fits in, the 100 ms what its key frame
  needs to pass. A message goes whole, unless its first fragment has left
  already; then the rest follows it.

The sender keeps the state of a flow (`DatagramFlow`), so the queue has no
table of them to search, bound or empty. Shares are not equal on purpose: a
video beside a hundred downloads that back off lost nine packets in ten to its
fair share, and one in ten to a common queue.

`send` and `send_datagram_wait` queue with the others and work as before. Tests:
`connection::datagrams::tests`.

## 66. Memory for what a client that can hold little has not read

`UnreadMemory` and `TransportConfig::unread_memory` (`connection/streams/spared.rs`,
`connection/streams/state.rs`, `connection/streams/recv.rs`, `connection/mod.rs`;
`quinn`: `connection.rs`, `recv_stream.rs`).
An application that can hold only so much, an iOS extension for one, gives its
connections one `UnreadMemory`. It counts the bytes that came and are not read, not the
credit promised. For a connection without an account (§47); off by default.

- **Credit of a connection.** An equal part of the memory left, a whole window at the
  most, past all that came: while there is room, data nobody reads stops no other stream.
  However little is left, what is read is given back, up to 4 MiB of credit. The
  connection's window is not tuned.
- **Streams nobody reads.** With less than those 4 MiB left, the stream that weighs most
  (unread bytes times how long none was read) of all connections is stopped, of those
  not read for `stop_unread_after`, one at a time. Each connection that holds anything
  looks once a second, which also gives it the credit others gave back.
- **Window of a stream.** Past its first one, what its reader took in the last two round
  trips, 256 KiB at least and the first window at most. A quarter of what is read is
  given back in any case, 32 KiB at a time: a server closes a stream that gets nothing
  for its `send_timeout`, 60 s in nginx.
- **A connection that is over** has no part of the memory left, but what it holds counts
  until it is read, however long that takes, and goes by the same rule: an answer without a
  FIN may be all there, a keep-alive one is, so none is given up for its age. With less than
  4 MiB left its streams are weighed with those of the others, looked at once a second, and
  stopped; the reader of a stopped one gets `ClosedStream`, any other what is left and then
  the connection's error. Streams the application has not accepted by the end of the connection
  are dropped with it: nobody would read them, and the driver and its socket would stay. What
  came past a gap nobody can read is weighed from the end of the
  connection on. Should connections hold more than the memory, those that are over stop their
  heaviest streams at once, read lately or not: the credit of new connections may take it past
  the limit. For all that `quinn`'s driver goes on past `Drained` while
  `Connection::hold_for_readers` says so. While there is memory it sleeps, with no timer, until
  data that comes to another connection leaves less than 4 MiB (`Spared::hold`); the read that
  takes the last byte ends it. A `RecvStream` dropped after the connection gives its data back.

- **Others than its connections.** `UnreadMemory::with_others` is told by a function what
  others take of the memory, in ferrum what HTTP/2 holds unread. It leaves less credit and
  has streams nobody reads stopped sooner; what is stopped at once is still only what is
  past the whole memory. Nobody tells a connection when that changes, so one that is over
  looks once a second, not only once there is little left.

What a peer was promised in the handshake is not taken back: streams that are read, but
slowly, hold up to a first window each, and a peer that serves its oldest stream first
sends a new one nothing until all of them have it.

Tests, in `tests::receive_budget`:
`unread_data_takes_credit_only_as_memory_runs_out`,
`a_stream_reset_or_stopped_gives_its_memory_back`,
`a_stream_read_slowly_gets_back_part_of_what_is_read`,
`streams_nobody_reads_are_stopped_heaviest_first_in_any_connection_for_want_of_memory`,
`a_connection_out_of_credit_goes_on_once_another_gives_memory_back`,
`a_connection_that_is_over_holds_all_that_came_and_sleeps_while_there_is_memory`,
`a_connection_that_is_over_stops_what_is_not_read_heaviest_first_for_want_of_memory`,
`a_connection_that_is_over_gives_up_what_came_past_a_gap_for_want_of_memory`,
`a_connection_that_is_over_stops_as_many_streams_at_once_as_others_need`,
`a_connection_that_is_over_leaves_the_memory_to_a_heavier_one`,
`a_connection_that_is_over_does_not_wait_for_a_heavier_one_read_lately`,
`connections_that_are_over_stay_within_the_memory_however_lately_they_were_read`,
`what_others_take_has_a_stream_nobody_reads_stopped_while_connected_and_after`; in `quinn`
`a_connection_that_is_lost_holds_what_came_for_its_readers`,
`a_connection_that_is_lost_gives_back_what_came_on_streams_nobody_accepted`,
`a_connection_that_is_lost_stops_what_nobody_reads_once_another_needs_the_memory`.

## 67. Unread streams do not keep the last of the connection's credit

`TransportConfig::stop_unread_after` (off by default; ferrum's Hysteria sets it),
`connection/mod.rs` (`watch_unread`, `look_at_readers`, `stop_unread`, `Timer::Unread`),
`connection/streams/state.rs` (`is_short_of_credit`, `longest_unread`). What a
browser's transport parameters promise a stream (Chrome: 6 MiB) cannot be taken
back, and three streams nobody reads fill the 15 MiB of the connection: no other
stream gets a byte until one of them is read. An account (§47) gives that credit
back, but only while its budget has room, and an iOS extension has none to lend.

Once the peer has less than an eighth of the connection's window left, a stream
whose reader has left what there is for the given time is stopped (code 0), the
one with the most unread bytes times the time first, one at a time until there
is more. Its reader gets `ClosedStream`. While there is credit nothing is stopped,
however long it stands. A reader that waits, past a lost packet too, leaves nothing.
The timer runs only while credit is short.

`RecvStream::set_taker` (none by default; ferrum's Hysteria client sets it for TCP):
a relay reads a stream only once its own reader, an app behind a TCP socket, has
made room, so one that takes 12 KB/s may leave the stream alone for longer than
the given time. The counter says how much that reader has taken. It is looked at
50 ms after the stream was last read (a frame has to come for it), when credit gets
short and every half of the idle timeout from then on (`Recv::look_at_reader`,
`Recv::ask_reader`): whenever it moved, or was not looked at before, the given time
starts anew. So the time has to be longer than such a reader is ever seen to take
nothing: a TCP window that was shut opens by a sixteenth of the receive buffer, and with
Linux's 6 MiB that was seen to take up to 57 s at 0.1 Mbit/s and 115 s at 0.05. A slow
reader may so hold its window of a connection without an account for as long as
it reads, as it does without this patch.

With no credit left nothing may cross the connection, and it would end by its idle
timeout, live streams with it, before the given time is over: a client sends a
PING at each of those looks.

A server's connection that ends, by the idle timeout or by the peer's close, stops
the uploads that lack their end and were left unread for the idle timeout or for 1 s
(`Connection::drop_left_uploads`): nobody will end them, and with the reader stuck at its
target they kept the account's room until it gave up. What was received whole, and
what is being read, is still there to read.

`TransportConfig::whole_windows` (0 by default; ferrum's Hysteria has 16):
with an account a stream earns its window by doubling (§47), and an upload that
starts at 64 KiB falls behind BBR's start: 16 MB at 150 ms took 1010 ms, not 750.
So that many streams of the peer at a time get the raised stream window once 32 KiB
of them were read (§33), as without an account, and take from the account only what
they hold unread. So do all streams that the transport parameters promise the whole
window, a client's own. Their windows follow the rule without an account. The rest
earn theirs, so 64 uploads that stop after the first bytes hold 16 windows, not 64.
With such windows the account is not asked about a stream that holds no more than its own
(§47), nor about a stream with a whole window while the peer has three quarters of the
connection's window left: then one frame counts all its stream holds, and up to a
quarter of the window stays uncounted. Counting at each frame cost a Hysteria client
1.5% more instructions on a download. A read that gave nothing looks at no window.

`TransportConfig::copy_unread_past` (0 by default; ferrum's Hysteria has 64 KiB):
an account's data is copied out of the receive batches, so that what is counted is
what is held (§47). For a reader that keeps up that is a copy for nothing: with it
and the count of what each read earned, uploads cost a Hysteria server 3 to 5% more
instructions. Up to that much unread
a stream keeps slices of the batches, as without an account.

Tests: `connection::assembler::test::slices_and_copies_of_one_stream_mix`,
`tests::receive_budget::streams_nobody_reads_are_stopped_one_at_a_time_and_only_for_want_of_credit`,
`tests::receive_budget::a_reader_that_takes_seldom_is_not_given_up_for_one_that_takes_nothing`,
`tests::receive_budget::a_connection_whose_credit_is_all_unread_lives_until_a_stream_is_stopped`,
`tests::receive_budget::a_client_that_is_gone_gives_the_account_its_unread_uploads_back`,
`tests::receive_budget::a_few_streams_get_the_whole_window_at_once_and_the_rest_earn_it`,
`tests::receive_budget::unread_data_is_counted_only_once_it_takes_a_quarter_of_the_connections_window`.

## 68. A stopped stream says so past a full window

`write` looked at the connection's window before it asked whether the stream was
stopped. A writer that waits is woken by STOP_SENDING once: it found the window
full, waited again, and was not woken when the window opened, as its own stream
had no credit left either. A server kept the answer to a closed tab, and the
connection to its target, until it idled out. The stop is now asked first. Test:
`a_stop_is_told_past_a_full_connection_window`.

## Running the tests

ferrum's CI does not run this crate's tests. Run them here:
`cargo test -p quinn-proto --lib` (489 tests). Upstream tests whose expectations the
patches change are adjusted, with a comment naming the patch:
`stop_opens_bidi` and `send_stopped` (§2: the stream is reset at once, freed once
acknowledged, and still reports `Stopped`),
`data_blocked_not_sent_for_local_send_window` (§1: past the send window the
stream still takes its 16 KiB).
