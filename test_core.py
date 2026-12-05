# -*- coding: utf-8 -*-
"""네트워크나 관리자 권한 없이 돌아가는 테스트."""
import os
import socket
import struct
import tempfile
import threading
import unittest

import traceroute_core as tc


# 테스트용 패킷 만드는 함수들
def ip_header(src: str, ttl: int = 60, proto: int = 1, total_len: int = 0, options: bytes = b"") -> bytes:
    ihl = 5 + len(options) // 4
    return (bytes([0x40 | ihl, 0]) + struct.pack("!H", total_len) + b"\x00\x00\x00\x00"
            + bytes([ttl, proto]) + b"\x00\x00" + socket.inet_aton(src) + socket.inet_aton("10.0.0.2") + options)


def icmp_msg(t: int, c: int, rest4: bytes, body: bytes) -> bytes:
    h = struct.pack("!BBH", t, c, 0) + rest4 + body
    cs = tc.checksum(h)
    return h[:2] + struct.pack("!H", cs) + h[4:]


def make_time_exceeded(router: str, original_icmp: bytes) -> bytes:
    inner = ip_header("10.0.0.2", ttl=1, total_len=20 + len(original_icmp)) + original_icmp[:8]
    return ip_header(router) + icmp_msg(11, 0, b"\0\0\0\0", inner)


def make_echo_reply(dst: str, original_icmp: bytes) -> bytes:
    ident, seq = struct.unpack("!HH", original_icmp[4:8])
    return ip_header(dst) + icmp_msg(0, 0, struct.pack("!HH", ident, seq), original_icmp[8:])


class FakeSock:
    """라우터 몇 개가 일렬로 있는 가짜 네트워크. TTL이 라우터 수보다 크면 목적지가 Echo Reply를 줌"""

    def __init__(self, routers, dest="9.9.9.9", silent=(), noise=False):
        self.routers, self.dest, self.silent, self.noise = routers, dest, set(silent), noise
        self.ttl = 64
        self.queue = []
        self.timeout = None
        self.sent = []

    def bind(self, addr): pass
    def close(self): pass
    def settimeout(self, t): self.timeout = t

    def setsockopt(self, level, opt, val):
        if opt == socket.IP_TTL:
            self.ttl = val

    def sendto(self, pkt, addr):
        self.sent.append((self.ttl, pkt))
        if self.noise:   # 다른 프로그램의 ICMP가 먼저 도착하는 상황
            self.queue.append(ip_header("1.2.3.4") + icmp_msg(0, 0, struct.pack("!HH", 0x1111, 7), b"x" * 16))
        if self.ttl in self.silent:
            return
        if self.ttl <= len(self.routers):
            self.queue.append(make_time_exceeded(self.routers[self.ttl - 1], pkt))
        else:
            self.queue.append(make_echo_reply(self.dest, pkt))

    def recvfrom(self, n):
        if not self.queue:
            raise socket.timeout()
        return self.queue.pop(0), ("0.0.0.0", 0)


def make_tracer(sock, timeout=0.05):
    return tc.Tracer("9.9.9.9", team_name="TEAM07", timeout=timeout, sock_factory=lambda: sock, local_ip="127.0.0.1")


# 테스트
class PacketTests(unittest.TestCase):
    def test_checksum_rfc1071_example(self):
        self.assertEqual(tc.checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_checksum_verifies_to_zero(self):
        pkt = tc.build_echo_request(5, tc.make_payload("TEAM07"))
        self.assertEqual(tc.checksum(pkt), 0)

    def test_checksum_odd_length(self):
        self.assertEqual(tc.checksum(b"\x01"), tc.checksum(b"\x01\x00"))

    def test_packet_layout(self):
        pkt = tc.build_echo_request(0x0123, tc.make_payload("TEAM07"))
        self.assertEqual(len(pkt), 8 + 16)
        t, c, _cs, ident, seq = struct.unpack("!BBHHH", pkt[:8])
        self.assertEqual((t, c, ident, seq), (8, 0, 0xC0DE, 0x0123))
        self.assertEqual(pkt[8:], b"TEAM07" + b" " * 10)

    def test_payload_rules(self):
        self.assertEqual(len(tc.make_payload("A")), 16)
        with self.assertRaises(ValueError): tc.make_payload("X" * 17)
        with self.assertRaises(ValueError): tc.make_payload("팀이름")

    def test_parse_echo_reply(self):
        req = tc.build_echo_request(33, tc.make_payload("TEAM07"))
        r = tc.parse_reply(make_echo_reply("8.8.8.8", req))
        self.assertEqual((r.icmp_type, r.src_ip, r.ident, r.seq), (0, "8.8.8.8", 0xC0DE, 33))

    def test_parse_time_exceeded(self):
        req = tc.build_echo_request(21, tc.make_payload("TEAM07"))
        r = tc.parse_reply(make_time_exceeded("192.168.0.1", req))
        self.assertEqual((r.icmp_type, r.src_ip, r.ident, r.seq), (11, "192.168.0.1", 0xC0DE, 21))

    def test_parse_ip_options(self):
        req = tc.build_echo_request(9, tc.make_payload("TEAM07"))
        pkt = ip_header("7.7.7.7", options=b"\x01\x01\x01\x00") + icmp_msg(
            0, 0, struct.pack("!HH", 0xC0DE, 9), req[8:])
        self.assertEqual(tc.parse_reply(pkt).seq, 9)

    def test_garbage(self):
        for g in (b"", b"\x00" * 10, b"\x45" + b"\xff" * 40):
            r = tc.parse_reply(g)
            self.assertTrue(r is None or r.ident != tc.WATERMARK_ID)


class TracerTests(unittest.TestCase):
    def test_full_path(self):
        routers = ["192.168.0.1", "10.1.1.1", "172.16.5.5"]
        hops = tc.trace_path(make_tracer(FakeSock(routers)), on_hop=lambda h: None)
        self.assertEqual([h.ip for h in hops], routers + ["9.9.9.9"])
        self.assertTrue(hops[-1].reached)
        self.assertFalse(hops[0].reached)
        self.assertTrue(all(len(h.probes) == 3 for h in hops))

    def test_ttl_sequence_and_watermark(self):
        s = FakeSock(["1.1.1.1", "2.2.2.2"])
        tc.trace_path(make_tracer(s), on_hop=lambda h: None, probes=1)
        self.assertEqual([t for t, _ in s.sent], [1, 2, 3])
        for _ttl, pkt in s.sent:
            self.assertEqual(struct.unpack("!H", pkt[4:6])[0], 0xC0DE)
            self.assertEqual(tc.checksum(pkt), 0)

    def test_silent_router_is_star(self):
        hops = tc.trace_path(make_tracer(FakeSock(["1.1.1.1", "2.2.2.2"], silent={2})), on_hop=lambda h: None)
        self.assertIsNone(hops[1].ip)
        self.assertEqual(hops[1].loss, 100.0)
        self.assertTrue(hops[-1].reached)

    def test_give_up_after_silence(self):
        s = FakeSock([], silent=set(range(1, 40)))
        hops = tc.trace_path(make_tracer(s), on_hop=lambda h: None, max_silent=3, probes=1)
        self.assertEqual(len(hops), 3)

    def test_unrelated_icmp_ignored(self):
        hops = tc.trace_path(make_tracer(FakeSock(["1.1.1.1"], noise=True)), on_hop=lambda h: None, probes=1)
        self.assertEqual([h.ip for h in hops], ["1.1.1.1", "9.9.9.9"])

    def test_raw_bytes_recorded(self):
        got = []
        tc.trace_path(make_tracer(FakeSock(["1.1.1.1"])), on_hop=lambda h: None, probes=1,
                      on_probe_done=got.append)
        self.assertEqual(got[0].sent[0], 8)
        self.assertEqual(got[0].recv[12:16], socket.inet_aton("1.1.1.1"))
        self.assertIsNotNone(got[0].rtt)

    def test_stop_event(self):
        ev = threading.Event(); ev.set()
        self.assertEqual(tc.trace_path(make_tracer(FakeSock(["1.1.1.1"])), lambda h: None, stop_event=ev), [])

    def test_monitor(self):
        s = FakeSock(["1.1.1.1", "2.2.2.2"])
        t = make_tracer(s)
        hops = tc.trace_path(t, lambda h: None, probes=1)
        seen = []
        tc.monitor(t, hops, lambda ttl, r: seen.append((ttl, r.reply.src_ip)), threading.Event(),
                   interval=0.0, max_rounds=2)
        self.assertEqual(len(seen), 6)
        self.assertEqual(seen[0], (1, "1.1.1.1"))


class HostTests(unittest.TestCase):
    def test_clean_host(self):
        c = tc.clean_host
        self.assertEqual(c("google.com"), "google.com")
        self.assertEqual(c(" 8.8.8.8 "), "8.8.8.8")
        self.assertEqual(c("https://www.youtube.com/watch?v=abc"), "www.youtube.com")
        self.assertEqual(c("http://example.com:8080/a/b"), "example.com")

    def test_bad_host_message(self):
        with self.assertRaises(ValueError):
            tc.Tracer("no-such-host.invalid", sock_factory=lambda: FakeSock([]))


class UnreachSock(FakeSock):
    """지정한 TTL에서 Destination Unreachable(type 3)을 src 주소로 돌려주는 가짜 네트워크"""

    def __init__(self, routers, unreach_ttl, unreach_src, **kw):
        super().__init__(routers, **kw)
        self.unreach_ttl, self.unreach_src = unreach_ttl, unreach_src

    def sendto(self, pkt, addr):
        if self.ttl == self.unreach_ttl:
            self.sent.append((self.ttl, pkt))
            inner = ip_header("10.0.0.2", ttl=1, total_len=20 + len(pkt)) + pkt[:8]
            self.queue.append(ip_header(self.unreach_src) + icmp_msg(3, 1, b"\0\0\0\0", inner))
            return
        super().sendto(pkt, addr)


class FeedbackFixTests(unittest.TestCase):
    """조원 피드백 4가지 확인용"""

    def test_unreachable_from_router_is_not_arrival(self):
        # 3번째 hop 라우터가 Destination Unreachable을 보냄 -> 도착 아님, 거기서 멈춤
        s = UnreachSock(["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"], unreach_ttl=3, unreach_src="3.3.3.3")
        hops = tc.trace_path(make_tracer(s), on_hop=lambda h: None, probes=1)
        self.assertEqual([h.ip for h in hops], ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        self.assertFalse(hops[-1].reached)
        self.assertTrue(hops[-1].blocked)

    def test_unreachable_from_destination_is_arrival(self):
        s = UnreachSock([], unreach_ttl=1, unreach_src="9.9.9.9")
        hops = tc.trace_path(make_tracer(s), on_hop=lambda h: None, probes=1)
        self.assertTrue(hops[-1].reached)
        self.assertFalse(hops[-1].blocked)

    def test_reloaded_session_keeps_unreachable_rule(self):
        s = UnreachSock(["1.1.1.1", "2.2.2.2"], unreach_ttl=2, unreach_src="2.2.2.2")
        hops = tc.trace_path(make_tracer(s), on_hop=lambda h: None, probes=1)
        d = tc.hops_to_dict("9.9.9.9", "9.9.9.9", hops)
        back = tc.hops_from_dict(d)
        self.assertTrue(back[-1].blocked)
        self.assertFalse(back[-1].reached)

    def test_probe_count_clamped_so_seq_stays_unique(self):
        s = FakeSock(["1.1.1.1"])
        hops = tc.trace_path(make_tracer(s), on_hop=lambda h: None, probes=15)
        seqs = [p.seq for h in hops for p in h.probes]
        self.assertEqual(len(seqs), len(set(seqs)))             # 겹치는 seq 없음
        self.assertTrue(all(len(h.probes) == tc.MAX_PROBES for h in hops))
        for h in hops:                                          # seq 로 hop 번호가 그대로 복원됨
            self.assertTrue(all(p.seq // 10 == h.ttl for p in h.probes))
        self.assertEqual(tc.clamp_probes(0), 1)
        self.assertEqual(tc.clamp_probes(-5), 1)

    def test_timeout_clamped(self):
        self.assertEqual(tc.clamp_timeout(0), tc.MIN_TIMEOUT)
        self.assertEqual(tc.clamp_timeout(999), tc.MAX_TIMEOUT)
        self.assertEqual(tc.clamp_timeout(1.5), 1.5)
        t = tc.Tracer("9.9.9.9", timeout=-3, sock_factory=lambda: FakeSock([]), local_ip="127.0.0.1")
        self.assertEqual(t.timeout, tc.MIN_TIMEOUT)

    def test_probe_is_serialized_between_threads(self):
        # 두 스레드가 같은 소켓으로 동시에 probe 해도 TTL/응답이 섞이지 않아야 함
        s = FakeSock(["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        t = make_tracer(s, timeout=0.2)
        out = {}

        def work(ttl):
            out[ttl] = [t.probe(ttl, seq=ttl * 10 + i).reply.src_ip for i in range(20)]
        th = [threading.Thread(target=work, args=(k,)) for k in (1, 2, 3)]
        [x.start() for x in th]; [x.join() for x in th]
        self.assertEqual({k: set(v) for k, v in out.items()},
                         {1: {"1.1.1.1"}, 2: {"2.2.2.2"}, 3: {"3.3.3.3"}})

    def test_monitor_stops_quickly_and_restarts_cleanly(self):
        s = FakeSock(["1.1.1.1", "2.2.2.2"])
        t = make_tracer(s)
        hops = tc.trace_path(t, on_hop=lambda h: None, probes=1)
        for _ in range(5):                                      # 빠르게 시작/중지 반복
            ev = threading.Event(); got = []
            th = threading.Thread(target=tc.monitor, args=(t, hops, lambda ttl, r: got.append(ttl), ev),
                                  kwargs={"interval": 0.01})
            th.start(); ev.set(); th.join(timeout=2)
            self.assertFalse(th.is_alive())


class StatsTests(unittest.TestCase):
    def test_stats(self):
        s = tc.HopStats()
        for v in (10.0, 20.0, 30.0, None):
            s.add(v)
        self.assertEqual((s.sent, s.lost, s.best, s.worst, s.last), (4, 1, 10.0, 30.0, 30.0))
        self.assertAlmostEqual(s.avg, 20.0)
        self.assertAlmostEqual(s.jitter, 10.0)
        self.assertAlmostEqual(s.loss, 25.0)

    def test_empty(self):
        s = tc.HopStats()
        self.assertIsNone(s.avg); self.assertEqual(s.jitter, 0.0); self.assertEqual(s.loss, 0.0)


class SessionTests(unittest.TestCase):
    def test_save_load_roundtrip(self):
        hops = tc.trace_path(make_tracer(FakeSock(["1.1.1.1", "2.2.2.2"])), lambda h: None)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            tc.save_session(p, "example.com", "9.9.9.9", hops)
            back = tc.load_session(p)["hops_objs"]
        self.assertEqual([h.ip for h in back], [h.ip for h in hops])
        self.assertEqual(back[0].probes[0].sent, hops[0].probes[0].sent)
        self.assertEqual(back[0].probes[0].reply.src_ip, "1.1.1.1")


if __name__ == "__main__":
    unittest.main(verbosity=1)
