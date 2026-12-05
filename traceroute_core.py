# -*- coding: utf-8 -*-
"""
traceroute 핵심 부분
ICMP Echo Request를 직접 만들어서 보내고, 돌아온 패킷을 직접 해석.
"""
import json
import math
import os
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, List, Optional

WATERMARK_ID = 0xC0DE       # 과제에서 정해준 Identifier
TEAM_NAME = "TEAM17"        # 우리 팀 이름 (영문/숫자 16자 이하)
PAYLOAD_LEN = 16

# ICMP type
ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11

ICMP_NAMES = {
    (0, 0): "Echo Reply (목적지가 보낸 응답)",
    (3, 0): "Destination Unreachable (네트워크 도달 불가)",
    (3, 1): "Destination Unreachable (호스트 도달 불가)",
    (3, 3): "Destination Unreachable (포트 도달 불가)",
    (3, 13): "Destination Unreachable (관리자가 차단)",
    (8, 0): "Echo Request (우리가 보낸 요청)",
    (11, 0): "Time Exceeded (TTL이 0이 돼서 라우터가 버림)",
    (11, 1): "Time Exceeded (조각 재조립 시간 초과)",
}


def describe_icmp(icmp_type: int, code: int) -> str:
    return ICMP_NAMES.get((icmp_type, code), f"ICMP Type {icmp_type} / Code {code}")


def make_payload(team_name: str) -> bytes:
    # 팀 이름을 16바이트로 맞춤. 짧으면 뒤에 공백 채움
    if not team_name.isascii() or not team_name.replace(" ", "").isalnum():
        raise ValueError("팀 이름은 영문, 숫자만 가능합니다.")
    if len(team_name) > PAYLOAD_LEN:
        raise ValueError("팀 이름은 16자 이하여야 합니다.")
    return team_name.ljust(PAYLOAD_LEN).encode("ascii")


# 체크섬 (RFC 1071)
def checksum(data: bytes) -> int:
    # 16비트씩 전부 더하고, 16비트 넘어간 올림은 다시 더하고, 마지막에 비트를 뒤집음
    # 체크섬 칸까지 포함해서 다시 계산하면 0이 나와야 정상
    if len(data) % 2:               # 홀수면 0 하나 붙여서 짝수로 만듦
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_echo_request(seq: int, payload: bytes, ident: int = WATERMARK_ID) -> bytes:
    # 체크섬 칸을 0으로 두고 한번 만들어서 체크섬 계산하고, 그 값을 넣어서 다시 만듦
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    csum = checksum(header + payload)
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, csum, ident, seq)
    return header + payload


@dataclass
class Reply:
    icmp_type: int      # 0, 11, 3 중 하나
    icmp_code: int
    src_ip: str         # 응답 보낸 쪽 IP (라우터 또는 목적지)
    ident: int          # 우리가 보낸 패킷의 identifier
    seq: int            # 우리가 보낸 패킷의 sequence
    ttl: int = 0        # 응답 패킷의 IP TTL


def parse_reply(packet: bytes) -> Optional[Reply]:
    # raw socket으로 받으면 [IP 헤더][ICMP] 순서로 들어옴
    # IP 헤더 길이는 첫 바이트 아래 4비트(IHL) * 4 로 구함 (옵션 있으면 20보다 길어짐)
    if len(packet) < 28:            # IP 20 + ICMP 8
        return None
    if packet[9] != 1:              # protocol 1이 ICMP. 아니면 무시
        return None
    ihl = (packet[0] & 0x0F) * 4
    ip_ttl = packet[8]
    src_ip = socket.inet_ntoa(packet[12:16])
    icmp = packet[ihl:]
    if len(icmp) < 8:
        return None
    icmp_type, icmp_code = icmp[0], icmp[1]

    if icmp_type == ICMP_ECHO_REPLY:
        # Echo Reply는 ICMP 헤더에 바로 identifier, sequence가 있음
        _, _, _, ident, seq = struct.unpack("!BBHHH", icmp[:8])
        return Reply(icmp_type, icmp_code, src_ip, ident, seq, ip_ttl)

    if icmp_type in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE):
        # 에러 메시지는 ICMP 헤더(8바이트) 뒤에 우리가 보냈던 패킷의 IP 헤더 + ICMP 앞 8바이트가 들어있음
        # 거기서 identifier, sequence를 꺼내서 내 패킷인지 확인
        inner = icmp[8:]
        if len(inner) < 28:
            return None
        inner_ihl = (inner[0] & 0x0F) * 4
        inner_icmp = inner[inner_ihl:inner_ihl + 8]
        if len(inner_icmp) < 8:
            return None
        _, _, _, ident, seq = struct.unpack("!BBHHH", inner_icmp)
        return Reply(icmp_type, icmp_code, src_ip, ident, seq, ip_ttl)

    return None


class HopStats:
    # hop 하나의 RTT 통계 (mtr 처럼 loss/last/avg/best/worst/표준편차)
    def __init__(self, history: int = 120):
        self.sent = 0
        self.lost = 0
        self.last: Optional[float] = None
        self.best: Optional[float] = None
        self.worst: Optional[float] = None
        self._n = 0
        self._mean = 0.0
        self._m2 = 0.0          # 표준편차 계산용 (Welford 방식, 값을 다 저장 안 해도 됨)
        self.history: Deque[Optional[float]] = deque(maxlen=history)    # 최근 값들, 무응답은 None

    def add(self, rtt: Optional[float]):
        self.sent += 1
        self.history.append(rtt)
        if rtt is None:
            self.lost += 1
            return
        self.last = rtt
        self.best = rtt if self.best is None else min(self.best, rtt)
        self.worst = rtt if self.worst is None else max(self.worst, rtt)
        self._n += 1
        delta = rtt - self._mean
        self._mean += delta / self._n
        self._m2 += delta * (rtt - self._mean)

    @property
    def avg(self) -> Optional[float]:
        return self._mean if self._n else None

    @property
    def jitter(self) -> float:
        # RTT 표준편차(ms). 클수록 들쭉날쭉
        return math.sqrt(self._m2 / (self._n - 1)) if self._n > 1 else 0.0

    @property
    def loss(self) -> float:
        return 100.0 * self.lost / self.sent if self.sent else 0.0


@dataclass
class ProbeResult:
    # 패킷 하나 보내고 받은 결과. 패킷 인스펙터에서 원본 바이트를 보여줄 때 씀
    ttl: int
    seq: int
    sent: bytes                         # 보낸 ICMP (IP 헤더는 OS가 붙임)
    recv: Optional[bytes] = None        # 받은 바이트 (IP 헤더 포함). 무응답이면 None
    rtt: Optional[float] = None         # ms
    reply: Optional[Reply] = None


@dataclass
class HopResult:
    ttl: int
    probes: List[ProbeResult] = field(default_factory=list)
    stats: HopStats = field(default_factory=HopStats)
    ips: List[str] = field(default_factory=list)    # 응답한 IP. 경로가 갈라지면 여러 개일 수 있음
    reached: bool = False                           # 목적지 도착했는지
    blocked: bool = False                           # 중간 라우터가 Destination Unreachable을 보내서 더 못 가는 경우
    dest_ip: Optional[str] = None                   # 목적지 IP (도착 판정에 씀)

    def add_probe(self, p: ProbeResult):
        self.probes.append(p)
        self.stats.add(p.rtt)
        if p.reply:
            if p.reply.src_ip not in self.ips:
                self.ips.append(p.reply.src_ip)
            if p.reply.icmp_type == ICMP_ECHO_REPLY:
                self.reached = True
            elif p.reply.icmp_type == ICMP_DEST_UNREACHABLE:
                # 목적지가 직접 보낸 것만 도착으로 침. 중간 라우터가 보낸 거면 경로가 막힌 거라 도착 아님
                if self.dest_ip is not None and p.reply.src_ip == self.dest_ip:
                    self.reached = True
                else:
                    self.blocked = True

    @property
    def ip(self) -> Optional[str]:
        return self.ips[0] if self.ips else None

    @property
    def rtts(self) -> List[Optional[float]]:
        return [p.rtt for p in self.probes]

    @property
    def avg(self) -> Optional[float]:
        return self.stats.avg

    @property
    def loss(self) -> float:
        return self.stats.loss


def fmt_rtt(v: Optional[float]) -> str:
    # 무응답은 * 로 표시
    if v is None:
        return "*"
    return f"{v:.1f}" if v >= 10 else f"{v:.2f}"


def hop_cells(h: "HopResult") -> List[str]:
    # 표에 들어갈 [최근, 평균, 최소, 최대]. 한 번도 응답 없으면 전부 *
    st = h.stats
    return [fmt_rtt(v) for v in (st.last, st.avg, st.best, st.worst)]


def _open_raw_socket():
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        raise PermissionError("raw socket을 열 수 없습니다. 관리자 권한으로 실행하세요.")


def _local_ip_for(dest_ip: str) -> Optional[str]:
    # 목적지로 나갈 때 쓰는 내 IP를 구함 (UDP connect는 실제로 패킷을 보내지는 않음)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dest_ip, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def clean_host(text: str) -> str:
    # 주소창에서 복사한 걸 붙여넣어도 되게 정리: https://www.youtube.com/watch?v=1 -> www.youtube.com
    t = text.strip()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/")[0].split("?")[0].split("#")[0]
    if "@" in t:
        t = t.split("@")[-1]
    if t.count(":") == 1:               # 포트 제거 (www.example.com:8080)
        t = t.split(":")[0]
    return t.strip()


class Tracer:
    # raw socket 하나 열어두고 probe()로 패킷 하나씩 보내고 받음

    def __init__(self, host: str, team_name: str = TEAM_NAME, timeout: float = 1.5,
                 sock_factory: Callable = None, local_ip: Optional[str] = None, rcvall: bool = False):
        self.payload = make_payload(team_name)
        self.host = clean_host(host)
        try:
            self.dest_ip = socket.gethostbyname(self.host)      # 도메인을 IP로 (DNS)
        except socket.gaierror:
            raise ValueError(f"'{self.host}' 주소를 찾을 수 없습니다. 도메인(google.com)이나 IPv4 주소(8.8.8.8)를 입력하세요.")
        self.timeout = clamp_timeout(timeout)
        self._lock = threading.Lock()       # 한 소켓을 두 스레드가 동시에 쓰면 응답이 섞여서
        self.sock = (sock_factory or _open_raw_socket)()
        # 윈도우는 내 인터페이스 IP에 bind해야 응답을 받을 수 있음
        local = local_ip or _local_ip_for(self.dest_ip)
        if local:
            self.sock.bind((local, 0))
        if rcvall and os.name == "nt":
            # 윈도우 호환 모드. 이 인터페이스로 들어오는 IP 패킷을 전부 받음
            self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    def close(self):
        self.sock.close()

    def probe(self, ttl: int, seq: int) -> ProbeResult:
        with self._lock:
            return self._probe(ttl, seq)

    def _probe(self, ttl: int, seq: int) -> ProbeResult:
        # 해당 TTL로 Echo Request 하나 보내고, 내 패킷에 대한 응답이 올 때까지(최대 timeout) 기다림
        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        pkt = build_echo_request(seq, self.payload)
        result = ProbeResult(ttl=ttl, seq=seq, sent=pkt)

        sent_at = time.perf_counter()
        self.sock.sendto(pkt, (self.dest_ip, 0))
        deadline = sent_at + self.timeout
        errors = 0
        # raw socket은 다른 프로그램의 ICMP도 받아지니까 identifier/sequence로 걸러야 함
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            self.sock.settimeout(remaining)
            try:
                data, _addr = self.sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:             # 윈도우에서 가끔 ConnectionResetError 같은게 나옴
                errors += 1
                if errors > 5:
                    break
                continue
            recv_at = time.perf_counter()
            r = parse_reply(data)
            if r is None or r.ident != WATERMARK_ID or r.seq != seq:
                continue                # 내 패킷 응답이 아님
            result.recv = data
            result.reply = r
            result.rtt = (recv_at - sent_at) * 1000.0       # 초를 ms로
            break
        return result


MAX_PROBES = 9          # seq = ttl*10 + 몇번째 패킷 이라서 한 자리(0~9)까지만 됨
MIN_TIMEOUT, MAX_TIMEOUT = 0.2, 10.0


def clamp_probes(n) -> int:
    return max(1, min(int(n), MAX_PROBES))


def clamp_timeout(t) -> float:
    return max(MIN_TIMEOUT, min(float(t), MAX_TIMEOUT))


def trace_path(tracer: Tracer,
               on_hop: Callable[[HopResult], None],
               on_probe: Optional[Callable[[int, int], None]] = None,
               on_probe_done: Optional[Callable[[ProbeResult], None]] = None,
               stop_event: Optional[threading.Event] = None,
               max_hops: int = 30,
               probes: int = 3,
               max_silent: int = 6) -> List[HopResult]:
    # on_hop: hop 하나 끝날 때마다 호출 (GUI 갱신용)
    # on_probe: 패킷 보내기 직전에 호출 (ttl, 몇번째 패킷)
    # on_probe_done: 패킷 결과 나올 때마다 호출
    # max_silent: 이만큼 연속으로 전부 무응답이면 그만둠
    probes = clamp_probes(probes)
    max_hops = max(1, min(int(max_hops), 255))
    hops: List[HopResult] = []
    silent = 0
    for ttl in range(1, max_hops + 1):
        if stop_event is not None and stop_event.is_set():
            break
        hop = HopResult(ttl=ttl, dest_ip=tracer.dest_ip)
        for p in range(probes):
            if stop_event is not None and stop_event.is_set():
                break
            if on_probe:
                on_probe(ttl, p)
            res = tracer.probe(ttl, seq=ttl * 10 + p)       # seq만 봐도 몇번째 hop인지 알 수 있게
            hop.add_probe(res)
            if on_probe_done:
                on_probe_done(res)
        if not hop.probes:
            break
        hops.append(hop)
        on_hop(hop)
        if hop.reached or hop.blocked:      # blocked: 이 뒤로는 어차피 못 가니까 그만둠
            break
        silent = silent + 1 if hop.ip is None else 0
        if silent >= max_silent:
            break
    return hops


def trace(host: str, on_hop: Callable[[HopResult], None], team_name: str = TEAM_NAME,
          timeout: float = 1.5, rcvall: bool = False, **kw) -> List[HopResult]:
    # 콘솔에서 쓰려고 만든 함수. Tracer 만들고 추적하고 닫음
    t = Tracer(host, team_name=team_name, timeout=timeout, rcvall=rcvall)
    try:
        return trace_path(t, on_hop, **kw)
    finally:
        t.close()


def monitor(tracer: Tracer, hops: List[HopResult],
            on_sample: Callable[[int, ProbeResult], None],
            stop_event: threading.Event,
            interval: float = 1.0,
            max_rounds: Optional[int] = None):
    # 경로가 정해진 다음에 같은 hop들한테 계속 한 바퀴씩 보냄 (mtr 방식)
    # 한 번 튄 값 말고 꾸준한 손실/지연을 보려고 만듦
    rounds = 0
    ttls = [h.ttl for h in hops]
    while not stop_event.is_set() and (max_rounds is None or rounds < max_rounds):
        started = time.perf_counter()
        for ttl in ttls:
            if stop_event.is_set():
                return
            res = tracer.probe(ttl, seq=ttl * 10 + (rounds % 10))
            on_sample(ttl, res)
        rounds += 1
        stop_event.wait(max(0.0, interval - (time.perf_counter() - started)))


# 결과 저장/불러오기 (발표장에서 네트워크 안 될 때 저장한 결과를 재생하려고)
def hops_to_dict(host: str, dest_ip: str, hops: List[HopResult], extra: Optional[dict] = None) -> dict:
    return {
        "version": 1,
        "host": host, "dest_ip": dest_ip, "team": TEAM_NAME,
        "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "extra": extra or {},
        "hops": [{
            "ttl": h.ttl,
            "probes": [{"seq": p.seq, "sent": p.sent.hex(), "recv": p.recv.hex() if p.recv else None, "rtt": p.rtt}
                       for p in h.probes],
        } for h in hops],
    }


def hops_from_dict(d: dict) -> List[HopResult]:
    hops = []
    for hd in d["hops"]:
        hop = HopResult(ttl=hd["ttl"], dest_ip=d.get("dest_ip"))
        for pd in hd["probes"]:
            recv = bytes.fromhex(pd["recv"]) if pd["recv"] else None
            hop.add_probe(ProbeResult(ttl=hd["ttl"], seq=pd["seq"], sent=bytes.fromhex(pd["sent"]),
                                      recv=recv, rtt=pd["rtt"], reply=parse_reply(recv) if recv else None))
        hops.append(hop)
    return hops


def save_session(path: str, host: str, dest_ip: str, hops: List[HopResult], extra: Optional[dict] = None):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hops_to_dict(host, dest_ip, hops, extra), f, ensure_ascii=False, indent=1)


def load_session(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        d = json.load(f)
    d["hops_objs"] = hops_from_dict(d)
    return d


# 환경 점검 / 콘솔 실행
#   python traceroute_core.py --selftest
#   python traceroute_core.py 8.8.8.8
def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def selftest() -> bool:
    ok = True
    print(f"[1] 관리자 권한        : {'예' if _is_admin() else '아니오 (관리자 권한으로 실행해야 함)'}")
    ok &= _is_admin()
    try:
        s = _open_raw_socket(); s.close()
        print("[2] raw socket 열기    : 성공")
    except Exception as ex:
        print(f"[2] raw socket 열기    : 실패 ({ex})")
        return False
    try:
        t = Tracer("127.0.0.1", timeout=1.0)
        r = t.probe(ttl=1, seq=1)
        t.close()
        if r.reply and r.reply.icmp_type == ICMP_ECHO_REPLY:
            print(f"[3] 루프백 왕복         : 성공 ({r.rtt:.2f} ms, identifier=0x{r.reply.ident:04X})")
        else:
            print("[3] 루프백 왕복         : 응답 없음 (방화벽/백신 확인)")
            ok = False
    except Exception as ex:
        print(f"[3] 루프백 왕복         : 오류 ({ex})")
        ok = False
    try:
        t = Tracer("8.8.8.8", timeout=2.0)
        r = t.probe(ttl=64, seq=2)
        t.close()
        if r.reply:
            print(f"[4] 인터넷(8.8.8.8) 왕복: 성공 ({r.rtt:.1f} ms)")
        else:
            print("[4] 인터넷(8.8.8.8) 왕복: 응답 없음 (ICMP가 막힌 네트워크일 수 있음, 핫스팟으로 해보기)")
            ok = False
    except Exception as ex:
        print(f"[4] 인터넷(8.8.8.8) 왕복: 오류 ({ex})")
        ok = False
    print("=> 모두 정상" if ok else "=> 위 항목 확인 필요")
    return ok


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        selftest()
        sys.exit(0)
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    RCV = "--rcvall" in sys.argv or os.environ.get("TRACE_RCVALL") == "1"
    target = args[0] if args else "8.8.8.8"

    def show(h: HopResult):
        cells = ["*" if r is None else f"{r:.1f} ms" for r in h.rtts]
        print(f"{h.ttl:>2}  {h.ip or '*':<16} " + "  ".join(f"{c:>9}" for c in cells))

    print(f"traceroute to {target}  (Identifier=0x{WATERMARK_ID:04X}, payload={TEAM_NAME!r})")
    trace(target, show, rcvall=RCV)
