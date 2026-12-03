# -*- coding: utf-8 -*-
"""
조건을 자동으로 확인하는 파일.
"""
import os, re, socket, struct, sys, time
import traceroute_core as tc

HERE = os.path.dirname(os.path.abspath(__file__))
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  — {detail}" if detail else ""))


print("■ 금지 사항 (소스 정적 검사)")
src = {f: open(os.path.join(HERE, f), encoding="utf-8").read() for f in ("traceroute_core.py", "traceroute_gui.py", "geo.py")}
def strip(t):                                    # 독스트링·주석 제외 (문자열 안의 # 는 색상코드 등이라 줄 끝까지만 지움)
    t = re.sub(r'"""(?:.|\n)*?"""', "", t)
    return re.sub(r"(?m)^\s*#.*$|\s#\s.*$", "", t)
code = {f: strip(s) for f, s in src.items()}
bad_imports = [m for f, s in code.items() for m in re.findall(r"^\s*(?:import|from)\s+(scapy|pyping|icmplib|ping3|dpkt|impacket|pythonping)\b", s, re.M)]
check("scapy 등 패킷 라이브러리 import 없음", not bad_imports, str(bad_imports))
calls = [f for f, s in code.items() if re.search(r"subprocess|os\.system|os\.popen|Popen|\btracert\b|\btraceroute\s+-|\"ping\"|'ping'", s)]
check("traceroute/ping 명령 호출 없음 (subprocess/os.system 미사용)", not calls, str(calls))
mods = sorted({m for s in code.values() for m in re.findall(r"^\s*(?:import|from)\s+([a-zA-Z_]+)", s, re.M)})
print("  · 사용한 모듈:", ", ".join(mods))

print("■ 필수 1: ICMP 직접 생성 / 체크섬")
pkt = tc.build_echo_request(0x0031, tc.make_payload(tc.TEAM_NAME))
check("socket SOCK_RAW 로 전송 (SOCK_RAW + IPPROTO_ICMP)", "SOCK_RAW, socket.IPPROTO_ICMP" in src["traceroute_core.py"])
check("Type=8, Code=0", pkt[0] == 8 and pkt[1] == 0)
check("체크섬 직접 계산 (RFC1071 예제 0x220D)", tc.checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D)
check("완성 패킷의 체크섬 재계산 = 0", tc.checksum(pkt) == 0)
check("직접 만든 체크섬 필드가 0 이 아님", struct.unpack("!H", pkt[2:4])[0] != 0)

print("■ 필수 3: 워터마크")
ident = struct.unpack("!H", pkt[4:6])[0]
check("Identifier == 0xC0DE", ident == 0xC0DE, f"0x{ident:04X}")
check("payload 정확히 16바이트", len(pkt) - 8 == 16)
check("payload = 팀 이름 + 공백 패딩", pkt[8:] == tc.TEAM_NAME.ljust(16).encode(), repr(pkt[8:]))
check("TEAM_NAME 이 기본값 TEAM07 이 아님 (실제 팀 이름으로 바꿔야 함)", tc.TEAM_NAME != "TEAM07", tc.TEAM_NAME)
ex = tc.make_payload("TEAM07")
check("안내문 예시: TEAM07 → 6글자 + 공백 10칸", ex == b"TEAM07" + b" " * 10)

print("■ 필수 2: Hop 추적과 응답 해석 (가짜 라우터 3개 + 목적지로 시뮬레이션)")
import test_core as T
s = T.FakeSock(["192.168.0.1", "10.1.1.1", "172.16.5.5"], silent={2})
hops = tc.trace_path(T.make_tracer(s), lambda h: None, probes=2)
check("TTL 이 1부터 1씩 증가", [t for t, _ in s.sent if True][::2] == [1, 2, 3, 4], str([t for t, _ in s.sent]))
check("Time Exceeded 해석 → 라우터 IP", hops[0].ip == "192.168.0.1" and hops[2].ip == "172.16.5.5")
check("Echo Reply 해석 → 목적지 도착 후 종료", hops[-1].reached and hops[-1].ip == "9.9.9.9")
check("무응답 hop 은 IP 없음(GUI/콘솔에서 '*')", hops[1].ip is None and hops[1].loss == 100.0)
check("hop 번호·RTT 기록", [h.ttl for h in hops] == [1, 2, 3, 4] and hops[0].avg is not None)
check("콘솔 출력에서 무응답은 '*'", '"*" if r is None' in src["traceroute_core.py"])
check("무응답 hop 의 RTT 칸이 전부 '*' (GUI 표·CSV 공통 함수)", tc.hop_cells(hops[1]) == ["*"] * 4, str(tc.hop_cells(hops[1])))
check("GUI 가 그 함수를 사용", "tc.hop_cells(h)" in src["traceroute_gui.py"])

print("■ 실제 소켓 송신 패킷 확인 (선택)")
try:
    lis = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    lis.bind(("127.0.0.1", 0)); lis.settimeout(0.3)
    t = tc.Tracer("127.0.0.1", timeout=1.0)
    t.sock.sendto(pkt, ("127.0.0.1", 0))
    got = None
    end = time.time() + 1.5
    while time.time() < end and got is None:
        try:
            d, _ = lis.recvfrom(2048)
        except socket.timeout:
            continue
        ihl = (d[0] & 15) * 4
        if d[ihl] == 8 and d[ihl + 4:ihl + 6] == b"\xc0\xde":
            got = d[ihl:]
    t.close(); lis.close()
    check("네트워크로 실제 나간 바이트 = 만든 패킷과 동일", got == pkt, got.hex() if got else "수신 실패")
except Exception as e:
    print(f"  [건너뜀] {e}  (관리자 권한 / 환경 제한)")

print()
print(f"결과: {sum(results)}/{len(results)} 통과" + ("" if all(results) else "  ← FAIL 항목 확인"))
sys.exit(0 if all(results) else 1)
