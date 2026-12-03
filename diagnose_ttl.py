# -*- coding: utf-8 -*-
"""
TTL 작은 패킷의 응답(Time Exceeded)이 왜 안 오는지 확인하려고 만든 진단용 파일
    python diagnose_ttl.py           (기본 8.8.8.8)
    python diagnose_ttl.py 1.1.1.1

수신 방식 3가지로 TTL 1~3 패킷을 보내고, 2초 동안 들어온 ICMP를 전부 출력함
  A: 내 IP에 bind (traceroute 코드랑 같은 방식)
  B: bind 안 함
  C: bind + SIO_RCVALL (윈도우 호환 모드)
"""
import os
import socket
import sys
import time

import traceroute_core as tc

target = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
dest = socket.gethostbyname(target)
local = tc._local_ip_for(dest)
print(f"목적지 {dest} / 내 IP {local} / 팀 {tc.TEAM_NAME!r}\n")


def run(mode: str):
    print(f"=== 모드 {mode} ===")
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    try:
        if mode in ("A", "C"):
            s.bind((local, 0))
        if mode == "C":
            if os.name != "nt":
                print("  (윈도우 전용이라 건너뜀)"); return 0
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        mine = 0
        for ttl in (1, 2, 3):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            pkt = tc.build_echo_request(ttl * 10, tc.make_payload(tc.TEAM_NAME))
            s.sendto(pkt, (dest, 0))
            t0 = time.perf_counter(); got = 0
            while time.perf_counter() - t0 < 2.0:
                s.settimeout(max(0.01, 2.0 - (time.perf_counter() - t0)))
                try:
                    data, addr = s.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError as ex:
                    print(f"  TTL={ttl}  recv 오류: {ex!r}"); continue
                if len(data) < 20 or data[9] != 1:
                    continue                                   # ICMP 아니면 무시
                ihl = (data[0] & 15) * 4
                t, c = data[ihl], data[ihl + 1]
                if t == 8:
                    continue                                   # 내가 보낸 요청이 그대로 보이는 경우
                r = tc.parse_reply(data)
                ok = bool(r and r.ident == tc.WATERMARK_ID and r.seq == ttl * 10)
                mine += ok; got += 1
                print(f"  TTL={ttl}  from {socket.inet_ntoa(data[12:16]):<15} type={t:<2} code={c:<2} "
                      f"{'<- 내 패킷에 대한 응답' if ok else '(내 것 아님/해석 불가)'}  {tc.describe_icmp(t, c)}")
            if got == 0:
                print(f"  TTL={ttl}  2초 동안 수신된 ICMP 없음")
        return mine
    finally:
        s.close()


results = {m: run(m) for m in "ABC"}
print("\n=== 결과 ===")
for m, name in (("A", "bind(현재 방식)"), ("B", "bind 없음"), ("C", "bind + SIO_RCVALL")):
    print(f"  {m} {name:<20}: 내 패킷 응답 {results[m]}개")
if results["A"] > 0:
    print("-> A 방식은 동작함. 그래도 traceroute가 안 되면 다른 원인이니 위 출력을 확인")
elif results["B"] > 0 or results["C"] > 0:
    print("-> A는 안 되고 다른 방식은 됨. C가 되면 --rcvall 옵션으로 해결")
else:
    print("-> 어떤 방식으로도 Time Exceeded가 안 옴. 방화벽/백신/네트워크가 막고 있을 수 있음\n"
          "   (확인용) 같은 네트워크에서 tracert 결과랑 비교해보기. 제출 코드에는 넣으면 안 됨")
