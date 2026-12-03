# Traceroute 직접 구현

팀: TEAM17
팀원: 이예준, 김세현

ICMP Echo Request를 직접 만들어서 TTL을 1부터 늘려가며 보내고, 돌아오는 응답으로 경로를 추적하는 프로그램.
패킷 라이브러리는 쓰지 않았고 파이썬 표준 라이브러리만 사용했음.

## 파일

| 파일 | 설명 |
|---|---|
| run.py | 실행 파일. 관리자 권한, 환경 점검, 방화벽 확인까지 하고 GUI를 띄움 |
| traceroute_core.py | 체크섬, 패킷 만들기/해석, 한 패킷 보내고 받기, 경로 추적, 연속 측정 |
| traceroute_gui.py | GUI (탭 4개) |
| geo.py | IP 위치 조회, 거리 계산, 지도 좌표 변환 |
| world_land.json | 세계지도 그리는 데이터 (Natural Earth 110m) |
| test_core.py, test_geo.py | 단위 테스트 |
| check_requirements.py | 안내문 조건을 자동으로 확인해보는 파일 |
| diagnose_ttl.py | Time Exceeded가 안 올 때 원인 찾으려고 만든 진단용 파일 |

## 실행 방법 (Windows)

관리자 권한이 있어야 raw socket을 열 수 있음. 아래처럼 하면 됨.

```
python run.py
```

실행하면 관리자 권한을 요청하고(예 선택), 환경을 점검한 다음 GUI가 뜸.
점검 중에 중간 라우터 응답(Time Exceeded)이 안 오면 방화벽 규칙을 추가할지 물어봄.
(`--remove-rule` 옵션으로 나중에 삭제 가능)

따로 실행하고 싶으면:

```
python test_core.py                    # 단위 테스트
python check_requirements.py           # 안내문 조건 확인
python traceroute_core.py --selftest   # 환경 점검
python traceroute_core.py 8.8.8.8      # 콘솔로 추적
python traceroute_gui.py               # GUI만 실행
```

학교 네트워크에서 ICMP가 막히면 휴대폰 핫스팟으로 해야 함.

## 동작 원리

1. TTL=1로 Echo Request를 보낸다. 첫 라우터가 TTL을 1 줄이면 0이 되니까 패킷을 버리고
   Time Exceeded(Type 11)를 돌려준다. 이때 라우터 IP와 RTT를 알 수 있음.
2. TTL을 2, 3, 4...로 늘려가며 같은 걸 반복한다.
3. 목적지에 도착하면 Echo Reply(Type 0)가 와서 거기서 멈춘다.
4. 응답이 우리 패킷에 대한 건지는 Identifier(0xC0DE)와 Sequence로 확인한다. Time Exceeded는 안에 우리가 보낸 IP 헤더와 ICMP 앞 8바이트가 들어있어서 거기서 꺼낸다.

보내는 패킷 구조:

```
Type(1)  Code(1)  Checksum(2)  Identifier(2)  Sequence(2)  Payload(16)
  8        0      직접 계산      0xC0DE      TTL*10+번호    팀 이름
```

- 체크섬은 RFC 1071 방식이다. 16비트씩 다 더하고, 넘친 올림을 다시 더하고, 마지막에 비트를 뒤집는다.
  체크섬 칸은 0으로 두고 계산한 다음 채운다. 완성된 패킷을 다시 계산하면 0이 나온다.
- Sequence를 TTL*10+번호로 해서 응답의 Sequence만 봐도 몇 번째 hop의 몇 번째 패킷인지 알 수 있다.
- 받은 데이터는 IP 헤더가 앞에 붙어서 오기 때문에 IHL(첫 바이트 아래 4비트) x 4로 헤더 길이를 구해서 건너뛴다.
- RTT는 보내기 직전과 받은 직후의 `time.perf_counter()` 차이를 ms로 바꾼 값이다.
- 응답이 없으면 `*`로 표시한다.

## GUI 기능

- 경로 지도: 라우터 위치를 세계지도에 이어서 보여줌. 사설 IP는 내 위치로 침.
- RTT 분석: hop별 평균/최소/최대 RTT와, 직선거리를 빛(광섬유 200km/ms)으로 왕복했을 때의 이론 최소값을 같이 보여준다. 바로 앞 hop보다 가장 많이 늘어난 구간은 빨간색으로 표시한다.
- 패킷 인스펙터: 패킷마다 보낸 바이트/받은 바이트를 필드별로 색칠해서 보여준다. Identifier(c0 de)와 payload(팀 이름)를 바로 확인할 수 있다.
- 연속 측정: mtr처럼 같은 hop들에 1초마다 계속 보내서 손실률, 평균, 지터(표준편차), 최근 RTT 그래프를 본다.
- 저장/불러오기/재생: 실제 측정 결과를 json으로 저장해뒀다가 나중에 hop을 하나씩 재생한다. 발표장 네트워크가 안 될 때 쓰려고 만들었다.
- CSV 내보내기도 된다.

위치 조회 결과가 RTT와 맞지 않으면 경고를 띄우고 지도에서 점선으로 그린다. 예를 들어 구글 IP가 Mountain View로 나오는데 RTT가 35ms면, 한국-미국 직선거리 기준 이론 최소 RTT(약 90ms)보다 작아서 물리적으로 불가능하다. 그래서 실제 서버는 훨씬 가까이 있다고 판단한다.

## 주의할 점

- 위치 조회는 라우터 IP를 ip-api.com(외부 서비스)으로 보낸다. 위쪽 체크박스로 끌 수 있고, 꺼도 추적은 똑같이 된다.
- IP 위치는 추정이라 틀릴 수 있다.
- RTT가 갑자기 커졌다고 해서 꼭 병목현상은 아니다. 라우터가 ICMP 응답을 늦게 하거나, 갈 때와 올 때 경로가 다를 수 있다.
- 중간에 `*`가 나오는 건 그 장비가 ICMP에 응답을 안 하는 경우라서 정상이다.
- 윈도우에서 Time Exceeded가 안 오면 방화벽 문제일 수 있다.
