# -*- coding: utf-8 -*-
"""
라우터 IP 위치를 찾아서 지도에 찍기 위한 모듈 (ICMP 구현이랑은 별개)
인터넷이 안 되면 위치만 빠지고 traceroute는 그대로 됨

- 사설/CGNAT/루프백 IP는 위치가 없으니까 조회 안 함
- 공인 IP는 ip-api.com으로 조회하고 geo_cache.json에 저장해서 재사용
  (라우터 IP가 외부 서비스로 나가니까 GUI에서 끌 수 있게 해둠)
- 두 지점 거리(haversine)로 이론상 최소 RTT 계산
"""
import ipaddress
import json
import math
import os
import urllib.request
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.path.join(HERE, "geo_cache.json")
LAND_PATH = os.path.join(HERE, "world_land.json")

# 광섬유 안에서 빛 속도는 진공의 2/3 정도라서 약 200km/ms
FIBER_KM_PER_MS = 200.0

_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@dataclass
class GeoInfo:
    ip: str
    kind: str = "public"          # public / private / cgnat / loopback / linklocal / unknown
    lat: Optional[float] = None
    lon: Optional[float] = None
    city: str = ""
    country: str = ""
    isp: str = ""
    asn: str = ""

    @property
    def located(self) -> bool:
        return self.lat is not None and self.lon is not None

    @property
    def place(self) -> str:
        if self.kind == "private": return "사설망 (내부)"
        if self.kind == "cgnat": return "통신사 공유망 (CGNAT)"
        if self.kind == "loopback": return "내 컴퓨터"
        if self.kind == "linklocal": return "링크 로컬"
        parts = [p for p in (self.city, self.country) if p]
        return ", ".join(parts) if parts else "위치 불명"


def classify_ip(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if a.is_loopback: return "loopback"
    if a.is_link_local: return "linklocal"
    if a in _CGNAT: return "cgnat"
    if a.is_private: return "private"
    return "public"


# 계산
def haversine_km(lat1, lon1, lat2, lon2) -> float:
    # 지구 위 두 점 사이 최단 거리(km). 지구 반지름 6371km로 계산
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(a)))


def min_rtt_ms(distance_km: float) -> float:
    # 왕복이라서 (거리 / 200) * 2. 실제 케이블은 직선이 아니라서 이 값보다 항상 큼
    return 2 * distance_km / FIBER_KM_PER_MS


# 조회
_cache: Dict[str, dict] = {}


def _load_cache():
    global _cache
    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            _cache = json.load(f)
    except (OSError, ValueError):
        _cache = {}


def _save_cache():
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(_cache, f, ensure_ascii=False)
    except OSError:
        pass


def _from_dict(ip: str, d: dict) -> GeoInfo:
    return GeoInfo(ip=ip, kind="public", lat=d.get("lat"), lon=d.get("lon"), city=d.get("city", ""),
                   country=d.get("country", ""), isp=d.get("isp", ""), asn=d.get("as", ""))


def lookup(ips: List[str], online: bool = True, timeout: float = 4.0) -> Dict[str, GeoInfo]:
    # IP 목록을 주면 {ip: GeoInfo}로 돌려줌. 네트워크가 안 되면 위치 없는 GeoInfo를 줌 (에러는 안 냄)
    if not _cache:
        _load_cache()
    out: Dict[str, GeoInfo] = {}
    todo: List[str] = []
    for ip in dict.fromkeys(ips):
        kind = classify_ip(ip)
        if kind != "public":
            out[ip] = GeoInfo(ip=ip, kind=kind)
        elif ip in _cache:
            out[ip] = _from_dict(ip, _cache[ip])
        else:
            todo.append(ip)
    if todo and online:
        for i in range(0, len(todo), 100):                 # batch는 한 번에 100개까지
            chunk = todo[i:i + 100]
            try:
                body = json.dumps([{"query": ip, "fields": "status,query,lat,lon,city,country,isp,as"}
                                   for ip in chunk]).encode()
                req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    for item in json.load(r):
                        if item.get("status") == "success":
                            _cache[item["query"]] = item
            except Exception:
                break
        _save_cache()
    for ip in todo:
        out[ip] = _from_dict(ip, _cache[ip]) if ip in _cache else GeoInfo(ip=ip, kind="public")
    return out


def my_location(timeout: float = 4.0) -> Optional[Tuple[float, float, str]]:
    # 내 공인 IP 기준 위치 (출발점). 실패하면 None
    try:
        with urllib.request.urlopen("http://ip-api.com/json/?fields=status,lat,lon,city,country",
                                    timeout=timeout) as r:
            d = json.load(r)
        if d.get("status") == "success":
            return d["lat"], d["lon"], f"{d.get('city', '')}, {d.get('country', '')}".strip(", ")
    except Exception:
        pass
    return None


# 지도
def load_land() -> List[List[Tuple[float, float]]]:
    # 세계지도 육지 좌표 (Natural Earth 110m). 파일 없으면 빈 리스트
    try:
        with open(LAND_PATH, "r", encoding="utf-8") as f:
            return [[(x, y) for x, y in poly] for poly in json.load(f)]
    except (OSError, ValueError):
        return []


class MapProjection:
    # 위도/경도를 캔버스 좌표로 바꿔줌 (단순 equirectangular). 경로가 화면에 다 들어오게 확대함

    def __init__(self, width: int, height: int, points: List[Tuple[float, float]], pad: float = 0.18):
        if points:
            lats = [p[0] for p in points]; lons = [p[1] for p in points]
            lat0, lat1, lon0, lon1 = min(lats), max(lats), min(lons), max(lons)
        else:
            lat0, lat1, lon0, lon1 = -55, 80, -180, 180
        dlat = max(lat1 - lat0, 8.0); dlon = max(lon1 - lon0, 8.0)
        lat0 -= dlat * pad; lat1 += dlat * pad; lon0 -= dlon * pad; lon1 += dlon * pad
        # 가로세로 비율 맞춰서 안 찌그러지게
        scale = min(width / (lon1 - lon0), height / (lat1 - lat0))
        cx, cy = (lon0 + lon1) / 2, (lat0 + lat1) / 2
        self.scale, self.cx, self.cy, self.w, self.h = scale, cx, cy, width, height

    def xy(self, lat: float, lon: float) -> Tuple[float, float]:
        return self.w / 2 + (lon - self.cx) * self.scale, self.h / 2 - (lat - self.cy) * self.scale
