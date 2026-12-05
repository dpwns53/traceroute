# -*- coding: utf-8 -*-
"""
탭 4개
  경로 지도 : 라우터 위치를 지도에 이어서 보여줌 + hop 표
  RTT 분석 : hop별 RTT랑 빛의 속도 기준 이론 최소값 비교
  패킷 인스펙터 : 보낸/받은 패킷 바이트를 필드별로 색칠해서 보여줌
  연속 측정 : mtr처럼 같은 경로를 계속 측정해서 손실, 지터 확인
"""
import csv
import dataclasses
import os
import queue
import socket
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

import geo
import traceroute_core as tc

# 색상
BG, PANEL, PANEL2 = "#0f1420", "#171d2e", "#1f2740"
FG, MUTED = "#e6e9f2", "#8a93a8"
ACCENT, RED, GREEN, AMBER, PINK, PURPLE = "#4cc9f0", "#ff5d73", "#5ee6a8", "#ffc857", "#ff8fcb", "#b69cff"
LAND, LAND_EDGE, GRID = "#1c2a3f", "#2d4160", "#18202f"

FIELD_COLORS = {
    "iphdr": "#5c6b8a", "ttl": AMBER, "proto": "#9fb0d0", "src": GREEN, "dst": "#7bd3c0",
    "type": AMBER, "code": "#ff9f6e", "csum": PURPLE, "ident": GREEN, "seq": ACCENT, "payload": PINK,
    "unused": "#6b7690", "inner": "#6b7690", "i_type": "#d6a84a", "i_code": "#d08a5e", "i_csum": "#8f7fd0",
    "i_ident": GREEN, "i_seq": ACCENT, "plain": FG,
}


# 패킷 바이트를 필드별로 나누기 (인스펙터용)
def analyze_packet(data: bytes, sent: bool):
    # 바이트마다 어떤 필드인지 태그를 붙이고, 필드 설명 목록도 만듦
    tags = ["plain"] * len(data)
    fields = []   # (태그, 이름, 값, 설명)

    def mark(a, b, tag, name, val, note=""):
        for i in range(a, min(b, len(data))):
            tags[i] = tag
        fields.append((tag, name, val, note))

    def icmp_fields(o, pre="", t_tag="type"):
        if len(data) < o + 8:
            return
        t, c = data[o], data[o + 1]
        cs = int.from_bytes(data[o + 2:o + 4], "big")
        lab = "원본 " if pre else ""
        mark(o, o + 1, pre + "type", lab + "Type", str(t), tc.describe_icmp(t, c).split(" (")[0])
        mark(o + 1, o + 2, pre + "code", lab + "Code", str(c), "")
        mark(o + 2, o + 4, pre + "csum", lab + "Checksum", f"0x{cs:04X}", "직접 계산한 값" if sent else "")
        if t in (0, 8):
            ident = int.from_bytes(data[o + 4:o + 6], "big"); seq = int.from_bytes(data[o + 6:o + 8], "big")
            mark(o + 4, o + 6, pre + "ident", lab + "Identifier", f"0x{ident:04X}", "과제에서 정해준 값" if ident == 0xC0DE else "")
            mark(o + 6, o + 8, pre + "seq", lab + "Sequence", str(seq), f"hop {seq // 10}, 프로브 {seq % 10}")
        return t

    if sent:
        icmp_fields(0)
        if len(data) > 8:
            mark(8, len(data), "payload", "Payload", repr(data[8:].decode("ascii", "replace")), "팀 이름 16바이트")
        return tags, fields

    # 받은 패킷은 [IP 헤더][ICMP] 순서
    ihl = (data[0] & 0x0F) * 4
    mark(0, 1, "iphdr", "Version/IHL", f"0x{data[0]:02X}", f"IP 헤더 길이 {ihl}바이트")
    mark(1, 8, "iphdr", "ToS·길이·ID·Flags", "", "")
    mark(8, 9, "ttl", "TTL (응답 패킷)", str(data[8]), "응답이 돌아오며 남은 TTL")
    mark(9, 10, "proto", "Protocol", str(data[9]), "1 = ICMP")
    mark(10, 12, "iphdr", "IP Checksum", "", "")
    mark(12, 16, "src", "Source IP", socket.inet_ntoa(data[12:16]), "응답한 라우터/목적지")
    mark(16, 20, "dst", "Destination IP", socket.inet_ntoa(data[16:20]), "내 컴퓨터")
    if ihl > 20:
        mark(20, ihl, "iphdr", "IP Options", "", "")
    t = icmp_fields(ihl)
    if t in (11, 3):
        o = ihl + 8
        mark(ihl + 4, ihl + 8, "unused", "Unused", "", "")
        o = ihl + 8                      # ICMP 에러 헤더가 8바이트고 그 뒤부터 원본 패킷
        if len(data) >= o + 20:
            iihl = (data[o] & 0x0F) * 4
            mark(o, o + iihl, "inner", "원본 IP 헤더", "", "우리가 보낸 패킷의 IP 헤더가 그대로 들어있음")
            icmp_fields(o + iihl, pre="i_")
    elif t == 0 and len(data) > ihl + 8:
        mark(ihl + 8, len(data), "payload", "Payload", repr(data[ihl + 8:].decode("ascii", "replace")), "보낸 데이터를 그대로 돌려줌")
    return tags, fields


# 앱
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"Traceroute - ICMP Echo (Identifier 0x{tc.WATERMARK_ID:04X}, payload '{tc.TEAM_NAME}')")
        self.geometry("1280x800")
        self.minsize(1100, 700)
        self.configure(bg=BG)

        self.q: "queue.Queue" = queue.Queue()
        self.stop_ev = threading.Event()
        self.mon_ev = threading.Event()
        self.mon_thread: Optional[threading.Thread] = None
        self.mon_id = 0
        self.pool = ThreadPoolExecutor(max_workers=6)
        self.tracer: Optional[tc.Tracer] = None
        self.hops: List[tc.HopResult] = []
        self.geos: Dict[str, geo.GeoInfo] = {}
        self.names: Dict[str, str] = {}
        self.my_loc = None            # (위도, 경도, 이름)
        self.host = ""; self.dest_ip = ""
        self.running = False; self.monitoring = False
        self.probe_list: List[tc.ProbeResult] = []
        self.pulse = 0; self.cur_ttl = 0
        self.rows: Dict[int, str] = {}
        self.land = geo.load_land()

        self._style()
        self._build()
        self.after(60, self._poll)
        self.after(50, self._tick)
        self.protocol("WM_DELETE_WINDOW", self._close)

    # 화면 만들기
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, font=("Segoe UI", 10))
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(16, 8), borderwidth=0)
        s.map("TNotebook.Tab", background=[("selected", PANEL2)], foreground=[("selected", ACCENT)])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=26, borderwidth=0)
        s.configure("Treeview.Heading", background=PANEL2, foreground=MUTED, relief="flat", font=("Segoe UI", 9, "bold"))
        s.map("Treeview", background=[("selected", "#2b3a63")])
        s.configure("TButton", background=PANEL2, foreground=FG, padding=(12, 6), borderwidth=0)
        s.map("TButton", background=[("active", "#2b3a63")])
        s.configure("Go.TButton", background=ACCENT, foreground="#08121c", font=("Segoe UI", 10, "bold"))
        s.map("Go.TButton", background=[("active", "#7ddcf5")])
        s.configure("TCheckbutton", background=BG, foreground=MUTED)
        s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG, borderwidth=0)
        s.configure("TSpinbox", fieldbackground=PANEL, foreground=FG, arrowcolor=MUTED, borderwidth=0)

    def _build(self):
        top = tk.Frame(self, bg=BG); top.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(top, text="TRACEROUTE", bg=BG, fg=ACCENT, font=("Segoe UI", 15, "bold")).pack(side="left", padx=(0, 14))
        self.host_var = tk.StringVar(value="google.com")
        e = ttk.Entry(top, textvariable=self.host_var, width=30, font=("Consolas", 11)); e.pack(side="left", ipady=4)
        e.bind("<Return>", lambda _e: self.start())
        self.btn_go = ttk.Button(top, text="▶  추적 시작", style="Go.TButton", command=self.start); self.btn_go.pack(side="left", padx=8)
        self.btn_stop = ttk.Button(top, text="■ 중지", command=self.stop, state="disabled"); self.btn_stop.pack(side="left")
        tk.Label(top, text="프로브/홉", bg=BG, fg=MUTED).pack(side="left", padx=(14, 3))
        self.probes_var = tk.IntVar(value=3)
        ttk.Spinbox(top, from_=1, to=5, width=3, textvariable=self.probes_var).pack(side="left")
        tk.Label(top, text="타임아웃(초)", bg=BG, fg=MUTED).pack(side="left", padx=(10, 3))
        self.timeout_var = tk.DoubleVar(value=1.5)
        ttk.Spinbox(top, from_=0.5, to=5, increment=0.5, width=4, textvariable=self.timeout_var).pack(side="left")
        self.geo_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="위치 조회(ip-api.com)", variable=self.geo_var).pack(side="left", padx=(12, 4))
        self.rcv_var = tk.BooleanVar(value=os.environ.get("TRACE_RCVALL") == "1")
        ttk.Checkbutton(top, text="Windows 호환 수신", variable=self.rcv_var).pack(side="left", padx=4)
        ttk.Button(top, text="CSV", command=self.export_csv).pack(side="right")
        ttk.Button(top, text="불러오기·재생", command=self.load).pack(side="right", padx=6)
        ttk.Button(top, text="저장", command=self.save).pack(side="right")

        self.status = tk.StringVar(value="대기 중. 목적지를 입력하고 시작을 누르세요.")
        tk.Label(self, textvariable=self.status, bg=BG, fg=MUTED, anchor="w", font=("Segoe UI", 10)).pack(fill="x", padx=16)

        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=12, pady=(6, 12))
        self._tab_map(); self._tab_rtt(); self._tab_packets(); self._tab_monitor()

    def _tab_map(self):
        f = tk.Frame(self.nb, bg=BG); self.nb.add(f, text="  경로 지도  ")
        self.map = tk.Canvas(f, bg=BG, highlightthickness=0, height=380)
        self.map.pack(fill="both", expand=True)
        self.map.bind("<Configure>", lambda _e: self.draw_map())
        cols = ("ttl", "ip", "host", "place", "isp", "loss", "last", "avg", "best", "wrst", "jit")
        heads = ("TTL", "IP", "호스트명", "위치", "ISP / AS", "손실", "최근", "평균", "최소", "최대", "지터")
        widths = (45, 120, 210, 170, 210, 55, 65, 65, 65, 65, 60)
        self.tree = ttk.Treeview(f, columns=cols, show="headings", height=9)
        for c, h, w in zip(cols, heads, widths):
            self.tree.heading(c, text=h)
            self.tree.column(c, width=w, anchor="w" if c in ("host", "place", "isp", "ip") else "e")
        self.tree.tag_configure("bad", foreground=RED)
        self.tree.tag_configure("dest", foreground=GREEN)
        self.tree.tag_configure("silent", foreground=MUTED)
        self.tree.pack(fill="x", pady=(6, 0))

    def _tab_rtt(self):
        f = tk.Frame(self.nb, bg=BG); self.nb.add(f, text="  RTT 분석  ")
        self.rtt_cv = tk.Canvas(f, bg=BG, highlightthickness=0)
        self.rtt_cv.pack(fill="both", expand=True)
        self.rtt_cv.bind("<Configure>", lambda _e: self.draw_rtt())
        self.rtt_txt = tk.Label(f, bg=PANEL, fg=FG, justify="left", anchor="nw", wraplength=1150,
                                font=("Segoe UI", 10), padx=14, pady=10)
        self.rtt_txt.pack(fill="x", pady=(6, 0))

    def _tab_packets(self):
        f = tk.Frame(self.nb, bg=BG); self.nb.add(f, text="  패킷 인스펙터  ")
        left = tk.Frame(f, bg=BG); left.pack(side="left", fill="y")
        self.plist = tk.Listbox(left, width=34, bg=PANEL, fg=FG, selectbackground="#2b3a63", activestyle="none",
                                highlightthickness=0, borderwidth=0, font=("Consolas", 10))
        self.plist.pack(fill="y", expand=True); self.plist.bind("<<ListboxSelect>>", lambda _e: self.show_packet())
        right = tk.Frame(f, bg=BG); right.pack(side="left", fill="both", expand=True, padx=(8, 0))
        self.ptxt = tk.Text(right, bg=PANEL, fg=FG, font=("Consolas", 11), borderwidth=0, padx=12, pady=8,
                            height=18, wrap="none", state="disabled", tabs=(230, 400))
        self.ptxt.pack(fill="both", expand=True)
        for tag, col in FIELD_COLORS.items():
            self.ptxt.tag_configure(tag, foreground=col)
        self.ptxt.tag_configure("head", foreground=ACCENT, font=("Segoe UI", 11, "bold"))
        self.ptxt.tag_configure("dim", foreground=MUTED)
        self.ptxt.tag_configure("hl", background="#243a2f")

    def _tab_monitor(self):
        f = tk.Frame(self.nb, bg=BG); self.nb.add(f, text="  연속 측정  ")
        bar = tk.Frame(f, bg=BG); bar.pack(fill="x", pady=(8, 4))
        self.btn_mon = ttk.Button(bar, text="▶ 연속 측정 시작", command=self.toggle_monitor); self.btn_mon.pack(side="left")
        self.mon_info = tk.Label(bar, text="경로 추적이 끝난 뒤 시작할 수 있습니다. 같은 hop 들에 1초 간격으로 계속 프로브를 보내 손실·지터를 봅니다.",
                                 bg=BG, fg=MUTED); self.mon_info.pack(side="left", padx=12)
        self.mon_cv = tk.Canvas(f, bg=BG, highlightthickness=0)
        self.mon_cv.pack(fill="both", expand=True)
        self.mon_cv.bind("<Configure>", lambda _e: self.draw_monitor())

    # 측정 시작/중지
    def start(self):
        if self.running:
            return
        host = self.host_var.get().strip()
        if not host:
            return
        # 입력값은 running 켜기 전에 먼저 읽음 (칸에 글자가 들어있으면 여기서 에러가 나는데,
        # running 을 먼저 켜두면 Go 버튼이 안 풀려서 앱이 멈춘 것처럼 됨)
        try:
            probes = tc.clamp_probes(self.probes_var.get())
            timeout = tc.clamp_timeout(self.timeout_var.get())
            rcv = bool(self.rcv_var.get())
        except (tk.TclError, ValueError):
            messagebox.showwarning("입력 확인", f"프로브 수는 1~{tc.MAX_PROBES}, 타임아웃은 "
                                   f"{tc.MIN_TIMEOUT}~{tc.MAX_TIMEOUT:g}초 사이의 숫자로 입력하세요.")
            return
        self.probes_var.set(probes); self.timeout_var.set(timeout)      # 범위 밖이면 고친 값으로 칸도 바꿈
        self._stop_monitor()
        if self.tracer:
            self.tracer.close(); self.tracer = None
        self._reset()
        self.host = host
        self.running = True
        self.stop_ev.clear()
        self.btn_go.state(["disabled"]); self.btn_stop.state(["!disabled"])
        self.status.set(f"{host} 로 TTL 1 부터 패킷을 보내는 중…")
        if self.geo_var.get():
            self.pool.submit(lambda: self.q.put(("myloc", geo.my_location())))
        threading.Thread(target=self._worker, args=(host, probes, timeout, rcv), daemon=True).start()

    def _worker(self, host, probes, timeout, rcvall=False):
        try:
            self.tracer = tc.Tracer(host, timeout=timeout, rcvall=rcvall)
            self.dest_ip = self.tracer.dest_ip
            self.q.put(("dest", self.dest_ip))
            tc.trace_path(self.tracer,
                          on_hop=lambda h: self.q.put(("hop", h)),
                          on_probe=lambda ttl, p: self.q.put(("probe", ttl)),
                          on_probe_done=lambda r: self.q.put(("pd", r)),
                          stop_event=self.stop_ev, probes=probes)
            self.q.put(("done", None))
        except Exception as ex:
            self.q.put(("error", str(ex)))

    def stop(self):
        self.stop_ev.set()

    def _reset(self):
        self.hops.clear(); self.geos.clear(); self.names.clear(); self.probe_list.clear(); self.rows.clear()
        self.my_loc = None; self.cur_ttl = 0
        self.tree.delete(*self.tree.get_children()); self.plist.delete(0, "end")
        self._set_text(self.ptxt, [])
        self.draw_all()

    def toggle_monitor(self):
        if self.monitoring:
            self._stop_monitor(); return
        if self.running or not self.tracer or not self.hops:
            messagebox.showinfo("연속 측정", "경로 추적이 끝난 뒤에 시작할 수 있습니다."); return
        if self.mon_thread and self.mon_thread.is_alive():
            # 방금 멈춘 스레드가 마지막 패킷을 기다리는 중. 겹치지 않게 잠깐 기다렸다가 다시 누르게 함
            self.mon_info.configure(text="이전 측정을 정리하는 중입니다. 잠시 후 다시 눌러주세요.")
            return
        self.monitoring = True
        self.mon_id += 1; my_id = self.mon_id               # 이번 측정 번호 (늦게 도착한 이전 결과는 버리려고)
        self.mon_ev = threading.Event()                     # 측정마다 새로 만듦. 예전 스레드의 멈춤 신호와 섞이지 않음
        ev = self.mon_ev
        self.btn_mon.configure(text="■ 연속 측정 중지")
        self.mon_info.configure(text="측정 중… 막대는 최근 RTT, 빨간 점은 무응답")
        tr, hops = self.tracer, list(self.hops)

        def run():
            try:
                tc.monitor(tr, hops, lambda ttl, r: self.q.put(("sample", (my_id, ttl, r))), ev, interval=1.0)
            except OSError:         # 추적을 다시 시작해서 소켓이 닫힌 경우
                pass
        self.mon_thread = threading.Thread(target=run, daemon=True)
        self.mon_thread.start()

    def _stop_monitor(self):
        self.mon_ev.set(); self.monitoring = False
        self.mon_id += 1                                    # 이미 큐에 들어간 이전 결과는 무시됨
        self.btn_mon.configure(text="▶ 연속 측정 시작")

    # 스레드에서 온 결과 처리
    def _poll(self):
        dirty = False
        try:
            for _ in range(200):
                kind, v = self.q.get_nowait()
                if kind == "dest":
                    self.dest_ip = v
                elif kind == "probe":
                    self.cur_ttl = v
                    self.status.set(f"TTL={v} 패킷 전송 중, 응답 기다리는 중")
                elif kind == "pd":
                    self.probe_list.append(v); self._add_probe_row(v)
                elif kind == "hop":
                    self._add_hop(v); dirty = True
                elif kind == "geo":
                    self.geos[v.ip] = v; dirty = True
                elif kind == "name":
                    self.names[v[0]] = v[1]; dirty = True
                elif kind == "myloc":
                    if v: self.my_loc = v
                    dirty = True
                elif kind == "sample":
                    mid, ttl, r = v
                    if mid != self.mon_id or not self.monitoring:
                        continue                    # 멈춘 뒤에 늦게 도착한 결과는 버림
                    for h in self.hops:
                        if h.ttl == ttl:
                            h.stats.add(r.rtt)
                            if r.reply and r.reply.src_ip not in h.ips: h.ips.append(r.reply.src_ip)
                            break
                    dirty = True
                elif kind == "done":
                    self._finish()
                elif kind == "error":
                    self.running = False
                    self.btn_go.state(["!disabled"]); self.btn_stop.state(["disabled"])
                    self.status.set("오류: " + v)
                    messagebox.showerror("오류", v)
        except queue.Empty:
            pass
        if dirty:
            self.refresh_table(); self.draw_all()
        self.after(60, self._poll)

    def _add_hop(self, hop: tc.HopResult):
        self.hops.append(hop)
        if hop.ip:
            if self.geo_var.get():
                self.pool.submit(self._geo_job, hop.ip)
            self.pool.submit(self._dns_job, hop.ip)
        else:
            pass
        self.status.set(f"hop {hop.ttl}: {hop.ip or '응답 없음 (*)'}")

    def _geo_job(self, ip):
        self.q.put(("geo", geo.lookup([ip])[ip]))

    def _dns_job(self, ip):
        try:
            self.q.put(("name", (ip, socket.gethostbyaddr(ip)[0])))
        except Exception:
            pass

    def _finish(self):
        self.running = False
        self.btn_go.state(["!disabled"]); self.btn_stop.state(["disabled"])
        done = self.hops and self.hops[-1].reached
        blocked = self.hops and self.hops[-1].blocked
        if not self.hops:
            self.status.set("중지됨")
        elif blocked:
            self.status.set(f"완료: {len(self.hops)} hop 에서 중간 라우터가 '도달 불가(Destination Unreachable)'로 응답해 "
                            f"추적을 멈춤 (목적지 미도착)")
        else:
            self.status.set(f"완료: {len(self.hops)} hop, 목적지 {'도착' if done else '미도착(응답 없음)'}")
        self.cur_ttl = 0

    # 표
    def _row(self, h: tc.HopResult):
        st = h.stats
        g = self.geos.get(h.ip) if h.ip else None
        last, avg, best, wrst = tc.hop_cells(h)          # 무응답이면 전부 '*'
        place = (("⚠ " if self.geo_conflict(h) else "") + g.place) if g else ""
        return (h.ttl, h.ip or "*", self.names.get(h.ip, "") if h.ip else "", place,
                (g.isp if g and g.isp else ""), f"{st.loss:.0f}%", last, avg, best, wrst,
                f"{st.jitter:.1f}" if st.avg is not None else "*")

    def refresh_table(self):
        bn = self.bottleneck_ttl()
        for h in self.hops:
            tags = []
            if h.ip is None: tags.append("silent")
            if h.reached: tags.append("dest")
            if h.ttl == bn: tags.append("bad")
            if h.ttl in self.rows:
                self.tree.item(self.rows[h.ttl], values=self._row(h), tags=tags)
            else:
                self.rows[h.ttl] = self.tree.insert("", "end", values=self._row(h), tags=tags)

    # 분석
    def theo_for(self, h: tc.HopResult):
        # 내 위치에서 이 hop 위치까지 이론상 최소 RTT(ms). 계산 못 하면 None
        g = self.geos.get(h.ip) if h.ip else None
        p = self.hop_pos(h)
        if not (self.my_loc and p and g and g.kind == "public"):
            return None
        return geo.min_rtt_ms(geo.haversine_km(self.my_loc[0], self.my_loc[1], *p))

    def geo_conflict(self, h: tc.HopResult) -> bool:
        # 측정한 최소 RTT가 이론 최소값보다 작으면 위치 조회가 틀린 것 (빛보다 빠를 수는 없으니까)
        # 예: 구글 IP가 Mountain View로 나오는데 실제 서버는 한국 근처에 있는 경우
        t = self.theo_for(h)
        return bool(t and h.stats.best is not None and h.stats.best < t * 0.9)

    def bottleneck_ttl(self) -> Optional[int]:
        # 바로 앞 hop보다 평균 RTT가 제일 많이 늘어난 hop (5ms 이상일 때만)
        prev, best, bt = None, 5.0, None
        for h in self.hops:
            a = h.avg
            if a is None: continue
            if prev is not None and a - prev > best:
                best, bt = a - prev, h.ttl
            prev = a
        return bt

    def hop_pos(self, h: tc.HopResult):
        # 지도 좌표 (위도, 경도). 사설 IP는 내 위치로 침
        if not h.ip: return None
        g = self.geos.get(h.ip)
        if g and g.located: return g.lat, g.lon
        if g and g.kind in ("private", "cgnat", "loopback") and self.my_loc:
            return self.my_loc[0], self.my_loc[1]
        return None

    # 그리기
    def draw_all(self):
        self.draw_map(); self.draw_rtt(); self.draw_monitor()

    def draw_map(self):
        c = self.map; c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50: return
        # 경도 이어붙이기. 도쿄(139)에서 샌프란시스코(-122)로 갈 때 태평양 쪽(238)으로 그려야 짧음
        upos, prev = [], None
        for hp in self.hops:
            p = self.hop_pos(hp)
            if not p: continue
            lat, lon = p
            if prev is not None:
                while lon - prev > 180: lon -= 360
                while lon - prev < -180: lon += 360
            prev = lon
            upos.append((hp, lat, lon))
        pts = [(la, lo) for _h, la, lo in upos] or ([(self.my_loc[0], self.my_loc[1])] if self.my_loc else [])
        proj = geo.MapProjection(w, h, pts)
        for shift in (-360, 0, 360):               # 육지를 좌우로 한 번씩 더 그려서 날짜변경선 넘어도 보이게
            for poly in self.land:
                xy = []
                for lon, lat in poly:
                    xy += list(proj.xy(lat, lon + shift))
                xs = xy[0::2]
                if len(xy) >= 6 and max(xs) >= 0 and min(xs) <= w:
                    c.create_polygon(xy, fill=LAND, outline=LAND_EDGE)
        route = [(hp, proj.xy(la, lo)) for hp, la, lo in upos]
        # 같은 위치(사설망 여러 개 등)는 점 하나로 합침
        flat = []
        for hp, xy in route:
            if flat and abs(flat[-1][1][0] - xy[0]) < 1 and abs(flat[-1][1][1] - xy[1]) < 1:
                flat[-1][0].append(hp); continue
            flat.append(([hp], xy))
        bn = self.bottleneck_ttl()
        conf = [any(self.geo_conflict(x) for x in hs) for hs, _xy in flat]
        for i in range(len(flat) - 1):
            a, b = flat[i][1], flat[i + 1][1]
            if conf[i + 1]:                                   # 위치가 RTT랑 안 맞으면 점선
                c.create_line(*a, *b, fill=AMBER, width=2, dash=(5, 4))
                continue
            col = RED if flat[i + 1][0][0].ttl == bn else ACCENT
            c.create_line(*a, *b, fill=col, width=2, smooth=True)
        for i, (hs, xy) in enumerate(flat):
            last = i == len(flat) - 1 and self.hops and self.hops[-1].reached
            col = AMBER if conf[i] else (GREEN if last else (RED if hs[0].ttl == bn else ACCENT))
            r = 7 if last else 5
            if hs[0].ttl == self.cur_ttl or (hs[-1].ttl == len(self.hops) and self.running):
                rr = r + 4 + (self.pulse % 20) * 0.5
                c.create_oval(xy[0] - rr, xy[1] - rr, xy[0] + rr, xy[1] + rr, outline=col)
            c.create_oval(xy[0] - r, xy[1] - r, xy[0] + r, xy[1] + r, fill=col, outline=BG, width=2)
            label = f"{hs[0].ttl}" if len(hs) == 1 else f"{hs[0].ttl}–{hs[-1].ttl}"
            g = self.geos.get(hs[-1].ip)
            sub = g.city if g and g.city else ""
            dy = 9 + (i % 2) * 13                  # 라벨 안 겹치게 번갈아 위로 올림
            c.create_text(xy[0] + 9, xy[1] - dy, text=("⚠ " if conf[i] else "") + label + (f" {sub}" if sub else ""),
                          anchor="sw", fill=AMBER if conf[i] else FG,
                          font=("Segoe UI", 9, "bold"))
        if not flat:
            msg = ("위치 정보가 아직 없습니다. 표에서 hop 은 확인할 수 있어요." if self.hops else
                   "추적을 시작하면 라우터 위치가 지도에 연결됩니다.")
            c.create_text(w / 2, h / 2, text=msg, fill=MUTED, font=("Segoe UI", 12))
        c.create_text(12, h - 10, anchor="sw", fill=MUTED, font=("Segoe UI", 8),
                      text="위치는 IP 기반 추정이라 틀릴 수 있음 · 노랑 점선(⚠) = 측정 RTT 가 빛의 속도 한계보다 작아 위치가 모순인 구간 · 지도: Natural Earth")

    def draw_rtt(self):
        c = self.rtt_cv; c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        data = [x for x in self.hops if x.avg is not None]
        if w < 100 or not data:
            c.create_text(w / 2, max(h, 40) / 2, text="측정 결과가 있으면 hop 별 RTT 가 여기에 표시됩니다.", fill=MUTED,
                          font=("Segoe UI", 12))
            self.rtt_txt.configure(text="")
            return
        # 이론 최소 RTT = 직선거리 / 광섬유 속도
        theo = {}
        if self.my_loc:
            for x in data:
                p = self.hop_pos(x)
                g = self.geos.get(x.ip)
                if p and g and g.kind == "public":
                    theo[x.ttl] = geo.min_rtt_ms(geo.haversine_km(self.my_loc[0], self.my_loc[1], *p))
        vmax = max([x.avg for x in data] + [x.stats.worst or 0 for x in data] + list(theo.values())) * 1.15
        L, R, T, B = 52, 20, 24, 44
        pw, ph = w - L - R, h - T - B
        for i in range(5):
            y = T + ph * i / 4
            c.create_line(L, y, w - R, y, fill=GRID)
            c.create_text(L - 6, y, text=f"{vmax * (1 - i / 4):.0f}", anchor="e", fill=MUTED, font=("Segoe UI", 8))
        c.create_text(8, T - 12, text="RTT (ms)", anchor="w", fill=MUTED, font=("Segoe UI", 9))
        bn = self.bottleneck_ttl()
        n = len(data); slot = pw / max(n, 1); bw = min(slot * 0.6, 46)
        for i, x in enumerate(data):
            cx = L + slot * (i + 0.5)
            y0 = T + ph
            col = RED if x.ttl == bn else (GREEN if x.reached else ACCENT)
            c.create_rectangle(cx - bw / 2, y0 - ph * x.avg / vmax, cx + bw / 2, y0, fill=col, outline="")
            if x.stats.best is not None and x.stats.worst is not None:       # 최소~최대 선
                a, b = y0 - ph * x.stats.worst / vmax, y0 - ph * x.stats.best / vmax
                c.create_line(cx, a, cx, b, fill=FG, width=1)
                c.create_line(cx - 4, a, cx + 4, a, fill=FG)
            c.create_text(cx, y0 - ph * x.avg / vmax - 8, text=f"{x.avg:.1f}" if x.avg >= 10 else f"{x.avg:.2f}",
                          fill=FG, font=("Segoe UI", 8))
            c.create_text(cx, y0 + 12, text=str(x.ttl), fill=MUTED, font=("Segoe UI", 9))
            if x.ttl in theo:
                ty = y0 - ph * theo[x.ttl] / vmax
                c.create_polygon(cx, ty - 6, cx + 6, ty, cx, ty + 6, cx - 6, ty, fill=AMBER, outline=BG)
        c.create_text(L, h - 10, anchor="w", fill=MUTED, font=("Segoe UI", 8),
                      text="막대=평균 RTT   │ 선=최소~최대   ◆ 노랑=빛의 속도(광섬유 200km/ms)로 직선 왕복했을 때의 이론 최소값   빨강=직전 hop 대비 가장 크게 늘어난 구간")
        # 아래 설명 문구
        lines = []
        if bn:
            hb = next(x for x in self.hops if x.ttl == bn)
            prev = [x for x in self.hops if x.ttl < bn and x.avg is not None][-1]
            lines.append(f"지연이 가장 크게 늘어난 구간: hop {prev.ttl} -> hop {bn}  (+{hb.avg - prev.avg:.1f} ms)"
                         + (f"  [{self.geos[hb.ip].place}]" if hb.ip in self.geos else ""))
            lines.append("  주의: 라우터는 ICMP 응답 우선순위를 낮추거나 왕복 경로가 비대칭일 수 있어, 숫자가 커졌다고 해서 반드시 병목은 아닙니다.")
        else:
            lines.append("5ms 이상 크게 늘어난 구간은 없음")
        bad = [x for x in self.hops if self.geo_conflict(x)]
        if bad:
            x = bad[0]; tt = self.theo_for(x)
            lines.append(f"⚠ hop {', '.join(str(b.ttl) for b in bad)}: 위치가 '{self.geos[x.ip].place}' 로 나오는데 최소 RTT {x.stats.best:.1f} ms 는 "
                         f"그 거리의 이론 최소값 {tt:.0f} ms 보다 작음. 빛보다 빠를 수는 없으니 실제 서버는 훨씬 가까이 있다는 뜻 "
                         f"(IP 위치 DB 가 등록지를 알려주거나 Anycast). 지도에서는 점선으로 표시한다.")
        ratios = [(x.ttl, x.avg / theo[x.ttl]) for x in data if x.ttl in theo and theo[x.ttl] > 1 and not self.geo_conflict(x)]
        if ratios:
            t, r = ratios[-1]
            lines.append(f"마지막 위치 확인 hop({t})의 실제 RTT는 이론 최소값의 약 {r:.1f}배 (케이블이 직선이 아니고 장비 처리 시간도 있어서)")
        elif not self.my_loc:
            lines.append("위치 조회가 꺼져 있거나 실패해서 이론 최소값 비교는 못 함")
        self.rtt_txt.configure(text="\n".join(lines))

    def draw_monitor(self):
        c = self.mon_cv; c.delete("all")
        w = c.winfo_width()
        if w < 100: return
        if not self.hops:
            c.create_text(w / 2, 60, text="경로 추적 후 연속 측정을 시작하세요.", fill=MUTED, font=("Segoe UI", 12)); return
        heads = [("TTL", 10), ("IP", 50), ("손실", 200), ("평균", 265), ("최소", 335), ("최대", 405), ("지터", 475), ("최근 RTT 기록 (막대)", 560)]
        for t, x in heads:
            c.create_text(x, 12, text=t, anchor="w", fill=MUTED, font=("Segoe UI", 9, "bold"))
        row_h = 26; hist_w = max(w - 580, 120)
        top_val = max([max([v for v in x.stats.history if v is not None] or [1]) for x in self.hops] + [1])
        for i, x in enumerate(self.hops):
            y = 30 + i * row_h
            st = x.stats
            if i % 2 == 0: c.create_rectangle(0, y - 2, w, y + row_h - 4, fill=PANEL, outline="")
            lc = RED if st.loss >= 50 else (AMBER if st.loss > 0 else FG)
            fv = lambda v: "-" if v is None else f"{v:.1f}"
            for txt, xx, col in ((str(x.ttl), 10, FG), (x.ip or "*", 50, FG), (f"{st.loss:.0f}%", 200, lc),
                                 (fv(st.avg), 265, FG), (fv(st.best), 335, FG), (fv(st.worst), 405, FG),
                                 (f"{st.jitter:.1f}", 475, AMBER if st.jitter > 10 else FG)):
                c.create_text(xx, y + 8, text=txt, anchor="w", fill=col, font=("Consolas", 10))
            hist = list(st.history)[-60:]
            bw = hist_w / 60
            top_val = max([v for v in hist if v is not None] or [1]) * 1.1     # hop마다 따로 스케일 (안 그러면 작은 값은 납작해 보임)
            for j, v in enumerate(hist):
                xx = 560 + j * bw
                if v is None:
                    c.create_oval(xx, y + 14, xx + max(bw - 1, 2), y + 18, fill=RED, outline="")
                else:
                    hh = max(2, 18 * v / top_val)
                    c.create_rectangle(xx, y + 18 - hh, xx + max(bw - 1, 1), y + 18, fill=ACCENT, outline="")

    # 패킷 인스펙터
    def _add_probe_row(self, r: tc.ProbeResult):
        src = r.reply.src_ip if r.reply else "*"
        rtt = f"{r.rtt:6.1f}ms" if r.rtt is not None else "   timeout"
        self.plist.insert("end", f"TTL {r.ttl:>2} #{r.seq % 10}  {src:<15}{rtt}")
        if self.plist.size() == 1:
            self.plist.selection_set(0); self.show_packet()

    def _set_text(self, widget, parts):
        widget.configure(state="normal"); widget.delete("1.0", "end")
        for text, tag in parts:
            widget.insert("end", text, tag)
        widget.configure(state="disabled")

    def _dump(self, data: bytes, tags, parts):
        for off in range(0, len(data), 16):
            parts.append((f"{off:04x}  ", "dim"))
            for i in range(off, min(off + 16, len(data))):
                parts.append((f"{data[i]:02x} ", tags[i]))
            parts.append(("   " * (16 - min(16, len(data) - off)) + " ", "dim"))
            parts.append(("".join(chr(b) if 32 <= b < 127 else "." for b in data[off:off + 16]) + "\n", "dim"))

    def show_packet(self):
        sel = self.plist.curselection()
        if not sel or sel[0] >= len(self.probe_list): return
        r = self.probe_list[sel[0]]
        parts = []
        parts.append((f"▶ 보낸 패킷   (TTL={r.ttl}, ICMP {len(r.sent)}바이트, IP 헤더는 OS가 붙임)\n", "head"))
        tg, fl = analyze_packet(r.sent, True)
        self._dump(r.sent, tg, parts); self._fields(fl, parts)
        parts.append(("\n", "dim"))
        if r.recv:
            rp = r.reply
            parts.append((f"◀ 받은 패킷   ({len(r.recv)}바이트, RTT {r.rtt:.2f} ms)  {tc.describe_icmp(rp.icmp_type, rp.icmp_code)}\n", "head"))
            tg, fl = analyze_packet(r.recv, False)
            self._dump(r.recv, tg, parts); self._fields(fl, parts)
            if rp.icmp_type == 11:
                parts.append(("\n정리: 라우터가 TTL을 1 줄였더니 0이 돼서 패킷을 버리고, 원본 IP 헤더 + ICMP 앞 8바이트를 담아서 알려줌.\n"
                              "       그 안의 Identifier/Sequence로 우리 패킷에 대한 응답인지 확인함.\n", "dim"))
        else:
            parts.append(("◀ 응답 없음 (timeout). 라우터가 ICMP를 막았거나 응답이 늦거나 사라짐\n", "head"))
        self._set_text(self.ptxt, parts)

    def _fields(self, fields, parts):
        parts.append(("\n", "dim"))
        for tag, name, val, note in fields:
            parts.append(("■ ", tag))
            parts.append((f"{name}\t", "plain"))      # 한글 때문에 폭이 달라서 탭으로 열 맞춤
            parts.append((f"{val}\t", tag))
            parts.append((f"{note}\n", "dim"))

    # 저장 / 불러오기 / CSV
    def save(self):
        if not self.hops:
            messagebox.showinfo("저장", "저장할 결과가 없습니다."); return
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("traceroute session", "*.json")],
                                         initialfile=f"trace_{self.host or 'result'}.json")
        if p:
            extra = {"geo": {ip: dataclasses.asdict(g) for ip, g in self.geos.items()}, "names": self.names,
                     "my_loc": list(self.my_loc) if self.my_loc else None}
            tc.save_session(p, self.host, self.dest_ip, self.hops, extra)
            self.status.set(f"저장됨: {p}")

    def load(self):
        p = filedialog.askopenfilename(filetypes=[("traceroute session", "*.json")])
        if not p: return
        try:
            d = tc.load_session(p)
        except Exception as ex:
            messagebox.showerror("불러오기 실패", str(ex)); return
        self._stop_monitor(); self.stop_ev.set()
        self._reset()
        self.host, self.dest_ip = d["host"], d["dest_ip"]
        self.host_var.set(self.host)
        ex = d.get("extra", {})
        self.geos = {ip: geo.GeoInfo(**g) for ip, g in ex.get("geo", {}).items()}
        self.names = dict(ex.get("names", {}))
        ml = ex.get("my_loc"); self.my_loc = tuple(ml) if ml else None
        self.status.set(f"재생 중: {p}  (저장된 실제 측정 결과, {d.get('saved_at', '')})")
        self._replay(list(d["hops_objs"]), 0)

    def _replay(self, hops, i):
        if i >= len(hops):
            self.status.set(self.status.get().replace("재생 중", "재생 완료")); self.cur_ttl = 0
            self.refresh_table(); self.draw_all(); return
        h = hops[i]
        for pr in h.probes:
            self.probe_list.append(pr); self._add_probe_row(pr)
        self.hops.append(h); self.cur_ttl = h.ttl
        self.refresh_table(); self.draw_all()
        self.after(450, lambda: self._replay(hops, i + 1))

    def export_csv(self):
        if not self.hops: return
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not p: return
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["ttl", "ip", "hostname", "place", "isp", "loss%", "last", "avg", "best", "worst", "jitter"])
            for h in self.hops:
                w.writerow(self._row(h))

    # 애니메이션 / 종료
    def _tick(self):
        self.pulse += 1
        if self.running or self.cur_ttl:
            self.draw_map()
        elif self.monitoring and self.pulse % 10 == 0:
            self.refresh_table(); self.draw_monitor(); self.draw_rtt()
        self.after(50, self._tick)

    def _close(self):
        self.stop_ev.set(); self.mon_ev.set()
        try:
            if self.tracer: self.tracer.close()
        except Exception:
            pass
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
