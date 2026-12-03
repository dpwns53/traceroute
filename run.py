# -*- coding: utf-8 -*-
"""
실행용 파일. python run.py
"""
import ctypes
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)

RULE_NAME = "Traceroute ICMP Time Exceeded (class project)"
IS_WIN = os.name == "nt"


def pause_and_exit(code=0):
    if IS_WIN and sys.stdin and sys.stdin.isatty():
        input("\n엔터를 누르면 종료합니다.")
    sys.exit(code)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if IS_WIN else os.geteuid() == 0
    except Exception:
        return False


def shell_run(file: str, params: str, verb: str = "open", show: int = 0) -> bool:
    # 윈도우 ShellExecute로 프로그램 실행 (verb가 runas면 관리자 권한 요청)
    r = ctypes.windll.shell32.ShellExecuteW(None, verb, file, params, HERE, show)
    return r > 32


def relaunch_as_admin():
    params = " ".join(f'"{a}"' for a in [os.path.abspath(__file__)] + sys.argv[1:])
    if shell_run(sys.executable, params, verb="runas", show=1):
        sys.exit(0)                                   # 관리자 창에서 이어서 실행됨
    print("관리자 권한 요청이 취소됨. 관리자 권한이 없으면 raw socket을 열 수 없음")
    pause_and_exit(1)


def te_test(tc, targets=("8.8.8.8", "1.1.1.1")) -> str:
    # 결과 3가지
    #   ok      : TTL=1 패킷에 대한 응답(Time Exceeded)이 옴
    #   te_lost : TTL 큰 패킷은 응답이 오는데 작은 TTL 응답만 안 옴
    #   offline : TTL 커도 응답이 없음
    for tgt in targets:
        try:
            t = tc.Tracer(tgt, timeout=1.5)
        except Exception as ex:
            print(f"   ({tgt} 준비 실패: {ex})"); continue
        try:
            small = [t.probe(1, 10 + i) for i in range(2)]
            if any(r.reply for r in small):
                return "ok"
            big = t.probe(64, 640)
            if big.reply:
                return "te_lost"
        finally:
            t.close()
    return "offline"


def add_rule() -> bool:
    return shell_run("netsh", f'advfirewall firewall add rule name="{RULE_NAME}" '
                              f'protocol=icmpv4:11,any dir=in action=allow')


def remove_rule():
    shell_run("netsh", f'advfirewall firewall delete rule name="{RULE_NAME}"')
    time.sleep(1.5)
    print("방화벽 규칙을 삭제했습니다. (원래 없었으면 아무 일도 안 일어남)")


def main():
    args = sys.argv[1:]
    if "--remove-rule" in args:
        if IS_WIN and not is_admin():
            relaunch_as_admin()
        remove_rule(); pause_and_exit(0)

    # 1) 관리자 권한
    if not is_admin():
        if IS_WIN:
            print("관리자 권한이 필요합니다. 뜨는 창에서 예를 눌러주세요.")
            relaunch_as_admin()
        else:
            print("root 권한이 필요합니다. sudo python3 run.py 로 실행하세요."); pause_and_exit(1)

    import traceroute_core as tc

    print("== 환경 점검 ==")
    print("[1] 관리자 권한      : 예")
    try:
        tc._open_raw_socket().close()
        print("[2] raw socket        : 성공")
    except Exception as ex:
        print(f"[2] raw socket        : 실패 ({ex})"); pause_and_exit(1)

    status = te_test(tc)
    if status == "ok":
        print("[3] 경로 추적 응답    : 정상 (Time Exceeded 수신)")
    elif status == "offline":
        print("[3] 경로 추적 응답    : 인터넷 응답 없음. 네트워크 연결이나 ICMP 차단 여부를 확인하세요.")
        print("    GUI는 열리지만 새 추적은 어려울 수 있음. 저장해둔 결과는 불러오기/재생으로 볼 수 있음")
    else:
        print("[3] 경로 추적 응답    : 인터넷은 되는데 중간 라우터의 응답(Time Exceeded)이 안 옵니다.")
        if IS_WIN:
            print("    윈도우 방화벽이 막고 있을 수 있음")
            print(f"    ICMP Time Exceeded 수신을 허용하는 방화벽 규칙({RULE_NAME})을 추가해서 해결해볼 수 있음")
            print("    (나중에 python run.py --remove-rule 로 삭제 가능)")
            ans = "y" if "--yes" in args else input("    규칙을 추가할까요? [Y/n] ").strip().lower() or "y"
            if ans.startswith("y"):
                add_rule(); time.sleep(2.5)
                status = te_test(tc)
                if status == "ok":
                    print("    해결됨. 이제 경로 추적이 됩니다.")
                else:
                    print("    규칙을 추가해도 응답이 안 옴. 아래를 확인해보세요.")
                    print("      - 백신/보안 프로그램 방화벽을 잠깐 끄고 다시 실행")
                    print("      - 휴대폰 핫스팟 같은 다른 네트워크에서 실행 (지금 네트워크가 Time Exceeded를 막을 수 있음)")
        else:
            print("    방화벽(iptables/ufw)이나 네트워크가 ICMP를 막는지 확인하세요.")

    if "--check" in args:
        pause_and_exit(0)
    print("\nGUI를 시작합니다.")
    try:
        import traceroute_gui
        traceroute_gui.App().mainloop()
    except Exception as ex:
        print(f"GUI 실행 중 오류: {ex!r}")
        pause_and_exit(1)


if __name__ == "__main__":
    main()
