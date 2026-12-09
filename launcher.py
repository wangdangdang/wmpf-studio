import ctypes
import os
import socket
import subprocess
import sys
import time
import webbrowser

PORT = 63000
URL = "http://127.0.0.1:%d" % PORT


def base_dir():
    # Nuitka onefile：进程运行在解压后的临时目录，__compiled__.containing_dir 才是原始 exe 目录
    compiled = globals().get("__compiled__")
    if compiled is not None:
        return compiled.containing_dir
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def fail(message):
    try:
        with open(os.path.join(base_dir(), "launcher-error.txt"), "w", encoding="utf-8") as f:
            f.write(message)
    except Exception:
        pass
    ctypes.windll.user32.MessageBoxW(0, message, "WMPF Studio", 0x10)


def port_open(port, timeout=0.25):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def tail(path, lines=15):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return "".join(f.readlines()[-lines:]).strip()
    except Exception:
        return ""


def main():
    base = base_dir()
    node = os.path.join(base, "node.exe")
    app = os.path.join(base, "app.cjs")
    log = os.path.join(base, "server.log")

    # 已经在跑（比如上次双击没关）：直接开浏览器，别再起第二个去抢端口
    if port_open(PORT):
        webbrowser.open(URL)
        return

    if not (os.path.isfile(node) and os.path.isfile(app)):
        fail("缺少 node.exe 或 app.cjs。\n\n当前目录：%s\nnode.exe：%s\napp.cjs：%s"
             % (base, os.path.isfile(node), os.path.isfile(app)))
        return

    flags = 0x08000000  # CREATE_NO_WINDOW
    try:
        output = open(log, "w", encoding="utf-8", errors="replace")
    except Exception:
        output = subprocess.DEVNULL

    proc = subprocess.Popen([node, app], cwd=base, creationflags=flags,
                            stdout=output, stderr=subprocess.STDOUT)

    # 等端口起来，最多 15 秒；进程提前退出说明启动失败，把原因捞出来弹窗
    for _ in range(60):
        if port_open(PORT):
            webbrowser.open(URL)
            return
        if proc.poll() is not None:
            break
        time.sleep(0.25)

    if proc.poll() is None:
        fail("已启动但 %ds 内没监听 %d 端口。\n\n日志：%s" % (15, PORT, log))
        return

    detail = tail(log) or "（没有输出，node.exe 可能被拦截或损坏）"
    fail("启动失败，退出码 %s。\n\n日志 %s：\n%s" % (proc.returncode, log, detail))


if __name__ == "__main__":
    main()
