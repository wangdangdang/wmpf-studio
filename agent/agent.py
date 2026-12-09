#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WMPF Debugger Studio - 注入代理

由 Node 控制台以子进程方式拉起，通过 stdin/stdout 的 JSON 行通信。
这么做是为了绕开 frida-node 的原生模块编译（依赖 GitHub 预编译包）。

协议：
  stdout  {"event":"hello","pid":...,"version":...}
          {"event":"log","level":"info","message":"..."}
          {"event":"config","source":"file|auto","config":{...}}
          {"event":"ready"}
          {"event":"script","payload":...}
          {"event":"error","message":"..."}
          {"event":"exit"}
  stdin   {"cmd":"stop"}

用法：
  python agent.py --root <project> --hook frida/hook.js --debug-port 9421 [--auto-detect]
"""

import argparse
import json
import os
import re
import sys
import threading
import time

import frida

# 强制 UTF-8，避免 Windows 管道下按 GBK 输出
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


def emit(obj):
    # Windows 下 Python 的 stdout 默认是 GBK，直接写 UTF-8 字节，避免 Node 侧解码乱码
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    sys.stdout.buffer.write(line.encode("utf-8"))
    sys.stdout.buffer.flush()


def log(level, message):
    emit({"event": "log", "level": level, "message": str(message)})


def pick_wmpf(device):
    """复刻 platform/win32.ts：找 WeChatAppEx.exe，取被最多子进程引用的那个父进程。"""
    processes = device.enumerate_processes(scope="metadata")
    wmpf = [p for p in processes if p.name == "WeChatAppEx.exe"]
    if not wmpf:
        raise RuntimeError("没有找到 WeChatAppEx.exe，请先打开微信并随便点开一个小程序")

    counts = {}
    for p in wmpf:
        ppid = int((p.parameters or {}).get("ppid", 0) or 0)
        if ppid:
            counts[ppid] = counts.get(ppid, 0) + 1
    if not counts:
        # 少数 frida 版本拿不到 ppid，退化为取启动最早（pid 最小）的那个
        target_pid = min(p.pid for p in wmpf)
    else:
        target_pid = max(counts.items(), key=lambda kv: kv[1])[0]

    target = next((p for p in processes if p.pid == target_pid), None)
    if target is None:
        raise RuntimeError("没有找到 WMPF 浏览器主进程")

    version = runtime_version(target)
    if not version:
        # 只有部分 WeChatAppEx 进程带 --flue-runtime-dir（渲染进程不带）。
        # 版本是整个 WMPF runtime 的属性，从任意一个能解析出来的进程取都行，
        # 但注入目标仍然用 target，不换 pid。
        for proc in wmpf:
            version = runtime_version(proc)
            if version:
                break

    if not version:
        # 拿不到版本号不算致命：config 缺失会走自动探测，hook.js 对 0 也按新版 flue.dll 处理
        log("warn", "[frida] 无法从路径解析 WMPF 版本，改走自动探测")
    return target.pid, version


def runtime_version(proc):
    """从进程参数里的 --flue-runtime-dir 解析 WMPF 版本，解析不到返回 0。"""
    params = proc.parameters or {}
    argv = params.get("argv") or []
    runtime_dir = next((a for a in argv if a.startswith("--flue-runtime-dir")), None)
    path = runtime_dir or params.get("path") or ""
    if not path:
        return 0
    # 去掉用户目录前缀：否则 C:\Users\<用户名>\... 会把用户名当成版本号
    path = re.sub(r"(?i)^[a-z]:\\users\\[^\\]+", "", path)
    numbers = [n for n in re.findall(r"\d+", path) if 4 <= len(n) <= 6]
    return int(numbers[-1]) if numbers else 0



def build_proxy_only_source(hook_path):
    """
    从 hook.js 里截出「只做改道」的部分，给网络子进程用。

    主进程那份 hook 里还包含 OnLoadStart / CDP 过滤器等偏移 patch，
    这些和网络子进程毫无关系，往里面塞反而可能踩到不存在的地址把网络服务搞崩
    （网络进程一崩，小程序直接断网）。所以这里只挑 proxy 相关的那一段。
    """
    with open(hook_path, "r", encoding="utf-8") as f:
        source = f.read()

    begin = source.find("// ── 抓包：把小程序进程的 connect()")
    end = source.find("const main = () => {")
    if begin < 0 or end < 0:
        # 兜底：结构对不上就整体加载（至少功能不丢）
        return source
    return source[begin:end] + "\ninstallProxyRedirect();\n"


def run_detector(session, root):
    detector_path = os.path.join(root, "frida", "autodetect", "%s.js" % sys.platform)
    if sys.platform == "win32":
        detector_path = os.path.join(root, "frida", "autodetect", "win32.js")
    elif sys.platform == "darwin":
        detector_path = os.path.join(root, "frida", "autodetect", "darwin.js")
    else:
        detector_path = os.path.join(root, "frida", "autodetect", "linux.js")

    with open(detector_path, "r", encoding="utf-8") as f:
        source = f.read()

    script = session.create_script(source)
    done = threading.Event()
    result = {"config": None, "error": None}

    def on_message(message, data):
        if message.get("type") == "error":
            result["error"] = message.get("description") or "detector error"
            done.set()
            return
        payload = message.get("payload") or {}
        if payload.get("type") == "wmpf-offsets":
            result["config"] = payload.get("config")
            done.set()
        elif payload.get("type") == "wmpf-offsets-error":
            result["error"] = payload.get("error") or "unknown"
            done.set()

    script.on("message", on_message)
    script.load()
    if not done.wait(60):
        script.unload()
        raise RuntimeError("自动探测超时（60s）")
    script.unload()

    if result["error"]:
        raise RuntimeError("自动探测失败: %s" % result["error"])
    return result["config"]



def version_from_modules(session):
    """进程参数拿不到版本时，从 flue.dll 的路径里解析（.../RadiumWMPF/26318/...）。"""
    probe = session.create_script(
        "const m = Process.enumerateModules().filter(x => /flue\\.dll$/i.test(x.path))[0];"
        "send(m ? m.path : '');"
    )
    got = {"path": ""}

    def on_message(message, data):
        if message.get("type") == "send":
            got["path"] = message.get("payload") or ""

    probe.on("message", on_message)
    probe.load()
    for _ in range(60):
        if got["path"]:
            break
        time.sleep(0.1)
    try:
        probe.unload()
    except Exception:
        pass

    path = re.sub(r"(?i)^[a-z]:\\users\\[^\\]+", "", got["path"] or "")
    numbers = [n for n in re.findall(r"\d+", path) if 4 <= len(n) <= 6]
    return int(numbers[-1]) if numbers else 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--hook", required=True)
    parser.add_argument("--debug-port", type=int, default=9421)
    parser.add_argument("--auto-detect", action="store_true")
    parser.add_argument("--force-auto", action="store_true")
    args = parser.parse_args()

    log("info", "[agent] root=%s hook=%s" % (args.root, args.hook))

    session = None
    try:
        device = frida.get_local_device()
        pid, version = pick_wmpf(device)
        session = device.attach(pid)
        log("info", "[frida] 已附加")

        if not version:
            version = version_from_modules(session)
            if version:
                log("info", "[frida] 从 flue.dll 路径解析出版本 %s" % version)

        emit({"event": "hello", "pid": pid, "version": version})
        log("info", "[frida] 命中 WeChatAppEx.exe pid=%s，WMPF 版本 %s" % (pid, version))

        config_path = os.path.join(
            args.root, "frida", "config", "win32", "addresses.%s.json" % version
        )
        if sys.platform == "darwin":
            config_path = os.path.join(
                args.root, "frida", "config", "darwin", "addresses.%s.json" % version
            )

        log("info", "[frida] 配置路径 %s" % config_path)

        config = None
        source_kind = "file"
        if os.path.isfile(config_path) and not args.force_auto:
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    config = json.load(f)
                if not isinstance(config, dict) or "LoadStartHookOffset" not in config:
                    raise ValueError("配置缺少必要字段")
                # 自动探测生成的文件 / 老的缓存文件可能没有 Version 字段。
                # hook.js 靠它决定基准模块(flue.dll vs WeChatAppEx.exe), 缺了会拿错模块。
                config.setdefault("Version", version)
                log("info", "[frida] 使用版本配置 %s" % os.path.basename(config_path))
            except Exception as e:
                log("warn", "[frida] 配置文件无效（%s），改为自动探测" % e)
                config = None

        if config is None:
            log("info", "[frida] 没有可用配置，开始自动探测偏移（可能需要几十秒）…")
            config = run_detector(session, args.root)
            source_kind = "auto"
            # 探测结果本身不带 Version, 显式补上, 免得缓存文件缺字段再次踩坑
            if isinstance(config, dict):
                config.setdefault("Version", version)
            log("info", "[frida] 自动探测成功 (WMPF %s)" % version)
            try:
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f, ensure_ascii=False, indent=4)
                log("info", "[frida] 已缓存配置 %s" % os.path.basename(config_path))
            except Exception as e:
                log("warn", "[frida] 配置缓存失败: %s" % e)

        emit({"event": "config", "source": source_kind, "config": config})

        with open(args.hook, "r", encoding="utf-8") as f:
            hook_source = f.read()
        hook_source = hook_source.replace(
            'const websocketUrl = "ws://localhost:9421";',
            'const websocketUrl = "ws://localhost:%d";' % args.debug_port,
        )
        hook_source = hook_source.replace("@@CONFIG@@", json.dumps(config))

        # 只给网络进程用的精简脚本：它们不需要也不该执行 OnLoadStart / CDP 的 patch，
        # 否则会往非 UI 进程里写无关的内存偏移，风险大于收益。
        proxy_only_source = build_proxy_only_source(args.hook)

        def on_message(message, data):
            if message.get("type") == "error":
                log("error", "[frida] %s" % message.get("description", "script error"))
                return
            emit({"event": "script", "payload": message.get("payload")})

        def on_proxy_message(message, data):
            if message.get("type") == "error":
                log("error", "[proxy] %s" % message.get("description", "script error"))
                return
            emit({"event": "script", "payload": message.get("payload")})

        script = session.create_script(hook_source)
        script.on("message", on_message)
        script.load()

        # 抓包开关是内存态：开关开着时若又补注入新进程，新脚本默认是关的，
        # 这里记住当前开关状态，对每个新脚本重放一次，避免「抓包开着但新进程没改道」。
        proxy_lock = threading.Lock()
        proxy_state = {"enabled": False, "port": 0}
        scripts = [script]

        # ------------------------------------------------------------------
        # Chromium 的网络栈跑在独立进程里（--utility-sub-type=network.mojom.NetworkService），
        # 真正发起 connect/ConnectEx 的是它，不是主进程。只注入主进程的话，
        # hook 挂得再全也一条流量抓不到 —— 这是「开关开了但 Burp 里空的」的直接原因。
        # 所以额外把网络进程（和直接用 socket 的 flue.mojom.ILinkServiceHost）一起挂上。
        # ------------------------------------------------------------------
        NETWORK_MARKERS = (
            "network.mojom.NetworkService",
            "flue.mojom.ILinkServiceHost",
        )
        net_procs: dict = {}

        def _win_cmdline():
            """
            frida 的 enumerate_processes(scope="metadata") 在部分 Windows 上返回的 argv 是空的，
            这时直接问系统要命令行，否则永远匹配不到网络进程。
            用 wmic 优先（快、无需转义），退化到 PowerShell。
            """
            result = {}
            if sys.platform != "win32":
                return result
            try:
                import subprocess as _sp

                flags = getattr(_sp, "CREATE_NO_WINDOW", 0)
                raw = ""
                # wmic：输出 "CommandLine|ParentProcessId|ProcessId"，字段顺序固定好解析
                try:
                    out = _sp.run(
                        ["wmic", "process", "where", "name='WeChatAppEx.exe'", "get",
                         "CommandLine,ParentProcessId,ProcessId", "/format:csv"],
                        capture_output=True, text=True, timeout=20, creationflags=flags,
                    )
                    raw = out.stdout or ""
                except Exception:
                    raw = ""

                if raw.strip():
                    for line in raw.splitlines():
                        line = line.strip()
                        if not line or line.lower().startswith("node"):
                            continue
                        # CSV: Node,CommandLine,ParentProcessId,ProcessId
                        parts = line.split(",")
                        if len(parts) < 4:
                            continue
                        proc_id = parts[-1].strip()
                        ppid = parts[-2].strip()
                        cmd = ",".join(parts[1:-2])
                        if proc_id.isdigit():
                            result[int(proc_id)] = (int(ppid) if ppid.isdigit() else 0, cmd)
                    if result:
                        return result

                # PowerShell 兜底
                ps = (
                    "Get-CimInstance Win32_Process -Filter \"Name='WeChatAppEx.exe'\" | "
                    "Select-Object ProcessId,ParentProcessId,CommandLine | ConvertTo-Json -Compress"
                )
                out = _sp.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                    capture_output=True, text=True, timeout=25, creationflags=flags,
                )
                text = (out.stdout or "").strip()
                if text:
                    data = json.loads(text)
                    if isinstance(data, dict):
                        data = [data]
                    for item in data:
                        pid_v = int(item.get("ProcessId") or 0)
                        if pid_v:
                            result[pid_v] = (
                                int(item.get("ParentProcessId") or 0),
                                item.get("CommandLine") or "",
                            )
            except Exception as e:
                log("warn", "[proxy] 读取命令行失败: %s" % e)
            return result

        def inject_network_procs():
            try:
                procs = device.enumerate_processes(scope="metadata")
            except Exception as e:
                log("warn", "[proxy] 枚举进程失败: %s" % e)
                return
            candidates = []
            for proc in procs:
                if proc.name != "WeChatAppEx.exe" or proc.pid in net_procs or proc.pid == pid:
                    continue
                params = proc.parameters or {}
                argv = params.get("argv") or []
                joined = " ".join(argv) if argv else ""
                ppid = int(params.get("ppid") or 0)
                candidates.append((proc.pid, ppid, joined))
            log("debug", "[proxy] 扫到 %d 个候选子进程（主进程 pid=%s）" % (len(candidates), pid))

            # frida 没给 argv 时，用系统查询补齐
            if not any(joined for _, _, joined in candidates):
                cmd_map = _win_cmdline()
                log("debug", "[proxy] 系统查询返回 %d 条命令行" % len(cmd_map))
                candidates = [
                    (p, cmd_map.get(p, (pp, ""))[0] or pp, cmd_map.get(p, (pp, ""))[1] or joined)
                    for p, pp, joined in candidates
                ]

            for proc_pid, ppid, joined in candidates:
                if proc_pid in net_procs:
                    continue
                # 只处理属于同一个 WMPF 实例的子进程
                if ppid and ppid != int(pid):
                    log("debug", "[proxy] 跳过 pid=%s（ppid=%s 不属于 %s）" % (proc_pid, ppid, pid))
                    continue
                if not any(m in joined for m in NETWORK_MARKERS):
                    log("debug", "[proxy] 跳过 pid=%s（不是网络进程）%s" % (proc_pid, joined[:80]))
                    continue
                try:
                    sub_session = device.attach(proc_pid)
                    sub_script = sub_session.create_script(proxy_only_source)
                    sub_script.on("message", on_proxy_message)
                    sub_script.load()
                    net_procs[proc_pid] = (sub_session, sub_script)
                    register_script(sub_script)
                    log("info", "[proxy] 已注入网络进程 pid=%s %s" % (
                        proc_pid, "ILink" if "ILinkServiceHost" in joined else "NetworkService"))
                except Exception as e:
                    log("warn", "[proxy] 注入网络进程 pid=%s 失败: %s" % (proc_pid, e))

        def post_proxy(target, enabled, port):
            try:
                target.post({"type": "proxy", "enabled": bool(enabled), "port": int(port or 0)})
                return True
            except Exception as e:
                log("error", "[proxy] 下发失败: %s" % e)
                return False

        def register_script(new_script):
            with proxy_lock:
                scripts.append(new_script)
                if proxy_state["enabled"]:
                    post_proxy(new_script, True, proxy_state["port"])

        log("info", "[frida] hook 已注入，等待小程序连接…")
        emit({"event": "ready"})

        stop_event = threading.Event()

        def reader():
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    cmd = json.loads(line)
                except Exception:
                    continue
                if cmd.get("cmd") == "stop":
                    break
                if cmd.get("cmd") == "proxy":
                    # 抓包开关：hook.js 里的 recv 负责改 proxyState
                    enabled = bool(cmd.get("enabled"))
                    try:
                        port = int(cmd.get("port") or 0)
                    except Exception:
                        port = 0
                    with proxy_lock:
                        proxy_state["enabled"] = enabled
                        if port:
                            proxy_state["port"] = port
                        targets = list(scripts)
                    ok_count = 0
                    for target in targets:
                        if post_proxy(target, enabled, proxy_state["port"]):
                            ok_count += 1
                    if enabled:
                        # 真正走网络的是子进程，每次开启都补扫一遍（可能刚新建）
                        inject_network_procs()
                        with proxy_lock:
                            extra = len([s for s in scripts if s not in targets])
                        log("info", "[proxy] 已下发开启 → %d 个进程（新增 %d 个网络进程）" % (
                            ok_count, extra))
                    else:
                        log("info", "[proxy] 已下发关闭 → %d 个进程" % ok_count)
                    continue
            stop_event.set()

        threading.Thread(target=reader, daemon=True).start()
        stop_event.wait()
    except Exception as e:
        emit({"event": "error", "message": str(e)})
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        emit({"event": "exit"})


if __name__ == "__main__":
    main()
