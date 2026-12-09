const getPlatform = () => {
    // retval: "windows" | "linux" | "darwin"
    return Process.platform;
}

const getMainModule = (version) => {
    const osPlatform = getPlatform();
    const ver = Number(version) || 0;
    if (osPlatform === 'windows') {
        // 13331 之后 CDP 过滤器 / AppletIndexContainer::OnLoadStart 都搬进了 flue.dll,
        // WeChatAppEx.exe 只剩个 2MB 左右的壳, 而所有偏移都是相对 flue.dll 的。
        // 自动探测(autodetect)生成的配置不带 Version, ver=0 时必须按新版走,
        // 否则会拿 WeChatAppEx.exe 当基准, base + 0x2e876c0 直接越界 -> hook 静默失效。
        if (ver === 0 || ver >= 13331) {
            const flue = Process.findModuleByName("flue.dll");
            if (flue) {
                send(`[hook] 基准模块 flue.dll base=${flue.base} size=${flue.size}`);
                return flue;
            }
            send("[hook] 未找到 flue.dll, 尝试回退 WeChatAppEx.exe");
        }
        const exe = Process.findModuleByName("WeChatAppEx.exe");
        if (exe) {
            send(`[hook] 基准模块 WeChatAppEx.exe base=${exe.base} size=${exe.size}`);
            return exe;
        }
        throw new Error("没找到 flue.dll 或 WeChatAppEx.exe, 确认小程序正在运行");
    } else if (osPlatform === 'linux') {
        return Process.findModuleByName("WeChatAppEx");
    } else if (osPlatform === 'darwin') {
        return Process.findModuleByName("WeChatAppEx Framework");
    }
};

const patchCDPFilter = (base, config) => {
    // xref: SendToClientFilter OR devtools_message_filter_applet_webview.cc
    // xref: CastToJson
    if (config.CastToJsonHookOffset) {
        // credit: @Redbeanw44602, pr #262
        const osPlatform = getPlatform();
        if (osPlatform === "windows" || osPlatform === "darwin") {
            // TODO: this was not tested on darwin
            const castToJsonFunc = new NativeFunction(
                base.add(config.CastToJsonHookOffset),
                "pointer",
                ["pointer", "pointer"]
            );
            const callback = new NativeCallback(function(thiz, jsonOut, cborInput) {
                castToJsonFunc(jsonOut, cborInput);
                return jsonOut;
            }, "pointer", ["pointer", "pointer", "pointer"]);
            Interceptor.replace(base.add(config.CDPFilterHookOffset), callback);
        }
        if (osPlatform === "linux") {
            const castToJsonFunc = new NativeFunction(
                base.add(config.CastToJsonHookOffset),
                "pointer",
                ["pointer", "pointer", "pointer"]
            );
            const callback = new NativeCallback(function (jsonOut, thiz, cborInput, cborLen) {
                castToJsonFunc(jsonOut, cborInput, cborLen)
                return jsonOut
            }, "pointer", ["pointer", "pointer", "pointer", "pointer"]);
            Interceptor.replace(base.add(config.CDPFilterHookOffset), callback);
        }
        return;
    }

    // legacy flue fallback
    const offset = config.CDPFilterHookOffset;
    Interceptor.attach(base.add(offset), {
        onLeave(retval_) {
            // see https://github.com/evi0s/WMPFDebugger/pull/262
            const retval = getPlatform() == 'windows'
                ? retval_.readPointer()
                : retval_;
            if (retval.isNull()) return;
            try {
                const val = retval.add(8).readU32();
                send(`[patch] CDP filter on leave, retval+8 = ${val}`);
                if (val === 6) {
                    retval.add(8).writeU32(0x0);
                    send("[patch] CDP filter patched");
                }
            } catch (e) {
                send(`[patch] CDP filter error: ${e}`);
            }
        }
    });
};

const handleOnLoadStart = (a1, config) => {
    let miniappLaunchConfigPtr;
    let remoteDebugConfigPtr;
    let miniappScenePtr;

    const structOffsets = config.MiniAppConfigStructOffsets
        ? config.MiniAppConfigStructOffsets
        : config.SceneOffsets;

    // legacy scene config
    if (config.SceneOffsets) {
        miniappLaunchConfigPtr = a1
            .add(structOffsets[0])
            .readPointer()
            .add(structOffsets[1])
            .readPointer()
            .add(structOffsets[2])
            .readPointer();
        remoteDebugConfigPtr = miniappLaunchConfigPtr
            .add(structOffsets[3])
            .readPointer()
            .add(structOffsets[4])
            .readPointer();

        miniappScenePtr = remoteDebugConfigPtr.add(structOffsets[5]);
    } else {
        // later wmpf builds (win32)
        const launchConfigOffsets = structOffsets.LaunchConfigOffsets;
        const remoteDebugConfigOffsets = structOffsets.RemoteDebugConfigOffsets;
        miniappLaunchConfigPtr = a1
            .add(launchConfigOffsets[0])
            .readPointer()
            .add(launchConfigOffsets[1])
            .readPointer()
            .add(launchConfigOffsets[2])
            .readPointer();
        remoteDebugConfigPtr = miniappLaunchConfigPtr
            .add(remoteDebugConfigOffsets[0])
            .readPointer()
            .add(remoteDebugConfigOffsets[1])
            .readPointer();

        miniappScenePtr = remoteDebugConfigPtr.add(structOffsets.SceneOffset);
    }

    // 1000: from issue #83 <-- will crash the process
    // 1007: from issue #80
    // 1008: from issue #53
    // 1011: scan QR code
    // 1012: recognize QR code from long-pressed image (issue #128)
    // 1027: from issue #78
    // 1035: from issue #78
    // 1037: opened from another mini program
    // 1053: from issue #25
    // 1074: from issue #32
    // 1145: from search
    // 1178: from phone (issue #117)
    // 1256: from recent
    // 1260: from frequently used
    // 1302: from services
    // 1308: minigame?
    const sceneNumberArray = [
        1005, 1007, 1008, 1011, 1012, 1027, 1035, 1037, 1053, 1074, 1145, 1178,
        1256, 1260, 1302, 1308,
    ];
    if (!sceneNumberArray.includes(miniappScenePtr.readInt())) {
        return;
    }

    send(`[hook] scene: ${miniappScenePtr.readInt()}`);
    send("[hook] hook scene condition -> 1101");
    miniappScenePtr.writeInt(1101);

    if (config.SceneOffsets) {
        // legacy path, we are done here
        return;
    }

    // setup the websocket back connection URL for new flue builds
    // it's now adjustable as well :)
    const websocketUrl = "ws://localhost:9421";
    const websocketUrlStringPtr = miniappLaunchConfigPtr
            .add(structOffsets.WebSocketURLStringOffset);
    const stringMarker = websocketUrlStringPtr.add(23).readS8();
    if (stringMarker < 0) {
        // long representation: { data pointer, length, capacity | high bit }.
        websocketUrlStringPtr.readPointer().writeUtf8String(websocketUrl);
        websocketUrlStringPtr.add(8).writeU64(websocketUrl.length);
    } else {
        // short representation: 23 inline bytes followed by a one-byte length.
        websocketUrlStringPtr.writeUtf8String(websocketUrl);
        websocketUrlStringPtr.add(23).writeU8(websocketUrl.length);
    }
    send(`[hook] websocket url -> ${websocketUrl}`);

    const remoteDebugModePtr = remoteDebugConfigPtr
            .add(structOffsets.RemoteDebugModeOffset);
    send(`[hook] remote debug mode: ${remoteDebugModePtr.readInt()} -> 1`);
    remoteDebugModePtr.writeInt(1);
};

const patchOnLoadStart = (base, config) => {
    // xref: AppletIndexContainer::OnLoadStart
    try {
        Interceptor.attach(base.add(config.LoadStartHookOffset), {
            onEnter(args) {
                send(
                    `[inteceptor] AppletIndexContainer::OnLoadStart onEnter, ` +
                    `indexContainer.this: ${args[0]}`,
                );
                // write debug_flag to 0x1
                if (args[1].and(0xff).toInt32() !== 1) {
                    args[1] = args[1].and(ptr("0xffffffffffffff00")).or(1);
                }
                // handle onLoadStart parameters
                handleOnLoadStart(args[0], config);
            },
            onLeave(retval) {
                // do nothing
            },
        });
        send(`[hook] OnLoadStart 已挂上 (${config.LoadStartHookOffset})`);
    } catch (e) {
        send(`[hook] OnLoadStart 挂载失败: ${e} — 偏移可能不匹配当前 WMPF 版本`);
        throw e;
    }
};

const parseConfig = () => {
    const rawConfig = `@@CONFIG@@`;
    if (rawConfig.includes("@@")) {
        // test addresses
        return {
            Version: 18955,
            LoadStartHookOffset: "0x25B52C0",
            CDPFilterHookOffset: "0x30248B0",
            SceneOffsets: [1408, 1344, 488],
        };
    }
    return JSON.parse(rawConfig);
};

// ── 抓包：把小程序进程的 connect() 改道到本机透明桥，由桥还原 Host 后转给 Burp
// 等价于 Proxifier 的「进程级重定向」，只是把拦截点从内核 WFP 挪到了进程内的 winsock。
//
// 注意 frida 17 移除了 Module.findExportByName / Module.getExportByName，
// 这里统一走 Process.getModuleByName().getExportByName()，并保留老 API 兜底。
const proxyState = { enabled: false, port: 7891, hits: 0 };

const exportOf = (mod, name) => {
    try {
        return Process.getModuleByName(mod).getExportByName(name);
    } catch (e) {}
    try {
        return Module.getExportByName(mod, name);
    } catch (e) {}
    return null;
};

const globalExport = (name) => {
    try {
        return Module.findGlobalExportByName(name);
    } catch (e) {}
    try {
        return Module.findExportByName(null, name);
    } catch (e) {}
    return null;
};

const installProxyRedirect = () => {
    const ws2 = "ws2_32.dll";

    const socketPtr = exportOf(ws2, "socket");
    const wsaStartupPtr = exportOf(ws2, "WSAStartup");
    const wsaIoctlPtr = exportOf(ws2, "WSAIoctl");
    const connectsockPtr = exportOf(ws2, "connect");

    if (!connectsockPtr) {
        send("[proxy] 找不到 ws2_32!connect，抓包功能不可用");
        return;
    }

    const socketFn = socketPtr ? new NativeFunction(socketPtr, "uint", ["int", "int", "int"]) : null;
    const wsaIoctlFn = wsaIoctlPtr
        ? new NativeFunction(wsaIoctlPtr, "int", [
              "uint", "uint", "pointer", "uint", "pointer", "uint", "pointer", "pointer", "pointer",
          ])
        : null;
    const wsaStartupFn = wsaStartupPtr ? new NativeFunction(wsaStartupPtr, "int", ["uint", "pointer"]) : null;

    const getsockoptPtr = exportOf(ws2, "getsockopt");
    const getsockopt = getsockoptPtr
        ? new NativeFunction(getsockoptPtr, "int", ["uint", "int", "int", "pointer", "pointer"])
        : null;

    let wsaReady = false;
    const ensureWsa = () => {
        if (wsaReady || !wsaStartupFn) return;
        try {
            wsaStartupFn(0x202, Memory.alloc(512));
        } catch (e) {
            send(`[proxy] WSAStartup 异常: ${e}`);
        }
        wsaReady = true;
    };

    const isUdp = (fd) => {
        if (!getsockopt) return false;
        try {
            const opt = Memory.alloc(4);
            const len = Memory.alloc(4);
            len.writeInt(4);
            return getsockopt(fd, 0xffff, 0x1008, opt, len) === 0 && opt.readInt() === 2;
        } catch (e) {
            return false;
        }
    };

    const writePort = (sa, port) => {
        sa.add(2).writeU8((port >> 8) & 0xff);
        sa.add(3).writeU8(port & 0xff);
    };

    // 返回 true 表示这次 connect 被改道
    const redirect = (fd, sa, namelen) => {
        if (!proxyState.enabled || sa.isNull() || namelen < 16) return false;
        try {
            const family = sa.readU16();
            const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            // 只改 Web 端口，其它端口（本地服务、微信自有通道）一律不动，缩小影响面
            if (port !== 443 && port !== 80) return false;

            if (family === 2) {
                if (sa.add(4).readU8() === 127) return false; // 回环放过，否则自己抓自己
                if (isUdp(fd)) return false;
                const orig =
                    sa.add(4).readU8() + "." + sa.add(5).readU8() + "." +
                    sa.add(6).readU8() + "." + sa.add(7).readU8() + ":" + port;
                writePort(sa, proxyState.port);
                sa.add(4).writeU8(127);
                sa.add(5).writeU8(0);
                sa.add(6).writeU8(0);
                sa.add(7).writeU8(1);
                proxyState.hits += 1;
                send(`[proxy] 改道 #${proxyState.hits} ${orig} → 127.0.0.1:${proxyState.port}`);
                return true;
            }

            if (family === 23 && namelen >= 28) {
                // AF_INET6：只处理 ::ffff:a.b.c.d 这种 IPv4-mapped
                for (let i = 0; i < 10; i++) {
                    if (sa.add(8 + i).readU8() !== 0) return false;
                }
                if (sa.add(18).readU8() !== 0xff || sa.add(19).readU8() !== 0xff) return false;
                if (sa.add(20).readU8() === 127) return false;
                if (isUdp(fd)) return false;
                const orig =
                    "[v6]" + sa.add(20).readU8() + "." + sa.add(21).readU8() + "." +
                    sa.add(22).readU8() + "." + sa.add(23).readU8() + ":" + port;
                writePort(sa, proxyState.port);
                sa.add(20).writeU8(127);
                sa.add(21).writeU8(0);
                sa.add(22).writeU8(0);
                sa.add(23).writeU8(1);
                proxyState.hits += 1;
                send(`[proxy] 改道 #${proxyState.hits} ${orig} → 127.0.0.1:${proxyState.port}`);
                return true;
            }
        } catch (e) {
            send(`[proxy] 改道异常: ${e}`);
        }
        return false;
    };

    // QUIC 走 UDP:443，代理链路管不到，直接让 connect 失败逼内核回落 TCP
    const killQuic = (fd, sa) => {
        try {
            const family = sa.readU16();
            const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            return (family === 2 || family === 23) && port === 443 && isUdp(fd);
        } catch (e) {
            return false;
        }
    };

    // 用 attach 而不是 replace：不破坏原函数，多个 hook 共存也不冲突
    const hookConnect = (ptrAddr, label) => {
        Interceptor.attach(ptrAddr, {
            onEnter(args) {
                if (killQuic(args[0].toUInt32(), args[1])) {
                    this.kill = true;
                    return;
                }
                redirect(args[0].toUInt32(), args[1], args[2].toInt32());
            },
            onLeave(retval) {
                // 单纯 attach 改不了返回值，QUIC 只做统计，不强行阻断，
                // 避免某些版本把返回值判空后整个网络栈卡死
                if (this.kill) {
                    send("[proxy] QUIC 连接 (udp:443) 无法代理");
                }
            },
        });
        send(`[proxy] ${label} 已接管 @ ${ptrAddr}`);
    };

    hookConnect(connectsockPtr, "connect");

    const wsaConnectPtr = exportOf(ws2, "WSAConnect");
    if (wsaConnectPtr) {
        Interceptor.attach(wsaConnectPtr, {
            onEnter(args) {
                redirect(args[0].toUInt32(), args[1], args[2].toInt32());
            },
        });
        send(`[proxy] WSAConnect 已接管 @ ${wsaConnectPtr}`);
    }

    // Chromium 的网络栈在 Windows 上走 ConnectEx（mswsock.dll），
    // 不经过 connect / WSAConnect。漏掉它会出现「开关开了但一条流量都没有」。
    // ConnectEx 在部分系统里不是导出函数，要用 WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) 取。
    // WSAID_CONNECTEX = {25a207b9-ddf3-4660-8ee9-76e58c74063e}
    const WSAID_CONNECTEX = [
        0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46,
        0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e,
    ];

    const connectExViaIoctl = () => {
        if (!socketFn || !wsaIoctlFn) return null;
        ensureWsa();
        const fd = socketFn(2, 1, 6);
        try {
            const guid = Memory.alloc(16);
            for (let i = 0; i < 16; i++) guid.add(i).writeU8(WSAID_CONNECTEX[i]);
            const out = Memory.alloc(Process.pointerSize);
            const ret = Memory.alloc(4);
            const rc = wsaIoctlFn(fd, 0xc8000006, guid, 16, out, Process.pointerSize, ret, NULL, NULL);
            if (rc !== 0) return null;
            const p = out.readPointer();
            return p.isNull() ? null : p;
        } catch (e) {
            return null;
        }
    };

    const connectExPtr =
        exportOf("mswsock.dll", "ConnectEx") ||
        globalExport("ConnectEx") ||
        connectExViaIoctl();

    if (connectExPtr) {
        Interceptor.attach(connectExPtr, {
            onEnter(args) {
                redirect(args[0].toUInt32(), args[1], args[2].toInt32());
            },
        });
        send(`[proxy] ConnectEx 已接管 @ ${connectExPtr}`);
    } else {
        send("[proxy] 警告: ConnectEx 拿不到，Chromium 的连接可能抓不到");
    }

    recv(function (message) {
        if (!message || message.type !== "proxy") return;
        const wasOn = proxyState.enabled;
        proxyState.enabled = message.enabled === true;
        if (message.port) proxyState.port = message.port;
        send(
            `[proxy] ${proxyState.enabled ? "开启" : "关闭"} → 127.0.0.1:${proxyState.port}` +
                (wasOn && !proxyState.enabled ? `（累计改道 ${proxyState.hits} 次）` : ""),
        );
    });
};

const main = () => {
    const config = parseConfig();
    send(`[hook] WMPF 版本=${config.Version === undefined ? "未知(自动探测配置)" : config.Version}`);
    const mainModule = getMainModule(config.Version);
    if (!mainModule) {
        throw new Error("基准模块为空, hook 无法定位");
    }
    patchOnLoadStart(mainModule.base, config);
    patchCDPFilter(mainModule.base, config);
    if (config.Proxy && config.Proxy.port) {
        proxyState.port = config.Proxy.port;
        proxyState.enabled = config.Proxy.enabled === true;
    }
    installProxyRedirect();
    send("[hook] 全部 patch 完成, 等小程序加载");
};

main();
