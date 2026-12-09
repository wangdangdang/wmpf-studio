/**
 * 透明桥：把小程序进程改道过来的 TCP 连接，还原成标准代理请求交给 Burp。
 *
 * 小程序进程里的 hook 把 connect() 的目标改成本机端口，留下的是「裸 TCP + 已知 IP」，
 * 域名信息在 TCP 里是没有的，所以这里要从流量本身把 Host 捞回来：
 *   - TLS：读 ClientHello 的 SNI
 *   - 明文 HTTP：读请求行和 Host 头
 *
 * 拿到 Host 之后分两种走法：
 *   1. 业务域名 → 向 Burp 发 CONNECT，隧道里原样转发，解密在 Burp 里做
 *   2. 微信自家域名 / Burp 不可用 → 直连目标，绝不让小程序因为抓包而掉线
 *
 * 本模块不碰证书、不做 TLS 终结 —— 只做「还原 + 转发 + 兜底」。
 */
import net from "node:net";

export type BridgeSession = {
    id: number;
    host: string;
    port: number;
    proto: "https" | "http" | "unknown";
    mode: "burp" | "direct";
    note: string | null;
    startedAt: number;
    bytesUp: number;
    bytesDown: number;
    closed: boolean;
    error: string | null;
    /** 读不到 SNI 时用来兜底直连的原始对端地址 */
    peer?: string;
    /** 首包样本大小，便于在界面上判断「为什么没识别出来」 */
    headBytes?: number;
};

export type BridgeOptions = {
    listenPort: number;
    upstreamHost: string;
    upstreamPort: number;
    bypass?: string[];
};

export type BridgeStatus = {
    running: boolean;
    listenPort: number;
    upstream: string;
    bypass: string[];
    sessions: BridgeSession[];
    total: number;
    errors: number;
};

const MAX_SESSIONS = 200;
const MAX_HEAD = 64 * 1024;

/**
 * 这些域名不进 Burp，直接放行：
 * 它们是微信自己的长连接/控制通道，一旦被代理掐掉，小程序会立刻掉线。
 */
export const DEFAULT_BYPASS = [
    "weixin.qq.com",
    "wx.qq.com",
    "wechat.com",
    "weixinbridge.com",
    "servicewechat.com",
    "wechatapp.net",
    "qq.com",
    "tencent.com",
    "tencent-cloud.com",
    "myqcloud.com",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "qcloud.com",
    "weiyun.com",
];

/**
 * 小程序/微信有大量非标准 TLS 流量（典型是 mmtls），ClientHello 里根本没有 SNI。
 * 这种情况下靠域名已经判断不了「能不能代理」，只能按 IP 直连兜底 —— 宁可这条抓不到，
 * 也不能让小程序因为它而为了一条连接卡死或掉线。
 */
const HEAD_TIMEOUT = 6000;

export function shouldBypass(host: string, list: string[]): boolean {
    const target = host.toLowerCase();
    return list.some((item) => {
        const suffix = item.toLowerCase();
        return target === suffix || target.endsWith("." + suffix);
    });
}

/** 从 TLS ClientHello 里取 SNI，取不到返回 null（IP 直连、非 TLS 等情况）。 */
export function parseSni(buf: Buffer): string | null {
    try {
        if (buf.length < 5 + 4) return null;
        if (buf[0] !== 0x16) return null; // handshake
        let p = 5; // 跳过 record header
        if (buf[p] !== 0x01) return null; // client_hello
        p += 4; // handshake type + length(3)
        p += 2; // client_version
        p += 32; // random
        p += 1 + buf[p]; // session_id
        p += 2 + buf.readUInt16BE(p); // cipher_suites
        p += 1 + buf[p]; // compression_methods
        if (p + 2 > buf.length) return null;
        p += 2; // extensions length

        while (p + 4 <= buf.length) {
            const type = buf.readUInt16BE(p);
            const len = buf.readUInt16BE(p + 2);
            p += 4;
            if (p + len > buf.length) break;
            if (type === 0x0000) {
                let q = p + 2; // 跳过 list length
                while (q + 3 <= p + len) {
                    const nameType = buf[q];
                    const nameLen = buf.readUInt16BE(q + 1);
                    q += 3;
                    if (nameType === 0 && q + nameLen <= p + len) {
                        return buf.subarray(q, q + nameLen).toString("ascii");
                    }
                    q += nameLen;
                }
            }
            p += len;
        }
        return null;
    } catch {
        return null;
    }
}

/** 从明文 HTTP 请求头里取 Host，并把请求行改成绝对 URI（Burp 当代理时才认）。 */
export function rewriteHttpHead(head: string): { host: string | null; head: string } {
    const lines = head.split("\r\n");
    const first = lines[0] ?? "";
    let host = null as string | null;

    for (const line of lines.slice(1)) {
        const m = /^host:\s*(.+)$/i.exec(line);
        if (m) {
            host = m[1].trim();
            break;
        }
    }
    if (!host) return { host: null, head };

    const parts = first.split(" ");
    if (parts.length >= 3 && parts[1].startsWith("/")) {
        parts[1] = `http://${host}${parts[1]}`;
        lines[0] = parts.join(" ");
    }
    return { host, head: lines.join("\r\n") };
}

export class TransparentBridge {
    private server: net.Server | null = null;
    private sessions: BridgeSession[] = [];
    private seq = 0;
    private total = 0;
    private errors = 0;
    private options: (BridgeOptions & { bypass: string[] }) | null = null;
    onChange: (() => void) | null = null;

    get running() {
        return this.server !== null;
    }

    status(): BridgeStatus {
        return {
            running: this.running,
            listenPort: this.options?.listenPort ?? 0,
            upstream: this.options ? `${this.options.upstreamHost}:${this.options.upstreamPort}` : "",
            bypass: this.options?.bypass ?? DEFAULT_BYPASS,
            sessions: this.sessions.slice(-MAX_SESSIONS),
            total: this.total,
            errors: this.errors,
        };
    }

    async start(options: BridgeOptions): Promise<BridgeStatus> {
        if (this.server) await this.stop();
        this.options = { ...options, bypass: options.bypass ?? DEFAULT_BYPASS };

        const server = net.createServer((socket) => this.handle(socket));
        await new Promise<void>((resolve, reject) => {
            server.once("error", reject);
            server.listen(options.listenPort, "127.0.0.1", () => {
                server.removeListener("error", reject);
                resolve();
            });
        });

        this.server = server;
        server.on("error", () => {
            this.errors += 1;
            this.onChange?.();
        });
        this.onChange?.();
        return this.status();
    }

    async stop(): Promise<void> {
        const server = this.server;
        this.server = null;
        if (server) {
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
        this.onChange?.();
    }

    private handle(client: net.Socket) {
        // hook 把 connect 的目标改写成 127.0.0.1:桥端口，域名和原始 IP 都丢了，
        // 这里能拿到的只剩对端地址。读不到 SNI 的长连接（微信 mmtls 之类）就用它兜底直连。
        const peerIp = (client.remoteAddress ?? "").replace(/^::ffff:/, "");
        const peerPort = client.remotePort ?? 0;

        const session: BridgeSession = {
            id: ++this.seq,
            host: "",
            port: 0,
            proto: "unknown",
            mode: "burp",
            note: null,
            startedAt: Date.now(),
            bytesUp: 0,
            bytesDown: 0,
            closed: false,
            error: null,
        };
        this.total += 1;
        this.sessions.push(session);
        if (this.sessions.length > MAX_SESSIONS * 2) {
            this.sessions = this.sessions.slice(-MAX_SESSIONS);
        }
        this.onChange?.();

        let head: Buffer = Buffer.alloc(0);
        let phase: "head" | "tunnel" = "head";
        // 每次重新拨号(含 Burp 失败改直连)都 +1，旧连接的回调凭它失效
        let generation = 0;

        const finish = (error?: string) => {
            if (error && !session.error) session.error = error;
            session.closed = true;
            if (error) this.errors += 1;
            this.onChange?.();
        };

        const abort = (message: string) => {
            if (phase !== "head") return finish(message);
            phase = "tunnel";
            if (!session.host) session.host = "(未识别)";
            finish(message);
            client.destroy();
        };

        // 兜底直连：把已经收到的首包原样追加过去，客户端无感。
        // 这是「读不到 SNI」的必经之路 —— 微信 mmtls 首包没有域名，代理不了，但不代理也得能通。
        const passthrough = (reason: string) => {
            clearTimeout(headTimer);
            if (phase !== "head") return;
            if (!peerIp || !peerPort) {
                abort(reason);
                return;
            }
            session.host = session.host || `(无 SNI) ${peerIp}`;
            session.peer = `${peerIp}:${peerPort}`;
            session.proto = session.proto === "unknown" ? "https" : session.proto;
            session.port = peerPort;
            const carried = head;
            head = Buffer.alloc(0);
            this.onChange?.();
            dial(peerIp, peerPort, false, carried, reason);
        };

        const headTimer = setTimeout(() => passthrough("首包无 SNI，按 IP 直连"), HEAD_TIMEOUT);

        /** 连目标：viaProxy=true 走 Burp（发 CONNECT），false 直连目标 */
        const dial = (host: string, port: number, viaProxy: boolean, initial: Buffer, note: string | null) => {
            const opts = this.options;
            if (!opts) return abort("桥未配置上游");

            const myGen = ++generation;
            let dead = false;
            const alive = () => !dead && myGen === generation;

            session.mode = viaProxy ? "burp" : "direct";
            session.note = note;
            let pendingUp: Buffer = initial;
            let upstreamHead: Buffer = Buffer.alloc(0);
            let tunnelReady = false;
            this.onChange?.();

            const up = viaProxy
                ? net.connect(opts.upstreamPort, opts.upstreamHost)
                : net.connect(port, host);
            up.setNoDelay(true);
            client.setNoDelay(true);

            const flush = () => {
                if (!pendingUp.length) return;
                session.bytesUp += pendingUp.length;
                up.write(pendingUp);
                pendingUp = Buffer.alloc(0);
            };

            // 已经在隧道里又失败：换直连重试一次，别让小程序断
            const fallbackDirect = (reason: string) => {
                if (!viaProxy || !alive()) return false;
                dead = true;
                try {
                    up.destroy();
                } catch {
                    /* ignore */
                }
                const carried = pendingUp;
                dial(host, port, false, carried, `上游不可用（${reason}），已直连`);
                return true;
            };

            up.on("connect", () => {
                if (!alive()) return;
                if (!viaProxy) {
                    tunnelReady = true;
                    flush();
                    return;
                }
                up.write(
                    `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n` +
                        `Proxy-Connection: keep-alive\r\n\r\n`,
                );
            });

            up.on("data", (chunk: Buffer) => {
                if (!alive()) return;
                if (viaProxy && !tunnelReady) {
                    upstreamHead = Buffer.concat([upstreamHead, chunk]);
                    const end = upstreamHead.indexOf("\r\n\r\n");
                    if (end < 0) {
                        if (upstreamHead.length > MAX_HEAD) abort("Burp 响应头过大");
                        return;
                    }
                    const status = (upstreamHead.subarray(0, end).toString("latin1").split("\r\n")[0] ?? "").trim();
                    if (!/^HTTP\/1\.[01] 2\d\d/.test(status)) {
                        if (!fallbackDirect(status || "无响应")) abort("CONNECT 被拒绝");
                        return;
                    }
                    tunnelReady = true;
                    const rest = upstreamHead.subarray(end + 4);
                    upstreamHead = Buffer.alloc(0);
                    flush();
                    if (rest.length) {
                        session.bytesDown += rest.length;
                        client.write(rest);
                    }
                    return;
                }
                session.bytesDown += chunk.length;
                client.write(chunk);
            });

            client.on("data", (chunk: Buffer) => {
                if (!alive()) return;
                if (!tunnelReady) {
                    pendingUp = Buffer.concat([pendingUp, chunk]);
                    if (pendingUp.length > MAX_HEAD) abort("隧道前缓冲过大");
                    return;
                }
                session.bytesUp += chunk.length;
                up.write(chunk);
            });

            const shutdown = (error?: string) => {
                if (!alive()) return;
                dead = true;
                finish(error);
                client.destroy();
                up.destroy();
            };

            up.on("error", (e) => {
                if (!alive()) return;
                if (fallbackDirect(e.message)) return;
                shutdown(viaProxy ? `连不上 ${opts.upstreamHost}:${opts.upstreamPort}` : `直连 ${host} 失败`);
            });
            up.on("close", () => shutdown());
            client.on("error", () => shutdown("客户端连接异常"));
            client.on("close", () => shutdown());
        };

        const startTunnel = (host: string, port: number, useConnect: boolean, initial: Buffer) => {
            clearTimeout(headTimer);
            phase = "tunnel";
            const opts = this.options;
            if (!opts) {
                abort("桥未配置上游");
                return;
            }
            if (useConnect && shouldBypass(host, opts.bypass)) {
                dial(host, port, false, initial, "微信自有域名，直连");
                return;
            }
            dial(host, port, true, initial, null);
        };

        client.on("data", (chunk: Buffer) => {
            if (phase !== "head") return;
            head = Buffer.concat([head, chunk]);
            if (head.length > MAX_HEAD) return abort("请求头过大");

            if (head.length >= 2 && head[0] === 0x16 && head[1] === 0x03) {
                const host = parseSni(head);
                if (!host) {
                    // ClientHello 可能还没收全；但一旦超过 2KB 还解析不出 SNI，
                    // 基本就是 mmtls 这类非标准握手，不必再等满 6 秒
                    session.headBytes = head.length;
                    if (head.length > 2048) passthrough("首包无 SNI，按 IP 直连");
                    return;
                }
                session.proto = "https";
                session.host = host;
                session.port = 443;
                this.onChange?.();
                const snapshot = head;
                head = Buffer.alloc(0);
                startTunnel(host, 443, true, snapshot);
                return;
            }

            const end = head.indexOf("\r\n\r\n");
            if (end < 0) return; // 请求头还没收全

            const parsed = rewriteHttpHead(head.subarray(0, end).toString("latin1"));
            if (!parsed.host) return abort("HTTP 请求没有 Host 头");
            const [host, portText] = parsed.host.split(":");
            session.proto = "http";
            session.host = host;
            session.port = Number(portText ?? 80) || 80;
            this.onChange?.();

            const body = Buffer.concat([Buffer.from(parsed.head, "latin1"), head.subarray(end)]);
            head = Buffer.alloc(0);
            startTunnel(session.host, session.port, false, body);
        });

        client.on("error", () => abort("客户端连接异常"));
        client.on("close", () => {
            if (phase === "head") abort("客户端提前断开");
        });
    }
}
