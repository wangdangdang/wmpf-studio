# 小程序调试抓包工具 (WMPF Debugger Studio)

> 一个双击就能用的 PC 微信小程序调试器：**直接抓包 + 断点调试 + 自动适配任意版本微信**，不需要装任何环境。

**最新版获取方式：微信公众号搜索 `Wangdang`，发送「小程序调试」获取最新版。**
**最新版内置抓包工具，打开工具即可任意抓小程序数据包**

## 这个工具能做什么

| 能力 | 说明 |
| --- | --- |
| **直接抓 HTTPS 包** | 小程序流量直接进 Burp / Charles，看到明文请求和响应。内置实现，不需要 Proxifier |
| **自动适配任意版本微信** | 内置 55 个微信版本偏移，新版本自动探测，微信升级后不用等更新 |
| **完整的 DevTools 调试** | 看源码、下断点、单步、看调用栈、Console 执行 JS |
| **内置全部依赖** | Python、frida、Node、Chromium 全在包里。解压双击即可用，不装任何东西 |
| **不会让小程序掉线** | 微信自有域名自动直连，无 SNI 连接按原 IP 兜底，调试期间小程序照常使用 |

## 1.0.3 更新要点

- **新增直接抓包**：小程序 HTTPS 流量直接进 Burp / Charles，不需要 Proxifier 之类的系统代理。改道做在进程内，不影响其他程序。
- **修好了「开关开了但抓不到流量」**：Chromium 的网络请求跑在独立的网络服务子进程里，之前只注入主进程等于白挂。现在会自动补注入网络子进程。
- **内置 Python 与 frida**：整包自带运行环境，**不再需要 `安装依赖.bat`**，解压双击即可用。
- **抓包时小程序不再掉线**：微信自有域名自动直连，读不到 SNI 的连接按原 IP 兜底，调试期间小程序照常使用。
- **兼容 frida 17**：适配了新版本 API（旧的 `Module.findExportByName` 已被移除）。


## 界面

控制台：启动注入、连接状态、版本与端口、抓包面板、内置 Console、分级日志。

![控制台](docs/screenshots/console.png)

启动过程日志（注入命中的进程、基准模块、patch 落点、改道记录都在这里）：

![日志](docs/screenshots/logs.png)

## 获取方式

本项目不提供公开下载，通过公众号发放：

> **微信公众号搜索 `Wangdang`，关注后发送「小程序调试」获取最新版下载地址。**

拿到 `WMPFStudio-*-win64.zip` 后解压到任意目录，然后：

1. 双击 `WMPFStudio.exe`（或 `启动.bat`），会自动打开控制台页面
2. 点 **启动调试** → 在微信里打开任意小程序 → 点 **打开 DevTools**
3. 要抓包就在「抓包 → Burp」面板点 **开始抓包**，流量立刻出现在 Burp 里

**不需要安装 Python，不需要 pip install frida，不需要装 Node，不需要装浏览器。** 整包已内置全部运行环境。

> 解压路径不要带空格，杀软如果报毒请把目录加入白名单（frida 的注入组件常被误判）。

## 抓包是怎么做的

不走系统级代理，直接在进程内改道，所以不用装 Proxifier，也不会影响其他程序：

```
WeChatAppEx.exe（网络服务子进程）
   ↓ hook connect / WSAConnect / ConnectEx
   目标 IP 改写为 127.0.0.1:7891
   ↓
透明桥：从 ClientHello 里读出 SNI，还原出原始域名
   ↓ CONNECT host:443
Burp:8080 终结 TLS，拿到明文
```

几个已经踩平的坑：

- **抓的是网络子进程，不是主进程**。Chromium 的请求全部跑在 `network.mojom.NetworkService` 子进程里。只注入主进程的话，开关开了也一条流量都没有 —— 这是同类工具最常见的失败原因。
- **走的是 `ConnectEx`**。Windows 上 Chromium 用 `mswsock!ConnectEx` 发连接，不经过 `connect`/`WSAConnect`。三个函数全部挂上，避免「只抓到一部分流量」。
- **微信自有域名自动直连**。`servicewechat.com`、`weixin.qq.com`、`qlogo.cn` 等走 mmtls 长连接，被代理会直接掉线，所以默认放行。
- **读不到 SNI 的连接按原 IP 直连**。非标准 TLS 握手里没有域名，代理不了，但也绝不掐断。

使用要点：Burp 需要开 Proxy 监听（默认 8080）；如果想看校验过证书的接口，把 Burp CA 装进系统信任链。已建立的旧连接不会被改道，抓包前把小程序重开一次最干净。

## 关于版本兼容

微信每次更新都可能改动内部内存偏移，这也是这类工具最难维护的部分。本项目做了三层兜底：

1. **内置 55 个版本配置** —— 常见版本开箱即用，不需要联网下载
2. **自动探测** —— 遇到没见过的版本，自动扫描内存定位新的偏移，成功后缓存复用
3. **基准模块自适应** —— 13331 之后的版本核心代码搬到了 `flue.dll`，程序会自动识别该拿哪个模块当基准

实际效果：微信升级到新版本后直接打开工具，多数情况下会自动探测并正常工作，不需要等作者发新版。

## 常见问题

**双击没反应 / 打不开控制台**

最常见的是 63000 端口已被占用（之前开过一个没关干净）。处理办法：任务管理器里结束残留的 `node.exe` 再启动；`启动.bat` 会先检测端口，已在跑就直接打开浏览器。

如果仍然失败，同目录下会有 `launcher-error.txt` 或 `server.log`，里面有具体报错。

**开了抓包，但 Burp 里一条流量都没有**

按顺序看日志：

1. 有 `[proxy] 已注入网络进程 pid=...` 吗？没有就说明没找到网络子进程，关掉小程序重开一次，再点一次开始抓包。
2. 有 `[proxy] 改道 #N ip:port → 127.0.0.1:7891` 吗？有说明 hook 已命中；没有说明这段时间小程序没发新连接 —— 把小程序重开一次。
3. 桥面板里 `mode=burp` 才是真正进了 Burp；显示 `direct` 是因为命中了微信自有域名放行名单。

**注入了，但 DevTools 连不上**

调试钩子只在小程序加载那一刻触发一次。如果小程序在点「启动调试」之前就已经开着，先关掉它再重新打开。控制台状态里「小程序」计数为 0 就是这个情况。

**日志里没有 `基准模块 flue.dll ...` 或 `OnLoadStart 已挂上`**

说明这个微信版本的偏移还没适配。在控制台勾选「自动探测偏移」重试；如果仍然失败，可以到 Issues 反馈微信版本号。

**杀软报毒 / 文件被删**

frida 的注入组件（`python\Lib\site-packages\frida\_frida.pyd`）常常被杀软误判。把整个解压目录加入白名单，然后重新解压。

**想获取最新版 / 反馈问题**

本项目通过公众号发放最新版本。微信公众号搜索 **`Wangdang`**，关注后发送 **「小程序调试」** 获取下载地址。

遇到版本不适配或其他问题，也在公众号直接留言，附上微信版本号和日志截图能更快定位。

## 从源码运行

```bash
npm install
npm run studio
```

浏览器打开 `http://127.0.0.1:63000`，点「启动调试」→ 打开小程序 → 点「打开 DevTools」。

源码运行需要本机有 Node.js 20+ 和 Python 3.8+（`pip install "frida>=17"`）。
注入代理是 Python 脚本（`agent/agent.py`），有多个 Python 时可用环境变量指定：

```bat
set WMPF_PYTHON=C:\Python311\python.exe
```

> 发布整包不需要这些 —— 它已经内置了 `python/`（Python + frida）。

## 关于 DevTools

Chrome 157 起，所有 Chromium 系浏览器都禁止从外部进程打开 `devtools://` 和 `chrome://inspect`（命令行传入会被降级成新标签页）。

所以整包附带了一个旧版 Chromium 作为 DevTools 宿主：

- 位置 `chromium/chrome.exe`，点「打开 DevTools」时由程序拉起并创建 DevTools 标签页
- 没有 `chromium/` 时会退化为提示手动进 `chrome://inspect`

源码运行时如需自行准备，可用这份已验证的 Chromium 快照（2021 版，Chrome 92）：

```
https://cdn.npmmirror.com/binaries/chromium-browser-snapshots/Win_x64/884014/chrome-win.zip
```

解压后把 `chrome-win/` 的内容放到项目根的 `chromium/` 下。

## 目录结构

```
src/
  studio-main.ts        控制台入口
  studio/controller.ts  注入控制、CDP 多路复用、内置 Console、解释器选择
  studio/capture.ts     抓包透明桥（SNI 还原、bypass、直连兜底）
  studio/server.ts      本地 HTTP / SSE / 静态页面
  studio/logbus.ts      日志总线
  web/index.html        控制台页面
  third-party/          原项目的协议编解码（RemoteDebugCodex 等）
agent/agent.py          Frida 注入代理（JSON over stdio）+ 网络子进程补注入
frida/
  hook.js               注入脚本：改 scene、改调试开关、放行 CDP、connect 改道
  autodetect/win32.js   偏移自动探测
  config/               各版本偏移配置
docs/screenshots/       README 用的界面截图
```

整包在此基础上包含 `node.exe`、`chromium/`、`python/`（内置 Python + frida）、
`node_modules/`、`WMPFStudio.exe` 启动器。

## 免责声明

本工具仅用于调试自己开发或已获得授权的小程序，用于安全研究与学习。

请勿用于未授权调试他人小程序、绕过风控、游戏作弊等场景。使用本工具产生的一切后果由使用者自行承担。

## 协议与致谢

本项目基于 [WMPFDebugger](https://github.com/evi0s/WMPFDebugger) 二次开发，原作者 evi0s，协议 GPLv2，本仓库修改部分同样遵循 GPLv2。

原项目解决了注入与调试通道的核心问题；本项目在其上补充了控制台界面、进程内抓包、版本自动适配、依赖内置与开箱打包。
