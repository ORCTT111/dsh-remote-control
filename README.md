# 基于移动设备的 DSH 远端控制实现

> 出门在外，用手机浏览器操作家里电脑上的 [DeepSeek Harness](https://github.com/deepseek-ai)——完整 Web UI，不是阉割版，不占公网 IP，不开任何入站端口。

不是又一个隧道工具。它解决的是「隧道打通之后，怎么不让别人也进来」这个问题：一条 Cloudflare 隧道 + 一道零依赖的鉴权门（`gate.js`），把整台机器的 DSH 藏在一个只有你自己设备能进的私有域名后面。

```
手机浏览器
   │  HTTPS + 你自己的域名
   ▼
Cloudflare 边缘 ──── 免费版够用，无流量配额，无拦截页
   │  出站隧道（不开入站端口，不需要公网 IP）
   ▼
cloudflared（后台进程）
   │  HTTP + WebSocket
   ▼
gate.js :3081  ← 唯一的门：设备白名单 + 限时临时通行 + 代签 DSH 认证
   │  HTTP + WebSocket
   ▼
127.0.0.1:3080  ←  dsh web（只绑回环，一行代码都不用改）
```

## 它解决什么

| 你想要的 | 现成方案的问题 |
|---|---|
| 固定域名、能长期用 | ngrok 免费版随机域名 + 浏览器拦截页；Quick Tunnel 每次重启就变 |
| 不让别人进 | 光有隧道等于把 DSH 晾公网上——DSH 自己的登录页不设防爆破 |
| 手机上一开就进 | 每次输密码太烦；Passkey 在部分国产浏览器上根本不可用 |
| 不占公网 IP | 家宽没有公网 IP；校园网/企业网关会按目标 IP 拉黑 |
| 本地永远能用 | 隧道挂了不能连累本机 DSH |

## 它做了什么

- **设备白名单**：通过一次验证的设备拿到一张 180 天的 cookie，之后打开域名直接进，零输入
- **限时临时通行**：三个临时密码换 30 分钟；到点浏览器自动回到登录门，凭证在服务端作废
- **代签 DSH 认证**：gate 读 DSH 自己的 secret 签出合法 cookie，所以通过 gate 的设备不必再手工配 token
- **双层限速**：按来源 IP 一层，全局一层（只按 IP 会被 IPv6 `/64` 换地址绕过——实测过）
- **准入状态全在服务端**：三个内存 Map（键是 24 字节随机）+ 白名单文件。客户端伪造成什么样的 cookie 都没用

## 两种部署模式

| | **有自己域名** | **没有域名** |
|---|---|---|
| 上游 | Cloudflare Named Tunnel | ngrok / Cloudflare Quick Tunnel |
| 入口地址 | 固定 `dsh.你的域名.com` | 每次重启都变 |
| DSH 侧配置 | 要把域名写进 `trustedHosts` | **一行都不用改** |
| 长期稳定 | 好，可以天天用 | 地址变了得重新发给自己 |
| 成本 | 一个域名 | 免费（Quick Tunnel 连登录都不用） |

**没域名为什么也能用**：临时隧道给的域名每次都变，没法提前写进 DSH 的 `trustedHosts`，而 DSH 的 `/api` 有一道「Host 必须可信」的门。解法是**让 gate 自己当信任边界**——转发时把 Host 统一改成 `localhost:<dsh端口>`，并剥掉浏览器带来的 `Origin` 和 `sec-fetch-*`。DSH 的三道门因此全过（Host 是 loopback、非 cross-site、无 Origin），于是**同一个 gate 不改一行 DSH 配置就能接任意临时域名**。

实测对照（同一个 gate，用随机假域名 + 跨站 Origin 打 `/api`）：

```
不配 --forward-host  →  403   ← DSH 三道门拒了
配 --forward-host    →  404   ← 门已放行，404 是 DSH 自己的业务响应
```

向导里选 `[2] 没有域名` 就会自动切到这个模式，`gate.js` 会用 `--forward-host localhost:<端口>` 启动。

## 快速开始

前置：Windows、Node.js 18+、能跑 `dsh web`。域名可选——没有就走临时隧道。

```powershell
git clone https://github.com/<you>/dsh-remote-gate.git
cd dsh-remote-gate
# 把 cloudflared.exe 放到 build\cf\
powershell -ExecutionPolicy Bypass -File tools\install.ps1
```

向导会问你域名和端口，生成配置与密码（明文只显示一次）。

然后三步（向导不替你做，因为要动你的账号）：

1. **隧道**：参照 `examples/cloudflared-config.yml`，`service` 指向 `http://127.0.0.1:3081`
2. **DSH 放行**：把 `examples/cordis.patch.yml` 追加到 `%USERPROFILE%\.dsh\profiles\web\cordis.patch.yml`
3. **启动**：双击 `tools\CF-DSHM.cmd`，窗口里会滚动显示谁在访问

完整步骤见 [docs/01-从零搭起来.md](docs/01-从零搭起来.md)。

## 启动器窗口长这样

```
  20:53:06  通过 · 临时白名单 · 来自 106.120.86.107 · 通过，有效期 30 分钟 · 华为浏览器 / 鸿蒙
  20:53:41  拒绝 · 打开首页 · 来自 45.148.10.71 · 没有任何凭证 · curl / Linux · 2ms
  20:54:12  未通过 · 临时白名单 · 来自 45.148.10.71 · 第 3 次失败（上限 10 次） · curl / Linux
── 20:55:00  一切正常 · dsh 进程 12345 · 隧道在线 · 这一分钟 68 次请求，5 次被拒 ──
```

浏览器后台刷新的请求被折叠（实测 200 行里 199 行是这类），只显示真正值得看的：谁打开首页、谁在试密码、谁被拒。

## 安全模型

| 层 | 手段 | 抗什么 |
|---|---|---|
| 1 | 私有域名 | 不知道地址就到不了门口（这是隐蔽不是安全，会泄露） |
| 2 | 设备 Cookie 白名单 | 伪造 cookie、人肉猜 token |
| 3 | 密码（scrypt + 双层限速） | 在线爆破 |
| 4 | 服务端状态 | 客户端改 cookie、改计时器、无视刷新指令 |

**已知边界**（诚实写在这，不是 bug）：

- 设备 cookie 被复制到别的浏览器 → 能进。它等价于一把钥匙
- 物理接触电脑 → 本机入口可进，需要主密码
- 一条畸形 `Cookie` 头能打崩 gate（未捕获的 `URIError`）→ 服务可用性打击。**本项目不防 DoS**：个人自用，被打死就重启
- 三个临时密码换 30 分钟，刷新页面时**未发送**的输入会丢（已下达的任务不受影响——它们在 DSH 服务端跑，跟页面连接无关）

详见 [docs/02-安全模型.md](docs/02-安全模型.md)。

## 为什么不用别的

| 方案 | 死因 |
|---|---|
| Tailscale / ZeroTier | 要国外账号；手机端要装 VPN |
| ngrok 免费版 | 配额 + 随机域名 + 拦截页 |
| frp 服务商 | 校园网/企业网关按目标 IP 拉黑 |
| IPv6 直连 + DDNS | 边界设备 DROP 入站；本机自测通、外部全超时 |
| localtunnel | `loca.lt` 无 AAAA，纯 IPv6 移动网络到不了 |
| Quick Tunnel | 域名随机，每次重启就变 |
| **WebAuthn / Passkey** | 华为 ArkWeb 自报 "partial support"，`create()` 必然 `NotAllowedError` 且不弹窗 |

免费方案里同时满足「无配额 + 固定域名 + 无拦截页 + 不需公网 IP」的，只有 **Named Tunnel + 自有域名**。

## 目录

```
gate/gate.js        鉴权门，零依赖，唯一的门
tools/install.ps1   安装向导
tools/mkpass.js     密码生成（scrypt 哈希，明文不落盘）
tools/cf-dshm.ps1   启动器（拉起 gate + 隧道，关窗口即清场）
docs/               部署、安全、踩坑、日常运维
examples/           隧道配置与 DSH 配置模板
```

## 文档

- [从零搭起来](docs/01-从零搭起来.md) —— 15 分钟走完全程
- [安全模型](docs/02-安全模型.md) —— 四层防线、交叉验证结论、已知边界
- [踩坑记录](docs/03-踩坑记录.md) —— 十二条，每一条都对应一次真实翻车
- [日常运维](docs/04-日常运维.md) —— 加设备、看日志、排障表

## 免责

本项目与 DeepSeek 官方无关，是第三方自托管工具。「DeepSeek Harness」指其命令行与 Web 服务端 `dsh web`。

## License

MIT