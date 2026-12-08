# 基于移动设备的 DSH 远端控制实现

通过移动设备浏览器远程访问运行于主机的 [DeepSeek Harness](https://github.com/deepseek-ai)，获得完整 Web 界面，无需公网 IP，无需开放任何入站端口。

本项目解决的并非隧道连通性问题，而是隧道连通之后的访问控制问题：外部地址一旦可达，如何确保仅授权设备能够进入。实现方式为 Cloudflare 隧道前置一道零依赖鉴权门（`gate.js`），将 DSH 完整服务收敛到单一受控入口之后。

## 效果

移动端为完整 Web 界面，非简化版：

<p align="center">
  <img src="docs/images/mobile-ui.jpg" width="300" alt="移动端 DSH 完整界面">
</p>

启动器窗口实时输出访问日志，含每次认证尝试与拒绝原因：

<p align="center">
  <img src="docs/images/launcher-window.png" width="780" alt="启动器窗口实时日志">
</p>


```
移动设备浏览器
   │  HTTPS + 自有域名
   ▼
Cloudflare 边缘
   │  出站隧道（无入站端口，无公网 IP 要求）
   ▼
cloudflared
   │  HTTP + WebSocket
   ▼
gate.js :3081        鉴权门：设备白名单 / 限时通行 / 代签 DSH 认证
   │  HTTP + WebSocket
   ▼
127.0.0.1:3080       dsh web（仅绑定回环地址，不修改 DSH 源码）
```

## 快速开始

### 模式选择

| 条件 | 推荐模式 | 前置要求 |
|---|---|---|
| 持有可迁移至 Cloudflare 的域名 | **A：自有域名**（推荐长期使用） | 域名，约 15 分钟配置 |
| 无域名，或仅需验证可行性 | **B：临时隧道** | 无 |

无法判断时选择模式 B，后续可平滑迁移至模式 A。

### 第一步：获取代码

```powershell
git clone https://github.com/ORCTT111/dsh-remote-control.git
cd dsh-remote-control
```

未安装 Git 时，可在仓库页面选择 **Code → Download ZIP**，解压后在目录内执行 `powershell`。

### 第二步：运行安装向导

```powershell
powershell -ExecutionPolicy Bypass -File tools\install.ps1
```

向导依次询问：是否持有域名、dsh 端口（默认 3080）、是否自定义主密码（默认随机生成）。

完成后输出一个主密码与三个临时密码。该明文仅显示一次，磁盘上只保留 scrypt 哈希，须立即记录。

> 修改密码：重新运行向导，或执行 `node gate\mkpass.js set-master <新密码>`。

### 第三步：按所选模式完成配置

**模式 A（自有域名）**

1. 参照 `examples\cloudflared-config.yml` 编写 `C:\Users\<用户名>\.cloudflared\config.yml`，`service` 指向 `http://127.0.0.1:3081`。
2. 将 `examples\cordis.patch.yml` 追加至 `%USERPROFILE%\.dsh\profiles\web\cordis.patch.yml`。
3. 双击 `tools\CF-DSHM.cmd`。

**模式 B（临时隧道）**

1. 在独立窗口启动隧道，二选一：

   ```powershell
   build\cf\cloudflared.exe tunnel --url http://127.0.0.1:3081   # 无需登录，无拦截页
   ngrok http 3081                                                # 支持固定域名，首次访问需手动确认
   ```

2. 双击 `tools\CF-DSHM.cmd`。

隧道输出的 `https://` 地址即为访问入口。此模式下 DSH 侧无需任何配置修改。

### 验证

首次访问与后续访问看到的页面不同，须分别确认，否则会在第一步就卡住。

**首次访问（白名单为空）**：页面显示「DSH 初始化」，要求输入访问密码。此处输入**主密码**（向导输出的第一个密码），该设备随即登记为长期设备并直接进入 DSH 主界面。登记完成后，该入口自动关闭，不再对公网显示。

**后续访问（白名单非空）**：页面显示「此网页为私人 DSH 服务端」及「临时白名单入口」按钮。点击后输入**三个临时密码**，获得 30 分钟访问权。

两者的区别在于：主密码用于把一台设备变成长期设备，临时密码只换取一次限时访问。

若未能进入，参见[排障表](docs/04-日常运维.md#排障表)，或查看启动器窗口中的实时日志。

## 常见错误速查

部署过程中最常遇到的报错及对应处理。错误信息按原文检索即可定位。

| 错误信息 / 现象 | 成因 | 处理 |
|---|---|---|
| `dsh web authentication required` | gate 代签的 cookie 未被 DSH 接受，通常是 authority 与 DSH 期望值不一致 | 代签时 authority 取纯主机名，见[安全模型](docs/02-安全模型.md) |
| 页面空白，控制台 `/api` 全部返回 403 | 域名未写入 DSH 的 `trustedHosts` | 在 `cordis.patch.yml` 中追加 connection 配置，见[部署文档](docs/01-从零搭起来.md) |
| 界面持续显示「重新连接中」 | WebSocket 未被代理，前端无法建立长连接 | 确认 `gate.js` 的 `server.on('upgrade')` 存在且生效 |
| `502 Bad Gateway` | cloudflared 的 `service` 填写为 `localhost`，解析到 IPv6；或后端未启动 | 改为 `http://127.0.0.1:3081`，并确认 3080 处于监听状态 |
| `Register tunnel error from server side: context deadline exceeded` | QUIC 控制流被网络干扰，Precheck 显示通过也可能失败 | 配置 `protocol: http2` |
| `AbortSignal.any is not a function` | 部分系统 WebView 版本过旧，缺少该 API | 注入 polyfill，或在支持的环境中使用 |
| 访问 ngrok 地址先出现警告页 | ngrok 免费版的浏览器拦截机制 | 点击 **Visit Site** 一次，同一浏览器后续不再出现 |
| cookie 无法保存，每次访问都要重新验证 | `Max-Age` 设置过长，被浏览器丢弃 | 将设备 cookie 有效期降至 180 天以内 |
| `/api` 返回 403 但页面可以打开 | 域名白名单未生效，或 gate 模式与上游类型不匹配 | 检查启动器窗口第 4 行输出的「模式」是否与实际部署一致 |
| 自即时通讯软件点击链接首次打开需重新验证 | `dsh_device` 为 `SameSite=Strict`，跨站导航不携带 | 刷新一次即可，此时导航来源已变为本站 |
| 模式 B 下临时域名变更后需重新登记 | cookie 按域名隔离，新域名被视为全新设备 | 属预期行为；改用 ngrok 保留域名可避免 |
| 端口已被占用 | 已存在同类进程 | 启动器会复用已在监听的服务，不会重复启动 |

## 设计取舍

| 需求 | 现有方案的限制 |
|---|---|
| 固定地址、长期可用 | ngrok 免费版的域名由系统自动分配、不可自选，且有浏览器拦截页；Quick Tunnel 每次重启均变更地址 |
| 限制访问者 | 仅建立隧道等同于将 DSH 暴露于公网；DSH 自身登录页不设防爆破 |
| 移动端免输入进入 | 重复输入密码体验不佳；Passkey 在部分国产浏览器不可用 |
| 无公网 IP | 多数家宽无公网 IPv4；部分网络环境按目标 IP 屏蔽入站 |
| 本地服务不受影响 | 隧道故障不应影响本机 DSH 的正常使用 |

## 实现要点

- **设备白名单**：通过一次验证的设备获得有效期 180 天的 cookie，此后访问无需任何输入。
- **限时临时通行**：三个临时密码换取 30 分钟访问权，到期后凭证在服务端作废，浏览器自动返回登录门。
- **代签 DSH 认证**：gate 读取 DSH 自身的 secret 签发合法 cookie，通过鉴权的设备无需手工配置 token。
- **双层限速**：按来源 IP 与全局两个维度限速。仅按 IP 限速可被 IPv6 `/64` 地址轮换绕过。
- **准入状态集中于服务端**：三张凭证表（内存，键为 24 字节随机值）、一张按 IP 计数的限速表，以及一个白名单文件。客户端构造的任意 cookie 均无法通过校验。

## 两种部署模式

| 项 | 模式 A：自有域名 | 模式 B：临时隧道 |
|---|---|---|
| 上游 | Cloudflare Named Tunnel | ngrok 或 Cloudflare Quick Tunnel |
| 入口地址 | 固定，如 `dsh.example.com` | 每次重启变更 |
| DSH 侧配置 | 需将域名写入 `trustedHosts` | 无需修改 |
| 长期可用性 | 高 | 地址变更后需重新分发 |
| 成本 | 一个域名 | 无（Quick Tunnel 无需登录） |
| 安全边界 | gate 与 DSH 三层校验共同生效 | 仅 gate 生效，详见[安全模型](docs/02-安全模型.md) |

模式 B 的可行性来自一处设计：临时隧道分配的域名每次变更，无法预先写入 DSH 的 `trustedHosts`，因此由 gate 承担信任边界职责——转发时将 `Host` 统一改写为 `localhost:<dsh端口>`，并移除 `Origin` 与 `sec-fetch-*` 请求头。DSH 的三项校验条件因此全部满足，无需修改 DSH 配置即可接受任意临时域名。

对照验证（同一 gate 实例，以随机域名与跨站 `Origin` 请求一个不存在的 API 路径）：

```
未配置 --forward-host  →  403    DSH 的三项校验拒绝
已配置 --forward-host  →  404    gate 已放行，404 来自 DSH 路由层
```

判断依据是「请求是否被 DSH 的校验拦截」，而非具体状态码。404 说明请求已进入 DSH 的路由层，即 gate 的改写生效。实际返回码取决于所请求路径在 DSH 中是否存在，复现时不必以 404 为准。

### 使用临时隧道的三项约束

**一、域名变更导致设备白名单失效**

设备白名单依赖 `dsh_device` cookie，而 cookie 按域名隔离。域名变更后浏览器视之为新站点，不携带该 cookie，设备被视为全新设备，需重新验证。Quick Tunnel 每次重启均变更域名，因此每次均需重新登记。

**二、ngrok 免费版提供固定域名**

ngrok 允许预留一个 `xxx.ngrok-free.app` 域名，配合以下命令可保持 cookie 有效：

```powershell
ngrok http 3081 --url xxx.ngrok-free.app
```

域名固定后白名单可持续生效，是无域名场景下较为可行的长期方案。

**三、ngrok 存在浏览器拦截页**

首次以浏览器访问 ngrok 地址时会出现警告页，需手动点击 **Visit Site** 方可进入；确认后同一浏览器不再出现。`ngrok-skip-browser-warning` 请求头需由客户端发送，浏览器无法代替发送，因此该步骤无法省略。Cloudflare Quick Tunnel 无此机制。

| 项 | Cloudflare Quick Tunnel | ngrok 免费版 |
|---|---|---|
| 拦截页 | 无 | 有，首次需手动确认 |
| 固定域名 | 无 | 提供一个保留域名 |
| 注册要求 | 无 | 需要 |
| 适用场景 | 临时验证 | 无域名但需长期使用 |

## 运行日志

启动器窗口持续输出实时访问日志，格式如下：

```
  20:53:06  通过    临时白名单 · 203.0.113.7 · 通过，有效期 30 分钟 · 华为浏览器 / 鸿蒙
  20:53:41  拒绝    GET   /                        198.51.100.23 · 没有任何凭证 · curl / Linux · 2ms
  20:54:12  未通过  临时白名单 · 198.51.100.23 · 第 3 次失败（上限 10 次） · curl / Linux
  20:54:30  放行    POST  /api/session/prompt      203.0.113.7 · 已登记设备「我的手机」 · 华为浏览器 / 鸿蒙 · 47ms
── 20:55:00  一切正常 · dsh 进程 12345 · 隧道在线 · 这一分钟 68 次请求，5 次被拒 ──
```

每行读法：**时间 · 是否放行 · 指令（方法 + 路径）· 来源与身份 · 客户端 · 耗时**。

写操作（`POST` / `PUT` / `PATCH` / `DELETE`）一律显示、不折叠——那些才是「用户真正下达的指令」，返回 200 也照常呈现。浏览器后台的 GET 轮询默认折叠，只计入每分钟统计。完整原始日志保留在 `gate\gate-access.log` 与 `gate\gate-audit.log`。

## 安全模型

| 层 | 机制 | 防护目标 |
|---|---|---|
| 1 | 私有域名 | 地址不公开（属隐蔽性措施，非安全边界） |
| 2 | 设备 Cookie 白名单 | 伪造 cookie、枚举令牌 |
| 3 | 密码（scrypt）与双层限速 | 在线爆破 |
| 4 | 服务端状态 | 客户端篡改 cookie 或计时逻辑 |

已知边界（属设计取舍，非缺陷）：

- 设备 cookie 被复制至其他浏览器后可正常使用，其性质等同于物理钥匙。
- 可直接操作主机并获知主密码时，本机入口可登录。
- 畸形 `Cookie` 请求头可导致 gate 进程退出。本项目不针对拒绝服务攻击做防护。
- 临时通行到期后页面重载会丢失未提交的输入；已提交的任务不受影响，其运行于 DSH 服务端，与页面连接无关。

完整说明参见[安全模型](docs/02-安全模型.md)。

## 与其他方案的对比

| 方案 | 不适用原因 |
|---|---|
| Tailscale / ZeroTier | 需要境外账号；移动端需安装 VPN 服务 |
| ngrok 免费版 | 请求配额、浏览器拦截页；域名由系统分配不可自选，更换账号或重建隧道时会变更 |
| frp 服务商 | 部分网络环境按目标 IP 屏蔽入站 |
| IPv6 直连与 DDNS | 边界设备丢弃入站连接；本机自测通过，外部访问超时 |
| localtunnel | `loca.lt` 无 AAAA 记录，纯 IPv6 移动网络无法访问 |
| Quick Tunnel | 域名随机，每次重启变更 |
| WebAuthn / Passkey | 华为 ArkWeb 自报部分支持，`create()` 在实测设备与版本上均抛出 `NotAllowedError` |

就本文考察的方案而言，同时满足「无配额、固定域名、无拦截页、无需公网 IP」四项条件的，只有 Named Tunnel 配合自有域名。

## 目录结构

```
gate/gate.js        鉴权门，零第三方依赖
tools/install.ps1   安装向导
tools/mkpass.js     密码生成（scrypt 哈希，明文不落盘）
tools/cf-dshm.ps1   启动器（拉起 gate 与隧道，关闭窗口即清理）
docs/               部署、安全、已知问题、日常运维
examples/           隧道配置与 DSH 配置模板
```

## 文档

- [五分钟上手](docs/00-五分钟上手.md)：面向首次使用者，仅含操作步骤与预期结果
- [从零搭起来](docs/01-从零搭起来.md)：完整部署流程，含验证方法与分支场景
- [安全模型](docs/02-安全模型.md)：四层防线、两种模式的信任边界、验证结论
- [已知问题](docs/03-已知问题.md)：已知问题与对应处理方式
- [日常运维](docs/04-日常运维.md)：设备管理、日志查阅、故障排查

## 术语

| 术语 | 含义 |
|---|---|
| dsh web | DeepSeek Harness 的 Web 服务，默认监听 `127.0.0.1:3080`，外部不可达 |
| gate | 本项目的鉴权门（`gate.js`），所有外部请求首先经过此组件 |
| 隧道 | 使外部网络可访问本机服务的出站通道，不开放入站端口 |
| Named Tunnel | Cloudflare 的固定隧道，绑定自有域名，地址稳定 |
| Quick Tunnel | Cloudflare 的临时隧道，单条命令启动，无需登录，地址每次变更 |
| trustedHosts | DSH 的域名白名单，仅接受名单内域名的 `/api` 请求 |
| punycode | 非 ASCII 域名的编码形式（`xn--` 前缀），配置文件须使用该形式 |
| authority | 请求的身份标识，本项目取纯主机名，不含协议与端口 |
| 设备 cookie | `dsh_device`，设备通过验证后签发的凭证，有效期 180 天 |
| 临时通行 | 以三个临时密码换取 30 分钟访问权的机制 |
| WebSocket | 浏览器与服务端的长连接通道，DSH 依赖该通道推送消息 |

## 声明

本项目为第三方自托管工具，与 DeepSeek 官方无关。「DeepSeek Harness」指其命令行工具及 `dsh web` 服务端。

## 许可证

MIT