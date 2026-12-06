# Remote control of DeepSeek Harness from a mobile device

> Operate a home machine's [DeepSeek Harness](https://github.com/deepseek-ai) from a phone browser — full Web UI, no public IP, no inbound port, no third-party tunnel service that decides when you get in.

The problem addressed here is not tunnel connectivity but access control once the endpoint is reachable: **how to ensure only authorized devices can enter.** One Cloudflare Tunnel plus a zero-dependency auth gate (`gate.js`) puts the whole machine behind a private domain that only your own devices can enter.

```
phone browser
   │  HTTPS, your own domain
   ▼
Cloudflare edge ──── free plan suffices: no quota, no interstitial page
   │  outbound tunnel (no inbound port, no public IP)
   ▼
cloudflared
   │  HTTP + WebSocket
   ▼
gate.js :3081  ← sole entry point: device whitelist, time-limited pass, signed DSH authentication
   │  HTTP + WebSocket
   ▼
127.0.0.1:3080  ←  dsh web (loopback only, no DSH source modifications)
```

## Implementation

- **Device whitelist** — a device that verifies once gets a 180-day cookie, then opens the domain with zero input forever
- **Time-limited guest pass** — three temporary passwords buy 30 minutes; when it expires the browser returns to the login door by itself
- **Signed DSH auth** — the gate reads DSH's own secret and mints a valid cookie, so authorized devices never hand-copy a token
- **Two-layer rate limiting** — per source IP, plus a global counter (per-IP alone is defeated by rotating within an IPv6 `/64`; measured)
- **All admission state lives on the server** — three in-memory maps keyed by 24 random bytes plus a whitelist file. Forged cookies are useless

## Quick start

Prereqs: Windows, Node.js 18+, a domain on Cloudflare, a working `dsh web`.

```powershell
git clone https://github.com/<you>/dsh-remote-gate.git
cd dsh-remote-gate
# drop cloudflared.exe into build\cf\
powershell -ExecutionPolicy Bypass -File tools\install.ps1
```

The wizard asks for your domain and port, then generates the config and passwords (plaintext shown once).

Then three steps it deliberately won't do for you (they touch your accounts):

1. **Tunnel** — copy `examples/cloudflared-config.yml`, point `service` at `http://127.0.0.1:3081`
2. **DSH** — append `examples/cordis.patch.yml` to `%USERPROFILE%\.dsh\profiles\web\cordis.patch.yml`
3. **Run** — double-click `tools\CF-DSHM.cmd`; the window streams live access logs

Full walkthrough: [docs/01-从零搭起来.md](docs/01-从零搭起来.md). Documentation is written in Chinese.

## Comparison with alternatives

| Option | Reason for exclusion |
|---|---|
| Tailscale / ZeroTier | Needs a foreign account; phone needs a VPN service |
| ngrok free | Quota + random domain + browser interstitial |
| frp providers | Campus/corporate gateways blacklist by destination IP |
| IPv6 + DDNS | Edge devices DROP inbound; works locally, times out externally |
| localtunnel | `loca.lt` has no AAAA; IPv6-only mobile networks can't reach it |
| Quick Tunnel | Domain changes on every restart |
| WebAuthn / Passkey | Huawei ArkWeb reports "partial support"; `create()` always throws `NotAllowedError` |

Among free options, only **Named Tunnel + your own domain** gives you fixed domain, no quota, no interstitial, and no public IP at the same time.

## Security model

| Layer | Mechanism |
|---|---|
| 1 | Private domain — hidden is not secure, but it filters noise |
| 2 | Device cookie whitelist — server-side lookup by random id |
| 3 | Password via scrypt, two-layer rate limit |
| 4 | Server-side state — clients cannot alter cookies or timers |

**Known limits** (documented, not bugs): a copied device cookie works; physical access to the machine plus the master password works; a malformed `Cookie` header can crash the gate process — **this project does not defend against DoS** by design.

Details: [docs/02-安全模型.md](docs/02-安全模型.md).

## License

MIT. Not affiliated with DeepSeek. "DeepSeek Harness" refers to its CLI and `dsh web` server.