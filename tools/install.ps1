#requires -Version 5.1
<#
.SYNOPSIS
    dsh-remote-gate 安装向导

.DESCRIPTION
    问几个问题，然后：
      · 生成 config.json
      · 生成主密码 + 三个临时密码（写成 scrypt 哈希，明文只显示一次）
      · 告诉你还差哪几步

    不会碰你的 Cloudflare 账号，也不会改 DSH 的配置 —— 那两步要你自己做，
    因为涉及账号授权和别人的产品配置。
#>
param([switch]$Reconfigure)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$gateDir = Join-Path $root 'gate'
$cfgFile = Join-Path $root 'config.json'

function Line { Write-Host ('─' * 58) -ForegroundColor DarkGray }
function Head($t) { Write-Host ''; Write-Host "  $t" -ForegroundColor Cyan; Line }

Write-Host ''
Write-Host '  dsh-remote-gate 安装向导' -ForegroundColor White
Write-Host '  基于移动设备的 DSH 远端控制实现' -ForegroundColor DarkGray
Line

# ── 1. 环境检查 ────────────────────────────────────────────────
Head '1/4 环境检查'

$nodeOk = $false
try {
    $nv = (& node -v) 2>$null
    if ($LASTEXITCODE -eq 0 -and $nv) {
        $major = [int](($nv -replace '^v', '') -split '\.')[0]
        $nodeOk = $major -ge 18
        Write-Host ("  Node.js      {0}  {1}" -f $nv, $(if ($nodeOk) { '✓' } else { '✗ 需要 18 以上' })) -ForegroundColor $(if ($nodeOk) { 'Green' } else { 'Red' })
    }
} catch { }
if (-not $nodeOk) {
    Write-Host '  没找到可用的 Node.js（18+）。装完再来。' -ForegroundColor Red
    exit 1
}

$cfExe = Join-Path $root 'build\cf\cloudflared.exe'
if (Test-Path $cfExe) {
    Write-Host '  cloudflared  已就位 ✓' -ForegroundColor Green
} else {
    Write-Host '  cloudflared  缺失 —— 先放到 build\cf\cloudflared.exe' -ForegroundColor Yellow
    Write-Host '    下载: https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -ForegroundColor DarkGray
}

# ── 2. 填参数 ──────────────────────────────────────────────────
Head '2/4 参数'

$old = $null
if ((Test-Path $cfgFile) -and -not $Reconfigure) {
    try { $old = Get-Content $cfgFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
    if ($old) {
        Write-Host ("  已存在配置：domain={0} dshPort={1}" -f $old.domain, $old.dshPort) -ForegroundColor DarkGray
        $ans = Read-Host '  要重新配置吗？(y/N)'
        if ($ans -notmatch '^[Yy]') { $old; Write-Host ''; Write-Host '  保持原样，退出。' -ForegroundColor Green; exit 0 }
    }
}

Write-Host ''
Write-Host '  你有自己的域名吗？' -ForegroundColor White
Write-Host '    [1] 有 —— NS 已托管到 Cloudflare，走 Named Tunnel + 固定域名（推荐，稳定不花钱）' -ForegroundColor Gray
Write-Host '    [2] 没有 —— 用 ngrok / Quick Tunnel 这类现成的临时隧道（地址每次会变）' -ForegroundColor Gray
$modeAns = Read-Host '  选 1 或 2（回车默认 1）'
$Mode = if ($modeAns -eq '2') { 'tunnel' } else { 'domain' }

$domain = ''
if ($Mode -eq 'domain') {
    $defaultDomain = if ($old -and $old.domain) { $old.domain } else { 'dsh.example.com' }
    while ($true) {
        $domain = Read-Host ("  公网域名（只写主机名，如 {0}）" -f $defaultDomain)
        if (-not $domain) { $domain = $defaultDomain }
        if ($domain -match '^[A-Za-z0-9][A-Za-z0-9\.\-]*$' -and $domain.Contains('.')) { break }
        Write-Host '  格式不对，只写主机名（不要带 https:// 和路径）。中文域名请填 xn-- 开头的 punycode 形式。' -ForegroundColor Yellow
    }
    if ($domain -eq 'dsh.example.com') {
        Write-Host '  提示：example.com 是占位域名，正式使用前记得换成你自己的。' -ForegroundColor Yellow
    }
} else {
    Write-Host ''
    Write-Host '  明白。切到无域名模式：' -ForegroundColor DarkGray
    Write-Host '    · gate 转发时把 Host 统一改成 localhost:<dsh端口>，并剥掉 Origin 与 sec-fetch-*' -ForegroundColor DarkGray
    Write-Host '    · 所以临时域名每次都变，也不用改 DSH 的 trustedHosts' -ForegroundColor DarkGray
    Write-Host '    · 代价：地址会变，得每次把新地址发给自己' -ForegroundColor DarkGray
}

$defaultPort = if ($old -and $old.dshPort) { $old.dshPort } else { 3080 }
$portRaw = Read-Host ("  dsh web 端口（回车默认 {0}）" -f $defaultPort)
$dshPort = if ($portRaw -match '^\d+$') { [int]$portRaw } else { [int]$defaultPort }

$prompt = Read-Host '  自定义主密码吗？直接回车 = 随机生成一个 16 位的 (y/N)'
$customMaster = $null
if ($prompt -match '^[Yy]') {
    while ($true) {
        $p1 = Read-Host '    主密码'
        $p2 = Read-Host '    再输一次'
        if ($p1 -ne $p2) { Write-Host '    两次不一致' -ForegroundColor Yellow; continue }
        if ($p1.Length -lt 6) { Write-Host '    至少 6 位' -ForegroundColor Yellow; continue }
        $customMaster = $p1; break
    }
}

# ── 3. 生成 ────────────────────────────────────────────────────
Head '3/4 生成配置与凭证'

# 注意：不能用位置参数传值 —— PowerShell 会把空字符串参数整个吞掉，
# 导致 node 收到的 argv 错位（实测会把端口写成 domain）。改用环境变量。
$env:DSH_GATE_CFG    = $cfgFile
$env:DSH_GATE_MODE   = $Mode
$env:DSH_GATE_DOMAIN = $domain
$env:DSH_GATE_PORT   = "$dshPort"
& node -e "const fs=require('fs');const c=process.env;fs.writeFileSync(c.DSH_GATE_CFG,JSON.stringify({mode:c.DSH_GATE_MODE,domain:c.DSH_GATE_DOMAIN,dshPort:Number(c.DSH_GATE_PORT)},null,2)+'\n')"
$cfgOk = ($LASTEXITCODE -eq 0)
Remove-Item Env:DSH_GATE_CFG,Env:DSH_GATE_MODE,Env:DSH_GATE_DOMAIN,Env:DSH_GATE_PORT -ErrorAction SilentlyContinue
if (-not $cfgOk) { Write-Host '  写 config.json 失败' -ForegroundColor Red; exit 1 }
Write-Host '  config.json       已生成 ✓' -ForegroundColor Green

$gen = (& node (Join-Path $root 'tools\mkpass.js') gen) | ConvertFrom-Json
$master = if ($customMaster) { $customMaster } else { $gen.master }
$temp = $gen.temp

& node (Join-Path $root 'tools\mkpass.js') set-master $master | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host '  写主密码失败' -ForegroundColor Red; exit 1 }
& node (Join-Path $root 'tools\mkpass.js') set-temp $temp[0] $temp[1] $temp[2] | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host '  写临时密码失败' -ForegroundColor Red; exit 1 }
Write-Host '  密码哈希          已写入 ✓（明文不落盘）' -ForegroundColor Green

# ── 4. 交付密码 ────────────────────────────────────────────────
Head '4/4 记下这些密码（只显示这一次）'

Write-Host ''
Write-Host '  主密码（本机入口 / 首次登记用）' -ForegroundColor Yellow
Write-Host ('    ' + $master) -ForegroundColor White
Write-Host ''
Write-Host '  三个临时密码（手机上临时登录用，顺序不限）' -ForegroundColor Yellow
foreach ($t in $temp) { Write-Host ('    ' + $t) -ForegroundColor White }
Write-Host ''
Write-Host '  这些明文没有存到任何文件里，丢了只能重跑本向导改密码。' -ForegroundColor DarkGray
try {
    Set-Clipboard -Value ("master: $master`r`ntemp: " + ($temp -join '  '))
    Write-Host '  已复制到剪贴板。' -ForegroundColor Green
} catch { }

Line
Write-Host ''
if ($Mode -eq 'tunnel') {
    Write-Host '  还差两步（本向导不替你做）：' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  ① 起一条临时隧道，指向 gate 的 3081' -ForegroundColor White
    Write-Host '     二选一：' -ForegroundColor DarkGray
    Write-Host '       cloudflared tunnel --url http://127.0.0.1:3081     （免费、无需登录、地址每次变）' -ForegroundColor Gray
    Write-Host '       ngrok http 3081                                     （要注册，免费版有配额和拦截页）' -ForegroundColor Gray
    Write-Host '     它会打印一个 https://xxxx 的地址，那就是你的入口。' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  ② 启动 gate' -ForegroundColor White
    Write-Host '     双击 tools\CF-DSHM.cmd（无域名模式下它不会再拉起 cloudflared）' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  不需要改 DSH 配置 —— gate 会把 Host 统一成 localhost，' -ForegroundColor Green
    Write-Host '  临时域名怎么变都不用动 trustedHosts。' -ForegroundColor Green
} else {
    Write-Host '  还差三步（本向导不替你做）：' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  ① Cloudflare 隧道' -ForegroundColor White
    Write-Host ('     参照 examples\cloudflared-config.yml，把 hostname 改成 {0}' -f $domain) -ForegroundColor DarkGray
    Write-Host '     service 指向 http://127.0.0.1:3081（gate 的端口，不是 dsh 的 3080）' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  ② DSH 侧放行域名' -ForegroundColor White
    Write-Host '     把 examples\cordis.patch.yml 的内容追加到' -ForegroundColor DarkGray
    Write-Host '     %USERPROFILE%\.dsh\profiles\web\cordis.patch.yml' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  ③ 启动' -ForegroundColor White
    Write-Host '     双击 tools\CF-DSHM.cmd' -ForegroundColor DarkGray
}
Write-Host ''
Write-Host '  详细步骤见 docs\01-从零搭起来.md' -ForegroundColor DarkGray
Write-Host ''