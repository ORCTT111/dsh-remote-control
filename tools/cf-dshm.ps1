<#
.SYNOPSIS
    CF-DSHM v6 —— 关窗口必清场；DSH.lnk 一启动就把本脚本干掉

.DESCRIPTION
    职责与保证：

    1) 关窗口 = 清场
       本脚本自己拉起的 dsh web 和 cloudflared 全部放进一个
       KILL_ON_JOB_CLOSE 的 Job Object。本进程消失（关窗口 / Ctrl+C /
       被 DSH.lnk 强杀），系统立即终止作业内所有进程。
       【复用】别人的 dsh 时不装进作业，绝不影响它。

    2) 打开浏览器
       与 DSH.lnk 行为一致：就绪后打开一次 Web UI。

    3) DSH.lnk 永远优先
       配套的 启动DSH-node.cmd 已在开头加了清理段：它会按命令行匹配杀掉
       本脚本（cf-dshm.ps1），并停掉 cloudflared。本脚本被强杀后，
       作业对象随之关闭，自己拉起的东西一并清空，端口立即释放。
       因此本地 DSH 永远有一条确定能走通的路。

    4) 不抢端口
       3080 已在听就复用，绝不启动第二个 dsh。
#>
param(
    [int]$Port = 3080,
    [string]$Domain = '',
    [switch]$NoBrowser,
    [switch]$Stop
)

$ErrorActionPreference = 'Continue'
$root   = Split-Path $PSScriptRoot -Parent

# ── 配置 ──────────────────────────────────────────────────────
# 优先命令行参数；没给就读根目录的 config.json（由 install.ps1 生成）。
#   mode = "domain"  有自己域名：cloudflared 保留 Host，gate 原样转发
#   mode = "tunnel"  没有域名：ngrok / Quick Tunnel 之类，gate 把 Host 统一改成
#                    localhost:<dsh端口>，并剥掉 Origin 与 sec-fetch-*
$cfgFile = Join-Path $root 'config.json'
$cfg = $null
if (Test-Path $cfgFile) {
    try { $cfg = Get-Content $cfgFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
}
$Mode = 'domain'
if ($cfg -and $cfg.mode) { $Mode = [string]$cfg.mode }
if (-not $Domain -and $cfg -and $cfg.domain) { $Domain = $cfg.domain }
if ($cfg -and $cfg.dshPort) { $Port = [int]$cfg.dshPort }

if ($Mode -ne 'tunnel' -and -not $Domain) {
    Write-Host ''
    Write-Host '  [!] 还没有配置域名。' -ForegroundColor Red
    Write-Host '      有自己域名 → 跑 tools\install.ps1 走一遍向导' -ForegroundColor Yellow
    Write-Host '      没有域名   → 向导里选「用现成的临时隧道」，会自动切到 tunnel 模式' -ForegroundColor Yellow
    Write-Host ''
    exit 3
}
$cfExe  = Join-Path $root 'build\cf\cloudflared.exe'
$cfCfg  = Join-Path $env:USERPROFILE '.cloudflared\config.yml'
$cfLog  = Join-Path $root 'build\cf\run-latest.log'
$webLog = Join-Path $root 'build\dsh-web.log'

# ── 启动器日志 ────────────────────────────────────────────────
# 与 gate 的两份日志配套：
#   logs\cf-dshm-YYYYMMDD.log  本文件（启动器自己的每一步）
#   gate\gate-access.log       每个请求一行（状态码 + 耗时 + 凭证足印）
#   gate\gate-audit.log        密码尝试 / 限时通行发放 / 设备变动
$logDir  = Join-Path $root 'logs'
$null    = New-Item -ItemType Directory -Force -Path $logDir
$logFile = Join-Path $logDir ('cf-dshm-' + (Get-Date -Format 'yyyyMMdd') + '.log')
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = ('{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Msg)
    try { [System.IO.File]::AppendAllText($logFile, $line + "`r`n", $utf8NoBom) } catch { }
    return $line
}
function LogInfo($m) { Write-Host (Log $m 'INFO') }
function LogOk($m)   { Write-Host (Log $m 'OK')   -ForegroundColor Green }
function LogWarn($m) { Write-Host (Log $m 'WARN') -ForegroundColor Yellow }
function LogErr($m)  { Write-Host (Log $m 'ERROR') -ForegroundColor Red }

function Title($t) { Write-Host ''; Write-Host ("=== $t ===") -ForegroundColor Cyan }

if (-not ("JobKiller" -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class JobKiller {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string n);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int c, IntPtr i, uint l);
    [DllImport("kernel32.dll")] public static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
    [StructLayout(LayoutKind.Sequential)] struct BASIC {
        public long A; public long B; public uint LimitFlags;
        public UIntPtr C; public UIntPtr D; public uint E; public UIntPtr F; public uint G; public uint H;
    }
    [StructLayout(LayoutKind.Sequential)] struct IOC { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct EXT {
        public BASIC Basic; public IOC Io;
        public UIntPtr P1; public UIntPtr P2; public UIntPtr P3; public UIntPtr P4;
    }
    public static IntPtr Create() {
        IntPtr j = CreateJobObject(IntPtr.Zero, null);
        EXT e = new EXT();
        e.Basic.LimitFlags = 0x2000;
        int len = Marshal.SizeOf(e);
        IntPtr p = Marshal.AllocHGlobal(len);
        Marshal.StructureToPtr(e, p, false);
        SetInformationJobObject(j, 9, p, (uint)len);
        Marshal.FreeHGlobal(p);
        return j;
    }
    public static bool Add(IntPtr job, IntPtr hProc) { return AssignProcessToJobObject(job, hProc); }
}
'@
}

# ── 停止模式：只停隧道 ────────────────────────────────────────
function Add-ToJob {
    param([IntPtr]$Job, [int]$ProcId, [string]$Label)
    # 刚 Start-Process 出来的进程可能还没稳定，收编会失败。
    # 重试 3 次（间隔 500ms），仍失败就明确告警 —— 不能静默，
    # 否则关窗口时这个进程不会被清理，变成"以为关了其实还在"的孤儿。
    for ($i = 1; $i -le 3; $i++) {
        try {
            $p = Get-Process -Id $ProcId -ErrorAction Stop
            if ([JobKiller]::Add($Job, $p.Handle)) { return $true }
        } catch { }
        if ($i -lt 3) { Start-Sleep -Milliseconds 500 }
    }
    Write-Host ("  [警告] {0} (PID {1}) 收编失败 —— 关窗口时它不会被清理" -f $Label, $ProcId) -ForegroundColor Yellow
    return $false
}
if ($Stop) {
    Title 'CF-DSHM 停止隧道'
    $n = 0
    Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host ("  停止 cloudflared (PID {0})" -f $_.ProcessId)
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $n++
    }
    if ($n -eq 0) { Write-Host '  没有在运行的 cloudflared' -ForegroundColor DarkGray }
    else { Write-Host ("  已停止 {0} 个" -f $n) -ForegroundColor Green }
    Write-Host '  dsh web 未被触碰' -ForegroundColor DarkGray
    exit 0
}

Title 'CF-DSHM'
Write-Host ("  域名: https://{0}" -f $Domain)
Write-Host ("  时间: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
LogInfo ('启动器启动 —— 域名=' + $Domain + ' dsh端口=' + $Port + ' 打开浏览器=' + (-not $NoBrowser))
LogInfo ('日志: 启动器=' + $logFile)
LogInfo ('日志: 访问=' + (Join-Path $root 'gate\gate-access.log'))
LogInfo ('日志: 审计=' + (Join-Path $root 'gate\gate-audit.log'))

# ── 接管上一轮可能残留的守护进程 ────────────────────────────────
# 场景：关闭本窗口后立刻重开。上一轮的 guard 还在「等待父进程 → 等 3 秒」的窗口里，
# 它醒来时会把本实例刚拉起的 gate/cloudflared 当成残余杀掉，导致重开后服务立刻死掉。
# 所以在做任何进程操作之前，先终止上一轮遗留的 guard，把清理职责收归本轮。
$staleGuards = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match 'cf-dshm-guard\.ps1' })
if ($staleGuards.Count -gt 0) {
    foreach ($sg in $staleGuards) {
        try {
            Stop-Process -Id $sg.ProcessId -Force -ErrorAction Stop
            LogInfo ('终止上一轮残留的守护进程 PID=' + $sg.ProcessId + '，清理职责由本轮接管')
        } catch { }
    }
    Write-Host ("  已接管上一轮守护进程 {0} 个" -f $staleGuards.Count) -ForegroundColor DarkGray
}

$job = [JobKiller]::Create()
$ownDshPid = 0

# ── 1 DSH ──────────────────────────────────────────────────────
Title '1/4 DSH'

# 检测其它正在启动 dsh 的进程。
# 用途：端口尚未监听时，区分「没人管」与「别的启动器正在启动」——后者不能抢占，
# 否则两个启动器会同时拉起 dsh web，在同一个端口上产生冲突。
# 用户自有的启动脚本（如 DSH.lnk 指向的 .cmd）最终也会执行 `dsh web`，因此以命令行为准。
function Get-DshLauncherProcesses {
    Get-CimInstance Win32_Process -Filter "Name='cmd.exe' or Name='node.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $cl = $_.CommandLine
            if (-not $cl) { return $false }
            if ($cl -match 'cf-dshm') { return $false }
            ($cl -match 'dsh(\.cmd)?\s+web') -or ($cl -match 'dsh[^\\/]*\.cmd')
        } | Select-Object ProcessId, Name, CommandLine
}

$listen = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
$loopback = $listen | Where-Object { $_.LocalAddress -eq '127.0.0.1' }

if ($listen -and -not $loopback) {
    Write-Host ("  [停] {0} 被占用但不是 127.0.0.1" -f $Port) -ForegroundColor Red
    $listen | Select-Object LocalAddress,OwningProcess | Format-Table -AutoSize | Out-String | Write-Host
    exit 2
}

if ($loopback) {
    $owner0 = ($loopback | Select-Object -First 1).OwningProcess
    Write-Host ("  已在运行 (PID {0})，复用；不装进作业，关窗口不会影响它" -f $owner0) -ForegroundColor Green
    LogOk ('dsh 复用已有进程 PID=' + $owner0)
} else {
    # 端口空闲，但可能其它启动器正在启动中（进程已起、端口未绑）。
    # 此时拉起会与其争抢端口，因此先等待，不抢先。
    $owner0 = 0
    $launchers = @(Get-DshLauncherProcesses)
    if ($launchers.Count -gt 0) {
        Write-Host ("  端口 {0} 尚未监听，但检测到 {1} 个 dsh 相关进程，判定为正在启动" -f $Port, $launchers.Count) -ForegroundColor Yellow
        foreach ($lx in $launchers) { Write-Host ("    · {0} (PID {1})" -f $lx.Name, $lx.ProcessId) -ForegroundColor DarkGray }
        LogWarn ('检测到其它 dsh 进程 ' + (($launchers | ForEach-Object { $_.ProcessId }) -join ',') + '，等待其完成，不重复拉起')
        Write-Host '  等待其启动完成（最多 30 秒）…' -ForegroundColor DarkGray
        for ($i = 0; $i -lt 50; $i++) {
            Start-Sleep -Milliseconds 600
            $l = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' }
            if ($l) { $owner0 = ($l | Select-Object -First 1).OwningProcess; break }
        }
        if ($owner0) {
            Write-Host ("  已由其它启动器拉起 (PID {0})，复用；不装进作业" -f $owner0) -ForegroundColor Green
            LogOk ('dsh 由其它启动器启动完成，复用 PID=' + $owner0)
        } else {
            Write-Host '  [停] 等待超时，dsh 仍未监听端口' -ForegroundColor Red
            Write-Host '       已检测到其它 dsh 进程，未重复拉起，避免端口争抢。' -ForegroundColor Yellow
            Write-Host '       处理：确认那个启动器是否报错；关闭它之后再运行本脚本。' -ForegroundColor Yellow
            LogErr '检测到其它 dsh 进程但等待超时，未重复拉起以避免端口争抢'
            exit 4
        }
    } else {
    Write-Host '  端口空闲 → 本脚本拉起 dsh web (127.0.0.1)' -ForegroundColor DarkGray
    LogInfo 'dsh 端口空闲，本脚本拉起 dsh web'
    if (Test-Path $webLog) { Move-Item $webLog "$webLog.prev" -Force -ErrorAction SilentlyContinue }
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', "dsh web --no-open > `"$webLog`" 2>&1" -WindowStyle Hidden -PassThru
    # 只盯 cmd 宿主；真正占端口的是它的 node 子进程
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 600
        $l = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' }
        if ($l) { $ownDshPid = ($l | Select-Object -First 1).OwningProcess; break }
    }
    if ($ownDshPid) {
        # 把 dsh 的 node 进程装进作业：关窗口时它也会被清掉
        try {
            $np = Get-Process -Id $ownDshPid -ErrorAction Stop
            Add-ToJob $job $ownDshPid "dsh" | Out-Null
            Write-Host ("  已启动 (PID {0})，已纳入作业" -f $ownDshPid) -ForegroundColor Green
            LogOk ('dsh 已启动并纳入作业 PID=' + $ownDshPid)
        } catch {
            Write-Host ("  已启动 (PID {0})，但纳入作业失败" -f $ownDshPid) -ForegroundColor DarkYellow
            LogWarn ('dsh 已启动 PID=' + $ownDshPid + ' 但纳入作业失败（关窗口可能残留）')
        }
    } else {
        Write-Host '  启动失败，日志：' -ForegroundColor Red
        LogErr 'dsh 启动失败，见 build\dsh-web.log'
        Get-Content $webLog -Tail 12 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
        exit 1
    }
    }   # 结束「无其它 dsh 进程 → 自己拉起」分支
}

# ── 2 鉴权门 ──────────────────────────────────────────────────
Title '2/4 鉴权门'
$gateJs = Join-Path $root 'gate\gate.js'
$gatePort = 3081
$gateListen = Get-NetTCPConnection -LocalPort $gatePort -State Listen -ErrorAction SilentlyContinue
$needStartGate = $true
if ($gateListen) {
    $gp = ($gateListen | Select-Object -First 1).OwningProcess
    Write-Host ("  已在运行 (PID {0})，尝试收编" -f $gp) -ForegroundColor Green
    if (Add-ToJob $job $gp "gate") {
        $needStartGate = $false
        LogOk ('gate 复用已有进程 PID=' + $gp)
    } else {
        Write-Host '  无法收编（已在其它作业中），杀掉重起 …' -ForegroundColor Yellow
        LogWarn ('gate PID=' + $gp + ' 收编失败，杀掉重起')
        Stop-Process -Id $gp -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
}
if ($needStartGate) {
    Write-Host '  拉起 gate.js …' -NoNewline
    LogInfo 'gate 拉起中 …'
    $gateLog = Join-Path $root 'gate\gate.log'
    # 共享本窗口的控制台：关窗口时 Windows 会终止该控制台下的所有进程，
    # 不依赖 Job Object 收编是否成功。
    # 注意：-NoNewWindow 与 -Redirect* 可以共存，不要套 cmd（引号会炸）。
    $gateArgs = @("`"$gateJs`"", '--port', "$gatePort", '--upstream', "$Port")
    if ($Mode -eq 'tunnel') {
        # 无域名模式：让 gate 把 Host 统一成 loopback，DSH 三道门因此全过，
        # 也就不需要在 trustedHosts 里放行那个每次都变的临时域名。
        $gateArgs += @('--forward-host', "localhost:$Port")
    }
    $gp = Start-Process -FilePath 'node.exe' `
        -ArgumentList $gateArgs `
        -RedirectStandardOutput $gateLog -RedirectStandardError (Join-Path $root 'gate\gate.err') `
        -NoNewWindow -PassThru
    Add-ToJob $job $gp.Id "gate" | Out-Null
    Start-Sleep -Seconds 2
    $ok = [bool](Get-NetTCPConnection -LocalPort $gatePort -State Listen -ErrorAction SilentlyContinue)
    if ($ok) { Write-Host ' OK' -ForegroundColor Green; LogOk ('gate 已启动 PID=' + $gp.Id + ' 监听=' + $gatePort) }
    else { Write-Host ' 失败（看 gate\gate.err）' -ForegroundColor Red; LogErr 'gate 启动失败，见 gate\gate.err' }
}

# ── 3 隧道（装进作业） ─────────────────────────────────────────
if ($Mode -eq 'tunnel') {
    # 无域名模式：隧道由你自己起（ngrok / cloudflared quick tunnel），
    # 启动器不管它，也不去抢它的进程。
    Title '3/4 隧道（无域名模式 —— 交给你自己的隧道）'
    Write-Host '  本脚本不拉起隧道。请自行运行其中一条：' -ForegroundColor DarkGray
    Write-Host ('    cloudflared tunnel --url http://127.0.0.1:{0}' -f $gatePort) -ForegroundColor Gray
    Write-Host ('    ngrok http {0}' -f $gatePort) -ForegroundColor Gray
    Write-Host '  然后把它给出的 https:// 地址发给自己即可。' -ForegroundColor DarkGray
    LogInfo '无域名模式：跳过隧道拉起，由用户自行运行外部隧道'
} else {
Title '3/4 隧道'
$cfExisting = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue
$needStartCf = $true
if ($cfExisting) {
    Write-Host ("  已在运行 (PID {0})，尝试收编" -f ($cfExisting.ProcessId -join ',')) -ForegroundColor Green
    $allAdopted = $true
    foreach ($cp in $cfExisting) {
        if (-not (Add-ToJob $job $cp.ProcessId "cloudflared")) { $allAdopted = $false }
    }
    if ($allAdopted) {
        $needStartCf = $false
        LogOk ('cloudflared 复用已有进程 PID=' + ($cfExisting.ProcessId -join ','))
    } else {
        Write-Host '  无法收编（已在其它作业中），杀掉重起 …' -ForegroundColor Yellow
        LogWarn 'cloudflared 收编失败，杀掉重起'
        foreach ($cp in $cfExisting) { Stop-Process -Id $cp.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
    }
}
if ($needStartCf) {
    Write-Host '  拉起 cloudflared …' -NoNewline
    LogInfo 'cloudflared 拉起中 …'
    Remove-Item $cfLog -ErrorAction SilentlyContinue
    # 同 gate：共享控制台，关窗口即被系统终止
    $p = Start-Process -FilePath $cfExe `
        -ArgumentList '--config', $cfCfg, '--protocol', 'http2', 'tunnel', 'run', 'dsh' `
        -RedirectStandardOutput "$cfLog.out" -RedirectStandardError $cfLog `
        -NoNewWindow -PassThru
    Add-ToJob $job $p.Id "cloudflared" | Out-Null
    $ok = $false
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Milliseconds 700
        Write-Host '.' -NoNewline
        if (Test-Path $cfLog) {
            $reg = @(Get-Content $cfLog -ErrorAction SilentlyContinue | Select-String -Pattern 'Registered tunnel connection').Count
            if ($reg -ge 2) { $ok = $true; break }
        }
    }
    Write-Host ''
    if ($ok) { Write-Host '  已注册' -ForegroundColor Green; LogOk ('cloudflared 已注册 PID=' + $p.Id + ' 连接数=' + $reg) }
    else {
        Write-Host '  未注册，日志：' -ForegroundColor Red
        LogErr 'cloudflared 未注册，见 build\cf\run-latest.log'
        Get-Content $cfLog -Tail 8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
    }
}
}

# ── 3 自检 ────────────────────────────────────────────────────
Title '4/4 自检'
if ($Mode -eq 'tunnel') {
    # 无域名模式：公网地址由临时隧道决定，脚本无法预先知道，也就不做公网自检。
    # 只确认两个本地端口在听，剩下的交给你看隧道的输出。
    $gListen = [bool](Get-NetTCPConnection -LocalPort $gatePort -State Listen -ErrorAction SilentlyContinue)
    $dListen = [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' })
    Write-Host ("  gate 在听 {0} : {1}" -f $gatePort, $(if ($gListen) { 'OK' } else { 'DOWN' })) -ForegroundColor $(if ($gListen) { 'Green' } else { 'Red' })
    Write-Host ("  dsh  在听 {0} : {1}" -f $Port, $(if ($dListen) { 'OK' } else { 'DOWN' })) -ForegroundColor $(if ($dListen) { 'Green' } else { 'Red' })
    Write-Host ('  gate 会把 Host 统一改成 localhost:{0}，临时域名怎么变都不用改 DSH 配置' -f $Port) -ForegroundColor DarkGray
    Write-Host '  公网地址请看你那条隧道的输出（ngrok / cloudflared quick tunnel）' -ForegroundColor DarkGray
    LogInfo ('无域名模式自检 gate=' + $gListen + ' dsh=' + $dListen)
} else {
# HTTP2 回源的首个请求要现建连接，可能超过 20 秒。这里主动预热并重试，
# 避免"隧道刚起来就访问"撞在预热窗口里，表现为 502 / 超时。
$code = '000'
for ($try = 1; $try -le 4; $try++) {
    $code = & curl.exe -s -o NUL -w '%{http_code}' --max-time 30 -A 'DshShell/1.9' "https://$Domain/api" 2>$null
    # 530 / 502 是隧道刚建立时的过渡态，继续预热而不是判失败
    if ($code -ne '000' -and $code -ne '530' -and $code -ne '502') { break }
    Write-Host ("  预热中（第 {0} 次）…" -f $try) -ForegroundColor DarkGray
    Start-Sleep -Seconds 3
}
if ($code -eq '000') {
    $apex = ($Domain -split '\.', 2)[1]; $ip = $null
    try { $ip = (Resolve-DnsName $apex -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress } catch { }
    if ($ip) {
        $code = & curl.exe -s -o NUL -w '%{http_code}' --max-time 20 -A 'DshShell/1.9' --resolve "$($Domain):443:$ip" "https://$Domain/api" 2>$null
        if ($code -ne '000') { Write-Host ("  （本地 DNS 旧缓存，已用 {0} 绕过）" -f $ip) -ForegroundColor DarkGray }
    }
}
switch ($code) {
    '401' { Write-Host '  /api = 401 —— 正常（被鉴权门拦住，说明门在工作）' -ForegroundColor Green; LogOk '/api 自检 = 401（鉴权门在工作）' }
    '403' { Write-Host '  /api = 403 —— 域名不在 trustedHosts' -ForegroundColor Red; LogErr '/api 自检 = 403（域名不在 trustedHosts）' }
    '000' { Write-Host '  /api = 000 —— 隧道或 DNS 不通' -ForegroundColor Red; LogErr '/api 自检 = 000（隧道或 DNS 不通）' }
    default { Write-Host ("  /api = {0}" -f $code) -ForegroundColor DarkYellow; LogWarn ('/api 自检 = ' + $code) }
}
# 确认门真的在挡 DSH 内容
$gateOk = & curl.exe -s --max-time 15 "https://$Domain/" 2>$null
if ($gateOk -match 'type=.password.') { Write-Host '  登录页 = 已启用（公网看不到 DSH）' -ForegroundColor Green; LogOk '登录页已启用' }
elseif ($gateOk -match 'dsh web authentication') { Write-Host '  登录页 = ⚠ 未生效！公网能直接看到 DSH 认证页' -ForegroundColor Red; LogErr '登录页未生效：公网能直接看到 DSH 认证页' }
}

Write-Host ''
if ($Mode -eq 'tunnel') {
    Write-Host '  手机地址: 用你那条隧道给的临时域名' -ForegroundColor White
} else {
    Write-Host ("  手机地址: https://{0}/" -f $Domain) -ForegroundColor White
}
if ($ownDshPid -and (Test-Path $webLog)) {
    $m = Select-String -Path $webLog -Pattern 'dsh web:\s*(https?://\S*token=\S+)' -ErrorAction SilentlyContinue
    if ($m) {
        $tok = ([regex]::Match($m[0].Matches[0].Groups[1].Value, 'token=([^&\s]+)')).Groups[1].Value
        $mobile = "https://$Domain/?token=$tok"
        Set-Clipboard -Value $mobile -ErrorAction SilentlyContinue
        Write-Host ''
        Write-Host '  配对链接（已复制）:' -ForegroundColor Green
        Write-Host ("    " + $mobile) -ForegroundColor White
    }
}

# ── 打开浏览器（仅当 dsh 是本脚本拉起的） ──────────────────────
# 复用已有 dsh：说明用户自己那条路已经跑着，别再去开窗口打扰他。
# 自己拉起 dsh：这是一次完整启动，按 DSH.lnk 的习惯把界面打开。
if (-not $NoBrowser) {
    if ($ownDshPid) {
        Start-Sleep -Milliseconds 400
        Write-Host ''
        Write-Host '  正在打开浏览器 …' -ForegroundColor DarkGray
        $openUrl = if ($script:mobile) { $script:mobile } else { "http://127.0.0.1:$Port/" }
        try { Start-Process $openUrl | Out-Null } catch { }
    } else {
        Write-Host ''
        Write-Host '  dsh 是复用的，不打开浏览器（避免打扰已有会话）' -ForegroundColor DarkGray
    }
}

Write-Host ''
Write-Host '──────────────────────────────────────────────' -ForegroundColor DarkGray
LogInfo ('就绪 —— ' + $(if ($Mode -eq 'tunnel') { '无域名模式，公网地址由隧道决定' } else { '手机地址 https://' + $Domain + '/' }) + ' ；关窗口会清场')
# ── 守护进程：主窗口关闭后接管清理 ──────────────────────────────
# 仅靠 Job Object 不足以保证清场：收编失败的进程不在作业内，
# 而在收编之后才派生的子进程也可能逃逸。因此另起一个独立的隐藏进程
# （不进同一个作业），等主脚本消失后清点并强制终止残余。
$guardJs = Join-Path $PSScriptRoot 'cf-dshm-guard.ps1'
if (Test-Path $guardJs) {
    try {
        Start-Process -FilePath 'powershell.exe' `
            -ArgumentList @(
                '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
                '-File', ('"' + $guardJs + '"'),
                '-ParentPid', $PID,
                '-GatePort', "$gatePort",
                '-TunnelName', 'dsh',
                '-OwnDshPid', "$ownDshPid",
                '-LogFile', ('"' + $logFile + '"')
            ) -WindowStyle Hidden | Out-Null
        Write-Host '  守护进程: 已启动（窗口关闭后 3 秒接管清理）' -ForegroundColor DarkGray
        LogInfo ('守护进程已启动，监视主进程 PID=' + $PID)
    } catch {
        Write-Host ('  守护进程: 启动失败 —— ' + $_.Exception.Message) -ForegroundColor Yellow
        LogWarn ('守护进程启动失败: ' + $_.Exception.Message)
    }
} else {
    Write-Host '  守护进程: 未找到 cf-dshm-guard.ps1，仅依赖 Job Object' -ForegroundColor Yellow
    LogWarn '未找到 cf-dshm-guard.ps1，清场仅依赖 Job Object'
}
Write-Host '  关闭本窗口 → 清理本脚本拉起的一切' -ForegroundColor Cyan
if ($ownDshPid) { Write-Host ('    · dsh web (PID ' + $ownDshPid + ') 会被一起停掉') -ForegroundColor DarkGray }
else { Write-Host '    · dsh 是复用别人的，不会被动' -ForegroundColor DarkGray }
Write-Host '    · cloudflared 会被停掉' -ForegroundColor DarkGray
Write-Host '  双击 DSH.lnk → 他会先杀掉本脚本，届时同样全部清场' -ForegroundColor Cyan
Write-Host '──────────────────────────────────────────────' -ForegroundColor DarkGray

# ── 实时日志流 ────────────────────────────────────────────────
# 窗口里滚动显示"值得看的"：认证入口、主文档、被拒请求、全部密码尝试。
# 前端轮询（/api/*、/dsh-*、静态资源，全是 200/303）折叠掉，只计入统计，
# 否则实测 200 行里有 199 行是轮询，窗口根本没法看。
$accFile = Join-Path $root 'gate\gate-access.log'
$audFile = Join-Path $root 'gate\gate-audit.log'

function Read-NewLines {
    param([string]$File, [ref]$Pos)
    if (-not (Test-Path $File)) { return @() }
    try {
        $fs = [System.IO.File]::Open($File, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            if ($fs.Length -lt $Pos.Value) { $Pos.Value = 0 }      # 文件被轮转 → 从头读
            if ($fs.Length -eq $Pos.Value) { return @() }
            $null = $fs.Seek($Pos.Value, [System.IO.SeekOrigin]::Begin)
            $buf = New-Object byte[] ($fs.Length - $Pos.Value)
            $n = $fs.Read($buf, 0, $buf.Length)
            $Pos.Value = $fs.Position
            $txt = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
            return @($txt -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
        } finally { $fs.Dispose() }
    } catch { return @() }
}

function Test-WorthShowing {
    param([string]$Line)
    if ($Line -match '/__gate/') { return $true }              # 认证入口一律显示
    if ($Line -match ' GET / -> ') { return $true }             # 有人打开首页
    if ($Line -match ' -> (4\d\d|5\d\d) ') { return $true }     # 任何被拒/出错
    # 写操作一律显示：发消息、建会话、改设置都属于「用户发出的指令」，
    # 哪怕返回 200 也不折叠，否则看不到自己做了什么
    if ($Line -match ' (POST|PUT|PATCH|DELETE) ') { return $true }
    return $false
}

# ── 把机器格式翻译成人话 ──────────────────────────────────────
# 文件里保持原始格式（方便 Select-String 精确检索），窗口里只说人话。
function Get-Clock([string]$iso) {
    try { return ([datetime]::Parse($iso).ToLocalTime().ToString('HH:mm:ss')) } catch { return $iso }
}
# IPv6 太长会吃掉半行；保留前缀和后缀各够区分，完整值仍在日志文件里
function Get-IPCN([string]$ip) {
    if ($ip.Length -gt 24 -and $ip -match ':') {
        $parts = $ip -split ':'
        if ($parts.Count -ge 5) { return ($parts[0..3] -join ':') + ':…:' + $parts[-1] }
    }
    return $ip
}
function Get-PathCN([string]$p) {
    $base = ($p -split '\?')[0]
    switch -Regex ($base) {
        '^/$'                { return '打开首页' }
        '^/__gate/temp$'     { return '提交临时密码' }
        '^/__gate/local$'    { return '本机密码登录' }
        '^/__gate/register$' { return '首次设备登记' }
        '^/__gate/bind$'     { return '设备绑定链接' }
        '^/__gate/logout$'   { return '清除本机凭证' }
        # 其余一律显示原始路径：概括成「调用接口」会丢失「用户到底做了什么」
        default              { return $base }
    }
}
# 路径过长时截断，保留可辨识的前段
function Get-ShortPath([string]$p) {
    if ($p.Length -le 30) { return $p }
    return $p.Substring(0, 29) + '…'
}
function Get-ClientCN([string]$ua) {
    if (-not $ua) { return '未知客户端' }
    $browser =
        if     ($ua -match 'HuaweiBrowser|ArkWeb') { '华为浏览器' }
        elseif ($ua -match 'DshShell')      { '启动器自检' }
        elseif ($ua -match 'Edg/')          { 'Edge' }
        elseif ($ua -match 'OPR/')          { 'Opera' }
        elseif ($ua -match 'Firefox')       { 'Firefox' }
        elseif ($ua -match 'Chrome/')       { 'Chrome' }
        elseif ($ua -match 'Safari/')       { 'Safari' }
        elseif ($ua -match 'curl')          { 'curl' }
        else                                { '其他客户端' }
    $os =
        if     ($ua -match 'iPhone|iPad')  { 'iPhone' }
        elseif ($ua -match 'OpenHarmony')  { '鸿蒙' }
        elseif ($ua -match 'Android')      { '安卓' }
        elseif ($ua -match 'Windows NT')   { 'Windows' }
        elseif ($ua -match 'Mac OS X')     { 'macOS' }
        elseif ($ua -match 'Linux')        { 'Linux' }
        else                               { '未知系统' }
    return "$browser / $os"
}
function Get-IdentityCN([string]$acl) {
    $dev   = [regex]::Match($acl, 'dev=([^ ]+)').Groups[1].Value
    $sess  = [regex]::Match($acl, 'sess=([^ ]+)').Groups[1].Value
    $temp  = [regex]::Match($acl, 'temp=([^ ]+)').Groups[1].Value
    $local = [regex]::Match($acl, 'local=([^ ]+)').Groups[1].Value
    $stale = [regex]::Match($acl, 'stale=([^ ]+)').Groups[1].Value
    if ($dev -and $dev -ne '-') { return "已登记设备「$dev」" }
    if ($local -eq 'y')         { return '本机直连' }
    if ($temp -eq 'y')          { return '临时通行（限时）' }
    if ($sess -eq 'y')          { return '有效会话' }
    if ($stale -eq 'y')         { return '临时票已过期' }
    return '没有任何凭证'
}
function Get-VerdictCN([int]$code) {
    if ($code -ge 500)  { return '后端出错' }
    if ($code -eq 401)  { return '未授权' }
    if ($code -eq 403)  { return '拒绝' }
    if ($code -eq 404)  { return '找不到' }
    if ($code -ge 400)  { return '被拒' }
    if ($code -eq 303)  { return '重定向' }
    return '放行'
}
function Parse-AccessLine([string]$line) {
    $m = [regex]::Match($line, '^(\S+) (\S+) (\S+) (\S+) -> (\d+) (\d+)ms \| (.*)$')
    if (-not $m.Success) { return $null }
    [pscustomobject]@{
        Time   = Get-Clock $m.Groups[1].Value
        Ip     = $m.Groups[2].Value
        Method = $m.Groups[3].Value
        Path   = $m.Groups[4].Value
        Code   = [int]$m.Groups[5].Value
        Ms     = $m.Groups[6].Value
        Acl    = ($m.Groups[7].Value -split ' \| ')[0]
        Ua     = [regex]::Match($line, 'ua="([^"]*)"').Groups[1].Value
        Prompt = [regex]::Match($line, '\| prompt="([^"]*)"').Groups[1].Value
    }
}

function Format-AccessLine([string]$line) {
    $m = [regex]::Match($line, '^(\S+) (\S+) (\S+) (\S+) -> (\d+) (\d+)ms \| (.*)$')
    if (-not $m.Success) { return $null }
    $t     = Get-Clock $m.Groups[1].Value
    $ip    = $m.Groups[2].Value
    $meth  = $m.Groups[3].Value
    $path  = $m.Groups[4].Value
    $code  = [int]$m.Groups[5].Value
    $ms    = $m.Groups[6].Value
    $acl   = ($m.Groups[7].Value -split ' \| ')[0]
    $ua    = [regex]::Match($line, 'ua="([^"]*)"').Groups[1].Value
    $act   = Get-ShortPath (Get-PathCN $path)
    # 版面：时间 · 是否放行 · 指令（方法 + 路径）· 来源与身份
    return ('{0}  {1,-6} {2,-5} {3,-30} {4} · {5} · {6} · {7}ms' -f
        $t, (Get-VerdictCN $code), $meth, $act, (Get-IPCN $ip), (Get-IdentityCN $acl), (Get-ClientCN $ua), $ms)
}
function Format-AccessLine([string]$line) {
    $m = [regex]::Match($line, '^(\S+) (\S+) (\S+) (\S+) -> (\d+) (\d+)ms \| (.*)$')
    if (-not $m.Success) { return $null }
    $t     = Get-Clock $m.Groups[1].Value
    $ip    = $m.Groups[2].Value
    $meth  = $m.Groups[3].Value
    $path  = $m.Groups[4].Value
    $code  = [int]$m.Groups[5].Value
    $ms    = $m.Groups[6].Value
    $acl   = ($m.Groups[7].Value -split ' \| ')[0]
    $ua    = [regex]::Match($line, 'ua="([^"]*)"').Groups[1].Value
    $act   = Get-ShortPath (Get-PathCN $path)
    # 版面：时间 · 是否放行 · 指令（方法 + 路径）· 来源与身份
    return ('{0}  {1,-6} {2,-5} {3,-30} {4} · {5} · {6} · {7}ms' -f
        $t, (Get-VerdictCN $code), $meth, $act, (Get-IPCN $ip), (Get-IdentityCN $acl), (Get-ClientCN $ua), $ms)
}
function Format-AuditLine([string]$line) {
    $m = [regex]::Match($line, '^(\S+) AUTH channel=(\S+) result=(\S+) ip=(\S+)')
    if (-not $m.Success) { return $null }
    $t     = Get-Clock $m.Groups[1].Value
    $ok    = ($m.Groups[3].Value -eq 'OK')
    $ip    = $m.Groups[4].Value
    $ua    = [regex]::Match($line, 'ua="([^"]*)"').Groups[1].Value
    $ch = switch ($m.Groups[2].Value) {
        'temp'     { '临时白名单' }
        'local'    { '本机入口' }
        'register' { '首次登记' }
        'bind'     { '设备绑定' }
        default    { $m.Groups[2].Value }
    }
    $reason = [regex]::Match($line, 'reason=(\S+)').Groups[1].Value
    $fail   = [regex]::Match($line, 'fail=(\d+)/(\d+)')
    $ttl    = [regex]::Match($line, 'ttl=(\d+min)').Groups[1].Value
    $label  = [regex]::Match($line, 'label=([^ ]+)').Groups[1].Value
    $device = [regex]::Match($line, 'device=([^ ]+)').Groups[1].Value
    $detail =
        if ($reason) {
            switch ($reason) {
                'GLOBAL-LOCKED'        { '已触发全局限速，暂时全部拒绝' }
                'IP-LOCKED'            { '这个来源被锁 10 分钟' }
                'whitelist-not-empty'  { '白名单非空，不允许再登记' }
                'no-temp-passwords'    { '本机还没设置临时密码' }
                default                { $reason }
            }
        }
        elseif ($fail.Success) { '第 ' + $fail.Groups[1].Value + ' 次失败（上限 ' + $fail.Groups[2].Value + ' 次）' }
        elseif ($ttl)          { '通过，有效期 ' + ($ttl -replace 'min$', ' 分钟') }
        elseif ($label)        { '登记为「' + $label + '」' }
        elseif ($device)       { '绑定了设备「' + $device + '」' }
        else                   { '' }
    $verdict = if ($ok) { '通过' } else { '未通过' }
    return ('{0}  {1} · {2} · 来自 {3} · {4} · {5}' -f $t, $verdict, $ch, (Get-IPCN $ip), $detail, (Get-ClientCN $ua))
}

$accPos = 0; $audPos = 0
if (Test-Path $accFile) { $accPos = (Get-Item $accFile).Length }
if (Test-Path $audFile) { $audPos = (Get-Item $audFile).Length }

Write-Host ''
Write-Host '─── 实时日志 ─────────────────────────────────────────────' -ForegroundColor Cyan
Write-Host '   显示：登录尝试 / 打开首页 / 被拒请求' -ForegroundColor DarkGray
Write-Host '   （浏览器在后台刷新页面的请求太多，已折叠，只在每分钟那行计数）' -ForegroundColor DarkGray
Write-Host ''
if (Test-Path $accFile) {
    Get-Content $accFile -Encoding utf8 -Tail 8 | ForEach-Object {
        if (Test-WorthShowing $_) {
            $p = Format-AccessLine $_
            Write-Host ('  ' + $(if ($p) { $p } else { $_ })) -ForegroundColor DarkGray
        }
    }
}
if (Test-Path $audFile) {
    Get-Content $audFile -Encoding utf8 -Tail 3 | ForEach-Object {
        $p = Format-AuditLine $_
        Write-Host ('  ' + $(if ($p) { $p } else { $_ })) -ForegroundColor DarkGray
    }
}

$tick = 0; $statTotal = 0; $statDenied = 0
try {
    while ($true) {
        Start-Sleep -Seconds 2
        $tick++

        foreach ($l in (Read-NewLines $accFile ([ref]$accPos))) {
            $statTotal++
            if ($l -match ' -> (4\d\d|5\d\d) ') { $statDenied++ }
            if (-not (Test-WorthShowing $l)) { continue }
            $x = Parse-AccessLine $l
            if (-not $x) { Write-Host ('  ' + $l) -ForegroundColor Gray; continue }
            if ($x.Prompt) { $promptLines += $x; continue }
            $verdict = Get-VerdictCN $x.Code
            $key = $x.Ip + '|' + $verdict
            if (-not $agg.ContainsKey($key)) {
                $agg[$key] = [pscustomobject]@{
                    First = $x
                    Count = 0
                    Paths = New-Object System.Collections.ArrayList
                }
            }
            $agg[$key].Count++
            $pc = Get-PathCN $x.Path
            if (-not $agg[$key].Paths.Contains($pc) -and $agg[$key].Paths.Count -lt 3) {
                $null = $agg[$key].Paths.Add($pc)
            }
        }
        # 输出：单条照常，多条合并成一行
        foreach ($key in $agg.Keys) {
            $a = $agg[$key]; $x = $a.First
            $verdict = Get-VerdictCN $x.Code
            $col = if ($x.Code -ge 400) { 'DarkYellow' } else { 'Gray' }
            if ($a.Count -eq 1) {
                Write-Host ('  {0}  {1,-6} {2,-5} {3,-30} {4} · {5} · {6} · {7}ms' -f
                    $x.Time, $verdict, $x.Method, (Get-ShortPath (Get-PathCN $x.Path)),
                    (Get-IPCN $x.Ip), (Get-IdentityCN $x.Acl), (Get-ClientCN $x.Ua), $x.Ms) -ForegroundColor $col
            } else {
                $summary = ($a.Paths -join ', ')
                if ($summary.Length -gt 30) { $summary = $summary.Substring(0, 29) + '…' }
                Write-Host ('  {0}  {1,-6} ×{2,-2} {3,-30} {4} · {5} · {6}' -f
                    $x.Time, $verdict, $a.Count, $summary,
                    (Get-IPCN $x.Ip), (Get-IdentityCN $x.Acl), (Get-ClientCN $x.Ua)) -ForegroundColor $col
            }
        }
        # 带 prompt 的请求单独成行，正文另起一行缩进显示
        foreach ($x in $promptLines) {
            $verdict = Get-VerdictCN $x.Code
            $col = if ($x.Code -ge 400) { 'DarkYellow' } else { 'DarkGreen' }
            Write-Host ('  {0}  {1,-6} {2,-5} {3,-30} {4} · {5} · {6} · {7}ms' -f
                $x.Time, $verdict, $x.Method, (Get-ShortPath (Get-PathCN $x.Path)),
                (Get-IPCN $x.Ip), (Get-IdentityCN $x.Acl), (Get-ClientCN $x.Ua), $x.Ms) -ForegroundColor $col
            Write-Host ('            → "' + (Get-Trunc $x.Prompt 120) + '"') -ForegroundColor White
        }
        foreach ($l in (Read-NewLines $audFile ([ref]$audPos))) {
            $col = 'White'
            if ($l -match 'reason=(GLOBAL-LOCKED|IP-LOCKED)') { $col = 'Red' }          # 已触发限速
            elseif ($l -match 'result=FAIL') { $col = 'Yellow' }                        # 密码错
            elseif ($l -match 'result=OK') { $col = 'Green' }                           # 通过 / 发放
            $pretty = Format-AuditLine $l
            Write-Host ('  ' + $(if ($pretty) { $pretty } else { $l })) -ForegroundColor $col
        }

        if ($tick % 30 -eq 0) {   # 每 60 秒一行心跳
            $curOwner = $null
            $lst = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' }
            if ($lst) { $curOwner = ($lst | Select-Object -First 1).OwningProcess }
            $cfOk = [bool](Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue)
            $now = Get-Date -Format 'HH:mm:ss'
            if ($curOwner -and $cfOk) {
                Write-Host ('── {0}  一切正常 · dsh 进程 {1} · 隧道在线 · 这一分钟 {2} 次请求，{3} 次被拒 ──' -f
                    $now, $curOwner, $statTotal, $statDenied) -ForegroundColor DarkCyan
            } else {
                $bad = @()
                if (-not $curOwner) { $bad += 'dsh 没在监听' } else { $bad += ('dsh 进程 ' + $curOwner) }
                if (-not $cfOk) { $bad += '隧道断了' } else { $bad += '隧道在线' }
                Write-Host ('── {0}  出问题了 · {1} · 这一分钟 {2} 次请求 ──' -f
                    $now, ($bad -join ' · '), $statTotal) -ForegroundColor Red
            }
            $statTotal = 0; $statDenied = 0
        }
    }
} finally {
    Write-Host ''
    Write-Host '  正在清场 …' -ForegroundColor Yellow
    LogInfo '收到退出，开始清场'
    if ($ownDshPid -and (Get-Process -Id $ownDshPid -ErrorAction SilentlyContinue)) {
        Write-Host ("  停止本脚本启动的 dsh (PID {0})" -f $ownDshPid) -ForegroundColor Yellow
        LogInfo ('停止本脚本拉起的 dsh PID=' + $ownDshPid)
        Stop-Process -Id $ownDshPid -Force -ErrorAction SilentlyContinue
    }
    Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
        ForEach-Object { LogInfo ('停止 cloudflared PID=' + $_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host '  已清理。' -ForegroundColor Green
    LogInfo '清场完成，启动器退出'
}