#requires -Version 5.1
<#
.SYNOPSIS
    CF-DSHM 守护进程 —— 主窗口关闭后接管清理

.DESCRIPTION
    由 cf-dshm.ps1 以隐藏窗口方式拉起，独立于主脚本运行，不进同一个 Job Object。
    职责：
      1. 轮询等待主脚本进程退出
      2. 再等几秒，让 Job Object 有机会自行清理
      3. 清点并强制终止残余：gate（监听端口者）、cloudflared（本隧道）、
         以及主脚本自己拉起的 dsh
      4. 写一条结论到启动器日志，然后自行退出

    只清理与本启动器相关的进程：
      · 按 gate 端口定位，不按进程名乱杀
      · cloudflared 只匹配 `tunnel run <隧道名>`，不碰其他隧道
      · 复用的 dsh（用户自己起的）不动
#>
param(
    [Parameter(Mandatory = $true)][int]$ParentPid,
    [string]$GatePort = '3081',
    [string]$TunnelName = 'dsh',
    [string]$OwnDshPid = '0',
    [string]$LogFile = '',
    [int]$GraceSeconds = 3
)

$ErrorActionPreference = 'SilentlyContinue'

function GuardLog([string]$msg) {
    if (-not $LogFile) { return }
    try {
        $enc = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText($LogFile,
            ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' [GUARD] ' + $msg + "`r`n"), $enc)
    } catch { }
}

GuardLog ('守护进程启动，父进程 PID=' + $ParentPid + '，gate 端口=' + $GatePort + '，隧道=' + $TunnelName)

# ── 1. 等待主脚本退出 ──────────────────────────────────────────
# 主脚本一旦消失（关窗口 / Ctrl+C / 被 DSH.lnk 强杀），Job Object 会先被系统清理；
# 这里只是等待，不做任何操作，避免和 Job Object 抢时序。
$waited = 0
while (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue) {
    Start-Sleep -Seconds 2
    $waited += 2
    if ($waited -gt 86400) { GuardLog '等待超过 24 小时，放弃'; exit 1 }
}
GuardLog ('父进程已退出（等待 ' + $waited + ' 秒），' + $GraceSeconds + ' 秒后开始清点')

# ── 2. 给 Job Object 留出清理时间 ─────────────────────────────
Start-Sleep -Seconds $GraceSeconds

# ── 杀之前确认职责是否已被移交 ────────────────────────────────
# 如果已经有更新的启动器实例在运行（不是我的父进程），说明有人重开了窗口，
# 它自己的 guard 会负责清理；此时若我继续动手，会把新实例刚拉起的进程杀掉。
$newer = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match 'cf-dshm\.ps1' -and $_.ProcessId -ne $ParentPid })
if ($newer.Count -gt 0) {
    GuardLog ('检测到 ' + $newer.Count + ' 个更新的启动器实例（PID ' + (($newer | ForEach-Object { $_.ProcessId }) -join ',') + '），放弃清理：职责已移交')
    exit 0
}

# ── 3. 清点残余并终止 ─────────────────────────────────────────
$killed = New-Object System.Collections.ArrayList

# 3a) gate：按监听端口定位（最多重试 5 次，给进程退出留时间）
for ($round = 1; $round -le 5; $round++) {
    $listeners = Get-NetTCPConnection -LocalPort ([int]$GatePort) -State Listen -ErrorAction SilentlyContinue
    if (-not $listeners) { break }
    foreach ($c in $listeners) {
        $p = $c.OwningProcess
        if ($p -and $p -ne $PID) {
            try {
                Stop-Process -Id $p -Force -ErrorAction Stop
                $null = $killed.Add('gate:' + $p)
                GuardLog ('终止 gate PID=' + $p + '（第 ' + $round + ' 轮）')
            } catch { GuardLog ('终止 gate PID=' + $p + ' 失败：' + $_.Exception.Message) }
        }
    }
    Start-Sleep -Milliseconds 600
}

# 3b) cloudflared：只杀跑本隧道的那个
Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match ('tunnel\s+run\s+' + [regex]::Escape($TunnelName)) } |
    ForEach-Object {
        $p = $_.ProcessId
        try {
            Stop-Process -Id $p -Force -ErrorAction Stop
            $null = $killed.Add('cloudflared:' + $p)
            GuardLog ('终止 cloudflared PID=' + $p)
        } catch { GuardLog ('终止 cloudflared PID=' + $p + ' 失败：' + $_.Exception.Message) }
    }

# 3c) 主脚本自己拉起的 dsh（复用的不动，那由启动器传入 0）
$ownDsh = 0
[int]::TryParse($OwnDshPid, [ref]$ownDsh) | Out-Null
if ($ownDsh -gt 0) {
    if (Get-Process -Id $ownDsh -ErrorAction SilentlyContinue) {
        try {
            Stop-Process -Id $ownDsh -Force -ErrorAction Stop
            $null = $killed.Add('dsh:' + $ownDsh)
            GuardLog ('终止本脚本拉起的 dsh PID=' + $ownDsh)
        } catch { GuardLog ('终止 dsh PID=' + $ownDsh + ' 失败：' + $_.Exception.Message) }
    }
}

# ── 4. 复核 ───────────────────────────────────────────────────
Start-Sleep -Seconds 1
$left = @()
$l2 = Get-NetTCPConnection -LocalPort ([int]$GatePort) -State Listen -ErrorAction SilentlyContinue
if ($l2) { $left += 'gate(端口仍被占用)' }
$cf2 = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match ('tunnel\s+run\s+' + [regex]::Escape($TunnelName)) }
if ($cf2) { $left += ('cloudflared×' + @($cf2).Count) }

if ($left.Count -gt 0) {
    GuardLog ('⚠ 仍有残余：' + ($left -join ', '))
} elseif ($killed.Count -gt 0) {
    GuardLog ('清理完成，共终止 ' + $killed.Count + ' 个进程：' + ($killed -join ', '))
} else {
    GuardLog '无残余，Job Object 已自行清理干净'
}

exit 0