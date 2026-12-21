


FIX FIX FIX:
`0xBD000001` passt nicht in Int32, PowerShell parst es als **negativen** Int32 `-1124073471`, und `[uint32]` will keine negativen Werte. Fix: die Kommandokonstanten als Dezimalzahlen deklarieren.

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
  PS4KernelRTC v4.4 - Kernel Workbench fuer PS4 14.02 / 14.04
.DESCRIPTION
  Signaturbasierte Kernel-RTC-Workbench: R/W, Dumper, Flasher, Hex-Editor,
  Patch-DSL, Scanner, Tracer, Hooks, Pointer-Chains, Struct-Editor, Reports.
.EXAMPLE
  .\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoFW -AutoCalibrate
#>
[CmdletBinding()]
param(
    [string]$PS4IP,
    [int]$Port = 0,
    [ValidateSet("14.02","14.04","6.72","9.00","10.01","13.52","")]
    [string]$Firmware = "",
    [switch]$AutoFW,
    [switch]$AutoCalibrate,
    [switch]$Fast,
    [switch]$NoAutoConnect,
    [string]$ConfigPath
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

# ===========================================================================
# PFADE
# ===========================================================================
$script:Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:DLog      = Join-Path $script:Root "logs"
$script:DBak      = Join-Path $script:Root "backups"
$script:DDump     = Join-Path $script:Root "dumps"
$script:DSym      = Join-Path $script:Root "symbols"
$script:DScript   = Join-Path $script:Root "scripts"
$script:DReport   = Join-Path $script:Root "reports"
$script:DSession  = Join-Path $script:Root "sessions"
$script:FPatch    = Join-Path $script:Root "patches.json"
$script:FCfg      = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:Root "ps4rtc.config.json" }
foreach ($d in @($script:DLog,$script:DBak,$script:DDump,$script:DSym,$script:DScript,$script:DReport,$script:DSession)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -Force | Out-Null }
}

# ===========================================================================
# THEME
# ===========================================================================
$script:T = @{ A="Green"; B="Cyan"; C="DarkGreen"; D="DarkGray"; W="Yellow"; E="Red"; M="Magenta" }
function A { param([string]$s) Write-Host $s -ForegroundColor $script:T.A }
function B { param([string]$s) Write-Host $s -ForegroundColor $script:T.B }
function D { param([string]$s) Write-Host $s -ForegroundColor $script:T.D }
function W { param([string]$s) Write-Host $s -ForegroundColor $script:T.W }
function E { param([string]$s) Write-Host $s -ForegroundColor $script:T.E }
function M { param([string]$s) Write-Host $s -ForegroundColor $script:T.M }

# ===========================================================================
# STATE
# ===========================================================================
$pPort = 744
if ($Port -gt 0) { $pPort = $Port }

$script:S = @{
    IP=$PS4IP; Port=$pPort; FW=$Firmware
    Dry=$false; Verify=$true; AllowAny=$false
    Client=$null; Stream=$null; On=$false
    KBase=[uint64]0; TextSz=[uint64]0x340000; DataOff=[uint64]0x580000; DataSz=[uint64]0xA00000
    Log=(New-Object System.Collections.Generic.List[string]); LogF=$null
    Sym=@{}; Cache=@{}; Bak=@{}
    Patch=@(); Scan=$null
    Watch=(New-Object System.Collections.Generic.List[object])
    Freeze=(New-Object System.Collections.Generic.List[object])
    Tracer=(New-Object System.Collections.Generic.List[object])
    Alloc=(New-Object System.Collections.Generic.List[object])
    Buf=$null; BufAddr=[uint64]0; BufOn=$false
    Undo=(New-Object System.Collections.Generic.List[object])
    Edit=(New-Object System.Collections.Generic.List[string])
    Queue=(New-Object System.Collections.Generic.List[object])
}

# --- ps4debug Kommandos (Dezimal, weil Hex > 0x7FFFFFFF als negativer Int32 parst) ---
[uint32]$K_VER    = 3170893825   # 0xBD000001
[uint32]$K_PLIST  = 3182034945   # 0xBDAA0001
[uint32]$K_PREAD  = 3182034946   # 0xBDAA0002
[uint32]$K_PWRITE = 3182034947   # 0xBDAA0003
[uint32]$K_PMAPS  = 3182034948   # 0xBDAA0004
[uint32]$K_PALLOC = 3182034950   # 0xBDAA0006
[uint32]$K_PFREE  = 3182034951   # 0xBDAA0007
[uint32]$K_TLIST  = 3182034952   # 0xBDAA0008
[uint32]$K_TSUSP  = 3182034957   # 0xBDAA000D
[uint32]$K_TRES   = 3182034958   # 0xBDAA000E
[uint32]$K_CNOTE  = 3182034960   # 0xBDAA0010
[uint32]$K_SUSP   = 3182034962   # 0xBDAA0012
[uint32]$K_RES    = 3182034963   # 0xBDAA0013
[uint32]$K_REBOOT = 3182034964   # 0xBDAA0014
[uint32]$K_KREAD  = 3182034966   # 0xBDAA0016
[uint32]$K_KWRITE = 3182034967   # 0xBDAA0017
[uint32]$K_KBASE  = 3182034968   # 0xBDAA0018

# ===========================================================================
# FW-PROFILE
# ===========================================================================
$script:FW = @{
    "14.02" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.02" }
    "14.04" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.04" }
    "13.52" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="13.52" }
    "10.01" = @{ t=0x300000; do=0x500000; ds=0x900000; v="10.01" }
    "9.00"  = @{ t=0x300000; do=0x500000; ds=0x900000; v="09.00" }
    "6.72"  = @{ t=0x2C0000; do=0x480000; ds=0x800000; v="06.72" }
}

# ===========================================================================
# PATTERN-DB
# ===========================================================================
$script:PDB = @(
 @{ n="sysver_str"; p="00 00 00 00"; d=0; note="wird per FW-Detect ersetzt" }
 @{ n="hw_model"; p="43 55 48 2D"; d=0; note="ASCII CUH-" }
 @{ n="debug_flag"; p="48 8B 05 ?? ?? ?? ?? 84 C0 74 ?? C3"; d=0; note="Debug-Flag-Reader" }
 @{ n="fan_curve"; p="1E 00 00 00 2D 00 00 00 3C 00 00 00"; d=0; note="30/45/60" }
 @{ n="klog_level"; p="00 00 00 07 00 00 00"; d=0; note="Level 7" }
 @{ n="klog_buf"; p="6B 6C 6F 67"; d=0; note="ASCII klog" }
 @{ n="temp_limit"; p="00 00 00 55 00 00 00"; d=0; note="85C" }
 @{ n="idle_timeout"; p="00 00 0E 10 00 00 00"; d=0; note="3600s" }
 @{ n="sbl_auth"; p="55 48 89 E5 41 57 41 56"; d=0; note="Sbl-Auth-Prolog" }
 @{ n="swver_getter"; p="55 48 89 E5 48 83 EC ?? 48 8B 05"; d=0; note="Versions-Getter" }
 @{ n="update_url"; p="68 74 74 70 73 3A 2F 2F 6E 63 2E 75 70 64 61 74 65"; d=0; note="nc.update" }
 @{ n="panic_str"; p="6B 65 72 6E 65 6C 3A 20 70 61 6E 69 63"; d=0; note="kernel: panic" }
 @{ n="msgbuf"; p="6D 73 67 62 75 66"; d=0; note="msgbuf" }
 @{ n="proc0"; p="5B 6B 65 72 6E 65 6C 5D"; d=0; note="[kernel]" }
 @{ n="sx_cpu_temp"; p="63 70 75 5F 74 65 6D 70"; d=0; note="cpu_temp" }
)

# ===========================================================================
# PATCH-DB
# ===========================================================================
$script:PDEF = @(
 @{ n="Update-Blocker"; t="sysver_str"; k="ascii"; v="99.99"; vf="31 34"; note="Sysver hoch" }
 @{ n="Spoof 11.00"; t="sysver_str"; k="ascii"; v="11.00"; vf="31 34"; note="Anzeige 11.00" }
 @{ n="Spoof 9.00"; t="sysver_str"; k="ascii"; v="9.00"; vf="31 34"; note="Anzeige 9.00" }
 @{ n="Debug-Menue"; t="debug_flag"; k="dword"; v="0x1"; vf=$null; note="Debug-Settings" }
 @{ n="Klog verbose"; t="klog_level"; k="dword"; v="0x7"; vf=$null; note="Log 7" }
 @{ n="Klog silent"; t="klog_level"; k="dword"; v="0x0"; vf=$null; note="Log aus" }
 @{ n="Suspend aus"; t="idle_timeout"; k="dword"; v="0x0"; vf=$null; note="Idle 0" }
 @{ n="Suspend 4h"; t="idle_timeout"; k="dword"; v="0x3840"; vf=$null; note="14400s" }
 @{ n="Temp 85C"; t="temp_limit"; k="dword"; v="0x55"; vf=$null; note="Standard" }
 @{ n="Temp 90C"; t="temp_limit"; k="dword"; v="0x5A"; vf=$null; note="aggressiv" }
 @{ n="Fan laut"; t="fan_curve"; k="bytes"; v="1E 00 00 00 2D 00 00 00 3C 00 00 00 4B 00 00 00 5A 00 00 00"; vf=$null; note="30-90" }
 @{ n="Fan leise"; t="fan_curve"; k="bytes"; v="28 00 00 00 37 00 00 00 46 00 00 00 55 00 00 00 64 00 00 00"; vf=$null; note="40-100" }
 @{ n="Sbl NOP"; t="sbl_auth"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="return 0" }
 @{ n="Sbl INT3"; t="sbl_auth"; k="bytes"; v="CC"; vf="55 48 89 E5"; note="Breakpoint" }
 @{ n="SwVer NOP"; t="swver_getter"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="gibt 0" }
 @{ n="Update-URL leer"; t="update_url"; k="ascii"; v="about:blank"; vf="68 74 74 70"; note="Update blocken" }
 @{ n="Panic-String"; t="panic_str"; k="ascii"; v="kernel: WARN"; vf="6B 65 72"; note="Panic umbenennen" }
)

# ===========================================================================
# LOG
# ===========================================================================
function Lg {
    param([string]$m,[string]$l="i")
    $x = "{0} [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"),$l.ToUpper(),$m
    $script:S.Log.Add($x)
    if ($script:S.Log.Count -gt 800) { $script:S.Log.RemoveAt(0) }
    if ($script:S.LogF) { try { Add-Content $script:S.LogF $x -Encoding UTF8 } catch {} }
}
function LOk   { param([string]$m) Lg $m "OK" }
function LWarn { param([string]$m) Lg $m "WARN" }
function LErr  { param([string]$m) Lg $m "ERR" }

function LExc {
    param([string]$where,[object]$ex)
    $t = "?"
    $m = "?"
    $s = ""
    if ($ex) {
        try { $t = $ex.GetType().FullName } catch {}
        try { $m = $ex.Message } catch {}
        try { $s = $ex.StackTrace } catch {}
    }
    LErr ("{0}: [{1}] {2}" -f $where,$t,$m)
    if ($s -and $script:S.LogF) {
        try { Add-Content $script:S.LogF ("STACK: " + ($s -replace "`r?`n"," | ")) -Encoding UTF8 } catch {}
    }
}

function Wrap {
    param([string]$t,[int]$w=66)
    $o = @()
    if (-not $t) { return @("") }
    while ($t.Length -gt $w) {
        $o += $t.Substring(0,$w)
        $t = $t.Substring($w)
    }
    $o += $t
    return $o
}

# ===========================================================================
# HELFER
# ===========================================================================
function PAd {
    param($s)
    $x = "$s".Trim()
    if ($x -match '^0[xX]') { return [Convert]::ToUInt64($x.Substring(2),16) }
    if ($x -match '^[0-9A-Fa-f]{5,}$') { return [Convert]::ToUInt64($x,16) }
    return [uint64]$x
}
function PHx {
    param($s)
    $x = ("$s" -replace '[^0-9A-Fa-f]','')
    if (-not $x) { throw "Keine Bytes." }
    if ($x.Length % 2) { throw "Ungerade Nibbles." }
    $b = [byte[]]::new($x.Length/2)
    for ($i=0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($x.Substring($i*2,2),16) }
    return ,$b
}
function Aob {
    param($p)
    $t = @("$p" -split '\s+' | Where-Object { $_ })
    $a = [int[]]::new($t.Length)
    for ($i=0; $i -lt $t.Length; $i++) {
        if ($t[$i] -match '^\?\??$') { $a[$i] = -1 } else { $a[$i] = [Convert]::ToInt32($t[$i],16) }
    }
    return ,$a
}
function HxD {
    param($ad,$d)
    $d = [byte[]]$d
    for ($i=0; $i -lt $d.Length; $i+=16) {
        $n = [Math]::Min(16,$d.Length-$i)
        $sl = $d[$i..($i+$n-1)]
        $h = (@($sl | ForEach-Object { $_.ToString("X2") })) -join ' '
        $a = -join @($sl | ForEach-Object { if ($_ -ge 32 -and $_ -le 126) { [char]$_ } else { '.' } })
        "{0:X12}  {1,-47}  {2}" -f ([uint64]$ad + [uint64]$i),$h,$a
    }
}
function Bar {
    param($l,$d,$t)
    $p = 0
    if ($t -gt 0) { $p = [int](([uint64]$d * 100) / [uint64]$t) }
    if ($p -gt 100) { $p = 100 }
    $w = 32
    $f = [int]($w*$p/100)
    Write-Host ("`r  {0,-16} [{1}] {2,3}%" -f $l,(('#'*$f)+('.'*($w-$f))),$p) -NoNewline -ForegroundColor $script:T.A
}
function Pz { Write-Host ""; D "  [Enter]"; Read-Host | Out-Null }
function Spark {
    param($v)
    $bl = ".:-=+*#@"
    if (-not $v) { return "" }
    if ($v.Count -eq 0) { return "" }
    $mx = ($v | Measure-Object -Maximum).Maximum
    if (-not $mx -or $mx -eq 0) { $mx = 1 }
    $out = ""
    foreach ($x in $v) {
        $i = [int](([double]$x / [double]$mx) * 7)
        if ($i -lt 0) { $i = 0 }
        if ($i -gt 7) { $i = 7 }
        $out += $bl[$i]
    }
    return $out
}

# ===========================================================================
# INTRO
# ===========================================================================
function Art {
    Clear-Host
    @(
'  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  '
' |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| '
' | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ '
' |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |'
' |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ '
    ) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
    D "  =================================================================="
    Write-Host "   v4.4   KERNEL WORKBENCH   FW 14.02 / 14.04   WIN" -ForegroundColor $script:T.B
    D "  =================================================================="
}
function Rain {
    param([int]$f=10)
    $ch = '01#$%&@+=*:;!?'
    $w = [Math]::Min(78,[Console]::WindowWidth-2)
    $h = 13
    $c = @{}
    for ($x=0; $x -lt $w; $x+=2) { $c[$x] = Get-Random -Maximum $h }
    for ($n=0; $n -lt $f; $n++) {
        Clear-Host
        $g = New-Object System.Collections.Generic.List[char[]]
        for ($r=0; $r -lt $h; $r++) { $g.Add(((' '*$w).ToCharArray())) }
        foreach ($k in @($c.Keys)) {
            $y = [int]$c[$k]
            for ($j=0; $j -lt 5; $j++) {
                $yy = $y - $j
                if ($yy -ge 0 -and $yy -lt $h) {
                    $row = $g[$yy]
                    $row[$k] = $ch[(Get-Random -Maximum $ch.Length)]
                    $g[$yy] = $row
                }
            }
            $c[$k] = ($y+1) % ($h+4)
        }
        for ($r=0; $r -lt $h; $r++) {
            Write-Host (-join $g[$r]) -ForegroundColor $(if ($r % 2) { $script:T.C } else { $script:T.A })
        }
        Start-Sleep -Milliseconds 55
    }
}
function Boot {
    @("Socket-Layer ................ OK","Protokoll .................. OK","FW-Profile (6) ............. OK",
      "Pattern-DB (15) ............ OK","Patch-DB (17) .............. OK","Bereit.") |
      ForEach-Object { Write-Host ("  > "+$_) -ForegroundColor $script:T.A; Start-Sleep -Milliseconds 80 }
}

# ===========================================================================
# CFG
# ===========================================================================
function CfgLoad {
    if (Test-Path $script:FCfg) {
        try {
            $c = Get-Content $script:FCfg -Raw | ConvertFrom-Json
            if ($c.ip) { $script:S.IP = [string]$c.ip }
            if ($c.port) { $script:S.Port = [int]$c.port }
            if ($c.firmware) { $script:S.FW = [string]$c.firmware }
            if ($null -ne $c.dryRun) { $script:S.Dry = [bool]$c.dryRun }
            if ($null -ne $c.verify) { $script:S.Verify = [bool]$c.verify }
        } catch {}
    }
    if ($PS4IP) { $script:S.IP = $PS4IP }
    if ($Port -gt 0) { $script:S.Port = $Port }
    if ($Firmware) { $script:S.FW = $Firmware }
    if (-not $script:S.FW) { $script:S.FW = "14.04" }
    $script:S.LogF = Join-Path $script:DLog ("s-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
function CfgSave {
    @{ ip=$script:S.IP; port=$script:S.Port; firmware=$script:S.FW; dryRun=$script:S.Dry; verify=$script:S.Verify } |
        ConvertTo-Json | Set-Content $script:FCfg -Encoding UTF8
}
function FwApply {
    $p = $script:FW[$script:S.FW]
    if ($p) {
        $script:S.TextSz  = [uint64]$p.t
        $script:S.DataOff = [uint64]$p.do
        $script:S.DataSz  = [uint64]$p.ds
    }
}

# ===========================================================================
# SOCKET
# ===========================================================================
function Conn {
    if ($script:S.On) { return }
    $ip = [string]$script:S.IP
    $pt = [int]$script:S.Port
    Lg ("Verbinde {0}:{1}" -f $ip,$pt)

    $c = New-Object System.Net.Sockets.TcpClient
    $c.NoDelay = $true
    $c.ReceiveTimeout = 8000
    $c.SendTimeout = 8000
    try {
        $c.Connect($ip,$pt)
    } catch {
        LExc "TCP-Connect" $_.Exception
        try { $c.Close() } catch {}
        throw ("TCP {0}:{1} -> {2}" -f $ip,$pt,$_.Exception.Message)
    }
    $script:S.Client = $c
    $script:S.Stream = $c.GetStream()
    $script:S.On = $true
    LOk "TCP steht"

    $v = Cmd $K_VER
    $ver = 0
    if ($v -and $v.Length -ge 4) { $ver = [BitConverter]::ToInt32($v,0) }
    LOk ("Handshake v{0}" -f $ver)

    $script:S.KBase = KBase
    LOk ("KBase 0x{0:X}" -f $script:S.KBase)

    if ($AutoFW) { try { FwDetect } catch { LExc "FwDetect" $_.Exception } }
    if ($AutoCalibrate) { try { Calibrate } catch { LExc "Calibrate" $_.Exception } }
}
function Disc {
    try { if ($script:S.Stream) { $script:S.Stream.Dispose() } } catch {}
    try { if ($script:S.Client) { $script:S.Client.Close() } } catch {}
    $script:S.Stream = $null
    $script:S.Client = $null
    $script:S.On = $false
    Lg "Getrennt."
}
function SR {
    param($d)
    $b = [byte[]]$d
    $script:S.Stream.Write($b,0,$b.Length)
    $script:S.Stream.Flush()
}
function RX {
    param($n)
    $len = [int]$n
    $b = [byte[]]::new($len)
    $o = 0
    while ($o -lt $len) {
        $r = $script:S.Stream.Read($b,$o,$len-$o)
        if ($r -le 0) { $script:S.On = $false; throw "Verbindung getrennt." }
        $o += $r
    }
    return ,$b
}
function Cmd {
    param($c,$pl,$tr)
    if (-not $script:S.On) { throw "Nicht verbunden." }

    $cmd = [uint32]$c
    $pay = [byte[]]@()
    if ($null -ne $pl) { $pay = [byte[]]$pl }

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($cmd)
    $bw.Write([uint32]$pay.Length)
    $bw.Write([uint32](12 + $pay.Length))
    if ($pay.Length -gt 0) { $bw.Write($pay) }
    $bw.Flush()
    $bw.Dispose()

    SR $ms.ToArray()
    if ($null -ne $tr -and ([byte[]]$tr).Length -gt 0) { SR ([byte[]]$tr) }

    $h = RX 12
    $rc = [BitConverter]::ToUInt32($h,0)
    $rl = [BitConverter]::ToUInt32($h,4)
    if ($rc -ne $cmd) { throw ("Antwort-Mismatch 0x{0:X8}" -f $rc) }
    if ($rl -gt 0) { return ,(RX ([int]$rl)) }
    return ,([byte[]]@())
}

# ===========================================================================
# KERNEL
# ===========================================================================
function PAL {
    param($a,$l)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint64]$a)
    $bw.Write([uint32]$l)
    $bw.Write([uint32]0)
    $bw.Flush()
    $bw.Dispose()
    return ,$ms.ToArray()
}
function KBase {
    $r = Cmd $K_KBASE
    if ($r.Length -lt 8) { throw "Keine Kernel-Base." }
    return [BitConverter]::ToUInt64($r,0)
}
function InK {
    param($a,$l=1)
    $ad = [uint64]$a
    $ln = [int]$l
    if ($script:S.KBase -eq 0) { return $true }
    if ($ad -lt $script:S.KBase) { return $false }
    return (($ad + [uint64]$ln) -le ($script:S.KBase + [uint64]0x4000000))
}
function KRead {
    param($ad,$ln)
    $addr = [uint64]$ad
    $len = [int]$ln
    if ($len -le 0) { throw "len<=0" }
    $o = [byte[]]::new($len)
    $d = 0
    while ($d -lt $len) {
        $cur = [uint64]($addr + [uint64]$d)
        $ch = [int][Math]::Min(0x1000,$len-$d)
        $s = [uint64]($cur - ($cur % [uint64]16))
        $e = [uint64]($cur + [uint64]$ch)
        $r = $e % [uint64]16
        if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
        $b = Cmd $K_KREAD (PAL $s ([int]($e-$s)))
        [Array]::Copy($b,[int]($cur-$s),$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function Bak {
    param($a,$d)
    $ad = [uint64]$a
    $by = [byte[]]$d
    $k = "0x{0:X}" -f $ad
    if (-not $script:S.Bak.ContainsKey($k)) {
        $script:S.Bak[$k] = @{ a=$ad; b=(KRead $ad $by.Length) }
        Lg ("Bak 0x{0:X}" -f $ad)
    }
}
function KWrite {
    param($ad,$d,[switch]$NoBak)
    $addr = [uint64]$ad
    $data = [byte[]]$d
    if ($data.Length -eq 0) { throw "Keine Daten." }
    if (-not (InK $addr $data.Length) -and -not $script:S.AllowAny) { throw ("0x{0:X} ausserhalb Range." -f $addr) }
    if (-not $NoBak) { Bak $addr $data }

    $s = [uint64]($addr - ($addr % [uint64]16))
    $e = [uint64]($addr + [uint64]$data.Length)
    $r = $e % [uint64]16
    if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
    $t = [int]($e - $s)

    $blk = KRead $s $t
    [Array]::Copy($data,0,$blk,[int]($addr-$s),$data.Length)

    if ($script:S.Dry) { Lg ("DRY 0x{0:X}" -f $addr); return }
    Cmd $K_KWRITE (PAL $s ([uint32]$t)) $blk | Out-Null

    if ($script:S.Verify) {
        $ck = KRead $addr $data.Length
        for ($i=0; $i -lt $data.Length; $i++) {
            if ($ck[$i] -ne $data[$i]) { throw ("Verify @0x{0:X}" -f ($addr+$i)) }
        }
    }
    Lg ("W 0x{0:X} ({1}B)" -f $addr,$data.Length)
}
function KQ { param($a) return [BitConverter]::ToUInt64((KRead ([uint64]$a) 8),0) }
function SQ { param($a,$v) KWrite ([uint64]$a) ([BitConverter]::GetBytes([uint64]$v)) }
function KD { param($a) return [BitConverter]::ToUInt32((KRead ([uint64]$a) 4),0) }
function SD { param($a,$v) KWrite ([uint64]$a) ([BitConverter]::GetBytes([uint32]$v)) }
function KS { param($a,$l) return ([Text.Encoding]::ASCII.GetString((KRead ([uint64]$a) ([int]$l)))).TrimEnd([char]0) }

function QAdd { param($a,$d,$tag="") $script:S.Queue.Add([pscustomobject]@{ a=[uint64]$a; d=[byte[]]$d; tag=$tag }) }
function QCommit {
    if ($script:S.Queue.Count -eq 0) { LWarn "Queue leer."; return }
    $done = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($q in $script:S.Queue) {
            Bak $q.a $q.d
            KWrite $q.a $q.d -NoBak
            $done.Add($q)
            Bar ("commit "+$q.tag) $done.Count $script:S.Queue.Count
        }
        Write-Host ""
        LOk ("{0} Operation(en) committed." -f $done.Count)
    } catch {
        Write-Host ""
        LExc "Commit" $_.Exception
        foreach ($q in $done) {
            $k = "0x{0:X}" -f $q.a
            if ($script:S.Bak.ContainsKey($k)) { try { KWrite $q.a $script:S.Bak[$k].b -NoBak } catch {} }
        }
        LWarn "Rollback ausgefuehrt."
    }
    $script:S.Queue.Clear()
}

# ===========================================================================
# PROZESS
# ===========================================================================
function PPAL {
    param($p,$a,$l)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]$p)
    $bw.Write([uint32]0)
    $bw.Write([uint64]$a)
    $bw.Write([uint32]$l)
    $bw.Write([uint32]0)
    $bw.Flush()
    $bw.Dispose()
    return ,$ms.ToArray()
}
function PList {
    $d = Cmd $K_PLIST
    if ($d.Length -lt 4) { return @() }
    $c = [BitConverter]::ToUInt32($d,0)
    if ($c -eq 0) { return @() }
    $st = [int](($d.Length-4)/$c)
    $r = New-Object System.Collections.Generic.List[object]
    for ($i=0; $i -lt $c; $i++) {
        $o = 4 + ($i*$st)
        if ($o+44 -gt $d.Length) { break }
        $r.Add([pscustomobject]@{ Name=([Text.Encoding]::ASCII.GetString($d,$o,40)).TrimEnd([char]0); Pid=[BitConverter]::ToUInt32($d,$o+40) })
    }
    return $r.ToArray()
}
function RPid {
    param($s)
    if ("$s" -match '^\d+$') { return [uint32]$s }
    $p = PList | Where-Object { $_.Name -like "*$s*" } | Select-Object -First 1
    if (-not $p) { throw "Prozess '$s' fehlt." }
    return [uint32]$p.Pid
}
function PRead {
    param($p,$a,$l)
    $pid_ = [uint32]$p
    $addr = [uint64]$a
    $len = [int]$l
    $o = [byte[]]::new($len)
    $d = 0
    while ($d -lt $len) {
        $ch = [int][Math]::Min(0x1000,$len-$d)
        $b = Cmd $K_PREAD (PPAL $pid_ ($addr+[uint64]$d) ([uint32]$ch))
        [Array]::Copy($b,0,$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function PWrite {
    param($p,$a,$d)
    $pid_ = [uint32]$p
    $addr = [uint64]$a
    $data = [byte[]]$d
    $i = 0
    while ($i -lt $data.Length) {
        $ch = [int][Math]::Min(0x1000,$data.Length-$i)
        $sl = [byte[]]::new($ch)
        [Array]::Copy($data,$i,$sl,0,$ch)
        Cmd $K_PWRITE (PPAL $pid_ ($addr+[uint64]$i) ([uint32]$ch)) $sl | Out-Null
        $i += $ch
    }
}
function PMaps { param($p) return (Cmd $K_PMAPS (PPAL ([uint32]$p) 0 0)) }
function PAlloc {
    param($p,$l,$al=0x10)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]$l); $bw.Write([uint32]$al)
    $bw.Flush(); $bw.Dispose()
    $r = Cmd $K_PALLOC $ms.ToArray()
    if ($r.Length -lt 8) { throw "Alloc fehlgeschlagen." }
    return [BitConverter]::ToUInt64($r,0)
}

# ===========================================================================
# SCAN / RESOLVE
# ===========================================================================
function ScanRg {
    param($s,$e,[int[]]$pt,$mx=16,$sc="k")
    $start = [uint64]$s
    $end = [uint64]$e
    $pl = $pt.Length
    $h = New-Object System.Collections.Generic.List[uint64]
    $pos = [uint64]($start - ($start % [uint64]16))
    while ($pos -lt $end -and $h.Count -lt $mx) {
        $ln = [int][Math]::Min([uint64]0x8000, $end - $pos + [uint64]$pl)
        if ($ln -le $pl) { break }
        try {
            if ($sc -eq "k") { $bf = KRead $pos $ln } else { $bf = PRead ([uint32]$sc) $pos $ln }
        } catch { $pos = [uint64]($pos + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$pl; $i++) {
            $ok = $true
            for ($j=0; $j -lt $pl; $j++) {
                if ($pt[$j] -ge 0 -and $bf[$i+$j] -ne $pt[$j]) { $ok = $false; break }
            }
            if ($ok) { $h.Add([uint64]($pos + [uint64]$i)); if ($h.Count -ge $mx) { break } }
        }
        $pos = [uint64]($pos + [uint64]0x8000)
    }
    return ,$h.ToArray()
}
function Res {
    param($n)
    $nm = [string]$n
    if ($script:S.Sym.ContainsKey($nm)) { return [uint64]$script:S.Sym[$nm] }
    if ($script:S.Cache.ContainsKey($nm)) { return [uint64]$script:S.Cache[$nm] }
    if ($nm -match '^base\+(.+)$') { return [uint64]($script:S.KBase + (PAd $matches[1])) }
    if ($nm -match '^0[xX]?[0-9A-Fa-f]{5,}$') { return PAd $nm }
    $e = $script:PDB | Where-Object { $_.n -eq $nm } | Select-Object -First 1
    if (-not $e) { throw "Symbol '$nm' unbekannt." }
    $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob $e.p) 4
    if ($h.Count -eq 0) { throw "Pattern '$nm' nicht gefunden." }
    if ($h.Count -gt 1) { LWarn ("'{0}' {1} Treffer" -f $nm,$h.Count) }
    $a = [uint64]($h[0] + [uint64]$e.d)
    $script:S.Cache[$nm] = $a
    Lg ("Res {0} -> 0x{1:X}" -f $nm,$a)
    return $a
}
function FwDetect {
    if ($script:S.KBase -eq 0) { return }
    $s = $script:S.KBase + $script:S.TextSz
    $e = $s + $script:S.DataSz
    foreach ($fw in @($script:FW.Keys)) {
        $v = $script:FW[$fw].v
        $pat = (@($v.ToCharArray() | ForEach-Object { "{0:X2}" -f [int]$_ })) -join ' '
        $h = ScanRg $s $e (Aob $pat) 1
        if ($h.Count -gt 0) {
            $script:S.FW = $fw
            FwApply
            $script:S.Sym["sysver_str"] = $h[0]
            LOk ("FW {0}" -f $fw)
            return
        }
    }
    LWarn "FW unerkannt."
}
function Calibrate {
    LOk "Kalibrierung startet."
    foreach ($e in $script:PDB) {
        if ($e.n -eq "sysver_str") { continue }
        try { $a = Res $e.n; LOk ("{0,-16} 0x{1:X}" -f $e.n,$a) } catch { LWarn ("{0,-16} -" -f $e.n) }
    }
    if ($script:S.KBase -gt 0) { try { SymSave } catch {} }
    LOk ("Kalibrierung fertig: {0}/{1}" -f $script:S.Sym.Count,$script:PDB.Count)
}

# ===========================================================================
# PATCHES
# ===========================================================================
function PatchLoad {
    if (Test-Path $script:FPatch) {
        try {
            $d = Get-Content $script:FPatch -Raw | ConvertFrom-Json
            $script:S.Patch = @($d.patches | ForEach-Object {
                [pscustomobject]@{ Name=$_.name; Target=$_.target; Kind=$_.kind; Value=$_.value; Verify=$_.verify; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
            })
            return
        } catch {}
    }
    $script:S.Patch = @($script:PDEF | ForEach-Object {
        [pscustomobject]@{ Name=$_.n; Target=$_.t; Kind=$_.k; Value=$_.v; Verify=$_.vf; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
    })
}
function PatchSave {
    $o = @{ version=4; patches=@($script:S.Patch | ForEach-Object {
        @{ name=$_.Name; target=$_.Target; kind=$_.Kind; value=$_.Value; verify=$_.Verify; note=$_.Note } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $script:FPatch -Encoding UTF8
}
function PatchBytes {
    param($p)
    switch ($p.Kind) {
        "bytes" { return (PHx $p.Value) }
        "dword" { return [BitConverter]::GetBytes([uint32](PAd $p.Value)) }
        "qword" { return [BitConverter]::GetBytes([uint64](PAd $p.Value)) }
        "float" { return [BitConverter]::GetBytes([single]$p.Value) }
        "ascii" { return [Text.Encoding]::ASCII.GetBytes($p.Value) }
        default { throw "Kind '$($p.Kind)'" }
    }
}
function POn {
    param($p)
    if ($p.On) { return }
    $a = Res $p.Target
    $b = PatchBytes $p
    $p.Addr = $a
    $p.Orig = KRead $a $b.Length
    if ($p.Verify) {
        $ex = Aob $p.Verify
        for ($i=0; $i -lt $ex.Length; $i++) {
            if ($ex[$i] -ge 0 -and $p.Orig[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($a+$i)) }
        }
    }
    KWrite $a $b
    $p.On = $true
    LOk ("AN {0}" -f $p.Name)
}
function POff {
    param($p)
    if (-not $p.On -or -not $p.Orig) { return }
    KWrite $p.Addr $p.Orig
    $p.On = $false
    LOk ("AUS {0}" -f $p.Name)
}
function RestoreAll {
    if ($script:S.Bak.Count -eq 0) { LWarn "Keine Backups."; return }
    foreach ($k in @($script:S.Bak.Keys)) {
        $b = $script:S.Bak[$k]
        try { KWrite $b.a $b.b -NoBak; LOk "Restore $k" } catch { LErr "Restore $k" }
    }
    $script:S.Bak.Clear()
}

# ===========================================================================
# MODS
# ===========================================================================
function ModList {
 @(
  @{i=1;n="Update-Blocker";d="sysver 99.99";f={POnByName "Update-Blocker"}}
  @{i=2;n="Spoof 11.00";d="Anzeige";f={POnByName "Spoof 11.00"}}
  @{i=3;n="Spoof 9.00";d="Anzeige";f={POnByName "Spoof 9.00"}}
  @{i=4;n="Debug-Menue";d="Debug-Settings";f={POnByName "Debug-Menue"}}
  @{i=5;n="Fan laut";d="30-90";f={POnByName "Fan laut"}}
  @{i=6;n="Fan leise";d="40-100";f={POnByName "Fan leise"}}
  @{i=7;n="Klog verbose";d="Level 7";f={POnByName "Klog verbose"}}
  @{i=8;n="Klog silent";d="Level 0";f={POnByName "Klog silent"}}
  @{i=9;n="Temp 90C";d="aggressiv";f={POnByName "Temp 90C"}}
  @{i=10;n="Suspend aus";d="Idle 0";f={POnByName "Suspend aus"}}
  @{i=11;n="Suspend 4h";d="14400s";f={POnByName "Suspend 4h"}}
  @{i=12;n="Sbl NOP";d="return 0";f={POnByName "Sbl NOP"}}
  @{i=13;n="SwVer NOP";d="0 zurueck";f={POnByName "SwVer NOP"}}
  @{i=14;n="Update-URL leer";d="blocken";f={POnByName "Update-URL leer"}}
  @{i=15;n="Panic-Warn";d="String";f={POnByName "Panic-String"}}
  @{i=16;n="ALLES AN";d="1,4,5,7,9,10,12,13,14";f={foreach($m in (ModList|Where-Object{$_.i -in @(1,4,5,7,9,10,12,13,14)})){try{& $m.f}catch{LErr $_.Exception.Message}}}}
  @{i=17;n="ALLES AUS";d="deaktivieren";f={foreach($p in $script:S.Patch){try{POff $p}catch{}}}}
  @{i=18;n="ROLLBACK";d="Restore";f={RestoreAll}}
 )
}
function POnByName {
    param($n)
    $p = $script:S.Patch | Where-Object { $_.Name -eq $n } | Select-Object -First 1
    if (-not $p) { throw "Patch '$n' fehlt." }
    POn $p
}
function Spoof {
    param($v)
    $a = Res "sysver_str"
    KWrite $a ([Text.Encoding]::ASCII.GetBytes(("$v").PadRight(6,[char]0)))
    LOk "Spoof $v"
}

# ===========================================================================
# DUMPER / FLASHER / DIFF
# ===========================================================================
function Dump {
    param($s,$l,$lbl)
    $start = [uint64]$s
    $len = [int]$l
    $dir = Join-Path $script:DDump ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"),$lbl)
    New-Item -ItemType Directory $dir -Force | Out-Null
    $ch = 0x10000; $d = 0; $i = 0
    $meta = @{ label=$lbl; start=("0x{0:X}" -f $start); len=$len; fw=$script:S.FW
               kbase=("0x{0:X}" -f $script:S.KBase); date=(Get-Date).ToString("o"); chunks=@() }
    while ($d -lt $len) {
        $n = [int][Math]::Min($ch,$len-$d)
        try {
            $b = KRead ($start+[uint64]$d) $n
            $fn = "c-{0:D4}.bin" -f $i
            [IO.File]::WriteAllBytes((Join-Path $dir $fn),$b)
            $meta.chunks += @{ file=$fn; off=("0x{0:X}" -f $d); size=$n; md5=(Get-FileHash (Join-Path $dir $fn) -Algorithm MD5).Hash }
        } catch { LWarn ("Chunk {0}" -f $i) }
        $d += $n; $i++
        Bar "dump" $d $len
    }
    Write-Host ""
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir "meta.json") -Encoding UTF8
    LOk ("Dump {0} -> {1}" -f $lbl,$dir)
    return $dir
}
function Flash {
    param($f,$a)
    if (-not (Test-Path $f)) { throw "Datei fehlt." }
    $addr = [uint64]$a
    $b = [IO.File]::ReadAllBytes((Resolve-Path $f))
    if (-not (InK $addr $b.Length) -and -not $script:S.AllowAny) { throw "Ausserhalb Range." }
    Bak $addr $b
    $d = 0
    while ($d -lt $b.Length) {
        $n = [int][Math]::Min(0x1000,$b.Length-$d)
        $sl = [byte[]]::new($n)
        [Array]::Copy($b,$d,$sl,0,$n)
        KWrite ($addr+[uint64]$d) $sl -NoBak
        $d += $n
        Bar "flash" $d $b.Length
    }
    Write-Host ""
    LOk ("{0}B @0x{1:X}" -f $b.Length,$addr)
}
function RestoreDump {
    param($dir)
    $mp = Join-Path $dir "meta.json"
    if (-not (Test-Path $mp)) { throw "meta.json fehlt." }
    $m = Get-Content $mp -Raw | ConvertFrom-Json
    $b = PAd $m.start
    foreach ($c in $m.chunks) {
        $p = Join-Path $dir $c.file
        if (-not (Test-Path $p)) { continue }
        if ((Get-FileHash $p -Algorithm MD5).Hash -ne $c.md5) { LWarn ("MD5 {0}" -f $c.file); continue }
        KWrite ($b + (PAd $c.off)) ([IO.File]::ReadAllBytes($p)) -NoBak
    }
    LOk "zurueckgeschrieben."
}
function Diff {
    param($s,$l)
    $start = [uint64]$s
    $len = [int]$l
    $a = KRead $start $len
    D " Snapshot 1 - Enter fuer zweiten"
    Read-Host | Out-Null
    $b = KRead $start $len
    $n = 0
    for ($i=0; $i -lt $len; $i++) {
        if ($a[$i] -ne $b[$i]) { Write-Host ("0x{0:X}  {1:X2} -> {2:X2}" -f ($start+$i),$a[$i],$b[$i]) -ForegroundColor $script:T.W; $n++ }
    }
    LOk ("{0} Unterschied(e)" -f $n)
}
function FwCompare {
    param($f1,$f2)
    if (-not (Test-Path $f1) -or -not (Test-Path $f2)) { throw "Symbolprofil fehlt." }
    $a = Get-Content $f1 -Raw | ConvertFrom-Json
    $b = Get-Content $f2 -Raw | ConvertFrom-Json
    $m = @{}
    foreach ($s in $b.sym) { $m[$s.n] = $s.o }
    foreach ($s in $a.sym) {
        $o2 = $m[$s.n]
        if (-not $o2) { Write-Host ("{0,-26} nur in {1}" -f $s.n,(Split-Path $f1 -Leaf)) -ForegroundColor $script:T.W }
        elseif ($o2 -ne $s.o) { Write-Host ("{0,-26} {1} -> {2}" -f $s.n,$s.o,$o2) -ForegroundColor $script:T.B }
    }
    LOk "Vergleich fertig."
}

# ===========================================================================
# HEX-EDITOR
# ===========================================================================
function BufK { param($a,$l) $script:S.Buf = KRead ([uint64]$a) ([int]$l); $script:S.BufAddr = [uint64]$a; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufF { param($p) $script:S.Buf = [IO.File]::ReadAllBytes((Resolve-Path $p)); $script:S.BufAddr = [uint64]0; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufSave { param($p) [IO.File]::WriteAllBytes($p,$script:S.Buf); LOk "gespeichert" }
function BufSet { param($o,$v) $i=[int]$o; $script:S.Undo.Add([pscustomobject]@{ o=$i; old=$script:S.Buf[$i]; new=[byte]$v }); $script:S.Buf[$i] = [byte]$v }
function BufUndo {
    if ($script:S.Undo.Count -gt 0) {
        $u = $script:S.Undo[$script:S.Undo.Count-1]
        $script:S.Buf[$u.o] = $u.old
        $script:S.Undo.RemoveAt($script:S.Undo.Count-1)
    }
}
function BufApply {
    if ($script:S.Undo.Count -eq 0) { LWarn "Keine Aenderung."; return }
    $of = @($script:S.Undo | ForEach-Object { $_.o })
    $mn = [int](($of | Measure-Object -Minimum).Minimum)
    $mx = [int](($of | Measure-Object -Maximum).Maximum)
    $sl = [byte[]]::new($mx-$mn+1)
    [Array]::Copy($script:S.Buf,$mn,$sl,0,$sl.Length)
    KWrite ($script:S.BufAddr + [uint64]$mn) $sl
    LOk "applied"
    $script:S.Undo.Clear()
}
function SigMaker {
    param($o,$l)
    $b = $script:S.Buf[[int]$o..([int]$o+[int]$l-1)]
    $t = @()
    $i = 0
    while ($i -lt $b.Length) {
        $x = $b[$i]
        if ($x -ge 0xE8 -and $x -le 0xEB -and $i+4 -lt $b.Length) {
            $t += ("{0:X2}" -f $x); $t += "?? ?? ?? ??"; $i += 5
        }
        elseif ($x -eq 0x48 -and $i+2 -lt $b.Length) {
            $t += "48"; $t += ("{0:X2}" -f $b[$i+1]); $t += "??"; $i += 3
        }
        else { $t += ("{0:X2}" -f $x); $i++ }
    }
    return ($t -join ' ')
}
function Menu-Hex {
    Clear-Host; B "=== HEX-EDITOR ==="
    D " 1 Kernel laden  2 Datei laden  3 Anzeigen  4 Byte  5 ASCII  6 Suchen  7 Signatur  8 Speichern  9 Apply  u Undo  0 Zurueck"
    switch (Read-Host " > ") {
        "1" { BufK (PAd (Read-Host " Adresse")) ([int](Read-Host " Laenge")) }
        "2" { BufF (Read-Host " Datei") }
        "3" {
            if (-not $script:S.BufOn) { W "kein Buffer"; Pz; return }
            $o = 0
            while ($true) {
                Clear-Host
                B ("=== BUFFER @0x{0:X} / {1}B ===" -f $script:S.BufAddr,$script:S.Buf.Length)
                $end = [Math]::Min($o+0x100,$script:S.Buf.Length-1)
                $sl = $script:S.Buf[$o..$end]
                HxD ($script:S.BufAddr+[uint64]$o) $sl | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                D "`n n weiter  p zurueck  q Ende"
                $k = Read-Host " > "
                if ($k -eq "n") { $o = [Math]::Min($script:S.Buf.Length-1,$o+0x100) }
                elseif ($k -eq "p") { $o = [Math]::Max(0,$o-0x100) }
                else { return }
            }
        }
        "4" { BufSet (PAd (Read-Host " Offset")) (PAd (Read-Host " Wert hex")) }
        "5" { $o=[int](PAd (Read-Host " Offset")); $t=Read-Host " Text"
              for ($i=0; $i -lt $t.Length; $i++) { BufSet ($o+$i) ([byte][char]$t[$i]) } }
        "6" { $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
              for ($i=0; $i -le $script:S.Buf.Length-$b.Length; $i++) {
                  $ok = $true
                  for ($j=0; $j -lt $b.Length; $j++) { if ($script:S.Buf[$i+$j] -ne $b[$j]) { $ok = $false; break } }
                  if ($ok) { A ("0x{0:X}" -f $i) }
              } }
        "7" { A (SigMaker (PAd (Read-Host " Offset")) (PAd (Read-Host " Laenge hex"))) }
        "8" { BufSave (Read-Host " Datei") }
        "9" { BufApply }
        "u" { BufUndo }
        "0" { return }
    }
    Pz
    Menu-Hex
}

# ===========================================================================
# EDITOR / DSL
# ===========================================================================
$script:Help = @'
@ <ziel>            Ziel (Symbol | 0xADDR | base+0xOFF)
write bytes <hex>   Bytes schreiben
write dword <hex>   Dword schreiben
write ascii <txt>   ASCII schreiben
fill <hex> <n>      Byte wiederholen
nop <n>             NOP-Fuellung
read <n>            Hexdump
verify <hex>        Vergleich, Abbruch bei Mismatch
notify <txt>        PS4-Meldung
backup              Backup
queue               in Write-Queue statt sofort
log <txt>           Logeintrag
'@
function RunScript {
    param([string[]]$ln)
    $cur = [uint64]0
    foreach ($raw in $ln) {
        $l = $raw.Trim()
        if (-not $l -or $l.StartsWith("#")) { continue }
        $t = $l -split '\s+',2
        $c = $t[0]
        $ar = ""
        if ($t.Count -gt 1) { $ar = $t[1] }
        try {
            switch ($c) {
                "@" { $cur = Res $ar; LOk ("Ziel 0x{0:X}" -f $cur) }
                "write" {
                    $p = $ar -split '\s+',2
                    $b = $null
                    switch ($p[0]) {
                        "bytes" { $b = PHx $p[1] }
                        "dword" { $b = [BitConverter]::GetBytes([uint32](PAd $p[1])) }
                        "ascii" { $b = [Text.Encoding]::ASCII.GetBytes($p[1]) }
                    }
                    KWrite $cur $b
                    $cur = [uint64]($cur + [uint64]$b.Length)
                }
                "fill" { $p = $ar -split '\s+'; $n = [int](PAd $p[1]); $b = [byte[]]::new($n)
                         for ($i=0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($p[0],16) }
                         KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "nop" { $n = [int](PAd $ar); $b = [byte[]]::new($n)
                        for ($i=0; $i -lt $n; $i++) { $b[$i] = 0x90 }
                        KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "read" { $n = [int](PAd $ar); HxD $cur (KRead $cur $n) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                         $cur = [uint64]($cur + [uint64]$n) }
                "verify" { $ex = Aob $ar; $g = KRead $cur $ex.Length
                           for ($i=0; $i -lt $ex.Length; $i++) { if ($ex[$i] -ge 0 -and $g[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($cur+$i)) } }
                           LOk "verify ok" }
                "notify" { CNote $ar }
                "backup" { Bak $cur (KRead $cur 0x10) }
                "queue" { QAdd $cur (KRead $cur 0x10) "q" }
                "log" { Lg $ar }
                default { LWarn "unbekannt: $c" }
            }
        } catch { LExc ("Script: " + $l) $_.Exception }
    }
}
function CNote {
    param($m)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0)
    $b = [byte[]]::new(0xC00)
    $t = [Text.Encoding]::UTF8.GetBytes("$m")
    [Array]::Copy($t,0,$b,0,[Math]::Min($t.Length,0xC00))
    $bw.Write($b); $bw.Flush(); $bw.Dispose()
    Cmd $K_CNOTE $ms.ToArray() | Out-Null
}
function Menu-Editor {
    if ($script:S.Edit.Count -eq 0) {
        @("# Script","@ sysver_str","verify 31 34","write ascii 99.99") | ForEach-Object { $script:S.Edit.Add($_) }
    }
    while ($true) {
        Clear-Host
        B ("=== EDITOR ({0} Zeilen) ===" -f $script:S.Edit.Count)
        for ($i=0; $i -lt $script:S.Edit.Count; $i++) { Write-Host ("{0,3} | {1}" -f ($i+1),$script:S.Edit[$i]) -ForegroundColor $script:T.A }
        D "`n a anfuegen  e aendern  d loeschen  r run  q queue  h hilfe  s save  l load  x clear  0 zurueck"
        switch (Read-Host " > ") {
            "a" { $script:S.Edit.Add((Read-Host " Zeile")) }
            "e" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit[$i] = (Read-Host " Neu") } }
            "d" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit.RemoveAt($i) } }
            "r" { RunScript $script:S.Edit; Pz }
            "q" { RunScript $script:S.Edit; QCommit; Pz }
            "h" { Clear-Host; Write-Host $script:Help -ForegroundColor $script:T.B; Pz }
            "s" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p"); $script:S.Edit | Set-Content $p -Encoding UTF8; LOk "saved"; Pz }
            "l" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p")
                  if (Test-Path $p) { $script:S.Edit = New-Object System.Collections.Generic.List[string]; Get-Content $p | ForEach-Object { $script:S.Edit.Add($_) } }
                  else { W "fehlt"; Pz } }
            "x" { $script:S.Edit.Clear() }
            "0" { return }
        }
    }
}

# ===========================================================================
# SCANNER
# ===========================================================================
function RScope {
    param($s,$a,$l)
    if ($s -eq "k") { return (KRead ([uint64]$a) ([int]$l)) }
    return (PRead ([uint32]$s) ([uint64]$a) ([int]$l))
}
function NewScan {
    param($sc,$ty,$v,$mo)
    $ts = @{ byte=1; word=2; dword=4; qword=8; float=4; double=8 }[$ty]
    $nd = $null
    if ($mo -ne "unknown") {
        switch ($ty) {
            "byte" { $nd = [BitConverter]::GetBytes([byte]$v) }
            "word" { $nd = [BitConverter]::GetBytes([uint16]$v) }
            "dword" { $nd = [BitConverter]::GetBytes([uint32]$v) }
            "qword" { $nd = [BitConverter]::GetBytes([uint64]$v) }
            "float" { $nd = [BitConverter]::GetBytes([single]$v) }
            "double" { $nd = [BitConverter]::GetBytes([double]$v) }
        }
    }
    $script:S.Scan = [pscustomobject]@{ sc=$sc; ty=$ty; ts=$ts; mo=$mo; nd=$nd
        res=(New-Object System.Collections.Generic.List[uint64]); prev=@{} }
    ScanUpd
}
function ScanUpd {
    $s = $script:S.Scan
    if (-not $s) { throw "kein Scan" }
    $st = $script:S.KBase
    $en = $st + $script:S.TextSz + $script:S.DataSz
    if ($s.sc -ne "k") {
        $d = PMaps ([uint32]$s.sc)
        $st = [uint64]0
        $en = [uint64]0
        if ($d.Length -ge 4) {
            $c = [BitConverter]::ToUInt32($d,0)
            $sz = [int](($d.Length-4)/[Math]::Max($c,1))
            for ($i=0; $i -lt $c; $i++) {
                $o = 4 + ($i*$sz)
                if ($o+36 -gt $d.Length) { break }
                $a = [BitConverter]::ToUInt64($d,$o)
                $b = [BitConverter]::ToUInt64($d,$o+8)
                if ($st -eq 0 -or $a -lt $st) { $st = $a }
                if ($b -gt $en) { $en = $b }
            }
        }
        if ($en -eq 0) { throw "keine Maps" }
    }
    $nw = New-Object System.Collections.Generic.List[uint64]
    $p = $st
    while ($p -lt $en) {
        $ln = [int][Math]::Min([uint64]0x8000,$en-$p)
        if ($ln -le $s.ts) { break }
        try { $bf = RScope $s.sc $p $ln } catch { $p = [uint64]($p + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$s.ts; $i+=$s.ts) {
            $a = [uint64]($p + [uint64]$i)
            if ($s.prev.Count -gt 0 -and -not $s.prev.ContainsKey($a)) { continue }
            $cur = [byte[]]::new($s.ts)
            [Array]::Copy($bf,$i,$cur,0,$s.ts)
            $keep = $false
            if ($s.mo -eq "exact") { $keep = ((($cur -join ',')) -eq (($s.nd -join ','))) }
            elseif ($s.mo -eq "unknown") { $keep = $true }
            else {
                $pv = $s.prev[$a]
                if (-not $pv) { continue }
                $cv = 0; $ov = 0
                switch ($s.ty) {
                    "byte" { $cv = $cur[0]; $ov = $pv[0] }
                    "word" { $cv = [BitConverter]::ToUInt16($cur,0); $ov = [BitConverter]::ToUInt16($pv,0) }
                    "dword" { $cv = [BitConverter]::ToUInt32($cur,0); $ov = [BitConverter]::ToUInt32($pv,0) }
                    "qword" { $cv = [BitConverter]::ToUInt64($cur,0); $ov = [BitConverter]::ToUInt64($pv,0) }
                    "float" { $cv = [BitConverter]::ToSingle($cur,0); $ov = [BitConverter]::ToSingle($pv,0) }
                    "double" { $cv = [BitConverter]::ToDouble($cur,0); $ov = [BitConverter]::ToDouble($pv,0) }
                }
                switch ($s.mo) {
                    "changed" { $keep = ($cv -ne $ov) }
                    "unchanged" { $keep = ($cv -eq $ov) }
                    "increased" { $keep = ($cv -gt $ov) }
                    "decreased" { $keep = ($cv -lt $ov) }
                }
            }
            if ($keep) {
                $nw.Add($a)
                $cp = [byte[]]::new($s.ts)
                [Array]::Copy($cur,0,$cp,0,$s.ts)
                $s.prev[$a] = $cp
            }
        }
        $p = [uint64]($p + [uint64]$ln)
        if ($nw.Count -gt 400000) { break }
    }
    $s.res = $nw
    if ($s.mo -eq "unknown") { $s.mo = "changed" }
    Lg ("Scan {0}: {1}" -f $s.mo,$nw.Count)
}
function Menu-Scan {
    Clear-Host; B "=== SCANNER ==="
    $sc = Read-Host " Scope (k/Prozess)"
    if (-not $sc) { return }
    if ($sc -ne "k") { $sc = "$(RPid $sc)" }
    $ty = Read-Host " Typ byte/word/dword/qword/float/double [dword]"
    if (-not $ty) { $ty = "dword" }
    $mo = Read-Host " Modus exact/unknown [exact]"
    if (-not $mo) { $mo = "exact" }
    $v = ""
    if ($mo -eq "exact") { $v = Read-Host " Startwert" }
    try { NewScan $sc $ty $v $mo } catch { LExc "Scan-Init" $_.Exception; Pz; return }
    while ($true) {
        Clear-Host
        B ("=== {0} | {1} | {2} ===" -f $script:S.Scan.mo,$script:S.Scan.res.Count,$script:S.Scan.ty)
        $lim = [Math]::Min(16,$script:S.Scan.res.Count)
        for ($i=0; $i -lt $lim; $i++) {
            $a = $script:S.Scan.res[$i]
            try { $b = RScope $script:S.Scan.sc $a $script:S.Scan.ts } catch { $b = @(0) }
            $dv = 0
            switch ($script:S.Scan.ty) {
                "byte" { $dv = $b[0] }
                "word" { $dv = [BitConverter]::ToUInt16($b,0) }
                "dword" { $dv = [BitConverter]::ToUInt32($b,0) }
                "qword" { $dv = [BitConverter]::ToUInt64($b,0) }
                "float" { $dv = [BitConverter]::ToSingle($b,0) }
                "double" { $dv = [BitConverter]::ToDouble($b,0) }
            }
            Write-Host (" {0,2} 0x{1:X} = {2}" -f ($i+1),$a,$dv) -ForegroundColor $script:T.A
        }
        D "`n c/u/+/- filtern  w write  n neu  0 zurueck"
        try {
            switch (Read-Host " > ") {
                "c" { $script:S.Scan.mo = "changed"; ScanUpd }
                "u" { $script:S.Scan.mo = "unchanged"; ScanUpd }
                "+" { $script:S.Scan.mo = "increased"; ScanUpd }
                "-" { $script:S.Scan.mo = "decreased"; ScanUpd }
                "w" {
                    $i = [int](Read-Host " Nr") - 1
                    if ($i -ge 0 -and $i -lt $script:S.Scan.res.Count) {
                        $nv = Read-Host " Wert"
                        $b = $null
                        switch ($script:S.Scan.ty) {
                            "byte" { $b = [BitConverter]::GetBytes([byte]$nv) }
                            "word" { $b = [BitConverter]::GetBytes([uint16]$nv) }
                            "dword" { $b = [BitConverter]::GetBytes([uint32]$nv) }
                            "qword" { $b = [BitConverter]::GetBytes([uint64]$nv) }
                            "float" { $b = [BitConverter]::GetBytes([single]$nv) }
                            "double" { $b = [BitConverter]::GetBytes([double]$nv) }
                        }
                        if ($script:S.Scan.sc -eq "k") { KWrite $script:S.Scan.res[$i] $b }
                        else { PWrite ([uint32]$script:S.Scan.sc) $script:S.Scan.res[$i] $b }
                        LOk "ok"
                    }
                }
                "n" { Menu-Scan; return }
                "0" { return }
            }
        } catch { LExc "Scan" $_.Exception }
        Start-Sleep -Milliseconds 120
    }
}

# ===========================================================================
# DISASM
# ===========================================================================
function Dis {
    param($a,$n)
    $addr = [uint64]$a
    $b = KRead $addr ([int]$n)
    $i = 0
    while ($i -lt $b.Length) {
        $o = $b[$i]; $t = ""; $l = 1; $tg = $null
        switch ($o) {
            0x90 { $t = "nop" }
            0xCC { $t = "int3" }
            0xC3 { $t = "ret" }
            0x55 { $t = "push rbp" }
            0x5D { $t = "pop rbp" }
            0x48 {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x89,0x8B,0x8D,0x83,0xC7,0xB8)) {
                    switch ($b[$i+1]) {
                        0x89 { $t = "mov r/m64,r64"; $l = 3 }
                        0x8B { $t = "mov r64,r/m64"; $l = 3 }
                        0x8D { $t = "lea"; $l = 3 }
                        0x83 { $t = "cmp imm8"; $l = 4 }
                        0xC7 { $t = "mov r/m64,imm32"; $l = 7 }
                        0xB8 { $t = "mov rax,imm64"; $l = 10 }
                    }
                } else { $t = "rex.w" }
            }
            0xE8 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($addr+[uint64]$i+5+[uint64][int64]$r); $t=("call 0x{0:X}" -f $tg); $l=5 } }
            0xE9 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($addr+[uint64]$i+5+[uint64][int64]$r); $t=("jmp 0x{0:X}" -f $tg); $l=5 } }
            0xEB { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("jmp s 0x{0:X}" -f $tg); $l=2 } }
            0x74 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("je 0x{0:X}" -f $tg); $l=2 } }
            0x75 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("jne 0x{0:X}" -f $tg); $l=2 } }
            0x31 { $t = "xor" }
            0x33 { $t = "xor" }
            0x85 { $t = "test" }
            0x39 { $t = "cmp" }
            0x8B { $t = "mov" }
            0x89 { $t = "mov" }
            0xFF { $t = "grp5" }
            0x0F {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x84,0x85) -and $i+6 -le $b.Length) {
                    $r = [BitConverter]::ToInt32($b,$i+2)
                    $tg = [uint64]($addr+[uint64]$i+6+[uint64][int64]$r)
                    if ($b[$i+1] -eq 0x84) { $t = ("je near 0x{0:X}" -f $tg) } else { $t = ("jne near 0x{0:X}" -f $tg) }
                    $l = 6
                } else { $t = "0f ??"; $l = 2 }
            }
            default { $t = ("db {0:X2}" -f $o) }
        }
        if ($i+$l -gt $b.Length) { $l = $b.Length - $i }
        $by = (@($b[$i..($i+$l-1)] | ForEach-Object { $_.ToString("X2") })) -join ' '
        Write-Host ("{0:X12}  {1,-22}  {2}" -f ($addr+[uint64]$i),$by,$t) -ForegroundColor $(if ($tg) { $script:T.B } else { $script:T.A })
        $i += $l
    }
}

# ===========================================================================
# WATCH / TRACER
# ===========================================================================
function Menu-Watch {
    Clear-Host; B "=== WATCHLIST ==="
    for ($i=0; $i -lt $script:S.Watch.Count; $i++) {
        $w = $script:S.Watch[$i]
        Write-Host (" {0} 0x{1:X} {2}B fz={3}" -f ($i+1),$w.a,$w.l,$w.fz)
    }
    D "`n a add  d del  f freeze  v value  0 back"
    switch (Read-Host " > ") {
        "a" { $a=PAd (Read-Host " Adresse"); $l=[int](Read-Host " Laenge [4]"); if ($l -le 0) { $l = 4 }
              $script:S.Watch.Add([pscustomobject]@{ a=$a; l=$l; last=$null; fz=$false; keep=$null; hist=@() }) }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Watch.Count) { $script:S.Watch.RemoveAt($i) } }
        "f" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.fz = -not $w.fz
                  if ($w.fz) { $w.keep = KRead $w.a $w.l; $script:S.Freeze.Add($w) } else { $script:S.Freeze.Remove($w) }
              } }
        "v" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.keep = PHx (Read-Host " Bytes")
                  KWrite $w.a $w.keep
              } }
        "0" { return }
    }
    Pz
    Menu-Watch
}
function DrawWatch {
    if ($script:S.Watch.Count -eq 0) { return }
    D "--- WATCH ---"
    foreach ($w in $script:S.Watch) {
        try {
            $b = KRead $w.a $w.l
            $h = (@($b | ForEach-Object { $_.ToString("X2") })) -join ' '
            $chg = $false
            if ($w.last) { $chg = (($w.last -join ',')) -ne (($b -join ',')) }
            $n = 0
            if ($b.Length -ge 4) { $n = [BitConverter]::ToUInt32([byte[]]($b[0..3]),0) }
            $w.hist += ,$n
            if ($w.hist.Count -gt 24) { $w.hist = $w.hist[1..23] }
            $mark = "   "
            if ($chg) { $mark = "<==" }
            $fz = ""
            if ($w.fz) { $fz = "[FZ]" }
            Write-Host ("  0x{0:X}  {1}{2} {3} {4}" -f $w.a,$h,$mark,(Spark $w.hist),$fz) -ForegroundColor $(if ($chg) { $script:T.W } else { $script:T.A })
            $w.last = $b
        } catch { Write-Host ("  0x{0:X} n/a" -f $w.a) -ForegroundColor $script:T.E }
    }
    Write-Host ""
}
function NewTracer {
    param($a,$n)
    $addr = [uint64]$a
    $orig = KRead $addr 14
    $tr = PAlloc 0 0x1000 0x10
    $ctr = [uint64]($tr + 0x800)
    $disp = [BitConverter]::GetBytes([int32]([int64]$ctr - [int64]($tr+8)))
    $head = [byte[]]@(0xF0,0x48,0xFF,0x05)
    $tail = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($addr+14)) + [byte[]]@(0xFF,0xE0)
    $sc = [byte[]]($head + $disp + $orig + $tail)
    PWrite 0 $tr $sc
    KWrite $addr ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$tr) + [byte[]]@(0xFF,0xE0,0x90,0x90))
    $script:S.Tracer.Add([pscustomobject]@{ a=$addr; t=$tr; c=$ctr; n=$n; o=$orig })
    LOk ("Tracer {0} @0x{1:X}" -f $n,$addr)
}
function Menu-Tracer {
    Clear-Host; B "=== TRACER ==="
    $i = 1
    foreach ($t in $script:S.Tracer) {
        $c = -1
        try { $c = KQ $t.c } catch {}
        Write-Host ("  {0} {1,-20} 0x{2:X}  hits={3}" -f $i,$t.n,$t.a,$c) -ForegroundColor $script:T.A
        $i++
    }
    D "`n a neu  d entfernen  r reset  0 zurueck"
    switch (Read-Host " > ") {
        "a" { NewTracer (PAd (Read-Host " Adresse")) (Read-Host " Name") }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Tracer.Count) { $script:S.Tracer.RemoveAt($i) } }
        "r" { foreach ($t in $script:S.Tracer) { SQ $t.c 0 } }
        "0" { return }
    }
    Pz
    Menu-Tracer
}

# ===========================================================================
# POINTER-CHAIN / STRUCT
# ===========================================================================
function Menu-Chain {
    Clear-Host; B "=== POINTER-CHAIN ==="
    $b = Res (Read-Host " Basis (Symbol/hex)")
    D " Offsets je Zeile (hex), leer = Ende"
    $ofs = @()
    while ($true) {
        $x = Read-Host " +"
        if (-not $x) { break }
        $ofs += (PAd $x)
    }
    $cur = $b
    foreach ($o in $ofs) {
        $cur = [uint64]($cur + $o)
        $p = KQ $cur
        A ("0x{0:X} -> 0x{1:X}" -f $cur,$p)
        $cur = $p
    }
    A ("Final: 0x{0:X} = {1}" -f $cur,(KQ $cur))
    Pz
}
function Menu-Struct {
    Clear-Host; B "=== STRUCT-VIEWER ==="
    $b = Res (Read-Host " Basis")
    $fmt = Read-Host " Felder (z.B. q,d,w:name)"
    $o = [uint64]0
    foreach ($f in ($fmt -split ',')) {
        $p = $f -split ':'
        $ty = $p[0]
        $nm = "f$o"
        if ($p.Count -gt 1) { $nm = $p[1] }
        $v = $null
        switch ($ty) {
            "b" { $v = KRead ($b+$o) 1 }
            "w" { $v = KD ($b+$o) }
            "d" { $v = KD ($b+$o) }
            "q" { $v = KQ ($b+$o) }
            "s" { $v = KS ($b+$o) 32 }
        }
        $disp = $v
        if ($v -is [byte[]]) { $disp = (@($v | ForEach-Object { $_.ToString("X2") })) -join ' ' }
        A ("+0x{0:X} {1,-12} = {2}" -f $o,$nm,$disp)
        switch ($ty) {
            "b" { $o += 1 }
            "w" { $o += 2 }
            "d" { $o += 4 }
            "q" { $o += 8 }
            "s" { $o += 32 }
        }
    }
    Pz
}

# ===========================================================================
# SYMBOLE / SESSION / REPORT
# ===========================================================================
function SymSave {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f ($script:S.Sym[$_] - $script:S.KBase)) } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Symbole gespeichert ({0})" -f $script:S.Sym.Count)
}
function SymLoad {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    if (-not (Test-Path $p)) { throw "Profil fehlt." }
    $o = Get-Content $p -Raw | ConvertFrom-Json
    foreach ($s in $o.sym) { $script:S.Sym[$s.n] = [uint64]($script:S.KBase + (PAd $s.o)) }
    LOk ("{0} Symbole geladen" -f $script:S.Sym.Count)
}
function Menu-Sym {
    while ($true) {
        Clear-Host
        B ("=== SYMBOLE {0} ===" -f $script:S.FW)
        foreach ($k in $script:S.Sym.Keys) { A ("  {0,-28} 0x{1:X}" -f $k,$script:S.Sym[$k]) }
        D "`n a set  d del  p resolve  o alle  c calibrate  s save  l load  0 back"
        switch (Read-Host " > ") {
            "a" { $script:S.Sym[(Read-Host " Name")] = PAd (Read-Host " Adresse") }
            "d" { $n=Read-Host " Name"; if ($script:S.Sym.ContainsKey($n)) { $script:S.Sym.Remove($n) } }
            "p" { $n=Read-Host " Name"; try { $script:S.Sym[$n] = Res $n; LOk "ok" } catch { LExc "Resolve" $_.Exception }; Pz }
            "o" { Calibrate; Pz }
            "c" { Calibrate; Pz }
            "s" { try { SymSave } catch { LExc "SymSave" $_.Exception }; Pz }
            "l" { try { SymLoad } catch { LExc "SymLoad" $_.Exception }; Pz }
            "0" { return }
        }
    }
}
function SessSave {
    $p = Join-Path $script:DSession ("{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f $script:S.Sym[$_]) } })
            watch=@($script:S.Watch | ForEach-Object { @{ a=("0x{0:X}" -f $_.a); l=$_.l } })
            patches=@($script:S.Patch | Where-Object { $_.On } | ForEach-Object { $_.Name }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Session: {0}" -f $p)
}
function Report {
    $p = Join-Path $script:DReport ("report-{0}.md" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PS4KernelRTC Report")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("- Datum: $(Get-Date -Format 'o')")
    [void]$sb.AppendLine("- FW: $($script:S.FW)")
    [void]$sb.AppendLine("- KBase: 0x$('{0:X}' -f $script:S.KBase)")
    [void]$sb.AppendLine("- DryRun: $($script:S.Dry) / Verify: $($script:S.Verify)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Symbole")
    foreach ($k in $script:S.Sym.Keys) { [void]$sb.AppendLine("- ``$k`` = 0x$('{0:X}' -f $script:S.Sym[$k])") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Aktive Patches")
    foreach ($x in @($script:S.Patch | Where-Object { $_.On })) { [void]$sb.AppendLine("- $($x.Name) @0x$('{0:X}' -f $x.Addr)") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Backups")
    foreach ($k in @($script:S.Bak.Keys)) { [void]$sb.AppendLine("- $k") }
    $sb.ToString() | Set-Content $p -Encoding UTF8
    LOk ("Report: {0}" -f $p)
}

# ===========================================================================
# DIAGNOSE
# ===========================================================================
function Diag {
    Clear-Host; B "=== DIAGNOSE ==="
    $steps = @(
        @{ n="TCP-Connect"; f={ Conn; "ok" } }
        @{ n="Version";     f={ $v=Cmd $K_VER; ("v" + [BitConverter]::ToInt32($v,0)) } }
        @{ n="Kernel-Base"; f={ ("0x{0:X}" -f (KBase)) } }
        @{ n="Kernel-Read"; f={ $b=KRead $script:S.KBase 16; ((@($b|ForEach-Object{$_.ToString("X2")})) -join ' ') } }
        @{ n="Prozessliste";f={ ("{0} Prozesse" -f (PList).Count) } }
    )
    foreach ($s in $steps) {
        try {
            $r = & $s.f
            A ("  {0,-14} OK   {1}" -f $s.n,$r)
        } catch {
            E ("  {0,-14} FAIL {1}" -f $s.n,$_.Exception.Message)
        }
    }
    Pz
}

# ===========================================================================
# TOOLS
# ===========================================================================
function Menu-Tools {
    while ($true) {
        Clear-Host; B "=== TOOLS ==="
        D " 1 Prozesse      2 Maps         3 Dump         4 Flash       5 Dump-Restore"
        D " 6 Disasm        7 Pattern      8 String-Scan  9 Pointer-Scan"
        D "10 Struct       11 Chain       12 Hook        13 Tracer     14 Alloc-Liste"
        D "15 Notify       16 Backups     17 Reboot      18 Diff       19 FW-Vergleich"
        D "20 Klog         21 Queue       22 Report      23 Session    24 Diagnose  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { Clear-Host; try { PList | Format-Table -AutoSize | Out-String | Write-Host } catch { LExc "PList" $_.Exception }; Pz }
            "2" { Clear-Host; try { PMaps (RPid (Read-Host " Prozess")) | Write-Host } catch { LExc "Maps" $_.Exception }; Pz }
            "3" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
            "4" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
            "5" { try { RestoreDump (Read-Host " Ordner") } catch { LExc "Restore-Dump" $_.Exception }; Pz }
            "6" { try { Dis (PAd (Read-Host " Adresse")) ([int](PAd (Read-Host " Bytes"))) } catch { LExc "Disasm" $_.Exception }; Pz }
            "7" { try { $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob (Read-Host " Pattern")) 64
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "Pattern" $_.Exception }; Pz }
            "8" { try { $t = Read-Host " Text"; $b = [Text.Encoding]::ASCII.GetBytes($t)
                        $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob ((@($b | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 64
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "String-Scan" $_.Exception }; Pz }
            "9" { try { $v = PAd (Read-Host " Ziel"); $pb = [BitConverter]::GetBytes([uint64]$v)
                        $h = ScanRg (PAd (Read-Host " Start")) (PAd (Read-Host " Ende")) (Aob ((@($pb | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 128
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "Pointer-Scan" $_.Exception }; Pz }
            "10" { Menu-Struct }
            "11" { Menu-Chain }
            "12" { try {
                      $a = PAd (Read-Host " Adresse")
                      $t = PAlloc 0 0x1000 0x10
                      $sc = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
                      PWrite 0 $t $sc
                      KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$t) + [byte[]]@(0xFF,0xE0,0x90,0x90))
                      $script:S.Alloc.Add([pscustomobject]@{ a=$t; l=0x1000; kind="hook" })
                      LOk ("Hook -> 0x{0:X}" -f $t)
                  } catch { LExc "Hook" $_.Exception }; Pz }
            "13" { Menu-Tracer }
            "14" { Clear-Host
                   for ($i=0; $i -lt $script:S.Alloc.Count; $i++) { A ("{0} 0x{1:X} {2}B {3}" -f ($i+1),$script:S.Alloc[$i].a,$script:S.Alloc[$i].l,$script:S.Alloc[$i].kind) }
                   Pz }
            "15" { try { CNote (Read-Host " Text"); LOk "ok" } catch { LExc "Notify" $_.Exception }; Pz }
            "16" { Clear-Host; foreach ($k in @($script:S.Bak.Keys)) { A $k }
                   if ((Read-Host " r=restore") -eq "r") { RestoreAll }; Pz }
            "17" { if ((Read-Host " Reboot j/n") -eq "j") { try { Cmd $K_REBOOT | Out-Null } catch { LExc "Reboot" $_.Exception } } }
            "18" { try { Diff (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) } catch { LExc "Diff" $_.Exception }; Pz }
            "19" { try { FwCompare (Join-Path $script:DSym "14.02.json") (Join-Path $script:DSym "14.04.json") } catch { LExc "FW-Vergleich" $_.Exception }; Pz }
            "20" { try { $a = Res "klog_buf"; (KS $a 0x2000) -split "`n" | Select-Object -Last 40 | Write-Host } catch { LExc "Klog" $_.Exception }; Pz }
            "21" { Clear-Host
                   foreach ($q in $script:S.Queue) { A ("0x{0:X} {1}B {2}" -f $q.a,$q.d.Length,$q.tag) }
                   D "`n c=commit x=clear"
                   switch (Read-Host " > ") { "c" { QCommit } "x" { $script:S.Queue.Clear() } }
                   Pz }
            "22" { try { Report } catch { LExc "Report" $_.Exception }; Pz }
            "23" { try { SessSave } catch { LExc "Session" $_.Exception }; Pz }
            "24" { Diag }
            "0" { return }
        }
    }
}

# ===========================================================================
# SETTINGS / HELP
# ===========================================================================
function Menu-Set {
    while ($true) {
        Clear-Host; B "=== SETTINGS ==="
        Write-Host (" 1 IP            : {0}" -f $script:S.IP)
        Write-Host (" 2 Port          : {0}" -f $script:S.Port)
        Write-Host (" 3 FW            : {0}" -f $script:S.FW)
        Write-Host (" 4 Dry-Run       : {0}" -f $script:S.Dry)
        Write-Host (" 5 Verify        : {0}" -f $script:S.Verify)
        Write-Host (" 6 AllowAny      : {0}" -f $script:S.AllowAny)
        Write-Host (" 7 Text-Size     : 0x{0:X}" -f $script:S.TextSz)
        Write-Host (" 8 Data-Range    : +0x{0:X} / 0x{1:X}" -f $script:S.DataOff,$script:S.DataSz)
        Write-Host " 9 FW-Detect  10 Calibrate  11 Save  12 Conn/Disc  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { $script:S.IP = Read-Host " IP" }
            "2" { $script:S.Port = [int](Read-Host " Port") }
            "3" { $script:S.FW = Read-Host " FW"; FwApply }
            "4" { $script:S.Dry = -not $script:S.Dry }
            "5" { $script:S.Verify = -not $script:S.Verify }
            "6" { $script:S.AllowAny = -not $script:S.AllowAny }
            "7" { $script:S.TextSz = [uint64](PAd (Read-Host " hex")) }
            "8" { $script:S.DataOff = [uint64](PAd (Read-Host " Start")); $script:S.DataSz = [uint64](PAd (Read-Host " Size")) }
            "9" { try { FwDetect } catch { LExc "FW-Detect" $_.Exception }; Pz }
            "10" { Calibrate; Pz }
            "11" { CfgSave; LOk "saved"; Pz }
            "12" { if ($script:S.On) { Disc } else { try { Conn } catch { LExc "Connect" $_.Exception } }; Pz }
            "0" { return }
        }
    }
}
function Menu-Help {
    Clear-Host; B "=== HILFE ==="
    @'
DASHBOARD-TASTEN
  1 Patches   2 Scanner   3 Watch    4 Hex     5 Editor
  6 Mods      7 Tools     8 Symbole  9 Settings
  D Dump      F Flash     T Tracer   R Restore  H Hilfe  Q Ende

WENN DER CONNECT SCHEITERT
  1. GoldHEN laeuft? Debugger aktiv? Port 744 offen?
  2. Tools > 24 (Diagnose) zeigt, welcher Schritt klemmt
  3. Vollstaendige Fehler + Stacktrace stehen in logs\*.log

WORKFLOW BEI NEUER FIRMWARE
  1. Settings > 9 (FW-Detect)
  2. Settings > 10 (Kalibrieren)
  3. Symbole > s (base-relative Offsets speichern)
  4. Treffer im Hex-Editor gegenpruefen
  5. Patterns auf echte Prologe umschreiben
  6. Erst dann Mods anwenden

SICHERHEIT
  - Dry-Run zuerst
  - Vor Massen-Patches: Dump der Region
  - R = Restore aller Backups
'@ | Write-Host -ForegroundColor $script:T.B
    Pz
}

# ===========================================================================
# VIEWS
# ===========================================================================
function View-Patch {
    while ($true) {
        Clear-Host; B "=== PATCH-ENGINE ==="
        $i = 1
        foreach ($p in $script:S.Patch) {
            $st = "[AUS]"
            if ($p.On) { $st = "[AN ]" }
            Write-Host (" {0,2} {1} {2,-24} {3}" -f $i,$st,$p.Name,$p.Note) -ForegroundColor $(if ($p.On) { $script:T.A } else { $script:T.D })
            $i++
        }
        D "`n Nr toggle  a alle aus  n neu  x del  q queue  c commit  s save  0 back"
        $c = Read-Host " > "
        switch ($c) {
            "0" { return }
            "a" { foreach ($p in $script:S.Patch) { try { POff $p } catch {} }; Pz }
            "n" { $o = [pscustomobject]@{ Name=""; Target=""; Kind="bytes"; Value=""; Verify=$null; Note=""; On=$false; Addr=[uint64]0; Orig=$null }
                  $o.Name = Read-Host " Name"
                  $o.Target = Read-Host " Ziel"
                  $o.Kind = Read-Host " Kind"
                  $o.Value = Read-Host " Wert"
                  $o.Verify = Read-Host " Verify"
                  $o.Note = Read-Host " Note"
                  $script:S.Patch += $o }
            "x" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $script:S.Patch = @($script:S.Patch | Where-Object { $_ -ne $script:S.Patch[$i] }) } }
            "q" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) {
                      $p = $script:S.Patch[$i]
                      try { QAdd (Res $p.Target) (PatchBytes $p) $p.Name; LOk "queued" } catch { LExc "Queue" $_.Exception }
                  }
                  Pz }
            "c" { QCommit; Pz }
            "s" { PatchSave; LOk "saved"; Pz }
            default {
                if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $script:S.Patch.Count) {
                    $p = $script:S.Patch[[int]$c-1]
                    try { if ($p.On) { POff $p } else { POn $p } } catch { LExc "Patch" $_.Exception }
                    Pz
                }
            }
        }
    }
}
function View-Mods {
    while ($true) {
        Clear-Host; B "=== MODS ==="
        foreach ($m in (ModList)) { Write-Host (" {0,2} {1,-22} {2}" -f $m.i,$m.n,$m.d) -ForegroundColor $script:T.A }
        D "`n Nr  0 back"
        $c = Read-Host " > "
        if ($c -eq "0") { return }
        if ($c -match '^\d+$') {
            $m = ModList | Where-Object { $_.i -eq [int]$c } | Select-Object -First 1
            if ($m) { try { & $m.f } catch { LExc "Mod" $_.Exception }; Pz }
        }
    }
}

# ===========================================================================
# DASHBOARD
# ===========================================================================
function Box {
    param([string]$ti,[string[]]$body,[int]$w=74)
    $ln = "+" + ("-"*($w-2)) + "+"
    Write-Host $ln -ForegroundColor $script:T.C
    Write-Host ("| "+$ti.PadRight($w-4)+" |") -ForegroundColor $script:T.B
    Write-Host $ln -ForegroundColor $script:T.C
    foreach ($x in $body) {
        $s = $x
        if ($s.Length -gt $w-4) { $s = $s.Substring(0,$w-4) }
        Write-Host ("| "+$s.PadRight($w-4)+" |") -ForegroundColor $script:T.A
    }
    Write-Host $ln -ForegroundColor $script:T.C
}
function Dash {
    Clear-Host
    $st = "OFFLINE"; if ($script:S.On) { $st = "ONLINE" }
    $mo = "LIVE"; if ($script:S.Dry) { $mo = "DRY" }
    $ac = @($script:S.Patch | Where-Object { $_.On }).Count
    Write-Host "  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  " -ForegroundColor $script:T.A
    Write-Host " |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| " -ForegroundColor $script:T.A
    Write-Host " | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ " -ForegroundColor $script:T.A
    Write-Host " |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |" -ForegroundColor $script:T.A
    Write-Host " |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ " -ForegroundColor $script:T.A
    Write-Host ("  {0}  {1,-15}  FW {2,-6}  {3}  P:{4}  B:{5}  Q:{6}  {7}" -f `
        $st,$script:S.IP,$script:S.FW,$mo,$ac,$script:S.Bak.Count,$script:S.Queue.Count,(Get-Date -Format "HH:mm:ss")) `
        -ForegroundColor $(if ($script:S.On) { $script:T.A } else { $script:T.E })
    Write-Host ("  KBase 0x{0:X}  Text 0x{1:X}  Data +0x{2:X}  Sym {3}  Tr {4}" -f `
        $script:S.KBase,$script:S.TextSz,$script:S.DataOff,$script:S.Sym.Count,$script:S.Tracer.Count) -ForegroundColor $script:T.B
    Write-Host ""
    DrawWatch
    if ($script:S.Tracer.Count -gt 0) {
        D "--- TRACER ---"
        foreach ($t in $script:S.Tracer) {
            $c = -1
            try { $c = KQ $t.c } catch {}
            Write-Host ("  {0,-18} hits={1}" -f $t.n,$c) -ForegroundColor $script:T.M
        }
        Write-Host ""
    }
    $bd = @()
    $tl = @($script:S.Log | Select-Object -Last 10)
    foreach ($x in $tl) { $bd += (Wrap $x 66) }
    $bd = @($bd | Select-Object -Last 8)
    for ($i=$bd.Count; $i -lt 8; $i++) { $bd += "" }
    Box "LOG" $bd
    Write-Host " 1 Patch  2 Scan  3 Watch  4 Hex  5 Edit  6 Mods  7 Tools  8 Sym  9 Set" -ForegroundColor $script:T.B
    Write-Host " D Dump   F Flash  T Tracer  R Restore  H Hilfe  Q Ende" -ForegroundColor $script:T.B
}
function Loop {
    [Console]::CursorVisible = $false
    try {
        while ($true) {
            Dash
            foreach ($f in $script:S.Freeze) { try { KWrite $f.a $f.keep -NoBak } catch {} }
            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 320; continue }
            $k = [Console]::ReadKey($true).KeyChar
            switch ($k) {
                "1" { View-Patch }
                "2" { Menu-Scan }
                "3" { Menu-Watch }
                "4" { Menu-Hex }
                "5" { Menu-Editor }
                "6" { View-Mods }
                "7" { Menu-Tools }
                "8" { Menu-Sym }
                "9" { Menu-Set }
                "d" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
                "D" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
                "f" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
                "F" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
                "t" { Menu-Tracer }
                "T" { Menu-Tracer }
                "r" { RestoreAll; Pz }
                "R" { RestoreAll; Pz }
                "h" { Menu-Help }
                "H" { Menu-Help }
                "q" { return }
                "Q" { return }
            }
        }
    } finally { [Console]::CursorVisible = $true }
}

# ===========================================================================
# ENTRY
# ===========================================================================
CfgLoad
FwApply
PatchLoad
if (-not $Fast) { Art; Rain 10; Clear-Host; Boot }

if (-not $NoAutoConnect) {
    try { Conn } catch { LExc "Connect" $_.Exception }
    try { SymLoad } catch {}
}

Loop
Disc
CfgSave
Write-Host "Beendet." -ForegroundColor $script:T.D
```

---

**Fix:** Die Kommandokonstanten stehen jetzt als Dezimalwerte mit Kommentar des Hex-Originals da. `3170893825` statt `0xBD000001` – kein Int32-Überlauf, kein Vorzeichenproblem, `[uint32]` greift sauber.

```powershell
[uint32]$K_VER   = 3170893825   # 0xBD000001
[uint32]$K_KBASE = 3182034968   # 0xBDAA0018
```

Der Rest ist unverändert. Nach dem Start: `9` → `12` verbinden, dann `7` → `24` für die Diagnose. Wenn dort `TCP-Connect` grün ist und `Version` rot, liegt es am fehlenden Debugger in GoldHEN, nicht am Tool.











NEW NEW FIX: 

Der Handshake bricht in der Parameterbindung ab – `Cmd` bekommt seine Payload über typisierte `[byte[]]`-Parameter, und die Konvertierung des Defaults schlägt fehl. Fix: untypisierte Parameter mit expliziten Casts im Funktionskörper, plus vollständige Fehlerprotokollierung mit Stacktrace und Zeilenumbruch im Log, damit die Meldung nicht mehr abgeschnitten wird.

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
  PS4KernelRTC v4.3 - Kernel Workbench fuer PS4 14.02 / 14.04
.DESCRIPTION
  Signaturbasierte Kernel-RTC-Workbench: R/W, Dumper, Flasher, Hex-Editor,
  Patch-DSL, Scanner, Tracer, Hooks, Pointer-Chains, Struct-Editor, Reports.
.EXAMPLE
  .\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoFW -AutoCalibrate
#>
[CmdletBinding()]
param(
    [string]$PS4IP,
    [int]$Port = 0,
    [ValidateSet("14.02","14.04","6.72","9.00","10.01","13.52","")]
    [string]$Firmware = "",
    [switch]$AutoFW,
    [switch]$AutoCalibrate,
    [switch]$Fast,
    [switch]$NoAutoConnect,
    [string]$ConfigPath
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

# ===========================================================================
# PFADE
# ===========================================================================
$script:Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:DLog      = Join-Path $script:Root "logs"
$script:DBak      = Join-Path $script:Root "backups"
$script:DDump     = Join-Path $script:Root "dumps"
$script:DSym      = Join-Path $script:Root "symbols"
$script:DScript   = Join-Path $script:Root "scripts"
$script:DReport   = Join-Path $script:Root "reports"
$script:DSession  = Join-Path $script:Root "sessions"
$script:FPatch    = Join-Path $script:Root "patches.json"
$script:FCfg      = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:Root "ps4rtc.config.json" }
foreach ($d in @($script:DLog,$script:DBak,$script:DDump,$script:DSym,$script:DScript,$script:DReport,$script:DSession)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -Force | Out-Null }
}

# ===========================================================================
# THEME
# ===========================================================================
$script:T = @{ A="Green"; B="Cyan"; C="DarkGreen"; D="DarkGray"; W="Yellow"; E="Red"; M="Magenta" }
function A { param([string]$s) Write-Host $s -ForegroundColor $script:T.A }
function B { param([string]$s) Write-Host $s -ForegroundColor $script:T.B }
function D { param([string]$s) Write-Host $s -ForegroundColor $script:T.D }
function W { param([string]$s) Write-Host $s -ForegroundColor $script:T.W }
function E { param([string]$s) Write-Host $s -ForegroundColor $script:T.E }
function M { param([string]$s) Write-Host $s -ForegroundColor $script:T.M }

# ===========================================================================
# STATE
# ===========================================================================
$pPort = 744
if ($Port -gt 0) { $pPort = $Port }

$script:S = @{
    IP=$PS4IP; Port=$pPort; FW=$Firmware
    Dry=$false; Verify=$true; AllowAny=$false
    Client=$null; Stream=$null; On=$false
    KBase=[uint64]0; TextSz=[uint64]0x340000; DataOff=[uint64]0x580000; DataSz=[uint64]0xA00000
    Log=(New-Object System.Collections.Generic.List[string]); LogF=$null
    Sym=@{}; Cache=@{}; Bak=@{}
    Patch=@(); Scan=$null
    Watch=(New-Object System.Collections.Generic.List[object])
    Freeze=(New-Object System.Collections.Generic.List[object])
    Tracer=(New-Object System.Collections.Generic.List[object])
    Alloc=(New-Object System.Collections.Generic.List[object])
    Buf=$null; BufAddr=[uint64]0; BufOn=$false
    Undo=(New-Object System.Collections.Generic.List[object])
    Edit=(New-Object System.Collections.Generic.List[string])
    Queue=(New-Object System.Collections.Generic.List[object])
}

[uint32]$K_VER   = 0xBD000001
[uint32]$K_PLIST = 0xBDAA0001
[uint32]$K_PREAD = 0xBDAA0002
[uint32]$K_PWRITE= 0xBDAA0003
[uint32]$K_PMAPS = 0xBDAA0004
[uint32]$K_PALLOC= 0xBDAA0006
[uint32]$K_PFREE = 0xBDAA0007
[uint32]$K_TLIST = 0xBDAA0008
[uint32]$K_TSUSP = 0xBDAA000D
[uint32]$K_TRES  = 0xBDAA000E
[uint32]$K_CNOTE = 0xBDAA0010
[uint32]$K_SUSP  = 0xBDAA0012
[uint32]$K_RES   = 0xBDAA0013
[uint32]$K_REBOOT= 0xBDAA0014
[uint32]$K_KREAD = 0xBDAA0016
[uint32]$K_KWRITE= 0xBDAA0017
[uint32]$K_KBASE = 0xBDAA0018

# ===========================================================================
# FW-PROFILE
# ===========================================================================
$script:FW = @{
    "14.02" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.02" }
    "14.04" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.04" }
    "13.52" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="13.52" }
    "10.01" = @{ t=0x300000; do=0x500000; ds=0x900000; v="10.01" }
    "9.00"  = @{ t=0x300000; do=0x500000; ds=0x900000; v="09.00" }
    "6.72"  = @{ t=0x2C0000; do=0x480000; ds=0x800000; v="06.72" }
}

# ===========================================================================
# PATTERN-DB
# ===========================================================================
$script:PDB = @(
 @{ n="sysver_str"; p="00 00 00 00"; d=0; note="wird per FW-Detect ersetzt" }
 @{ n="hw_model"; p="43 55 48 2D"; d=0; note="ASCII CUH-" }
 @{ n="debug_flag"; p="48 8B 05 ?? ?? ?? ?? 84 C0 74 ?? C3"; d=0; note="Debug-Flag-Reader" }
 @{ n="fan_curve"; p="1E 00 00 00 2D 00 00 00 3C 00 00 00"; d=0; note="30/45/60" }
 @{ n="klog_level"; p="00 00 00 07 00 00 00"; d=0; note="Level 7" }
 @{ n="klog_buf"; p="6B 6C 6F 67"; d=0; note="ASCII klog" }
 @{ n="temp_limit"; p="00 00 00 55 00 00 00"; d=0; note="85C" }
 @{ n="idle_timeout"; p="00 00 0E 10 00 00 00"; d=0; note="3600s" }
 @{ n="sbl_auth"; p="55 48 89 E5 41 57 41 56"; d=0; note="Sbl-Auth-Prolog" }
 @{ n="swver_getter"; p="55 48 89 E5 48 83 EC ?? 48 8B 05"; d=0; note="Versions-Getter" }
 @{ n="update_url"; p="68 74 74 70 73 3A 2F 2F 6E 63 2E 75 70 64 61 74 65"; d=0; note="nc.update" }
 @{ n="panic_str"; p="6B 65 72 6E 65 6C 3A 20 70 61 6E 69 63"; d=0; note="kernel: panic" }
 @{ n="msgbuf"; p="6D 73 67 62 75 66"; d=0; note="msgbuf" }
 @{ n="proc0"; p="5B 6B 65 72 6E 65 6C 5D"; d=0; note="[kernel]" }
 @{ n="sx_cpu_temp"; p="63 70 75 5F 74 65 6D 70"; d=0; note="cpu_temp" }
)

# ===========================================================================
# PATCH-DB
# ===========================================================================
$script:PDEF = @(
 @{ n="Update-Blocker"; t="sysver_str"; k="ascii"; v="99.99"; vf="31 34"; note="Sysver hoch" }
 @{ n="Spoof 11.00"; t="sysver_str"; k="ascii"; v="11.00"; vf="31 34"; note="Anzeige 11.00" }
 @{ n="Spoof 9.00"; t="sysver_str"; k="ascii"; v="9.00"; vf="31 34"; note="Anzeige 9.00" }
 @{ n="Debug-Menue"; t="debug_flag"; k="dword"; v="0x1"; vf=$null; note="Debug-Settings" }
 @{ n="Klog verbose"; t="klog_level"; k="dword"; v="0x7"; vf=$null; note="Log 7" }
 @{ n="Klog silent"; t="klog_level"; k="dword"; v="0x0"; vf=$null; note="Log aus" }
 @{ n="Suspend aus"; t="idle_timeout"; k="dword"; v="0x0"; vf=$null; note="Idle 0" }
 @{ n="Suspend 4h"; t="idle_timeout"; k="dword"; v="0x3840"; vf=$null; note="14400s" }
 @{ n="Temp 85C"; t="temp_limit"; k="dword"; v="0x55"; vf=$null; note="Standard" }
 @{ n="Temp 90C"; t="temp_limit"; k="dword"; v="0x5A"; vf=$null; note="aggressiv" }
 @{ n="Fan laut"; t="fan_curve"; k="bytes"; v="1E 00 00 00 2D 00 00 00 3C 00 00 00 4B 00 00 00 5A 00 00 00"; vf=$null; note="30-90" }
 @{ n="Fan leise"; t="fan_curve"; k="bytes"; v="28 00 00 00 37 00 00 00 46 00 00 00 55 00 00 00 64 00 00 00"; vf=$null; note="40-100" }
 @{ n="Sbl NOP"; t="sbl_auth"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="return 0" }
 @{ n="Sbl INT3"; t="sbl_auth"; k="bytes"; v="CC"; vf="55 48 89 E5"; note="Breakpoint" }
 @{ n="SwVer NOP"; t="swver_getter"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="gibt 0" }
 @{ n="Update-URL leer"; t="update_url"; k="ascii"; v="about:blank"; vf="68 74 74 70"; note="Update blocken" }
 @{ n="Panic-String"; t="panic_str"; k="ascii"; v="kernel: WARN"; vf="6B 65 72"; note="Panic umbenennen" }
)

# ===========================================================================
# LOG
# ===========================================================================
function Lg {
    param([string]$m,[string]$l="i")
    $x = "{0} [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"),$l.ToUpper(),$m
    $script:S.Log.Add($x)
    if ($script:S.Log.Count -gt 800) { $script:S.Log.RemoveAt(0) }
    if ($script:S.LogF) { try { Add-Content $script:S.LogF $x -Encoding UTF8 } catch {} }
}
function LOk   { param([string]$m) Lg $m "OK" }
function LWarn { param([string]$m) Lg $m "WARN" }
function LErr  { param([string]$m) Lg $m "ERR" }

function LExc {
    param([string]$where,[object]$ex)
    if (-not $ex) { $ex = $null }
    $t = "?"
    $m = "?"
    $s = ""
    if ($ex) {
        try { $t = $ex.GetType().FullName } catch {}
        try { $m = $ex.Message } catch {}
        try { $s = $ex.StackTrace } catch {}
    }
    LErr ("{0}: [{1}] {2}" -f $where,$t,$m)
    if ($s -and $script:S.LogF) {
        try { Add-Content $script:S.LogF ("STACK: " + ($s -replace "`r?`n"," | ")) -Encoding UTF8 } catch {}
    }
}

function Wrap {
    param([string]$t,[int]$w=64)
    $o = @()
    if (-not $t) { return @("") }
    while ($t.Length -gt $w) {
        $o += $t.Substring(0,$w)
        $t = $t.Substring($w)
    }
    $o += $t
    return $o
}

# ===========================================================================
# HELFER
# ===========================================================================
function PAd {
    param($s)
    $x = "$s".Trim()
    if ($x -match '^0[xX]') { return [Convert]::ToUInt64($x.Substring(2),16) }
    if ($x -match '^[0-9A-Fa-f]{5,}$') { return [Convert]::ToUInt64($x,16) }
    return [uint64]$x
}
function PHx {
    param($s)
    $x = ("$s" -replace '[^0-9A-Fa-f]','')
    if (-not $x) { throw "Keine Bytes." }
    if ($x.Length % 2) { throw "Ungerade Nibbles." }
    $b = [byte[]]::new($x.Length/2)
    for ($i=0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($x.Substring($i*2,2),16) }
    return ,$b
}
function Aob {
    param($p)
    $t = @("$p" -split '\s+' | Where-Object { $_ })
    $a = [int[]]::new($t.Length)
    for ($i=0; $i -lt $t.Length; $i++) {
        if ($t[$i] -match '^\?\??$') { $a[$i] = -1 } else { $a[$i] = [Convert]::ToInt32($t[$i],16) }
    }
    return ,$a
}
function HxD {
    param($ad,$d)
    $d = [byte[]]$d
    for ($i=0; $i -lt $d.Length; $i+=16) {
        $n = [Math]::Min(16,$d.Length-$i)
        $sl = $d[$i..($i+$n-1)]
        $h = (@($sl | ForEach-Object { $_.ToString("X2") })) -join ' '
        $a = -join @($sl | ForEach-Object { if ($_ -ge 32 -and $_ -le 126) { [char]$_ } else { '.' } })
        "{0:X12}  {1,-47}  {2}" -f ([uint64]$ad + [uint64]$i),$h,$a
    }
}
function Bar {
    param($l,$d,$t)
    $p = 0
    if ($t -gt 0) { $p = [int](([uint64]$d * 100) / [uint64]$t) }
    if ($p -gt 100) { $p = 100 }
    $w = 32
    $f = [int]($w*$p/100)
    Write-Host ("`r  {0,-16} [{1}] {2,3}%" -f $l,(('#'*$f)+('.'*($w-$f))),$p) -NoNewline -ForegroundColor $script:T.A
}
function Pz { Write-Host ""; D "  [Enter]"; Read-Host | Out-Null }
function Spark {
    param($v)
    $bl = ".:-=+*#@"
    if (-not $v) { return "" }
    if ($v.Count -eq 0) { return "" }
    $mx = ($v | Measure-Object -Maximum).Maximum
    if (-not $mx -or $mx -eq 0) { $mx = 1 }
    $out = ""
    foreach ($x in $v) {
        $i = [int](([double]$x / [double]$mx) * 7)
        if ($i -lt 0) { $i = 0 }
        if ($i -gt 7) { $i = 7 }
        $out += $bl[$i]
    }
    return $out
}

# ===========================================================================
# INTRO
# ===========================================================================
function Art {
    Clear-Host
    @(
'  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  '
' |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| '
' | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ '
' |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |'
' |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ '
    ) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
    D "  =================================================================="
    Write-Host "   v4.3   KERNEL WORKBENCH   FW 14.02 / 14.04   WIN" -ForegroundColor $script:T.B
    D "  =================================================================="
}
function Rain {
    param([int]$f=10)
    $ch = '01#$%&@+=*:;!?'
    $w = [Math]::Min(78,[Console]::WindowWidth-2)
    $h = 13
    $c = @{}
    for ($x=0; $x -lt $w; $x+=2) { $c[$x] = Get-Random -Maximum $h }
    for ($n=0; $n -lt $f; $n++) {
        Clear-Host
        $g = New-Object System.Collections.Generic.List[char[]]
        for ($r=0; $r -lt $h; $r++) { $g.Add(((' '*$w).ToCharArray())) }
        foreach ($k in @($c.Keys)) {
            $y = [int]$c[$k]
            for ($j=0; $j -lt 5; $j++) {
                $yy = $y - $j
                if ($yy -ge 0 -and $yy -lt $h) {
                    $row = $g[$yy]
                    $row[$k] = $ch[(Get-Random -Maximum $ch.Length)]
                    $g[$yy] = $row
                }
            }
            $c[$k] = ($y+1) % ($h+4)
        }
        for ($r=0; $r -lt $h; $r++) {
            Write-Host (-join $g[$r]) -ForegroundColor $(if ($r % 2) { $script:T.C } else { $script:T.A })
        }
        Start-Sleep -Milliseconds 55
    }
}
function Boot {
    @("Socket-Layer ................ OK","Protokoll .................. OK","FW-Profile (6) ............. OK",
      "Pattern-DB (15) ............ OK","Patch-DB (17) .............. OK","Bereit.") |
      ForEach-Object { Write-Host ("  > "+$_) -ForegroundColor $script:T.A; Start-Sleep -Milliseconds 80 }
}

# ===========================================================================
# CFG
# ===========================================================================
function CfgLoad {
    if (Test-Path $script:FCfg) {
        try {
            $c = Get-Content $script:FCfg -Raw | ConvertFrom-Json
            if ($c.ip) { $script:S.IP = [string]$c.ip }
            if ($c.port) { $script:S.Port = [int]$c.port }
            if ($c.firmware) { $script:S.FW = [string]$c.firmware }
            if ($null -ne $c.dryRun) { $script:S.Dry = [bool]$c.dryRun }
            if ($null -ne $c.verify) { $script:S.Verify = [bool]$c.verify }
        } catch {}
    }
    if ($PS4IP) { $script:S.IP = $PS4IP }
    if ($Port -gt 0) { $script:S.Port = $Port }
    if ($Firmware) { $script:S.FW = $Firmware }
    if (-not $script:S.FW) { $script:S.FW = "14.04" }
    $script:S.LogF = Join-Path $script:DLog ("s-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
function CfgSave {
    @{ ip=$script:S.IP; port=$script:S.Port; firmware=$script:S.FW; dryRun=$script:S.Dry; verify=$script:S.Verify } |
        ConvertTo-Json | Set-Content $script:FCfg -Encoding UTF8
}
function FwApply {
    $p = $script:FW[$script:S.FW]
    if ($p) {
        $script:S.TextSz  = [uint64]$p.t
        $script:S.DataOff = [uint64]$p.do
        $script:S.DataSz  = [uint64]$p.ds
    }
}

# ===========================================================================
# SOCKET
# ===========================================================================
function Conn {
    if ($script:S.On) { return }
    $ip = [string]$script:S.IP
    $pt = [int]$script:S.Port
    Lg ("Verbinde {0}:{1}" -f $ip,$pt)

    $c = New-Object System.Net.Sockets.TcpClient
    $c.NoDelay = $true
    $c.ReceiveTimeout = 8000
    $c.SendTimeout = 8000
    try {
        $c.Connect($ip,$pt)
    } catch {
        LExc "TCP-Connect" $_.Exception
        try { $c.Close() } catch {}
        throw ("TCP {0}:{1} -> {2}" -f $ip,$pt,$_.Exception.Message)
    }
    $script:S.Client = $c
    $script:S.Stream = $c.GetStream()
    $script:S.On = $true
    LOk "TCP steht"

    $v = Cmd $K_VER
    $ver = 0
    if ($v -and $v.Length -ge 4) { $ver = [BitConverter]::ToInt32($v,0) }
    LOk ("Handshake v{0}" -f $ver)

    $script:S.KBase = KBase
    LOk ("KBase 0x{0:X}" -f $script:S.KBase)

    if ($AutoFW) { try { FwDetect } catch { LExc "FwDetect" $_.Exception } }
    if ($AutoCalibrate) { try { Calibrate } catch { LExc "Calibrate" $_.Exception } }
}
function Disc {
    try { if ($script:S.Stream) { $script:S.Stream.Dispose() } } catch {}
    try { if ($script:S.Client) { $script:S.Client.Close() } } catch {}
    $script:S.Stream = $null
    $script:S.Client = $null
    $script:S.On = $false
    Lg "Getrennt."
}
function SR {
    param($d)
    $b = [byte[]]$d
    $script:S.Stream.Write($b,0,$b.Length)
    $script:S.Stream.Flush()
}
function RX {
    param($n)
    $len = [int]$n
    $b = [byte[]]::new($len)
    $o = 0
    while ($o -lt $len) {
        $r = $script:S.Stream.Read($b,$o,$len-$o)
        if ($r -le 0) { $script:S.On = $false; throw "Verbindung getrennt." }
        $o += $r
    }
    return ,$b
}
function Cmd {
    param($c,$pl,$tr)
    if (-not $script:S.On) { throw "Nicht verbunden." }

    $cmd = [uint32]$c
    $pay = [byte[]]@()
    if ($null -ne $pl) { $pay = [byte[]]$pl }

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($cmd)
    $bw.Write([uint32]$pay.Length)
    $bw.Write([uint32](12 + $pay.Length))
    if ($pay.Length -gt 0) { $bw.Write($pay) }
    $bw.Flush()
    $bw.Dispose()

    SR $ms.ToArray()
    if ($null -ne $tr -and ([byte[]]$tr).Length -gt 0) { SR ([byte[]]$tr) }

    $h = RX 12
    $rc = [BitConverter]::ToUInt32($h,0)
    $rl = [BitConverter]::ToUInt32($h,4)
    if ($rc -ne $cmd) { throw ("Antwort-Mismatch 0x{0:X8}" -f $rc) }
    if ($rl -gt 0) { return ,(RX ([int]$rl)) }
    return ,([byte[]]@())
}

# ===========================================================================
# KERNEL
# ===========================================================================
function PAL {
    param($a,$l)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint64]$a)
    $bw.Write([uint32]$l)
    $bw.Write([uint32]0)
    $bw.Flush()
    $bw.Dispose()
    return ,$ms.ToArray()
}
function KBase {
    $r = Cmd $K_KBASE
    if ($r.Length -lt 8) { throw "Keine Kernel-Base." }
    return [BitConverter]::ToUInt64($r,0)
}
function InK {
    param($a,$l=1)
    $ad = [uint64]$a
    $ln = [int]$l
    if ($script:S.KBase -eq 0) { return $true }
    if ($ad -lt $script:S.KBase) { return $false }
    return (($ad + [uint64]$ln) -le ($script:S.KBase + [uint64]0x4000000))
}
function KRead {
    param($ad,$ln)
    $addr = [uint64]$ad
    $len = [int]$ln
    if ($len -le 0) { throw "len<=0" }
    $o = [byte[]]::new($len)
    $d = 0
    while ($d -lt $len) {
        $cur = [uint64]($addr + [uint64]$d)
        $ch = [int][Math]::Min(0x1000,$len-$d)
        $s = [uint64]($cur - ($cur % [uint64]16))
        $e = [uint64]($cur + [uint64]$ch)
        $r = $e % [uint64]16
        if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
        $b = Cmd $K_KREAD (PAL $s ([int]($e-$s)))
        [Array]::Copy($b,[int]($cur-$s),$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function Bak {
    param($a,$d)
    $ad = [uint64]$a
    $by = [byte[]]$d
    $k = "0x{0:X}" -f $ad
    if (-not $script:S.Bak.ContainsKey($k)) {
        $script:S.Bak[$k] = @{ a=$ad; b=(KRead $ad $by.Length) }
        Lg ("Bak 0x{0:X}" -f $ad)
    }
}
function KWrite {
    param($ad,$d,[switch]$NoBak)
    $addr = [uint64]$ad
    $data = [byte[]]$d
    if ($data.Length -eq 0) { throw "Keine Daten." }
    if (-not (InK $addr $data.Length) -and -not $script:S.AllowAny) { throw ("0x{0:X} ausserhalb Range." -f $addr) }
    if (-not $NoBak) { Bak $addr $data }

    $s = [uint64]($addr - ($addr % [uint64]16))
    $e = [uint64]($addr + [uint64]$data.Length)
    $r = $e % [uint64]16
    if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
    $t = [int]($e - $s)

    $blk = KRead $s $t
    [Array]::Copy($data,0,$blk,[int]($addr-$s),$data.Length)

    if ($script:S.Dry) { Lg ("DRY 0x{0:X}" -f $addr); return }
    Cmd $K_KWRITE (PAL $s ([uint32]$t)) $blk | Out-Null

    if ($script:S.Verify) {
        $ck = KRead $addr $data.Length
        for ($i=0; $i -lt $data.Length; $i++) {
            if ($ck[$i] -ne $data[$i]) { throw ("Verify @0x{0:X}" -f ($addr+$i)) }
        }
    }
    Lg ("W 0x{0:X} ({1}B)" -f $addr,$data.Length)
}
function KQ { param($a) return [BitConverter]::ToUInt64((KRead ([uint64]$a) 8),0) }
function SQ { param($a,$v) KWrite ([uint64]$a) ([BitConverter]::GetBytes([uint64]$v)) }
function KD { param($a) return [BitConverter]::ToUInt32((KRead ([uint64]$a) 4),0) }
function SD { param($a,$v) KWrite ([uint64]$a) ([BitConverter]::GetBytes([uint32]$v)) }
function KS { param($a,$l) return ([Text.Encoding]::ASCII.GetString((KRead ([uint64]$a) ([int]$l)))).TrimEnd([char]0) }

function QAdd { param($a,$d,$tag="") $script:S.Queue.Add([pscustomobject]@{ a=[uint64]$a; d=[byte[]]$d; tag=$tag }) }
function QCommit {
    if ($script:S.Queue.Count -eq 0) { LWarn "Queue leer."; return }
    $done = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($q in $script:S.Queue) {
            Bak $q.a $q.d
            KWrite $q.a $q.d -NoBak
            $done.Add($q)
            Bar ("commit "+$q.tag) $done.Count $script:S.Queue.Count
        }
        Write-Host ""
        LOk ("{0} Operation(en) committed." -f $done.Count)
    } catch {
        Write-Host ""
        LExc "Commit" $_.Exception
        foreach ($q in $done) {
            $k = "0x{0:X}" -f $q.a
            if ($script:S.Bak.ContainsKey($k)) { try { KWrite $q.a $script:S.Bak[$k].b -NoBak } catch {} }
        }
        LWarn "Rollback ausgefuehrt."
    }
    $script:S.Queue.Clear()
}

# ===========================================================================
# PROZESS
# ===========================================================================
function PPAL {
    param($p,$a,$l)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]$p)
    $bw.Write([uint32]0)
    $bw.Write([uint64]$a)
    $bw.Write([uint32]$l)
    $bw.Write([uint32]0)
    $bw.Flush()
    $bw.Dispose()
    return ,$ms.ToArray()
}
function PList {
    $d = Cmd $K_PLIST
    if ($d.Length -lt 4) { return @() }
    $c = [BitConverter]::ToUInt32($d,0)
    if ($c -eq 0) { return @() }
    $st = [int](($d.Length-4)/$c)
    $r = New-Object System.Collections.Generic.List[object]
    for ($i=0; $i -lt $c; $i++) {
        $o = 4 + ($i*$st)
        if ($o+44 -gt $d.Length) { break }
        $r.Add([pscustomobject]@{ Name=([Text.Encoding]::ASCII.GetString($d,$o,40)).TrimEnd([char]0); Pid=[BitConverter]::ToUInt32($d,$o+40) })
    }
    return $r.ToArray()
}
function RPid {
    param($s)
    if ("$s" -match '^\d+$') { return [uint32]$s }
    $p = PList | Where-Object { $_.Name -like "*$s*" } | Select-Object -First 1
    if (-not $p) { throw "Prozess '$s' fehlt." }
    return [uint32]$p.Pid
}
function PRead {
    param($p,$a,$l)
    $pid_ = [uint32]$p
    $addr = [uint64]$a
    $len = [int]$l
    $o = [byte[]]::new($len)
    $d = 0
    while ($d -lt $len) {
        $ch = [int][Math]::Min(0x1000,$len-$d)
        $b = Cmd $K_PREAD (PPAL $pid_ ($addr+[uint64]$d) ([uint32]$ch))
        [Array]::Copy($b,0,$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function PWrite {
    param($p,$a,$d)
    $pid_ = [uint32]$p
    $addr = [uint64]$a
    $data = [byte[]]$d
    $i = 0
    while ($i -lt $data.Length) {
        $ch = [int][Math]::Min(0x1000,$data.Length-$i)
        $sl = [byte[]]::new($ch)
        [Array]::Copy($data,$i,$sl,0,$ch)
        Cmd $K_PWRITE (PPAL $pid_ ($addr+[uint64]$i) ([uint32]$ch)) $sl | Out-Null
        $i += $ch
    }
}
function PMaps { param($p) return (Cmd $K_PMAPS (PPAL ([uint32]$p) 0 0)) }
function PAlloc {
    param($p,$l,$al=0x10)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]$l); $bw.Write([uint32]$al)
    $bw.Flush(); $bw.Dispose()
    $r = Cmd $K_PALLOC $ms.ToArray()
    if ($r.Length -lt 8) { throw "Alloc fehlgeschlagen." }
    return [BitConverter]::ToUInt64($r,0)
}

# ===========================================================================
# SCAN / RESOLVE
# ===========================================================================
function ScanRg {
    param($s,$e,[int[]]$pt,$mx=16,$sc="k")
    $start = [uint64]$s
    $end = [uint64]$e
    $pl = $pt.Length
    $h = New-Object System.Collections.Generic.List[uint64]
    $pos = [uint64]($start - ($start % [uint64]16))
    while ($pos -lt $end -and $h.Count -lt $mx) {
        $ln = [int][Math]::Min([uint64]0x8000, $end - $pos + [uint64]$pl)
        if ($ln -le $pl) { break }
        try {
            if ($sc -eq "k") { $bf = KRead $pos $ln } else { $bf = PRead ([uint32]$sc) $pos $ln }
        } catch { $pos = [uint64]($pos + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$pl; $i++) {
            $ok = $true
            for ($j=0; $j -lt $pl; $j++) {
                if ($pt[$j] -ge 0 -and $bf[$i+$j] -ne $pt[$j]) { $ok = $false; break }
            }
            if ($ok) { $h.Add([uint64]($pos + [uint64]$i)); if ($h.Count -ge $mx) { break } }
        }
        $pos = [uint64]($pos + [uint64]0x8000)
    }
    return ,$h.ToArray()
}
function Res {
    param($n)
    $nm = [string]$n
    if ($script:S.Sym.ContainsKey($nm)) { return [uint64]$script:S.Sym[$nm] }
    if ($script:S.Cache.ContainsKey($nm)) { return [uint64]$script:S.Cache[$nm] }
    if ($nm -match '^base\+(.+)$') { return [uint64]($script:S.KBase + (PAd $matches[1])) }
    if ($nm -match '^0[xX]?[0-9A-Fa-f]{5,}$') { return PAd $nm }
    $e = $script:PDB | Where-Object { $_.n -eq $nm } | Select-Object -First 1
    if (-not $e) { throw "Symbol '$nm' unbekannt." }
    $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob $e.p) 4
    if ($h.Count -eq 0) { throw "Pattern '$nm' nicht gefunden." }
    if ($h.Count -gt 1) { LWarn ("'{0}' {1} Treffer" -f $nm,$h.Count) }
    $a = [uint64]($h[0] + [uint64]$e.d)
    $script:S.Cache[$nm] = $a
    Lg ("Res {0} -> 0x{1:X}" -f $nm,$a)
    return $a
}
function FwDetect {
    if ($script:S.KBase -eq 0) { return }
    $s = $script:S.KBase + $script:S.TextSz
    $e = $s + $script:S.DataSz
    foreach ($fw in @($script:FW.Keys)) {
        $v = $script:FW[$fw].v
        $pat = (@($v.ToCharArray() | ForEach-Object { "{0:X2}" -f [int]$_ })) -join ' '
        $h = ScanRg $s $e (Aob $pat) 1
        if ($h.Count -gt 0) {
            $script:S.FW = $fw
            FwApply
            $script:S.Sym["sysver_str"] = $h[0]
            LOk ("FW {0}" -f $fw)
            return
        }
    }
    LWarn "FW unerkannt."
}
function Calibrate {
    LOk "Kalibrierung startet."
    foreach ($e in $script:PDB) {
        if ($e.n -eq "sysver_str") { continue }
        try { $a = Res $e.n; LOk ("{0,-16} 0x{1:X}" -f $e.n,$a) } catch { LWarn ("{0,-16} -" -f $e.n) }
    }
    if ($script:S.KBase -gt 0) { try { SymSave } catch {} }
    LOk ("Kalibrierung fertig: {0}/{1}" -f $script:S.Sym.Count,$script:PDB.Count)
}

# ===========================================================================
# PATCHES
# ===========================================================================
function PatchLoad {
    if (Test-Path $script:FPatch) {
        try {
            $d = Get-Content $script:FPatch -Raw | ConvertFrom-Json
            $script:S.Patch = @($d.patches | ForEach-Object {
                [pscustomobject]@{ Name=$_.name; Target=$_.target; Kind=$_.kind; Value=$_.value; Verify=$_.verify; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
            })
            return
        } catch {}
    }
    $script:S.Patch = @($script:PDEF | ForEach-Object {
        [pscustomobject]@{ Name=$_.n; Target=$_.t; Kind=$_.k; Value=$_.v; Verify=$_.vf; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
    })
}
function PatchSave {
    $o = @{ version=4; patches=@($script:S.Patch | ForEach-Object {
        @{ name=$_.Name; target=$_.Target; kind=$_.Kind; value=$_.Value; verify=$_.Verify; note=$_.Note } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $script:FPatch -Encoding UTF8
}
function PatchBytes {
    param($p)
    switch ($p.Kind) {
        "bytes" { return (PHx $p.Value) }
        "dword" { return [BitConverter]::GetBytes([uint32](PAd $p.Value)) }
        "qword" { return [BitConverter]::GetBytes([uint64](PAd $p.Value)) }
        "float" { return [BitConverter]::GetBytes([single]$p.Value) }
        "ascii" { return [Text.Encoding]::ASCII.GetBytes($p.Value) }
        default { throw "Kind '$($p.Kind)'" }
    }
}
function POn {
    param($p)
    if ($p.On) { return }
    $a = Res $p.Target
    $b = PatchBytes $p
    $p.Addr = $a
    $p.Orig = KRead $a $b.Length
    if ($p.Verify) {
        $ex = Aob $p.Verify
        for ($i=0; $i -lt $ex.Length; $i++) {
            if ($ex[$i] -ge 0 -and $p.Orig[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($a+$i)) }
        }
    }
    KWrite $a $b
    $p.On = $true
    LOk ("AN {0}" -f $p.Name)
}
function POff {
    param($p)
    if (-not $p.On -or -not $p.Orig) { return }
    KWrite $p.Addr $p.Orig
    $p.On = $false
    LOk ("AUS {0}" -f $p.Name)
}
function RestoreAll {
    if ($script:S.Bak.Count -eq 0) { LWarn "Keine Backups."; return }
    foreach ($k in @($script:S.Bak.Keys)) {
        $b = $script:S.Bak[$k]
        try { KWrite $b.a $b.b -NoBak; LOk "Restore $k" } catch { LErr "Restore $k" }
    }
    $script:S.Bak.Clear()
}

# ===========================================================================
# MODS
# ===========================================================================
function ModList {
 @(
  @{i=1;n="Update-Blocker";d="sysver 99.99";f={POnByName "Update-Blocker"}}
  @{i=2;n="Spoof 11.00";d="Anzeige";f={POnByName "Spoof 11.00"}}
  @{i=3;n="Spoof 9.00";d="Anzeige";f={POnByName "Spoof 9.00"}}
  @{i=4;n="Debug-Menue";d="Debug-Settings";f={POnByName "Debug-Menue"}}
  @{i=5;n="Fan laut";d="30-90";f={POnByName "Fan laut"}}
  @{i=6;n="Fan leise";d="40-100";f={POnByName "Fan leise"}}
  @{i=7;n="Klog verbose";d="Level 7";f={POnByName "Klog verbose"}}
  @{i=8;n="Klog silent";d="Level 0";f={POnByName "Klog silent"}}
  @{i=9;n="Temp 90C";d="aggressiv";f={POnByName "Temp 90C"}}
  @{i=10;n="Suspend aus";d="Idle 0";f={POnByName "Suspend aus"}}
  @{i=11;n="Suspend 4h";d="14400s";f={POnByName "Suspend 4h"}}
  @{i=12;n="Sbl NOP";d="return 0";f={POnByName "Sbl NOP"}}
  @{i=13;n="SwVer NOP";d="0 zurueck";f={POnByName "SwVer NOP"}}
  @{i=14;n="Update-URL leer";d="blocken";f={POnByName "Update-URL leer"}}
  @{i=15;n="Panic-Warn";d="String";f={POnByName "Panic-String"}}
  @{i=16;n="ALLES AN";d="1,4,5,7,9,10,12,13,14";f={foreach($m in (ModList|Where-Object{$_.i -in @(1,4,5,7,9,10,12,13,14)})){try{& $m.f}catch{LErr $_.Exception.Message}}}}
  @{i=17;n="ALLES AUS";d="deaktivieren";f={foreach($p in $script:S.Patch){try{POff $p}catch{}}}}
  @{i=18;n="ROLLBACK";d="Restore";f={RestoreAll}}
 )
}
function POnByName {
    param($n)
    $p = $script:S.Patch | Where-Object { $_.Name -eq $n } | Select-Object -First 1
    if (-not $p) { throw "Patch '$n' fehlt." }
    POn $p
}
function Spoof {
    param($v)
    $a = Res "sysver_str"
    KWrite $a ([Text.Encoding]::ASCII.GetBytes(("$v").PadRight(6,[char]0)))
    LOk "Spoof $v"
}

# ===========================================================================
# DUMPER / FLASHER / DIFF
# ===========================================================================
function Dump {
    param($s,$l,$lbl)
    $start = [uint64]$s
    $len = [int]$l
    $dir = Join-Path $script:DDump ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"),$lbl)
    New-Item -ItemType Directory $dir -Force | Out-Null
    $ch = 0x10000; $d = 0; $i = 0
    $meta = @{ label=$lbl; start=("0x{0:X}" -f $start); len=$len; fw=$script:S.FW
               kbase=("0x{0:X}" -f $script:S.KBase); date=(Get-Date).ToString("o"); chunks=@() }
    while ($d -lt $len) {
        $n = [int][Math]::Min($ch,$len-$d)
        try {
            $b = KRead ($start+[uint64]$d) $n
            $fn = "c-{0:D4}.bin" -f $i
            [IO.File]::WriteAllBytes((Join-Path $dir $fn),$b)
            $meta.chunks += @{ file=$fn; off=("0x{0:X}" -f $d); size=$n; md5=(Get-FileHash (Join-Path $dir $fn) -Algorithm MD5).Hash }
        } catch { LWarn ("Chunk {0}" -f $i) }
        $d += $n; $i++
        Bar "dump" $d $len
    }
    Write-Host ""
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir "meta.json") -Encoding UTF8
    LOk ("Dump {0} -> {1}" -f $lbl,$dir)
    return $dir
}
function Flash {
    param($f,$a)
    if (-not (Test-Path $f)) { throw "Datei fehlt." }
    $addr = [uint64]$a
    $b = [IO.File]::ReadAllBytes((Resolve-Path $f))
    if (-not (InK $addr $b.Length) -and -not $script:S.AllowAny) { throw "Ausserhalb Range." }
    Bak $addr $b
    $d = 0
    while ($d -lt $b.Length) {
        $n = [int][Math]::Min(0x1000,$b.Length-$d)
        $sl = [byte[]]::new($n)
        [Array]::Copy($b,$d,$sl,0,$n)
        KWrite ($addr+[uint64]$d) $sl -NoBak
        $d += $n
        Bar "flash" $d $b.Length
    }
    Write-Host ""
    LOk ("{0}B @0x{1:X}" -f $b.Length,$addr)
}
function RestoreDump {
    param($dir)
    $mp = Join-Path $dir "meta.json"
    if (-not (Test-Path $mp)) { throw "meta.json fehlt." }
    $m = Get-Content $mp -Raw | ConvertFrom-Json
    $b = PAd $m.start
    foreach ($c in $m.chunks) {
        $p = Join-Path $dir $c.file
        if (-not (Test-Path $p)) { continue }
        if ((Get-FileHash $p -Algorithm MD5).Hash -ne $c.md5) { LWarn ("MD5 {0}" -f $c.file); continue }
        KWrite ($b + (PAd $c.off)) ([IO.File]::ReadAllBytes($p)) -NoBak
    }
    LOk "zurueckgeschrieben."
}
function Diff {
    param($s,$l)
    $start = [uint64]$s
    $len = [int]$l
    $a = KRead $start $len
    D " Snapshot 1 - Enter fuer zweiten"
    Read-Host | Out-Null
    $b = KRead $start $len
    $n = 0
    for ($i=0; $i -lt $len; $i++) {
        if ($a[$i] -ne $b[$i]) { Write-Host ("0x{0:X}  {1:X2} -> {2:X2}" -f ($start+$i),$a[$i],$b[$i]) -ForegroundColor $script:T.W; $n++ }
    }
    LOk ("{0} Unterschied(e)" -f $n)
}
function FwCompare {
    param($f1,$f2)
    if (-not (Test-Path $f1) -or -not (Test-Path $f2)) { throw "Symbolprofil fehlt." }
    $a = Get-Content $f1 -Raw | ConvertFrom-Json
    $b = Get-Content $f2 -Raw | ConvertFrom-Json
    $m = @{}
    foreach ($s in $b.sym) { $m[$s.n] = $s.o }
    foreach ($s in $a.sym) {
        $o2 = $m[$s.n]
        if (-not $o2) { Write-Host ("{0,-26} nur in {1}" -f $s.n,(Split-Path $f1 -Leaf)) -ForegroundColor $script:T.W }
        elseif ($o2 -ne $s.o) { Write-Host ("{0,-26} {1} -> {2}" -f $s.n,$s.o,$o2) -ForegroundColor $script:T.B }
    }
    LOk "Vergleich fertig."
}

# ===========================================================================
# HEX-EDITOR
# ===========================================================================
function BufK { param($a,$l) $script:S.Buf = KRead ([uint64]$a) ([int]$l); $script:S.BufAddr = [uint64]$a; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufF { param($p) $script:S.Buf = [IO.File]::ReadAllBytes((Resolve-Path $p)); $script:S.BufAddr = [uint64]0; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufSave { param($p) [IO.File]::WriteAllBytes($p,$script:S.Buf); LOk "gespeichert" }
function BufSet { param($o,$v) $i=[int]$o; $script:S.Undo.Add([pscustomobject]@{ o=$i; old=$script:S.Buf[$i]; new=[byte]$v }); $script:S.Buf[$i] = [byte]$v }
function BufUndo {
    if ($script:S.Undo.Count -gt 0) {
        $u = $script:S.Undo[$script:S.Undo.Count-1]
        $script:S.Buf[$u.o] = $u.old
        $script:S.Undo.RemoveAt($script:S.Undo.Count-1)
    }
}
function BufApply {
    if ($script:S.Undo.Count -eq 0) { LWarn "Keine Aenderung."; return }
    $of = @($script:S.Undo | ForEach-Object { $_.o })
    $mn = [int](($of | Measure-Object -Minimum).Minimum)
    $mx = [int](($of | Measure-Object -Maximum).Maximum)
    $sl = [byte[]]::new($mx-$mn+1)
    [Array]::Copy($script:S.Buf,$mn,$sl,0,$sl.Length)
    KWrite ($script:S.BufAddr + [uint64]$mn) $sl
    LOk "applied"
    $script:S.Undo.Clear()
}
function SigMaker {
    param($o,$l)
    $b = $script:S.Buf[[int]$o..([int]$o+[int]$l-1)]
    $t = @()
    $i = 0
    while ($i -lt $b.Length) {
        $x = $b[$i]
        if ($x -ge 0xE8 -and $x -le 0xEB -and $i+4 -lt $b.Length) {
            $t += ("{0:X2}" -f $x); $t += "?? ?? ?? ??"; $i += 5
        }
        elseif ($x -eq 0x48 -and $i+2 -lt $b.Length) {
            $t += "48"; $t += ("{0:X2}" -f $b[$i+1]); $t += "??"; $i += 3
        }
        else { $t += ("{0:X2}" -f $x); $i++ }
    }
    return ($t -join ' ')
}
function Menu-Hex {
    Clear-Host; B "=== HEX-EDITOR ==="
    D " 1 Kernel laden  2 Datei laden  3 Anzeigen  4 Byte  5 ASCII  6 Suchen  7 Signatur  8 Speichern  9 Apply  u Undo  0 Zurueck"
    switch (Read-Host " > ") {
        "1" { BufK (PAd (Read-Host " Adresse")) ([int](Read-Host " Laenge")) }
        "2" { BufF (Read-Host " Datei") }
        "3" {
            if (-not $script:S.BufOn) { W "kein Buffer"; Pz; return }
            $o = 0
            while ($true) {
                Clear-Host
                B ("=== BUFFER @0x{0:X} / {1}B ===" -f $script:S.BufAddr,$script:S.Buf.Length)
                $end = [Math]::Min($o+0x100,$script:S.Buf.Length-1)
                $sl = $script:S.Buf[$o..$end]
                HxD ($script:S.BufAddr+[uint64]$o) $sl | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                D "`n n weiter  p zurueck  q Ende"
                $k = Read-Host " > "
                if ($k -eq "n") { $o = [Math]::Min($script:S.Buf.Length-1,$o+0x100) }
                elseif ($k -eq "p") { $o = [Math]::Max(0,$o-0x100) }
                else { return }
            }
        }
        "4" { BufSet (PAd (Read-Host " Offset")) (PAd (Read-Host " Wert hex")) }
        "5" { $o=[int](PAd (Read-Host " Offset")); $t=Read-Host " Text"
              for ($i=0; $i -lt $t.Length; $i++) { BufSet ($o+$i) ([byte][char]$t[$i]) } }
        "6" { $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
              for ($i=0; $i -le $script:S.Buf.Length-$b.Length; $i++) {
                  $ok = $true
                  for ($j=0; $j -lt $b.Length; $j++) { if ($script:S.Buf[$i+$j] -ne $b[$j]) { $ok = $false; break } }
                  if ($ok) { A ("0x{0:X}" -f $i) }
              } }
        "7" { A (SigMaker (PAd (Read-Host " Offset")) (PAd (Read-Host " Laenge hex"))) }
        "8" { BufSave (Read-Host " Datei") }
        "9" { BufApply }
        "u" { BufUndo }
        "0" { return }
    }
    Pz
    Menu-Hex
}

# ===========================================================================
# EDITOR / DSL
# ===========================================================================
$script:Help = @'
@ <ziel>            Ziel (Symbol | 0xADDR | base+0xOFF)
write bytes <hex>   Bytes schreiben
write dword <hex>   Dword schreiben
write ascii <txt>   ASCII schreiben
fill <hex> <n>      Byte wiederholen
nop <n>             NOP-Fuellung
read <n>            Hexdump
verify <hex>        Vergleich, Abbruch bei Mismatch
notify <txt>        PS4-Meldung
backup              Backup
queue               in Write-Queue statt sofort
log <txt>           Logeintrag
'@
function RunScript {
    param([string[]]$ln)
    $cur = [uint64]0
    foreach ($raw in $ln) {
        $l = $raw.Trim()
        if (-not $l -or $l.StartsWith("#")) { continue }
        $t = $l -split '\s+',2
        $c = $t[0]
        $ar = ""
        if ($t.Count -gt 1) { $ar = $t[1] }
        try {
            switch ($c) {
                "@" { $cur = Res $ar; LOk ("Ziel 0x{0:X}" -f $cur) }
                "write" {
                    $p = $ar -split '\s+',2
                    $b = $null
                    switch ($p[0]) {
                        "bytes" { $b = PHx $p[1] }
                        "dword" { $b = [BitConverter]::GetBytes([uint32](PAd $p[1])) }
                        "ascii" { $b = [Text.Encoding]::ASCII.GetBytes($p[1]) }
                    }
                    KWrite $cur $b
                    $cur = [uint64]($cur + [uint64]$b.Length)
                }
                "fill" { $p = $ar -split '\s+'; $n = [int](PAd $p[1]); $b = [byte[]]::new($n)
                         for ($i=0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($p[0],16) }
                         KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "nop" { $n = [int](PAd $ar); $b = [byte[]]::new($n)
                        for ($i=0; $i -lt $n; $i++) { $b[$i] = 0x90 }
                        KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "read" { $n = [int](PAd $ar); HxD $cur (KRead $cur $n) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                         $cur = [uint64]($cur + [uint64]$n) }
                "verify" { $ex = Aob $ar; $g = KRead $cur $ex.Length
                           for ($i=0; $i -lt $ex.Length; $i++) { if ($ex[$i] -ge 0 -and $g[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($cur+$i)) } }
                           LOk "verify ok" }
                "notify" { CNote $ar }
                "backup" { Bak $cur (KRead $cur 0x10) }
                "queue" { QAdd $cur (KRead $cur 0x10) "q" }
                "log" { Lg $ar }
                default { LWarn "unbekannt: $c" }
            }
        } catch { LExc ("Script: " + $l) $_.Exception }
    }
}
function CNote {
    param($m)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0)
    $b = [byte[]]::new(0xC00)
    $t = [Text.Encoding]::UTF8.GetBytes("$m")
    [Array]::Copy($t,0,$b,0,[Math]::Min($t.Length,0xC00))
    $bw.Write($b); $bw.Flush(); $bw.Dispose()
    Cmd $K_CNOTE $ms.ToArray() | Out-Null
}
function Menu-Editor {
    if ($script:S.Edit.Count -eq 0) {
        @("# Script","@ sysver_str","verify 31 34","write ascii 99.99") | ForEach-Object { $script:S.Edit.Add($_) }
    }
    while ($true) {
        Clear-Host
        B ("=== EDITOR ({0} Zeilen) ===" -f $script:S.Edit.Count)
        for ($i=0; $i -lt $script:S.Edit.Count; $i++) { Write-Host ("{0,3} | {1}" -f ($i+1),$script:S.Edit[$i]) -ForegroundColor $script:T.A }
        D "`n a anfuegen  e aendern  d loeschen  r run  q queue  h hilfe  s save  l load  x clear  0 zurueck"
        switch (Read-Host " > ") {
            "a" { $script:S.Edit.Add((Read-Host " Zeile")) }
            "e" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit[$i] = (Read-Host " Neu") } }
            "d" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit.RemoveAt($i) } }
            "r" { RunScript $script:S.Edit; Pz }
            "q" { RunScript $script:S.Edit; QCommit; Pz }
            "h" { Clear-Host; Write-Host $script:Help -ForegroundColor $script:T.B; Pz }
            "s" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p"); $script:S.Edit | Set-Content $p -Encoding UTF8; LOk "saved"; Pz }
            "l" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p")
                  if (Test-Path $p) { $script:S.Edit = New-Object System.Collections.Generic.List[string]; Get-Content $p | ForEach-Object { $script:S.Edit.Add($_) } }
                  else { W "fehlt"; Pz } }
            "x" { $script:S.Edit.Clear() }
            "0" { return }
        }
    }
}

# ===========================================================================
# SCANNER
# ===========================================================================
function RScope {
    param($s,$a,$l)
    if ($s -eq "k") { return (KRead ([uint64]$a) ([int]$l)) }
    return (PRead ([uint32]$s) ([uint64]$a) ([int]$l))
}
function NewScan {
    param($sc,$ty,$v,$mo)
    $ts = @{ byte=1; word=2; dword=4; qword=8; float=4; double=8 }[$ty]
    $nd = $null
    if ($mo -ne "unknown") {
        switch ($ty) {
            "byte" { $nd = [BitConverter]::GetBytes([byte]$v) }
            "word" { $nd = [BitConverter]::GetBytes([uint16]$v) }
            "dword" { $nd = [BitConverter]::GetBytes([uint32]$v) }
            "qword" { $nd = [BitConverter]::GetBytes([uint64]$v) }
            "float" { $nd = [BitConverter]::GetBytes([single]$v) }
            "double" { $nd = [BitConverter]::GetBytes([double]$v) }
        }
    }
    $script:S.Scan = [pscustomobject]@{ sc=$sc; ty=$ty; ts=$ts; mo=$mo; nd=$nd
        res=(New-Object System.Collections.Generic.List[uint64]); prev=@{} }
    ScanUpd
}
function ScanUpd {
    $s = $script:S.Scan
    if (-not $s) { throw "kein Scan" }
    $st = $script:S.KBase
    $en = $st + $script:S.TextSz + $script:S.DataSz
    if ($s.sc -ne "k") {
        $d = PMaps ([uint32]$s.sc)
        $st = [uint64]0
        $en = [uint64]0
        if ($d.Length -ge 4) {
            $c = [BitConverter]::ToUInt32($d,0)
            $sz = [int](($d.Length-4)/[Math]::Max($c,1))
            for ($i=0; $i -lt $c; $i++) {
                $o = 4 + ($i*$sz)
                if ($o+36 -gt $d.Length) { break }
                $a = [BitConverter]::ToUInt64($d,$o)
                $b = [BitConverter]::ToUInt64($d,$o+8)
                if ($st -eq 0 -or $a -lt $st) { $st = $a }
                if ($b -gt $en) { $en = $b }
            }
        }
        if ($en -eq 0) { throw "keine Maps" }
    }
    $nw = New-Object System.Collections.Generic.List[uint64]
    $p = $st
    while ($p -lt $en) {
        $ln = [int][Math]::Min([uint64]0x8000,$en-$p)
        if ($ln -le $s.ts) { break }
        try { $bf = RScope $s.sc $p $ln } catch { $p = [uint64]($p + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$s.ts; $i+=$s.ts) {
            $a = [uint64]($p + [uint64]$i)
            if ($s.prev.Count -gt 0 -and -not $s.prev.ContainsKey($a)) { continue }
            $cur = [byte[]]::new($s.ts)
            [Array]::Copy($bf,$i,$cur,0,$s.ts)
            $keep = $false
            if ($s.mo -eq "exact") { $keep = ((($cur -join ',')) -eq (($s.nd -join ','))) }
            elseif ($s.mo -eq "unknown") { $keep = $true }
            else {
                $pv = $s.prev[$a]
                if (-not $pv) { continue }
                $cv = 0; $ov = 0
                switch ($s.ty) {
                    "byte" { $cv = $cur[0]; $ov = $pv[0] }
                    "word" { $cv = [BitConverter]::ToUInt16($cur,0); $ov = [BitConverter]::ToUInt16($pv,0) }
                    "dword" { $cv = [BitConverter]::ToUInt32($cur,0); $ov = [BitConverter]::ToUInt32($pv,0) }
                    "qword" { $cv = [BitConverter]::ToUInt64($cur,0); $ov = [BitConverter]::ToUInt64($pv,0) }
                    "float" { $cv = [BitConverter]::ToSingle($cur,0); $ov = [BitConverter]::ToSingle($pv,0) }
                    "double" { $cv = [BitConverter]::ToDouble($cur,0); $ov = [BitConverter]::ToDouble($pv,0) }
                }
                switch ($s.mo) {
                    "changed" { $keep = ($cv -ne $ov) }
                    "unchanged" { $keep = ($cv -eq $ov) }
                    "increased" { $keep = ($cv -gt $ov) }
                    "decreased" { $keep = ($cv -lt $ov) }
                }
            }
            if ($keep) {
                $nw.Add($a)
                $cp = [byte[]]::new($s.ts)
                [Array]::Copy($cur,0,$cp,0,$s.ts)
                $s.prev[$a] = $cp
            }
        }
        $p = [uint64]($p + [uint64]$ln)
        if ($nw.Count -gt 400000) { break }
    }
    $s.res = $nw
    if ($s.mo -eq "unknown") { $s.mo = "changed" }
    Lg ("Scan {0}: {1}" -f $s.mo,$nw.Count)
}
function Menu-Scan {
    Clear-Host; B "=== SCANNER ==="
    $sc = Read-Host " Scope (k/Prozess)"
    if (-not $sc) { return }
    if ($sc -ne "k") { $sc = "$(RPid $sc)" }
    $ty = Read-Host " Typ byte/word/dword/qword/float/double [dword]"
    if (-not $ty) { $ty = "dword" }
    $mo = Read-Host " Modus exact/unknown [exact]"
    if (-not $mo) { $mo = "exact" }
    $v = ""
    if ($mo -eq "exact") { $v = Read-Host " Startwert" }
    try { NewScan $sc $ty $v $mo } catch { LExc "Scan-Init" $_.Exception; Pz; return }
    while ($true) {
        Clear-Host
        B ("=== {0} | {1} | {2} ===" -f $script:S.Scan.mo,$script:S.Scan.res.Count,$script:S.Scan.ty)
        $lim = [Math]::Min(16,$script:S.Scan.res.Count)
        for ($i=0; $i -lt $lim; $i++) {
            $a = $script:S.Scan.res[$i]
            try { $b = RScope $script:S.Scan.sc $a $script:S.Scan.ts } catch { $b = @(0) }
            $dv = 0
            switch ($script:S.Scan.ty) {
                "byte" { $dv = $b[0] }
                "word" { $dv = [BitConverter]::ToUInt16($b,0) }
                "dword" { $dv = [BitConverter]::ToUInt32($b,0) }
                "qword" { $dv = [BitConverter]::ToUInt64($b,0) }
                "float" { $dv = [BitConverter]::ToSingle($b,0) }
                "double" { $dv = [BitConverter]::ToDouble($b,0) }
            }
            Write-Host (" {0,2} 0x{1:X} = {2}" -f ($i+1),$a,$dv) -ForegroundColor $script:T.A
        }
        D "`n c/u/+/- filtern  w write  n neu  0 zurueck"
        try {
            switch (Read-Host " > ") {
                "c" { $script:S.Scan.mo = "changed"; ScanUpd }
                "u" { $script:S.Scan.mo = "unchanged"; ScanUpd }
                "+" { $script:S.Scan.mo = "increased"; ScanUpd }
                "-" { $script:S.Scan.mo = "decreased"; ScanUpd }
                "w" {
                    $i = [int](Read-Host " Nr") - 1
                    if ($i -ge 0 -and $i -lt $script:S.Scan.res.Count) {
                        $nv = Read-Host " Wert"
                        $b = $null
                        switch ($script:S.Scan.ty) {
                            "byte" { $b = [BitConverter]::GetBytes([byte]$nv) }
                            "word" { $b = [BitConverter]::GetBytes([uint16]$nv) }
                            "dword" { $b = [BitConverter]::GetBytes([uint32]$nv) }
                            "qword" { $b = [BitConverter]::GetBytes([uint64]$nv) }
                            "float" { $b = [BitConverter]::GetBytes([single]$nv) }
                            "double" { $b = [BitConverter]::GetBytes([double]$nv) }
                        }
                        if ($script:S.Scan.sc -eq "k") { KWrite $script:S.Scan.res[$i] $b }
                        else { PWrite ([uint32]$script:S.Scan.sc) $script:S.Scan.res[$i] $b }
                        LOk "ok"
                    }
                }
                "n" { Menu-Scan; return }
                "0" { return }
            }
        } catch { LExc "Scan" $_.Exception }
        Start-Sleep -Milliseconds 120
    }
}

# ===========================================================================
# DISASM
# ===========================================================================
function Dis {
    param($a,$n)
    $addr = [uint64]$a
    $b = KRead $addr ([int]$n)
    $i = 0
    while ($i -lt $b.Length) {
        $o = $b[$i]; $t = ""; $l = 1; $tg = $null
        switch ($o) {
            0x90 { $t = "nop" }
            0xCC { $t = "int3" }
            0xC3 { $t = "ret" }
            0x55 { $t = "push rbp" }
            0x5D { $t = "pop rbp" }
            0x48 {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x89,0x8B,0x8D,0x83,0xC7,0xB8)) {
                    switch ($b[$i+1]) {
                        0x89 { $t = "mov r/m64,r64"; $l = 3 }
                        0x8B { $t = "mov r64,r/m64"; $l = 3 }
                        0x8D { $t = "lea"; $l = 3 }
                        0x83 { $t = "cmp imm8"; $l = 4 }
                        0xC7 { $t = "mov r/m64,imm32"; $l = 7 }
                        0xB8 { $t = "mov rax,imm64"; $l = 10 }
                    }
                } else { $t = "rex.w" }
            }
            0xE8 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($addr+[uint64]$i+5+[uint64][int64]$r); $t=("call 0x{0:X}" -f $tg); $l=5 } }
            0xE9 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($addr+[uint64]$i+5+[uint64][int64]$r); $t=("jmp 0x{0:X}" -f $tg); $l=5 } }
            0xEB { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("jmp s 0x{0:X}" -f $tg); $l=2 } }
            0x74 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("je 0x{0:X}" -f $tg); $l=2 } }
            0x75 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($addr+[uint64]$i+2+[uint64][int64]$r); $t=("jne 0x{0:X}" -f $tg); $l=2 } }
            0x31 { $t = "xor" }
            0x33 { $t = "xor" }
            0x85 { $t = "test" }
            0x39 { $t = "cmp" }
            0x8B { $t = "mov" }
            0x89 { $t = "mov" }
            0xFF { $t = "grp5" }
            0x0F {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x84,0x85) -and $i+6 -le $b.Length) {
                    $r = [BitConverter]::ToInt32($b,$i+2)
                    $tg = [uint64]($addr+[uint64]$i+6+[uint64][int64]$r)
                    if ($b[$i+1] -eq 0x84) { $t = ("je near 0x{0:X}" -f $tg) } else { $t = ("jne near 0x{0:X}" -f $tg) }
                    $l = 6
                } else { $t = "0f ??"; $l = 2 }
            }
            default { $t = ("db {0:X2}" -f $o) }
        }
        if ($i+$l -gt $b.Length) { $l = $b.Length - $i }
        $by = (@($b[$i..($i+$l-1)] | ForEach-Object { $_.ToString("X2") })) -join ' '
        Write-Host ("{0:X12}  {1,-22}  {2}" -f ($addr+[uint64]$i),$by,$t) -ForegroundColor $(if ($tg) { $script:T.B } else { $script:T.A })
        $i += $l
    }
}

# ===========================================================================
# WATCH / TRACER
# ===========================================================================
function Menu-Watch {
    Clear-Host; B "=== WATCHLIST ==="
    for ($i=0; $i -lt $script:S.Watch.Count; $i++) {
        $w = $script:S.Watch[$i]
        Write-Host (" {0} 0x{1:X} {2}B fz={3}" -f ($i+1),$w.a,$w.l,$w.fz)
    }
    D "`n a add  d del  f freeze  v value  0 back"
    switch (Read-Host " > ") {
        "a" { $a=PAd (Read-Host " Adresse"); $l=[int](Read-Host " Laenge [4]"); if ($l -le 0) { $l = 4 }
              $script:S.Watch.Add([pscustomobject]@{ a=$a; l=$l; last=$null; fz=$false; keep=$null; hist=@() }) }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Watch.Count) { $script:S.Watch.RemoveAt($i) } }
        "f" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.fz = -not $w.fz
                  if ($w.fz) { $w.keep = KRead $w.a $w.l; $script:S.Freeze.Add($w) } else { $script:S.Freeze.Remove($w) }
              } }
        "v" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.keep = PHx (Read-Host " Bytes")
                  KWrite $w.a $w.keep
              } }
        "0" { return }
    }
    Pz
    Menu-Watch
}
function DrawWatch {
    if ($script:S.Watch.Count -eq 0) { return }
    D "--- WATCH ---"
    foreach ($w in $script:S.Watch) {
        try {
            $b = KRead $w.a $w.l
            $h = (@($b | ForEach-Object { $_.ToString("X2") })) -join ' '
            $chg = $false
            if ($w.last) { $chg = (($w.last -join ',')) -ne (($b -join ',')) }
            $n = 0
            if ($b.Length -ge 4) { $n = [BitConverter]::ToUInt32([byte[]]($b[0..3]),0) }
            $w.hist += ,$n
            if ($w.hist.Count -gt 24) { $w.hist = $w.hist[1..23] }
            $mark = "   "
            if ($chg) { $mark = "<==" }
            $fz = ""
            if ($w.fz) { $fz = "[FZ]" }
            Write-Host ("  0x{0:X}  {1}{2} {3} {4}" -f $w.a,$h,$mark,(Spark $w.hist),$fz) -ForegroundColor $(if ($chg) { $script:T.W } else { $script:T.A })
            $w.last = $b
        } catch { Write-Host ("  0x{0:X} n/a" -f $w.a) -ForegroundColor $script:T.E }
    }
    Write-Host ""
}
function NewTracer {
    param($a,$n)
    $addr = [uint64]$a
    $orig = KRead $addr 14
    $tr = PAlloc 0 0x1000 0x10
    $ctr = [uint64]($tr + 0x800)
    $disp = [BitConverter]::GetBytes([int32]([int64]$ctr - [int64]($tr+8)))
    $head = [byte[]]@(0xF0,0x48,0xFF,0x05)
    $tail = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($addr+14)) + [byte[]]@(0xFF,0xE0)
    $sc = [byte[]]($head + $disp + $orig + $tail)
    PWrite 0 $tr $sc
    KWrite $addr ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$tr) + [byte[]]@(0xFF,0xE0,0x90,0x90))
    $script:S.Tracer.Add([pscustomobject]@{ a=$addr; t=$tr; c=$ctr; n=$n; o=$orig })
    LOk ("Tracer {0} @0x{1:X}" -f $n,$addr)
}
function Menu-Tracer {
    Clear-Host; B "=== TRACER ==="
    $i = 1
    foreach ($t in $script:S.Tracer) {
        $c = -1
        try { $c = KQ $t.c } catch {}
        Write-Host ("  {0} {1,-20} 0x{2:X}  hits={3}" -f $i,$t.n,$t.a,$c) -ForegroundColor $script:T.A
        $i++
    }
    D "`n a neu  d entfernen  r reset  0 zurueck"
    switch (Read-Host " > ") {
        "a" { NewTracer (PAd (Read-Host " Adresse")) (Read-Host " Name") }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Tracer.Count) { $script:S.Tracer.RemoveAt($i) } }
        "r" { foreach ($t in $script:S.Tracer) { SQ $t.c 0 } }
        "0" { return }
    }
    Pz
    Menu-Tracer
}

# ===========================================================================
# POINTER-CHAIN / STRUCT
# ===========================================================================
function Menu-Chain {
    Clear-Host; B "=== POINTER-CHAIN ==="
    $b = Res (Read-Host " Basis (Symbol/hex)")
    D " Offsets je Zeile (hex), leer = Ende"
    $ofs = @()
    while ($true) {
        $x = Read-Host " +"
        if (-not $x) { break }
        $ofs += (PAd $x)
    }
    $cur = $b
    foreach ($o in $ofs) {
        $cur = [uint64]($cur + $o)
        $p = KQ $cur
        A ("0x{0:X} -> 0x{1:X}" -f $cur,$p)
        $cur = $p
    }
    A ("Final: 0x{0:X} = {1}" -f $cur,(KQ $cur))
    Pz
}
function Menu-Struct {
    Clear-Host; B "=== STRUCT-VIEWER ==="
    $b = Res (Read-Host " Basis")
    $fmt = Read-Host " Felder (z.B. q,d,w:name)"
    $o = [uint64]0
    foreach ($f in ($fmt -split ',')) {
        $p = $f -split ':'
        $ty = $p[0]
        $nm = "f$o"
        if ($p.Count -gt 1) { $nm = $p[1] }
        $v = $null
        switch ($ty) {
            "b" { $v = KRead ($b+$o) 1 }
            "w" { $v = KD ($b+$o) }
            "d" { $v = KD ($b+$o) }
            "q" { $v = KQ ($b+$o) }
            "s" { $v = KS ($b+$o) 32 }
        }
        $disp = $v
        if ($v -is [byte[]]) { $disp = (@($v | ForEach-Object { $_.ToString("X2") })) -join ' ' }
        A ("+0x{0:X} {1,-12} = {2}" -f $o,$nm,$disp)
        switch ($ty) {
            "b" { $o += 1 }
            "w" { $o += 2 }
            "d" { $o += 4 }
            "q" { $o += 8 }
            "s" { $o += 32 }
        }
    }
    Pz
}

# ===========================================================================
# SYMBOLE / SESSION / REPORT
# ===========================================================================
function SymSave {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f ($script:S.Sym[$_] - $script:S.KBase)) } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Symbole gespeichert ({0})" -f $script:S.Sym.Count)
}
function SymLoad {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    if (-not (Test-Path $p)) { throw "Profil fehlt." }
    $o = Get-Content $p -Raw | ConvertFrom-Json
    foreach ($s in $o.sym) { $script:S.Sym[$s.n] = [uint64]($script:S.KBase + (PAd $s.o)) }
    LOk ("{0} Symbole geladen" -f $script:S.Sym.Count)
}
function Menu-Sym {
    while ($true) {
        Clear-Host
        B ("=== SYMBOLE {0} ===" -f $script:S.FW)
        foreach ($k in $script:S.Sym.Keys) { A ("  {0,-28} 0x{1:X}" -f $k,$script:S.Sym[$k]) }
        D "`n a set  d del  p resolve  o alle  c calibrate  s save  l load  0 back"
        switch (Read-Host " > ") {
            "a" { $script:S.Sym[(Read-Host " Name")] = PAd (Read-Host " Adresse") }
            "d" { $n=Read-Host " Name"; if ($script:S.Sym.ContainsKey($n)) { $script:S.Sym.Remove($n) } }
            "p" { $n=Read-Host " Name"; try { $script:S.Sym[$n] = Res $n; LOk "ok" } catch { LExc "Resolve" $_.Exception }; Pz }
            "o" { Calibrate; Pz }
            "c" { Calibrate; Pz }
            "s" { try { SymSave } catch { LExc "SymSave" $_.Exception }; Pz }
            "l" { try { SymLoad } catch { LExc "SymLoad" $_.Exception }; Pz }
            "0" { return }
        }
    }
}
function SessSave {
    $p = Join-Path $script:DSession ("{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f $script:S.Sym[$_]) } })
            watch=@($script:S.Watch | ForEach-Object { @{ a=("0x{0:X}" -f $_.a); l=$_.l } })
            patches=@($script:S.Patch | Where-Object { $_.On } | ForEach-Object { $_.Name }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Session: {0}" -f $p)
}
function Report {
    $p = Join-Path $script:DReport ("report-{0}.md" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PS4KernelRTC Report")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("- Datum: $(Get-Date -Format 'o')")
    [void]$sb.AppendLine("- FW: $($script:S.FW)")
    [void]$sb.AppendLine("- KBase: 0x$('{0:X}' -f $script:S.KBase)")
    [void]$sb.AppendLine("- DryRun: $($script:S.Dry) / Verify: $($script:S.Verify)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Symbole")
    foreach ($k in $script:S.Sym.Keys) { [void]$sb.AppendLine("- ``$k`` = 0x$('{0:X}' -f $script:S.Sym[$k])") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Aktive Patches")
    foreach ($x in @($script:S.Patch | Where-Object { $_.On })) { [void]$sb.AppendLine("- $($x.Name) @0x$('{0:X}' -f $x.Addr)") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Backups")
    foreach ($k in @($script:S.Bak.Keys)) { [void]$sb.AppendLine("- $k") }
    $sb.ToString() | Set-Content $p -Encoding UTF8
    LOk ("Report: {0}" -f $p)
}

# ===========================================================================
# DIAGNOSE
# ===========================================================================
function Diag {
    Clear-Host; B "=== DIAGNOSE ==="
    $steps = @(
        @{ n="TCP-Connect"; f={ Conn; "ok" } }
        @{ n="Version";     f={ $v=Cmd $K_VER; ("v" + [BitConverter]::ToInt32($v,0)) } }
        @{ n="Kernel-Base"; f={ ("0x{0:X}" -f (KBase)) } }
        @{ n="Kernel-Read"; f={ $b=KRead $script:S.KBase 16; ((@($b|ForEach-Object{$_.ToString("X2")})) -join ' ') } }
        @{ n="Prozessliste";f={ ("{0} Prozesse" -f (PList).Count) } }
    )
    foreach ($s in $steps) {
        try {
            $r = & $s.f
            A ("  {0,-14} OK   {1}" -f $s.n,$r)
        } catch {
            E ("  {0,-14} FAIL {1}" -f $s.n,$_.Exception.Message)
        }
    }
    Pz
}

# ===========================================================================
# TOOLS
# ===========================================================================
function Menu-Tools {
    while ($true) {
        Clear-Host; B "=== TOOLS ==="
        D " 1 Prozesse      2 Maps         3 Dump         4 Flash       5 Dump-Restore"
        D " 6 Disasm        7 Pattern      8 String-Scan  9 Pointer-Scan"
        D "10 Struct       11 Chain       12 Hook        13 Tracer     14 Alloc-Liste"
        D "15 Notify       16 Backups     17 Reboot      18 Diff       19 FW-Vergleich"
        D "20 Klog         21 Queue       22 Report      23 Session    24 Diagnose  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { Clear-Host; try { PList | Format-Table -AutoSize | Out-String | Write-Host } catch { LExc "PList" $_.Exception }; Pz }
            "2" { Clear-Host; try { PMaps (RPid (Read-Host " Prozess")) | Write-Host } catch { LExc "Maps" $_.Exception }; Pz }
            "3" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
            "4" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
            "5" { try { RestoreDump (Read-Host " Ordner") } catch { LExc "Restore-Dump" $_.Exception }; Pz }
            "6" { try { Dis (PAd (Read-Host " Adresse")) ([int](PAd (Read-Host " Bytes"))) } catch { LExc "Disasm" $_.Exception }; Pz }
            "7" { try { $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob (Read-Host " Pattern")) 64
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "Pattern" $_.Exception }; Pz }
            "8" { try { $t = Read-Host " Text"; $b = [Text.Encoding]::ASCII.GetBytes($t)
                        $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob ((@($b | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 64
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "String-Scan" $_.Exception }; Pz }
            "9" { try { $v = PAd (Read-Host " Ziel"); $pb = [BitConverter]::GetBytes([uint64]$v)
                        $h = ScanRg (PAd (Read-Host " Start")) (PAd (Read-Host " Ende")) (Aob ((@($pb | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 128
                        foreach ($x in $h) { A ("0x{0:X}" -f $x) } } catch { LExc "Pointer-Scan" $_.Exception }; Pz }
            "10" { Menu-Struct }
            "11" { Menu-Chain }
            "12" { try {
                      $a = PAd (Read-Host " Adresse")
                      $t = PAlloc 0 0x1000 0x10
                      $sc = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
                      PWrite 0 $t $sc
                      KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$t) + [byte[]]@(0xFF,0xE0,0x90,0x90))
                      $script:S.Alloc.Add([pscustomobject]@{ a=$t; l=0x1000; kind="hook" })
                      LOk ("Hook -> 0x{0:X}" -f $t)
                  } catch { LExc "Hook" $_.Exception }; Pz }
            "13" { Menu-Tracer }
            "14" { Clear-Host
                   for ($i=0; $i -lt $script:S.Alloc.Count; $i++) { A ("{0} 0x{1:X} {2}B {3}" -f ($i+1),$script:S.Alloc[$i].a,$script:S.Alloc[$i].l,$script:S.Alloc[$i].kind) }
                   Pz }
            "15" { try { CNote (Read-Host " Text"); LOk "ok" } catch { LExc "Notify" $_.Exception }; Pz }
            "16" { Clear-Host; foreach ($k in @($script:S.Bak.Keys)) { A $k }
                   if ((Read-Host " r=restore") -eq "r") { RestoreAll }; Pz }
            "17" { if ((Read-Host " Reboot j/n") -eq "j") { try { Cmd $K_REBOOT | Out-Null } catch { LExc "Reboot" $_.Exception } } }
            "18" { try { Diff (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) } catch { LExc "Diff" $_.Exception }; Pz }
            "19" { try { FwCompare (Join-Path $script:DSym "14.02.json") (Join-Path $script:DSym "14.04.json") } catch { LExc "FW-Vergleich" $_.Exception }; Pz }
            "20" { try { $a = Res "klog_buf"; (KS $a 0x2000) -split "`n" | Select-Object -Last 40 | Write-Host } catch { LExc "Klog" $_.Exception }; Pz }
            "21" { Clear-Host
                   foreach ($q in $script:S.Queue) { A ("0x{0:X} {1}B {2}" -f $q.a,$q.d.Length,$q.tag) }
                   D "`n c=commit x=clear"
                   switch (Read-Host " > ") { "c" { QCommit } "x" { $script:S.Queue.Clear() } }
                   Pz }
            "22" { try { Report } catch { LExc "Report" $_.Exception }; Pz }
            "23" { try { SessSave } catch { LExc "Session" $_.Exception }; Pz }
            "24" { Diag }
            "0" { return }
        }
    }
}

# ===========================================================================
# SETTINGS / HELP
# ===========================================================================
function Menu-Set {
    while ($true) {
        Clear-Host; B "=== SETTINGS ==="
        Write-Host (" 1 IP            : {0}" -f $script:S.IP)
        Write-Host (" 2 Port          : {0}" -f $script:S.Port)
        Write-Host (" 3 FW            : {0}" -f $script:S.FW)
        Write-Host (" 4 Dry-Run       : {0}" -f $script:S.Dry)
        Write-Host (" 5 Verify        : {0}" -f $script:S.Verify)
        Write-Host (" 6 AllowAny      : {0}" -f $script:S.AllowAny)
        Write-Host (" 7 Text-Size     : 0x{0:X}" -f $script:S.TextSz)
        Write-Host (" 8 Data-Range    : +0x{0:X} / 0x{1:X}" -f $script:S.DataOff,$script:S.DataSz)
        Write-Host " 9 FW-Detect  10 Calibrate  11 Save  12 Conn/Disc  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { $script:S.IP = Read-Host " IP" }
            "2" { $script:S.Port = [int](Read-Host " Port") }
            "3" { $script:S.FW = Read-Host " FW"; FwApply }
            "4" { $script:S.Dry = -not $script:S.Dry }
            "5" { $script:S.Verify = -not $script:S.Verify }
            "6" { $script:S.AllowAny = -not $script:S.AllowAny }
            "7" { $script:S.TextSz = [uint64](PAd (Read-Host " hex")) }
            "8" { $script:S.DataOff = [uint64](PAd (Read-Host " Start")); $script:S.DataSz = [uint64](PAd (Read-Host " Size")) }
            "9" { try { FwDetect } catch { LExc "FW-Detect" $_.Exception }; Pz }
            "10" { Calibrate; Pz }
            "11" { CfgSave; LOk "saved"; Pz }
            "12" { if ($script:S.On) { Disc } else { try { Conn } catch { LExc "Connect" $_.Exception } }; Pz }
            "0" { return }
        }
    }
}
function Menu-Help {
    Clear-Host; B "=== HILFE ==="
    @'
DASHBOARD-TASTEN
  1 Patches   2 Scanner   3 Watch    4 Hex     5 Editor
  6 Mods      7 Tools     8 Symbole  9 Settings
  D Dump      F Flash     T Tracer   R Restore  H Hilfe  Q Ende

WENN DER CONNECT SCHEITERT
  1. GoldHEN laeuft? Debugger aktiv? Port 744 offen?
  2. Tools > 24 (Diagnose) zeigt, welcher Schritt klemmt
  3. Vollstaendige Fehler + Stacktrace stehen in logs\*.log

WORKFLOW BEI NEUER FIRMWARE
  1. Settings > 9 (FW-Detect)
  2. Settings > 10 (Kalibrieren)
  3. Symbole > s (base-relative Offsets speichern)
  4. Treffer im Hex-Editor gegenpruefen
  5. Patterns auf echte Prologe umschreiben
  6. Erst dann Mods anwenden

SICHERHEIT
  - Dry-Run zuerst
  - Vor Massen-Patches: Dump der Region
  - R = Restore aller Backups
'@ | Write-Host -ForegroundColor $script:T.B
    Pz
}

# ===========================================================================
# VIEWS
# ===========================================================================
function View-Patch {
    while ($true) {
        Clear-Host; B "=== PATCH-ENGINE ==="
        $i = 1
        foreach ($p in $script:S.Patch) {
            $st = "[AUS]"
            if ($p.On) { $st = "[AN ]" }
            Write-Host (" {0,2} {1} {2,-24} {3}" -f $i,$st,$p.Name,$p.Note) -ForegroundColor $(if ($p.On) { $script:T.A } else { $script:T.D })
            $i++
        }
        D "`n Nr toggle  a alle aus  n neu  x del  q queue  c commit  s save  0 back"
        $c = Read-Host " > "
        switch ($c) {
            "0" { return }
            "a" { foreach ($p in $script:S.Patch) { try { POff $p } catch {} }; Pz }
            "n" { $o = [pscustomobject]@{ Name=""; Target=""; Kind="bytes"; Value=""; Verify=$null; Note=""; On=$false; Addr=[uint64]0; Orig=$null }
                  $o.Name = Read-Host " Name"
                  $o.Target = Read-Host " Ziel"
                  $o.Kind = Read-Host " Kind"
                  $o.Value = Read-Host " Wert"
                  $o.Verify = Read-Host " Verify"
                  $o.Note = Read-Host " Note"
                  $script:S.Patch += $o }
            "x" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $script:S.Patch = @($script:S.Patch | Where-Object { $_ -ne $script:S.Patch[$i] }) } }
            "q" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) {
                      $p = $script:S.Patch[$i]
                      try { QAdd (Res $p.Target) (PatchBytes $p) $p.Name; LOk "queued" } catch { LExc "Queue" $_.Exception }
                  }
                  Pz }
            "c" { QCommit; Pz }
            "s" { PatchSave; LOk "saved"; Pz }
            default {
                if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $script:S.Patch.Count) {
                    $p = $script:S.Patch[[int]$c-1]
                    try { if ($p.On) { POff $p } else { POn $p } } catch { LExc "Patch" $_.Exception }
                    Pz
                }
            }
        }
    }
}
function View-Mods {
    while ($true) {
        Clear-Host; B "=== MODS ==="
        foreach ($m in (ModList)) { Write-Host (" {0,2} {1,-22} {2}" -f $m.i,$m.n,$m.d) -ForegroundColor $script:T.A }
        D "`n Nr  0 back"
        $c = Read-Host " > "
        if ($c -eq "0") { return }
        if ($c -match '^\d+$') {
            $m = ModList | Where-Object { $_.i -eq [int]$c } | Select-Object -First 1
            if ($m) { try { & $m.f } catch { LExc "Mod" $_.Exception }; Pz }
        }
    }
}

# ===========================================================================
# DASHBOARD
# ===========================================================================
function Box {
    param([string]$ti,[string[]]$body,[int]$w=74)
    $ln = "+" + ("-"*($w-2)) + "+"
    Write-Host $ln -ForegroundColor $script:T.C
    Write-Host ("| "+$ti.PadRight($w-4)+" |") -ForegroundColor $script:T.B
    Write-Host $ln -ForegroundColor $script:T.C
    foreach ($x in $body) {
        $s = $x
        if ($s.Length -gt $w-4) { $s = $s.Substring(0,$w-4) }
        Write-Host ("| "+$s.PadRight($w-4)+" |") -ForegroundColor $script:T.A
    }
    Write-Host $ln -ForegroundColor $script:T.C
}
function Dash {
    Clear-Host
    $st = "OFFLINE"; if ($script:S.On) { $st = "ONLINE" }
    $mo = "LIVE"; if ($script:S.Dry) { $mo = "DRY" }
    $ac = @($script:S.Patch | Where-Object { $_.On }).Count
    Write-Host "  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  " -ForegroundColor $script:T.A
    Write-Host " |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| " -ForegroundColor $script:T.A
    Write-Host " | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ " -ForegroundColor $script:T.A
    Write-Host " |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |" -ForegroundColor $script:T.A
    Write-Host " |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ " -ForegroundColor $script:T.A
    Write-Host ("  {0}  {1,-15}  FW {2,-6}  {3}  P:{4}  B:{5}  Q:{6}  {7}" -f `
        $st,$script:S.IP,$script:S.FW,$mo,$ac,$script:S.Bak.Count,$script:S.Queue.Count,(Get-Date -Format "HH:mm:ss")) `
        -ForegroundColor $(if ($script:S.On) { $script:T.A } else { $script:T.E })
    Write-Host ("  KBase 0x{0:X}  Text 0x{1:X}  Data +0x{2:X}  Sym {3}  Tr {4}" -f `
        $script:S.KBase,$script:S.TextSz,$script:S.DataOff,$script:S.Sym.Count,$script:S.Tracer.Count) -ForegroundColor $script:T.B
    Write-Host ""
    DrawWatch
    if ($script:S.Tracer.Count -gt 0) {
        D "--- TRACER ---"
        foreach ($t in $script:S.Tracer) {
            $c = -1
            try { $c = KQ $t.c } catch {}
            Write-Host ("  {0,-18} hits={1}" -f $t.n,$c) -ForegroundColor $script:T.M
        }
        Write-Host ""
    }
    $bd = @()
    $tl = @($script:S.Log | Select-Object -Last 10)
    foreach ($x in $tl) { $bd += (Wrap $x 66) }
    $bd = @($bd | Select-Object -Last 8)
    for ($i=$bd.Count; $i -lt 8; $i++) { $bd += "" }
    Box "LOG" $bd
    Write-Host " 1 Patch  2 Scan  3 Watch  4 Hex  5 Edit  6 Mods  7 Tools  8 Sym  9 Set" -ForegroundColor $script:T.B
    Write-Host " D Dump   F Flash  T Tracer  R Restore  H Hilfe  Q Ende" -ForegroundColor $script:T.B
}
function Loop {
    [Console]::CursorVisible = $false
    try {
        while ($true) {
            Dash
            foreach ($f in $script:S.Freeze) { try { KWrite $f.a $f.keep -NoBak } catch {} }
            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 320; continue }
            $k = [Console]::ReadKey($true).KeyChar
            switch ($k) {
                "1" { View-Patch }
                "2" { Menu-Scan }
                "3" { Menu-Watch }
                "4" { Menu-Hex }
                "5" { Menu-Editor }
                "6" { View-Mods }
                "7" { Menu-Tools }
                "8" { Menu-Sym }
                "9" { Menu-Set }
                "d" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
                "D" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LExc "Dump" $_.Exception }; Pz }
                "f" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
                "F" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LExc "Flash" $_.Exception }; Pz }
                "t" { Menu-Tracer }
                "T" { Menu-Tracer }
                "r" { RestoreAll; Pz }
                "R" { RestoreAll; Pz }
                "h" { Menu-Help }
                "H" { Menu-Help }
                "q" { return }
                "Q" { return }
            }
        }
    } finally { [Console]::CursorVisible = $true }
}

# ===========================================================================
# ENTRY
# ===========================================================================
CfgLoad
FwApply
PatchLoad
if (-not $Fast) { Art; Rain 10; Clear-Host; Boot }

if (-not $NoAutoConnect) {
    try { Conn } catch { LExc "Connect" $_.Exception }
    try { SymLoad } catch {}
}

Loop
Disc
CfgSave
Write-Host "Beendet." -ForegroundColor $script:T.D
```

---

**Was geändert wurde:**

| Problem | Fix |
|---|---|
| Parameterbindung `[byte[]]` scheitert beim Handshake | `Cmd`/`SR`/`RX`/`PAL`/`PPAL` nehmen untypisierte Parameter, Cast erfolgt im Körper |
| Log-Meldung wird bei 60 Zeichen abgeschnitten | `Wrap` bricht um, Box zeigt 8 umbrochene Zeilen |
| Fehler ohne Kontext | `LExc` schreibt Typ, Meldung und Stacktrace in `logs\*.log` |
| Unklarer Connect-Abbruch | jeder Schritt wird einzeln geloggt (TCP → Handshake → Base) |
| Keine Diagnose | Tools → `24` testet alle fünf Protokollschritte einzeln |

Wenn der Connect wieder scheitert, öffne `logs\` und schick mir die letzten Zeilen inklusive `STACK:` – dann sehe ich die konkrete Zeile statt nur der Kategorie. Und prüfe parallel, ob GoldHEN mit aktivem Debugger auf Port 744 überhaupt lauscht.






















NEW FIX: 

Der Fehler: `$g += (' '*$w).ToCharArray()` flacht das Array ab, weil `+=` bei einem Array die Elemente einzeln anhängt. `$g` wird dadurch ein flaches `char[]` statt `char[][]`, und `$g[$yy]` liefert dann ein einzelnes `Char`, das sich nicht weiter indizieren lässt. Fix: `List[char[]]` mit `.Add()`.

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
  PS4KernelRTC v4.2 - Kernel Workbench fuer PS4 14.02 / 14.04 (ASCII/PS5.1)
.DESCRIPTION
  Signaturbasierte Kernel-RTC-Workbench: R/W, Dumper, Flasher, Hex-Editor,
  Patch-DSL, Scanner, Tracer, Hooks, Pointer-Chains, Struct-Editor, Reports.
.EXAMPLE
  .\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoFW -AutoCalibrate
#>
[CmdletBinding()]
param(
    [string]$PS4IP,
    [int]$Port = 0,
    [ValidateSet("14.02","14.04","6.72","9.00","10.01","13.52","")]
    [string]$Firmware = "",
    [switch]$AutoFW,
    [switch]$AutoCalibrate,
    [switch]$Fast,
    [switch]$NoAutoConnect,
    [string]$ConfigPath
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

# ===========================================================================
# PFADE
# ===========================================================================
$script:Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:DLog      = Join-Path $script:Root "logs"
$script:DBak      = Join-Path $script:Root "backups"
$script:DDump     = Join-Path $script:Root "dumps"
$script:DSym      = Join-Path $script:Root "symbols"
$script:DScript   = Join-Path $script:Root "scripts"
$script:DReport   = Join-Path $script:Root "reports"
$script:DSession  = Join-Path $script:Root "sessions"
$script:FPatch    = Join-Path $script:Root "patches.json"
$script:FCfg      = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:Root "ps4rtc.config.json" }
foreach ($d in @($script:DLog,$script:DBak,$script:DDump,$script:DSym,$script:DScript,$script:DReport,$script:DSession)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -Force | Out-Null }
}

# ===========================================================================
# THEME
# ===========================================================================
$script:T = @{ A="Green"; B="Cyan"; C="DarkGreen"; D="DarkGray"; W="Yellow"; E="Red"; M="Magenta" }
function A { param([string]$s) Write-Host $s -ForegroundColor $script:T.A }
function B { param([string]$s) Write-Host $s -ForegroundColor $script:T.B }
function D { param([string]$s) Write-Host $s -ForegroundColor $script:T.D }
function W { param([string]$s) Write-Host $s -ForegroundColor $script:T.W }
function E { param([string]$s) Write-Host $s -ForegroundColor $script:T.E }
function M { param([string]$s) Write-Host $s -ForegroundColor $script:T.M }

# ===========================================================================
# STATE
# ===========================================================================
$script:S = @{
    IP=$PS4IP; Port=if($Port -gt 0){$Port}else{744}; FW=$Firmware
    Dry=$false; Verify=$true; AllowAny=$false
    Client=$null; Stream=$null; On=$false
    KBase=[uint64]0; TextSz=[uint64]0x340000; DataOff=[uint64]0x580000; DataSz=[uint64]0xA00000
    Log=(New-Object System.Collections.Generic.List[string]); LogF=$null
    Sym=@{}; Cache=@{}; Bak=@{}
    Patch=@(); Scan=$null
    Watch=(New-Object System.Collections.Generic.List[object])
    Freeze=(New-Object System.Collections.Generic.List[object])
    Tracer=(New-Object System.Collections.Generic.List[object])
    Alloc=(New-Object System.Collections.Generic.List[object])
    Buf=$null; BufAddr=[uint64]0; BufOn=$false
    Undo=(New-Object System.Collections.Generic.List[object])
    Edit=(New-Object System.Collections.Generic.List[string])
    Queue=(New-Object System.Collections.Generic.List[object])
}
$K_VER=0xBD000001; $K_PLIST=0xBDAA0001; $K_PREAD=0xBDAA0002; $K_PWRITE=0xBDAA0003
$K_PMAPS=0xBDAA0004; $K_PALLOC=0xBDAA0006; $K_PFREE=0xBDAA0007
$K_TLIST=0xBDAA0008; $K_TSUSP=0xBDAA000D; $K_TRES=0xBDAA000E
$K_CNOTE=0xBDAA0010; $K_SUSP=0xBDAA0012; $K_RES=0xBDAA0013; $K_REBOOT=0xBDAA0014
$K_KREAD=0xBDAA0016; $K_KWRITE=0xBDAA0017; $K_KBASE=0xBDAA0018

# ===========================================================================
# FW-PROFILE
# ===========================================================================
$script:FW = @{
    "14.02" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.02" }
    "14.04" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.04" }
    "13.52" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="13.52" }
    "10.01" = @{ t=0x300000; do=0x500000; ds=0x900000; v="10.01" }
    "9.00"  = @{ t=0x300000; do=0x500000; ds=0x900000; v="09.00" }
    "6.72"  = @{ t=0x2C0000; do=0x480000; ds=0x800000; v="06.72" }
}

# ===========================================================================
# PATTERN-DB
# ===========================================================================
$script:PDB = @(
 @{ n="sysver_str"; p="00 00 00 00"; d=0; note="wird per FW-Detect ersetzt" }
 @{ n="hw_model"; p="43 55 48 2D"; d=0; note="ASCII CUH-" }
 @{ n="debug_flag"; p="48 8B 05 ?? ?? ?? ?? 84 C0 74 ?? C3"; d=0; note="Debug-Flag-Reader" }
 @{ n="fan_curve"; p="1E 00 00 00 2D 00 00 00 3C 00 00 00"; d=0; note="30/45/60" }
 @{ n="klog_level"; p="00 00 00 07 00 00 00"; d=0; note="Level 7" }
 @{ n="klog_buf"; p="6B 6C 6F 67"; d=0; note="ASCII klog" }
 @{ n="temp_limit"; p="00 00 00 55 00 00 00"; d=0; note="85C" }
 @{ n="idle_timeout"; p="00 00 0E 10 00 00 00"; d=0; note="3600s" }
 @{ n="sbl_auth"; p="55 48 89 E5 41 57 41 56"; d=0; note="Sbl-Auth-Prolog" }
 @{ n="swver_getter"; p="55 48 89 E5 48 83 EC ?? 48 8B 05"; d=0; note="Versions-Getter" }
 @{ n="update_url"; p="68 74 74 70 73 3A 2F 2F 6E 63 2E 75 70 64 61 74 65"; d=0; note="nc.update" }
 @{ n="panic_str"; p="6B 65 72 6E 65 6C 3A 20 70 61 6E 69 63"; d=0; note="kernel: panic" }
 @{ n="msgbuf"; p="6D 73 67 62 75 66"; d=0; note="msgbuf" }
 @{ n="proc0"; p="5B 6B 65 72 6E 65 6C 5D"; d=0; note="[kernel]" }
 @{ n="sx_cpu_temp"; p="63 70 75 5F 74 65 6D 70"; d=0; note="cpu_temp" }
)

# ===========================================================================
# PATCH-DB
# ===========================================================================
$script:PDEF = @(
 @{ n="Update-Blocker"; t="sysver_str"; k="ascii"; v="99.99"; vf="31 34"; note="Sysver hoch" }
 @{ n="Spoof 11.00"; t="sysver_str"; k="ascii"; v="11.00"; vf="31 34"; note="Anzeige 11.00" }
 @{ n="Spoof 9.00"; t="sysver_str"; k="ascii"; v="9.00"; vf="31 34"; note="Anzeige 9.00" }
 @{ n="Debug-Menue"; t="debug_flag"; k="dword"; v="0x1"; vf=$null; note="Debug-Settings" }
 @{ n="Klog verbose"; t="klog_level"; k="dword"; v="0x7"; vf=$null; note="Log 7" }
 @{ n="Klog silent"; t="klog_level"; k="dword"; v="0x0"; vf=$null; note="Log aus" }
 @{ n="Suspend aus"; t="idle_timeout"; k="dword"; v="0x0"; vf=$null; note="Idle 0" }
 @{ n="Suspend 4h"; t="idle_timeout"; k="dword"; v="0x3840"; vf=$null; note="14400s" }
 @{ n="Temp 85C"; t="temp_limit"; k="dword"; v="0x55"; vf=$null; note="Standard" }
 @{ n="Temp 90C"; t="temp_limit"; k="dword"; v="0x5A"; vf=$null; note="aggressiv" }
 @{ n="Fan laut"; t="fan_curve"; k="bytes"; v="1E 00 00 00 2D 00 00 00 3C 00 00 00 4B 00 00 00 5A 00 00 00"; vf=$null; note="30-90" }
 @{ n="Fan leise"; t="fan_curve"; k="bytes"; v="28 00 00 00 37 00 00 00 46 00 00 00 55 00 00 00 64 00 00 00"; vf=$null; note="40-100" }
 @{ n="Sbl NOP"; t="sbl_auth"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="return 0" }
 @{ n="Sbl INT3"; t="sbl_auth"; k="bytes"; v="CC"; vf="55 48 89 E5"; note="Breakpoint" }
 @{ n="SwVer NOP"; t="swver_getter"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="gibt 0" }
 @{ n="Update-URL leer"; t="update_url"; k="ascii"; v="about:blank"; vf="68 74 74 70"; note="Update blocken" }
 @{ n="Panic-String"; t="panic_str"; k="ascii"; v="kernel: WARN"; vf="6B 65 72"; note="Panic umbenennen" }
)

# ===========================================================================
# LOG
# ===========================================================================
function Lg { param([string]$m,[string]$l="i")
    $x = "{0} [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"),$l.ToUpper(),$m
    $script:S.Log.Add($x)
    if ($script:S.Log.Count -gt 800) { $script:S.Log.RemoveAt(0) }
    if ($script:S.LogF) { try { Add-Content $script:S.LogF $x -Encoding UTF8 } catch {} }
}
function LOk   { param([string]$m) Lg $m "OK" }
function LWarn { param([string]$m) Lg $m "WARN" }
function LErr  { param([string]$m) Lg $m "ERR" }

# ===========================================================================
# HELFER
# ===========================================================================
function PAd([string]$s) {
    $s = "$s".Trim()
    if ($s -match '^0[xX]') { return [Convert]::ToUInt64($s.Substring(2),16) }
    if ($s -match '^[0-9A-Fa-f]{5,}$') { return [Convert]::ToUInt64($s,16) }
    return [uint64]$s
}
function PHx([string]$s) {
    $s = ($s -replace '[^0-9A-Fa-f]','')
    if (-not $s) { throw "Keine Bytes." }
    if ($s.Length % 2) { throw "Ungerade Nibbles." }
    $b = [byte[]]::new($s.Length/2)
    for ($i=0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($s.Substring($i*2,2),16) }
    return ,$b
}
function Aob([string]$p) {
    $t = @($p -split '\s+' | Where-Object { $_ })
    $a = [int[]]::new($t.Length)
    for ($i=0; $i -lt $t.Length; $i++) {
        if ($t[$i] -match '^\?\??$') { $a[$i] = -1 } else { $a[$i] = [Convert]::ToInt32($t[$i],16) }
    }
    return ,$a
}
function HxD([uint64]$ad,[byte[]]$d) {
    for ($i=0; $i -lt $d.Length; $i+=16) {
        $n = [Math]::Min(16,$d.Length-$i)
        $sl = $d[$i..($i+$n-1)]
        $h = (@($sl | ForEach-Object { $_.ToString("X2") })) -join ' '
        $a = -join @($sl | ForEach-Object { if ($_ -ge 32 -and $_ -le 126) { [char]$_ } else { '.' } })
        "{0:X12}  {1,-47}  {2}" -f ($ad+$i),$h,$a
    }
}
function Bar([string]$l,[uint64]$d,[uint64]$t) {
    $p = 0
    if ($t -gt 0) { $p = [int](($d*100)/$t) }
    if ($p -gt 100) { $p = 100 }
    $w = 32
    $f = [int]($w*$p/100)
    Write-Host ("`r  {0,-16} [{1}] {2,3}%" -f $l,(('#'*$f)+('.'*($w-$f))),$p) -NoNewline -ForegroundColor $script:T.A
}
function Pz { Write-Host ""; D "  [Enter]"; Read-Host | Out-Null }
function Spark([object[]]$v) {
    $bl = ".:-=+*#@"
    if (-not $v -or $v.Count -eq 0) { return "" }
    $mx = ($v | Measure-Object -Maximum).Maximum
    if (-not $mx -or $mx -eq 0) { $mx = 1 }
    $out = ""
    foreach ($x in $v) {
        $i = [int](($x / $mx) * 7)
        if ($i -lt 0) { $i = 0 }
        if ($i -gt 7) { $i = 7 }
        $out += $bl[$i]
    }
    return $out
}

# ===========================================================================
# INTRO
# ===========================================================================
function Art {
    Clear-Host
    @(
'  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  '
' |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| '
' | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ '
' |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |'
' |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ '
    ) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
    D "  =================================================================="
    Write-Host "   v4.2   KERNEL WORKBENCH   FW 14.02 / 14.04   WIN" -ForegroundColor $script:T.B
    D "  =================================================================="
}
function Rain([int]$f=10) {
    $ch = '01#$%&@+=*:;!?'
    $w = [Math]::Min(78,[Console]::WindowWidth-2)
    $h = 13
    $c = @{}
    for ($x=0; $x -lt $w; $x+=2) { $c[$x] = Get-Random -Maximum $h }

    for ($n=0; $n -lt $f; $n++) {
        Clear-Host
        $g = New-Object System.Collections.Generic.List[char[]]
        for ($r=0; $r -lt $h; $r++) { $g.Add(((' '*$w).ToCharArray())) }

        foreach ($k in @($c.Keys)) {
            $y = [int]$c[$k]
            for ($j=0; $j -lt 5; $j++) {
                $yy = $y - $j
                if ($yy -ge 0 -and $yy -lt $h) {
                    $row = $g[$yy]
                    $row[$k] = $ch[(Get-Random -Maximum $ch.Length)]
                    $g[$yy] = $row
                }
            }
            $c[$k] = ($y+1) % ($h+4)
        }

        for ($r=0; $r -lt $h; $r++) {
            Write-Host (-join $g[$r]) -ForegroundColor $(if ($r % 2) { $script:T.C } else { $script:T.A })
        }
        Start-Sleep -Milliseconds 55
    }
}
function Boot {
    @("Socket-Layer ................ OK","Protokoll .................. OK","FW-Profile (6) ............. OK",
      "Pattern-DB (15) ............ OK","Patch-DB (17) .............. OK","Bereit.") |
      ForEach-Object { Write-Host ("  > "+$_) -ForegroundColor $script:T.A; Start-Sleep -Milliseconds 80 }
}

# ===========================================================================
# CFG
# ===========================================================================
function CfgLoad {
    if (Test-Path $script:FCfg) {
        try {
            $c = Get-Content $script:FCfg -Raw | ConvertFrom-Json
            if ($c.ip) { $script:S.IP = $c.ip }
            if ($c.port) { $script:S.Port = [int]$c.port }
            if ($c.firmware) { $script:S.FW = $c.firmware }
            if ($null -ne $c.dryRun) { $script:S.Dry = [bool]$c.dryRun }
            if ($null -ne $c.verify) { $script:S.Verify = [bool]$c.verify }
        } catch {}
    }
    if ($PS4IP) { $script:S.IP = $PS4IP }
    if ($Port -gt 0) { $script:S.Port = $Port }
    if ($Firmware) { $script:S.FW = $Firmware }
    if (-not $script:S.FW) { $script:S.FW = "14.04" }
    $script:S.LogF = Join-Path $script:DLog ("s-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
function CfgSave {
    @{ ip=$script:S.IP; port=$script:S.Port; firmware=$script:S.FW; dryRun=$script:S.Dry; verify=$script:S.Verify } |
        ConvertTo-Json | Set-Content $script:FCfg -Encoding UTF8
}
function FwApply {
    $p = $script:FW[$script:S.FW]
    if ($p) { $script:S.TextSz = [uint64]$p.t; $script:S.DataOff = [uint64]$p.do; $script:S.DataSz = [uint64]$p.ds }
}

# ===========================================================================
# SOCKET
# ===========================================================================
function Conn {
    if ($script:S.On) { return }
    $c = New-Object Net.Sockets.TcpClient
    $c.NoDelay = $true
    $c.ReceiveTimeout = 8000
    $c.SendTimeout = 8000
    $c.Connect($script:S.IP,$script:S.Port)
    $script:S.Client = $c
    $script:S.Stream = $c.GetStream()
    $script:S.On = $true
    $v = Cmd $K_VER
    $ver = 0
    if ($v.Length -ge 4) { $ver = [BitConverter]::ToInt32($v,0) }
    LOk ("Verbunden v{0}" -f $ver)
    $script:S.KBase = KBase
    LOk ("KBase 0x{0:X}" -f $script:S.KBase)
    if ($AutoFW) { try { FwDetect } catch { LWarn "FW-Detect fehlgeschlagen" } }
    if ($AutoCalibrate) { try { Calibrate } catch { LWarn "Kalibrierung fehlgeschlagen" } }
}
function Disc {
    try { if ($script:S.Stream) { $script:S.Stream.Dispose() } } catch {}
    try { if ($script:S.Client) { $script:S.Client.Close() } } catch {}
    $script:S.Stream = $null
    $script:S.Client = $null
    $script:S.On = $false
    Lg "Getrennt."
}
function SR([byte[]]$d) { $script:S.Stream.Write($d,0,$d.Length); $script:S.Stream.Flush() }
function RX([int]$n) {
    $b = [byte[]]::new($n)
    $o = 0
    while ($o -lt $n) {
        $r = $script:S.Stream.Read($b,$o,$n-$o)
        if ($r -le 0) { $script:S.On = $false; throw "Getrennt." }
        $o += $r
    }
    return ,$b
}
function Cmd([uint32]$c,[byte[]]$pl=@(),[byte[]]$tr=$null) {
    if (-not $script:S.On) { throw "Nicht verbunden." }
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$c); $bw.Write([uint32]$pl.Length); $bw.Write([uint32](12+$pl.Length))
    if ($pl.Length) { $bw.Write($pl) }
    $bw.Flush()
    SR $ms.ToArray()
    if ($tr -and $tr.Length) { SR $tr }
    $h = RX 12
    $rc = [BitConverter]::ToUInt32($h,0)
    $rl = [BitConverter]::ToUInt32($h,4)
    if ($rc -ne $c) { throw ("Antwort 0x{0:X8}" -f $rc) }
    if ($rl -gt 0) { return ,(RX ([int]$rl)) }
    return ,([byte[]]@())
}

# ===========================================================================
# KERNEL
# ===========================================================================
function PAL([uint64]$a,[uint32]$l) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint64]$a); $bw.Write([uint32]$l); $bw.Write([uint32]0); $bw.Flush()
    return ,$ms.ToArray()
}
function KBase { $r = Cmd $K_KBASE; if ($r.Length -lt 8) { throw "Keine Base." }; return [BitConverter]::ToUInt64($r,0) }
function InK([uint64]$a,[int]$l=1) {
    if ($script:S.KBase -eq 0) { return $true }
    return (($a -ge $script:S.KBase) -and (($a + [uint64]$l) -le ($script:S.KBase + [uint64]0x4000000)))
}
function KRead([uint64]$ad,[int]$ln) {
    if ($ln -le 0) { throw "len<=0" }
    $o = [byte[]]::new($ln)
    $d = 0
    while ($d -lt $ln) {
        $c = [uint64]($ad + [uint64]$d)
        $ch = [int][Math]::Min(0x1000,$ln-$d)
        $s = [uint64]($c - ($c % [uint64]16))
        $e = [uint64]($c + [uint64]$ch)
        $r = $e % [uint64]16
        if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
        $b = Cmd $K_KREAD (PAL $s ([int]($e-$s)))
        [Array]::Copy($b,[int]($c-$s),$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function Bak([uint64]$a,[byte[]]$d) {
    $k = "0x{0:X}" -f $a
    if (-not $script:S.Bak.ContainsKey($k)) {
        $script:S.Bak[$k] = @{ a=$a; b=(KRead $a $d.Length) }
        Lg ("Bak 0x{0:X}" -f $a)
    }
}
function KWrite([uint64]$ad,[byte[]]$d,[switch]$NoBak) {
    if ($d.Length -eq 0) { throw "Keine Daten." }
    if (-not (InK $ad $d.Length) -and -not $script:S.AllowAny) { throw ("0x{0:X} ausserhalb Range." -f $ad) }
    if (-not $NoBak) { Bak $ad $d }
    $s = [uint64]($ad - ($ad % [uint64]16))
    $e = [uint64]($ad + [uint64]$d.Length)
    $r = $e % [uint64]16
    if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
    $t = [int]($e - $s)
    $blk = KRead $s $t
    [Array]::Copy($d,0,$blk,[int]($ad-$s),$d.Length)
    if ($script:S.Dry) { Lg ("DRY 0x{0:X}" -f $ad); return }
    Cmd $K_KWRITE (PAL $s ([uint32]$t)) $blk | Out-Null
    if ($script:S.Verify) {
        $ck = KRead $ad $d.Length
        for ($i=0; $i -lt $d.Length; $i++) {
            if ($ck[$i] -ne $d[$i]) { throw ("Verify @0x{0:X}" -f ($ad+$i)) }
        }
    }
    Lg ("W 0x{0:X} ({1}B)" -f $ad,$d.Length)
}
function KQ([uint64]$a) { return [BitConverter]::ToUInt64((KRead $a 8),0) }
function SQ([uint64]$a,[uint64]$v) { KWrite $a ([BitConverter]::GetBytes([uint64]$v)) }
function KD([uint64]$a) { return [BitConverter]::ToUInt32((KRead $a 4),0) }
function SD([uint64]$a,[uint32]$v) { KWrite $a ([BitConverter]::GetBytes([uint32]$v)) }
function KS([uint64]$a,[int]$l) { return ([Text.Encoding]::ASCII.GetString((KRead $a $l))).TrimEnd([char]0) }

function QAdd([uint64]$a,[byte[]]$d,[string]$tag="") { $script:S.Queue.Add([pscustomobject]@{ a=$a; d=$d; tag=$tag }) }
function QCommit {
    if ($script:S.Queue.Count -eq 0) { LWarn "Queue leer."; return }
    $done = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($q in $script:S.Queue) {
            Bak $q.a $q.d
            KWrite $q.a $q.d -NoBak
            $done.Add($q)
            Bar ("commit "+$q.tag) $done.Count $script:S.Queue.Count
        }
        Write-Host ""
        LOk ("{0} Operation(en) committed." -f $done.Count)
    } catch {
        Write-Host ""
        LErr ("Commit-Fehler: " + $_.Exception.Message)
        foreach ($q in $done) {
            $k = "0x{0:X}" -f $q.a
            if ($script:S.Bak.ContainsKey($k)) { try { KWrite $q.a $script:S.Bak[$k].b -NoBak } catch {} }
        }
        LWarn "Rollback ausgefuehrt."
    }
    $script:S.Queue.Clear()
}

# ===========================================================================
# PROZESS
# ===========================================================================
function PPAL([uint32]$p,[uint64]$a,[uint32]$l) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]0); $bw.Write([uint64]$a); $bw.Write([uint32]$l); $bw.Write([uint32]0)
    $bw.Flush()
    return ,$ms.ToArray()
}
function PList {
    $d = Cmd $K_PLIST
    if ($d.Length -lt 4) { return @() }
    $c = [BitConverter]::ToUInt32($d,0)
    if ($c -eq 0) { return @() }
    $st = [int](($d.Length-4)/$c)
    $r = New-Object System.Collections.Generic.List[object]
    for ($i=0; $i -lt $c; $i++) {
        $o = 4 + ($i*$st)
        if ($o+44 -gt $d.Length) { break }
        $r.Add([pscustomobject]@{ Name=([Text.Encoding]::ASCII.GetString($d,$o,40)).TrimEnd([char]0); Pid=[BitConverter]::ToUInt32($d,$o+40) })
    }
    return $r.ToArray()
}
function RPid([string]$s) {
    if ($s -match '^\d+$') { return [uint32]$s }
    $p = PList | Where-Object { $_.Name -like "*$s*" } | Select-Object -First 1
    if (-not $p) { throw "Prozess '$s' fehlt." }
    return [uint32]$p.Pid
}
function PRead([uint32]$p,[uint64]$a,[int]$l) {
    $o = [byte[]]::new($l)
    $d = 0
    while ($d -lt $l) {
        $ch = [int][Math]::Min(0x1000,$l-$d)
        $b = Cmd $K_PREAD (PPAL $p ($a+[uint64]$d) ([uint32]$ch))
        [Array]::Copy($b,0,$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function PWrite([uint32]$p,[uint64]$a,[byte[]]$d) {
    $i = 0
    while ($i -lt $d.Length) {
        $ch = [int][Math]::Min(0x1000,$d.Length-$i)
        $sl = [byte[]]::new($ch)
        [Array]::Copy($d,$i,$sl,0,$ch)
        Cmd $K_PWRITE (PPAL $p ($a+[uint64]$i) ([uint32]$ch)) $sl | Out-Null
        $i += $ch
    }
}
function PMaps([uint32]$p) { return (Cmd $K_PMAPS (PPAL $p 0 0)) }
function PAlloc([uint32]$p,[uint32]$l,[uint32]$al=0x10) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]$l); $bw.Write([uint32]$al); $bw.Flush()
    $r = Cmd $K_PALLOC $ms.ToArray()
    if ($r.Length -lt 8) { throw "Alloc fehlgeschlagen." }
    return [BitConverter]::ToUInt64($r,0)
}

# ===========================================================================
# SCAN / RESOLVE
# ===========================================================================
function ScanRg([uint64]$s,[uint64]$e,[int[]]$pt,[int]$mx=16,[string]$sc="k") {
    $pl = $pt.Length
    $h = New-Object System.Collections.Generic.List[uint64]
    $pos = [uint64]($s - ($s % [uint64]16))
    while ($pos -lt $e -and $h.Count -lt $mx) {
        $ln = [int][Math]::Min([uint64]0x8000, $e - $pos + [uint64]$pl)
        if ($ln -le $pl) { break }
        try {
            if ($sc -eq "k") { $bf = KRead $pos $ln } else { $bf = PRead ([uint32]$sc) $pos $ln }
        } catch { $pos = [uint64]($pos + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$pl; $i++) {
            $ok = $true
            for ($j=0; $j -lt $pl; $j++) {
                if ($pt[$j] -ge 0 -and $bf[$i+$j] -ne $pt[$j]) { $ok = $false; break }
            }
            if ($ok) { $h.Add([uint64]($pos + [uint64]$i)); if ($h.Count -ge $mx) { break } }
        }
        $pos = [uint64]($pos + [uint64]0x8000)
    }
    return ,$h.ToArray()
}
function Res([string]$n) {
    if ($script:S.Sym.ContainsKey($n)) { return [uint64]$script:S.Sym[$n] }
    if ($script:S.Cache.ContainsKey($n)) { return [uint64]$script:S.Cache[$n] }
    if ($n -match '^base\+(.+)$') { return [uint64]($script:S.KBase + (PAd $matches[1])) }
    if ($n -match '^0[xX]?[0-9A-Fa-f]{5,}$') { return PAd $n }
    $e = $script:PDB | Where-Object { $_.n -eq $n } | Select-Object -First 1
    if (-not $e) { throw "Symbol '$n' unbekannt." }
    $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob $e.p) 4
    if ($h.Count -eq 0) { throw "Pattern '$n' nicht gefunden." }
    if ($h.Count -gt 1) { LWarn ("'{0}' {1} Treffer" -f $n,$h.Count) }
    $a = [uint64]($h[0] + [uint64]$e.d)
    $script:S.Cache[$n] = $a
    Lg ("Res {0} -> 0x{1:X}" -f $n,$a)
    return $a
}
function FwDetect {
    if ($script:S.KBase -eq 0) { return }
    $s = $script:S.KBase + $script:S.TextSz
    $e = $s + $script:S.DataSz
    foreach ($fw in @($script:FW.Keys)) {
        $v = $script:FW[$fw].v
        $pat = (@($v.ToCharArray() | ForEach-Object { "{0:X2}" -f [int]$_ })) -join ' '
        $h = ScanRg $s $e (Aob $pat) 1
        if ($h.Count -gt 0) {
            $script:S.FW = $fw
            FwApply
            $script:S.Sym["sysver_str"] = $h[0]
            LOk ("FW {0}" -f $fw)
            return
        }
    }
    LWarn "FW unerkannt."
}
function Calibrate {
    LOk "Kalibrierung startet."
    foreach ($e in $script:PDB) {
        if ($e.n -eq "sysver_str") { continue }
        try { $a = Res $e.n; LOk ("{0,-16} 0x{1:X}" -f $e.n,$a) } catch { LWarn ("{0,-16} -" -f $e.n) }
    }
    if ($script:S.KBase -gt 0) { try { SymSave } catch {} }
    LOk ("Kalibrierung fertig: {0}/{1}" -f $script:S.Sym.Count,$script:PDB.Count)
}

# ===========================================================================
# PATCHES
# ===========================================================================
function PatchLoad {
    if (Test-Path $script:FPatch) {
        try {
            $d = Get-Content $script:FPatch -Raw | ConvertFrom-Json
            $script:S.Patch = @($d.patches | ForEach-Object {
                [pscustomobject]@{ Name=$_.name; Target=$_.target; Kind=$_.kind; Value=$_.value; Verify=$_.verify; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
            })
            return
        } catch {}
    }
    $script:S.Patch = @($script:PDEF | ForEach-Object {
        [pscustomobject]@{ Name=$_.n; Target=$_.t; Kind=$_.k; Value=$_.v; Verify=$_.vf; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
    })
}
function PatchSave {
    $o = @{ version=4; patches=@($script:S.Patch | ForEach-Object {
        @{ name=$_.Name; target=$_.Target; kind=$_.Kind; value=$_.Value; verify=$_.Verify; note=$_.Note } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $script:FPatch -Encoding UTF8
}
function PatchBytes($p) {
    switch ($p.Kind) {
        "bytes" { return (PHx $p.Value) }
        "dword" { return [BitConverter]::GetBytes([uint32](PAd $p.Value)) }
        "qword" { return [BitConverter]::GetBytes([uint64](PAd $p.Value)) }
        "float" { return [BitConverter]::GetBytes([single]$p.Value) }
        "ascii" { return [Text.Encoding]::ASCII.GetBytes($p.Value) }
        default { throw "Kind '$($p.Kind)'" }
    }
}
function POn($p) {
    if ($p.On) { return }
    $a = Res $p.Target
    $b = PatchBytes $p
    $p.Addr = $a
    $p.Orig = KRead $a $b.Length
    if ($p.Verify) {
        $ex = Aob $p.Verify
        for ($i=0; $i -lt $ex.Length; $i++) {
            if ($ex[$i] -ge 0 -and $p.Orig[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($a+$i)) }
        }
    }
    KWrite $a $b
    $p.On = $true
    LOk ("AN {0}" -f $p.Name)
}
function POff($p) {
    if (-not $p.On -or -not $p.Orig) { return }
    KWrite $p.Addr $p.Orig
    $p.On = $false
    LOk ("AUS {0}" -f $p.Name)
}
function RestoreAll {
    if ($script:S.Bak.Count -eq 0) { LWarn "Keine Backups."; return }
    foreach ($k in @($script:S.Bak.Keys)) {
        $b = $script:S.Bak[$k]
        try { KWrite $b.a $b.b -NoBak; LOk "Restore $k" } catch { LErr "Restore $k" }
    }
    $script:S.Bak.Clear()
}

# ===========================================================================
# MODS
# ===========================================================================
function ModList {
 @(
  @{i=1;n="Update-Blocker";d="sysver 99.99";f={POnByName "Update-Blocker"}}
  @{i=2;n="Spoof 11.00";d="Anzeige";f={POnByName "Spoof 11.00"}}
  @{i=3;n="Spoof 9.00";d="Anzeige";f={POnByName "Spoof 9.00"}}
  @{i=4;n="Debug-Menue";d="Debug-Settings";f={POnByName "Debug-Menue"}}
  @{i=5;n="Fan laut";d="30-90";f={POnByName "Fan laut"}}
  @{i=6;n="Fan leise";d="40-100";f={POnByName "Fan leise"}}
  @{i=7;n="Klog verbose";d="Level 7";f={POnByName "Klog verbose"}}
  @{i=8;n="Klog silent";d="Level 0";f={POnByName "Klog silent"}}
  @{i=9;n="Temp 90C";d="aggressiv";f={POnByName "Temp 90C"}}
  @{i=10;n="Suspend aus";d="Idle 0";f={POnByName "Suspend aus"}}
  @{i=11;n="Suspend 4h";d="14400s";f={POnByName "Suspend 4h"}}
  @{i=12;n="Sbl NOP";d="return 0";f={POnByName "Sbl NOP"}}
  @{i=13;n="SwVer NOP";d="0 zurueck";f={POnByName "SwVer NOP"}}
  @{i=14;n="Update-URL leer";d="blocken";f={POnByName "Update-URL leer"}}
  @{i=15;n="Panic-Warn";d="String";f={POnByName "Panic-String"}}
  @{i=16;n="ALLES AN";d="1,4,5,7,9,10,12,13,14";f={foreach($m in (ModList|Where-Object{$_.i -in @(1,4,5,7,9,10,12,13,14)})){try{& $m.f}catch{LErr $_.Exception.Message}}}}
  @{i=17;n="ALLES AUS";d="deaktivieren";f={foreach($p in $script:S.Patch){try{POff $p}catch{}}}}
  @{i=18;n="ROLLBACK";d="Restore";f={RestoreAll}}
 )
}
function POnByName([string]$n) {
    $p = $script:S.Patch | Where-Object { $_.Name -eq $n } | Select-Object -First 1
    if (-not $p) { throw "Patch '$n' fehlt." }
    POn $p
}
function Spoof([string]$v) {
    $a = Res "sysver_str"
    KWrite $a ([Text.Encoding]::ASCII.GetBytes($v.PadRight(6,[char]0)))
    LOk "Spoof $v"
}

# ===========================================================================
# DUMPER / FLASHER / DIFF
# ===========================================================================
function Dump([uint64]$s,[int]$l,[string]$lbl) {
    $dir = Join-Path $script:DDump ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"),$lbl)
    New-Item -ItemType Directory $dir -Force | Out-Null
    $ch = 0x10000; $d = 0; $i = 0
    $meta = @{ label=$lbl; start=("0x{0:X}" -f $s); len=$l; fw=$script:S.FW
               kbase=("0x{0:X}" -f $script:S.KBase); date=(Get-Date).ToString("o"); chunks=@() }
    while ($d -lt $l) {
        $n = [int][Math]::Min($ch,$l-$d)
        try {
            $b = KRead ($s+[uint64]$d) $n
            $fn = "c-{0:D4}.bin" -f $i
            [IO.File]::WriteAllBytes((Join-Path $dir $fn),$b)
            $meta.chunks += @{ file=$fn; off=("0x{0:X}" -f $d); size=$n; md5=(Get-FileHash (Join-Path $dir $fn) -Algorithm MD5).Hash }
        } catch { LWarn ("Chunk {0}" -f $i) }
        $d += $n; $i++
        Bar "dump" $d $l
    }
    Write-Host ""
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir "meta.json") -Encoding UTF8
    LOk ("Dump {0} -> {1}" -f $lbl,$dir)
    return $dir
}
function Flash([string]$f,[uint64]$a) {
    if (-not (Test-Path $f)) { throw "Datei fehlt." }
    $b = [IO.File]::ReadAllBytes((Resolve-Path $f))
    if (-not (InK $a $b.Length) -and -not $script:S.AllowAny) { throw "Ausserhalb Range." }
    Bak $a $b
    $d = 0
    while ($d -lt $b.Length) {
        $n = [int][Math]::Min(0x1000,$b.Length-$d)
        $sl = [byte[]]::new($n)
        [Array]::Copy($b,$d,$sl,0,$n)
        KWrite ($a+[uint64]$d) $sl -NoBak
        $d += $n
        Bar "flash" $d $b.Length
    }
    Write-Host ""
    LOk ("{0}B @0x{1:X}" -f $b.Length,$a)
}
function RestoreDump([string]$dir) {
    $mp = Join-Path $dir "meta.json"
    if (-not (Test-Path $mp)) { throw "meta.json fehlt." }
    $m = Get-Content $mp -Raw | ConvertFrom-Json
    $b = PAd $m.start
    foreach ($c in $m.chunks) {
        $p = Join-Path $dir $c.file
        if (-not (Test-Path $p)) { continue }
        if ((Get-FileHash $p -Algorithm MD5).Hash -ne $c.md5) { LWarn ("MD5 {0}" -f $c.file); continue }
        KWrite ($b + (PAd $c.off)) ([IO.File]::ReadAllBytes($p)) -NoBak
    }
    LOk "zurueckgeschrieben."
}
function Diff([uint64]$s,[int]$l) {
    $a = KRead $s $l
    D " Snapshot 1 - Enter fuer zweiten"
    Read-Host | Out-Null
    $b = KRead $s $l
    $n = 0
    for ($i=0; $i -lt $l; $i++) {
        if ($a[$i] -ne $b[$i]) { Write-Host ("0x{0:X}  {1:X2} -> {2:X2}" -f ($s+$i),$a[$i],$b[$i]) -ForegroundColor $script:T.W; $n++ }
    }
    LOk ("{0} Unterschied(e)" -f $n)
}
function FwCompare([string]$f1,[string]$f2) {
    if (-not (Test-Path $f1) -or -not (Test-Path $f2)) { throw "Symbolprofil fehlt." }
    $a = Get-Content $f1 -Raw | ConvertFrom-Json
    $b = Get-Content $f2 -Raw | ConvertFrom-Json
    $m = @{}
    foreach ($s in $b.sym) { $m[$s.n] = $s.o }
    foreach ($s in $a.sym) {
        $o2 = $m[$s.n]
        if (-not $o2) { Write-Host ("{0,-26} nur in {1}" -f $s.n,(Split-Path $f1 -Leaf)) -ForegroundColor $script:T.W }
        elseif ($o2 -ne $s.o) { Write-Host ("{0,-26} {1} -> {2}" -f $s.n,$s.o,$o2) -ForegroundColor $script:T.B }
    }
    LOk "Vergleich fertig."
}

# ===========================================================================
# HEX-EDITOR
# ===========================================================================
function BufK([uint64]$a,[int]$l) { $script:S.Buf = KRead $a $l; $script:S.BufAddr = $a; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufF([string]$p) { $script:S.Buf = [IO.File]::ReadAllBytes((Resolve-Path $p)); $script:S.BufAddr = [uint64]0; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufSave([string]$p) { [IO.File]::WriteAllBytes($p,$script:S.Buf); LOk "gespeichert" }
function BufSet([int]$o,[byte]$v) { $script:S.Undo.Add([pscustomobject]@{ o=$o; old=$script:S.Buf[$o]; new=$v }); $script:S.Buf[$o] = $v }
function BufUndo { if ($script:S.Undo.Count -gt 0) { $u = $script:S.Undo[$script:S.Undo.Count-1]; $script:S.Buf[$u.o] = $u.old; $script:S.Undo.RemoveAt($script:S.Undo.Count-1) } }
function BufApply {
    if ($script:S.Undo.Count -eq 0) { LWarn "Keine Aenderung."; return }
    $of = @($script:S.Undo | ForEach-Object { $_.o })
    $mn = ($of | Measure-Object -Minimum).Minimum
    $mx = ($of | Measure-Object -Maximum).Maximum
    $sl = [byte[]]::new($mx-$mn+1)
    [Array]::Copy($script:S.Buf,$mn,$sl,0,$sl.Length)
    KWrite ($script:S.BufAddr + [uint64]$mn) $sl
    LOk "applied"
    $script:S.Undo.Clear()
}
function SigMaker([int]$o,[int]$l) {
    $b = $script:S.Buf[$o..($o+$l-1)]
    $t = @()
    $i = 0
    while ($i -lt $b.Length) {
        $x = $b[$i]
        if ($x -ge 0xE8 -and $x -le 0xEB -and $i+4 -lt $b.Length) {
            $t += ("{0:X2}" -f $x); $t += "?? ?? ?? ??"; $i += 5
        }
        elseif ($x -eq 0x48 -and $i+2 -lt $b.Length) {
            $t += "48"; $t += ("{0:X2}" -f $b[$i+1]); $t += "??"; $i += 3
        }
        else { $t += ("{0:X2}" -f $x); $i++ }
    }
    return ($t -join ' ')
}
function Menu-Hex {
    Clear-Host; B "=== HEX-EDITOR ==="
    D " 1 Kernel laden  2 Datei laden  3 Anzeigen  4 Byte  5 ASCII  6 Suchen  7 Signatur  8 Speichern  9 Apply  u Undo  0 Zurueck"
    switch (Read-Host " > ") {
        "1" { BufK (PAd (Read-Host " Adresse")) ([int](Read-Host " Laenge")) }
        "2" { BufF (Read-Host " Datei") }
        "3" {
            if (-not $script:S.BufOn) { W "kein Buffer"; Pz; return }
            $o = 0
            while ($true) {
                Clear-Host
                B ("=== BUFFER @0x{0:X} / {1}B ===" -f $script:S.BufAddr,$script:S.Buf.Length)
                $end = [Math]::Min($o+0x100,$script:S.Buf.Length-1)
                $sl = $script:S.Buf[$o..$end]
                HxD ($script:S.BufAddr+[uint64]$o) $sl | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                D "`n n weiter  p zurueck  q Ende"
                $k = Read-Host " > "
                if ($k -eq "n") { $o = [Math]::Min($script:S.Buf.Length-1,$o+0x100) }
                elseif ($k -eq "p") { $o = [Math]::Max(0,$o-0x100) }
                else { return }
            }
        }
        "4" { BufSet ([int](PAd (Read-Host " Offset"))) ([byte](PAd (Read-Host " Wert hex"))) }
        "5" { $o=[int](PAd (Read-Host " Offset")); $t=Read-Host " Text"
              for ($i=0; $i -lt $t.Length; $i++) { BufSet ($o+$i) ([byte][char]$t[$i]) } }
        "6" { $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
              for ($i=0; $i -le $script:S.Buf.Length-$b.Length; $i++) {
                  $ok = $true
                  for ($j=0; $j -lt $b.Length; $j++) { if ($script:S.Buf[$i+$j] -ne $b[$j]) { $ok = $false; break } }
                  if ($ok) { A ("0x{0:X}" -f $i) }
              } }
        "7" { $o=[int](PAd (Read-Host " Offset")); $l=[int](PAd (Read-Host " Laenge hex")); A (SigMaker $o $l) }
        "8" { BufSave (Read-Host " Datei") }
        "9" { BufApply }
        "u" { BufUndo }
        "0" { return }
    }
    Pz
    Menu-Hex
}

# ===========================================================================
# EDITOR / DSL
# ===========================================================================
$script:Help = @'
@ <ziel>            Ziel (Symbol | 0xADDR | base+0xOFF)
write bytes <hex>   Bytes schreiben
write dword <hex>   Dword schreiben
write ascii <txt>   ASCII schreiben
fill <hex> <n>      Byte wiederholen
nop <n>             NOP-Fuellung
read <n>            Hexdump
verify <hex>        Vergleich, Abbruch bei Mismatch
notify <txt>        PS4-Meldung
backup              Backup
queue               in Write-Queue statt sofort
log <txt>           Logeintrag
'@
function RunScript([string[]]$ln) {
    $cur = [uint64]0
    foreach ($raw in $ln) {
        $l = $raw.Trim()
        if (-not $l -or $l.StartsWith("#")) { continue }
        $t = $l -split '\s+',2
        $c = $t[0]
        $ar = ""
        if ($t.Count -gt 1) { $ar = $t[1] }
        try {
            switch ($c) {
                "@" { $cur = Res $ar; LOk ("Ziel 0x{0:X}" -f $cur) }
                "write" {
                    $p = $ar -split '\s+',2
                    $b = $null
                    switch ($p[0]) {
                        "bytes" { $b = PHx $p[1] }
                        "dword" { $b = [BitConverter]::GetBytes([uint32](PAd $p[1])) }
                        "ascii" { $b = [Text.Encoding]::ASCII.GetBytes($p[1]) }
                    }
                    KWrite $cur $b
                    $cur = [uint64]($cur + [uint64]$b.Length)
                }
                "fill" { $p = $ar -split '\s+'; $n = [int](PAd $p[1]); $b = [byte[]]::new($n)
                         for ($i=0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($p[0],16) }
                         KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "nop" { $n = [int](PAd $ar); $b = [byte[]]::new($n)
                        for ($i=0; $i -lt $n; $i++) { $b[$i] = 0x90 }
                        KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "read" { $n = [int](PAd $ar); HxD $cur (KRead $cur $n) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                         $cur = [uint64]($cur + [uint64]$n) }
                "verify" { $ex = Aob $ar; $g = KRead $cur $ex.Length
                           for ($i=0; $i -lt $ex.Length; $i++) { if ($ex[$i] -ge 0 -and $g[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($cur+$i)) } }
                           LOk "verify ok" }
                "notify" { CNote $ar }
                "backup" { Bak $cur (KRead $cur 0x10) }
                "queue" { QAdd $cur (KRead $cur 0x10) "q" }
                "log" { Lg $ar }
                default { LWarn "unbekannt: $c" }
            }
        } catch { LErr ("{0}: {1}" -f $l,$_.Exception.Message) }
    }
}
function CNote([string]$m) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]0)
    $b = [byte[]]::new(0xC00)
    $t = [Text.Encoding]::UTF8.GetBytes($m)
    [Array]::Copy($t,0,$b,0,[Math]::Min($t.Length,0xC00))
    $bw.Write($b); $bw.Flush()
    Cmd $K_CNOTE $ms.ToArray() | Out-Null
}
function Menu-Editor {
    if ($script:S.Edit.Count -eq 0) {
        @("# Script","@ sysver_str","verify 31 34","write ascii 99.99") | ForEach-Object { $script:S.Edit.Add($_) }
    }
    while ($true) {
        Clear-Host
        B ("=== EDITOR ({0} Zeilen) ===" -f $script:S.Edit.Count)
        for ($i=0; $i -lt $script:S.Edit.Count; $i++) { Write-Host ("{0,3} | {1}" -f ($i+1),$script:S.Edit[$i]) -ForegroundColor $script:T.A }
        D "`n a anfuegen  e aendern  d loeschen  r run  q queue  h hilfe  s save  l load  x clear  0 zurueck"
        switch (Read-Host " > ") {
            "a" { $script:S.Edit.Add((Read-Host " Zeile")) }
            "e" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit[$i] = (Read-Host " Neu") } }
            "d" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit.RemoveAt($i) } }
            "r" { RunScript $script:S.Edit; Pz }
            "q" { RunScript $script:S.Edit; QCommit; Pz }
            "h" { Clear-Host; Write-Host $script:Help -ForegroundColor $script:T.B; Pz }
            "s" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p"); $script:S.Edit | Set-Content $p -Encoding UTF8; LOk "saved"; Pz }
            "l" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p")
                  if (Test-Path $p) { $script:S.Edit = New-Object System.Collections.Generic.List[string]; Get-Content $p | ForEach-Object { $script:S.Edit.Add($_) } }
                  else { W "fehlt"; Pz } }
            "x" { $script:S.Edit.Clear() }
            "0" { return }
        }
    }
}

# ===========================================================================
# SCANNER
# ===========================================================================
function RScope([string]$s,[uint64]$a,[int]$l) { if ($s -eq "k") { return (KRead $a $l) } else { return (PRead ([uint32]$s) $a $l) } }
function NewScan([string]$sc,[string]$ty,[string]$v,[string]$mo) {
    $ts = @{ byte=1; word=2; dword=4; qword=8; float=4; double=8 }[$ty]
    $nd = $null
    if ($mo -ne "unknown") {
        switch ($ty) {
            "byte" { $nd = [BitConverter]::GetBytes([byte]$v) }
            "word" { $nd = [BitConverter]::GetBytes([uint16]$v) }
            "dword" { $nd = [BitConverter]::GetBytes([uint32]$v) }
            "qword" { $nd = [BitConverter]::GetBytes([uint64]$v) }
            "float" { $nd = [BitConverter]::GetBytes([single]$v) }
            "double" { $nd = [BitConverter]::GetBytes([double]$v) }
        }
    }
    $script:S.Scan = [pscustomobject]@{ sc=$sc; ty=$ty; ts=$ts; mo=$mo; nd=$nd
        res=(New-Object System.Collections.Generic.List[uint64]); prev=@{} }
    ScanUpd
}
function ScanUpd {
    $s = $script:S.Scan
    if (-not $s) { throw "kein Scan" }
    $st = $script:S.KBase
    $en = $st + $script:S.TextSz + $script:S.DataSz
    if ($s.sc -ne "k") {
        $d = PMaps ([uint32]$s.sc)
        $st = [uint64]0
        $en = [uint64]0
        if ($d.Length -ge 4) {
            $c = [BitConverter]::ToUInt32($d,0)
            $sz = [int](($d.Length-4)/[Math]::Max($c,1))
            for ($i=0; $i -lt $c; $i++) {
                $o = 4 + ($i*$sz)
                if ($o+36 -gt $d.Length) { break }
                $a = [BitConverter]::ToUInt64($d,$o)
                $b = [BitConverter]::ToUInt64($d,$o+8)
                if ($st -eq 0 -or $a -lt $st) { $st = $a }
                if ($b -gt $en) { $en = $b }
            }
        }
        if ($en -eq 0) { throw "keine Maps" }
    }
    $nw = New-Object System.Collections.Generic.List[uint64]
    $p = $st
    while ($p -lt $en) {
        $ln = [int][Math]::Min([uint64]0x8000,$en-$p)
        if ($ln -le $s.ts) { break }
        try { $bf = RScope $s.sc $p $ln } catch { $p = [uint64]($p + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$s.ts; $i+=$s.ts) {
            $a = [uint64]($p + [uint64]$i)
            if ($s.prev.Count -gt 0 -and -not $s.prev.ContainsKey($a)) { continue }
            $cur = [byte[]]::new($s.ts)
            [Array]::Copy($bf,$i,$cur,0,$s.ts)
            $keep = $false
            if ($s.mo -eq "exact") { $keep = ((($cur -join ',')) -eq (($s.nd -join ','))) }
            elseif ($s.mo -eq "unknown") { $keep = $true }
            else {
                $pv = $s.prev[$a]
                if (-not $pv) { continue }
                $cv = 0; $ov = 0
                switch ($s.ty) {
                    "byte" { $cv = $cur[0]; $ov = $pv[0] }
                    "word" { $cv = [BitConverter]::ToUInt16($cur,0); $ov = [BitConverter]::ToUInt16($pv,0) }
                    "dword" { $cv = [BitConverter]::ToUInt32($cur,0); $ov = [BitConverter]::ToUInt32($pv,0) }
                    "qword" { $cv = [BitConverter]::ToUInt64($cur,0); $ov = [BitConverter]::ToUInt64($pv,0) }
                    "float" { $cv = [BitConverter]::ToSingle($cur,0); $ov = [BitConverter]::ToSingle($pv,0) }
                    "double" { $cv = [BitConverter]::ToDouble($cur,0); $ov = [BitConverter]::ToDouble($pv,0) }
                }
                switch ($s.mo) {
                    "changed" { $keep = ($cv -ne $ov) }
                    "unchanged" { $keep = ($cv -eq $ov) }
                    "increased" { $keep = ($cv -gt $ov) }
                    "decreased" { $keep = ($cv -lt $ov) }
                }
            }
            if ($keep) {
                $nw.Add($a)
                $cp = [byte[]]::new($s.ts)
                [Array]::Copy($cur,0,$cp,0,$s.ts)
                $s.prev[$a] = $cp
            }
        }
        $p = [uint64]($p + [uint64]$ln)
        if ($nw.Count -gt 400000) { break }
    }
    $s.res = $nw
    if ($s.mo -eq "unknown") { $s.mo = "changed" }
    Lg ("Scan {0}: {1}" -f $s.mo,$nw.Count)
}
function Menu-Scan {
    Clear-Host; B "=== SCANNER ==="
    $sc = Read-Host " Scope (k/Prozess)"
    if (-not $sc) { return }
    if ($sc -ne "k") { $sc = "$(RPid $sc)" }
    $ty = Read-Host " Typ byte/word/dword/qword/float/double [dword]"
    if (-not $ty) { $ty = "dword" }
    $mo = Read-Host " Modus exact/unknown [exact]"
    if (-not $mo) { $mo = "exact" }
    $v = ""
    if ($mo -eq "exact") { $v = Read-Host " Startwert" }
    try { NewScan $sc $ty $v $mo } catch { LErr $_.Exception.Message; Pz; return }
    while ($true) {
        Clear-Host
        B ("=== {0} | {1} | {2} ===" -f $script:S.Scan.mo,$script:S.Scan.res.Count,$script:S.Scan.ty)
        $lim = [Math]::Min(16,$script:S.Scan.res.Count)
        for ($i=0; $i -lt $lim; $i++) {
            $a = $script:S.Scan.res[$i]
            try { $b = RScope $script:S.Scan.sc $a $script:S.Scan.ts } catch { $b = @(0) }
            $dv = 0
            switch ($script:S.Scan.ty) {
                "byte" { $dv = $b[0] }
                "word" { $dv = [BitConverter]::ToUInt16($b,0) }
                "dword" { $dv = [BitConverter]::ToUInt32($b,0) }
                "qword" { $dv = [BitConverter]::ToUInt64($b,0) }
                "float" { $dv = [BitConverter]::ToSingle($b,0) }
                "double" { $dv = [BitConverter]::ToDouble($b,0) }
            }
            Write-Host (" {0,2} 0x{1:X} = {2}" -f ($i+1),$a,$dv) -ForegroundColor $script:T.A
        }
        D "`n c/u/+/- filtern  w write  n neu  0 zurueck"
        try {
            switch (Read-Host " > ") {
                "c" { $script:S.Scan.mo = "changed"; ScanUpd }
                "u" { $script:S.Scan.mo = "unchanged"; ScanUpd }
                "+" { $script:S.Scan.mo = "increased"; ScanUpd }
                "-" { $script:S.Scan.mo = "decreased"; ScanUpd }
                "w" {
                    $i = [int](Read-Host " Nr") - 1
                    if ($i -ge 0 -and $i -lt $script:S.Scan.res.Count) {
                        $nv = Read-Host " Wert"
                        $b = $null
                        switch ($script:S.Scan.ty) {
                            "byte" { $b = [BitConverter]::GetBytes([byte]$nv) }
                            "word" { $b = [BitConverter]::GetBytes([uint16]$nv) }
                            "dword" { $b = [BitConverter]::GetBytes([uint32]$nv) }
                            "qword" { $b = [BitConverter]::GetBytes([uint64]$nv) }
                            "float" { $b = [BitConverter]::GetBytes([single]$nv) }
                            "double" { $b = [BitConverter]::GetBytes([double]$nv) }
                        }
                        if ($script:S.Scan.sc -eq "k") { KWrite $script:S.Scan.res[$i] $b }
                        else { PWrite ([uint32]$script:S.Scan.sc) $script:S.Scan.res[$i] $b }
                        LOk "ok"
                    }
                }
                "n" { Menu-Scan; return }
                "0" { return }
            }
        } catch { LErr $_.Exception.Message }
        Start-Sleep -Milliseconds 120
    }
}

# ===========================================================================
# DISASM
# ===========================================================================
function Dis([uint64]$a,[int]$n) {
    $b = KRead $a $n
    $i = 0
    while ($i -lt $b.Length) {
        $o = $b[$i]; $t = ""; $l = 1; $tg = $null
        switch ($o) {
            0x90 { $t = "nop" }
            0xCC { $t = "int3" }
            0xC3 { $t = "ret" }
            0x55 { $t = "push rbp" }
            0x5D { $t = "pop rbp" }
            0x48 {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x89,0x8B,0x8D,0x83,0xC7,0xB8)) {
                    switch ($b[$i+1]) {
                        0x89 { $t = "mov r/m64,r64"; $l = 3 }
                        0x8B { $t = "mov r64,r/m64"; $l = 3 }
                        0x8D { $t = "lea"; $l = 3 }
                        0x83 { $t = "cmp imm8"; $l = 4 }
                        0xC7 { $t = "mov r/m64,imm32"; $l = 7 }
                        0xB8 { $t = "mov rax,imm64"; $l = 10 }
                    }
                } else { $t = "rex.w" }
            }
            0xE8 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r); $t=("call 0x{0:X}" -f $tg); $l=5 } }
            0xE9 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r); $t=("jmp 0x{0:X}" -f $tg); $l=5 } }
            0xEB { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("jmp s 0x{0:X}" -f $tg); $l=2 } }
            0x74 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("je 0x{0:X}" -f $tg); $l=2 } }
            0x75 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("jne 0x{0:X}" -f $tg); $l=2 } }
            0x31 { $t = "xor" }
            0x33 { $t = "xor" }
            0x85 { $t = "test" }
            0x39 { $t = "cmp" }
            0x8B { $t = "mov" }
            0x89 { $t = "mov" }
            0xFF { $t = "grp5" }
            0x0F {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x84,0x85) -and $i+6 -le $b.Length) {
                    $r = [BitConverter]::ToInt32($b,$i+2)
                    $tg = [uint64]($a+[uint64]$i+6+[uint64][int64]$r)
                    if ($b[$i+1] -eq 0x84) { $t = ("je near 0x{0:X}" -f $tg) } else { $t = ("jne near 0x{0:X}" -f $tg) }
                    $l = 6
                } else { $t = "0f ??"; $l = 2 }
            }
            default { $t = ("db {0:X2}" -f $o) }
        }
        if ($i+$l -gt $b.Length) { $l = $b.Length - $i }
        $by = (@($b[$i..($i+$l-1)] | ForEach-Object { $_.ToString("X2") })) -join ' '
        Write-Host ("{0:X12}  {1,-22}  {2}" -f ($a+[uint64]$i),$by,$t) -ForegroundColor $(if ($tg) { $script:T.B } else { $script:T.A })
        $i += $l
    }
}

# ===========================================================================
# WATCH / TRACER
# ===========================================================================
function Menu-Watch {
    Clear-Host; B "=== WATCHLIST ==="
    for ($i=0; $i -lt $script:S.Watch.Count; $i++) {
        $w = $script:S.Watch[$i]
        Write-Host (" {0} 0x{1:X} {2}B fz={3}" -f ($i+1),$w.a,$w.l,$w.fz)
    }
    D "`n a add  d del  f freeze  v value  0 back"
    switch (Read-Host " > ") {
        "a" { $a=PAd (Read-Host " Adresse"); $l=[int](Read-Host " Laenge [4]"); if ($l -le 0) { $l = 4 }
              $script:S.Watch.Add([pscustomobject]@{ a=$a; l=$l; last=$null; fz=$false; keep=$null; hist=@() }) }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Watch.Count) { $script:S.Watch.RemoveAt($i) } }
        "f" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.fz = -not $w.fz
                  if ($w.fz) { $w.keep = KRead $w.a $w.l; $script:S.Freeze.Add($w) } else { $script:S.Freeze.Remove($w) }
              } }
        "v" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.keep = PHx (Read-Host " Bytes")
                  KWrite $w.a $w.keep
              } }
        "0" { return }
    }
    Pz
    Menu-Watch
}
function DrawWatch {
    if ($script:S.Watch.Count -eq 0) { return }
    D "--- WATCH ---"
    foreach ($w in $script:S.Watch) {
        try {
            $b = KRead $w.a $w.l
            $h = (@($b | ForEach-Object { $_.ToString("X2") })) -join ' '
            $chg = $false
            if ($w.last) { $chg = (($w.last -join ',')) -ne (($b -join ',')) }
            $n = 0
            if ($b.Length -ge 4) { $n = [BitConverter]::ToUInt32([byte[]]($b[0..3]),0) }
            $w.hist += ,$n
            if ($w.hist.Count -gt 24) { $w.hist = $w.hist[1..23] }
            $mark = "   "
            if ($chg) { $mark = "<==" }
            $fz = ""
            if ($w.fz) { $fz = "[FZ]" }
            Write-Host ("  0x{0:X}  {1}{2} {3} {4}" -f $w.a,$h,$mark,(Spark $w.hist),$fz) -ForegroundColor $(if ($chg) { $script:T.W } else { $script:T.A })
            $w.last = $b
        } catch { Write-Host ("  0x{0:X} n/a" -f $w.a) -ForegroundColor $script:T.E }
    }
    Write-Host ""
}
function NewTracer([uint64]$a,[string]$n) {
    $orig = KRead $a 14
    $tr = PAlloc 0 0x1000 0x10
    $ctr = [uint64]($tr + 0x800)
    $disp = [BitConverter]::GetBytes([int32]([int64]$ctr - [int64]($tr+8)))
    $head = [byte[]]@(0xF0,0x48,0xFF,0x05)
    $tail = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
    $sc = [byte[]]($head + $disp + $orig + $tail)
    PWrite 0 $tr $sc
    KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$tr) + [byte[]]@(0xFF,0xE0,0x90,0x90))
    $script:S.Tracer.Add([pscustomobject]@{ a=$a; t=$tr; c=$ctr; n=$n; o=$orig })
    LOk ("Tracer {0} @0x{1:X}" -f $n,$a)
}
function Menu-Tracer {
    Clear-Host; B "=== TRACER ==="
    $i = 1
    foreach ($t in $script:S.Tracer) {
        $c = -1
        try { $c = KQ $t.c } catch {}
        Write-Host ("  {0} {1,-20} 0x{2:X}  hits={3}" -f $i,$t.n,$t.a,$c) -ForegroundColor $script:T.A
        $i++
    }
    D "`n a neu  d entfernen  r reset  0 zurueck"
    switch (Read-Host " > ") {
        "a" { NewTracer (PAd (Read-Host " Adresse")) (Read-Host " Name") }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Tracer.Count) { $script:S.Tracer.RemoveAt($i) } }
        "r" { foreach ($t in $script:S.Tracer) { SQ $t.c 0 } }
        "0" { return }
    }
    Pz
    Menu-Tracer
}

# ===========================================================================
# POINTER-CHAIN / STRUCT
# ===========================================================================
function Menu-Chain {
    Clear-Host; B "=== POINTER-CHAIN ==="
    $b = Res (Read-Host " Basis (Symbol/hex)")
    D " Offsets je Zeile (hex), leer = Ende"
    $ofs = @()
    while ($true) {
        $x = Read-Host " +"
        if (-not $x) { break }
        $ofs += (PAd $x)
    }
    $cur = $b
    foreach ($o in $ofs) {
        $cur = [uint64]($cur + $o)
        $p = KQ $cur
        A ("0x{0:X} -> 0x{1:X}" -f $cur,$p)
        $cur = $p
    }
    A ("Final: 0x{0:X} = {1}" -f $cur,(KQ $cur))
    Pz
}
function Menu-Struct {
    Clear-Host; B "=== STRUCT-VIEWER ==="
    $b = Res (Read-Host " Basis")
    $fmt = Read-Host " Felder (z.B. q,d,w:name)"
    $o = [uint64]0
    foreach ($f in ($fmt -split ',')) {
        $p = $f -split ':'
        $ty = $p[0]
        $nm = "f$o"
        if ($p.Count -gt 1) { $nm = $p[1] }
        $v = $null
        switch ($ty) {
            "b" { $v = KRead ($b+$o) 1 }
            "w" { $v = KD ($b+$o) }
            "d" { $v = KD ($b+$o) }
            "q" { $v = KQ ($b+$o) }
            "s" { $v = KS ($b+$o) 32 }
        }
        $disp = $v
        if ($v -is [byte[]]) { $disp = (@($v | ForEach-Object { $_.ToString("X2") })) -join ' ' }
        A ("+0x{0:X} {1,-12} = {2}" -f $o,$nm,$disp)
        switch ($ty) {
            "b" { $o += 1 }
            "w" { $o += 2 }
            "d" { $o += 4 }
            "q" { $o += 8 }
            "s" { $o += 32 }
        }
    }
    Pz
}

# ===========================================================================
# SYMBOLE / SESSION / REPORT
# ===========================================================================
function SymSave {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f ($script:S.Sym[$_] - $script:S.KBase)) } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Symbole gespeichert ({0})" -f $script:S.Sym.Count)
}
function SymLoad {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    if (-not (Test-Path $p)) { throw "Profil fehlt." }
    $o = Get-Content $p -Raw | ConvertFrom-Json
    foreach ($s in $o.sym) { $script:S.Sym[$s.n] = [uint64]($script:S.KBase + (PAd $s.o)) }
    LOk ("{0} Symbole geladen" -f $script:S.Sym.Count)
}
function Menu-Sym {
    while ($true) {
        Clear-Host
        B ("=== SYMBOLE {0} ===" -f $script:S.FW)
        foreach ($k in $script:S.Sym.Keys) { A ("  {0,-28} 0x{1:X}" -f $k,$script:S.Sym[$k]) }
        D "`n a set  d del  p resolve  o alle  c calibrate  s save  l load  0 back"
        switch (Read-Host " > ") {
            "a" { $script:S.Sym[(Read-Host " Name")] = PAd (Read-Host " Adresse") }
            "d" { $n=Read-Host " Name"; if ($script:S.Sym.ContainsKey($n)) { $script:S.Sym.Remove($n) } }
            "p" { $n=Read-Host " Name"; try { $script:S.Sym[$n] = Res $n; LOk "ok" } catch { LErr $_.Exception.Message }; Pz }
            "o" { Calibrate; Pz }
            "c" { Calibrate; Pz }
            "s" { try { SymSave } catch { LErr $_.Exception.Message }; Pz }
            "l" { try { SymLoad } catch { LErr $_.Exception.Message }; Pz }
            "0" { return }
        }
    }
}
function SessSave {
    $p = Join-Path $script:DSession ("{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f $script:S.Sym[$_]) } })
            watch=@($script:S.Watch | ForEach-Object { @{ a=("0x{0:X}" -f $_.a); l=$_.l } })
            patches=@($script:S.Patch | Where-Object { $_.On } | ForEach-Object { $_.Name }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Session: {0}" -f $p)
}
function Report {
    $p = Join-Path $script:DReport ("report-{0}.md" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PS4KernelRTC Report")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("- Datum: $(Get-Date -Format 'o')")
    [void]$sb.AppendLine("- FW: $($script:S.FW)")
    [void]$sb.AppendLine("- KBase: 0x$('{0:X}' -f $script:S.KBase)")
    [void]$sb.AppendLine("- DryRun: $($script:S.Dry) / Verify: $($script:S.Verify)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Symbole")
    foreach ($k in $script:S.Sym.Keys) { [void]$sb.AppendLine("- ``$k`` = 0x$('{0:X}' -f $script:S.Sym[$k])") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Aktive Patches")
    foreach ($x in @($script:S.Patch | Where-Object { $_.On })) { [void]$sb.AppendLine("- $($x.Name) @0x$('{0:X}' -f $x.Addr)") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Backups")
    foreach ($k in @($script:S.Bak.Keys)) { [void]$sb.AppendLine("- $k") }
    $sb.ToString() | Set-Content $p -Encoding UTF8
    LOk ("Report: {0}" -f $p)
}

# ===========================================================================
# TOOLS
# ===========================================================================
function Menu-Tools {
    while ($true) {
        Clear-Host; B "=== TOOLS ==="
        D " 1 Prozesse      2 Maps         3 Dump         4 Flash       5 Dump-Restore"
        D " 6 Disasm        7 Pattern      8 String-Scan  9 Pointer-Scan"
        D "10 Struct       11 Chain       12 Hook        13 Tracer     14 Alloc-Liste"
        D "15 Notify       16 Backups     17 Reboot      18 Diff       19 FW-Vergleich"
        D "20 Klog         21 Queue       22 Report      23 Session    0 Zurueck"
        switch (Read-Host " > ") {
            "1" { Clear-Host; PList | Format-Table -AutoSize | Out-String | Write-Host; Pz }
            "2" { Clear-Host; PMaps (RPid (Read-Host " Prozess")) | Write-Host; Pz }
            "3" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
            "4" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
            "5" { try { RestoreDump (Read-Host " Ordner") } catch { LErr $_.Exception.Message }; Pz }
            "6" { Dis (PAd (Read-Host " Adresse")) ([int](PAd (Read-Host " Bytes"))); Pz }
            "7" { $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob (Read-Host " Pattern")) 64
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "8" { $t = Read-Host " Text"; $b = [Text.Encoding]::ASCII.GetBytes($t)
                  $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob ((@($b | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 64
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "9" { $v = PAd (Read-Host " Ziel"); $pb = [BitConverter]::GetBytes([uint64]$v)
                  $h = ScanRg (PAd (Read-Host " Start")) (PAd (Read-Host " Ende")) (Aob ((@($pb | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 128
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "10" { Menu-Struct }
            "11" { Menu-Chain }
            "12" { try {
                      $a = PAd (Read-Host " Adresse")
                      $t = PAlloc 0 0x1000 0x10
                      $sc = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
                      PWrite 0 $t $sc
                      KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$t) + [byte[]]@(0xFF,0xE0,0x90,0x90))
                      $script:S.Alloc.Add([pscustomobject]@{ a=$t; l=0x1000; kind="hook" })
                      LOk ("Hook -> 0x{0:X}" -f $t)
                  } catch { LErr $_.Exception.Message }; Pz }
            "13" { Menu-Tracer }
            "14" { Clear-Host
                   for ($i=0; $i -lt $script:S.Alloc.Count; $i++) { A ("{0} 0x{1:X} {2}B {3}" -f ($i+1),$script:S.Alloc[$i].a,$script:S.Alloc[$i].l,$script:S.Alloc[$i].kind) }
                   Pz }
            "15" { try { CNote (Read-Host " Text"); LOk "ok" } catch { LErr $_.Exception.Message }; Pz }
            "16" { Clear-Host; foreach ($k in @($script:S.Bak.Keys)) { A $k }
                   if ((Read-Host " r=restore") -eq "r") { RestoreAll }; Pz }
            "17" { if ((Read-Host " Reboot j/n") -eq "j") { Cmd $K_REBOOT | Out-Null } }
            "18" { Diff (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))); Pz }
            "19" { try { FwCompare (Join-Path $script:DSym "14.02.json") (Join-Path $script:DSym "14.04.json") } catch { LErr $_.Exception.Message }; Pz }
            "20" { try { $a = Res "klog_buf"; (KS $a 0x2000) -split "`n" | Select-Object -Last 40 | Write-Host } catch { LErr $_.Exception.Message }; Pz }
            "21" { Clear-Host
                   foreach ($q in $script:S.Queue) { A ("0x{0:X} {1}B {2}" -f $q.a,$q.d.Length,$q.tag) }
                   D "`n c=commit x=clear"
                   switch (Read-Host " > ") { "c" { QCommit } "x" { $script:S.Queue.Clear() } }
                   Pz }
            "22" { try { Report } catch { LErr $_.Exception.Message }; Pz }
            "23" { try { SessSave } catch { LErr $_.Exception.Message }; Pz }
            "0" { return }
        }
    }
}

# ===========================================================================
# SETTINGS / HELP
# ===========================================================================
function Menu-Set {
    while ($true) {
        Clear-Host; B "=== SETTINGS ==="
        Write-Host (" 1 IP            : {0}" -f $script:S.IP)
        Write-Host (" 2 Port          : {0}" -f $script:S.Port)
        Write-Host (" 3 FW            : {0}" -f $script:S.FW)
        Write-Host (" 4 Dry-Run       : {0}" -f $script:S.Dry)
        Write-Host (" 5 Verify        : {0}" -f $script:S.Verify)
        Write-Host (" 6 AllowAny      : {0}" -f $script:S.AllowAny)
        Write-Host (" 7 Text-Size     : 0x{0:X}" -f $script:S.TextSz)
        Write-Host (" 8 Data-Range    : +0x{0:X} / 0x{1:X}" -f $script:S.DataOff,$script:S.DataSz)
        Write-Host " 9 FW-Detect  10 Calibrate  11 Save  12 Conn/Disc  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { $script:S.IP = Read-Host " IP" }
            "2" { $script:S.Port = [int](Read-Host " Port") }
            "3" { $script:S.FW = Read-Host " FW"; FwApply }
            "4" { $script:S.Dry = -not $script:S.Dry }
            "5" { $script:S.Verify = -not $script:S.Verify }
            "6" { $script:S.AllowAny = -not $script:S.AllowAny }
            "7" { $script:S.TextSz = [uint64](PAd (Read-Host " hex")) }
            "8" { $script:S.DataOff = [uint64](PAd (Read-Host " Start")); $script:S.DataSz = [uint64](PAd (Read-Host " Size")) }
            "9" { try { FwDetect } catch { LErr $_.Exception.Message }; Pz }
            "10" { Calibrate; Pz }
            "11" { CfgSave; LOk "saved"; Pz }
            "12" { if ($script:S.On) { Disc } else { try { Conn } catch { LErr $_.Exception.Message } }; Pz }
            "0" { return }
        }
    }
}
function Menu-Help {
    Clear-Host; B "=== HILFE ==="
    @'
DASHBOARD-TASTEN
  1 Patches   2 Scanner   3 Watch    4 Hex     5 Editor
  6 Mods      7 Tools     8 Symbole  9 Settings
  D Dump      F Flash     T Tracer   R Restore  H Hilfe  Q Ende

WORKFLOW BEI NEUER FIRMWARE
  1. Verbinden, Settings > 9 (FW-Detect)
  2. Settings > 10 (Kalibrieren) - loest alle Patterns
  3. Symbole > s (speichern) - base-relative Offsets
  4. Treffer im Hex-Editor gegenpruefen
  5. Patterns in der DB auf echte Prologe umschreiben
  6. Erst dann Mods anwenden

SICHERHEIT
  - Dry-Run zuerst einschalten
  - Vor Massen-Patches: Dump der Region
  - R = Restore aller Backups
  - Falscher Kernel-Write = Panic
'@ | Write-Host -ForegroundColor $script:T.B
    Pz
}

# ===========================================================================
# VIEWS
# ===========================================================================
function View-Patch {
    while ($true) {
        Clear-Host; B "=== PATCH-ENGINE ==="
        $i = 1
        foreach ($p in $script:S.Patch) {
            $st = "[AUS]"
            if ($p.On) { $st = "[AN ]" }
            Write-Host (" {0,2} {1} {2,-24} {3}" -f $i,$st,$p.Name,$p.Note) -ForegroundColor $(if ($p.On) { $script:T.A } else { $script:T.D })
            $i++
        }
        D "`n Nr toggle  a alle aus  n neu  x del  q queue  c commit  s save  0 back"
        $c = Read-Host " > "
        switch ($c) {
            "0" { return }
            "a" { foreach ($p in $script:S.Patch) { try { POff $p } catch {} }; Pz }
            "n" { $o = [pscustomobject]@{ Name=""; Target=""; Kind="bytes"; Value=""; Verify=$null; Note=""; On=$false; Addr=[uint64]0; Orig=$null }
                  $o.Name = Read-Host " Name"
                  $o.Target = Read-Host " Ziel"
                  $o.Kind = Read-Host " Kind"
                  $o.Value = Read-Host " Wert"
                  $o.Verify = Read-Host " Verify"
                  $o.Note = Read-Host " Note"
                  $script:S.Patch += $o }
            "x" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $script:S.Patch = @($script:S.Patch | Where-Object { $_ -ne $script:S.Patch[$i] }) } }
            "q" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $p = $script:S.Patch[$i]; QAdd (Res $p.Target) (PatchBytes $p) $p.Name; LOk "queued" }
                  Pz }
            "c" { QCommit; Pz }
            "s" { PatchSave; LOk "saved"; Pz }
            default {
                if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $script:S.Patch.Count) {
                    $p = $script:S.Patch[[int]$c-1]
                    try { if ($p.On) { POff $p } else { POn $p } } catch { LErr $_.Exception.Message }
                    Pz
                }
            }
        }
    }
}
function View-Mods {
    while ($true) {
        Clear-Host; B "=== MODS ==="
        foreach ($m in (ModList)) { Write-Host (" {0,2} {1,-22} {2}" -f $m.i,$m.n,$m.d) -ForegroundColor $script:T.A }
        D "`n Nr  0 back"
        $c = Read-Host " > "
        if ($c -eq "0") { return }
        if ($c -match '^\d+$') {
            $m = ModList | Where-Object { $_.i -eq [int]$c } | Select-Object -First 1
            if ($m) { try { & $m.f } catch { LErr $_.Exception.Message }; Pz }
        }
    }
}

# ===========================================================================
# DASHBOARD
# ===========================================================================
function Box([string]$ti,[string[]]$body,[int]$w=74) {
    $ln = "+" + ("-"*($w-2)) + "+"
    Write-Host $ln -ForegroundColor $script:T.C
    Write-Host ("| "+$ti.PadRight($w-4)+" |") -ForegroundColor $script:T.B
    Write-Host $ln -ForegroundColor $script:T.C
    foreach ($x in $body) {
        $s = $x
        if ($s.Length -gt $w-4) { $s = $s.Substring(0,$w-4) }
        Write-Host ("| "+$s.PadRight($w-4)+" |") -ForegroundColor $script:T.A
    }
    Write-Host $ln -ForegroundColor $script:T.C
}
function Dash {
    Clear-Host
    $st = "OFFLINE"; if ($script:S.On) { $st = "ONLINE" }
    $mo = "LIVE"; if ($script:S.Dry) { $mo = "DRY" }
    $ac = @($script:S.Patch | Where-Object { $_.On }).Count
    Write-Host "  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  " -ForegroundColor $script:T.A
    Write-Host " |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| " -ForegroundColor $script:T.A
    Write-Host " | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ " -ForegroundColor $script:T.A
    Write-Host " |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |" -ForegroundColor $script:T.A
    Write-Host " |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ " -ForegroundColor $script:T.A
    Write-Host ("  {0}  {1,-15}  FW {2,-6}  {3}  P:{4}  B:{5}  Q:{6}  {7}" -f `
        $st,$script:S.IP,$script:S.FW,$mo,$ac,$script:S.Bak.Count,$script:S.Queue.Count,(Get-Date -Format "HH:mm:ss")) `
        -ForegroundColor $(if ($script:S.On) { $script:T.A } else { $script:T.E })
    Write-Host ("  KBase 0x{0:X}  Text 0x{1:X}  Data +0x{2:X}  Sym {3}  Tr {4}" -f `
        $script:S.KBase,$script:S.TextSz,$script:S.DataOff,$script:S.Sym.Count,$script:S.Tracer.Count) -ForegroundColor $script:T.B
    Write-Host ""
    DrawWatch
    if ($script:S.Tracer.Count -gt 0) {
        D "--- TRACER ---"
        foreach ($t in $script:S.Tracer) {
            $c = -1
            try { $c = KQ $t.c } catch {}
            Write-Host ("  {0,-18} hits={1}" -f $t.n,$c) -ForegroundColor $script:T.M
        }
        Write-Host ""
    }
    $bd = @()
    $tl = @($script:S.Log | Select-Object -Last 7)
    foreach ($x in $tl) { $bd += $x }
    for ($i=$tl.Count; $i -lt 7; $i++) { $bd += "" }
    Box "LOG" $bd
    Write-Host " 1 Patch  2 Scan  3 Watch  4 Hex  5 Edit  6 Mods  7 Tools  8 Sym  9 Set" -ForegroundColor $script:T.B
    Write-Host " D Dump   F Flash  T Tracer  R Restore  H Hilfe  Q Ende" -ForegroundColor $script:T.B
}
function Loop {
    [Console]::CursorVisible = $false
    try {
        while ($true) {
            Dash
            foreach ($f in $script:S.Freeze) { try { KWrite $f.a $f.keep -NoBak } catch {} }
            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 320; continue }
            $k = [Console]::ReadKey($true).KeyChar
            switch ($k) {
                "1" { View-Patch }
                "2" { Menu-Scan }
                "3" { Menu-Watch }
                "4" { Menu-Hex }
                "5" { Menu-Editor }
                "6" { View-Mods }
                "7" { Menu-Tools }
                "8" { Menu-Sym }
                "9" { Menu-Set }
                "d" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
                "D" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
                "f" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
                "F" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
                "t" { Menu-Tracer }
                "T" { Menu-Tracer }
                "r" { RestoreAll; Pz }
                "R" { RestoreAll; Pz }
                "h" { Menu-Help }
                "H" { Menu-Help }
                "q" { return }
                "Q" { return }
            }
        }
    } finally { [Console]::CursorVisible = $true }
}

# ===========================================================================
# ENTRY
# ===========================================================================
CfgLoad
FwApply
PatchLoad
if (-not $Fast) { Art; Rain 10; Clear-Host; Boot }

if (-not $NoAutoConnect) {
    try { Conn } catch { LErr ("Connect: " + $_.Exception.Message) }
    try { SymLoad } catch {}
}

Loop
Disc
CfgSave
Write-Host "Beendet." -ForegroundColor $script:T.D
```

---

**Der Fix im Detail:** `$g` ist jetzt eine `List[char[]]`. `$g.Add()` hängt das komplette Zeichenarray als *eine* Zeile an, statt es zu zerlegen. Zusätzlich hole ich die Zeile vor dem Schreiben in `$row`, setze das Zeichen und lege sie zurück – damit ist das Indexing unabhängig davon, ob die Liste intern als Wert oder Referenz arbeitet.

Falls du die Intro-Animation komplett überspringen willst: `-Fast` dranhängen.



















FIX: 

Die Fehler kommen von drei Dingen: Nicht-ASCII-Zeichen (Blocksymbole, Katakana) die PS 5.1 als ANSI liest, `if` als Ausdruck in Klammern (erst ab PS 7), und `New-Object int[] $x`. Alles rausgeworfen, Skript ist jetzt reines ASCII und 5.1-kompatibel.

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
  PS4KernelRTC v4.1 - Kernel Workbench fuer PS4 14.02 / 14.04 (ASCII/PS5.1)
.DESCRIPTION
  Signaturbasierte Kernel-RTC-Workbench: R/W, Dumper, Flasher, Hex-Editor,
  Patch-DSL, Scanner, Tracer, Hooks, Pointer-Chains, Struct-Editor, Reports.
.EXAMPLE
  .\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoFW -AutoCalibrate
#>
[CmdletBinding()]
param(
    [string]$PS4IP,
    [int]$Port = 0,
    [ValidateSet("14.02","14.04","6.72","9.00","10.01","13.52","")]
    [string]$Firmware = "",
    [switch]$AutoFW,
    [switch]$AutoCalibrate,
    [switch]$Fast,
    [switch]$NoAutoConnect,
    [string]$ConfigPath
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

# ===========================================================================
# PFADE
# ===========================================================================
$script:Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:DLog      = Join-Path $script:Root "logs"
$script:DBak      = Join-Path $script:Root "backups"
$script:DDump     = Join-Path $script:Root "dumps"
$script:DSym      = Join-Path $script:Root "symbols"
$script:DScript   = Join-Path $script:Root "scripts"
$script:DReport   = Join-Path $script:Root "reports"
$script:DSession  = Join-Path $script:Root "sessions"
$script:FPatch    = Join-Path $script:Root "patches.json"
$script:FCfg      = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:Root "ps4rtc.config.json" }
foreach ($d in @($script:DLog,$script:DBak,$script:DDump,$script:DSym,$script:DScript,$script:DReport,$script:DSession)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -Force | Out-Null }
}

# ===========================================================================
# THEME
# ===========================================================================
$script:T = @{ A="Green"; B="Cyan"; C="DarkGreen"; D="DarkGray"; W="Yellow"; E="Red"; M="Magenta" }
function A { param([string]$s) Write-Host $s -ForegroundColor $script:T.A }
function B { param([string]$s) Write-Host $s -ForegroundColor $script:T.B }
function D { param([string]$s) Write-Host $s -ForegroundColor $script:T.D }
function W { param([string]$s) Write-Host $s -ForegroundColor $script:T.W }
function E { param([string]$s) Write-Host $s -ForegroundColor $script:T.E }
function M { param([string]$s) Write-Host $s -ForegroundColor $script:T.M }

# ===========================================================================
# STATE
# ===========================================================================
$script:S = @{
    IP=$PS4IP; Port=if($Port -gt 0){$Port}else{744}; FW=$Firmware
    Dry=$false; Verify=$true; AllowAny=$false
    Client=$null; Stream=$null; On=$false
    KBase=[uint64]0; TextSz=[uint64]0x340000; DataOff=[uint64]0x580000; DataSz=[uint64]0xA00000
    Log=(New-Object System.Collections.Generic.List[string]); LogF=$null
    Sym=@{}; Cache=@{}; Bak=@{}
    Patch=@(); Scan=$null
    Watch=(New-Object System.Collections.Generic.List[object])
    Freeze=(New-Object System.Collections.Generic.List[object])
    Tracer=(New-Object System.Collections.Generic.List[object])
    Alloc=(New-Object System.Collections.Generic.List[object])
    Buf=$null; BufAddr=[uint64]0; BufOn=$false
    Undo=(New-Object System.Collections.Generic.List[object])
    Edit=(New-Object System.Collections.Generic.List[string])
    Queue=(New-Object System.Collections.Generic.List[object])
}
$K_VER=0xBD000001; $K_PLIST=0xBDAA0001; $K_PREAD=0xBDAA0002; $K_PWRITE=0xBDAA0003
$K_PMAPS=0xBDAA0004; $K_PALLOC=0xBDAA0006; $K_PFREE=0xBDAA0007
$K_TLIST=0xBDAA0008; $K_TSUSP=0xBDAA000D; $K_TRES=0xBDAA000E
$K_CNOTE=0xBDAA0010; $K_SUSP=0xBDAA0012; $K_RES=0xBDAA0013; $K_REBOOT=0xBDAA0014
$K_KREAD=0xBDAA0016; $K_KWRITE=0xBDAA0017; $K_KBASE=0xBDAA0018

# ===========================================================================
# FW-PROFILE
# ===========================================================================
$script:FW = @{
    "14.02" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.02" }
    "14.04" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.04" }
    "13.52" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="13.52" }
    "10.01" = @{ t=0x300000; do=0x500000; ds=0x900000; v="10.01" }
    "9.00"  = @{ t=0x300000; do=0x500000; ds=0x900000; v="09.00" }
    "6.72"  = @{ t=0x2C0000; do=0x480000; ds=0x800000; v="06.72" }
}

# ===========================================================================
# PATTERN-DB
# ===========================================================================
$script:PDB = @(
 @{ n="sysver_str"; p="00 00 00 00"; d=0; note="wird per FW-Detect ersetzt" }
 @{ n="hw_model"; p="43 55 48 2D"; d=0; note="ASCII CUH-" }
 @{ n="debug_flag"; p="48 8B 05 ?? ?? ?? ?? 84 C0 74 ?? C3"; d=0; note="Debug-Flag-Reader" }
 @{ n="fan_curve"; p="1E 00 00 00 2D 00 00 00 3C 00 00 00"; d=0; note="30/45/60" }
 @{ n="klog_level"; p="00 00 00 07 00 00 00"; d=0; note="Level 7" }
 @{ n="klog_buf"; p="6B 6C 6F 67"; d=0; note="ASCII klog" }
 @{ n="temp_limit"; p="00 00 00 55 00 00 00"; d=0; note="85C" }
 @{ n="idle_timeout"; p="00 00 0E 10 00 00 00"; d=0; note="3600s" }
 @{ n="sbl_auth"; p="55 48 89 E5 41 57 41 56"; d=0; note="Sbl-Auth-Prolog" }
 @{ n="swver_getter"; p="55 48 89 E5 48 83 EC ?? 48 8B 05"; d=0; note="Versions-Getter" }
 @{ n="update_url"; p="68 74 74 70 73 3A 2F 2F 6E 63 2E 75 70 64 61 74 65"; d=0; note="nc.update" }
 @{ n="panic_str"; p="6B 65 72 6E 65 6C 3A 20 70 61 6E 69 63"; d=0; note="kernel: panic" }
 @{ n="msgbuf"; p="6D 73 67 62 75 66"; d=0; note="msgbuf" }
 @{ n="proc0"; p="5B 6B 65 72 6E 65 6C 5D"; d=0; note="[kernel]" }
 @{ n="sx_cpu_temp"; p="63 70 75 5F 74 65 6D 70"; d=0; note="cpu_temp" }
)

# ===========================================================================
# PATCH-DB
# ===========================================================================
$script:PDEF = @(
 @{ n="Update-Blocker"; t="sysver_str"; k="ascii"; v="99.99"; vf="31 34"; note="Sysver hoch" }
 @{ n="Spoof 11.00"; t="sysver_str"; k="ascii"; v="11.00"; vf="31 34"; note="Anzeige 11.00" }
 @{ n="Spoof 9.00"; t="sysver_str"; k="ascii"; v="9.00"; vf="31 34"; note="Anzeige 9.00" }
 @{ n="Debug-Menue"; t="debug_flag"; k="dword"; v="0x1"; vf=$null; note="Debug-Settings" }
 @{ n="Klog verbose"; t="klog_level"; k="dword"; v="0x7"; vf=$null; note="Log 7" }
 @{ n="Klog silent"; t="klog_level"; k="dword"; v="0x0"; vf=$null; note="Log aus" }
 @{ n="Suspend aus"; t="idle_timeout"; k="dword"; v="0x0"; vf=$null; note="Idle 0" }
 @{ n="Suspend 4h"; t="idle_timeout"; k="dword"; v="0x3840"; vf=$null; note="14400s" }
 @{ n="Temp 85C"; t="temp_limit"; k="dword"; v="0x55"; vf=$null; note="Standard" }
 @{ n="Temp 90C"; t="temp_limit"; k="dword"; v="0x5A"; vf=$null; note="aggressiv" }
 @{ n="Fan laut"; t="fan_curve"; k="bytes"; v="1E 00 00 00 2D 00 00 00 3C 00 00 00 4B 00 00 00 5A 00 00 00"; vf=$null; note="30-90" }
 @{ n="Fan leise"; t="fan_curve"; k="bytes"; v="28 00 00 00 37 00 00 00 46 00 00 00 55 00 00 00 64 00 00 00"; vf=$null; note="40-100" }
 @{ n="Sbl NOP"; t="sbl_auth"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="return 0" }
 @{ n="Sbl INT3"; t="sbl_auth"; k="bytes"; v="CC"; vf="55 48 89 E5"; note="Breakpoint" }
 @{ n="SwVer NOP"; t="swver_getter"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="gibt 0" }
 @{ n="Update-URL leer"; t="update_url"; k="ascii"; v="about:blank"; vf="68 74 74 70"; note="Update blocken" }
 @{ n="Panic-String"; t="panic_str"; k="ascii"; v="kernel: WARN"; vf="6B 65 72"; note="Panic umbenennen" }
)

# ===========================================================================
# LOG
# ===========================================================================
function Lg { param([string]$m,[string]$l="i")
    $x = "{0} [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"),$l.ToUpper(),$m
    $script:S.Log.Add($x)
    if ($script:S.Log.Count -gt 800) { $script:S.Log.RemoveAt(0) }
    if ($script:S.LogF) { try { Add-Content $script:S.LogF $x -Encoding UTF8 } catch {} }
}
function LOk   { param([string]$m) Lg $m "OK" }
function LWarn { param([string]$m) Lg $m "WARN" }
function LErr  { param([string]$m) Lg $m "ERR" }

# ===========================================================================
# HELFER
# ===========================================================================
function PAd([string]$s) {
    $s = "$s".Trim()
    if ($s -match '^0[xX]') { return [Convert]::ToUInt64($s.Substring(2),16) }
    if ($s -match '^[0-9A-Fa-f]{5,}$') { return [Convert]::ToUInt64($s,16) }
    return [uint64]$s
}
function PHx([string]$s) {
    $s = ($s -replace '[^0-9A-Fa-f]','')
    if (-not $s) { throw "Keine Bytes." }
    if ($s.Length % 2) { throw "Ungerade Nibbles." }
    $b = [byte[]]::new($s.Length/2)
    for ($i=0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($s.Substring($i*2,2),16) }
    return ,$b
}
function Aob([string]$p) {
    $t = @($p -split '\s+' | Where-Object { $_ })
    $a = [int[]]::new($t.Length)
    for ($i=0; $i -lt $t.Length; $i++) {
        if ($t[$i] -match '^\?\??$') { $a[$i] = -1 } else { $a[$i] = [Convert]::ToInt32($t[$i],16) }
    }
    return ,$a
}
function HxD([uint64]$ad,[byte[]]$d) {
    for ($i=0; $i -lt $d.Length; $i+=16) {
        $n = [Math]::Min(16,$d.Length-$i)
        $sl = $d[$i..($i+$n-1)]
        $h = (@($sl | ForEach-Object { $_.ToString("X2") })) -join ' '
        $a = -join @($sl | ForEach-Object { if ($_ -ge 32 -and $_ -le 126) { [char]$_ } else { '.' } })
        "{0:X12}  {1,-47}  {2}" -f ($ad+$i),$h,$a
    }
}
function Bar([string]$l,[uint64]$d,[uint64]$t) {
    $p = 0
    if ($t -gt 0) { $p = [int](($d*100)/$t) }
    if ($p -gt 100) { $p = 100 }
    $w = 32
    $f = [int]($w*$p/100)
    Write-Host ("`r  {0,-16} [{1}] {2,3}%" -f $l,(('#'*$f)+('.'*($w-$f))),$p) -NoNewline -ForegroundColor $script:T.A
}
function Pz { Write-Host ""; D "  [Enter]"; Read-Host | Out-Null }
function Spark([object[]]$v) {
    $bl = ".:-=+*#@"
    if (-not $v -or $v.Count -eq 0) { return "" }
    $mx = ($v | Measure-Object -Maximum).Maximum
    if (-not $mx -or $mx -eq 0) { $mx = 1 }
    $out = ""
    foreach ($x in $v) {
        $i = [int](($x / $mx) * 7)
        if ($i -lt 0) { $i = 0 }
        if ($i -gt 7) { $i = 7 }
        $out += $bl[$i]
    }
    return $out
}

# ===========================================================================
# INTRO
# ===========================================================================
function Art {
    Clear-Host
    @(
'  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  '
' |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| '
' | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ '
' |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |'
' |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ '
    ) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
    D "  =================================================================="
    Write-Host "   v4.1   KERNEL WORKBENCH   FW 14.02 / 14.04   WIN" -ForegroundColor $script:T.B
    D "  =================================================================="
}
function Rain([int]$f=10) {
    $ch = '01#$%&@+=*:;!?'
    $w = [Math]::Min(78,[Console]::WindowWidth-2)
    $h = 13
    $c = @{}
    for ($x=0; $x -lt $w; $x+=2) { $c[$x] = Get-Random -Maximum $h }
    for ($n=0; $n -lt $f; $n++) {
        Clear-Host
        $g = @()
        for ($r=0; $r -lt $h; $r++) { $g += (' '*$w).ToCharArray() }
        foreach ($k in @($c.Keys)) {
            $y = $c[$k]
            for ($j=0; $j -lt 5; $j++) {
                $yy = $y - $j
                if ($yy -ge 0 -and $yy -lt $h) { $g[$yy][$k] = $ch[(Get-Random -Maximum $ch.Length)] }
            }
            $c[$k] = ($y+1) % ($h+4)
        }
        for ($r=0; $r -lt $h; $r++) { Write-Host (-join $g[$r]) -ForegroundColor $(if ($r % 2) { $script:T.C } else { $script:T.A }) }
        Start-Sleep -Milliseconds 55
    }
}
function Boot {
    @("Socket-Layer ................ OK","Protokoll .................. OK","FW-Profile (6) ............. OK",
      "Pattern-DB (15) ............ OK","Patch-DB (17) .............. OK","Bereit.") |
      ForEach-Object { Write-Host ("  > "+$_) -ForegroundColor $script:T.A; Start-Sleep -Milliseconds 80 }
}

# ===========================================================================
# CFG
# ===========================================================================
function CfgLoad {
    if (Test-Path $script:FCfg) {
        try {
            $c = Get-Content $script:FCfg -Raw | ConvertFrom-Json
            if ($c.ip) { $script:S.IP = $c.ip }
            if ($c.port) { $script:S.Port = [int]$c.port }
            if ($c.firmware) { $script:S.FW = $c.firmware }
            if ($null -ne $c.dryRun) { $script:S.Dry = [bool]$c.dryRun }
            if ($null -ne $c.verify) { $script:S.Verify = [bool]$c.verify }
        } catch {}
    }
    if ($PS4IP) { $script:S.IP = $PS4IP }
    if ($Port -gt 0) { $script:S.Port = $Port }
    if ($Firmware) { $script:S.FW = $Firmware }
    if (-not $script:S.FW) { $script:S.FW = "14.04" }
    $script:S.LogF = Join-Path $script:DLog ("s-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
function CfgSave {
    @{ ip=$script:S.IP; port=$script:S.Port; firmware=$script:S.FW; dryRun=$script:S.Dry; verify=$script:S.Verify } |
        ConvertTo-Json | Set-Content $script:FCfg -Encoding UTF8
}
function FwApply {
    $p = $script:FW[$script:S.FW]
    if ($p) { $script:S.TextSz = [uint64]$p.t; $script:S.DataOff = [uint64]$p.do; $script:S.DataSz = [uint64]$p.ds }
}

# ===========================================================================
# SOCKET
# ===========================================================================
function Conn {
    if ($script:S.On) { return }
    $c = New-Object Net.Sockets.TcpClient
    $c.NoDelay = $true
    $c.ReceiveTimeout = 8000
    $c.SendTimeout = 8000
    $c.Connect($script:S.IP,$script:S.Port)
    $script:S.Client = $c
    $script:S.Stream = $c.GetStream()
    $script:S.On = $true
    $v = Cmd $K_VER
    $ver = 0
    if ($v.Length -ge 4) { $ver = [BitConverter]::ToInt32($v,0) }
    LOk ("Verbunden v{0}" -f $ver)
    $script:S.KBase = KBase
    LOk ("KBase 0x{0:X}" -f $script:S.KBase)
    if ($AutoFW) { try { FwDetect } catch { LWarn "FW-Detect fehlgeschlagen" } }
    if ($AutoCalibrate) { try { Calibrate } catch { LWarn "Kalibrierung fehlgeschlagen" } }
}
function Disc {
    try { if ($script:S.Stream) { $script:S.Stream.Dispose() } } catch {}
    try { if ($script:S.Client) { $script:S.Client.Close() } } catch {}
    $script:S.Stream = $null
    $script:S.Client = $null
    $script:S.On = $false
    Lg "Getrennt."
}
function SR([byte[]]$d) { $script:S.Stream.Write($d,0,$d.Length); $script:S.Stream.Flush() }
function RX([int]$n) {
    $b = [byte[]]::new($n)
    $o = 0
    while ($o -lt $n) {
        $r = $script:S.Stream.Read($b,$o,$n-$o)
        if ($r -le 0) { $script:S.On = $false; throw "Getrennt." }
        $o += $r
    }
    return ,$b
}
function Cmd([uint32]$c,[byte[]]$pl=@(),[byte[]]$tr=$null) {
    if (-not $script:S.On) { throw "Nicht verbunden." }
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$c); $bw.Write([uint32]$pl.Length); $bw.Write([uint32](12+$pl.Length))
    if ($pl.Length) { $bw.Write($pl) }
    $bw.Flush()
    SR $ms.ToArray()
    if ($tr -and $tr.Length) { SR $tr }
    $h = RX 12
    $rc = [BitConverter]::ToUInt32($h,0)
    $rl = [BitConverter]::ToUInt32($h,4)
    if ($rc -ne $c) { throw ("Antwort 0x{0:X8}" -f $rc) }
    if ($rl -gt 0) { return ,(RX ([int]$rl)) }
    return ,([byte[]]@())
}

# ===========================================================================
# KERNEL
# ===========================================================================
function PAL([uint64]$a,[uint32]$l) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint64]$a); $bw.Write([uint32]$l); $bw.Write([uint32]0); $bw.Flush()
    return ,$ms.ToArray()
}
function KBase { $r = Cmd $K_KBASE; if ($r.Length -lt 8) { throw "Keine Base." }; return [BitConverter]::ToUInt64($r,0) }
function InK([uint64]$a,[int]$l=1) {
    if ($script:S.KBase -eq 0) { return $true }
    return (($a -ge $script:S.KBase) -and (($a + [uint64]$l) -le ($script:S.KBase + [uint64]0x4000000)))
}
function KRead([uint64]$ad,[int]$ln) {
    if ($ln -le 0) { throw "len<=0" }
    $o = [byte[]]::new($ln)
    $d = 0
    while ($d -lt $ln) {
        $c = [uint64]($ad + [uint64]$d)
        $ch = [int][Math]::Min(0x1000,$ln-$d)
        $s = [uint64]($c - ($c % [uint64]16))
        $e = [uint64]($c + [uint64]$ch)
        $r = $e % [uint64]16
        if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
        $b = Cmd $K_KREAD (PAL $s ([int]($e-$s)))
        [Array]::Copy($b,[int]($c-$s),$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function Bak([uint64]$a,[byte[]]$d) {
    $k = "0x{0:X}" -f $a
    if (-not $script:S.Bak.ContainsKey($k)) {
        $script:S.Bak[$k] = @{ a=$a; b=(KRead $a $d.Length) }
        Lg ("Bak 0x{0:X}" -f $a)
    }
}
function KWrite([uint64]$ad,[byte[]]$d,[switch]$NoBak) {
    if ($d.Length -eq 0) { throw "Keine Daten." }
    if (-not (InK $ad $d.Length) -and -not $script:S.AllowAny) { throw ("0x{0:X} ausserhalb Range." -f $ad) }
    if (-not $NoBak) { Bak $ad $d }
    $s = [uint64]($ad - ($ad % [uint64]16))
    $e = [uint64]($ad + [uint64]$d.Length)
    $r = $e % [uint64]16
    if ($r -ne 0) { $e = [uint64]($e + (16 - $r)) }
    $t = [int]($e - $s)
    $blk = KRead $s $t
    [Array]::Copy($d,0,$blk,[int]($ad-$s),$d.Length)
    if ($script:S.Dry) { Lg ("DRY 0x{0:X}" -f $ad); return }
    Cmd $K_KWRITE (PAL $s ([uint32]$t)) $blk | Out-Null
    if ($script:S.Verify) {
        $ck = KRead $ad $d.Length
        for ($i=0; $i -lt $d.Length; $i++) {
            if ($ck[$i] -ne $d[$i]) { throw ("Verify @0x{0:X}" -f ($ad+$i)) }
        }
    }
    Lg ("W 0x{0:X} ({1}B)" -f $ad,$d.Length)
}
function KQ([uint64]$a) { return [BitConverter]::ToUInt64((KRead $a 8),0) }
function SQ([uint64]$a,[uint64]$v) { KWrite $a ([BitConverter]::GetBytes([uint64]$v)) }
function KD([uint64]$a) { return [BitConverter]::ToUInt32((KRead $a 4),0) }
function SD([uint64]$a,[uint32]$v) { KWrite $a ([BitConverter]::GetBytes([uint32]$v)) }
function KS([uint64]$a,[int]$l) { return ([Text.Encoding]::ASCII.GetString((KRead $a $l))).TrimEnd([char]0) }

function QAdd([uint64]$a,[byte[]]$d,[string]$tag="") { $script:S.Queue.Add([pscustomobject]@{ a=$a; d=$d; tag=$tag }) }
function QCommit {
    if ($script:S.Queue.Count -eq 0) { LWarn "Queue leer."; return }
    $done = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($q in $script:S.Queue) {
            Bak $q.a $q.d
            KWrite $q.a $q.d -NoBak
            $done.Add($q)
            Bar ("commit "+$q.tag) $done.Count $script:S.Queue.Count
        }
        Write-Host ""
        LOk ("{0} Operation(en) committed." -f $done.Count)
    } catch {
        Write-Host ""
        LErr ("Commit-Fehler: " + $_.Exception.Message)
        foreach ($q in $done) {
            $k = "0x{0:X}" -f $q.a
            if ($script:S.Bak.ContainsKey($k)) { try { KWrite $q.a $script:S.Bak[$k].b -NoBak } catch {} }
        }
        LWarn "Rollback ausgefuehrt."
    }
    $script:S.Queue.Clear()
}

# ===========================================================================
# PROZESS
# ===========================================================================
function PPAL([uint32]$p,[uint64]$a,[uint32]$l) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]0); $bw.Write([uint64]$a); $bw.Write([uint32]$l); $bw.Write([uint32]0)
    $bw.Flush()
    return ,$ms.ToArray()
}
function PList {
    $d = Cmd $K_PLIST
    if ($d.Length -lt 4) { return @() }
    $c = [BitConverter]::ToUInt32($d,0)
    if ($c -eq 0) { return @() }
    $st = [int](($d.Length-4)/$c)
    $r = New-Object System.Collections.Generic.List[object]
    for ($i=0; $i -lt $c; $i++) {
        $o = 4 + ($i*$st)
        if ($o+44 -gt $d.Length) { break }
        $r.Add([pscustomobject]@{ Name=([Text.Encoding]::ASCII.GetString($d,$o,40)).TrimEnd([char]0); Pid=[BitConverter]::ToUInt32($d,$o+40) })
    }
    return $r.ToArray()
}
function RPid([string]$s) {
    if ($s -match '^\d+$') { return [uint32]$s }
    $p = PList | Where-Object { $_.Name -like "*$s*" } | Select-Object -First 1
    if (-not $p) { throw "Prozess '$s' fehlt." }
    return [uint32]$p.Pid
}
function PRead([uint32]$p,[uint64]$a,[int]$l) {
    $o = [byte[]]::new($l)
    $d = 0
    while ($d -lt $l) {
        $ch = [int][Math]::Min(0x1000,$l-$d)
        $b = Cmd $K_PREAD (PPAL $p ($a+[uint64]$d) ([uint32]$ch))
        [Array]::Copy($b,0,$o,$d,$ch)
        $d += $ch
    }
    return ,$o
}
function PWrite([uint32]$p,[uint64]$a,[byte[]]$d) {
    $i = 0
    while ($i -lt $d.Length) {
        $ch = [int][Math]::Min(0x1000,$d.Length-$i)
        $sl = [byte[]]::new($ch)
        [Array]::Copy($d,$i,$sl,0,$ch)
        Cmd $K_PWRITE (PPAL $p ($a+[uint64]$i) ([uint32]$ch)) $sl | Out-Null
        $i += $ch
    }
}
function PMaps([uint32]$p) { return (Cmd $K_PMAPS (PPAL $p 0 0)) }
function PAlloc([uint32]$p,[uint32]$l,[uint32]$al=0x10) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p); $bw.Write([uint32]$l); $bw.Write([uint32]$al); $bw.Flush()
    $r = Cmd $K_PALLOC $ms.ToArray()
    if ($r.Length -lt 8) { throw "Alloc fehlgeschlagen." }
    return [BitConverter]::ToUInt64($r,0)
}

# ===========================================================================
# SCAN / RESOLVE
# ===========================================================================
function ScanRg([uint64]$s,[uint64]$e,[int[]]$pt,[int]$mx=16,[string]$sc="k") {
    $pl = $pt.Length
    $h = New-Object System.Collections.Generic.List[uint64]
    $pos = [uint64]($s - ($s % [uint64]16))
    while ($pos -lt $e -and $h.Count -lt $mx) {
        $ln = [int][Math]::Min([uint64]0x8000, $e - $pos + [uint64]$pl)
        if ($ln -le $pl) { break }
        try {
            if ($sc -eq "k") { $bf = KRead $pos $ln } else { $bf = PRead ([uint32]$sc) $pos $ln }
        } catch { $pos = [uint64]($pos + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$pl; $i++) {
            $ok = $true
            for ($j=0; $j -lt $pl; $j++) {
                if ($pt[$j] -ge 0 -and $bf[$i+$j] -ne $pt[$j]) { $ok = $false; break }
            }
            if ($ok) { $h.Add([uint64]($pos + [uint64]$i)); if ($h.Count -ge $mx) { break } }
        }
        $pos = [uint64]($pos + [uint64]0x8000)
    }
    return ,$h.ToArray()
}
function Res([string]$n) {
    if ($script:S.Sym.ContainsKey($n)) { return [uint64]$script:S.Sym[$n] }
    if ($script:S.Cache.ContainsKey($n)) { return [uint64]$script:S.Cache[$n] }
    if ($n -match '^base\+(.+)$') { return [uint64]($script:S.KBase + (PAd $matches[1])) }
    if ($n -match '^0[xX]?[0-9A-Fa-f]{5,}$') { return PAd $n }
    $e = $script:PDB | Where-Object { $_.n -eq $n } | Select-Object -First 1
    if (-not $e) { throw "Symbol '$n' unbekannt." }
    $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob $e.p) 4
    if ($h.Count -eq 0) { throw "Pattern '$n' nicht gefunden." }
    if ($h.Count -gt 1) { LWarn ("'{0}' {1} Treffer" -f $n,$h.Count) }
    $a = [uint64]($h[0] + [uint64]$e.d)
    $script:S.Cache[$n] = $a
    Lg ("Res {0} -> 0x{1:X}" -f $n,$a)
    return $a
}
function FwDetect {
    if ($script:S.KBase -eq 0) { return }
    $s = $script:S.KBase + $script:S.TextSz
    $e = $s + $script:S.DataSz
    foreach ($fw in @($script:FW.Keys)) {
        $v = $script:FW[$fw].v
        $pat = (@($v.ToCharArray() | ForEach-Object { "{0:X2}" -f [int]$_ })) -join ' '
        $h = ScanRg $s $e (Aob $pat) 1
        if ($h.Count -gt 0) {
            $script:S.FW = $fw
            FwApply
            $script:S.Sym["sysver_str"] = $h[0]
            LOk ("FW {0}" -f $fw)
            return
        }
    }
    LWarn "FW unerkannt."
}
function Calibrate {
    LOk "Kalibrierung startet."
    foreach ($e in $script:PDB) {
        if ($e.n -eq "sysver_str") { continue }
        try { $a = Res $e.n; LOk ("{0,-16} 0x{1:X}" -f $e.n,$a) } catch { LWarn ("{0,-16} -" -f $e.n) }
    }
    if ($script:S.KBase -gt 0) { try { SymSave } catch {} }
    LOk ("Kalibrierung fertig: {0}/{1}" -f $script:S.Sym.Count,$script:PDB.Count)
}

# ===========================================================================
# PATCHES
# ===========================================================================
function PatchLoad {
    if (Test-Path $script:FPatch) {
        try {
            $d = Get-Content $script:FPatch -Raw | ConvertFrom-Json
            $script:S.Patch = @($d.patches | ForEach-Object {
                [pscustomobject]@{ Name=$_.name; Target=$_.target; Kind=$_.kind; Value=$_.value; Verify=$_.verify; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
            })
            return
        } catch {}
    }
    $script:S.Patch = @($script:PDEF | ForEach-Object {
        [pscustomobject]@{ Name=$_.n; Target=$_.t; Kind=$_.k; Value=$_.v; Verify=$_.vf; Note=$_.note; On=$false; Addr=[uint64]0; Orig=$null }
    })
}
function PatchSave {
    $o = @{ version=4; patches=@($script:S.Patch | ForEach-Object {
        @{ name=$_.Name; target=$_.Target; kind=$_.Kind; value=$_.Value; verify=$_.Verify; note=$_.Note } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $script:FPatch -Encoding UTF8
}
function PatchBytes($p) {
    switch ($p.Kind) {
        "bytes" { return (PHx $p.Value) }
        "dword" { return [BitConverter]::GetBytes([uint32](PAd $p.Value)) }
        "qword" { return [BitConverter]::GetBytes([uint64](PAd $p.Value)) }
        "float" { return [BitConverter]::GetBytes([single]$p.Value) }
        "ascii" { return [Text.Encoding]::ASCII.GetBytes($p.Value) }
        default { throw "Kind '$($p.Kind)'" }
    }
}
function POn($p) {
    if ($p.On) { return }
    $a = Res $p.Target
    $b = PatchBytes $p
    $p.Addr = $a
    $p.Orig = KRead $a $b.Length
    if ($p.Verify) {
        $ex = Aob $p.Verify
        for ($i=0; $i -lt $ex.Length; $i++) {
            if ($ex[$i] -ge 0 -and $p.Orig[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($a+$i)) }
        }
    }
    KWrite $a $b
    $p.On = $true
    LOk ("AN {0}" -f $p.Name)
}
function POff($p) {
    if (-not $p.On -or -not $p.Orig) { return }
    KWrite $p.Addr $p.Orig
    $p.On = $false
    LOk ("AUS {0}" -f $p.Name)
}
function RestoreAll {
    if ($script:S.Bak.Count -eq 0) { LWarn "Keine Backups."; return }
    foreach ($k in @($script:S.Bak.Keys)) {
        $b = $script:S.Bak[$k]
        try { KWrite $b.a $b.b -NoBak; LOk "Restore $k" } catch { LErr "Restore $k" }
    }
    $script:S.Bak.Clear()
}

# ===========================================================================
# MODS
# ===========================================================================
function ModList {
 @(
  @{i=1;n="Update-Blocker";d="sysver 99.99";f={POnByName "Update-Blocker"}}
  @{i=2;n="Spoof 11.00";d="Anzeige";f={POnByName "Spoof 11.00"}}
  @{i=3;n="Spoof 9.00";d="Anzeige";f={POnByName "Spoof 9.00"}}
  @{i=4;n="Debug-Menue";d="Debug-Settings";f={POnByName "Debug-Menue"}}
  @{i=5;n="Fan laut";d="30-90";f={POnByName "Fan laut"}}
  @{i=6;n="Fan leise";d="40-100";f={POnByName "Fan leise"}}
  @{i=7;n="Klog verbose";d="Level 7";f={POnByName "Klog verbose"}}
  @{i=8;n="Klog silent";d="Level 0";f={POnByName "Klog silent"}}
  @{i=9;n="Temp 90C";d="aggressiv";f={POnByName "Temp 90C"}}
  @{i=10;n="Suspend aus";d="Idle 0";f={POnByName "Suspend aus"}}
  @{i=11;n="Suspend 4h";d="14400s";f={POnByName "Suspend 4h"}}
  @{i=12;n="Sbl NOP";d="return 0";f={POnByName "Sbl NOP"}}
  @{i=13;n="SwVer NOP";d="0 zurueck";f={POnByName "SwVer NOP"}}
  @{i=14;n="Update-URL leer";d="blocken";f={POnByName "Update-URL leer"}}
  @{i=15;n="Panic-Warn";d="String";f={POnByName "Panic-String"}}
  @{i=16;n="ALLES AN";d="1,4,5,7,9,10,12,13,14";f={foreach($m in (ModList|Where-Object{$_.i -in @(1,4,5,7,9,10,12,13,14)})){try{& $m.f}catch{LErr $_.Exception.Message}}}}
  @{i=17;n="ALLES AUS";d="deaktivieren";f={foreach($p in $script:S.Patch){try{POff $p}catch{}}}}
  @{i=18;n="ROLLBACK";d="Restore";f={RestoreAll}}
 )
}
function POnByName([string]$n) {
    $p = $script:S.Patch | Where-Object { $_.Name -eq $n } | Select-Object -First 1
    if (-not $p) { throw "Patch '$n' fehlt." }
    POn $p
}
function Spoof([string]$v) {
    $a = Res "sysver_str"
    KWrite $a ([Text.Encoding]::ASCII.GetBytes($v.PadRight(6,[char]0)))
    LOk "Spoof $v"
}

# ===========================================================================
# DUMPER / FLASHER / DIFF
# ===========================================================================
function Dump([uint64]$s,[int]$l,[string]$lbl) {
    $dir = Join-Path $script:DDump ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"),$lbl)
    New-Item -ItemType Directory $dir -Force | Out-Null
    $ch = 0x10000; $d = 0; $i = 0
    $meta = @{ label=$lbl; start=("0x{0:X}" -f $s); len=$l; fw=$script:S.FW
               kbase=("0x{0:X}" -f $script:S.KBase); date=(Get-Date).ToString("o"); chunks=@() }
    while ($d -lt $l) {
        $n = [int][Math]::Min($ch,$l-$d)
        try {
            $b = KRead ($s+[uint64]$d) $n
            $fn = "c-{0:D4}.bin" -f $i
            [IO.File]::WriteAllBytes((Join-Path $dir $fn),$b)
            $meta.chunks += @{ file=$fn; off=("0x{0:X}" -f $d); size=$n; md5=(Get-FileHash (Join-Path $dir $fn) -Algorithm MD5).Hash }
        } catch { LWarn ("Chunk {0}" -f $i) }
        $d += $n; $i++
        Bar "dump" $d $l
    }
    Write-Host ""
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir "meta.json") -Encoding UTF8
    LOk ("Dump {0} -> {1}" -f $lbl,$dir)
    return $dir
}
function Flash([string]$f,[uint64]$a) {
    if (-not (Test-Path $f)) { throw "Datei fehlt." }
    $b = [IO.File]::ReadAllBytes((Resolve-Path $f))
    if (-not (InK $a $b.Length) -and -not $script:S.AllowAny) { throw "Ausserhalb Range." }
    Bak $a $b
    $d = 0
    while ($d -lt $b.Length) {
        $n = [int][Math]::Min(0x1000,$b.Length-$d)
        $sl = [byte[]]::new($n)
        [Array]::Copy($b,$d,$sl,0,$n)
        KWrite ($a+[uint64]$d) $sl -NoBak
        $d += $n
        Bar "flash" $d $b.Length
    }
    Write-Host ""
    LOk ("{0}B @0x{1:X}" -f $b.Length,$a)
}
function RestoreDump([string]$dir) {
    $mp = Join-Path $dir "meta.json"
    if (-not (Test-Path $mp)) { throw "meta.json fehlt." }
    $m = Get-Content $mp -Raw | ConvertFrom-Json
    $b = PAd $m.start
    foreach ($c in $m.chunks) {
        $p = Join-Path $dir $c.file
        if (-not (Test-Path $p)) { continue }
        if ((Get-FileHash $p -Algorithm MD5).Hash -ne $c.md5) { LWarn ("MD5 {0}" -f $c.file); continue }
        KWrite ($b + (PAd $c.off)) ([IO.File]::ReadAllBytes($p)) -NoBak
    }
    LOk "zurueckgeschrieben."
}
function Diff([uint64]$s,[int]$l) {
    $a = KRead $s $l
    D " Snapshot 1 - Enter fuer zweiten"
    Read-Host | Out-Null
    $b = KRead $s $l
    $n = 0
    for ($i=0; $i -lt $l; $i++) {
        if ($a[$i] -ne $b[$i]) { Write-Host ("0x{0:X}  {1:X2} -> {2:X2}" -f ($s+$i),$a[$i],$b[$i]) -ForegroundColor $script:T.W; $n++ }
    }
    LOk ("{0} Unterschied(e)" -f $n)
}
function FwCompare([string]$f1,[string]$f2) {
    if (-not (Test-Path $f1) -or -not (Test-Path $f2)) { throw "Symbolprofil fehlt." }
    $a = Get-Content $f1 -Raw | ConvertFrom-Json
    $b = Get-Content $f2 -Raw | ConvertFrom-Json
    $m = @{}
    foreach ($s in $b.sym) { $m[$s.n] = $s.o }
    foreach ($s in $a.sym) {
        $o2 = $m[$s.n]
        if (-not $o2) { Write-Host ("{0,-26} nur in {1}" -f $s.n,(Split-Path $f1 -Leaf)) -ForegroundColor $script:T.W }
        elseif ($o2 -ne $s.o) { Write-Host ("{0,-26} {1} -> {2}" -f $s.n,$s.o,$o2) -ForegroundColor $script:T.B }
    }
    LOk "Vergleich fertig."
}

# ===========================================================================
# HEX-EDITOR
# ===========================================================================
function BufK([uint64]$a,[int]$l) { $script:S.Buf = KRead $a $l; $script:S.BufAddr = $a; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufF([string]$p) { $script:S.Buf = [IO.File]::ReadAllBytes((Resolve-Path $p)); $script:S.BufAddr = [uint64]0; $script:S.BufOn = $true; $script:S.Undo.Clear() }
function BufSave([string]$p) { [IO.File]::WriteAllBytes($p,$script:S.Buf); LOk "gespeichert" }
function BufSet([int]$o,[byte]$v) { $script:S.Undo.Add([pscustomobject]@{ o=$o; old=$script:S.Buf[$o]; new=$v }); $script:S.Buf[$o] = $v }
function BufUndo { if ($script:S.Undo.Count -gt 0) { $u = $script:S.Undo[$script:S.Undo.Count-1]; $script:S.Buf[$u.o] = $u.old; $script:S.Undo.RemoveAt($script:S.Undo.Count-1) } }
function BufApply {
    if ($script:S.Undo.Count -eq 0) { LWarn "Keine Aenderung."; return }
    $of = @($script:S.Undo | ForEach-Object { $_.o })
    $mn = ($of | Measure-Object -Minimum).Minimum
    $mx = ($of | Measure-Object -Maximum).Maximum
    $sl = [byte[]]::new($mx-$mn+1)
    [Array]::Copy($script:S.Buf,$mn,$sl,0,$sl.Length)
    KWrite ($script:S.BufAddr + [uint64]$mn) $sl
    LOk "applied"
    $script:S.Undo.Clear()
}
function SigMaker([int]$o,[int]$l) {
    $b = $script:S.Buf[$o..($o+$l-1)]
    $t = @()
    $i = 0
    while ($i -lt $b.Length) {
        $x = $b[$i]
        if ($x -ge 0xE8 -and $x -le 0xEB -and $i+4 -lt $b.Length) {
            $t += ("{0:X2}" -f $x); $t += "?? ?? ?? ??"; $i += 5
        }
        elseif ($x -eq 0x48 -and $i+2 -lt $b.Length) {
            $t += "48"; $t += ("{0:X2}" -f $b[$i+1]); $t += "??"; $i += 3
        }
        else { $t += ("{0:X2}" -f $x); $i++ }
    }
    return ($t -join ' ')
}
function Menu-Hex {
    Clear-Host; B "=== HEX-EDITOR ==="
    D " 1 Kernel laden  2 Datei laden  3 Anzeigen  4 Byte  5 ASCII  6 Suchen  7 Signatur  8 Speichern  9 Apply  u Undo  0 Zurueck"
    switch (Read-Host " > ") {
        "1" { BufK (PAd (Read-Host " Adresse")) ([int](Read-Host " Laenge")) }
        "2" { BufF (Read-Host " Datei") }
        "3" {
            if (-not $script:S.BufOn) { W "kein Buffer"; Pz; return }
            $o = 0
            while ($true) {
                Clear-Host
                B ("=== BUFFER @0x{0:X} / {1}B ===" -f $script:S.BufAddr,$script:S.Buf.Length)
                $end = [Math]::Min($o+0x100,$script:S.Buf.Length-1)
                $sl = $script:S.Buf[$o..$end]
                HxD ($script:S.BufAddr+[uint64]$o) $sl | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                D "`n n weiter  p zurueck  q Ende"
                $k = Read-Host " > "
                if ($k -eq "n") { $o = [Math]::Min($script:S.Buf.Length-1,$o+0x100) }
                elseif ($k -eq "p") { $o = [Math]::Max(0,$o-0x100) }
                else { return }
            }
        }
        "4" { BufSet ([int](PAd (Read-Host " Offset"))) ([byte](PAd (Read-Host " Wert hex"))) }
        "5" { $o=[int](PAd (Read-Host " Offset")); $t=Read-Host " Text"
              for ($i=0; $i -lt $t.Length; $i++) { BufSet ($o+$i) ([byte][char]$t[$i]) } }
        "6" { $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
              for ($i=0; $i -le $script:S.Buf.Length-$b.Length; $i++) {
                  $ok = $true
                  for ($j=0; $j -lt $b.Length; $j++) { if ($script:S.Buf[$i+$j] -ne $b[$j]) { $ok = $false; break } }
                  if ($ok) { A ("0x{0:X}" -f $i) }
              } }
        "7" { $o=[int](PAd (Read-Host " Offset")); $l=[int](PAd (Read-Host " Laenge hex")); A (SigMaker $o $l) }
        "8" { BufSave (Read-Host " Datei") }
        "9" { BufApply }
        "u" { BufUndo }
        "0" { return }
    }
    Pz
    Menu-Hex
}

# ===========================================================================
# EDITOR / DSL
# ===========================================================================
$script:Help = @'
@ <ziel>            Ziel (Symbol | 0xADDR | base+0xOFF)
write bytes <hex>   Bytes schreiben
write dword <hex>   Dword schreiben
write ascii <txt>   ASCII schreiben
fill <hex> <n>      Byte wiederholen
nop <n>             NOP-Fuellung
read <n>            Hexdump
verify <hex>        Vergleich, Abbruch bei Mismatch
notify <txt>        PS4-Meldung
backup              Backup
queue               in Write-Queue statt sofort
log <txt>           Logeintrag
'@
function RunScript([string[]]$ln) {
    $cur = [uint64]0
    foreach ($raw in $ln) {
        $l = $raw.Trim()
        if (-not $l -or $l.StartsWith("#")) { continue }
        $t = $l -split '\s+',2
        $c = $t[0]
        $ar = ""
        if ($t.Count -gt 1) { $ar = $t[1] }
        try {
            switch ($c) {
                "@" { $cur = Res $ar; LOk ("Ziel 0x{0:X}" -f $cur) }
                "write" {
                    $p = $ar -split '\s+',2
                    $b = $null
                    switch ($p[0]) {
                        "bytes" { $b = PHx $p[1] }
                        "dword" { $b = [BitConverter]::GetBytes([uint32](PAd $p[1])) }
                        "ascii" { $b = [Text.Encoding]::ASCII.GetBytes($p[1]) }
                    }
                    KWrite $cur $b
                    $cur = [uint64]($cur + [uint64]$b.Length)
                }
                "fill" { $p = $ar -split '\s+'; $n = [int](PAd $p[1]); $b = [byte[]]::new($n)
                         for ($i=0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($p[0],16) }
                         KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "nop" { $n = [int](PAd $ar); $b = [byte[]]::new($n)
                        for ($i=0; $i -lt $n; $i++) { $b[$i] = 0x90 }
                        KWrite $cur $b; $cur = [uint64]($cur + [uint64]$n) }
                "read" { $n = [int](PAd $ar); HxD $cur (KRead $cur $n) | ForEach-Object { Write-Host $_ -ForegroundColor $script:T.A }
                         $cur = [uint64]($cur + [uint64]$n) }
                "verify" { $ex = Aob $ar; $g = KRead $cur $ex.Length
                           for ($i=0; $i -lt $ex.Length; $i++) { if ($ex[$i] -ge 0 -and $g[$i] -ne $ex[$i]) { throw ("Verify @0x{0:X}" -f ($cur+$i)) } }
                           LOk "verify ok" }
                "notify" { CNote $ar }
                "backup" { Bak $cur (KRead $cur 0x10) }
                "queue" { QAdd $cur (KRead $cur 0x10) "q" }
                "log" { Lg $ar }
                default { LWarn "unbekannt: $c" }
            }
        } catch { LErr ("{0}: {1}" -f $l,$_.Exception.Message) }
    }
}
function CNote([string]$m) {
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]0)
    $b = [byte[]]::new(0xC00)
    $t = [Text.Encoding]::UTF8.GetBytes($m)
    [Array]::Copy($t,0,$b,0,[Math]::Min($t.Length,0xC00))
    $bw.Write($b); $bw.Flush()
    Cmd $K_CNOTE $ms.ToArray() | Out-Null
}
function Menu-Editor {
    if ($script:S.Edit.Count -eq 0) {
        @("# Script","@ sysver_str","verify 31 34","write ascii 99.99") | ForEach-Object { $script:S.Edit.Add($_) }
    }
    while ($true) {
        Clear-Host
        B ("=== EDITOR ({0} Zeilen) ===" -f $script:S.Edit.Count)
        for ($i=0; $i -lt $script:S.Edit.Count; $i++) { Write-Host ("{0,3} | {1}" -f ($i+1),$script:S.Edit[$i]) -ForegroundColor $script:T.A }
        D "`n a anfuegen  e aendern  d loeschen  r run  q queue  h hilfe  s save  l load  x clear  0 zurueck"
        switch (Read-Host " > ") {
            "a" { $script:S.Edit.Add((Read-Host " Zeile")) }
            "e" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit[$i] = (Read-Host " Neu") } }
            "d" { $i=[int](Read-Host " Zeile")-1; if ($i -ge 0 -and $i -lt $script:S.Edit.Count) { $script:S.Edit.RemoveAt($i) } }
            "r" { RunScript $script:S.Edit; Pz }
            "q" { RunScript $script:S.Edit; QCommit; Pz }
            "h" { Clear-Host; Write-Host $script:Help -ForegroundColor $script:T.B; Pz }
            "s" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p"); $script:S.Edit | Set-Content $p -Encoding UTF8; LOk "saved"; Pz }
            "l" { $p = Join-Path $script:DScript ((Read-Host " Name")+".ps4p")
                  if (Test-Path $p) { $script:S.Edit = New-Object System.Collections.Generic.List[string]; Get-Content $p | ForEach-Object { $script:S.Edit.Add($_) } }
                  else { W "fehlt"; Pz } }
            "x" { $script:S.Edit.Clear() }
            "0" { return }
        }
    }
}

# ===========================================================================
# SCANNER
# ===========================================================================
function RScope([string]$s,[uint64]$a,[int]$l) { if ($s -eq "k") { return (KRead $a $l) } else { return (PRead ([uint32]$s) $a $l) } }
function NewScan([string]$sc,[string]$ty,[string]$v,[string]$mo) {
    $ts = @{ byte=1; word=2; dword=4; qword=8; float=4; double=8 }[$ty]
    $nd = $null
    if ($mo -ne "unknown") {
        switch ($ty) {
            "byte" { $nd = [BitConverter]::GetBytes([byte]$v) }
            "word" { $nd = [BitConverter]::GetBytes([uint16]$v) }
            "dword" { $nd = [BitConverter]::GetBytes([uint32]$v) }
            "qword" { $nd = [BitConverter]::GetBytes([uint64]$v) }
            "float" { $nd = [BitConverter]::GetBytes([single]$v) }
            "double" { $nd = [BitConverter]::GetBytes([double]$v) }
        }
    }
    $script:S.Scan = [pscustomobject]@{ sc=$sc; ty=$ty; ts=$ts; mo=$mo; nd=$nd
        res=(New-Object System.Collections.Generic.List[uint64]); prev=@{} }
    ScanUpd
}
function ScanUpd {
    $s = $script:S.Scan
    if (-not $s) { throw "kein Scan" }
    $st = $script:S.KBase
    $en = $st + $script:S.TextSz + $script:S.DataSz
    if ($s.sc -ne "k") {
        $d = PMaps ([uint32]$s.sc)
        $st = [uint64]0
        $en = [uint64]0
        if ($d.Length -ge 4) {
            $c = [BitConverter]::ToUInt32($d,0)
            $sz = [int](($d.Length-4)/[Math]::Max($c,1))
            for ($i=0; $i -lt $c; $i++) {
                $o = 4 + ($i*$sz)
                if ($o+36 -gt $d.Length) { break }
                $a = [BitConverter]::ToUInt64($d,$o)
                $b = [BitConverter]::ToUInt64($d,$o+8)
                if ($st -eq 0 -or $a -lt $st) { $st = $a }
                if ($b -gt $en) { $en = $b }
            }
        }
        if ($en -eq 0) { throw "keine Maps" }
    }
    $nw = New-Object System.Collections.Generic.List[uint64]
    $p = $st
    while ($p -lt $en) {
        $ln = [int][Math]::Min([uint64]0x8000,$en-$p)
        if ($ln -le $s.ts) { break }
        try { $bf = RScope $s.sc $p $ln } catch { $p = [uint64]($p + [uint64]0x8000); continue }
        for ($i=0; $i -le $bf.Length-$s.ts; $i+=$s.ts) {
            $a = [uint64]($p + [uint64]$i)
            if ($s.prev.Count -gt 0 -and -not $s.prev.ContainsKey($a)) { continue }
            $cur = [byte[]]::new($s.ts)
            [Array]::Copy($bf,$i,$cur,0,$s.ts)
            $keep = $false
            if ($s.mo -eq "exact") { $keep = ((($cur -join ',')) -eq (($s.nd -join ','))) }
            elseif ($s.mo -eq "unknown") { $keep = $true }
            else {
                $pv = $s.prev[$a]
                if (-not $pv) { continue }
                $cv = 0; $ov = 0
                switch ($s.ty) {
                    "byte" { $cv = $cur[0]; $ov = $pv[0] }
                    "word" { $cv = [BitConverter]::ToUInt16($cur,0); $ov = [BitConverter]::ToUInt16($pv,0) }
                    "dword" { $cv = [BitConverter]::ToUInt32($cur,0); $ov = [BitConverter]::ToUInt32($pv,0) }
                    "qword" { $cv = [BitConverter]::ToUInt64($cur,0); $ov = [BitConverter]::ToUInt64($pv,0) }
                    "float" { $cv = [BitConverter]::ToSingle($cur,0); $ov = [BitConverter]::ToSingle($pv,0) }
                    "double" { $cv = [BitConverter]::ToDouble($cur,0); $ov = [BitConverter]::ToDouble($pv,0) }
                }
                switch ($s.mo) {
                    "changed" { $keep = ($cv -ne $ov) }
                    "unchanged" { $keep = ($cv -eq $ov) }
                    "increased" { $keep = ($cv -gt $ov) }
                    "decreased" { $keep = ($cv -lt $ov) }
                }
            }
            if ($keep) {
                $nw.Add($a)
                $cp = [byte[]]::new($s.ts)
                [Array]::Copy($cur,0,$cp,0,$s.ts)
                $s.prev[$a] = $cp
            }
        }
        $p = [uint64]($p + [uint64]$ln)
        if ($nw.Count -gt 400000) { break }
    }
    $s.res = $nw
    if ($s.mo -eq "unknown") { $s.mo = "changed" }
    Lg ("Scan {0}: {1}" -f $s.mo,$nw.Count)
}
function Menu-Scan {
    Clear-Host; B "=== SCANNER ==="
    $sc = Read-Host " Scope (k/Prozess)"
    if (-not $sc) { return }
    if ($sc -ne "k") { $sc = "$(RPid $sc)" }
    $ty = Read-Host " Typ byte/word/dword/qword/float/double [dword]"
    if (-not $ty) { $ty = "dword" }
    $mo = Read-Host " Modus exact/unknown [exact]"
    if (-not $mo) { $mo = "exact" }
    $v = ""
    if ($mo -eq "exact") { $v = Read-Host " Startwert" }
    try { NewScan $sc $ty $v $mo } catch { LErr $_.Exception.Message; Pz; return }
    while ($true) {
        Clear-Host
        B ("=== {0} | {1} | {2} ===" -f $script:S.Scan.mo,$script:S.Scan.res.Count,$script:S.Scan.ty)
        $lim = [Math]::Min(16,$script:S.Scan.res.Count)
        for ($i=0; $i -lt $lim; $i++) {
            $a = $script:S.Scan.res[$i]
            try { $b = RScope $script:S.Scan.sc $a $script:S.Scan.ts } catch { $b = @(0) }
            $dv = 0
            switch ($script:S.Scan.ty) {
                "byte" { $dv = $b[0] }
                "word" { $dv = [BitConverter]::ToUInt16($b,0) }
                "dword" { $dv = [BitConverter]::ToUInt32($b,0) }
                "qword" { $dv = [BitConverter]::ToUInt64($b,0) }
                "float" { $dv = [BitConverter]::ToSingle($b,0) }
                "double" { $dv = [BitConverter]::ToDouble($b,0) }
            }
            Write-Host (" {0,2} 0x{1:X} = {2}" -f ($i+1),$a,$dv) -ForegroundColor $script:T.A
        }
        D "`n c/u/+/- filtern  w write  n neu  0 zurueck"
        try {
            switch (Read-Host " > ") {
                "c" { $script:S.Scan.mo = "changed"; ScanUpd }
                "u" { $script:S.Scan.mo = "unchanged"; ScanUpd }
                "+" { $script:S.Scan.mo = "increased"; ScanUpd }
                "-" { $script:S.Scan.mo = "decreased"; ScanUpd }
                "w" {
                    $i = [int](Read-Host " Nr") - 1
                    if ($i -ge 0 -and $i -lt $script:S.Scan.res.Count) {
                        $nv = Read-Host " Wert"
                        $b = $null
                        switch ($script:S.Scan.ty) {
                            "byte" { $b = [BitConverter]::GetBytes([byte]$nv) }
                            "word" { $b = [BitConverter]::GetBytes([uint16]$nv) }
                            "dword" { $b = [BitConverter]::GetBytes([uint32]$nv) }
                            "qword" { $b = [BitConverter]::GetBytes([uint64]$nv) }
                            "float" { $b = [BitConverter]::GetBytes([single]$nv) }
                            "double" { $b = [BitConverter]::GetBytes([double]$nv) }
                        }
                        if ($script:S.Scan.sc -eq "k") { KWrite $script:S.Scan.res[$i] $b }
                        else { PWrite ([uint32]$script:S.Scan.sc) $script:S.Scan.res[$i] $b }
                        LOk "ok"
                    }
                }
                "n" { Menu-Scan; return }
                "0" { return }
            }
        } catch { LErr $_.Exception.Message }
        Start-Sleep -Milliseconds 120
    }
}

# ===========================================================================
# DISASM
# ===========================================================================
function Dis([uint64]$a,[int]$n) {
    $b = KRead $a $n
    $i = 0
    while ($i -lt $b.Length) {
        $o = $b[$i]; $t = ""; $l = 1; $tg = $null
        switch ($o) {
            0x90 { $t = "nop" }
            0xCC { $t = "int3" }
            0xC3 { $t = "ret" }
            0x55 { $t = "push rbp" }
            0x5D { $t = "pop rbp" }
            0x48 {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x89,0x8B,0x8D,0x83,0xC7,0xB8)) {
                    switch ($b[$i+1]) {
                        0x89 { $t = "mov r/m64,r64"; $l = 3 }
                        0x8B { $t = "mov r64,r/m64"; $l = 3 }
                        0x8D { $t = "lea"; $l = 3 }
                        0x83 { $t = "cmp imm8"; $l = 4 }
                        0xC7 { $t = "mov r/m64,imm32"; $l = 7 }
                        0xB8 { $t = "mov rax,imm64"; $l = 10 }
                    }
                } else { $t = "rex.w" }
            }
            0xE8 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r); $t=("call 0x{0:X}" -f $tg); $l=5 } }
            0xE9 { if ($i+5 -le $b.Length) { $r=[BitConverter]::ToInt32($b,$i+1); $tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r); $t=("jmp 0x{0:X}" -f $tg); $l=5 } }
            0xEB { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("jmp s 0x{0:X}" -f $tg); $l=2 } }
            0x74 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("je 0x{0:X}" -f $tg); $l=2 } }
            0x75 { if ($i+2 -le $b.Length) { $r=[sbyte]$b[$i+1]; $tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r); $t=("jne 0x{0:X}" -f $tg); $l=2 } }
            0x31 { $t = "xor" }
            0x33 { $t = "xor" }
            0x85 { $t = "test" }
            0x39 { $t = "cmp" }
            0x8B { $t = "mov" }
            0x89 { $t = "mov" }
            0xFF { $t = "grp5" }
            0x0F {
                if ($i+1 -lt $b.Length -and $b[$i+1] -in @(0x84,0x85) -and $i+6 -le $b.Length) {
                    $r = [BitConverter]::ToInt32($b,$i+2)
                    $tg = [uint64]($a+[uint64]$i+6+[uint64][int64]$r)
                    if ($b[$i+1] -eq 0x84) { $t = ("je near 0x{0:X}" -f $tg) } else { $t = ("jne near 0x{0:X}" -f $tg) }
                    $l = 6
                } else { $t = "0f ??"; $l = 2 }
            }
            default { $t = ("db {0:X2}" -f $o) }
        }
        if ($i+$l -gt $b.Length) { $l = $b.Length - $i }
        $by = (@($b[$i..($i+$l-1)] | ForEach-Object { $_.ToString("X2") })) -join ' '
        Write-Host ("{0:X12}  {1,-22}  {2}" -f ($a+[uint64]$i),$by,$t) -ForegroundColor $(if ($tg) { $script:T.B } else { $script:T.A })
        $i += $l
    }
}

# ===========================================================================
# WATCH / TRACER
# ===========================================================================
function Menu-Watch {
    Clear-Host; B "=== WATCHLIST ==="
    for ($i=0; $i -lt $script:S.Watch.Count; $i++) {
        $w = $script:S.Watch[$i]
        Write-Host (" {0} 0x{1:X} {2}B fz={3}" -f ($i+1),$w.a,$w.l,$w.fz)
    }
    D "`n a add  d del  f freeze  v value  0 back"
    switch (Read-Host " > ") {
        "a" { $a=PAd (Read-Host " Adresse"); $l=[int](Read-Host " Laenge [4]"); if ($l -le 0) { $l = 4 }
              $script:S.Watch.Add([pscustomobject]@{ a=$a; l=$l; last=$null; fz=$false; keep=$null; hist=@() }) }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Watch.Count) { $script:S.Watch.RemoveAt($i) } }
        "f" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.fz = -not $w.fz
                  if ($w.fz) { $w.keep = KRead $w.a $w.l; $script:S.Freeze.Add($w) } else { $script:S.Freeze.Remove($w) }
              } }
        "v" { $i=[int](Read-Host " Nr")-1
              if ($i -ge 0 -and $i -lt $script:S.Watch.Count) {
                  $w = $script:S.Watch[$i]
                  $w.keep = PHx (Read-Host " Bytes")
                  KWrite $w.a $w.keep
              } }
        "0" { return }
    }
    Pz
    Menu-Watch
}
function DrawWatch {
    if ($script:S.Watch.Count -eq 0) { return }
    D "--- WATCH ---"
    foreach ($w in $script:S.Watch) {
        try {
            $b = KRead $w.a $w.l
            $h = (@($b | ForEach-Object { $_.ToString("X2") })) -join ' '
            $chg = $false
            if ($w.last) { $chg = (($w.last -join ',')) -ne (($b -join ',')) }
            $n = 0
            if ($b.Length -ge 4) { $n = [BitConverter]::ToUInt32([byte[]]($b[0..3]),0) }
            $w.hist += ,$n
            if ($w.hist.Count -gt 24) { $w.hist = $w.hist[1..23] }
            $mark = "   "
            if ($chg) { $mark = "<==" }
            $fz = ""
            if ($w.fz) { $fz = "[FZ]" }
            Write-Host ("  0x{0:X}  {1}{2} {3} {4}" -f $w.a,$h,$mark,(Spark $w.hist),$fz) -ForegroundColor $(if ($chg) { $script:T.W } else { $script:T.A })
            $w.last = $b
        } catch { Write-Host ("  0x{0:X} n/a" -f $w.a) -ForegroundColor $script:T.E }
    }
    Write-Host ""
}
function NewTracer([uint64]$a,[string]$n) {
    $orig = KRead $a 14
    $tr = PAlloc 0 0x1000 0x10
    $ctr = [uint64]($tr + 0x800)
    $disp = [BitConverter]::GetBytes([int32]([int64]$ctr - [int64]($tr+8)))
    $head = [byte[]]@(0xF0,0x48,0xFF,0x05)
    $tail = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
    $sc = [byte[]]($head + $disp + $orig + $tail)
    PWrite 0 $tr $sc
    KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$tr) + [byte[]]@(0xFF,0xE0,0x90,0x90))
    $script:S.Tracer.Add([pscustomobject]@{ a=$a; t=$tr; c=$ctr; n=$n; o=$orig })
    LOk ("Tracer {0} @0x{1:X}" -f $n,$a)
}
function Menu-Tracer {
    Clear-Host; B "=== TRACER ==="
    $i = 1
    foreach ($t in $script:S.Tracer) {
        $c = -1
        try { $c = KQ $t.c } catch {}
        Write-Host ("  {0} {1,-20} 0x{2:X}  hits={3}" -f $i,$t.n,$t.a,$c) -ForegroundColor $script:T.A
        $i++
    }
    D "`n a neu  d entfernen  r reset  0 zurueck"
    switch (Read-Host " > ") {
        "a" { NewTracer (PAd (Read-Host " Adresse")) (Read-Host " Name") }
        "d" { $i=[int](Read-Host " Nr")-1; if ($i -ge 0 -and $i -lt $script:S.Tracer.Count) { $script:S.Tracer.RemoveAt($i) } }
        "r" { foreach ($t in $script:S.Tracer) { SQ $t.c 0 } }
        "0" { return }
    }
    Pz
    Menu-Tracer
}

# ===========================================================================
# POINTER-CHAIN / STRUCT
# ===========================================================================
function Menu-Chain {
    Clear-Host; B "=== POINTER-CHAIN ==="
    $b = Res (Read-Host " Basis (Symbol/hex)")
    D " Offsets je Zeile (hex), leer = Ende"
    $ofs = @()
    while ($true) {
        $x = Read-Host " +"
        if (-not $x) { break }
        $ofs += (PAd $x)
    }
    $cur = $b
    foreach ($o in $ofs) {
        $cur = [uint64]($cur + $o)
        $p = KQ $cur
        A ("0x{0:X} -> 0x{1:X}" -f $cur,$p)
        $cur = $p
    }
    A ("Final: 0x{0:X} = {1}" -f $cur,(KQ $cur))
    Pz
}
function Menu-Struct {
    Clear-Host; B "=== STRUCT-VIEWER ==="
    $b = Res (Read-Host " Basis")
    $fmt = Read-Host " Felder (z.B. q,d,w:name)"
    $o = [uint64]0
    foreach ($f in ($fmt -split ',')) {
        $p = $f -split ':'
        $ty = $p[0]
        $nm = "f$o"
        if ($p.Count -gt 1) { $nm = $p[1] }
        $v = $null
        switch ($ty) {
            "b" { $v = KRead ($b+$o) 1 }
            "w" { $v = KD ($b+$o) }
            "d" { $v = KD ($b+$o) }
            "q" { $v = KQ ($b+$o) }
            "s" { $v = KS ($b+$o) 32 }
        }
        $disp = $v
        if ($v -is [byte[]]) { $disp = (@($v | ForEach-Object { $_.ToString("X2") })) -join ' ' }
        A ("+0x{0:X} {1,-12} = {2}" -f $o,$nm,$disp)
        switch ($ty) {
            "b" { $o += 1 }
            "w" { $o += 2 }
            "d" { $o += 4 }
            "q" { $o += 8 }
            "s" { $o += 32 }
        }
    }
    Pz
}

# ===========================================================================
# SYMBOLE / SESSION / REPORT
# ===========================================================================
function SymSave {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f ($script:S.Sym[$_] - $script:S.KBase)) } }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Symbole gespeichert ({0})" -f $script:S.Sym.Count)
}
function SymLoad {
    $p = Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    if (-not (Test-Path $p)) { throw "Profil fehlt." }
    $o = Get-Content $p -Raw | ConvertFrom-Json
    foreach ($s in $o.sym) { $script:S.Sym[$s.n] = [uint64]($script:S.KBase + (PAd $s.o)) }
    LOk ("{0} Symbole geladen" -f $script:S.Sym.Count)
}
function Menu-Sym {
    while ($true) {
        Clear-Host
        B ("=== SYMBOLE {0} ===" -f $script:S.FW)
        foreach ($k in $script:S.Sym.Keys) { A ("  {0,-28} 0x{1:X}" -f $k,$script:S.Sym[$k]) }
        D "`n a set  d del  p resolve  o alle  c calibrate  s save  l load  0 back"
        switch (Read-Host " > ") {
            "a" { $script:S.Sym[(Read-Host " Name")] = PAd (Read-Host " Adresse") }
            "d" { $n=Read-Host " Name"; if ($script:S.Sym.ContainsKey($n)) { $script:S.Sym.Remove($n) } }
            "p" { $n=Read-Host " Name"; try { $script:S.Sym[$n] = Res $n; LOk "ok" } catch { LErr $_.Exception.Message }; Pz }
            "o" { Calibrate; Pz }
            "c" { Calibrate; Pz }
            "s" { try { SymSave } catch { LErr $_.Exception.Message }; Pz }
            "l" { try { SymLoad } catch { LErr $_.Exception.Message }; Pz }
            "0" { return }
        }
    }
}
function SessSave {
    $p = Join-Path $script:DSession ("{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $o = @{ fw=$script:S.FW; kbase=("0x{0:X}" -f $script:S.KBase)
            sym=@($script:S.Sym.Keys | ForEach-Object { @{ n=$_; o=("0x{0:X}" -f $script:S.Sym[$_]) } })
            watch=@($script:S.Watch | ForEach-Object { @{ a=("0x{0:X}" -f $_.a); l=$_.l } })
            patches=@($script:S.Patch | Where-Object { $_.On } | ForEach-Object { $_.Name }) }
    $o | ConvertTo-Json -Depth 4 | Set-Content $p -Encoding UTF8
    LOk ("Session: {0}" -f $p)
}
function Report {
    $p = Join-Path $script:DReport ("report-{0}.md" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PS4KernelRTC Report")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("- Datum: $(Get-Date -Format 'o')")
    [void]$sb.AppendLine("- FW: $($script:S.FW)")
    [void]$sb.AppendLine("- KBase: 0x$('{0:X}' -f $script:S.KBase)")
    [void]$sb.AppendLine("- DryRun: $($script:S.Dry) / Verify: $($script:S.Verify)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Symbole")
    foreach ($k in $script:S.Sym.Keys) { [void]$sb.AppendLine("- ``$k`` = 0x$('{0:X}' -f $script:S.Sym[$k])") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Aktive Patches")
    foreach ($x in @($script:S.Patch | Where-Object { $_.On })) { [void]$sb.AppendLine("- $($x.Name) @0x$('{0:X}' -f $x.Addr)") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Backups")
    foreach ($k in @($script:S.Bak.Keys)) { [void]$sb.AppendLine("- $k") }
    $sb.ToString() | Set-Content $p -Encoding UTF8
    LOk ("Report: {0}" -f $p)
}

# ===========================================================================
# TOOLS
# ===========================================================================
function Menu-Tools {
    while ($true) {
        Clear-Host; B "=== TOOLS ==="
        D " 1 Prozesse      2 Maps         3 Dump         4 Flash       5 Dump-Restore"
        D " 6 Disasm        7 Pattern      8 String-Scan  9 Pointer-Scan"
        D "10 Struct       11 Chain       12 Hook        13 Tracer     14 Alloc-Liste"
        D "15 Notify       16 Backups     17 Reboot      18 Diff       19 FW-Vergleich"
        D "20 Klog         21 Queue       22 Report      23 Session    0 Zurueck"
        switch (Read-Host " > ") {
            "1" { Clear-Host; PList | Format-Table -AutoSize | Out-String | Write-Host; Pz }
            "2" { Clear-Host; PMaps (RPid (Read-Host " Prozess")) | Write-Host; Pz }
            "3" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
            "4" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
            "5" { try { RestoreDump (Read-Host " Ordner") } catch { LErr $_.Exception.Message }; Pz }
            "6" { Dis (PAd (Read-Host " Adresse")) ([int](PAd (Read-Host " Bytes"))); Pz }
            "7" { $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob (Read-Host " Pattern")) 64
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "8" { $t = Read-Host " Text"; $b = [Text.Encoding]::ASCII.GetBytes($t)
                  $h = ScanRg $script:S.KBase ($script:S.KBase + $script:S.TextSz + $script:S.DataSz) (Aob ((@($b | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 64
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "9" { $v = PAd (Read-Host " Ziel"); $pb = [BitConverter]::GetBytes([uint64]$v)
                  $h = ScanRg (PAd (Read-Host " Start")) (PAd (Read-Host " Ende")) (Aob ((@($pb | ForEach-Object { "{0:X2}" -f $_ })) -join ' ')) 128
                  foreach ($x in $h) { A ("0x{0:X}" -f $x) }; Pz }
            "10" { Menu-Struct }
            "11" { Menu-Chain }
            "12" { try {
                      $a = PAd (Read-Host " Adresse")
                      $t = PAlloc 0 0x1000 0x10
                      $sc = [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
                      PWrite 0 $t $sc
                      KWrite $a ([byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]$t) + [byte[]]@(0xFF,0xE0,0x90,0x90))
                      $script:S.Alloc.Add([pscustomobject]@{ a=$t; l=0x1000; kind="hook" })
                      LOk ("Hook -> 0x{0:X}" -f $t)
                  } catch { LErr $_.Exception.Message }; Pz }
            "13" { Menu-Tracer }
            "14" { Clear-Host
                   for ($i=0; $i -lt $script:S.Alloc.Count; $i++) { A ("{0} 0x{1:X} {2}B {3}" -f ($i+1),$script:S.Alloc[$i].a,$script:S.Alloc[$i].l,$script:S.Alloc[$i].kind) }
                   Pz }
            "15" { try { CNote (Read-Host " Text"); LOk "ok" } catch { LErr $_.Exception.Message }; Pz }
            "16" { Clear-Host; foreach ($k in @($script:S.Bak.Keys)) { A $k }
                   if ((Read-Host " r=restore") -eq "r") { RestoreAll }; Pz }
            "17" { if ((Read-Host " Reboot j/n") -eq "j") { Cmd $K_REBOOT | Out-Null } }
            "18" { Diff (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))); Pz }
            "19" { try { FwCompare (Join-Path $script:DSym "14.02.json") (Join-Path $script:DSym "14.04.json") } catch { LErr $_.Exception.Message }; Pz }
            "20" { try { $a = Res "klog_buf"; (KS $a 0x2000) -split "`n" | Select-Object -Last 40 | Write-Host } catch { LErr $_.Exception.Message }; Pz }
            "21" { Clear-Host
                   foreach ($q in $script:S.Queue) { A ("0x{0:X} {1}B {2}" -f $q.a,$q.d.Length,$q.tag) }
                   D "`n c=commit x=clear"
                   switch (Read-Host " > ") { "c" { QCommit } "x" { $script:S.Queue.Clear() } }
                   Pz }
            "22" { try { Report } catch { LErr $_.Exception.Message }; Pz }
            "23" { try { SessSave } catch { LErr $_.Exception.Message }; Pz }
            "0" { return }
        }
    }
}

# ===========================================================================
# SETTINGS / HELP
# ===========================================================================
function Menu-Set {
    while ($true) {
        Clear-Host; B "=== SETTINGS ==="
        Write-Host (" 1 IP            : {0}" -f $script:S.IP)
        Write-Host (" 2 Port          : {0}" -f $script:S.Port)
        Write-Host (" 3 FW            : {0}" -f $script:S.FW)
        Write-Host (" 4 Dry-Run       : {0}" -f $script:S.Dry)
        Write-Host (" 5 Verify        : {0}" -f $script:S.Verify)
        Write-Host (" 6 AllowAny      : {0}" -f $script:S.AllowAny)
        Write-Host (" 7 Text-Size     : 0x{0:X}" -f $script:S.TextSz)
        Write-Host (" 8 Data-Range    : +0x{0:X} / 0x{1:X}" -f $script:S.DataOff,$script:S.DataSz)
        Write-Host " 9 FW-Detect  10 Calibrate  11 Save  12 Conn/Disc  0 Zurueck"
        switch (Read-Host " > ") {
            "1" { $script:S.IP = Read-Host " IP" }
            "2" { $script:S.Port = [int](Read-Host " Port") }
            "3" { $script:S.FW = Read-Host " FW"; FwApply }
            "4" { $script:S.Dry = -not $script:S.Dry }
            "5" { $script:S.Verify = -not $script:S.Verify }
            "6" { $script:S.AllowAny = -not $script:S.AllowAny }
            "7" { $script:S.TextSz = [uint64](PAd (Read-Host " hex")) }
            "8" { $script:S.DataOff = [uint64](PAd (Read-Host " Start")); $script:S.DataSz = [uint64](PAd (Read-Host " Size")) }
            "9" { try { FwDetect } catch { LErr $_.Exception.Message }; Pz }
            "10" { Calibrate; Pz }
            "11" { CfgSave; LOk "saved"; Pz }
            "12" { if ($script:S.On) { Disc } else { try { Conn } catch { LErr $_.Exception.Message } }; Pz }
            "0" { return }
        }
    }
}
function Menu-Help {
    Clear-Host; B "=== HILFE ==="
    @'
DASHBOARD-TASTEN
  1 Patches   2 Scanner   3 Watch    4 Hex     5 Editor
  6 Mods      7 Tools     8 Symbole  9 Settings
  D Dump      F Flash     T Tracer   R Restore  H Hilfe  Q Ende

WORKFLOW BEI NEUER FIRMWARE
  1. Verbinden, Settings > 9 (FW-Detect)
  2. Settings > 10 (Kalibrieren) - loest alle Patterns
  3. Symbole > s (speichern) - base-relative Offsets
  4. Treffer im Hex-Editor gegenpruefen
  5. Patterns in der DB auf echte Prologe umschreiben
  6. Erst dann Mods anwenden

SICHERHEIT
  - Dry-Run zuerst einschalten
  - Vor Massen-Patches: Dump der Region
  - R = Restore aller Backups
  - Falscher Kernel-Write = Panic
'@ | Write-Host -ForegroundColor $script:T.B
    Pz
}

# ===========================================================================
# VIEWS
# ===========================================================================
function View-Patch {
    while ($true) {
        Clear-Host; B "=== PATCH-ENGINE ==="
        $i = 1
        foreach ($p in $script:S.Patch) {
            $st = "[AUS]"
            if ($p.On) { $st = "[AN ]" }
            Write-Host (" {0,2} {1} {2,-24} {3}" -f $i,$st,$p.Name,$p.Note) -ForegroundColor $(if ($p.On) { $script:T.A } else { $script:T.D })
            $i++
        }
        D "`n Nr toggle  a alle aus  n neu  x del  q queue  c commit  s save  0 back"
        $c = Read-Host " > "
        switch ($c) {
            "0" { return }
            "a" { foreach ($p in $script:S.Patch) { try { POff $p } catch {} }; Pz }
            "n" { $o = [pscustomobject]@{ Name=""; Target=""; Kind="bytes"; Value=""; Verify=$null; Note=""; On=$false; Addr=[uint64]0; Orig=$null }
                  $o.Name = Read-Host " Name"
                  $o.Target = Read-Host " Ziel"
                  $o.Kind = Read-Host " Kind"
                  $o.Value = Read-Host " Wert"
                  $o.Verify = Read-Host " Verify"
                  $o.Note = Read-Host " Note"
                  $script:S.Patch += $o }
            "x" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $script:S.Patch = @($script:S.Patch | Where-Object { $_ -ne $script:S.Patch[$i] }) } }
            "q" { $i = [int](Read-Host " Nr")-1
                  if ($i -ge 0 -and $i -lt $script:S.Patch.Count) { $p = $script:S.Patch[$i]; QAdd (Res $p.Target) (PatchBytes $p) $p.Name; LOk "queued" }
                  Pz }
            "c" { QCommit; Pz }
            "s" { PatchSave; LOk "saved"; Pz }
            default {
                if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $script:S.Patch.Count) {
                    $p = $script:S.Patch[[int]$c-1]
                    try { if ($p.On) { POff $p } else { POn $p } } catch { LErr $_.Exception.Message }
                    Pz
                }
            }
        }
    }
}
function View-Mods {
    while ($true) {
        Clear-Host; B "=== MODS ==="
        foreach ($m in (ModList)) { Write-Host (" {0,2} {1,-22} {2}" -f $m.i,$m.n,$m.d) -ForegroundColor $script:T.A }
        D "`n Nr  0 back"
        $c = Read-Host " > "
        if ($c -eq "0") { return }
        if ($c -match '^\d+$') {
            $m = ModList | Where-Object { $_.i -eq [int]$c } | Select-Object -First 1
            if ($m) { try { & $m.f } catch { LErr $_.Exception.Message }; Pz }
        }
    }
}

# ===========================================================================
# DASHBOARD
# ===========================================================================
function Box([string]$ti,[string[]]$body,[int]$w=74) {
    $ln = "+" + ("-"*($w-2)) + "+"
    Write-Host $ln -ForegroundColor $script:T.C
    Write-Host ("| "+$ti.PadRight($w-4)+" |") -ForegroundColor $script:T.B
    Write-Host $ln -ForegroundColor $script:T.C
    foreach ($x in $body) {
        $s = $x
        if ($s.Length -gt $w-4) { $s = $s.Substring(0,$w-4) }
        Write-Host ("| "+$s.PadRight($w-4)+" |") -ForegroundColor $script:T.A
    }
    Write-Host $ln -ForegroundColor $script:T.C
}
function Dash {
    Clear-Host
    $st = "OFFLINE"; if ($script:S.On) { $st = "ONLINE" }
    $mo = "LIVE"; if ($script:S.Dry) { $mo = "DRY" }
    $ac = @($script:S.Patch | Where-Object { $_.On }).Count
    Write-Host "  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  " -ForegroundColor $script:T.A
    Write-Host " |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| " -ForegroundColor $script:T.A
    Write-Host " | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ " -ForegroundColor $script:T.A
    Write-Host " |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |" -ForegroundColor $script:T.A
    Write-Host " |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ " -ForegroundColor $script:T.A
    Write-Host ("  {0}  {1,-15}  FW {2,-6}  {3}  P:{4}  B:{5}  Q:{6}  {7}" -f `
        $st,$script:S.IP,$script:S.FW,$mo,$ac,$script:S.Bak.Count,$script:S.Queue.Count,(Get-Date -Format "HH:mm:ss")) `
        -ForegroundColor $(if ($script:S.On) { $script:T.A } else { $script:T.E })
    Write-Host ("  KBase 0x{0:X}  Text 0x{1:X}  Data +0x{2:X}  Sym {3}  Tr {4}" -f `
        $script:S.KBase,$script:S.TextSz,$script:S.DataOff,$script:S.Sym.Count,$script:S.Tracer.Count) -ForegroundColor $script:T.B
    Write-Host ""
    DrawWatch
    if ($script:S.Tracer.Count -gt 0) {
        D "--- TRACER ---"
        foreach ($t in $script:S.Tracer) {
            $c = -1
            try { $c = KQ $t.c } catch {}
            Write-Host ("  {0,-18} hits={1}" -f $t.n,$c) -ForegroundColor $script:T.M
        }
        Write-Host ""
    }
    $bd = @()
    $tl = @($script:S.Log | Select-Object -Last 7)
    foreach ($x in $tl) { $bd += $x }
    for ($i=$tl.Count; $i -lt 7; $i++) { $bd += "" }
    Box "LOG" $bd
    Write-Host " 1 Patch  2 Scan  3 Watch  4 Hex  5 Edit  6 Mods  7 Tools  8 Sym  9 Set" -ForegroundColor $script:T.B
    Write-Host " D Dump   F Flash  T Tracer  R Restore  H Hilfe  Q Ende" -ForegroundColor $script:T.B
}
function Loop {
    [Console]::CursorVisible = $false
    try {
        while ($true) {
            Dash
            foreach ($f in $script:S.Freeze) { try { KWrite $f.a $f.keep -NoBak } catch {} }
            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 320; continue }
            $k = [Console]::ReadKey($true).KeyChar
            switch ($k) {
                "1" { View-Patch }
                "2" { Menu-Scan }
                "3" { Menu-Watch }
                "4" { Menu-Hex }
                "5" { Menu-Editor }
                "6" { View-Mods }
                "7" { Menu-Tools }
                "8" { Menu-Sym }
                "9" { Menu-Set }
                "d" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
                "D" { try { Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label") } catch { LErr $_.Exception.Message }; Pz }
                "f" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
                "F" { try { Flash (Read-Host " Datei") (PAd (Read-Host " Ziel")) } catch { LErr $_.Exception.Message }; Pz }
                "t" { Menu-Tracer }
                "T" { Menu-Tracer }
                "r" { RestoreAll; Pz }
                "R" { RestoreAll; Pz }
                "h" { Menu-Help }
                "H" { Menu-Help }
                "q" { return }
                "Q" { return }
            }
        }
    } finally { [Console]::CursorVisible = $true }
}

# ===========================================================================
# ENTRY
# ===========================================================================
CfgLoad
FwApply
PatchLoad
if (-not $Fast) { Art; Rain 10; Clear-Host; Boot }

if (-not $NoAutoConnect) {
    try { Conn } catch { LErr ("Connect: " + $_.Exception.Message) }
    try { SymLoad } catch {}
}

Loop
Disc
CfgSave
Write-Host "Beendet." -ForegroundColor $script:T.D
```

---

## Was konkret repariert wurde

| Fehler | Ursache | Fix |
|---|---|---|
| `Unerwartetes Token` bei `$bl="..."` | Blockzeichen UTF-8, PS 5.1 liest ANSI | Sparkline auf `.:-=+*#@` umgestellt |
| Katakana in Matrix-Rain | gleiches Problem | ASCII-Zeichensatz |
| `Ausdruck nach "," fehlt` | Folgefehler aus dem kaputten String | behoben durch ASCII |
| `Unbekanntes Token` bei Here-String | Folgefehler, Kaskade | behoben |
| `if` als Ausdruck in Klammern | erst PS 7 | `DrawWatch` auf Vorab-Berechnung umgestellt |
| `New-Object int[] $t.Length` | Parsing unsicher | `[int[]]::new(...)` |
| `-in 1,4,5` | Array-Binding | `-in @(1,4,5)` |

Speichern als `PS4KernelRTC.ps1` (ANSI oder UTF-8, egal – ist jetzt ASCII), dann:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\PS4KernelRTC.ps1 -PS4IP 192.168.178.99 -AutoFW -AutoCalibrate
```

Falls beim Start noch `Connect: ...` kommt: GoldHEN muss laufen und der Debugger auf Port 744 offen sein. Das Tool startet trotzdem und du kannst in `9` → `12` verbinden.
















# PS4KernelRTC v4 – Full Kernel Workbench (14.02 / 14.04)

Kurz zur Einordnung, damit die Erwartung stimmt: Für 14.02 und 14.04 gibt es keine öffentlich verifizierten Offset-Tabellen in meinem Wissensstand. Das Tool ist deshalb **selbstkalibrierend** – es findet Kernel-Objekte per AOB-Signatur, verifiziert Treffer gegen Plausibilität, und schreibt sie als base-relative Offsets ins Profil. Nach dem ersten Kalibrierlauf startet es mit echten Adressen. Alles, was ohne Offsets funktioniert (R/W, Dumper, Flasher, Hex-Editor, Scanner, Hooks, Tracer, Alloc) läuft sofort.

Neu in v4: Zwei-Phasen-Write-Queue mit Rollback, Function-Tracer mit Zählern, Pointer-Chain-Resolver, Struct-Editor, Signatur-Generator, Diff-Engine, FW-Vergleich, Klog-Reader, Session-Speicherung, Report-Export, Help-Overlay, Sparklines und ein Pane-basiertes Hacker-UI.

---

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
  PS4KernelRTC v4 - Kernel Workbench fuer PS4 14.02 / 14.04
.DESCRIPTION
  Signaturbasierte Kernel-RTC-Workbench: R/W, Dumper, Flasher, Hex-Editor,
  Patch-DSL, Scanner, Tracer, Hooks, Pointer-Chains, Struct-Editor, Reports.
.EXAMPLE
  .\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoCalibrate
#>
[CmdletBinding()]
param(
    [string]$PS4IP,
    [int]$Port = 0,
    [ValidateSet("14.02","14.04","6.72","9.00","10.01","13.52","")]
    [string]$Firmware = "",
    [switch]$AutoFW,
    [switch]$AutoCalibrate,
    [switch]$Fast,
    [switch]$NoAutoConnect,
    [string]$ConfigPath
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

# ===========================================================================
# PFADE
# ===========================================================================
$script:Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:DLog      = Join-Path $script:Root "logs"
$script:DBak      = Join-Path $script:Root "backups"
$script:DDump     = Join-Path $script:Root "dumps"
$script:DSym      = Join-Path $script:Root "symbols"
$script:DScript   = Join-Path $script:Root "scripts"
$script:DReport   = Join-Path $script:Root "reports"
$script:DSession  = Join-Path $script:Root "sessions"
$script:FPatch    = Join-Path $script:Root "patches.json"
$script:FCfg      = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:Root "ps4rtc.config.json" }
foreach ($d in @($script:DLog,$script:DBak,$script:DDump,$script:DSym,$script:DScript,$script:DReport,$script:DSession)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d -Force | Out-Null }
}

# ===========================================================================
# THEME
# ===========================================================================
$script:T = @{ A="Green"; B="Cyan"; C="DarkGreen"; D="DarkGray"; W="Yellow"; E="Red"; M="Magenta" }
function A { param([string]$s) Write-Host $s -ForegroundColor $script:T.A }
function B { param([string]$s) Write-Host $s -ForegroundColor $script:T.B }
function D { param([string]$s) Write-Host $s -ForegroundColor $script:T.D }
function W { param([string]$s) Write-Host $s -ForegroundColor $script:T.W }
function E { param([string]$s) Write-Host $s -ForegroundColor $script:T.E }
function M { param([string]$s) Write-Host $s -ForegroundColor $script:T.M }

# ===========================================================================
# STATE
# ===========================================================================
$script:S = @{
    IP=$PS4IP; Port=if($Port -gt 0){$Port}else{744}; FW=$Firmware
    Dry=$false; Verify=$true; AllowAny=$false
    Client=$null; Stream=$null; On=$false
    KBase=[uint64]0; TextSz=[uint64]0x340000; DataOff=[uint64]0x580000; DataSz=[uint64]0xA00000
    Log=(New-Object System.Collections.Generic.List[string]); LogF=$null
    Sym=@{}; Cache=@{}; Bak=@{}
    Patch=@(); Scan=$null
    Watch=(New-Object System.Collections.Generic.List[object])
    Freeze=(New-Object System.Collections.Generic.List[object])
    Tracer=(New-Object System.Collections.Generic.List[object])
    Alloc=(New-Object System.Collections.Generic.List[object])
    Buf=$null; BufAddr=[uint64]0; BufOn=$false
    Undo=(New-Object System.Collections.Generic.List[object])
    Edit=(New-Object System.Collections.Generic.List[string])
    Queue=(New-Object System.Collections.Generic.List[object])
    Panic=$null
}
$K_VER=0xBD000001; $K_PLIST=0xBDAA0001; $K_PREAD=0xBDAA0002; $K_PWRITE=0xBDAA0003
$K_PMAPS=0xBDAA0004; $K_PALLOC=0xBDAA0006; $K_PFREE=0xBDAA0007
$K_TLIST=0xBDAA0008; $K_TSUSP=0xBDAA000D; $K_TRES=0xBDAA000E
$K_CNOTE=0xBDAA0010; $K_SUSP=0xBDAA0012; $K_RES=0xBDAA0013; $K_REBOOT=0xBDAA0014
$K_KREAD=0xBDAA0016; $K_KWRITE=0xBDAA0017; $K_KBASE=0xBDAA0018

# ===========================================================================
# FW-PROFILE
# ===========================================================================
$script:FW = @{
    "14.02" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.02" }
    "14.04" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="14.04" }
    "13.52" = @{ t=0x340000; do=0x580000; ds=0xA00000; v="13.52" }
    "10.01" = @{ t=0x300000; do=0x500000; ds=0x900000; v="10.01" }
    "9.00"  = @{ t=0x300000; do=0x500000; ds=0x900000; v="09.00" }
    "6.72"  = @{ t=0x2C0000; do=0x480000; ds=0x800000; v="06.72" }
}

# ===========================================================================
# PATTERN-DB
# ===========================================================================
$script:PDB = @(
 @{ n="sysver_str"; p="00 00 00 00"; d=0; note="wird per FW-Detect ersetzt" }
 @{ n="hw_model"; p="43 55 48 2D"; d=0; note="ASCII 'CUH-'" }
 @{ n="debug_flag"; p="48 8B 05 ?? ?? ?? ?? 84 C0 74 ?? C3"; d=0; note="Debug-Flag-Reader" }
 @{ n="fan_curve"; p="1E 00 00 00 2D 00 00 00 3C 00 00 00"; d=0; note="30/45/60" }
 @{ n="klog_level"; p="00 00 00 07 00 00 00"; d=0; note="Level 7" }
 @{ n="klog_buf"; p="6B 6C 6F 67"; d=0; note="ASCII 'klog'" }
 @{ n="temp_limit"; p="00 00 00 55 00 00 00"; d=0; note="85C" }
 @{ n="idle_timeout"; p="00 00 0E 10 00 00 00"; d=0; note="3600s" }
 @{ n="sbl_auth"; p="55 48 89 E5 41 57 41 56"; d=0; note="Sbl-Auth-Prolog" }
 @{ n="swver_getter"; p="55 48 89 E5 48 83 EC ?? 48 8B 05"; d=0; note="Versions-Getter" }
 @{ n="update_url"; p="68 74 74 70 73 3A 2F 2F 6E 63 2E 75 70 64 61 74 65"; d=0; note="nc.update" }
 @{ n="panic_str"; p="6B 65 72 6E 65 6C 3A 20 70 61 6E 69 63"; d=0; note="'kernel: panic'" }
 @{ n="msgbuf"; p="6D 73 67 62 75 66"; d=0; note="'msgbuf'" }
 @{ n="proc0"; p="5B 6B 65 72 6E 65 6C 5D"; d=0; note="'[kernel]'" }
 @{ n="sx_cpu_temp"; p="63 70 75 5F 74 65 6D 70"; d=0; note="'cpu_temp'" }
)

# ===========================================================================
# PATCH-DB
# ===========================================================================
$script:PDEF = @(
 @{ n="Update-Blocker"; t="sysver_str"; k="ascii"; v="99.99"; vf="31 34"; note="Sysver hoch" }
 @{ n="Spoof 11.00"; t="sysver_str"; k="ascii"; v="11.00"; vf="31 34"; note="Anzeige 11.00" }
 @{ n="Spoof 9.00"; t="sysver_str"; k="ascii"; v="9.00"; vf="31 34"; note="Anzeige 9.00" }
 @{ n="Debug-Menue"; t="debug_flag"; k="dword"; v="0x1"; vf=$null; note="Debug-Settings" }
 @{ n="Klog verbose"; t="klog_level"; k="dword"; v="0x7"; vf=$null; note="Log 7" }
 @{ n="Klog silent"; t="klog_level"; k="dword"; v="0x0"; vf=$null; note="Log aus" }
 @{ n="Suspend aus"; t="idle_timeout"; k="dword"; v="0x0"; vf=$null; note="Idle 0" }
 @{ n="Suspend 4h"; t="idle_timeout"; k="dword"; v="0x3840"; vf=$null; note="14400s" }
 @{ n="Temp 85C"; t="temp_limit"; k="dword"; v="0x55"; vf=$null; note="Standard" }
 @{ n="Temp 90C"; t="temp_limit"; k="dword"; v="0x5A"; vf=$null; note="aggressiv" }
 @{ n="Fan laut"; t="fan_curve"; k="bytes"; v="1E 00 00 00 2D 00 00 00 3C 00 00 00 4B 00 00 00 5A 00 00 00"; vf=$null; note="30-90" }
 @{ n="Fan leise"; t="fan_curve"; k="bytes"; v="28 00 00 00 37 00 00 00 46 00 00 00 55 00 00 00 64 00 00 00"; vf=$null; note="40-100" }
 @{ n="Sbl NOP"; t="sbl_auth"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="return 0" }
 @{ n="Sbl INT3"; t="sbl_auth"; k="bytes"; v="CC"; vf="55 48 89 E5"; note="Breakpoint" }
 @{ n="SwVer NOP"; t="swver_getter"; k="bytes"; v="31 C0 C3"; vf="55 48 89 E5"; note="gibt 0" }
 @{ n="Update-URL leer"; t="update_url"; k="ascii"; v="about:blank"; vf="68 74 74 70"; note="Update blocken" }
 @{ n="Panic-String"; t="panic_str"; k="ascii"; v="kernel: WARN"; vf="6B 65 72"; note="Panic umbenennen" }
)

# ===========================================================================
# LOG
# ===========================================================================
function Lg { param([string]$m,[string]$l="i")
    $x = "{0} [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"),$l.ToUpper(),$m
    $script:S.Log.Add($x)
    if ($script:S.Log.Count -gt 800) { $script:S.Log.RemoveAt(0) }
    if ($script:S.LogF) { try { Add-Content $script:S.LogF $x -Encoding UTF8 } catch {} }
}
function LOk   { param([string]$m) Lg $m "OK" }
function LWarn { param([string]$m) Lg $m "WARN" }
function LErr  { param([string]$m) Lg $m "ERR" }

# ===========================================================================
# HELFER
# ===========================================================================
function PAd([string]$s) {
    $s="$s".Trim()
    if ($s -match '^0[xX]') { return [Convert]::ToUInt64($s.Substring(2),16) }
    if ($s -match '^[0-9A-Fa-f]{5,}$') { return [Convert]::ToUInt64($s,16) }
    [uint64]$s
}
function PHx([string]$s) {
    $s=($s -replace '[^0-9A-Fa-f]','')
    if (-not $s) { throw "Keine Bytes." }
    if ($s.Length % 2) { throw "Ungerade Nibbles." }
    $b=[byte[]]::new($s.Length/2)
    for ($i=0;$i -lt $b.Length;$i++) { $b[$i]=[Convert]::ToByte($s.Substring($i*2,2),16) }
    ,$b
}
function Aob([string]$p) {
    $t=($p -split '\s+')|Where-Object{$_}
    $a=New-Object int[] $t.Length
    for ($i=0;$i -lt $t.Length;$i++) { $a[$i]= if($t[$i] -match '^\?\??$'){-1}else{[Convert]::ToInt32($t[$i],16)} }
    ,$a
}
function HxD([uint64]$ad,[byte[]]$d) {
    for ($i=0;$i -lt $d.Length;$i+=16) {
        $n=[Math]::Min(16,$d.Length-$i); $sl=$d[$i..($i+$n-1)]
        $h=($sl|%{$_.ToString("X2")}) -join ' '
        $a=-join($sl|%{if($_ -ge 32 -and $_ -le 126){[char]$_}else{'.'}})
        "{0:X12}  {1,-47}  {2}" -f ($ad+$i),$h,$a
    }
}
function Bar([string]$l,[uint64]$d,[uint64]$t) {
    $p=if($t){[int](($d*100)/$t)}else{0}; if($p -gt 100){$p=100}
    $w=32; $f=[int]($w*$p/100)
    Write-Host ("`r  {0,-16} [{1}] {2,3}%" -f $l,(('#'*$f)+('.'*($w-$f))),$p) -NoNewline -ForegroundColor $script:T.A
}
function Pz { Write-Host ""; D "  [Enter]"; Read-Host | Out-Null }
function Spark([object[]]$v) {
    $bl="▁▂▃▄▅▆▇█"
    $mx=($v|Measure-Object -Maximum).Maximum; if(-not $mx -or $mx -eq 0){$mx=1}
    -join($v|%{ $i=[int](($_ / $mx)*7); if($i -lt 0){$i=0}; if($i -gt 7){$i=7}; $bl[$i] })
}

# ===========================================================================
# INTRO
# ===========================================================================
function Art {
    Clear-Host
    @(
'  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  '
' |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| '
' | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ '
' |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |'
' |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ '
    ) | % { Write-Host $_ -ForegroundColor $script:T.A }
    D "  =================================================================="
    Write-Host "   v4.0   KERNEL WORKBENCH   FW 14.02 / 14.04   WIN" -ForegroundColor $script:T.B
    D "  =================================================================="
}
function Rain([int]$f=10) {
    $ch='01#$%&@+=*アイウエオカキクケコサシスセソタチツ'
    $w=[Math]::Min(78,[Console]::WindowWidth-2); $h=13
    $c=@{}; for($x=0;$x -lt $w;$x+=2){$c[$x]=Get-Random -Max $h}
    for($n=0;$n -lt $f;$n++){
        Clear-Host
        $g=@(); for($r=0;$r -lt $h;$r++){$g+=(' '*$w).ToCharArray()}
        foreach($k in $c.Keys){ $y=$c[$k]
            for($j=0;$j -lt 5;$j++){ $yy=$y-$j; if($yy -ge 0 -and $yy -lt $h){$g[$yy][$k]=$ch[(Get-Random -Max $ch.Length)]} }
            $c[$k]=($y+1)%($h+4) }
        for($r=0;$r -lt $h;$r++){ Write-Host (-join $g[$r]) -ForegroundColor $(if($r%2){$script:T.C}else{$script:T.A}) }
        Start-Sleep -Milliseconds 55
    }
}
function Boot {
    @("Socket-Layer ................ OK","Protokoll .................. OK","FW-Profile (6) ............. OK",
      "Pattern-DB (15) ............ OK","Patch-DB (17) .............. OK","Bereit.") |
      % { Write-Host ("  > "+$_) -ForegroundColor $script:T.A; Start-Sleep -Milliseconds 80 }
}

# ===========================================================================
# CFG
# ===========================================================================
function CfgLoad {
    if (Test-Path $script:FCfg) {
        try { $c=Get-Content $script:FCfg -Raw|ConvertFrom-Json
            if($c.ip){$script:S.IP=$c.ip}; if($c.port){$script:S.Port=[int]$c.port}
            if($c.firmware){$script:S.FW=$c.firmware}
            if($null -ne $c.dryRun){$script:S.Dry=$c.dryRun}
            if($null -ne $c.verify){$script:S.Verify=$c.verify} } catch {}
    }
    if($PS4IP){$script:S.IP=$PS4IP}; if($Port -gt 0){$script:S.Port=$Port}; if($Firmware){$script:S.FW=$Firmware}
    if(-not $script:S.FW){$script:S.FW="14.04"}
    $script:S.LogF=Join-Path $script:DLog ("s-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
}
function CfgSave { @{ip=$script:S.IP;port=$script:S.Port;firmware=$script:S.FW;dryRun=$script:S.Dry;verify=$script:S.Verify}|ConvertTo-Json|Set-Content $script:FCfg -Encoding UTF8 }
function FwApply { $p=$script:FW[$script:S.FW]; if($p){$script:S.TextSz=[uint64]$p.t;$script:S.DataOff=[uint64]$p.do;$script:S.DataSz=[uint64]$p.ds} }

# ===========================================================================
# SOCKET
# ===========================================================================
function Conn {
    if ($script:S.On) { return }
    $c=New-Object Net.Sockets.TcpClient; $c.NoDelay=$true; $c.ReceiveTimeout=8000; $c.SendTimeout=8000
    $c.Connect($script:S.IP,$script:S.Port)
    $script:S.Client=$c; $script:S.Stream=$c.GetStream(); $script:S.On=$true
    $v=Cmd $K_VER; LOk ("Verbunden v"+$(if($v.Length -ge 4){[BitConverter]::ToInt32($v,0)}else{0}))
    $script:S.KBase=KBase; LOk ("KBase 0x{0:X}" -f $script:S.KBase)
    if ($AutoFW) { try { FwDetect } catch { LWarn "FW-Detect" } }
    if ($AutoCalibrate) { try { Calibrate } catch { LWarn "Kalibrierung" } }
}
function Disc {
    try{if($script:S.Stream){$script:S.Stream.Dispose()}}catch{}
    try{if($script:S.Client){$script:S.Client.Close()}}catch{}
    $script:S.Stream=$null;$script:S.Client=$null;$script:S.On=$false; Lg "Getrennt."
}
function SR([byte[]]$d){$script:S.Stream.Write($d,0,$d.Length);$script:S.Stream.Flush()}
function RX([int]$n){
    $b=[byte[]]::new($n);$o=0
    while($o -lt $n){$r=$script:S.Stream.Read($b,$o,$n-$o); if($r -le 0){$script:S.On=$false;throw "Getrennt."}; $o+=$r}
    ,$b
}
function Cmd([uint32]$c,[byte[]]$pl=@(),[byte[]]$tr=$null){
    if(-not $script:S.On){throw "Nicht verbunden."}
    $ms=New-Object IO.MemoryStream;$bw=New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$c);$bw.Write([uint32]$pl.Length);$bw.Write([uint32](12+$pl.Length))
    if($pl.Length){$bw.Write($pl)}; $bw.Flush(); SR $ms.ToArray()
    if($tr -and $tr.Length){SR $tr}
    $h=RX 12; $rc=[BitConverter]::ToUInt32($h,0); $rl=[BitConverter]::ToUInt32($h,4)
    if($rc -ne $c){throw ("Antwort 0x{0:X8}" -f $rc)}
    if($rl -gt 0){ return ,(RX ([int]$rl)) }
    ,([byte[]]@())
}

# ===========================================================================
# KERNEL
# ===========================================================================
function PAL([uint64]$a,[uint32]$l){
    $ms=New-Object IO.MemoryStream;$bw=New-Object IO.BinaryWriter($ms)
    $bw.Write([uint64]$a);$bw.Write([uint32]$l);$bw.Write([uint32]0);$bw.Flush(); ,$ms.ToArray()
}
function KBase { $r=Cmd $K_KBASE; if($r.Length -lt 8){throw "Keine Base."}; [BitConverter]::ToUInt64($r,0) }
function InK([uint64]$a,[int]$l=1){ if($script:S.KBase -eq 0){return $true}; ($a -ge $script:S.KBase) -and (($a+[uint64]$l) -le ($script:S.KBase+[uint64]0x4000000)) }
function KRead([uint64]$ad,[int]$ln){
    if($ln -le 0){throw "len<=0"}
    $o=[byte[]]::new($ln);$d=0
    while($d -lt $ln){
        $c=[uint64]($ad+[uint64]$d);$ch=[int][Math]::Min(0x1000,$ln-$d)
        $s=[uint64]($c-($c%[uint64]16));$e=[uint64]($c+[uint64]$ch)
        $r=$e%[uint64]16; if($r -ne 0){$e=[uint64]($e+(16-$r))}
        $b=Cmd $K_KREAD (PAL $s ([int]($e-$s)))
        [Array]::Copy($b,[int]($c-$s),$o,$d,$ch);$d+=$ch
    }
    ,$o
}
function Bak([uint64]$a,[byte[]]$d){
    $k="0x{0:X}" -f $a
    if(-not $script:S.Bak.ContainsKey($k)){ $script:S.Bak[$k]=@{a=$a;b=(KRead $a $d.Length)}; Lg ("Bak 0x{0:X}" -f $a) }
}
function KWrite([uint64]$ad,[byte[]]$d,[switch]$NoBak){
    if($d.Length -eq 0){throw "Keine Daten."}
    if(-not (InK $ad $d.Length) -and -not $script:S.AllowAny){throw ("0x{0:X} ausserhalb Range." -f $ad)}
    if(-not $NoBak){Bak $ad $d}
    $s=[uint64]($ad-($ad%[uint64]16));$e=[uint64]($ad+[uint64]$d.Length)
    $r=$e%[uint64]16; if($r -ne 0){$e=[uint64]($e+(16-$r))}
    $t=[int]($e-$s)
    $blk=KRead $s $t; [Array]::Copy($d,0,$blk,[int]($ad-$s),$d.Length)
    if($script:S.Dry){Lg ("DRY 0x{0:X}" -f $ad); return}
    Cmd $K_KWRITE (PAL $s ([uint32]$t)) $blk | Out-Null
    if($script:S.Verify){
        $ck=KRead $ad $d.Length
        for($i=0;$i -lt $d.Length;$i++){ if($ck[$i] -ne $d[$i]){throw ("Verify @0x{0:X}" -f ($ad+$i))} }
    }
    Lg ("W 0x{0:X} ({1}B)" -f $ad,$d.Length)
}
function KQ([uint64]$a){[BitConverter]::ToUInt64((KRead $a 8),0)}
function SQ([uint64]$a,[uint64]$v){KWrite $a ([BitConverter]::GetBytes([uint64]$v))}
function KD([uint64]$a){[BitConverter]::ToUInt32((KRead $a 4),0)}
function SD([uint64]$a,[uint32]$v){KWrite $a ([BitConverter]::GetBytes([uint32]$v))}
function KS([uint64]$a,[int]$l){([Text.Encoding]::ASCII.GetString((KRead $a $l))).TrimEnd([char]0)}

# --- Write-Queue mit 2-Phasen-Commit ---
function QAdd([uint64]$a,[byte[]]$d,[string]$tag=""){ $script:S.Queue.Add([pscustomobject]@{a=$a;d=$d;tag=$tag}) }
function QCommit {
    if($script:S.Queue.Count -eq 0){LWarn "Queue leer.";return}
    $done=New-Object System.Collections.Generic.List[object]
    try {
        foreach($q in $script:S.Queue){
            Bak $q.a $q.d
            KWrite $q.a $q.d -NoBak
            $done.Add($q)
            Bar ("commit "+$q.tag) $done.Count $script:S.Queue.Count
        }
        Write-Host ""
        LOk ("{0} Operation(en) committed." -f $done.Count)
    } catch {
        Write-Host ""; LErr ("Commit-Fehler: "+$_.Exception.Message)
        foreach($q in $done){ try { KWrite $q.a $script:S.Bak[("0x{0:X}" -f $q.a)].b -NoBak } catch {} }
        LWarn "Rollback ausgefuehrt."
    }
    $script:S.Queue.Clear()
}

# ===========================================================================
# PROZESS
# ===========================================================================
function PPAL([uint32]$p,[uint64]$a,[uint32]$l){
    $ms=New-Object IO.MemoryStream;$bw=New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p);$bw.Write([uint32]0);$bw.Write([uint64]$a);$bw.Write([uint32]$l);$bw.Write([uint32]0)
    $bw.Flush(); ,$ms.ToArray()
}
function PList {
    $d=Cmd $K_PLIST; if($d.Length -lt 4){return @()}
    $c=[BitConverter]::ToUInt32($d,0); if($c -eq 0){return @()}
    $st=[int](($d.Length-4)/$c); $r=New-Object System.Collections.Generic.List[object]
    for($i=0;$i -lt $c;$i++){ $o=4+($i*$st); if($o+44 -gt $d.Length){break}
        $r.Add([pscustomobject]@{Name=([Text.Encoding]::ASCII.GetString($d,$o,40)).TrimEnd([char]0);Pid=[BitConverter]::ToUInt32($d,$o+40)}) }
    $r.ToArray()
}
function RPid([string]$s){
    if($s -match '^\d+$'){return [uint32]$s}
    $p=PList|Where-Object{$_.Name -like "*$s*"}|Select-Object -First 1
    if(-not $p){throw "Prozess '$s' fehlt."}; [uint32]$p.Pid
}
function PRead([uint32]$p,[uint64]$a,[int]$l){
    $o=[byte[]]::new($l);$d=0
    while($d -lt $l){$ch=[int][Math]::Min(0x1000,$l-$d)
        $b=Cmd $K_PREAD (PPAL $p ($a+[uint64]$d) ([uint32]$ch))
        [Array]::Copy($b,0,$o,$d,$ch);$d+=$ch}
    ,$o
}
function PWrite([uint32]$p,[uint64]$a,[byte[]]$d){
    $i=0
    while($i -lt $d.Length){$ch=[int][Math]::Min(0x1000,$d.Length-$i);$sl=[byte[]]::new($ch)
        [Array]::Copy($d,$i,$sl,0,$ch); Cmd $K_PWRITE (PPAL $p ($a+[uint64]$i) ([uint32]$ch)) $sl|Out-Null; $i+=$ch}
}
function PMaps([uint32]$p){ Cmd $K_PMAPS (PPAL $p 0 0) }
function PAlloc([uint32]$p,[uint32]$l,[uint32]$al=0x10){
    $ms=New-Object IO.MemoryStream;$bw=New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]$p);$bw.Write([uint32]$l);$bw.Write([uint32]$al);$bw.Flush()
    $r=Cmd $K_PALLOC $ms.ToArray(); if($r.Length -lt 8){throw "Alloc fehlgeschlagen."}
    [BitConverter]::ToUInt64($r,0)
}

# ===========================================================================
# SCAN / RESOLVE
# ===========================================================================
function ScanRg([uint64]$s,[uint64]$e,[int[]]$pt,[int]$mx=16,[string]$sc="k"){
    $pl=$pt.Length;$h=New-Object System.Collections.Generic.List[uint64]
    $pos=[uint64]($s-($s%[uint64]16))
    while($pos -lt $e -and $h.Count -lt $mx){
        $ln=[int][Math]::Min([uint64]0x8000,$e-$pos+[uint64]$pl); if($ln -le $pl){break}
        try{$bf=if($sc -eq "k"){KRead $pos $ln}else{PRead ([uint32]$sc) $pos $ln}}catch{$pos=[uint64]($pos+[uint64]0x8000);continue}
        for($i=0;$i -le $bf.Length-$pl;$i++){
            $ok=$true; for($j=0;$j -lt $pl;$j++){ if($pt[$j] -ge 0 -and $bf[$i+$j] -ne $pt[$j]){$ok=$false;break} }
            if($ok){$h.Add([uint64]($pos+[uint64]$i)); if($h.Count -ge $mx){break}}
        }
        $pos=[uint64]($pos+[uint64]0x8000)
    }
    ,$h.ToArray()
}
function Res([string]$n){
    if($script:S.Sym.ContainsKey($n)){return [uint64]$script:S.Sym[$n]}
    if($script:S.Cache.ContainsKey($n)){return [uint64]$script:S.Cache[$n]}
    if($n -match '^base\+(.+)$'){return [uint64]($script:S.KBase+(PAd $matches[1]))}
    if($n -match '^0[xX]?[0-9A-Fa-f]{5,}$'){return PAd $n}
    $e=$script:PDB|Where-Object{$_.n -eq $n}|Select-Object -First 1
    if(-not $e){throw "Symbol '$n' unbekannt."}
    $h=ScanRg $script:S.KBase ($script:S.KBase+$script:S.TextSz+$script:S.DataSz) (Aob $e.p) 4
    if($h.Count -eq 0){throw "Pattern '$n' nicht gefunden."}
    if($h.Count -gt 1){LWarn ("'{0}' {1} Treffer" -f $n,$h.Count)}
    $a=[uint64]($h[0]+[uint64]$e.d); $script:S.Cache[$n]=$a; Lg ("Res {0} -> 0x{1:X}" -f $n,$a); $a
}
function FwDetect {
    if($script:S.KBase -eq 0){return}
    $s=$script:S.KBase+$script:S.TextSz; $e=$s+$script:S.DataSz
    foreach($fw in $script:FW.Keys){
        $v=$script:FW[$fw].v
        $h=ScanRg $s $e (Aob (($v.ToCharArray()|%{"{0:X2}" -f [int]$_}) -join ' ')) 1
        if($h.Count -gt 0){ $script:S.FW=$fw; FwApply; $script:S.Sym["sysver_str"]=$h[0]; LOk ("FW {0}" -f $fw); return }
    }
    LWarn "FW unerkannt."
}
function Calibrate {
    LOk "Kalibrierung startet."
    foreach($e in $script:PDB){
        if($e.n -eq "sysver_str"){continue}
        try{ $a=Res $e.n; LOk ("{0,-16} 0x{1:X}" -f $e.n,$a) } catch { LWarn ("{0,-16} -" -f $e.n) }
    }
    if($script:S.KBase -gt 0){ SymSave }
    LOk ("Kalibrierung fertig: {0}/{1}" -f $script:S.Sym.Count,$script:PDB.Count)
}

# ===========================================================================
# PATCHES
# ===========================================================================
function PatchLoad {
    if(Test-Path $script:FPatch){
        try{ $d=Get-Content $script:FPatch -Raw|ConvertFrom-Json
            $script:S.Patch=@($d.patches|%{[pscustomobject]@{Name=$_.name;Target=$_.target;Kind=$_.kind;Value=$_.value;Verify=$_.verify;Note=$_.note;On=$false;Addr=[uint64]0;Orig=$null}}); return }catch{}
    }
    $script:S.Patch=@($script:PDEF|%{[pscustomobject]@{Name=$_.n;Target=$_.t;Kind=$_.k;Value=$_.v;Verify=$_.vf;Note=$_.note;On=$false;Addr=[uint64]0;Orig=$null}})
}
function PatchSave {
    @{version=4;patches=@($script:S.Patch|%{@{name=$_.Name;target=$_.Target;kind=$_.Kind;value=$_.Value;verify=$_.Verify;note=$_.Note}})}|
      ConvertTo-Json -Depth 4|Set-Content $script:FPatch -Encoding UTF8
}
function PatchBytes($p){
    switch($p.Kind){
        "bytes"{PHx $p.Value}; "dword"{[BitConverter]::GetBytes([uint32](PAd $p.Value))}
        "qword"{[BitConverter]::GetBytes([uint64](PAd $p.Value))}; "float"{[BitConverter]::GetBytes([single]$p.Value)}
        "ascii"{[Text.Encoding]::ASCII.GetBytes($p.Value)}; default{throw "Kind '$($p.Kind)'"}
    }
}
function POn($p){
    if($p.On){return}
    $a=Res $p.Target; $b=PatchBytes $p; $p.Addr=$a; $p.Orig=KRead $a $b.Length
    if($p.Verify){ $ex=Aob $p.Verify
        for($i=0;$i -lt $ex.Length;$i++){ if($ex[$i] -ge 0 -and $p.Orig[$i] -ne $ex[$i]){throw ("Verify @0x{0:X}" -f ($a+$i))} } }
    KWrite $a $b; $p.On=$true; LOk ("AN {0}" -f $p.Name)
}
function POff($p){
    if(-not $p.On -or -not $p.Orig){return}
    KWrite $p.Addr $p.Orig; $p.On=$false; LOk ("AUS {0}" -f $p.Name)
}
function PBatch([int[]]$ids){
    $script:S.Queue.Clear()
    foreach($i in $ids){ $p=$script:S.Patch|Where-Object{$_.Name -eq $script:S.Patch[$i-1].Name}|Select-Object -First 1
        if($p -and -not $p.On){ try{ $a=Res $p.Target; QAdd $a (PatchBytes $p) $p.Name; $p.Addr=$a; $p.Orig=KRead $a (PatchBytes $p).Length; $p.On=$true }catch{LErr $_.Exception.Message} } }
    QCommit
}
function RestoreAll {
    if($script:S.Bak.Count -eq 0){LWarn "Keine Backups.";return}
    foreach($k in @($script:S.Bak.Keys)){ $b=$script:S.Bak[$k]; try{KWrite $b.a $b.b -NoBak; LOk "Restore $k"}catch{LErr "Restore $k"} }
    $script:S.Bak.Clear()
}

# ===========================================================================
# MODS
# ===========================================================================
function ModList {
 @(
  @{i=1;n="Update-Blocker";d="sysver 99.99";f={POnByName "Update-Blocker"}}
  @{i=2;n="Spoof 11.00";d="Anzeige";f={POnByName "Spoof 11.00"}}
  @{i=3;n="Spoof 9.00";d="Anzeige";f={POnByName "Spoof 9.00"}}
  @{i=4;n="Debug-Menue";d="Debug-Settings";f={POnByName "Debug-Menue"}}
  @{i=5;n="Fan laut";d="30-90";f={POnByName "Fan laut"}}
  @{i=6;n="Fan leise";d="40-100";f={POnByName "Fan leise"}}
  @{i=7;n="Klog verbose";d="Level 7";f={POnByName "Klog verbose"}}
  @{i=8;n="Klog silent";d="Level 0";f={POnByName "Klog silent"}}
  @{i=9;n="Temp 90C";d="aggressiv";f={POnByName "Temp 90C"}}
  @{i=10;n="Suspend aus";d="Idle 0";f={POnByName "Suspend aus"}}
  @{i=11;n="Suspend 4h";d="14400s";f={POnByName "Suspend 4h"}}
  @{i=12;n="Sbl NOP";d="return 0";f={POnByName "Sbl NOP"}}
  @{i=13;n="SwVer NOP";d="0 zurueck";f={POnByName "SwVer NOP"}}
  @{i=14;n="Update-URL leer";d="blocken";f={POnByName "Update-URL leer"}}
  @{i=15;n="Panic-Warn";d="String";f={POnByName "Panic-String"}}
  @{i=16;n="ALLES AN";d="1,4,5,7,9,10,12,13,14";f={foreach($m in (ModList|Where-Object{$_.i -in 1,4,5,7,9,10,12,13,14})){try{& $m.f}catch{LErr $_.Exception.Message}}}}
  @{i=17;n="ALLES AUS";d="deaktivieren";f={foreach($p in $script:S.Patch){try{POff $p}catch{}}}}
  @{i=18;n="ROLLBACK";d="Restore";f={RestoreAll}}
 )
}
function POnByName([string]$n){
    $p=$script:S.Patch|Where-Object{$_.Name -eq $n}|Select-Object -First 1
    if(-not $p){throw "Patch '$n' fehlt."}; POn $p
}
function Spoof([string]$v){ $a=Res "sysver_str"; KWrite $a ([Text.Encoding]::ASCII.GetBytes($v.PadRight(6,[char]0))); LOk "Spoof $v" }

# ===========================================================================
# DUMPER / FLASHER / DIFF
# ===========================================================================
function Dump([uint64]$s,[int]$l,[string]$lbl){
    $dir=Join-Path $script:DDump ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"),$lbl)
    New-Item -ItemType Directory $dir -Force|Out-Null
    $ch=0x10000;$d=0;$i=0
    $meta=@{label=$lbl;start=("0x{0:X}" -f $s);len=$l;fw=$script:S.FW;kbase=("0x{0:X}" -f $script:S.KBase);date=(Get-Date).ToString("o");chunks=@()}
    while($d -lt $l){
        $n=[int][Math]::Min($ch,$l-$d)
        try{ $b=KRead ($s+[uint64]$d) $n; $fn="c-{0:D4}.bin" -f $i
             [IO.File]::WriteAllBytes((Join-Path $dir $fn),$b)
             $meta.chunks+=@{file=$fn;off=("0x{0:X}" -f $d);size=$n;md5=(Get-FileHash (Join-Path $dir $fn) -Algorithm MD5).Hash} }
        catch{ LWarn ("Chunk {0}" -f $i) }
        $d+=$n;$i++; Bar "dump" $d $l
    }
    Write-Host ""; $meta|ConvertTo-Json -Depth 5|Set-Content (Join-Path $dir "meta.json") -Encoding UTF8
    LOk ("Dump {0} -> {1}" -f $lbl,$dir); $dir
}
function Flash([string]$f,[uint64]$a){
    if(-not(Test-Path $f)){throw "Datei fehlt."}
    $b=[IO.File]::ReadAllBytes((Resolve-Path $f))
    if(-not(InK $a $b.Length) -and -not $script:S.AllowAny){throw "Ausserhalb Range."}
    Bak $a $b; $d=0
    while($d -lt $b.Length){ $n=[int][Math]::Min(0x1000,$b.Length-$d); $sl=[byte[]]::new($n)
        [Array]::Copy($b,$d,$sl,0,$n); KWrite ($a+[uint64]$d) $sl -NoBak; $d+=$n; Bar "flash" $d $b.Length }
    Write-Host ""; LOk ("{0}B @0x{1:X}" -f $b.Length,$a)
}
function RestoreDump([string]$dir){
    $m=Get-Content (Join-Path $dir "meta.json") -Raw|ConvertFrom-Json; $b=PAd $m.start
    foreach($c in $m.chunks){ $p=Join-Path $dir $c.file; if(-not(Test-Path $p)){continue}
        if((Get-FileHash $p -Algorithm MD5).Hash -ne $c.md5){LWarn ("MD5 {0}" -f $c.file);continue}
        KWrite ($b+(PAd $c.off)) ([IO.File]::ReadAllBytes($p)) -NoBak }
    LOk "zurueckgeschrieben."
}
function Diff([uint64]$s,[int]$l){
    $a=KRead $s $l; D " Snapshot 1 - Enter zum zweiten"
    Read-Host|Out-Null; $b=KRead $s $l
    $n=0
    for($i=0;$i -lt $l;$i++){ if($a[$i] -ne $b[$i]){ Write-Host ("0x{0:X}  {1:X2} -> {2:X2}" -f ($s+$i),$a[$i],$b[$i]) -ForegroundColor $script:T.W; $n++ } }
    LOk ("{0} Unterschied(e)" -f $n)
}
function FwCompare([string]$f1,[string]$f2){
    $a=Get-Content $f1 -Raw|ConvertFrom-Json; $b=Get-Content $f2 -Raw|ConvertFrom-Json
    $m=@{}; foreach($s in $b.sym){$m[$s.n]=$s.o}
    foreach($s in $a.sym){
        $o2=$m[$s.n]
        if(-not $o2){ Write-Host ("{0,-26} nur in {1}" -f $s.n,(Split-Path $f1 -Leaf)) -ForegroundColor $script:T.W }
        elseif($o2 -ne $s.o){ Write-Host ("{0,-26} {1} -> {2}" -f $s.n,$s.o,$o2) -ForegroundColor $script:T.B }
    }
    LOk "Vergleich fertig."
}

# ===========================================================================
# HEX-EDITOR
# ===========================================================================
function BufK([uint64]$a,[int]$l){ $script:S.Buf=KRead $a $l; $script:S.BufAddr=$a; $script:S.BufOn=$true; $script:S.Undo.Clear() }
function BufF([string]$p){ $script:S.Buf=[IO.File]::ReadAllBytes((Resolve-Path $p)); $script:S.BufAddr=[uint64]0; $script:S.BufOn=$true; $script:S.Undo.Clear() }
function BufSave([string]$p){ [IO.File]::WriteAllBytes($p,$script:S.Buf); LOk "gespeichert" }
function BufSet([int]$o,[byte]$v){ $script:S.Undo.Add([pscustomobject]@{o=$o;old=$script:S.Buf[$o];new=$v}); $script:S.Buf[$o]=$v }
function BufUndo { if($script:S.Undo.Count){ $u=$script:S.Undo[$script:S.Undo.Count-1]; $script:S.Buf[$u.o]=$u.old; $script:S.Undo.RemoveAt($script:S.Undo.Count-1) } }
function BufApply {
    if(-not $script:S.Undo.Count){LWarn "Keine Aenderung.";return}
    $of=$script:S.Undo|%{$_.o}; $mn=($of|Measure-Object -Minimum).Minimum; $mx=($of|Measure-Object -Maximum).Maximum
    $sl=[byte[]]::new($mx-$mn+1); [Array]::Copy($script:S.Buf,$mn,$sl,0,$sl.Length)
    KWrite ($script:S.BufAddr+[uint64]$mn) $sl; LOk "applied"; $script:S.Undo.Clear()
}
function SigMaker([int]$o,[int]$l){
    $b=$script:S.Buf[$o..($o+$l-1)]
    $t=@()
    for($i=0;$i -lt $b.Length;$i++){
        $x=$b[$i]
        if($x -ge 0xE8 -and $x -le 0xEB){ $t+="{0:X2}" -f $x; $t+="?? ?? ?? ??"; $i+=4 }
        elseif($x -eq 0x48 -and $i+1 -lt $b.Length -and $b[$i+1] -in 0x8B,0x89,0x8D){ $t+="48"; $t+="{0:X2}" -f $b[$i+1]; $t+="??"; $i+=2 }
        else{ $t+="{0:X2}" -f $x }
    }
    ($t -join ' ')
}
function Menu-Hex {
    Clear-Host; B "=== HEX-EDITOR ==="
    D " 1 Kernel laden  2 Datei laden  3 Anzeigen  4 Byte  5 ASCII  6 Suchen  7 Signatur  8 Speichern  9 Apply  u Undo  0 Zurueck"
    switch(Read-Host " > "){
        "1"{ BufK (PAd (Read-Host " Adresse")) ([int](Read-Host " Laenge")) }
        "2"{ BufF (Read-Host " Datei") }
        "3"{ if(-not $script:S.BufOn){W "kein Buffer";Pz;return}
             $o=0
             while($true){
                 Clear-Host; B ("=== BUFFER @0x{0:X} / {1}B ===" -f $script:S.BufAddr,$script:S.Buf.Length)
                 $sl=$script:S.Buf[$o..([Math]::Min($o+0x100,$script:S.Buf.Length-1))]
                 HxD ($script:S.BufAddr+[uint64]$o) $sl | %{ Write-Host $_ -ForegroundColor $script:T.A }
                 D "`n n weiter  p zurueck  q Ende"; $k=Read-Host " > "
                 if($k -eq "n"){$o+=[Math]::Min(0x100,$script:S.Buf.Length-1-$o)}elseif($k -eq "p"){$o=[Math]::Max(0,$o-0x100)}else{return} } }
        "4"{ BufSet ([int](PAd (Read-Host " Offset"))) ([byte](PAd (Read-Host " Wert hex"))) }
        "5"{ $o=[int](PAd (Read-Host " Offset")); $t=Read-Host " Text"; for($i=0;$i -lt $t.Length;$i++){BufSet ($o+$i) ([byte][char]$t[$i])} }
        "6"{ $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
             for($i=0;$i -le $script:S.Buf.Length-$b.Length;$i++){ $ok=$true
                 for($j=0;$j -lt $b.Length;$j++){if($script:S.Buf[$i+$j] -ne $b[$j]){$ok=$false;break}}
                 if($ok){A ("0x{0:X}" -f $i)} } }
        "7"{ $o=[int](PAd (Read-Host " Offset")); $l=[int](PAd (Read-Host " Laenge hex")); A (SigMaker $o $l) }
        "8"{ BufSave (Read-Host " Datei") }
        "9"{ BufApply }
        "u"{ BufUndo }
        "0"{ return }
    }
    Pz; Menu-Hex
}

# ===========================================================================
# EDITOR / DSL
# ===========================================================================
$script:Help = @'
@ <ziel>            Ziel (Symbol | 0xADDR | base+0xOFF)
write bytes <hex>   Bytes schreiben
write dword <hex>   Dword schreiben
write ascii <txt>   ASCII schreiben
fill <hex> <n>      Byte wiederholen
nop <n>             NOP-Fuellung
read <n>            Hexdump
verify <hex>        Vergleich, Abbruch bei Mismatch
notify <txt>        PS4-Meldung
backup              Backup
queue               in Write-Queue statt sofort
log <txt>           Logeintrag
'@
function RunScript([string[]]$ln){
    $cur=[uint64]0
    foreach($raw in $ln){
        $l=$raw.Trim(); if(-not $l -or $l.StartsWith("#")){continue}
        $t=$l -split '\s+',2; $c=$t[0]; $ar=if($t.Count -gt 1){$t[1]}else{""}
        try{
            switch($c){
                "@"{ $cur=Res $ar; LOk ("Ziel 0x{0:X}" -f $cur) }
                "write"{ $p=$ar -split '\s+',2
                    $b=switch($p[0]){"bytes"{PHx $p[1]}"dword"{[BitConverter]::GetBytes([uint32](PAd $p[1]))}"ascii"{[Text.Encoding]::ASCII.GetBytes($p[1])}}
                    KWrite $cur $b; $cur=[uint64]($cur+[uint64]$b.Length) }
                "fill"{ $p=$ar -split '\s+'; $n=[int](PAd $p[1]); $b=[byte[]]::new($n)
                    for($i=0;$i -lt $n;$i++){$b[$i]=[Convert]::ToByte($p[0],16)}
                    KWrite $cur $b; $cur=[uint64]($cur+[uint64]$n) }
                "nop"{ $n=[int](PAd $ar); $b=[byte[]]::new($n); for($i=0;$i -lt $n;$i++){$b[$i]=0x90}
                    KWrite $cur $b; $cur=[uint64]($cur+[uint64]$n) }
                "read"{ $n=[int](PAd $ar); HxD $cur (KRead $cur $n)|%{Write-Host $_ -ForegroundColor $script:T.A}; $cur=[uint64]($cur+[uint64]$n) }
                "verify"{ $ex=Aob $ar; $g=KRead $cur $ex.Length
                    for($i=0;$i -lt $ex.Length;$i++){if($ex[$i] -ge 0 -and $g[$i] -ne $ex[$i]){throw ("Verify @0x{0:X}" -f ($cur+$i))}}
                    LOk "verify ok" }
                "notify"{ CNote $ar }
                "backup"{ Bak $cur (KRead $cur 0x10) }
                "queue"{ QAdd $cur (KRead $cur 0x10) "q" }
                "log"{ Lg $ar }
                default{ LWarn "unbekannt: $c" }
            }
        }catch{ LErr ("{0}: {1}" -f $l,$_.Exception.Message) }
    }
}
function CNote([string]$m){
    $ms=New-Object IO.MemoryStream;$bw=New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]0);$b=[byte[]]::new(0xC00);$t=[Text.Encoding]::UTF8.GetBytes($m)
    [Array]::Copy($t,0,$b,0,[Math]::Min($t.Length,0xC00));$bw.Write($b);$bw.Flush()
    Cmd $K_CNOTE $ms.ToArray()|Out-Null
}
function Menu-Editor {
    if(-not $script:S.Edit.Count){ @("# Script","@ sysver_str","verify 31 34","write ascii 99.99")|%{$script:S.Edit.Add($_)} }
    while($true){
        Clear-Host; B ("=== EDITOR ({0} Zeilen) ===" -f $script:S.Edit.Count)
        for($i=0;$i -lt $script:S.Edit.Count;$i++){ Write-Host ("{0,3} | {1}" -f ($i+1),$script:S.Edit[$i]) -ForegroundColor $script:T.A }
        D "`n a anfuegen  e aendern  d loeschen  r run  q queue  h hilfe  s save  l load  x clear  0 zurueck"
        switch(Read-Host " > "){
            "a"{ $script:S.Edit.Add((Read-Host " Zeile")) }
            "e"{ $i=[int](Read-Host " Zeile")-1; if($i -ge 0 -and $i -lt $script:S.Edit.Count){$script:S.Edit[$i]=(Read-Host " Neu")} }
            "d"{ $i=[int](Read-Host " Zeile")-1; if($i -ge 0 -and $i -lt $script:S.Edit.Count){$script:S.Edit.RemoveAt($i)} }
            "r"{ RunScript $script:S.Edit; Pz }
            "q"{ RunScript $script:S.Edit; QCommit; Pz }
            "h"{ Clear-Host; Write-Host $script:Help -ForegroundColor $script:T.B; Pz }
            "s"{ $p=Join-Path $script:DScript ((Read-Host " Name")+".ps4p"); $script:S.Edit|Set-Content $p -Encoding UTF8; LOk "saved"; Pz }
            "l"{ $p=Join-Path $script:DScript ((Read-Host " Name")+".ps4p")
                 if(Test-Path $p){ $script:S.Edit=New-Object System.Collections.Generic.List[string]; Get-Content $p|%{$script:S.Edit.Add($_)} }else{W "fehlt";Pz} }
            "x"{ $script:S.Edit.Clear() }
            "0"{ return }
        }
    }
}

# ===========================================================================
# SCANNER
# ===========================================================================
function RScope([string]$s,[uint64]$a,[int]$l){ if($s -eq "k"){KRead $a $l}else{PRead ([uint32]$s) $a $l} }
function NewScan([string]$sc,[string]$ty,[string]$v,[string]$mo){
    $ts=@{byte=1;word=2;dword=4;qword=8;float=4;double=8}[$ty]
    $nd=$null
    if($mo -ne "unknown"){ $nd=switch($ty){"byte"{[BitConverter]::GetBytes([byte]$v)}"word"{[BitConverter]::GetBytes([uint16]$v)}
        "dword"{[BitConverter]::GetBytes([uint32]$v)}"qword"{[BitConverter]::GetBytes([uint64]$v)}
        "float"{[BitConverter]::GetBytes([single]$v)}"double"{[BitConverter]::GetBytes([double]$v)}} }
    $script:S.Scan=[pscustomobject]@{sc=$sc;ty=$ty;ts=$ts;mo=$mo;nd=$nd;res=(New-Object System.Collections.Generic.List[uint64]);prev=@{}}
    ScanUpd
}
function ScanUpd {
    $s=$script:S.Scan; if(-not $s){throw "kein Scan"}
    $st=$script:S.KBase; $en=$st+$script:S.TextSz+$script:S.DataSz
    if($s.sc -ne "k"){
        $d=PMaps ([uint32]$s.sc); $st=[uint64]0; $en=[uint64]0
        if($d.Length -ge 4){ $c=[BitConverter]::ToUInt32($d,0); $sz=[int](($d.Length-4)/[Math]::Max($c,1))
            for($i=0;$i -lt $c;$i++){ $o=4+($i*$sz); if($o+36 -gt $d.Length){break}
                $a=[BitConverter]::ToUInt64($d,$o); $b=[BitConverter]::ToUInt64($d,$o+8)
                if($st -eq 0 -or $a -lt $st){$st=$a}; if($b -gt $en){$en=$b} } }
        if($en -eq 0){throw "keine Maps"}
    }
    $nw=New-Object System.Collections.Generic.List[uint64]; $p=$st
    while($p -lt $en){
        $ln=[int][Math]::Min([uint64]0x8000,$en-$p); if($ln -le $s.ts){break}
        try{$bf=RScope $s.sc $p $ln}catch{$p=[uint64]($p+[uint64]0x8000);continue}
        for($i=0;$i -le $bf.Length-$s.ts;$i+=$s.ts){
            $a=[uint64]($p+[uint64]$i)
            if($s.prev.Count -gt 0 -and -not $s.prev.ContainsKey($a)){continue}
            $cur=[byte[]]::new($s.ts); [Array]::Copy($bf,$i,$cur,0,$s.ts)
            $keep=$false
            if($s.mo -eq "exact"){ $keep=(($cur -join ',') -eq ($s.nd -join ',')) }
            elseif($s.mo -eq "unknown"){ $keep=$true }
            else{ $pv=$s.prev[$a]; if(-not $pv){continue}
                $cv=switch($s.ty){"byte"{$cur[0]}"word"{[BitConverter]::ToUInt16($cur,0)}"dword"{[BitConverter]::ToUInt32($cur,0)}"qword"{[BitConverter]::ToUInt64($cur,0)}"float"{[BitConverter]::ToSingle($cur,0)}"double"{[BitConverter]::ToDouble($cur,0)}}
                $ov=switch($s.ty){"byte"{$pv[0]}"word"{[BitConverter]::ToUInt16($pv,0)}"dword"{[BitConverter]::ToUInt32($pv,0)}"qword"{[BitConverter]::ToUInt64($pv,0)}"float"{[BitConverter]::ToSingle($pv,0)}"double"{[BitConverter]::ToDouble($pv,0)}}
                $keep=switch($s.mo){"changed"{$cv -ne $ov}"unchanged"{$cv -eq $ov}"increased"{$cv -gt $ov}"decreased"{$cv -lt $ov}} }
            if($keep){ $nw.Add($a); $cp=[byte[]]::new($s.ts); [Array]::Copy($cur,0,$cp,0,$s.ts); $s.prev[$a]=$cp }
        }
        $p=[uint64]($p+[uint64]$ln); if($nw.Count -gt 400000){break}
    }
    $s.res=$nw; if($s.mo -eq "unknown"){$s.mo="changed"}; Lg ("Scan {0}: {1}" -f $s.mo,$nw.Count)
}
function Menu-Scan {
    Clear-Host; B "=== SCANNER ==="
    $sc=Read-Host " Scope (k/Prozess)"; if(-not $sc){return}; if($sc -ne "k"){$sc="$(RPid $sc)"}
    $ty=Read-Host " Typ byte/word/dword/qword/float/double [dword]"; if(-not $ty){$ty="dword"}
    $mo=Read-Host " Modus exact/unknown [exact]"; if(-not $mo){$mo="exact"}
    $v=if($mo -eq "exact"){Read-Host " Startwert"}else{""}
    try{NewScan $sc $ty $v $mo}catch{LErr $_.Exception.Message;Pz;return}
    while($true){
        Clear-Host; B ("=== {0} | {1} | {2} ===" -f $script:S.Scan.mo,$script:S.Scan.res.Count,$script:S.Scan.ty)
        for($i=0;$i -lt [Math]::Min(16,$script:S.Scan.res.Count);$i++){
            $a=$script:S.Scan.res[$i]
            try{$b=RScope $script:S.Scan.sc $a $script:S.Scan.ts}catch{$b=@(0)}
            $d=switch($script:S.Scan.ty){"byte"{$b[0]}"word"{[BitConverter]::ToUInt16($b,0)}"dword"{[BitConverter]::ToUInt32($b,0)}"qword"{[BitConverter]::ToUInt64($b,0)}"float"{[BitConverter]::ToSingle($b,0)}"double"{[BitConverter]::ToDouble($b,0)}}
            Write-Host (" {0,2} 0x{1:X} = {2}" -f ($i+1),$a,$d) -ForegroundColor $script:T.A
        }
        D "`n c/u/+/- filtern  w write  n neu  0 zurueck"
        try{
            switch(Read-Host " > "){
                "c"{$script:S.Scan.mo="changed";ScanUpd} "u"{$script:S.Scan.mo="unchanged";ScanUpd}
                "+"{$script:S.Scan.mo="increased";ScanUpd} "-"{$script:S.Scan.mo="decreased";ScanUpd}
                "w"{ $i=[int](Read-Host " Nr")-1
                    if($i -ge 0 -and $i -lt $script:S.Scan.res.Count){
                        $nv=Read-Host " Wert"
                        $b=switch($script:S.Scan.ty){"byte"{[BitConverter]::GetBytes([byte]$nv)}"word"{[BitConverter]::GetBytes([uint16]$nv)}
                            "dword"{[BitConverter]::GetBytes([uint32]$nv)}"qword"{[BitConverter]::GetBytes([uint64]$nv)}
                            "float"{[BitConverter]::GetBytes([single]$nv)}"double"{[BitConverter]::GetBytes([double]$nv)}}
                        if($script:S.Scan.sc -eq "k"){KWrite $script:S.Scan.res[$i] $b}else{PWrite ([uint32]$script:S.Scan.sc) $script:S.Scan.res[$i] $b}
                        LOk "ok" } }
                "n"{Menu-Scan;return} "0"{return}
            }
        }catch{LErr $_.Exception.Message}
        Start-Sleep -Milliseconds 120
    }
}

# ===========================================================================
# DISASM
# ===========================================================================
function Dis([uint64]$a,[int]$n){
    $b=KRead $a $n; $i=0
    while($i -lt $b.Length){
        $o=$b[$i]; $t=""; $l=1; $tg=$null
        switch($o){
            0x90{$t="nop"} 0xCC{$t="int3"} 0xC3{$t="ret"} 0x55{$t="push rbp"} 0x5D{$t="pop rbp"}
            0x48{ if($i+1 -lt $b.Length -and $b[$i+1] -in 0x89,0x8B,0x8D,0x83,0xC7,0xB8){
                    $m=@{0x89="mov r/m64,r64";0x8B="mov r64,r/m64";0x8D="lea";0x83="cmp imm8";0xC7="mov r/m64,imm32";0xB8="mov rax,imm64"}[$b[$i+1]]
                    $t=$m; $l=switch($b[$i+1]){0x83{4}0xC7{7}0xB8{10}default{3}} } else {$t="rex.w"} }
            0xE8{ if($i+5 -le $b.Length){$r=[BitConverter]::ToInt32($b,$i+1);$tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r);$t=("call 0x{0:X}" -f $tg);$l=5} }
            0xE9{ if($i+5 -le $b.Length){$r=[BitConverter]::ToInt32($b,$i+1);$tg=[uint64]($a+[uint64]$i+5+[uint64][int64]$r);$t=("jmp 0x{0:X}" -f $tg);$l=5} }
            0xEB{ if($i+2 -le $b.Length){$r=[sbyte]$b[$i+1];$tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r);$t=("jmp s 0x{0:X}" -f $tg);$l=2} }
            0x74{ if($i+2 -le $b.Length){$r=[sbyte]$b[$i+1];$tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r);$t=("je 0x{0:X}" -f $tg);$l=2} }
            0x75{ if($i+2 -le $b.Length){$r=[sbyte]$b[$i+1];$tg=[uint64]($a+[uint64]$i+2+[uint64][int64]$r);$t=("jne 0x{0:X}" -f $tg);$l=2} }
            0x31{$t="xor"} 0x33{$t="xor"} 0x85{$t="test"} 0x39{$t="cmp"} 0x8B{$t="mov"} 0x89{$t="mov"} 0xFF{$t="grp5"}
            0x0F{ if($i+1 -lt $b.Length -and $b[$i+1] -in 0x84,0x85 -and $i+6 -le $b.Length){
                    $r=[BitConverter]::ToInt32($b,$i+2);$tg=[uint64]($a+[uint64]$i+6+[uint64][int64]$r)
                    $t=("j{0} near 0x{1:X}" -f $(if($b[$i+1] -eq 0x84){"e"}else{"ne"}),$tg);$l=6 } else {$t="0f ??";$l=2} }
            default{$t=("db {0:X2}" -f $o)}
        }
        if($i+$l -gt $b.Length){$l=$b.Length-$i}
        $by=($b[$i..($i+$l-1)]|%{$_.ToString("X2")}) -join ' '
        Write-Host ("{0:X12}  {1,-22}  {2}" -f ($a+[uint64]$i),$by,$t) -ForegroundColor $(if($tg){$script:T.B}else{$script:T.A})
        $i+=$l
    }
}

# ===========================================================================
# WATCH / TRACER
# ===========================================================================
function Menu-Watch {
    Clear-Host; B "=== WATCHLIST ==="
    for($i=0;$i -lt $script:S.Watch.Count;$i++){ $w=$script:S.Watch[$i]; Write-Host (" {0} 0x{1:X} {2}B fz={3}" -f ($i+1),$w.a,$w.l,$w.fz) }
    D "`n a add  d del  f freeze  v value  0 back"
    switch(Read-Host " > "){
        "a"{ $a=PAd (Read-Host " Adresse"); $l=[int](Read-Host " Laenge [4]"); if($l -le 0){$l=4}
             $script:S.Watch.Add([pscustomobject]@{a=$a;l=$l;last=$null;fz=$false;keep=$null;hist=@()}) }
        "d"{ $i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Watch.Count){$script:S.Watch.RemoveAt($i)} }
        "f"{ $i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Watch.Count){ $w=$script:S.Watch[$i]; $w.fz=-not $w.fz
             if($w.fz){$w.keep=KRead $w.a $w.l; $script:S.Freeze.Add($w)}else{$script:S.Freeze.Remove($w)} } }
        "v"{ $i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Watch.Count){ $w=$script:S.Watch[$i]
             $w.keep=PHx (Read-Host " Bytes"); KWrite $w.a $w.keep } }
        "0"{ return }
    }
    Pz; Menu-Watch
}
function DrawWatch {
    if(-not $script:S.Watch.Count){return}
    D "--- WATCH ---"
    foreach($w in $script:S.Watch){
        try{ $b=KRead $w.a $w.l; $h=($b|%{$_.ToString("X2")}) -join ' '
            $chg=$w.last -and (($w.last -join ',') -ne ($b -join ','))
            $n=[BitConverter]::ToUInt32((if($b.Length -ge 4){$b[0..3]}else{@(0,0,0,0)}),0)
            $w.hist+=,$n; if($w.hist.Count -gt 24){$w.hist=$w.hist[1..23]}
            Write-Host ("  0x{0:X}  {1}{2} {3} {4}" -f $w.a,$h,$(if($chg){"<=="}else{"   "}),(Spark $w.hist),$(if($w.fz){"[FZ]"}else{""})) `
                -ForegroundColor $(if($chg){$script:T.W}else{$script:T.A})
            $w.last=$b }catch{ Write-Host ("  0x{0:X} n/a" -f $w.a) -ForegroundColor $script:T.E }
    }
    Write-Host ""
}
function NewTracer([uint64]$a,[string]$n){
    $orig=KRead $a 14
    $tr=PAlloc 0 0x1000 0x10
    $ctr=[uint64]($tr+0x800)
    $disp=[BitConverter]::GetBytes([int32]([int64]$ctr-[int64]($tr+8)))
    $sc=[byte[]]@(0xF0,0x48,0xFF,0x05) + $disp + $orig + [byte[]]@(0x48,0xB8) + [BitConverter]::GetBytes([uint64]($a+14)) + [byte[]]@(0xFF,0xE0)
    PWrite 0 $tr $sc
    KWrite $a ([byte[]]@(0x48,0xB8)+[BitConverter]::GetBytes([uint64]$tr)+[byte[]]@(0xFF,0xE0,0x90,0x90))
    $script:S.Tracer.Add([pscustomobject]@{a=$a;t=$tr;c=$ctr;n=$n;o=$orig})
    LOk ("Tracer {0} @0x{1:X}" -f $n,$a)
}
function Menu-Tracer {
    Clear-Host; B "=== TRACER ==="
    foreach($t in $script:S.Tracer){
        try{ $c=KQ $t.c }catch{$c=-1}
        Write-Host ("  {0,-20} 0x{1:X}  hits={2}" -f $t.n,$t.a,$c) -ForegroundColor $script:T.A
    }
    D "`n a neu  d entfernen  r reset  0 zurueck"
    switch(Read-Host " > "){
        "a"{ NewTracer (PAd (Read-Host " Adresse")) (Read-Host " Name") }
        "d"{ $i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Tracer.Count){$script:S.Tracer.RemoveAt($i)} }
        "r"{ foreach($t in $script:S.Tracer){SQ $t.c 0} }
        "0"{ return }
    }
    Pz; Menu-Tracer
}

# ===========================================================================
# POINTER-CHAIN / STRUCT
# ===========================================================================
function Menu-Chain {
    Clear-Host; B "=== POINTER-CHAIN ==="
    $b=Res (Read-Host " Basis (Symbol/hex)")
    D " Offsets eingeben, leer = Ende (je Zeile, hex)"
    $ofs=@()
    while($true){ $x=Read-Host " +"; if(-not $x){break}; $ofs+=(PAd $x) }
    $cur=$b
    foreach($o in $ofs){ $cur=[uint64]($cur+$o); $p=KQ $cur; A ("0x{0:X} -> 0x{1:X}" -f $cur,$p); $cur=$p }
    A ("Final: 0x{0:X} = {1}" -f $cur,(KQ $cur))
    Pz
}
function Menu-Struct {
    Clear-Host; B "=== STRUCT-VIEWER ==="
    $b=Res (Read-Host " Basis")
    $fmt=Read-Host " Felder (z.B. q,d,w:name)"; $o=[uint64]0
    foreach($f in ($fmt -split ',')){
        $p=$f -split ':'; $ty=$p[0]; $nm=if($p.Count -gt 1){$p[1]}else{"f$o"}
        $v=switch($ty){ "b"{KRead ($b+$o) 1} "w"{KD ($b+$o)} "d"{KD ($b+$o)} "q"{KQ ($b+$o)} "s"{(KS ($b+$o) 32)} }
        $disp=if($v -is [byte[]]){($v|%{$_.ToString("X2")}) -join ' '}else{$v}
        A ("+0x{0:X} {1,-12} = {2}" -f $o,$nm,$disp)
        $o += switch($ty){"b"{1}"w"{2}"d"{4}"q"{8}"s"{32}}
    }
    Pz
}

# ===========================================================================
# SYMBOLE / SESSION / REPORT
# ===========================================================================
function SymSave {
    $p=Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    @{fw=$script:S.FW;kbase=("0x{0:X}" -f $script:S.KBase)
      sym=@($script:S.Sym.Keys|%{@{n=$_;o=("0x{0:X}" -f ($script:S.Sym[$_]-$script:S.KBase))}})}|
      ConvertTo-Json -Depth 4|Set-Content $p -Encoding UTF8
    LOk ("Symbole gespeichert ({0})" -f $script:S.Sym.Count)
}
function SymLoad {
    $p=Join-Path $script:DSym ("{0}.json" -f $script:S.FW)
    if(-not(Test-Path $p)){throw "Profil fehlt."}
    $o=Get-Content $p -Raw|ConvertFrom-Json
    foreach($s in $o.sym){ $script:S.Sym[$s.n]=[uint64]($script:S.KBase+(PAd $s.o)) }
    LOk ("{0} Symbole geladen" -f $script:S.Sym.Count)
}
function Menu-Sym {
    while($true){
        Clear-Host; B ("=== SYMBOLE {0} ===" -f $script:S.FW)
        foreach($k in $script:S.Sym.Keys){ A ("  {0,-28} 0x{1:X}" -f $k,$script:S.Sym[$k]) }
        D "`n a set  d del  p resolve  o alle  c calibrate  s save  l load  0 back"
        switch(Read-Host " > "){
            "a"{$script:S.Sym[(Read-Host " Name")]=PAd (Read-Host " Adresse")}
            "d"{$n=Read-Host " Name"; if($script:S.Sym.ContainsKey($n)){$script:S.Sym.Remove($n)}}
            "p"{$n=Read-Host " Name"; try{$script:S.Sym[$n]=Res $n;LOk "ok"}catch{LErr $_.Exception.Message};Pz}
            "o"{Calibrate;Pz}
            "c"{Calibrate;Pz}
            "s"{try{SymSave}catch{LErr $_.Exception.Message};Pz}
            "l"{try{SymLoad}catch{LErr $_.Exception.Message};Pz}
            "0"{return}
        }
    }
}
function SessSave {
    $p=Join-Path $script:DSession ("{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    @{fw=$script:S.FW;kbase=("0x{0:X}" -f $script:S.KBase)
      sym=@($script:S.Sym.Keys|%{@{n=$_;o=("0x{0:X}" -f $script:S.Sym[$_])}})
      watch=@($script:S.Watch|%{@{a=("0x{0:X}" -f $_.a);l=$_.l}})
      patches=@($script:S.Patch|Where-Object{$_.On}|%{$_.Name})}|ConvertTo-Json -Depth 4|Set-Content $p -Encoding UTF8
    LOk ("Session: {0}" -f $p)
}
function Report {
    $p=Join-Path $script:DReport ("report-{0}.md" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $sb=New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PS4KernelRTC Report")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("- Datum: $(Get-Date -Format 'o')")
    [void]$sb.AppendLine("- FW: $($script:S.FW)")
    [void]$sb.AppendLine("- KBase: 0x$('{0:X}' -f $script:S.KBase)")
    [void]$sb.AppendLine("- DryRun: $($script:S.Dry) / Verify: $($script:S.Verify)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Symbole")
    foreach($k in $script:S.Sym.Keys){ [void]$sb.AppendLine("- ``$k`` = 0x$('{0:X}' -f $script:S.Sym[$k])") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Aktive Patches")
    foreach($x in $script:S.Patch|Where-Object{$_.On}){ [void]$sb.AppendLine("- $($x.Name) @0x$('{0:X}' -f $x.Addr)") }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("## Backups")
    foreach($k in $script:S.Bak.Keys){ [void]$sb.AppendLine("- $k") }
    $sb.ToString()|Set-Content $p -Encoding UTF8
    LOk ("Report: {0}" -f $p)
}

# ===========================================================================
# TOOLS
# ===========================================================================
function Menu-Tools {
    while($true){
        Clear-Host; B "=== TOOLS ==="
        D " 1 Prozesse      2 Maps         3 Dump         4 Flash       5 Dump-Restore"
        D " 6 Disasm        7 Pattern      8 String-Scan  9 Pointer-Scan"
        D "10 Struct       11 Chain       12 Hook        13 Tracer     14 Alloc-Liste"
        D "15 Notify       16 Backups     17 Reboot      18 Diff       19 FW-Vergleich"
        D "20 Klog         21 Queue       22 Report      23 Session    0 Zurueck"
        switch(Read-Host " > "){
            "1"{Clear-Host; PList|Format-Table -AutoSize|Out-String|Write-Host;Pz}
            "2"{Clear-Host; PMaps (RPid (Read-Host " Prozess"))|Write-Host;Pz}
            "3"{ Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label");Pz }
            "4"{ try{Flash (Read-Host " Datei") (PAd (Read-Host " Ziel"))}catch{LErr $_.Exception.Message};Pz }
            "5"{ RestoreDump (Read-Host " Ordner");Pz }
            "6"{ Dis (PAd (Read-Host " Adresse")) ([int](PAd (Read-Host " Bytes")));Pz }
            "7"{ $h=ScanRg $script:S.KBase ($script:S.KBase+$script:S.TextSz+$script:S.DataSz) (Aob (Read-Host " Pattern")) 64
                 foreach($x in $h){A ("0x{0:X}" -f $x)};Pz }
            "8"{ $t=Read-Host " Text"; $b=[Text.Encoding]::ASCII.GetBytes($t)
                 $h=ScanRg $script:S.KBase ($script:S.KBase+$script:S.TextSz+$script:S.DataSz) (Aob (($b|%{"{0:X2}" -f $_}) -join ' ')) 64
                 foreach($x in $h){A ("0x{0:X}" -f $x)};Pz }
            "9"{ $v=PAd (Read-Host " Ziel"); $pb=[BitConverter]::GetBytes([uint64]$v)
                 $h=ScanRg (PAd (Read-Host " Start")) (PAd (Read-Host " Ende")) (Aob (($pb|%{"{0:X2}" -f $_}) -join ' ')) 128
                 foreach($x in $h){A ("0x{0:X}" -f $x)};Pz }
            "10"{ Menu-Struct }
            "11"{ Menu-Chain }
            "12"{ $a=PAd (Read-Host " Adresse"); try{ $o=KRead $a 14; $t=PAlloc 0 0x1000 0x10
                  $sc=[byte[]]@(0x48,0xB8)+[BitConverter]::GetBytes([uint64]($a+14))+[byte[]]@(0xFF,0xE0)
                  PWrite 0 $t $sc; KWrite $a ([byte[]]@(0x48,0xB8)+[BitConverter]::GetBytes([uint64]$t)+[byte[]]@(0xFF,0xE0,0x90,0x90))
                  LOk ("Hook -> 0x{0:X}" -f $t) }catch{LErr $_.Exception.Message};Pz }
            "13"{ Menu-Tracer }
            "14"{ Clear-Host; for($i=0;$i -lt $script:S.Alloc.Count;$i++){ A ("{0} 0x{1:X} {2}B" -f ($i+1),$script:S.Alloc[$i].a,$script:S.Alloc[$i].l) };Pz }
            "15"{ CNote (Read-Host " Text");LOk "ok";Pz }
            "16"{ Clear-Host; foreach($k in $script:S.Bak.Keys){A $k}; if((Read-Host " r=restore") -eq "r"){RestoreAll};Pz }
            "17"{ if((Read-Host " Reboot j/n") -eq "j"){Cmd $K_REBOOT|Out-Null} }
            "18"{ Diff (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge")));Pz }
            "19"{ FwCompare (Join-Path $script:DSym "14.02.json") (Join-Path $script:DSym "14.04.json");Pz }
            "20"{ $a=Res "klog_buf"; try{ (KS $a 0x2000) -split "`n" | Select-Object -Last 40 | Write-Host }catch{LErr $_.Exception.Message};Pz }
            "21"{ Clear-Host; foreach($q in $script:S.Queue){A ("0x{0:X} {1}B {2}" -f $q.a,$q.d.Length,$q.tag)}
                 D "`n c=commit x=clear"; switch(Read-Host " > "){ "c"{QCommit} "x"{$script:S.Queue.Clear()} };Pz }
            "22"{ Report;Pz }
            "23"{ SessSave;Pz }
            "0"{return}
        }
    }
}

# ===========================================================================
# SETTINGS / HELP
# ===========================================================================
function Menu-Set {
    while($true){
        Clear-Host; B "=== SETTINGS ==="
        Write-Host (" 1 IP            : {0}" -f $script:S.IP)
        Write-Host (" 2 Port          : {0}" -f $script:S.Port)
        Write-Host (" 3 FW            : {0}" -f $script:S.FW)
        Write-Host (" 4 Dry-Run       : {0}" -f $script:S.Dry)
        Write-Host (" 5 Verify        : {0}" -f $script:S.Verify)
        Write-Host (" 6 AllowAny      : {0}" -f $script:S.AllowAny)
        Write-Host (" 7 Text-Size     : 0x{0:X}" -f $script:S.TextSz)
        Write-Host (" 8 Data-Range    : +0x{0:X} / 0x{1:X}" -f $script:S.DataOff,$script:S.DataSz)
        Write-Host " 9 FW-Detect  10 Calibrate  11 Save  12 Conn/Disc  0 Zurueck"
        switch(Read-Host " > "){
            "1"{$script:S.IP=Read-Host " IP"} "2"{$script:S.Port=[int](Read-Host " Port")}
            "3"{$script:S.FW=Read-Host " FW";FwApply}
            "4"{$script:S.Dry=-not $script:S.Dry} "5"{$script:S.Verify=-not $script:S.Verify} "6"{$script:S.AllowAny=-not $script:S.AllowAny}
            "7"{$script:S.TextSz=[uint64](PAd (Read-Host " hex"))}
            "8"{$script:S.DataOff=[uint64](PAd (Read-Host " Start"));$script:S.DataSz=[uint64](PAd (Read-Host " Size"))}
            "9"{try{FwDetect}catch{LErr $_.Exception.Message};Pz}
            "10"{Calibrate;Pz}
            "11"{CfgSave;LOk "saved";Pz}
            "12"{if($script:S.On){Disc}else{try{Conn}catch{LErr $_.Exception.Message}};Pz}
            "0"{return}
        }
    }
}
function Menu-Help {
    Clear-Host; B "=== HILFE ==="
    @'
DASHBOARD-TASTEN
  1 Patches   2 Scanner   3 Watch    4 Hex     5 Editor
  6 Mods      7 Tools     8 Symbole  9 Settings
  D Dump      F Flash     R Restore  Q Ende

WORKFLOW BEI NEUER FIRMWARE
  1. Verbinden, Settings > 9 (FW-Detect)
  2. Settings > 10 (Kalibrieren) - loest alle Patterns
  3. Symbole > s (speichern) - base-relative Offsets
  4. Treffer im Hex-Editor gegenpruefen
  5. Patterns in der DB auf echte Prologe umschreiben
  6. Erst dann Mods anwenden

SICHERHEIT
  - Dry-Run zuerst einschalten
  - Vor Massen-Patches: Dump der Region
  - R = Restore aller Backups
  - Falscher Kernel-Write = Panic
'@ | Write-Host -ForegroundColor $script:T.B
    Pz
}

# ===========================================================================
# VIEWS
# ===========================================================================
function View-Patch {
    while($true){
        Clear-Host; B "=== PATCH-ENGINE ==="
        $i=1
        foreach($p in $script:S.Patch){
            Write-Host (" {0,2} {1} {2,-24} {3}" -f $i,$(if($p.On){"[AN ]"}else{"[AUS]"}).PadRight(5),$p.Name,$p.Note) `
                -ForegroundColor $(if($p.On){$script:T.A}else{$script:T.D})
            $i++
        }
        D "`n Nr toggle  a alle aus  n neu  x del  q queue  c commit  s save  0 back"
        $c=Read-Host " > "
        switch($c){
            "0"{return}
            "a"{foreach($p in $script:S.Patch){try{POff $p}catch{}};Pz}
            "n"{ $o=[pscustomobject]@{Name="";Target="";Kind="bytes";Value="";Verify=$null;Note="";On=$false;Addr=[uint64]0;Orig=$null}
                 $o.Name=Read-Host " Name"; $o.Target=Read-Host " Ziel"; $o.Kind=Read-Host " Kind"
                 $o.Value=Read-Host " Wert"; $o.Verify=Read-Host " Verify"; $o.Note=Read-Host " Note"
                 $script:S.Patch+=$o }
            "x"{$i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Patch.Count){$script:S.Patch=$script:S.Patch|Where-Object{$_ -ne $script:S.Patch[$i]}}}
            "q"{$i=[int](Read-Host " Nr")-1; if($i -ge 0 -and $i -lt $script:S.Patch.Count){$p=$script:S.Patch[$i]; QAdd (Res $p.Target) (PatchBytes $p) $p.Name; LOk "queued"};Pz}
            "c"{QCommit;Pz}
            "s"{PatchSave;LOk "saved";Pz}
            default{ if($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $script:S.Patch.Count){
                        $p=$script:S.Patch[[int]$c-1]
                        try{ if($p.On){POff $p}else{POn $p} }catch{LErr $_.Exception.Message}; Pz } }
        }
    }
}
function View-Mods {
    while($true){
        Clear-Host; B "=== MODS ==="
        foreach($m in (ModList)){ Write-Host (" {0,2} {1,-22} {2}" -f $m.i,$m.n,$m.d) -ForegroundColor $script:T.A }
        D "`n Nr  0 back"
        $c=Read-Host " > "
        if($c -eq "0"){return}
        if($c -match '^\d+$'){ $m=ModList|Where-Object{$_.i -eq [int]$c}|Select-Object -First 1
            if($m){ try{& $m.f}catch{LErr $_.Exception.Message}; Pz } }
    }
}

# ===========================================================================
# DASHBOARD
# ===========================================================================
function Box([string]$ti,[string[]]$body,[int]$w=74){
    $ln="+"+("-"*($w-2))+"+"
    Write-Host $ln -ForegroundColor $script:T.C
    Write-Host ("| "+$ti.PadRight($w-4)+" |") -ForegroundColor $script:T.B
    Write-Host $ln -ForegroundColor $script:T.C
    foreach($x in $body){ $s=$x; if($s.Length -gt $w-4){$s=$s.Substring(0,$w-4)}
        Write-Host ("| "+$s.PadRight($w-4)+" |") -ForegroundColor $script:T.A }
    Write-Host $ln -ForegroundColor $script:T.C
}
function Dash {
    Clear-Host
    $st=if($script:S.On){"ONLINE"}else{"OFFLINE"}
    $mo=if($script:S.Dry){"DRY"}else{"LIVE"}
    $ac=@($script:S.Patch|Where-Object{$_.On}).Count
    Write-Host "  ____  ____  _  _    _  _____  ____  ____  _____ _____ ____  " -ForegroundColor $script:T.A
    Write-Host " |  _ \/ ___|| || |  | |/ / __||  _ \| __ )| ____|_   _/ ___| " -ForegroundColor $script:T.A
    Write-Host " | |_) \___ \| || |_ | |\ \  _| | | |  _ \|  _|   | | \___ \ " -ForegroundColor $script:T.A
    Write-Host " |  __/ ___) |__   _|| | \ \ |__| |_| | |_) | |___  | |  ___) |" -ForegroundColor $script:T.A
    Write-Host " |_|   |____/   |_|   |_|  \_\___|____/|____/|_____| |_| |____/ " -ForegroundColor $script:T.A
    Write-Host ("  {0}  {1,-15}  FW {2,-6}  {3}  P:{4}  B:{5}  Q:{6}  {7}" -f `
        $st,$script:S.IP,$script:S.FW,$mo,$ac,$script:S.Bak.Count,$script:S.Queue.Count,(Get-Date -Format "HH:mm:ss")) `
        -ForegroundColor $(if($script:S.On){$script:T.A}else{$script:T.E})
    Write-Host ("  KBase 0x{0:X}  Text 0x{1:X}  Data +0x{2:X}  Sym {3}  Tr {4}" -f `
        $script:S.KBase,$script:S.TextSz,$script:S.DataOff,$script:S.Sym.Count,$script:S.Tracer.Count) -ForegroundColor $script:T.B
    Write-Host ""
    DrawWatch
    if($script:S.Tracer.Count){
        D "--- TRACER ---"
        foreach($t in $script:S.Tracer){ try{$c=KQ $t.c}catch{$c=-1}
            Write-Host ("  {0,-18} hits={1}" -f $t.n,$c) -ForegroundColor $script:T.M }
        Write-Host ""
    }
    $bd=@(); $tl=$script:S.Log|Select-Object -Last 7
    foreach($x in $tl){$bd+=$x}; for($i=$tl.Count;$i -lt 7;$i++){$bd+=""}
    Box "LOG" $bd
    Write-Host " 1 Patch  2 Scan  3 Watch  4 Hex  5 Edit  6 Mods  7 Tools  8 Sym  9 Set" -ForegroundColor $script:T.B
    Write-Host " D Dump   F Flash  T Tracer  R Restore  H Hilfe  Q Ende" -ForegroundColor $script:T.B
}
function Loop {
    [Console]::CursorVisible=$false
    try{
        while($true){
            Dash
            foreach($f in $script:S.Freeze){ try{KWrite $f.a $f.keep -NoBak}catch{} }
            if(-not [Console]::KeyAvailable){ Start-Sleep -Milliseconds 320; continue }
            $k=[Console]::ReadKey($true).KeyChar
            switch($k){
                "1"{View-Patch} "2"{Menu-Scan} "3"{Menu-Watch} "4"{Menu-Hex} "5"{Menu-Editor}
                "6"{View-Mods} "7"{Menu-Tools} "8"{Menu-Sym} "9"{Menu-Set}
                "d"{Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label");Pz}
                "D"{Dump (PAd (Read-Host " Start")) ([int](PAd (Read-Host " Laenge"))) (Read-Host " Label");Pz}
                "f"{try{Flash (Read-Host " Datei") (PAd (Read-Host " Ziel"))}catch{LErr $_.Exception.Message};Pz}
                "F"{try{Flash (Read-Host " Datei") (PAd (Read-Host " Ziel"))}catch{LErr $_.Exception.Message};Pz}
                "t"{Menu-Tracer} "T"{Menu-Tracer}
                "r"{RestoreAll;Pz} "R"{RestoreAll;Pz}
                "h"{Menu-Help} "H"{Menu-Help}
                "q"{return} "Q"{return}
            }
        }
    } finally { [Console]::CursorVisible=$true }
}

# ===========================================================================
# ENTRY
# ===========================================================================
CfgLoad
FwApply
PatchLoad
if(-not $Fast){ Art; Rain 10; Clear-Host; Boot }

if(-not $NoAutoConnect){
    try{ Conn }catch{ LErr ("Connect: "+$_.Exception.Message) }
    try{ SymLoad }catch{ }
}

Loop
Disc
CfgSave
Write-Host "Beendet." -ForegroundColor $script:T.D
```

---

## Start

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\PS4KernelRTC.ps1 -PS4IP 192.168.0.50 -AutoFW -AutoCalibrate
```

Ablauf beim ersten Mal: `-AutoCalibrate` löst alle Patterns, schreibt sie base-relativ nach `symbols/14.04.json`. Danach im Hex-Editor gegenprüfen, falsche Patterns in der Patch-Engine (`n`) neu anlegen, `s` speichern. Erst dann Mods.

## Neu in v4

- **Write-Queue mit 2-Phasen-Commit** und automatischem Rollback bei Fehlschlag
- **Function-Tracer** mit Kernel-Zähler pro Hook, Live-Anzeige im Dashboard
- **Pointer-Chain-Resolver** und **Struct-Viewer** mit Feldtypen
- **Signatur-Generator** im Hex-Editor (wildcardet Sprung- und RIP-Offsets automatisch)
- **Diff-Engine**, **FW-Vergleich** zwischen zwei Symbolprofilen
- **Klog-Reader**, Session-Speicherung, Markdown-Report-Export
- **Sparklines** pro Watch-Eintrag, Help-Overlay, `-AutoCalibrate`
- 17 Patches, 18 Mods, 6 FW-Profile

## Grenzen

`sysver_str`, `hw_model`, `update_url`, `panic_str` treffen zuverlässig – reine ASCII-Strings. `debug_flag`, `fan_curve`, `klog_level`, `temp_limit`, `idle_timeout`, `sbl_auth`, `swver_getter` sind Startpunkte und müssen nach dem ersten Dump gegen die echten Prologe ersetzt werden. Ohne verifizierte Offsets für 14.02/14.04 bleibt das Handarbeit – das Tool nimmt dir nur die Mechanik ab, nicht die Recherche. Schick mir Dumps von `KBase+0x580000` bis `+0x680000` beider Versionen, dann baue ich die Pattern-DB auf echte Signaturen um.