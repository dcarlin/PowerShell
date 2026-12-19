#requires -Version 5.1
# ==============================================================================
#
#    J . E . D . I .    //    M A R K   I I
#    Joint Endpoint Defense Intelligence
#
# ------------------------------------------------------------------------------
#    A PowerShell profile for Windows PowerShell 5.1 + Windows Terminal.
#
#    jedi     command index          ignite   replay the boot sequence
#    diag     system diagnostics     sweep    security posture sweep
#    pulse    live telemetry         theme    switch color themes
#
#    Data lives in ~\.aegis  (config.json, vault.json, waypoints.json).
#    This file is pure ASCII on purpose: every glyph is built from a code
#    point, so it survives whatever encoding PowerShell 5.1 reads it with.
# ==============================================================================

$global:AegisClock = [Diagnostics.Stopwatch]::StartNew()

# ------------------------------------------------------------------ config ---
$global:Aegis = @{
    Brand     = 'JEDI'      # banner text: A-Z 0-9 space - .  (4-6 letters looks best)
    Mark      = 'MARK II'
    Tagline   = 'JOINT ENDPOINT DEFENSE INTELLIGENCE'
    Operator  = $env:USERNAME
    Callsign  = (Get-Culture).TextInfo.ToTitleCase($env:USERNAME.ToLower())
    Theme     = 'arc'       # arc | synthwave | matrix | ember | glacier | aurora   (or run: theme <name>)
    Animate   = $true       # boot animations. $false = instant boot
    Powerline = $true       # powerline glyphs in the prompt (Cascadia Code/Mono, any Nerd Font)
    MaxWidth  = 118
    Home      = Join-Path $HOME '.aegis'
}
$global:Aegis.Dotted = ((($Aegis.Brand.ToUpper().ToCharArray()) | Where-Object { $_ -ne ' ' }) -join '.') + '.'

# ---------------------------------------------------------------- encoding ---
try {
    $__utf8 = New-Object System.Text.UTF8Encoding $false
    [Console]::OutputEncoding = $__utf8
    $global:OutputEncoding = $__utf8
} catch { }

# ------------------------------------------------------------------ glyphs ---
$global:AE = [string][char]27
$global:AR = "$AE[0m"
$global:AG = @{}
$__g = @{
    Block = 0x2588; Shade = 0x2591; Diamond = 0x25C6; Dot = 0x25CF
    Rule = 0x2501; VRule = 0x2503; TeeL = 0x252B; TeeR = 0x2523; Thin = 0x2502
    Leader = 0x00B7; Guill = 0x00BB; Corner = 0x2570; Dash = 0x2500; Arrow = 0x25B6
    Check = 0x2713; Cross = 0x2717; Up = 0x2191; Down = 0x2193; Ellipsis = 0x2026
    PL = 0xE0B0; Branch = 0xE0A0; Dotted = 0x2506
}
foreach ($__k in $__g.Keys) { $AG[$__k] = [string][char]$__g[$__k] }
$AG.Spark = -join ([char[]](0x2581..0x2588))
Remove-Variable __g, __k, __utf8 -ErrorAction SilentlyContinue

# ------------------------------------------------------------------ themes ---
$global:AegisThemes = [ordered]@{
    arc       = @{ Stops = '#2F5BFF', '#1E9BFF', '#22E4FF'; Shadow = '#14245C'; Accent = '#FFB547'; Panel = '#172238' }
    synthwave = @{ Stops = '#FF2E97', '#B026FF', '#22D3EE'; Shadow = '#2D0B45'; Accent = '#FDE047'; Panel = '#24112F' }
    matrix    = @{ Stops = '#0B7A2E', '#22C55E', '#B6FFB0'; Shadow = '#06290F'; Accent = '#E7FF6E'; Panel = '#0E2215' }
    ember     = @{ Stops = '#E11D48', '#F97316', '#FDE047'; Shadow = '#3B0D0D'; Accent = '#38BDF8'; Panel = '#2A1510' }
    glacier   = @{ Stops = '#8B5CF6', '#60A5FA', '#CFFAFE'; Shadow = '#1E1B4B'; Accent = '#F0ABFC'; Panel = '#1A1F3A' }
    aurora    = @{ Stops = '#10B981', '#14B8A6', '#A78BFA'; Shadow = '#0F2A2A'; Accent = '#FBBF24'; Panel = '#11222A' }
}

# ------------------------------------------------------------- banner font ---
$global:AegisFont = @{
    'A' = '.###.|#...#|#...#|#####|#...#|#...#|#...#'
    'B' = '####.|#...#|#...#|####.|#...#|#...#|####.'
    'C' = '.####|#....|#....|#....|#....|#....|.####'
    'D' = '####.|#...#|#...#|#...#|#...#|#...#|####.'
    'E' = '#####|#....|#....|####.|#....|#....|#####'
    'F' = '#####|#....|#....|####.|#....|#....|#....'
    'G' = '.####|#....|#....|#.###|#...#|#...#|.####'
    'H' = '#...#|#...#|#...#|#####|#...#|#...#|#...#'
    'I' = '#####|..#..|..#..|..#..|..#..|..#..|#####'
    'J' = '#####|...#.|...#.|...#.|...#.|#..#.|.##..'
    'K' = '#...#|#..#.|#.#..|##...|#.#..|#..#.|#...#'
    'L' = '#....|#....|#....|#....|#....|#....|#####'
    'M' = '#...#|##.##|#.#.#|#.#.#|#...#|#...#|#...#'
    'N' = '#...#|##..#|##..#|#.#.#|#..##|#..##|#...#'
    'O' = '.###.|#...#|#...#|#...#|#...#|#...#|.###.'
    'P' = '####.|#...#|#...#|####.|#....|#....|#....'
    'Q' = '.###.|#...#|#...#|#...#|#.#.#|#..#.|.##.#'
    'R' = '####.|#...#|#...#|####.|#.#..|#..#.|#...#'
    'S' = '.####|#....|#....|.###.|....#|....#|####.'
    'T' = '#####|..#..|..#..|..#..|..#..|..#..|..#..'
    'U' = '#...#|#...#|#...#|#...#|#...#|#...#|.###.'
    'V' = '#...#|#...#|#...#|#...#|#...#|.#.#.|..#..'
    'W' = '#...#|#...#|#...#|#.#.#|#.#.#|##.##|#...#'
    'X' = '#...#|#...#|.#.#.|..#..|.#.#.|#...#|#...#'
    'Y' = '#...#|#...#|.#.#.|..#..|..#..|..#..|..#..'
    'Z' = '#####|....#|...#.|..#..|.#...|#....|#####'
    '0' = '.###.|#...#|#..##|#.#.#|##..#|#...#|.###.'
    '1' = '..#..|.##..|..#..|..#..|..#..|..#..|.###.'
    '2' = '.###.|#...#|....#|...#.|..#..|.#...|#####'
    '3' = '####.|....#|....#|.###.|....#|....#|####.'
    '4' = '#...#|#...#|#...#|#####|....#|....#|....#'
    '5' = '#####|#....|#....|####.|....#|....#|####.'
    '6' = '.###.|#....|#....|####.|#...#|#...#|.###.'
    '7' = '#####|....#|...#.|..#..|..#..|..#..|..#..'
    '8' = '.###.|#...#|#...#|.###.|#...#|#...#|.###.'
    '9' = '.###.|#...#|#...#|.####|....#|....#|.###.'
    '-' = '....|....|....|####|....|....|....'
    '.' = '.|.|.|.|.|.|#'
    ' ' = '...|...|...|...|...|...|...'
}

$global:AegisQuotes = @(
    'Trust the logs. Verify the trust.'
    'Every anomaly is a question someone forgot to ask.'
    'Least privilege, most clarity.'
    'Patch early, patch often, sleep well.'
    'The quiet port is the one to watch.'
    'Defaults are decisions someone else made for you.'
    'Automate the boring. Investigate the strange.'
    'A clean baseline makes every shadow visible.'
    'Read the error message. Then read it again.'
    'Entropy is undefeated, but it can be outlasted.'
    'Small commits, big confidence.'
    'If it is not monitored, it is not in production.'
    'Speed is a feature. So is being right.'
    'The best incident is the one you already rehearsed.'
    'Know your normal, and the abnormal will introduce itself.'
    'Every shell is a cockpit. Fly it deliberately.'
    'Logs never lie, but they love to leave things out.'
    'Measure twice, rm -rf never.'
    'Complexity is where vulnerabilities go to hide.'
    'The attacker only needs one door. Count yours.'
)

$global:AegisDeck = @(
    @('CORE',  'jedi',                'Command index  (F1 from any prompt)'),
    @('CORE',  'ignite',              'Replay the boot sequence'),
    @('CORE',  'diag',                'Full hardware, storage and network diagnostics'),
    @('CORE',  'sweep',               'Security posture sweep with a 0-100 score'),
    @('CORE',  'pulse',               'Live CPU / memory / network telemetry'),
    @('CORE',  'theme [name]',        'List or switch color themes'),
    @('CORE',  'reload',              'Reload this profile'),
    @('CORE',  'editprofile',         'Open this profile in your editor'),
    @('NAV',   'll [path] [-All]',    'Rich directory listing'),
    @('NAV',   'mark [name]',         'Plot a waypoint at the current directory'),
    @('NAV',   'warp [name]',         'Jump to a waypoint (tab-completes), or list them'),
    @('NAV',   'unmark <name>',       'Remove a waypoint'),
    @('NAV',   'up [n]   ..   ...',   'Climb n directories'),
    @('NAV',   'mkcd <dir>',          'Create a directory and step into it'),
    @('NAV',   'which <cmd>',         'Locate a command, alias or function'),
    @('NAV',   'touch <file>',        'Create a file or bump its timestamp'),
    @('INTEL', 'vault [text]',        'Note archive:  add | rm <n> | find <q> | clear'),
    @('INTEL', 'hist [pattern]',      'Search your full command history'),
    @('INTEL', 'myip [-Public]',      'Network identity (public IP only on request)'),
    @('INTEL', 'ports [port]',        'Listening TCP ports and who owns them'),
    @('INTEL', 'killport <port>',     'Terminate whatever is holding a port'),
    @('INTEL', 'uptime',              'Time since last boot'),
    @('INTEL', 'quote',               'A line of field wisdom'),
    @('OPS',   'focus [min] [label]', 'Focus timer with a live progress bar'),
    @('OPS',   'matrix',              'Digital rain. Any key to exit'),
    @('OPS',   'sudo [command]',      'Open an elevated shell in this directory'),
    @('OPS',   'glog [n]',            'Pretty git commit graph')
)

$global:AegisExtMap = @{}
foreach ($__p in @(
        @('code',  '.ps1 .psm1 .psd1 .py .js .mjs .cjs .ts .tsx .jsx .cs .go .rs .java .c .cpp .h .hpp .rb .php .sh .bat .cmd .lua .kt .swift .vue .html .css .scss .sln .csproj'),
        @('data',  '.json .yml .yaml .toml .xml .csv .ini .cfg .conf .sql .env .lock .db .sqlite'),
        @('doc',   '.md .txt .pdf .doc .docx .xls .xlsx .ppt .pptx .rtf .log'),
        @('media', '.png .jpg .jpeg .gif .bmp .svg .ico .webp .mp3 .wav .flac .ogg .mp4 .mkv .mov .avi .webm'),
        @('arch',  '.zip .7z .rar .tar .gz .tgz .bz2 .xz .iso .cab .msi .nupkg'),
        @('exe',   '.exe .dll .com .scr .sys .appx .msix'))) {
    foreach ($__e in $__p[1].Split(' ')) { $AegisExtMap[$__e] = $__p[0] }
}
Remove-Variable __p, __e -ErrorAction SilentlyContinue

# ================================================================ helpers ====
function global:_rgb([string]$Hex) {
    $h = $Hex.TrimStart('#')
    , ([int[]]@([Convert]::ToInt32($h.Substring(0, 2), 16), [Convert]::ToInt32($h.Substring(2, 2), 16), [Convert]::ToInt32($h.Substring(4, 2), 16)))
}
function global:_mix($A, $B, [double]$T) {
    , ([int[]]@([int]($A[0] + ($B[0] - $A[0]) * $T), [int]($A[1] + ($B[1] - $A[1]) * $T), [int]($A[2] + ($B[2] - $A[2]) * $T)))
}
function global:_fg($C) { if ($C -is [string]) { $C = _rgb $C }; "$AE[38;2;$($C[0]);$($C[1]);$($C[2])m" }
function global:_bg($C) { if ($C -is [string]) { $C = _rgb $C }; "$AE[48;2;$($C[0]);$($C[1]);$($C[2])m" }
function global:_vlen([string]$S) { ($S -replace "$([char]27)\[[0-9;?]*[A-Za-z]", '').Length }
function global:_nap([int]$Ms) { if ($Aegis.Animate) { [Threading.Thread]::Sleep($Ms) } }
function global:_out([string]$S = '') { [Console]::WriteLine($S) }
function global:_reg([string]$Path, [string]$Name) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
function global:_hs([double]$B) {
    if ($B -ge 1TB) { '{0:0.0} TB' -f ($B / 1TB) }
    elseif ($B -ge 1GB) { '{0:0.0} GB' -f ($B / 1GB) }
    elseif ($B -ge 1MB) { '{0:0.0} MB' -f ($B / 1MB) }
    elseif ($B -ge 1KB) { '{0:0.0} KB' -f ($B / 1KB) }
    else { '{0:0} B' -f $B }
}
function global:_ago([datetime]$D) {
    $s = (Get-Date) - $D
    if ($s.TotalSeconds -lt 60) { 'just now' }
    elseif ($s.TotalMinutes -lt 60) { '{0}m ago' -f [int][Math]::Floor($s.TotalMinutes) }
    elseif ($s.TotalHours -lt 24) { '{0}h ago' -f [int][Math]::Floor($s.TotalHours) }
    elseif ($s.TotalDays -lt 30) { '{0}d ago' -f [int][Math]::Floor($s.TotalDays) }
    else { $D.ToString('yyyy-MM-dd') }
}
function global:_AegisSpan([TimeSpan]$T) { '{0}d {1:00}h {2:00}m' -f [int][Math]::Floor($T.TotalDays), $T.Hours, $T.Minutes }
function global:_AegisDur([TimeSpan]$D) {
    if ($D.TotalMinutes -ge 60) { '{0}h {1:00}m' -f [int][Math]::Floor($D.TotalHours), $D.Minutes }
    elseif ($D.TotalSeconds -ge 60) { '{0}m {1:00}s' -f [int][Math]::Floor($D.TotalMinutes), $D.Seconds }
    else { '{0:0.0}s' -f $D.TotalSeconds }
}
function global:_AegisBps([long]$Bps) {
    if ($Bps -le 0) { '' }
    elseif ($Bps -ge 1000000000) { '{0:0.#} Gbps' -f ($Bps / 1e9) }
    elseif ($Bps -ge 1000000) { '{0:0} Mbps' -f ($Bps / 1e6) }
    else { '{0:0} Kbps' -f ($Bps / 1e3) }
}
function global:_AegisWidth { try { [Math]::Max(60, [Math]::Min([Console]::WindowWidth - 2, $Aegis.MaxWidth)) } catch { 100 } }
function global:_pctc([double]$P) { if ($P -ge 90) { $AegisT.Fail } elseif ($P -ge 70) { $AegisT.Warn } else { $AegisT.Ok } }

function global:_AegisRead([string]$Name, $Default) {
    $f = Join-Path $Aegis.Home $Name
    if (-not (Test-Path -LiteralPath $f)) { return $Default }
    try {
        $raw = [IO.File]::ReadAllText($f)
        if (-not $raw.Trim()) { return $Default }
        ConvertFrom-Json $raw
    } catch { $Default }
}
function global:_AegisWrite([string]$Name, $Obj) {
    if (-not (Test-Path -LiteralPath $Aegis.Home)) { New-Item -ItemType Directory -Path $Aegis.Home -Force | Out-Null }
    $json = ConvertTo-Json -InputObject $Obj -Depth 5
    [IO.File]::WriteAllText((Join-Path $Aegis.Home $Name), $json, (New-Object System.Text.UTF8Encoding $false))
}
function global:_AegisSaveConfig { _AegisWrite 'config.json' @{ Theme = $Aegis.Theme } }

# ================================================================== theme ====
function global:_AegisMakeTheme([string]$Name) {
    $d = @{ Ok = '#4ADE80'; Warn = '#FACC15'; Fail = '#F87171'; Dim = '#64748B'; Text = '#E2E8F0'; Label = '#94A3B8'; Ink = '#0B1020' }
    $p = $AegisThemes[$Name]
    foreach ($k in $p.Keys) { $d[$k] = $p[$k] }
    $stops = @(); foreach ($h in $d.Stops) { $stops += , (_rgb $h) }
    $lut = New-Object 'string[]' 64
    $lift = New-Object 'string[]' 64
    for ($i = 0; $i -lt 64; $i++) {
        $t = $i / 63
        if ($t -lt 0.5) { $a = $stops[0]; $b = $stops[1]; $u = $t * 2 } else { $a = $stops[1]; $b = $stops[2]; $u = ($t - 0.5) * 2 }
        $r = [int]($a[0] + ($b[0] - $a[0]) * $u); $g = [int]($a[1] + ($b[1] - $a[1]) * $u); $bl = [int]($a[2] + ($b[2] - $a[2]) * $u)
        $lut[$i] = "$AE[38;2;$r;$g;${bl}m"
        $lr = [int]($r + (255 - $r) * 0.4); $lg = [int]($g + (255 - $g) * 0.4); $lb = [int]($bl + (255 - $bl) * 0.4)
        $lift[$i] = "$AE[38;2;$lr;$lg;${lb}m"
    }
    $rgb = @{}
    foreach ($k in 'Ok', 'Warn', 'Fail', 'Dim', 'Text', 'Label', 'Ink', 'Accent', 'Shadow', 'Panel') { $rgb[$k] = _rgb $d[$k] }
    @{
        Name   = $Name; Stops = $stops; Lut = $lut; Lift = $lift; Rgb = $rgb
        G1     = $lut[0]; G2 = $lut[32]; G3 = $lut[63]
        Ok     = (_fg $rgb.Ok); Warn = (_fg $rgb.Warn); Fail = (_fg $rgb.Fail); Dim = (_fg $rgb.Dim)
        Text   = (_fg $rgb.Text); Label = (_fg $rgb.Label); Accent = (_fg $rgb.Accent); Shadow = (_fg $rgb.Shadow)
        Track  = (_fg (_mix $rgb.Shadow $rgb.Dim 0.35))
        Media  = (_fg '#F0ABFC')
        Panel2 = (_mix $rgb.Panel @(255, 255, 255) 0.08)
        Bold   = "$AE[1m"; Ital = "$AE[3m"
    }
}

function global:_AegisLoadTheme([string]$Name) {
    if (-not $AegisThemes.Contains($Name)) { $Name = 'arc' }
    $global:Aegis.Theme = $Name
    $global:AegisT = _AegisMakeTheme $Name
    _AegisReadLineColors
}

function global:_AegisReadLineColors {
    if (-not (Get-Module PSReadLine)) { return }
    $T = $AegisT
    try {
        Set-PSReadLineOption -Colors @{
            Command = $T.G3; Parameter = $T.Label; Operator = $T.G2; Variable = $T.Accent
            String = (_fg '#A7F3D0'); Number = (_fg '#FDBA74'); Type = (_fg '#C4B5FD'); Member = $T.Text
            Keyword = $T.G2; Comment = $T.Dim; Default = $T.Text; Error = $T.Fail
            Emphasis = "$AE[1m$($T.Accent)"; ContinuationPrompt = $T.Dim
        }
    } catch { }
}

# ============================================================ rendering ======
function global:_bar([double]$Pct, [int]$Width = 30) {
    if ($Pct -lt 0) { $Pct = 0 } elseif ($Pct -gt 100) { $Pct = 100 }
    $fill = [int][Math]::Round($Pct / 100 * $Width)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Width; $i++) {
        if ($i -lt $fill) { [void]$sb.Append($AegisT.Lut[[int](63 * $i / [Math]::Max(1, $Width - 1))]).Append($AG.Block) }
        else { [void]$sb.Append($AegisT.Track).Append($AG.Shade) }
    }
    [void]$sb.Append($AR)
    $sb.ToString()
}

function global:_spark($Values, [double]$Max = 0, [int]$Width = 40) {
    $v = @($Values)
    if ($v.Count -gt $Width) { $v = $v[($v.Count - $Width)..($v.Count - 1)] }
    if ($Max -le 0) { $Max = 1; foreach ($x in $v) { if ($x -gt $Max) { $Max = $x } } }
    $sb = New-Object System.Text.StringBuilder
    foreach ($x in $v) {
        $i = [int][Math]::Floor(($x / $Max) * 7.999)
        if ($i -lt 0) { $i = 0 } elseif ($i -gt 7) { $i = 7 }
        [void]$sb.Append($AegisT.Lut[$i * 9]).Append($AG.Spark[$i])
    }
    [void]$sb.Append($AR)
    $sb.ToString()
}

function global:_AegisRule([string]$Left, [string]$Right = '', [int]$Width = 0) {
    if ($Width -le 0) { $Width = _AegisWidth }
    $T = $AegisT
    $l = "$($T.G1)$($AG.Rule)$($AG.TeeL) $($T.Bold)$($T.Text)$Left$AR $($T.G1)$($AG.TeeR)"
    $lv = $Left.Length + 5
    $r = ''; $rv = 0
    if ($Right) { $r = "$($T.G3)$($AG.TeeL) $($T.Text)$Right $($T.G3)$($AG.TeeR)$($AG.Rule)"; $rv = $Right.Length + 5 }
    $fill = [Math]::Max(2, $Width - $lv - $rv)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $fill; $i++) { [void]$sb.Append($T.Lut[[int](63 * $i / [Math]::Max(1, $fill - 1))]).Append($AG.Rule) }
    "$l$($sb.ToString())$r$AR"
}

function global:_AegisStatus([string]$S) {
    $T = $AegisT
    switch ($S) {
        'OK' { "$($T.Dim)[$($T.Bold)$($T.Ok)  OK  $AR$($T.Dim)]$AR" }
        'WARN' { "$($T.Dim)[$($T.Bold)$($T.Warn) WARN $AR$($T.Dim)]$AR" }
        'FAIL' { "$($T.Dim)[$($T.Bold)$($T.Fail) FAIL $AR$($T.Dim)]$AR" }
        default { "$($T.Dim)[$($T.G3) INFO $($T.Dim)]$AR" }
    }
}

function global:_AegisCheckLine([double]$Elapsed, [string]$Label, [string]$Value, [string]$Status, [int]$Width) {
    $T = $AegisT
    $stamp = '[{0,7:0.000}s]' -f $Elapsed
    $n = [Math]::Max(2, 18 - $Label.Length)
    $fixed = 2 + $stamp.Length + 3 + $Label.Length + 1 + $n + 1
    $room = $Width - $fixed - 8 - 1
    if ($Value.Length -gt $room) { $Value = $Value.Substring(0, [Math]::Max(0, $room - 1)) + $AG.Ellipsis }
    $pad = [Math]::Max(1, $Width - $fixed - $Value.Length - 8)
    "  $($T.Dim)$stamp $($T.G2)$($AG.Diamond) $($T.Text)$Label $($T.Track)$($AG.Leader * $n) $($T.Label)$Value$(' ' * $pad)$(_AegisStatus $Status)"
}

function global:_AegisBanner([string]$Text) {
    $rows = @('', '', '', '', '', '', '')
    $first = $true
    foreach ($ch in $Text.ToUpper().ToCharArray()) {
        $g = $AegisFont[[string]$ch]
        if (-not $g) { $g = $AegisFont[' '] }
        $parts = $g.Split('|')
        for ($r = 0; $r -lt 7; $r++) { if (-not $first) { $rows[$r] += '.' }; $rows[$r] += $parts[$r] }
        $first = $false
    }
    $W = $rows[0].Length; $H = 7
    $T = $AegisT
    $blk = $AG.Block * 2; $shd = $AG.Shade * 2
    $lines = New-Object System.Collections.Generic.List[string]
    for ($r = 0; $r -le $H; $r++) {
        $sb = New-Object System.Text.StringBuilder
        for ($c = 0; $c -le $W; $c++) {
            $li = [int](63 * $c / [Math]::Max(1, $W - 1)); if ($li -gt 63) { $li = 63 }
            if ($r -lt $H -and $c -lt $W -and $rows[$r][$c] -eq '#') {
                if ($r -eq 0) { [void]$sb.Append($T.Lift[$li]) } else { [void]$sb.Append($T.Lut[$li]) }
                [void]$sb.Append($blk)
            }
            elseif ($r -gt 0 -and $c -gt 0 -and $rows[$r - 1][$c - 1] -eq '#') { [void]$sb.Append($T.Shadow).Append($shd) }
            else { [void]$sb.Append('  ') }
        }
        [void]$sb.Append($AR)
        $lines.Add($sb.ToString())
    }
    @{ Lines = $lines; Width = ($W + 1) * 2 }
}

function global:_AegisDecrypt([string]$Plain, [string]$Final) {
    if (-not $Aegis.Animate) { _out $Final; return }
    $T = $AegisT
    $glyphs = '!<>-_\/[]{}=+*^?#%&$@'
    $rnd = New-Object Random
    $n = $Plain.Length; $frames = 12
    for ($f = 0; $f -le $frames; $f++) {
        $reveal = [int]($n * $f / $frames)
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append("`r  $($T.G2)$($AG.Diamond) ")
        for ($i = 0; $i -lt $n; $i++) {
            if ($i -lt $reveal -or $Plain[$i] -eq ' ') { [void]$sb.Append($T.Accent).Append($Plain[$i]) }
            else { [void]$sb.Append($T.Lut[$rnd.Next(64)]).Append($glyphs[$rnd.Next($glyphs.Length)]) }
        }
        [Console]::Write($sb.ToString())
        [Threading.Thread]::Sleep(16)
    }
    [Console]::Write("`r$AE[K")
    _out $Final
}

function global:_AegisType([string]$Prefix, [string]$Text) {
    [Console]::Write($Prefix)
    if ($Aegis.Animate) {
        for ($i = 0; $i -lt $Text.Length; $i += 3) {
            [Console]::Write($Text.Substring($i, [Math]::Min(3, $Text.Length - $i)))
            [Threading.Thread]::Sleep(9)
        }
    } else { [Console]::Write($Text) }
    _out $AR
}

# ============================================================ telemetry =====
function global:_AegisNet {
    try {
        # physical adapters first; VPN / VM / tunnel adapters only if nothing else has a gateway
        $virt = 'VPN|Virtual|Hyper-V|VMware|VirtualBox|TAP-|Wintun|WireGuard|Tailscale|ZeroTier|Radmin|Hamachi|Npcap|Loopback'
        $all = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
        $ordered = @($all | Where-Object { $_.Description -notmatch $virt -and $_.Name -notmatch $virt }) + @($all | Where-Object { $_.Description -match $virt -or $_.Name -match $virt })
        foreach ($n in $ordered) {
            if ($n.OperationalStatus -ne 'Up') { continue }
            if ($n.NetworkInterfaceType -eq 'Loopback' -or $n.NetworkInterfaceType -eq 'Tunnel') { continue }
            $ip = $n.GetIPProperties()
            $gw = $ip.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address.ToString() -ne '0.0.0.0' } | Select-Object -First 1
            if (-not $gw) { continue }
            $v4 = $ip.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
            $type = [string]$n.NetworkInterfaceType
            if ($type -eq 'Wireless80211') { $type = 'Wi-Fi' }
            return [pscustomobject]@{
                Id = $n.Id; Name = $n.Name; Desc = $n.Description; Type = $type
                Ip = [string]$v4.Address; Prefix = $v4.PrefixLength; Gateway = [string]$gw.Address; Speed = $n.Speed
                Mac = ($n.GetPhysicalAddress().ToString() -replace '(..)(?!$)', '$1:')
                Dns = @($ip.DnsAddresses | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { [string]$_ })
            }
        }
    } catch { }
    $null
}

function global:_AegisSys([switch]$Refresh) {
    if ($global:AegisSysCache -and -not $Refresh) { return $global:AegisSysCache }
    $s = @{}
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$cv.CurrentBuildNumber
    $family = if ($build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
    $s.OS = ("$family " + ($cv.ProductName -replace '^Windows (10|11|Server)\s*', '')).Trim()
    $s.Build = "$build.$($cv.UBR)"
    $s.Release = $cv.DisplayVersion
    try {
        $os = Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize, FreePhysicalMemory, LastBootUpTime -ErrorAction Stop
        $s.Boot = $os.LastBootUpTime
        $s.MemTotal = [double]$os.TotalVisibleMemorySize * 1KB
        $s.MemFree = [double]$os.FreePhysicalMemory * 1KB
    } catch {
        $s.Boot = (Get-Date).AddMilliseconds( - [double][uint32][Environment]::TickCount)
    }
    $s.Uptime = (Get-Date) - $s.Boot
    $s.Net = _AegisNet
    $s.Term = if ($env:WT_SESSION) { 'Windows Terminal' } elseif ($env:TERM_PROGRAM -eq 'vscode') { 'VS Code' } else { $Host.Name }
    $global:AegisSysCache = $s
    $s
}

function global:_AegisAV {
    try {
        $p = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
        if (-not $p.Count) { return @('No antivirus registered', 'FAIL') }
        $on = $p | Where-Object { ($_.productState -band 0x1000) -ne 0 } | Select-Object -First 1
        if ($on) {
            $extra = ''
            $others = @($p | Where-Object { $_.displayName -ne $on.displayName }).Count
            if ($others) { $extra = " (+$others standby)" }
            if (($on.productState -band 0x10) -ne 0) { return @("$($on.displayName) active // signatures stale$extra", 'WARN') }
            return @("$($on.displayName) active$extra", 'OK')
        }
        @("$($p[0].displayName) registered but disabled", 'FAIL')
    } catch { @('Security Center unreachable', 'INFO') }
}

function global:_AegisFirewall {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    $map = [ordered]@{ DomainProfile = 'Domain'; StandardProfile = 'Private'; PublicProfile = 'Public' }
    $off = @(); $n = 0
    foreach ($k in $map.Keys) {
        if ((_reg "$base\$k" 'EnableFirewall') -eq 1) { $n++ } else { $off += $map[$k] }
    }
    if ($n -eq 3) { return @('3/3 profiles armed', 'OK') }
    $st = if ($off -contains 'Public') { 'FAIL' } else { 'WARN' }
    @("$n/3 armed // $($off -join ', ') down", $st)
}

function global:_AegisInteractive {
    try { if ([Console]::IsOutputRedirected) { return $false } } catch { return $false }
    if ($Host.Name -ne 'ConsoleHost') { return $false }
    $a = @([Environment]::GetCommandLineArgs() | ForEach-Object { $_.ToLower() })
    if ($a -contains '-noninteractive') { return $false }
    $cmd = $a | Where-Object { $_ -in '-command', '-c', '-file', '-f', '-encodedcommand', '-ec', '-e' }
    if ($cmd -and -not ($a -contains '-noexit')) { return $false }
    $true
}

# ================================================================== boot =====
function global:_AegisPanel($Sys) {
    $T = $AegisT
    $kv = { param($k, $v) "$($T.Label)$($k.PadRight(10))$AR$v$AR" }
    if ($AegisIsAdmin) { $acc = "$($T.Fail)$($T.Bold)LEVEL-5 // MASTER" }
    elseif ($AegisIsLocalAdmin) { $acc = "$($T.Ok)$($T.Bold)LEVEL-3 // KNIGHT" }
    else { $acc = "$($T.Ok)$($T.Bold)LEVEL-1 // PADAWAN" }
    if ($Sys.Net) { $up = "$($T.Ok)$($AG.Dot)$AR $($T.Text)$($Sys.Net.Ip) $($T.Dim)// $($Sys.Net.Type)" }
    else { $up = "$($T.Fail)$($AG.Dot)$AR $($T.Text)OFFLINE" }
    $v = $PSVersionTable.PSVersion
    "$($T.Bold)$($T.G3)$($Aegis.Dotted)$AR $($T.Dim)// $($T.Bold)$($T.Accent)$($Aegis.Mark)$AR"
    "$($T.Label)$($Aegis.Tagline)$AR"
    & $kv 'OPERATOR' "$($T.Bold)$($T.Text)$($Aegis.Operator)"
    & $kv 'NODE' "$($T.Text)$env:COMPUTERNAME"
    & $kv 'ACCESS' $acc
    & $kv 'UPLINK' $up
    & $kv 'UPTIME' "$($T.Text)$(_AegisSpan $Sys.Uptime)"
    & $kv 'SHELL' "$($T.Text)PowerShell $($v.Major).$($v.Minor) $($T.Dim)// $($T.Text)$($Sys.Term)"
}

function global:_AegisBoot([switch]$Replay) {
    $T = $AegisT
    $clock = if ($Replay) { [Diagnostics.Stopwatch]::StartNew() } else { $global:AegisClock }
    $W = _AegisWidth
    $s = _AegisSys -Refresh
    $sid = '{0:X4}-{1:X4}' -f (Get-Random -Maximum 65536), (Get-Random -Maximum 65536)

    _out (_AegisRule "$($Aegis.Dotted) SECURE SHELL" "SID $sid" $W)
    _out
    $ban = _AegisBanner $Aegis.Brand
    $panel = @(_AegisPanel $s)
    $panelW = 0; foreach ($p in $panel) { $l = _vlen $p; if ($l -gt $panelW) { $panelW = $l } }
    if ($W -ge (2 + $ban.Width + 5 + $panelW)) {
        $rows = [Math]::Max($ban.Lines.Count, $panel.Count)
        for ($i = 0; $i -lt $rows; $i++) {
            $b = if ($i -lt $ban.Lines.Count) { $ban.Lines[$i] } else { ' ' * $ban.Width }
            $p = if ($i -lt $panel.Count) { $panel[$i] } else { '' }
            _out "  $b $($T.Track)$($AG.VRule)$AR  $p"
            _nap 14
        }
    } else {
        if ($W -ge $ban.Width + 2) { foreach ($b in $ban.Lines) { _out "  $b"; _nap 14 }; _out }
        foreach ($p in $panel) { _out "  $p" }
    }
    _out
    _out (_AegisRule 'SYSTEM CHECK' (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') $W)

    $checks = @(
        @{ L = 'CORE RUNTIME'; S = { @("PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)", 'OK') } }
        @{ L = 'KERNEL LINK'; S = { @("$($s.OS) $($s.Release) // build $($s.Build)", 'OK') } }
        @{ L = 'INTEGRITY SEAL'; S = { if ($AegisIsAdmin) { @('Elevated token // high integrity', 'WARN') } else { @('Standard token // medium integrity', 'OK') } } }
        @{ L = 'ADMIN RIGHTS'; S = {
                if ($AegisIsAdmin) { @('ELEVATED // handle with care', 'WARN') }
                elseif ($AegisIsLocalAdmin) { @('Not elevated (local admin, UAC filtered)', 'OK') }
                else { @('Standard user', 'OK') } } }
        @{ L = 'NETWORK UPLINK'; S = {
                if ($s.Net) { @(("Gateway $($s.Net.Gateway) via $($s.Net.Name) " + (_AegisBps $s.Net.Speed)).Trim(), 'OK') }
                else { @('No gateway // running dark', 'FAIL') } } }
        @{ L = 'DEFENSE GRID'; S = { _AegisAV } }
        @{ L = 'FIREWALL MESH'; S = { _AegisFirewall } }
        @{ L = 'STORAGE ARRAY'; S = {
                $d = New-Object System.IO.DriveInfo $env:SystemDrive
                $pf = 100 * $d.AvailableFreeSpace / $d.TotalSize
                $v = "$($d.Name.TrimEnd('\')) $(_hs $d.AvailableFreeSpace) free of $(_hs $d.TotalSize) ($('{0:0}' -f $pf)%)"
                if ($pf -lt 5) { @($v, 'FAIL') } elseif ($pf -lt 12) { @($v, 'WARN') } else { @($v, 'OK') } } }
        @{ L = 'MEMORY CORE'; S = {
                $u = $s.MemTotal - $s.MemFree; $p = 100 * $u / $s.MemTotal
                $v = "$(_hs $u) / $(_hs $s.MemTotal) engaged ($('{0:0}' -f $p)%)"
                if ($p -gt 92) { @($v, 'WARN') } else { @($v, 'OK') } } }
        @{ L = 'NEURAL INPUT'; S = { $m = Get-Module PSReadLine; if ($m) { @("PSReadLine $($m.Version)", 'OK') } else { @('PSReadLine offline', 'WARN') } } }
        @{ L = 'SOURCE CONTROL'; S = { if ($AegisGitExe) { @("git $((Get-Item -LiteralPath $AegisGitExe).VersionInfo.ProductVersion)", 'OK') } else { @('git not found on PATH', 'WARN') } } }
        @{ L = 'DATA VAULT'; S = {
                $n = @(_AegisVault).Count; $w = (_AegisWaypoints).Count
                $a = if ($n) { "$n sealed entries" } else { 'Archive empty' }
                @("$a // $w waypoints", 'OK') } }
        @{ L = 'COMMAND DECK'; S = { @("$($AegisDeck.Count) routines armed", 'OK') } }
    )
    $warns = 0; $fails = 0
    foreach ($c in $checks) {
        try { $r = @(& $c.S) } catch { $r = @('unavailable', 'FAIL') }
        _out (_AegisCheckLine $clock.Elapsed.TotalSeconds $c.L ([string]$r[0]) ([string]$r[1]) $W)
        if ($r[1] -eq 'WARN') { $warns++ } elseif ($r[1] -eq 'FAIL') { $fails++ }
        _nap 16
    }
    _out

    $hr = (Get-Date).Hour
    $salute = if ($hr -lt 5) { 'Burning the midnight oil' } elseif ($hr -lt 12) { 'Good morning' } elseif ($hr -lt 17) { 'Good afternoon' } elseif ($hr -lt 22) { 'Good evening' } else { 'Working late' }
    $adv = if ($warns -eq 1) { 'advisory' } else { 'advisories' }
    if ($fails) { $status = "$fails critical, $warns $adv // check the board above."; $sc = $T.Fail }
    elseif ($warns) { $status = "$warns $adv flagged // check the board above."; $sc = $T.Warn }
    else { $status = 'All systems nominal.'; $sc = $T.Ok }
    $plain = "$salute, $($Aegis.Callsign). $status"
    $final = "  $($T.G2)$($AG.Diamond) $($T.Accent)$salute, $($T.Bold)$($Aegis.Callsign)$AR$($T.Accent).$AR $sc$status$AR"
    _AegisDecrypt $plain $final
    _AegisType "  $($T.G3)$($AG.Guill) $($T.Ital)$($T.Label)" (Get-Random -InputObject $AegisQuotes)
    $hl = { param($w) "$($T.Bold)$($T.G3)$w$AR$($T.Dim)" }
    _out "  $($T.Dim)Type $(& $hl 'jedi') for the command index $($AG.Thin) $(& $hl 'diag') for diagnostics $($AG.Thin) $(& $hl 'sweep') to scan $($AG.Thin) $(& $hl 'ignite') to replay$AR"
    $global:AegisBootMs = $clock.ElapsedMilliseconds
}

# ================================================================ prompt =====
$global:AegisLastHist = -1
$global:AegisLastCode = $global:LASTEXITCODE

function global:_AegisPath {
    $p = $PWD.Path
    if ($PWD.Provider.Name -eq 'FileSystem') {
        $p = $PWD.ProviderPath
        if ($p.Equals($HOME, [StringComparison]::OrdinalIgnoreCase)) { $p = '~' }
        elseif ($p.StartsWith($HOME + '\', [StringComparison]::OrdinalIgnoreCase)) { $p = '~' + $p.Substring($HOME.Length) }
    }
    if ($p.Length -gt 44) {
        $parts = $p.Split('\')
        if ($parts.Count -gt 4) { $p = $parts[0] + '\' + $AG.Ellipsis + '\' + $parts[-2] + '\' + $parts[-1] }
    }
    $p
}

function global:_AegisGit {
    if (-not $AegisGitExe -or $PWD.Provider.Name -ne 'FileSystem') { return $null }
    $dir = $PWD.ProviderPath; $found = $false
    while ($dir) {
        if (Test-Path -LiteralPath (Join-Path $dir '.git')) { $found = $true; break }
        $parent = Split-Path -Path $dir -Parent
        if ($parent -eq $dir) { break }
        $dir = $parent
    }
    if (-not $found) { return $null }
    $lines = & git --no-optional-locks status --porcelain=v2 --branch 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    $g = @{ Branch = ''; Oid = ''; Ahead = 0; Behind = 0; Staged = 0; Modified = 0; Untracked = 0; Conflicts = 0 }
    foreach ($l in $lines) {
        if ($l.StartsWith('# branch.head ')) { $g.Branch = $l.Substring(14) }
        elseif ($l.StartsWith('# branch.oid ')) { $g.Oid = $l.Substring(13) }
        elseif ($l.StartsWith('# branch.ab ')) { $ab = $l.Substring(12).Split(' '); $g.Ahead = [int]$ab[0].TrimStart('+'); $g.Behind = [int]$ab[1].TrimStart('-') }
        elseif ($l.StartsWith('1 ') -or $l.StartsWith('2 ')) { if ($l[2] -ne '.') { $g.Staged++ }; if ($l[3] -ne '.') { $g.Modified++ } }
        elseif ($l.StartsWith('u ')) { $g.Conflicts++ }
        elseif ($l.StartsWith('? ')) { $g.Untracked++ }
    }
    if ($g.Branch -eq '(detached)' -and $g.Oid.Length -ge 7) { $g.Branch = $g.Oid.Substring(0, 7) }
    $g.Dirty = ($g.Staged + $g.Modified + $g.Untracked + $g.Conflicts) -gt 0
    $g
}

function global:prompt {
    $ok = $?
    $code = $global:LASTEXITCODE
    $T = $global:AegisT
    $out = $null
    try {
        $hist = Get-History -Count 1
        $fresh = $hist -and $hist.Id -ne $global:AegisLastHist
        $failed = $fresh -and -not $ok

        $segs = New-Object System.Collections.ArrayList
        [void]$segs.Add(@($T.Stops[0], @(255, 255, 255), " $($AG.Diamond) $($Aegis.Dotted) "))
        if ($AegisIsAdmin) { [void]$segs.Add(@($T.Rgb.Fail, $T.Rgb.Ink, ' ADMIN ')) }
        [void]$segs.Add(@($T.Rgb.Panel, $T.Stops[2], " $($Aegis.Operator)@$($env:COMPUTERNAME) "))
        $path = _AegisPath
        [void]$segs.Add(@($T.Panel2, $T.Rgb.Text, " $path "))
        $git = _AegisGit
        if ($git) {
            $txt = if ($Aegis.Powerline) { "$($AG.Branch) $($git.Branch)" } else { "git:$($git.Branch)" }
            if ($git.Staged) { $txt += " +$($git.Staged)" }
            if ($git.Modified) { $txt += " ~$($git.Modified)" }
            if ($git.Untracked) { $txt += " ?$($git.Untracked)" }
            if ($git.Conflicts) { $txt += " !$($git.Conflicts)" }
            if ($git.Ahead) { $txt += " $($AG.Up)$($git.Ahead)" }
            if ($git.Behind) { $txt += " $($AG.Down)$($git.Behind)" }
            $gbg = if ($git.Conflicts) { $T.Rgb.Fail } elseif ($git.Dirty) { $T.Rgb.Warn } else { $T.Rgb.Ok }
            [void]$segs.Add(@($gbg, $T.Rgb.Ink, " $txt "))
        }

        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append("`n")
        $vis = 0
        for ($i = 0; $i -lt $segs.Count; $i++) {
            $sg = $segs[$i]
            [void]$sb.Append((_bg $sg[0])).Append((_fg $sg[1]))
            if ($i -eq 0) { [void]$sb.Append("$AE[1m").Append($sg[2]).Append("$AE[22m") } else { [void]$sb.Append($sg[2]) }
            $vis += $sg[2].Length
            if ($Aegis.Powerline) {
                if ($i -lt $segs.Count - 1) { [void]$sb.Append((_bg $segs[$i + 1][0])) } else { [void]$sb.Append("$AE[49m") }
                [void]$sb.Append((_fg $sg[0])).Append($AG.PL)
                $vis += 1
            } else {
                [void]$sb.Append($AR)
                if ($i -lt $segs.Count - 1) { [void]$sb.Append(' '); $vis += 1 }
            }
        }
        [void]$sb.Append($AR)

        # right side: duration, failure, clock
        $right = @()
        if ($fresh) {
            $global:AegisLastHist = $hist.Id
            $d = $hist.EndExecutionTime - $hist.StartExecutionTime
            if ($d.TotalSeconds -ge 2) { $right += , @($T.Accent, "took $(_AegisDur $d)") }
        }
        if ($failed) {
            $mark = $AG.Cross
            if ($null -ne $code -and $code -ne 0 -and $code -ne $global:AegisLastCode) { $mark += " $code" }
            $right += , @($T.Fail, $mark)
        }
        $global:AegisLastCode = $code
        $right += , @($T.Dim, (Get-Date).ToString('HH:mm:ss'))
        $rtxt = ($right | ForEach-Object { $_[1] }) -join '  '
        $cols = 0; try { $cols = [Console]::WindowWidth } catch { }
        if ($cols -gt 0 -and ($vis + $rtxt.Length + 3) -lt $cols) {
            [void]$sb.Append("$AE[$($cols - $rtxt.Length)G")
            $firstR = $true
            foreach ($rr in $right) { if (-not $firstR) { [void]$sb.Append('  ') }; [void]$sb.Append($rr[0]).Append($rr[1]); $firstR = $false }
            [void]$sb.Append($AR)
        }

        $ac = if ($failed) { $T.Fail } else { $T.G2 }
        [void]$sb.Append("`n$ac$($AG.Corner)$($AG.Dash)$($AG.Arrow)$AR ")
        $out = $sb.ToString()
        try { $Host.UI.RawUI.WindowTitle = "$($Aegis.Dotted) $($AG.Guill) $path" } catch { }
    } catch {
        $out = "PS $($PWD.Path)> "
    }
    $global:LASTEXITCODE = $code
    $out
}

# ============================================================== commands =====
function global:ignite { Clear-Host; _AegisBoot -Replay }

function global:jedi {
    $T = $AegisT; $W = _AegisWidth
    _out
    _out (_AegisRule "$($Aegis.Dotted) COMMAND INDEX" "$($AegisDeck.Count) routines" $W)
    $names = @{ CORE = 'CORE SYSTEMS'; NAV = 'NAVIGATION'; INTEL = 'INTELLIGENCE'; OPS = 'OPERATIONS' }
    foreach ($cat in 'CORE', 'NAV', 'INTEL', 'OPS') {
        _out
        _out "  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Accent)$($names[$cat])$AR"
        foreach ($d in $AegisDeck) {
            if ($d[0] -ne $cat) { continue }
            _out "    $($T.G3)$($d[1].PadRight(24))$AR$($T.Label)$($d[2])$AR"
        }
    }
    _out
    _out "  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Accent)HOTKEYS$AR"
    foreach ($hk in @(@('Up / Down', 'History search by what you have typed'), @('Tab', 'Menu completion'), @('Ctrl+R', 'Reverse history search'),
            @('Alt+V', 'Seal the current line in the vault'), @('F1', 'This index'))) {
        _out "    $($T.G3)$($hk[0].PadRight(24))$AR$($T.Label)$($hk[1])$AR"
    }
    _out
    _out "  $($T.Dim)Tune it: edit the `$Aegis block at the top of `$PROFILE  $($AG.Thin)  data in $($Aegis.Home)$AR"
    _out
}

function global:theme {
    param([string]$Name)
    $T = $AegisT
    if (-not $Name) {
        _out
        _out (_AegisRule 'THEMES' "active: $($Aegis.Theme)")
        _out
        foreach ($k in $AegisThemes.Keys) {
            $t = _AegisMakeTheme $k
            $bar = -join (0..31 | ForEach-Object { $t.Lut[[int]($_ * 63 / 31)] + $AG.Block })
            $mark = if ($k -eq $Aegis.Theme) { "$($T.Ok)$($AG.Diamond)" } else { ' ' }
            _out "  $mark $($T.Text)$($k.PadRight(11))$bar$AR  $($t.Accent)$($AG.Dot)$($t.Ok)$($AG.Dot)$($t.Warn)$($AG.Dot)$($t.Fail)$($AG.Dot)$AR"
        }
        _out
        _out "  $($T.Dim)theme <name> to switch. Choice is saved.$AR"
        _out
        return
    }
    if (-not $AegisThemes.Contains($Name)) { _out "  $($T.Fail)$($AG.Cross) Unknown theme '$Name'. Run theme to list them.$AR"; return }
    _AegisLoadTheme $Name.ToLower()
    _AegisSaveConfig
    $T = $AegisT
    _out
    foreach ($l in (_AegisBanner $Aegis.Brand).Lines) { _out "  $l"; _nap 12 }
    _out "  $($T.G2)$($AG.Diamond) $($T.Text)Theme engaged: $($T.Bold)$($T.Accent)$($Aegis.Theme)$AR"
    _out
}

function global:reload { . $PROFILE }

function global:editprofile {
    if (Get-Command code -ErrorAction SilentlyContinue) { code $PROFILE } else { notepad $PROFILE }
}

function global:quote {
    $T = $AegisT
    _out "  $($T.G3)$($AG.Guill) $($T.Ital)$($T.Label)$(Get-Random -InputObject $AegisQuotes)$AR"
}

function global:uptime {
    $T = $AegisT; $s = _AegisSys -Refresh
    _out "  $($T.G2)$($AG.Diamond) $($T.Text)UP $($T.Bold)$(_AegisSpan $s.Uptime)$AR $($T.Dim)// online since $($s.Boot.ToString('ddd yyyy-MM-dd HH:mm'))$AR"
}

# ------------------------------------------------------------------ diag ----
function global:diag {
    $T = $AegisT; $W = _AegisWidth
    $s = _AegisSys -Refresh
    $kv = {
        param($k, $v)
        if ($k.Length -gt 12) { $k = $k.Substring(0, 11) + $AG.Ellipsis }
        _out "    $($T.Label)$($k.PadRight(13))$AR$($T.Text)$v$AR"
    }
    _out
    _out (_AegisRule 'DIAGNOSTICS // CORE' $env:COMPUTERNAME $W)
    & $kv 'SYSTEM' "$($s.OS) $($T.Dim)// $($T.Text)$($s.Release) $($T.Dim)// $($T.Text)build $($s.Build)"
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -Property Manufacturer, Model -ErrorAction Stop
        & $kv 'HARDWARE' "$($cs.Manufacturer) $($cs.Model)"
    } catch { }
    & $kv 'SHELL' "PowerShell $($PSVersionTable.PSVersion) $($T.Dim)// $($T.Text)$($s.Term)"
    & $kv 'UPTIME' "$(_AegisSpan $s.Uptime) $($T.Dim)// booted $($s.Boot.ToString('yyyy-MM-dd HH:mm'))"

    _out (_AegisRule 'PROCESSOR' '' $W)
    try {
        $cpu = @(Get-CimInstance Win32_Processor -ErrorAction Stop)
        & $kv 'MODEL' ($cpu[0].Name.Trim() -replace '\s+', ' ')
        $cores = ($cpu | Measure-Object NumberOfCores -Sum).Sum
        $thr = ($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum
        & $kv 'TOPOLOGY' "$cores cores / $thr threads @ $('{0:0.00}' -f ($cpu[0].MaxClockSpeed / 1000)) GHz"
        $load = [double]($cpu | Measure-Object LoadPercentage -Average).Average
        & $kv 'LOAD' "$(_bar $load 30) $(_pctc $load)$('{0,3:0}%' -f $load)"
    } catch { & $kv 'MODEL' 'unavailable' }

    _out (_AegisRule 'MEMORY' '' $W)
    if ($s.MemTotal) {
        $used = $s.MemTotal - $s.MemFree; $mp = 100 * $used / $s.MemTotal
        & $kv 'RAM' "$(_bar $mp 30) $(_pctc $mp)$('{0,3:0}%' -f $mp)$AR $($T.Text)$(_hs $used) / $(_hs $s.MemTotal)"
    }

    _out (_AegisRule 'STORAGE' '' $W)
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if ($d.DriveType -ne 'Fixed' -or -not $d.IsReady) { continue }
        $up = 100 * (1 - $d.AvailableFreeSpace / $d.TotalSize)
        & $kv $d.Name.TrimEnd('\') "$(_bar $up 30) $(_pctc $up)$('{0,3:0}%' -f $up)$AR $($T.Text)$(_hs $d.AvailableFreeSpace) free of $(_hs $d.TotalSize) $($T.Dim)// $($d.DriveFormat) $($d.VolumeLabel)"
    }

    try {
        $gpus = @(Get-CimInstance Win32_VideoController -ErrorAction Stop)
        if ($gpus.Count) {
            _out (_AegisRule 'GRAPHICS' '' $W)
            foreach ($g in $gpus) {
                $res = ''
                if ($g.CurrentHorizontalResolution) { $res = " $($T.Dim)// $($g.CurrentHorizontalResolution)x$($g.CurrentVerticalResolution) @ $($g.CurrentRefreshRate)Hz" }
                & $kv 'GPU' "$($g.Name) $($T.Dim)// driver $($g.DriverVersion)$res"
            }
        }
    } catch { }

    _out (_AegisRule 'NETWORK' '' $W)
    foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($n.OperationalStatus -ne 'Up' -or $n.NetworkInterfaceType -eq 'Loopback') { continue }
        $ipp = $n.GetIPProperties()
        $v4 = $ipp.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
        if (-not $v4) { continue }
        $gw = $ipp.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address.ToString() -ne '0.0.0.0' } | Select-Object -First 1
        $dot = if ($gw) { "$($T.Ok)$($AG.Dot)" } else { "$($T.Dim)$($AG.Dot)" }
        $gwt = if ($gw) { " $($T.Dim)// gw $($T.Text)$($gw.Address)" } else { '' }
        & $kv $n.Name "$dot $($T.Text)$($v4.Address)/$($v4.PrefixLength)$gwt $($T.Dim)// $(_AegisBps $n.Speed)"
    }
    if ($s.Net -and $s.Net.Dns) { & $kv 'DNS' ($s.Net.Dns -join ', ') }

    _out (_AegisRule 'TOP PROCESSES // MEMORY' '' $W)
    Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 6 | ForEach-Object {
        & $kv $_.ProcessName "$($T.Accent)$('{0,9}' -f (_hs $_.WorkingSet64))$AR $($T.Dim)// pid $($_.Id)"
    }

    try {
        $b = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
        if ($b) {
            _out (_AegisRule 'POWER' '' $W)
            $bp = [double]$b.EstimatedChargeRemaining
            $state = if ($b.BatteryStatus -eq 2) { 'on AC' } else { 'discharging' }
            & $kv 'BATTERY' "$(_bar $bp 30) $('{0,3:0}%' -f $bp) $($T.Dim)// $state"
        }
    } catch { }
    _out
}

# ----------------------------------------------------------------- sweep ----
function global:sweep {
    $T = $AegisT; $W = _AegisWidth
    $clock = [Diagnostics.Stopwatch]::StartNew()
    _out
    _out (_AegisRule 'PERIMETER SWEEP' (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') $W)
    $tests = [ordered]@{
        'DEFENSE GRID'    = { _AegisAV }
        'REAL-TIME GUARD' = {
            if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return @('Defender module unavailable', 'INFO') }
            $m = Get-MpComputerStatus -ErrorAction Stop
            $av = @(_AegisAV)
            $thirdParty = $av[1] -eq 'OK' -and $av[0] -notmatch 'Defender'
            if ("$($m.AMRunningMode)" -match 'Passive|EDR|Not running' -or ($thirdParty -and -not $m.RealTimeProtectionEnabled)) {
                if ($thirdParty) { return @("Defender standing by // $(($av[0] -split ' active')[0]) is primary", 'OK') }
                return @("Defender $($m.AMRunningMode) // no other AV confirmed", 'FAIL')
            }
            if (-not $m.RealTimeProtectionEnabled) { return @('Defender real-time protection OFF', 'FAIL') }
            $age = $m.AntivirusSignatureAge
            if ($age -gt 3) { @("Real-time on // signatures $age days old", 'WARN') } else { @("Real-time on // signatures $age day(s) old", 'OK') }
        }
        'FIREWALL MESH'   = { _AegisFirewall }
        'UAC'             = {
            $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            $lua = _reg $k 'EnableLUA'; $c = _reg $k 'ConsentPromptBehaviorAdmin'
            if ($lua -ne 1) { @('UAC disabled', 'FAIL') } elseif ($c -eq 0) { @('Enabled // admin prompts suppressed', 'WARN') } else { @('Enabled // consent required', 'OK') }
        }
        'REMOTE DESKTOP'  = {
            $deny = _reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
            if ($deny -eq 0) {
                $nla = _reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
                if ($nla -eq 1) { @('Enabled // NLA enforced', 'WARN') } else { @('Enabled WITHOUT network-level auth', 'FAIL') }
            } else { @('Disabled', 'OK') }
        }
        'SMBv1 PROTOCOL'  = {
            $st = _reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
            if ($null -ne $st -and $st -ne 4) { @('Legacy SMBv1 client enabled', 'WARN') } else { @('Disabled', 'OK') }
        }
        'SECURE BOOT'     = {
            $v = _reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
            if ($v -eq 1) { @('Enabled', 'OK') } elseif ($v -eq 0) { @('Disabled in firmware', 'WARN') } else { @('Not reported (legacy BIOS?)', 'INFO') }
        }
        'DISK ENCRYPTION' = {
            $sh = New-Object -ComObject Shell.Application
            $v = $sh.NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
            switch ($v) {
                1 { @("BitLocker on ($env:SystemDrive)", 'OK') }
                3 { @('BitLocker encrypting', 'INFO') }
                5 { @('BitLocker suspended', 'WARN') }
                2 { @("BitLocker off ($env:SystemDrive)", 'WARN') }
                default { @('Status unavailable', 'INFO') }
            }
        }
        'PENDING REBOOT'  = {
            $p = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
            if ($p) { @('Restart required to finish updates', 'WARN') } else { @('None', 'OK') }
        }
        'PATCH CADENCE'   = {
            $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
            if (-not $hf) { return @('No hotfix history', 'INFO') }
            $days = [int]((Get-Date) - $hf.InstalledOn).TotalDays
            $v = "$($hf.HotFixID) installed $days day(s) ago"
            if ($days -gt 45) { @($v, 'WARN') } else { @($v, 'OK') }
        }
        'EXPOSED PORTS'   = {
            $l = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' })
            $ports = @($l | Select-Object -ExpandProperty LocalPort -Unique)
            $risky = @($ports | Where-Object { $_ -in 21, 23, 3389, 5900, 5985, 5986 })
            if ($risky.Count) { @("$($ports.Count) external listeners // remote access on $($risky -join ', ')", 'WARN') }
            else { @("$($ports.Count) external listeners // no remote-access ports", 'OK') }
        }
        'GUEST ACCOUNT'   = {
            $g = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
            if ($g -and $g.Enabled) { @('Enabled', 'WARN') } else { @('Disabled', 'OK') }
        }
        'SCRIPT POLICY'   = {
            $p = "$(Get-ExecutionPolicy)"
            if ($p -eq 'Unrestricted' -or $p -eq 'Bypass') { @($p, 'WARN') } else { @($p, 'OK') }
        }
    }
    $warn = 0; $fail = 0
    foreach ($k in $tests.Keys) {
        try { $r = @(& $tests[$k]) } catch { $r = @('check failed', 'INFO') }
        _out (_AegisCheckLine $clock.Elapsed.TotalSeconds $k ([string]$r[0]) ([string]$r[1]) $W)
        if ($r[1] -eq 'WARN') { $warn++ } elseif ($r[1] -eq 'FAIL') { $fail++ }
    }
    $score = [Math]::Max(0, 100 - 7 * $warn - 18 * $fail)
    $verdict = if ($score -ge 90) { 'HARDENED' } elseif ($score -ge 70) { 'GUARDED' } elseif ($score -ge 50) { 'EXPOSED' } else { 'CRITICAL' }
    $vc = if ($score -ge 90) { $T.Ok } elseif ($score -ge 70) { $T.Warn } else { $T.Fail }
    _out
    _out "  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Text)POSTURE$AR  $(_bar $score 30) $vc$($T.Bold)$score/100  $verdict$AR  $($T.Dim)// $warn advisories, $fail critical$AR"
    _out
}

# ----------------------------------------------------------------- pulse ----
function global:_push($List, $Value, [int]$Cap = 120) { $List.Add($Value); while ($List.Count -gt $Cap) { $List.RemoveAt(0) } }

function global:pulse {
    param([int]$Interval = 1000)
    $T = $AegisT
    $cores = [Environment]::ProcessorCount
    $cpuC = $null; $memC = $null
    try { $cpuC = New-Object System.Diagnostics.PerformanceCounter('Processor', '% Processor Time', '_Total'); [void]$cpuC.NextValue() } catch { }
    try { $memC = New-Object System.Diagnostics.PerformanceCounter('Memory', 'Available Bytes') } catch { }
    $totalMem = [double](Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize).TotalVisibleMemorySize * 1KB
    $net = _AegisNet; $nic = $null
    if ($net) { $nic = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Id -eq $net.Id } | Select-Object -First 1 }
    $hc = New-Object System.Collections.Generic.List[double]
    $hm = New-Object System.Collections.Generic.List[double]
    $hr = New-Object System.Collections.Generic.List[double]
    $rx0 = 0; $tx0 = 0
    if ($nic) { $st = $nic.GetIPv4Statistics(); $rx0 = $st.BytesReceived; $tx0 = $st.BytesSent }
    $prev = @{}; foreach ($p in Get-Process) { if ($null -ne $p.CPU) { $prev[$p.Id] = $p.CPU } }
    $sw = [Diagnostics.Stopwatch]::StartNew(); $last = 0.0
    [Console]::Write("$AE[?1049h$AE[?25l$AE[2J")
    try {
        Start-Sleep -Milliseconds 350
        while ($true) {
            $now = $sw.Elapsed.TotalSeconds; $dt = [Math]::Max(0.05, $now - $last); $last = $now
            $cpu = if ($cpuC) { [double]$cpuC.NextValue() } else { [double](Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average }
            $avail = if ($memC) { [double]$memC.NextValue() } else { [double](Get-CimInstance Win32_OperatingSystem -Property FreePhysicalMemory).FreePhysicalMemory * 1KB }
            $memPct = 100 * (1 - $avail / $totalMem)
            $rxr = 0.0; $txr = 0.0
            if ($nic) {
                $st = $nic.GetIPv4Statistics()
                $rxr = ($st.BytesReceived - $rx0) / $dt; $txr = ($st.BytesSent - $tx0) / $dt
                $rx0 = $st.BytesReceived; $tx0 = $st.BytesSent
            }
            _push $hc $cpu; _push $hm $memPct; _push $hr ($rxr + $txr)

            $cur = @{}; $rows = New-Object System.Collections.Generic.List[object]
            foreach ($p in Get-Process) {
                $c = $p.CPU; if ($null -eq $c) { continue }
                $cur[$p.Id] = $c
                $pc = 0.0; if ($prev.ContainsKey($p.Id)) { $pc = ($c - $prev[$p.Id]) / $dt / $cores * 100 }
                $rows.Add([pscustomobject]@{ Name = $p.ProcessName; Id = $p.Id; Cpu = $pc; Mem = $p.WorkingSet64 })
            }
            $prev = $cur
            $top = $rows | Sort-Object -Property @{ Expression = 'Cpu'; Descending = $true }, @{ Expression = 'Mem'; Descending = $true } | Select-Object -First 10

            $W = _AegisWidth
            $spw = [Math]::Max(10, $W - 48)
            $L = New-Object System.Collections.Generic.List[string]
            $L.Add((_AegisRule 'PULSE // LIVE TELEMETRY' (Get-Date).ToString('HH:mm:ss') $W))
            $L.Add('')
            $L.Add("  $($T.Bold)$($T.Text)CPU$AR  $(_bar $cpu 24) $(_pctc $cpu)$('{0,5:0.0}%' -f $cpu)$AR   $(_spark $hc 100 $spw)")
            $L.Add("  $($T.Bold)$($T.Text)MEM$AR  $(_bar $memPct 24) $(_pctc $memPct)$('{0,5:0.0}%' -f $memPct)$AR   $(_spark $hm 100 $spw)")
            $L.Add("       $($T.Dim)$(_hs ($totalMem - $avail)) of $(_hs $totalMem) engaged$AR")
            $L.Add('')
            $rxs = '{0,11}' -f ((_hs $rxr) + '/s'); $txs = '{0,11}' -f ((_hs $txr) + '/s')
            $L.Add("  $($T.Bold)$($T.Text)NET$AR  $($T.Ok)$($AG.Down)$rxs  $($T.Accent)$($AG.Up)$txs$AR      $(_spark $hr 0 $spw)")
            if ($net) { $L.Add("       $($T.Dim)$($net.Name) // $($net.Ip) // $(_AegisBps $net.Speed)$AR") } else { $L.Add("       $($T.Fail)no uplink$AR") }
            $L.Add('')
            $L.Add((_AegisRule 'TOP PROCESSES' "$($rows.Count) running" $W))
            $L.Add(("  $($T.Label){0,-30} {1,8} {2,8} {3,11}$AR" -f 'PROCESS', 'PID', 'CPU', 'MEMORY'))
            foreach ($p in $top) {
                $nm = $p.Name; if ($nm.Length -gt 30) { $nm = $nm.Substring(0, 29) + $AG.Ellipsis }
                $L.Add(("  $($T.Text){0,-30} $($T.Dim){1,8} $(_pctc $p.Cpu){2,7:0.0}% $($T.Label){3,11}$AR" -f $nm, $p.Id, $p.Cpu, (_hs $p.Mem)))
            }
            $L.Add('')
            $L.Add("  $($T.Dim)q / esc to disengage  $($AG.Thin)  refresh $($Interval)ms  $($AG.Thin)  $cores logical cores$AR")
            [Console]::Write("$AE[H" + (($L | ForEach-Object { "$_$AE[K" }) -join "`n") + "$AE[J")

            $deadline = $sw.ElapsedMilliseconds + $Interval; $quit = $false
            while ($sw.ElapsedMilliseconds -lt $deadline) {
                if ([Console]::KeyAvailable) { $k = [Console]::ReadKey($true); if ($k.Key -eq 'Q' -or $k.Key -eq 'Escape') { $quit = $true; break } }
                Start-Sleep -Milliseconds 40
            }
            if ($quit) { break }
        }
    } finally {
        [Console]::Write("$AR$AE[?25h$AE[?1049l")
        if ($cpuC) { $cpuC.Dispose() }; if ($memC) { $memC.Dispose() }
    }
}

# ---------------------------------------------------------------- matrix ----
function global:matrix {
    param([int]$Delay = 33)
    $T = $AegisT
    $w = [Console]::WindowWidth; $h = [Console]::WindowHeight
    $rnd = New-Object Random
    $glyphs = '0123456789ABCDEFXZ#$%&*+=<>?:;|{}[]'.ToCharArray()
    $drops = New-Object 'int[]' $w; $lens = New-Object 'int[]' $w
    for ($x = 0; $x -lt $w; $x++) { $drops[$x] = - $rnd.Next(0, $h * 2); $lens[$x] = $rnd.Next(6, [Math]::Max(8, [int]($h * 0.7))) }
    $head = _fg (_mix $T.Stops[2] @(255, 255, 255) 0.75)
    [Console]::Write("$AE[?1049h$AE[?25l$AE[2J")
    try {
        while (-not [Console]::KeyAvailable) {
            $sb = New-Object System.Text.StringBuilder
            for ($x = 0; $x -lt $w - 1; $x += 2) {
                $y = $drops[$x]; $len = $lens[$x]; $col = $x + 1
                if ($y -ge 0 -and $y -lt $h) { [void]$sb.Append("$AE[$($y + 1);$($col)H$head").Append($glyphs[$rnd.Next($glyphs.Length)]) }
                if ($y -ge 1 -and $y -le $h) { [void]$sb.Append("$AE[$y;$($col)H$($T.G3)").Append($glyphs[$rnd.Next($glyphs.Length)]) }
                $m = $y - [int]($len / 2)
                if ($m -ge 0 -and $m -lt $h) { [void]$sb.Append("$AE[$($m + 1);$($col)H$($T.G1)").Append($glyphs[$rnd.Next($glyphs.Length)]) }
                $t = $y - $len
                if ($t -ge 0 -and $t -lt $h) { [void]$sb.Append("$AE[$($t + 1);$($col)H ") }
                $drops[$x]++
                if ($t -ge $h) { $drops[$x] = - $rnd.Next(0, $h); $lens[$x] = $rnd.Next(6, [Math]::Max(8, [int]($h * 0.7))) }
            }
            [Console]::Write($sb.ToString())
            [Threading.Thread]::Sleep($Delay)
        }
        [void][Console]::ReadKey($true)
    } finally {
        [Console]::Write("$AR$AE[?25h$AE[?1049l")
    }
}

# ----------------------------------------------------------------- focus ----
function global:focus {
    param([double]$Minutes = 25, [string]$Label = 'DEEP WORK')
    $T = $AegisT
    $total = [TimeSpan]::FromMinutes($Minutes)
    $end = (Get-Date) + $total
    $bw = [Math]::Max(10, [Math]::Min(40, (_AegisWidth) - 60))
    $done = $false
    [Console]::Write("$AE[?25l")
    try {
        while ($true) {
            $left = $end - (Get-Date)
            if ($left.TotalSeconds -le 0) { $done = $true; break }
            $pct = 100 * (1 - $left.TotalSeconds / $total.TotalSeconds)
            $clk = '{0:00}:{1:00}' -f [int][Math]::Floor($left.TotalMinutes), $left.Seconds
            [Console]::Write("`r  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Text)FOCUS$AR $($T.Dim)// $($T.Accent)$Label  $(_bar $pct $bw) $($T.Bold)$($T.Text)$clk$AR $($T.Dim)remaining  (q to abort)$AE[K")
            if ([Console]::KeyAvailable) { $k = [Console]::ReadKey($true); if ($k.Key -eq 'Q' -or $k.Key -eq 'Escape') { break } }
            Start-Sleep -Milliseconds 250
        }
    } finally { [Console]::Write("$AE[?25h") }
    _out
    if ($done) {
        _out "  $($T.Ok)$($AG.Check) $($T.Text)$Label complete: $($Minutes) min logged. $($T.Dim)Stand up. Hydrate. Look at something far away.$AR"
        try { [Console]::Beep(660, 120); [Console]::Beep(880, 120); [Console]::Beep(1320, 220) } catch { }
    } else {
        _out "  $($T.Warn)$($AG.Cross) $($T.Text)Focus session aborted.$AR"
    }
}

# ------------------------------------------------------------------ vault ---
function global:_AegisVault { @(_AegisRead 'vault.json' @() | ForEach-Object { $_ }) }

function global:vault {
    param(
        [Parameter(Position = 0)][string]$Action = 'list',
        [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest
    )
    $T = $AegisT
    $items = @(_AegisVault)
    if (@('list', 'ls', 'add', 'rm', 'del', 'find', 'clear') -notcontains $Action.ToLower()) { $Rest = @($Action) + @($Rest); $Action = 'add' }
    switch ($Action.ToLower()) {
        'add' {
            $text = (@($Rest) -join ' ').Trim()
            if (-not $text) { _out "  $($T.Warn)Nothing to seal. Usage: vault add <text>$AR"; return }
            $items += [pscustomobject]@{ at = (Get-Date).ToString('s'); text = $text }
            _AegisWrite 'vault.json' $items
            _out "  $($T.G2)$($AG.Diamond) $($T.Text)Sealed in vault $($T.Dim)// entry $($T.Accent)#$($items.Count)$AR"
            return
        }
        { $_ -eq 'rm' -or $_ -eq 'del' } {
            $n = 0; [void][int]::TryParse("$($Rest | Select-Object -First 1)", [ref]$n)
            if ($n -lt 1 -or $n -gt $items.Count) { _out "  $($T.Fail)No entry #$n.$AR"; return }
            $list = New-Object System.Collections.ArrayList
            [void]$list.AddRange($items)
            $gone = $list[$n - 1]; $list.RemoveAt($n - 1)
            _AegisWrite 'vault.json' @($list.ToArray())
            _out "  $($T.G2)$($AG.Diamond) $($T.Text)Purged #$n $($T.Dim)// $($gone.text)$AR"
            return
        }
        'clear' {
            if (-not $items.Count) { _out "  $($T.Dim)Vault already empty.$AR"; return }
            $a = Read-Host "  Purge all $($items.Count) vault entries? [y/N]"
            if ($a -match '^y') { _AegisWrite 'vault.json' @(); _out "  $($T.G2)$($AG.Diamond) $($T.Text)Vault purged.$AR" }
            return
        }
    }
    $q = if ($Action -eq 'find') { (@($Rest) -join ' ').Trim() } else { '' }
    if (-not $items.Count) { _out "  $($T.G2)$($AG.Diamond) $($T.Text)Vault empty. $($T.Dim)Seal something: vault <text>, or press Alt+V on any command line.$AR"; return }
    _out
    _out (_AegisRule 'DATA VAULT' $(if ($items.Count -eq 1) { '1 entry' } else { "$($items.Count) entries" }))
    for ($i = 0; $i -lt $items.Count; $i++) {
        $it = $items[$i]
        if ($q -and $it.text -notlike "*$q*") { continue }
        $when = try { _ago ([datetime]$it.at) } catch { '?' }
        _out ((("  $($T.Accent){0,4}$AR  $($T.Dim){1,-9}$AR $($T.Text)" -f "#$($i + 1)", $when)) + $it.text + $AR)
    }
    _out
}

# -------------------------------------------------------------- waypoints ---
function global:_AegisWaypoints {
    $o = _AegisRead 'waypoints.json' $null
    $h = [ordered]@{}
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = [string]$p.Value } }
    $h
}

function global:_AegisJumpFx([string]$Name, [string]$Path) {
    $T = $AegisT; $len = 22
    $pre = "`r  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Text)WARP$AR $($T.Accent)$Name "
    if ($Aegis.Animate) {
        for ($i = 2; $i -le $len; $i += 4) {
            $trail = -join (0..($i - 1) | ForEach-Object { $T.Lut[[int](63 * $_ / $len)] + $AG.Rule })
            [Console]::Write("$pre$trail$($T.G3)$($AG.Arrow)$AR$AE[K")
            [Threading.Thread]::Sleep(14)
        }
    }
    $trail = -join (0..($len - 1) | ForEach-Object { $T.Lut[[int](63 * $_ / $len)] + $AG.Rule })
    _out "$pre$trail$($T.G3)$($AG.Arrow) $($T.Text)$Path$AR$AE[K"
}

function global:mark {
    param([string]$Name)
    $T = $AegisT
    if (-not $Name) { $Name = ((Split-Path -Leaf $PWD.ProviderPath).ToLower() -replace '\s+', '-') }
    $w = _AegisWaypoints
    $w[$Name] = $PWD.ProviderPath
    _AegisWrite 'waypoints.json' $w
    _out "  $($T.G2)$($AG.Diamond) $($T.Text)Waypoint $($T.Bold)$($T.Accent)$Name$AR $($T.Text)plotted $($T.Dim)$($AG.Guill) $($PWD.ProviderPath)$AR"
}

function global:unmark {
    param([Parameter(Mandatory = $true)][string]$Name)
    $T = $AegisT
    $w = _AegisWaypoints
    if (-not $w.Contains($Name)) { _out "  $($T.Fail)No waypoint '$Name'.$AR"; return }
    $w.Remove($Name)
    _AegisWrite 'waypoints.json' $w
    _out "  $($T.G2)$($AG.Diamond) $($T.Text)Waypoint $Name removed.$AR"
}

function global:warp {
    param([string]$Name)
    $T = $AegisT
    $w = _AegisWaypoints
    if (-not $Name) {
        if (-not $w.Count) { _out "  $($T.G2)$($AG.Diamond) $($T.Text)No waypoints yet. $($T.Dim)Run mark [name] in a directory you visit often.$AR"; return }
        _out
        _out (_AegisRule 'WAYPOINTS' "$($w.Count) plotted")
        foreach ($k in $w.Keys) {
            $exists = Test-Path -LiteralPath $w[$k]
            $pc = if ($exists) { $T.Label } else { $T.Fail }
            $n = [Math]::Max(2, 18 - $k.Length)
            _out "  $($T.G2)$($AG.Diamond) $($T.Accent)$k $($T.Track)$($AG.Leader * $n) $pc$($w[$k])$AR"
        }
        _out
        return
    }
    $target = $w[$Name]
    if (-not $target) {
        $m = @($w.Keys | Where-Object { $_ -like "$Name*" })
        if ($m.Count -eq 1) { $Name = $m[0]; $target = $w[$Name] }
        elseif ($m.Count -gt 1) { _out "  $($T.Warn)Ambiguous: $($m -join ', ')$AR"; return }
    }
    if (-not $target) { _out "  $($T.Fail)$($AG.Cross) Unknown waypoint '$Name'. $($T.Dim)Run warp to list them.$AR"; return }
    if (-not (Test-Path -LiteralPath $target)) { _out "  $($T.Fail)$($AG.Cross) Waypoint target is gone: $target$AR"; return }
    _AegisJumpFx $Name $target
    Set-Location -LiteralPath $target
}

# ------------------------------------------------------------- navigation ---
function global:up {
    param([int]$N = 1)
    $p = $PWD.ProviderPath
    for ($i = 0; $i -lt $N; $i++) { $q = Split-Path -Path $p -Parent; if (-not $q) { break }; $p = $q }
    Set-Location -LiteralPath $p
}
Set-Item -Path 'function:global:..' -Value { Set-Location .. }
Set-Item -Path 'function:global:...' -Value { Set-Location ..\.. }

function global:mkcd {
    param([Parameter(Mandatory = $true)][string]$Path)
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    Set-Location -LiteralPath (Resolve-Path -LiteralPath $Path).ProviderPath
}

function global:touch {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path) { (Get-Item -LiteralPath $Path).LastWriteTime = Get-Date }
    else { New-Item -ItemType File -Path $Path | Out-Null }
}

function global:which {
    param([Parameter(Mandatory = $true)][string]$Name)
    $T = $AegisT
    $found = @(Get-Command $Name -All -ErrorAction SilentlyContinue)
    if (-not $found.Count) { _out "  $($T.Fail)$($AG.Cross) $Name not found.$AR"; return }
    foreach ($c in $found) {
        $src = switch ("$($c.CommandType)") {
            'Application' { $c.Source }
            'Alias' { "alias $($AG.Guill) $($c.Definition)" }
            'Function' { if ($c.ScriptBlock.File) { "function in $($c.ScriptBlock.File)" } else { 'function (session)' } }
            'Cmdlet' { "cmdlet from $($c.Source)" }
            default { "$($c.Source)" }
        }
        _out "  $($T.G2)$($AG.Diamond) $($T.Accent)$("$($c.CommandType)".PadRight(12))$AR $($T.Text)$src$AR"
    }
}

function global:_AegisExtColor([string]$Ext) {
    $T = $AegisT
    switch ($AegisExtMap[$Ext.ToLower()]) {
        'code' { $T.G3 } 'data' { $T.Accent } 'doc' { $T.Text } 'media' { $T.Media }
        'arch' { $T.Fail } 'exe' { "$($T.Bold)$($T.Ok)" } default { $T.Label }
    }
}

function global:ll {
    param([string]$Path = '.', [switch]$All)
    $T = $AegisT
    try { $items = @(Get-ChildItem -LiteralPath $Path -Force:$All -ErrorAction Stop) }
    catch { _out "  $($T.Fail)$($AG.Cross) $($_.Exception.Message)$AR"; return }
    $dirs = @($items | Where-Object { $_.PSIsContainer } | Sort-Object Name)
    $files = @($items | Where-Object { -not $_.PSIsContainer } | Sort-Object Name)
    $total = [double]($files | Measure-Object Length -Sum).Sum
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    _out
    _out "  $($T.G2)$($AG.Diamond) $($T.Bold)$($T.Text)$full$AR  $($T.Track)$($AG.Thin)$AR $($T.G3)$($dirs.Count)$($T.Dim) dirs  $($T.G3)$($files.Count)$($T.Dim) files  $($T.G3)$(_hs $total)$AR"
    _out
    foreach ($i in ($dirs + $files)) {
        $hidden = ($i.Attributes -band [IO.FileAttributes]::Hidden) -ne 0
        if ($i.PSIsContainer) { $c = "$($T.Bold)$($T.G2)"; $name = $i.Name + '\'; $size = '-' }
        else { $c = _AegisExtColor $i.Extension; $name = $i.Name; $size = _hs $i.Length }
        if ($hidden) { $c = $T.Dim }
        $link = ''
        if ($i.LinkType) { $link = " $($T.Dim)$($AG.Guill) $(@($i.Target) -join ', ')$AR" }
        _out ((("  $($T.Track){0}  $($T.Label){1,10}  $($T.Text){2,9}  " -f $i.Mode, (_ago $i.LastWriteTime), $size)) + $c + $name + $AR + $link)
    }
    _out
}

# ------------------------------------------------------------------ intel ---
function global:hist {
    param([string]$Pattern, [int]$Last = 25)
    $T = $AegisT
    $f = $null
    try { $f = (Get-PSReadLineOption).HistorySavePath } catch { }
    if (-not $f -or -not (Test-Path -LiteralPath $f)) { _out "  $($T.Fail)No history file found.$AR"; return }
    $lines = [IO.File]::ReadAllLines($f)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $res = New-Object System.Collections.Generic.List[string]
    for ($i = $lines.Count - 1; $i -ge 0 -and $res.Count -lt $Last; $i--) {
        $l = $lines[$i]
        if (-not $l.Trim()) { continue }
        if ($Pattern -and $l.IndexOf($Pattern, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        if ($seen.Add($l)) { $res.Insert(0, $l) }
    }
    _out
    _out (_AegisRule 'MEMORY BANK' "$($lines.Count) commands logged")
    $n = 1
    foreach ($l in $res) {
        $shown = $l
        if ($Pattern) {
            $hl = "$($T.Bold)$($T.Accent)"; $back = "$AR$($T.Text)"
            $shown = [regex]::Replace($l, [regex]::Escape($Pattern), { param($m) $hl + $m.Value + $back }, 'IgnoreCase')
        }
        _out ((("  $($T.Dim){0,3}$AR  $($T.Text)" -f $n)) + $shown + $AR)
        $n++
    }
    _out
}

function global:myip {
    param([switch]$Public)
    $T = $AegisT
    $n = _AegisNet
    _out
    _out (_AegisRule 'NETWORK IDENTITY' $env:COMPUTERNAME)
    $kv = { param($k, $v) _out "    $($T.Label)$($k.PadRight(11))$AR$($T.Text)$v$AR" }
    if ($n) {
        & $kv 'INTERFACE' "$($n.Name) $($T.Dim)// $($n.Type) $(_AegisBps $n.Speed)"
        & $kv 'LOCAL' "$($n.Ip)/$($n.Prefix)"
        & $kv 'GATEWAY' $n.Gateway
        & $kv 'DNS' ($n.Dns -join ', ')
        & $kv 'MAC' $n.Mac
    } else { & $kv 'LOCAL' "$($T.Fail)no active uplink" }
    if ($Public) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $ip = Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 5
            & $kv 'PUBLIC' "$($T.Accent)$ip"
        } catch { & $kv 'PUBLIC' "$($T.Fail)lookup failed" }
    } else { & $kv 'PUBLIC' "$($T.Dim)run myip -Public to look it up (asks api.ipify.org)" }
    _out
}

function global:ports {
    param([int]$Port)
    $T = $AegisT
    $names = @{}; foreach ($p in Get-Process) { $names[$p.Id] = $p.ProcessName }
    try { $c = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) } catch { _out "  $($T.Fail)Could not read the TCP table.$AR"; return }
    if ($Port) { $c = @($c | Where-Object { $_.LocalPort -eq $Port }) }
    $groups = @($c | Group-Object { "$($_.LocalPort)|$($_.OwningProcess)" } | Sort-Object { [int]$_.Group[0].LocalPort })
    _out
    _out (_AegisRule 'LISTENING PORTS' "$($groups.Count) bindings")
    _out ("  $($T.Label){0,6}  {1,-16}  {2,7}  {3}$AR" -f 'PORT', 'BIND', 'PID', 'PROCESS')
    foreach ($g in $groups) {
        $f = $g.Group[0]
        $addrs = @($g.Group | Select-Object -ExpandProperty LocalAddress -Unique)
        $local = -not ($addrs | Where-Object { $_ -notmatch '^(127\.|::1$)' })
        $bind = if ($local) { 'loopback' } elseif ($addrs -contains '0.0.0.0' -or $addrs -contains '::') { 'all interfaces' } elseif ($addrs.Count -gt 1) { "$($addrs.Count) interfaces" } else { $addrs[0] }
        $pc = if ($f.LocalPort -in 21, 22, 23, 3389, 5900, 5985, 5986) { $T.Warn } elseif ($local) { $T.Dim } else { $T.G3 }
        $pn = $names[[int]$f.OwningProcess]; if (-not $pn) { $pn = '?' }
        _out ("  $pc{0,6}$AR  $($T.Label){1,-16}  $($T.Dim){2,7}  $($T.Text){3}$AR" -f $f.LocalPort, $bind, $f.OwningProcess, $pn)
    }
    _out
}

function global:killport {
    param([Parameter(Mandatory = $true)][int]$Port, [switch]$Force)
    $T = $AegisT
    $pids = @(Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | Where-Object { $_ -gt 4 })
    if (-not $pids.Count) { _out "  $($T.Dim)Nothing is holding port $Port.$AR"; return }
    foreach ($id in $pids) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        _out "  $($T.Warn)$($AG.Diamond) $($T.Text)port $Port $($T.Dim)$($AG.Guill) $($T.Accent)$($p.ProcessName) $($T.Dim)(pid $id)$AR"
    }
    if (-not $Force) {
        $a = Read-Host "  Terminate $($pids.Count) process(es)? [y/N]"
        if ($a -notmatch '^y') { _out "  $($T.Dim)Stand down.$AR"; return }
    }
    Stop-Process -Id $pids -Force -ErrorAction Continue
    _out "  $($T.Ok)$($AG.Check) $($T.Text)Port $Port released.$AR"
}

# -------------------------------------------------------------------- ops ---
function global:sudo {
    $exe = (Get-Process -Id $PID).Path
    $here = $PWD.ProviderPath.Replace("'", "''")
    $cmd = "Set-Location -LiteralPath '$here'"
    if ($args.Count) { $cmd += '; ' + ($args -join ' ') }
    Start-Process -FilePath $exe -Verb RunAs -ArgumentList '-NoExit', '-Command', $cmd
}

function global:glog {
    param([int]$N = 20)
    if (-not $AegisGitExe) { _out "  $($AegisT.Fail)git not found.$AR"; return }
    git log --graph --abbrev-commit -n $N '--pretty=format:%C(auto)%h%d %Creset%s %C(dim)(%ar, %an)%Creset'
    _out
}

# ================================================================ startup ====
if (-not (Test-Path -LiteralPath $Aegis.Home)) { New-Item -ItemType Directory -Path $Aegis.Home -Force | Out-Null }
$__cfg = _AegisRead 'config.json' $null
if ($__cfg -and $__cfg.Theme) { $Aegis.Theme = [string]$__cfg.Theme }
Remove-Variable __cfg -ErrorAction SilentlyContinue

$__id = [Security.Principal.WindowsIdentity]::GetCurrent()
$global:AegisIsAdmin = (New-Object Security.Principal.WindowsPrincipal $__id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$global:AegisIsLocalAdmin = $AegisIsAdmin -or [bool]($__id.Claims | Where-Object { $_.Value -eq 'S-1-5-32-544' })
Remove-Variable __id -ErrorAction SilentlyContinue
$global:AegisGitExe = (Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source

if (Get-Module PSReadLine) {
    try {
        Set-PSReadLineOption -BellStyle None -HistoryNoDuplicates -HistorySearchCursorMovesToEnd -MaximumHistoryCount 20000 -ExtraPromptLineCount 2 -ContinuationPrompt "  $($AG.Dotted) "
        Set-PSReadLineKeyHandler -Key UpArrow -Function HistorySearchBackward
        Set-PSReadLineKeyHandler -Key DownArrow -Function HistorySearchForward
        Set-PSReadLineKeyHandler -Key Tab -Function MenuComplete
        Set-PSReadLineKeyHandler -Chord 'Alt+v' -BriefDescription 'SealInVault' -Description 'Seal the current command line in the JEDI vault' -ScriptBlock {
            $line = $null; $cursor = $null
            [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
            if ($line -and $line.Trim()) {
                [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
                [Microsoft.PowerShell.PSConsoleReadLine]::Insert("vault add '" + $line.Replace("'", "''") + "'")
                [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
            }
        }
        Set-PSReadLineKeyHandler -Key F1 -BriefDescription 'JediIndex' -Description 'Show the JEDI command index' -ScriptBlock {
            [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
            [Microsoft.PowerShell.PSConsoleReadLine]::Insert('jedi')
            [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        }
    } catch { }
}

_AegisLoadTheme $Aegis.Theme

Register-ArgumentCompleter -CommandName theme -ParameterName Name -ScriptBlock {
    param($cmd, $param, $word)
    $AegisThemes.Keys | Where-Object { $_ -like "$word*" } | ForEach-Object { New-Object System.Management.Automation.CompletionResult $_, $_, 'ParameterValue', $_ }
}
Register-ArgumentCompleter -CommandName warp, unmark -ParameterName Name -ScriptBlock {
    param($cmd, $param, $word)
    $w = _AegisWaypoints
    $w.Keys | Where-Object { $_ -like "$word*" } | Sort-Object | ForEach-Object { New-Object System.Management.Automation.CompletionResult $_, $_, 'ParameterValue', $w[$_] }
}

if (_AegisInteractive) { _AegisBoot }
