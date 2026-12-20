param(
    [Parameter(Mandatory)][string]$Serial,
    [ValidateRange(1, 100)][int]$Rounds = 3,
    [ValidateSet('dev.rz.detector', 'dev.rz.control')][string[]]$Packages = @('dev.rz.detector', 'dev.rz.control')
)

$ErrorActionPreference = 'Stop'
foreach ($package in $Packages) {
    $report = "/sdcard/Android/data/$package/files/report-quick.txt"
    for ($i = 1; $i -le $Rounds; $i++) {
        $previous = adb -s $Serial shell "head -1 $report 2>/dev/null"
        adb -s $Serial shell am start -S -n "$package/dev.rz.detector.MainActivity" | Out-Null
        if ($LASTEXITCODE) { throw "Cannot launch $package" }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            if ($timer.Elapsed.TotalSeconds -gt 30) { throw "Stale report for $package round $i" }
            Start-Sleep -Milliseconds 300
            $snapshot = @(adb -s $Serial shell "pidof $package && cat $report 2>/dev/null")
        } until ($snapshot.Count -gt 4 -and $snapshot[0] -match '^\d+$' -and
                 $snapshot[1] -ne $previous -and $snapshot[1] -match " pid=$($snapshot[0]) .*stage=quick " -and
                 ($snapshot -match 'zygisk\.history:') -and ($snapshot -match 'global\.nya:'))
        $network = ($snapshot -match 'global\.nya:')[0]
        if ($network -notmatch 'daemon=(-?\d+) monitor=(-?\d+)') { throw $network }
        $daemon = [int]$Matches[1]
        $monitor = [int]$Matches[2]
        $usage = ($snapshot -match 'zygisk\.startup:')[0]
        if ($usage -notmatch 'stack_rss=(-?\d+) prezygote_rss=(-?\d+)') { throw "Missing startup metrics for $package" }
        $stack = [int]$Matches[1]
        $linear = [int]$Matches[2]
        $history = ($snapshot -match 'zygisk\.history:')[0]
        if ($history -notmatch 'early=(\d+)/(\d+)/(\d+) .*runtime_rss=(-?\d+)/(\d+)') { throw $history }
        [pscustomobject]@{
            Package = $package
            Round = $i
            Process = [int]$snapshot[0]
            Loaded = [long]$Matches[1]
            Unloaded = [long]$Matches[2]
            Live = [int]$Matches[3]
            StackRssKiB = $stack
            PrezygoteRssKiB = $linear
            RuntimeRssKiB = [int]$Matches[4]
            RuntimeSizeKiB = [int]$Matches[5]
            NyaHeap = [bool]($snapshot -match '^\[STRONG\] zygisk\.nya: .*heap=1$')
            NyaDaemon = $daemon
            NyaMonitor = $monitor
            ScoredUnload = [bool]($snapshot -match '^\[WEAK\] zygisk\.unload:')
        }
    }
}
