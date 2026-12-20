param([Parameter(Mandatory)][string]$Serial)

$ErrorActionPreference = 'Stop'
$releases = @{
    '2ceba5658d455fd6c219d2c4a03ba58cbbe3cef7f0144199391867615adf1230' = 'NyaZygisk v2.7.0 (461)'
    '620c6306b025651520ab99cc93481af8f44db548cfe48b7b39c27cb3fb8687da' = 'YukiZygisk v0.7.0-10228'
    'a8d6e62b05c817321fdd32756b049804b8fe6777bcb6fdab0af20acb8c5579d9' = 'NyaZygisk v2.7.0 (461)'
    'cafe6c1c31c8fe820e1e6cba5afbb40d3974436cc2ec31a1ccb2f05f9d27b0ab' = 'YukiZygisk v0.7.0-10228'
}

function Read-RootOutput([string]$Command) {
    $output = & adb -s $Serial shell "su -c '$Command'"
    if ($LASTEXITCODE) { throw "ADB failed on $Serial ($LASTEXITCODE)" }
    $output
}

if ((Read-RootOutput 'id -u') -ne '0') { throw 'Root access required' }
$links = Read-RootOutput 'ls -l /proc/[0-9]*/exe 2>/dev/null || test -L /proc/self/exe'
$candidates = foreach ($line in $links) {
    if ($line -match ' (/proc/[0-9]+/exe) -> (\S+/zygiskd(?:32|64))(?: \(deleted\))?$') {
        $Matches[1]
    }
}
if (!$candidates) {
    Write-Warning 'No visible zygiskd executable in this snapshot'
    return
}
$hashes = Read-RootOutput "sha256sum $($candidates -join ' ')"
foreach ($group in ($hashes | Group-Object { ($_ -split '\s+')[0] })) {
    $release = $releases[$group.Name]
    [pscustomobject]@{
        Release = if ($release) { $release } else { 'Unknown build' }
        SHA256 = $group.Name
        Processes = $group.Count
        Executables = ($group.Group -replace '^\S+\s+', '') -join ', '
    }
}
