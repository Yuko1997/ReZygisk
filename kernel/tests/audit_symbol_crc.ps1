param(
    [Parameter(Mandatory = $true)]
    [string]$ModulePath,
    [Parameter(Mandatory = $true)]
    [string]$SymversPath,
    [string]$NmPath = (Join-Path $env:ANDROID_HOME "ndk\29.0.13599879\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe")
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    throw "symbol CRC audit failed: $Message"
}

function Get-ElfString([byte[]]$Bytes, [long]$Offset, [long]$Limit) {
    if ($Offset -lt 0 -or $Offset -ge $Limit -or $Limit -gt $Bytes.Length) {
        Fail "ELF string is outside its section"
    }
    $end = $Offset
    while ($end -lt $Limit -and $Bytes[$end] -ne 0) {
        $end++
    }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, [int]$Offset, [int]($end - $Offset))
}

function Get-Section([byte[]]$Bytes, [string]$Wanted) {
    $shoff = [System.BitConverter]::ToUInt64($Bytes, 0x28)
    $shentsize = [System.BitConverter]::ToUInt16($Bytes, 0x3A)
    $shnum = [System.BitConverter]::ToUInt16($Bytes, 0x3C)
    $shstrndx = [System.BitConverter]::ToUInt16($Bytes, 0x3E)
    if ($shentsize -lt 64 -or $shnum -eq 0 -or $shstrndx -ge $shnum -or
        $shoff + ([int64]$shnum * $shentsize) -gt $Bytes.Length) {
        Fail "invalid ELF section table"
    }

    $strHeader = $shoff + ([int64]$shstrndx * $shentsize)
    $strOffset = [System.BitConverter]::ToUInt64($Bytes, [int]$strHeader + 24)
    $strSize = [System.BitConverter]::ToUInt64($Bytes, [int]$strHeader + 32)
    if ($strOffset + $strSize -gt $Bytes.Length) {
        Fail "ELF section string table extends past EOF"
    }

    for ($i = 0; $i -lt $shnum; $i++) {
        $header = $shoff + ([int64]$i * $shentsize)
        $nameOffset = [System.BitConverter]::ToUInt32($Bytes, [int]$header)
        $name = Get-ElfString $Bytes ($strOffset + $nameOffset) ($strOffset + $strSize)
        if ($name -ne $Wanted) { continue }
        $sectionOffset = [System.BitConverter]::ToUInt64($Bytes, [int]$header + 24)
        $sectionSize = [System.BitConverter]::ToUInt64($Bytes, [int]$header + 32)
        if ($sectionOffset + $sectionSize -gt $Bytes.Length) {
            Fail "$Wanted section extends past EOF"
        }
        return @{
            offset = [int]$sectionOffset
            size = [int]$sectionSize
        }
    }
    Fail "$Wanted section is missing"
}

$modulePath = (Resolve-Path -LiteralPath $ModulePath).Path
$symversPath = (Resolve-Path -LiteralPath $SymversPath).Path
if (-not (Test-Path -LiteralPath $NmPath -PathType Leaf)) {
    $fallbackNm = Get-ChildItem -Path (Join-Path $env:ANDROID_HOME "ndk") -Recurse -Filter "llvm-nm.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($fallbackNm) {
        $NmPath = $fallbackNm.FullName
    } else {
        Fail "llvm-nm not found: $NmPath"
    }
}

$bytes = [System.IO.File]::ReadAllBytes($modulePath)
$versionsSection = Get-Section $bytes "__versions"
if ($versionsSection.size % 64 -ne 0) {
    Fail "__versions is not a 64-byte table"
}

$versions = @{}
for ($pos = $versionsSection.offset; $pos -lt $versionsSection.offset + $versionsSection.size; $pos += 64) {
    $crc = [System.BitConverter]::ToUInt32($bytes, $pos)
    $name = Get-ElfString $bytes ($pos + 8) ($pos + 64)
    if ($name) {
        $versions[$name] = ("0x{0:X8}" -f $crc)
    }
}

$symvers = @{}
foreach ($line in Get-Content -LiteralPath $symversPath) {
    if ($line -match '^(0x[0-9a-fA-F]+)\s+([^\s]+)\s+') {
        $symvers[$matches[2]] = $matches[1].ToLowerInvariant()
    }
}

$undefined = @{}
$nmOutput = & $NmPath --undefined-only $modulePath 2>&1
if ($LASTEXITCODE -ne 0) {
    $nmOutput | ForEach-Object { Write-Host $_ }
    Fail "llvm-nm failed with exit code $LASTEXITCODE"
}
foreach ($line in $nmOutput) {
    $trim = $line.Trim()
    if (-not $trim) { continue }
    $parts = $trim -split '\s+'
    $name = $parts[-1]
    if ($name) { $undefined[$name] = $true }
}

$versioned = 0
$matchesCount = 0
$mismatches = @()
$missingSymvers = @()
$missingVersion = @()
$unchecked = @()

foreach ($name in ($undefined.Keys | Sort-Object)) {
    $hasVersion = $versions.ContainsKey($name)
    $hasSymvers = $symvers.ContainsKey($name)
    if ($hasVersion) { $versioned++ }
    if ($hasVersion -and $hasSymvers) {
        if ($versions[$name].ToLowerInvariant() -eq $symvers[$name]) {
            $matchesCount++
        } else {
            $mismatches += [pscustomobject]@{
                symbol = $name
                module_crc = $versions[$name]
                symvers_crc = $symvers[$name]
            }
        }
    } elseif ($hasVersion -and -not $hasSymvers) {
        $missingSymvers += $name
    } elseif (-not $hasVersion -and $hasSymvers) {
        $missingVersion += $name
    } else {
        $unchecked += $name
    }
}

Write-Host "module: $modulePath"
Write-Host "symvers: $symversPath"
Write-Host "undefined symbols: $($undefined.Count)"
Write-Host "versioned: $versioned"
Write-Host "crc matches symvers: $matchesCount"
Write-Host "crc mismatches: $($mismatches.Count)"
Write-Host "versioned but absent from symvers: $($missingSymvers.Count)"
Write-Host "symvers but missing __versions: $($missingVersion.Count)"
Write-Host "unversioned/not in symvers: $($unchecked.Count)"

if ($mismatches.Count) { $mismatches | Format-Table -AutoSize }
if ($missingSymvers.Count) { Write-Host "Missing symvers:"; $missingSymvers | Sort-Object }
if ($missingVersion.Count) { Write-Host "Missing __versions:"; $missingVersion | Sort-Object }
if ($unchecked.Count) { Write-Host "Unchecked:"; $unchecked | Sort-Object }

if ($mismatches.Count -or $missingVersion.Count -or $missingSymvers.Count -or $unchecked.Count) {
    exit 1
}
