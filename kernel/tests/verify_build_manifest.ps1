param(
    [string]$ManifestPath = ""
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    throw "build-manifest verification failed: $Message"
}

function Get-Sha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail "missing file: $Path"
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Assert-Hash([string]$Path, [string]$Expected, [string]$Label) {
    $actual = Get-Sha256 $Path
    if ($actual -ne $Expected.ToUpperInvariant()) {
        Fail "$Label sha256 mismatch: expected $Expected, got $actual"
    }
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

function Get-ModuleLayoutCrc([byte[]]$Bytes) {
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
        if ($name -ne "__versions") { continue }

        $sectionOffset = [System.BitConverter]::ToUInt64($Bytes, [int]$header + 24)
        $sectionSize = [System.BitConverter]::ToUInt64($Bytes, [int]$header + 32)
        if ($sectionSize % 64 -ne 0 -or $sectionOffset + $sectionSize -gt $Bytes.Length) {
            Fail "__versions is not a valid 64-byte table"
        }
        for ($pos = $sectionOffset; $pos -lt $sectionOffset + $sectionSize; $pos += 64) {
            $versionName = Get-ElfString $Bytes ($pos + 8) ($pos + 64)
            if ($versionName -eq "module_layout") {
                return ("0x{0:X8}" -f [System.BitConverter]::ToUInt32($Bytes, [int]$pos))
            }
        }
        Fail "__versions has no module_layout entry"
    }

    Fail "__versions section is missing"
}

function Verify-SingleManifest([string]$TargetManifestPath) {
    $manifestPath = (Resolve-Path -LiteralPath $TargetManifestPath).Path
    $manifestDir = Split-Path -Parent $manifestPath
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

    $required = @(
        "kernel_release",
        "config_sha256",
        "symvers_sha256",
        "toolchain",
        "elf_arch",
        "module_abi_version",
        "ko_sha256",
        "supported_events"
    )
    foreach ($name in $required) {
        $value = $manifest.$name
        if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
            Fail "required field is empty: $name"
        }
    }

    $koName = @($manifest.modules.PSObject.Properties.Name)[0]
    if (-not $koName) { Fail "modules does not name a kernel module" }
    $koPath = Join-Path $manifestDir $koName

    if (Test-Path -LiteralPath $koPath -PathType Leaf) {
        Assert-Hash $koPath $manifest.ko_sha256 "kernel module"
        Assert-Hash $koPath $manifest.modules.$koName.sha256 "modules.$koName"

        $koSize = (Get-Item -LiteralPath $koPath).Length
        if ($koSize -ne [int64]$manifest.ko_size) {
            Fail "ko_size mismatch: expected $($manifest.ko_size), got $koSize"
        }

        $bytes = [System.IO.File]::ReadAllBytes($koPath)
        if ($bytes.Length -lt 20 -or $bytes[0] -ne 0x7f -or $bytes[1] -ne 0x45 -or
            $bytes[2] -ne 0x4c -or $bytes[3] -ne 0x46) {
            Fail "kernel module is not an ELF file"
        }
        $machine = [System.BitConverter]::ToUInt16($bytes, 18)
        if ($machine -ne 0xB7 -or $manifest.elf_arch -ne "aarch64") {
            Fail "ELF machine does not match elf_arch=aarch64"
        }

        $needle = "vermagic=$($manifest.module_vermagic)"
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        if (-not $text.Contains($needle)) {
            Fail "module_vermagic is not present in the kernel module"
        }

        if ($manifest.module_layout_crc) {
            $crc = Get-ModuleLayoutCrc $bytes
            if ($crc -ne $manifest.module_layout_crc.ToUpperInvariant().Replace("0X", "0x")) {
                Fail "module_layout CRC mismatch: expected $($manifest.module_layout_crc), got $crc"
            }
        }
    } else {
        Fail "missing kernel module artifact: $koPath"
    }

    Assert-Hash (Join-Path $manifestDir $manifest.notice) $manifest.notice_sha256 "packaged NOTICE"
    $sourceNotice = Join-Path (Split-Path -Parent $PSScriptRoot) "NOTICE"
    if ((Get-Sha256 $sourceNotice) -ne (Get-Sha256 (Join-Path $manifestDir $manifest.notice))) {
        Fail "kernel/NOTICE and packaged NOTICE differ"
    }

    Write-Host "build-manifest verified: $manifestPath"
    Write-Host "  module=$koName size=$koSize sha256=$($manifest.ko_sha256) crc=$($manifest.module_layout_crc)"
}

if ($ManifestPath) {
    Verify-SingleManifest $ManifestPath
} else {
    $manifests = Get-ChildItem -Path (Join-Path $PSScriptRoot "..\prebuilt\arm64") -Recurse -Filter "build-manifest.json" |
        Sort-Object FullName
    if (-not $manifests) {
        Fail "No build-manifest.json found under kernel/prebuilt/arm64"
    }
    foreach ($m in $manifests) {
        Verify-SingleManifest $m.FullName
    }
}
