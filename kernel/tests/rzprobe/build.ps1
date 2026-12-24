param(
  [string]$Ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018",
  [string]$Api = "30"
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..\..")
$clang = Join-Path $Ndk "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android$Api-clang.cmd"
if (-not (Test-Path $clang)) { throw "clang not found: $clang" }

$out = Join-Path $root "build\rzprobe"
New-Item -ItemType Directory -Force -Path $out | Out-Null

& $clang -static -O2 -Wall -Wextra `
  "-I$(Join-Path $root 'kernel\include')" `
  -o (Join-Path $out "rzprobe") `
  (Join-Path $root "kernel\tests\rzprobe\rzprobe.c") -pthread

if ($LASTEXITCODE -ne 0) { throw "build failed" }
Get-Item (Join-Path $out "rzprobe") | Select-Object FullName, Length
