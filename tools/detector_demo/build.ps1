param(
    [string]$PkgName = "dev.rz.detector",
    [string]$ApkName = "rzdetector.apk"
)

$ErrorActionPreference = "Stop"

$dir = $PSScriptRoot
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "C:\Users\Sakiyuri\AppData\Local\Android\Sdk" }
$bt = Join-Path $sdk "build-tools\36.0.0"
$jar = Join-Path $sdk "platforms\android-36\android.jar"
$jdk = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin" } else { "D:\dependency\java\temurin-17.0.21.1\bin" }
$cc = Join-Path $sdk "ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android34-clang.cmd"
$ccX86 = Join-Path $sdk "ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\x86_64-linux-android34-clang.cmd"

$out = Join-Path $dir "out"
$classesDir = Join-Path $out "classes"
$apkStage = Join-Path $out ("apk-" + $PkgName)
$libDir = Join-Path $apkStage "lib\arm64-v8a"
$libDirX86 = Join-Path $apkStage "lib\x86_64"

New-Item -ItemType Directory -Force -Path $classesDir, $libDir, $libDirX86 | Out-Null

$sources = Get-ChildItem -File (Join-Path $dir "src") -Filter "*.c" | ForEach-Object { $_.FullName }

& $cc -shared -fPIC -O2 -Wall -Wextra "-Wl,-z,max-page-size=16384" -o (Join-Path $libDir "librzdetector.so") $sources -llog -ldl
if ($LASTEXITCODE -ne 0) { throw "native build failed" }

& $ccX86 -shared -fPIC -O2 -Wall -Wextra "-Wl,-z,max-page-size=16384" -o (Join-Path $libDirX86 "librzdetector.so") $sources -llog -ldl
if ($LASTEXITCODE -ne 0) { throw "x86_64 native build failed" }

$javaFiles = Get-ChildItem -Recurse (Join-Path $dir "src") -Filter "*.java" | ForEach-Object { $_.FullName }
& (Join-Path $jdk "javac.exe") -encoding UTF-8 -cp $jar -d $classesDir $javaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }
$classFiles = Get-ChildItem -Recurse $classesDir -Filter "*.class" | ForEach-Object { $_.FullName }
& (Join-Path $bt "d8.bat") --lib $jar --output $apkStage $classFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

$baseApk = Join-Path $out "base.apk"
& (Join-Path $bt "aapt2.exe") link -I $jar --manifest (Join-Path $dir "AndroidManifest.xml") --rename-manifest-package $PkgName --min-sdk-version 29 --target-sdk-version 36 --version-code 1 --version-name 2.0 -o $baseApk
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$unsignedApk = Join-Path $out ("unsigned-" + $PkgName + ".apk")
Copy-Item $baseApk $unsignedApk -Force
$zip = [System.IO.Compression.ZipFile]::Open($unsignedApk, [System.IO.Compression.ZipArchiveMode]::Update)
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $apkStage "classes.dex"), "classes.dex", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $libDir "librzdetector.so"), "lib/arm64-v8a/librzdetector.so", [System.IO.Compression.CompressionLevel]::NoCompression) | Out-Null
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $libDirX86 "librzdetector.so"), "lib/x86_64/librzdetector.so", [System.IO.Compression.CompressionLevel]::NoCompression) | Out-Null
$zip.Dispose()

$alignedApk = Join-Path $out ("aligned-" + $PkgName + ".apk")
& (Join-Path $bt "zipalign.exe") -f -P 16 4 $unsignedApk $alignedApk

$keystore = Join-Path $out "debug.jks"
if (-not (Test-Path $keystore)) {
    & (Join-Path $jdk "keytool.exe") -genkeypair -keystore $keystore -storepass android -alias debug -keypass android -keyalg RSA -keysize 2048 -validity 365 -dname "CN=Debug" 2>&1 | Out-Null
}

$finalApk = Join-Path $out $ApkName
& (Join-Path $bt "apksigner.bat") sign --ks $keystore --ks-pass pass:android --key-pass pass:android --out $finalApk $alignedApk
Get-Item $finalApk | Select-Object FullName, Length

