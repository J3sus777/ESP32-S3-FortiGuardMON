# Host-тести чистих функцій (util.cpp) — на ПК, без ESP-IDF.
# Windows: powershell -File test\host\run.ps1
# Потрібен g++: у PATH (MSYS2 / MinGW) або в WSL (тоді скрипт запускає run.sh у WSL).
$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$root = (Resolve-Path (Join-Path $dir '..\..')).Path
$gpp = Get-Command g++ -ErrorAction SilentlyContinue
if ($gpp) {
    $out = Join-Path $dir 'build'
    New-Item -ItemType Directory -Force $out | Out-Null
    $exe = Join-Path $out 'test_util.exe'
    & g++ -std=c++17 -O1 -g -Wall -Wextra -Werror "-I$dir\stub" "-I$root\main" "$root\main\util.cpp" "$dir\test_util.cpp" -o $exe
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $exe
    exit $LASTEXITCODE
}
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    # D:\a\b -> /mnt/d/a/b
    $drive = $root.Substring(0, 1).ToLower()
    $rest = $root.Substring(2) -replace '\\', '/'
    & wsl.exe -e sh "/mnt/$drive$rest/test/host/run.sh"
    exit $LASTEXITCODE
}
Write-Error 'Не знайдено g++ (ні в PATH, ні в WSL). Встановіть MSYS2/MinGW або WSL з пакетом g++.'
exit 1
