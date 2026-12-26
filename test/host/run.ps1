# Host-тести — на ПК, без ESP-IDF: чисті функції (util.cpp), вразливості (psirt.cpp), релізи (fortios.cpp)
# і бот (telegram.cpp).
# Windows: powershell -File test\host\run.ps1
# Потрібні g++ і gcc: у PATH (MSYS2 / MinGW) або в WSL (тоді скрипт запускає run.sh у WSL).
$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$root = (Resolve-Path (Join-Path $dir '..\..')).Path
$gpp = Get-Command g++ -ErrorAction SilentlyContinue
if ($gpp) {
    $out = Join-Path $dir 'build'
    New-Item -ItemType Directory -Force $out | Out-Null
    $cjson = Join-Path $dir 'third_party\cjson'
    $flags = @('-std=c++17', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-Wno-format-truncation', "-I$dir\stub", "-I$root\main", "-I$cjson")
    $util = Join-Path $out 'test_util.exe'
    $psirt = Join-Path $out 'test_psirt.exe'
    $fos = Join-Path $out 'test_fortios.exe'
    $tg = Join-Path $out 'test_telegram.exe'
    $obj = Join-Path $out 'cJSON.o'
    & g++ @flags "$root\main\util.cpp" "$dir\test_util.cpp" -o $util
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & gcc -O1 -g -c "$cjson\cJSON.c" -o $obj
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & g++ @flags "$root\main\util.cpp" "$root\main\products.cpp" "$root\main\kev.cpp" "$dir\test_psirt.cpp" $obj -o $psirt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & g++ @flags "$root\main\util.cpp" "$root\main\products.cpp" "$dir\test_fortios.cpp" -o $fos
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & g++ @flags "$root\main\util.cpp" "$root\main\products.cpp" "$dir\test_telegram.cpp" $obj -o $tg
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Усі тести — завжди, навіть якщо якийсь не пройшов
    $rc = 0
    & $util
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
    & $psirt
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
    & $fos
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
    & $tg
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
    exit $rc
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
