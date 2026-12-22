# Випуск нової версії FortiGuard Monitor на GitHub Releases (звідти плата оновлюється кнопкою «Оновитись»).
# Використання (з папки проєкту):  powershell -ExecutionPolicy Bypass -File tools\release.ps1 1.2.0 "Що змінилось"
# Кроки: version.txt ← версія, збірка, коміт + тег vX.Y.Z, push, GitHub Release з двома файлами:
#   build\fortiguard.bin — для кнопки «Оновитись» (назву шукає ota.cpp);
#   build\fortiguard-full-X.Y.Z.bin — для першої прошивки чистої плати з адреси 0.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Notes = ""
)
$ErrorActionPreference = 'Stop'

# Повний образ: завантажувач (0x0), таблиця розділів (0x8000), застосунок (0x20000) потрібної версії
function Test-FullImage([string]$Path, [string]$Ver) {
    if (-not (Test-Path $Path)) { throw "Повний образ не створено: $Path" }
    $b = [IO.File]::ReadAllBytes((Resolve-Path $Path).Path)
    if ($b.Length -le 0x20000 + 80) { throw "Повний образ закороткий: $($b.Length) Б" }
    if ($b[0] -ne 0xE9) { throw "Повний образ: за адресою 0x0 немає завантажувача" }
    if ($b[0x8000] -ne 0xAA -or $b[0x8001] -ne 0x50) { throw "Повний образ: за адресою 0x8000 немає таблиці розділів" }
    if ($b[0x20000] -ne 0xE9) { throw "Повний образ: за адресою 0x20000 немає застосунку" }
    $v = [Text.Encoding]::ASCII.GetString($b, 0x20000 + 48, 32).Split([char]0)[0]
    if ($v -ne $Ver) { throw "Повний образ: версія '$v', очікувалась $Ver" }
}

Set-Location (Split-Path $PSScriptRoot -Parent)

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Версія має бути у вигляді X.Y.Z (наприклад 1.2.0)" }
$tag = "v$Version"
if (git tag --list $tag) { throw "Тег $tag уже існує" }
$dirty = git status --porcelain
if ($dirty) { throw "Є незакомічені зміни — спершу закомітьте їх:`n$dirty" }
if ((Test-Path sdkconfig) -and (Select-String -Path sdkconfig -Pattern '^CONFIG_FG_TEST_HOOKS=y' -Quiet)) {
    throw "У sdkconfig увімкнено тестові команди (CONFIG_FG_TEST_HOOKS) — вимкніть їх у menuconfig перед випуском"
}

$cur = (Get-Content version.txt -Raw).Trim()
$a = [version]$Version; $b = [version]$cur
if ($a -le $b) { throw "Нова версія $Version має бути більшою за поточну $cur" }

[IO.File]::WriteAllText((Join-Path (Get-Location) 'version.txt'), "$Version`n")

# Збірка в середовищі ESP-IDF (reconfigure — версія з version.txt читається під час конфігурації)
$bin = 'build\fortiguard.bin'
$fullName = "fortiguard-full-$Version.bin"
$full = "build\$fullName"
try {
    . C:\Espressif\tools\Microsoft.v6.1.1.PowerShell_profile.ps1 *> $null
    idf.py reconfigure build
    if ($LASTEXITCODE -ne 0) { throw "Збірка не вдалася" }
    $desc = & python -c "import sys;d=open(sys.argv[1],'rb').read(256);print(d[48:80].split(b'\0')[0].decode())" $bin
    if ($desc -ne $Version) { throw "У зібраній прошивці версія '$desc', очікувалась $Version" }
    idf.py merge-bin -f raw -o $fullName   # відносний шлях — від теки build
    if ($LASTEXITCODE -ne 0) { throw "Повний образ не зібрано" }
    Test-FullImage $full $Version
} catch {
    git checkout -- version.txt
    throw
}

git add version.txt
git commit -m "Release $tag"
git tag $tag
git push origin HEAD
git push origin $tag
if (-not $Notes) { $Notes = "FortiGuard Monitor $tag" }
gh release create $tag $bin $full --title $tag --notes $Notes
if ($LASTEXITCODE -ne 0) { throw "gh release create не вдався" }
Write-Host "Готово: $tag опубліковано. На платі — вкладка «Стан» → «Оновитись»."
