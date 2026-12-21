# Випуск нової версії FortiGuard Monitor на GitHub Releases (звідти плата оновлюється кнопкою «Оновитись»).
# Використання (з папки проєкту):  powershell -ExecutionPolicy Bypass -File tools\release.ps1 1.2.0 "Що змінилось"
# Кроки: version.txt ← версія, збірка, коміт + тег vX.Y.Z, push, GitHub Release з build\fortiguard.bin.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Notes = ""
)
$ErrorActionPreference = 'Stop'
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
try {
    . C:\Espressif\tools\Microsoft.v6.1.1.PowerShell_profile.ps1 *> $null
    idf.py reconfigure build
    if ($LASTEXITCODE -ne 0) { throw "Збірка не вдалася" }
    $desc = & python -c "import sys;d=open(sys.argv[1],'rb').read(256);print(d[48:80].split(b'\0')[0].decode())" $bin
    if ($desc -ne $Version) { throw "У зібраній прошивці версія '$desc', очікувалась $Version" }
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
gh release create $tag $bin --title $tag --notes $Notes
if ($LASTEXITCODE -ne 0) { throw "gh release create не вдався" }
Write-Host "Готово: $tag опубліковано. На платі — вкладка «Стан» → «Оновитись»."
