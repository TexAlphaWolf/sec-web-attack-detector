# End to end for the webids image, from PowerShell (also runs under pwsh on Linux in CI).
param([string]$Image = "webids")
$ErrorActionPreference = "Continue"

$ver = (docker run --rm $Image --version | Out-String).Trim()
if ($ver -ne "webids 1.0.0") { throw "bad version: $ver" }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) "webids-e2e"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$f = Join-Path $tmp "access.log"
@(
  '10.0.0.9 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 531 "-" "Mozilla/5.0"',
  '45.9.1.7 - - [10/Oct/2026:13:56:01 +0000] "GET /p?id=1%20union%20select%20pw HTTP/1.1" 200 12 "-" "curl/8"',
  '77.2.3.4 - - [10/Oct/2026:13:56:20 +0000] "GET /dl?file=../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8"'
) | Set-Content -Path $f

$out = docker run --rm -v "${f}:/data/access.log:ro" $Image scan /data/access.log -f json --fail-on none | Out-String
if ($out -notmatch '"sqli"') { throw "unexpected output: $out" }

docker run --rm -v "${f}:/data/access.log:ro" $Image scan /data/access.log --fail-on high 2>&1 | Out-Null
if ($LASTEXITCODE -ne 1) { throw "expected exit 1 on high detection, got $LASTEXITCODE" }
docker run --rm $Image scan /data/missing.log 2>&1 | Out-Null
if ($LASTEXITCODE -ne 2) { throw "expected exit 2 on missing file, got $LASTEXITCODE" }

Remove-Item -Recurse -Force $tmp
Write-Host "docker e2e ok"
exit 0
