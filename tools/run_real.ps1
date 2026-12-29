# Real end-to-end run on your machine (Windows + Docker Desktop).
# Builds both images, runs the Docker e2e, runs the traffic lab, regenerates docs/results, collects results.zip.
#
#   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
#   cd "C:\Users\lucat\Documents\1 - Progetti\1 - GitHub projects\repos\sec-web-attack-detector"
#   .\tools\run_real.ps1
$ErrorActionPreference = "Continue"

$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

Write-Host "== build the tool image ==" -ForegroundColor Cyan
docker build -t webids . | Out-Host
if ($LASTEXITCODE -ne 0) { throw "tool image build failed" }

Write-Host "== build the lab image ==" -ForegroundColor Cyan
docker build -t webids-lab -f lab/Dockerfile . | Out-Host
if ($LASTEXITCODE -ne 0) { throw "lab image build failed" }

Write-Host "== docker e2e ==" -ForegroundColor Cyan
& "$PSScriptRoot\docker_e2e.ps1" -Image webids | Out-Host
if ($LASTEXITCODE -ne 0) { throw "docker e2e failed" }

Write-Host "== traffic lab (server + mixed traffic -> scan access log) ==" -ForegroundColor Cyan
$labRuns = Join-Path $repo "lab-runs"
if (Test-Path $labRuns) { Remove-Item -Recurse -Force $labRuns }
New-Item -ItemType Directory -Force -Path $labRuns | Out-Null
docker run --rm -e RUN=run1 -v "${labRuns}:/out" webids-lab | Out-Host
if ($LASTEXITCODE -ne 0) { throw "lab run failed" }

Write-Host "== regenerate docs/results ==" -ForegroundColor Cyan
$results = Join-Path $repo "docs\results"
docker run --rm -v "${results}:/out" webids measure --bench /tmp/bench --out /out | Out-Host
if ($LASTEXITCODE -ne 0) { throw "measure failed" }

Write-Host "== record this machine ==" -ForegroundColor Cyan
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$os = (Get-CimInstance Win32_OperatingSystem).Caption
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
$docker = (docker --version)
$machine = "$cpu, $ramGB GB RAM, $os, $docker"
$machine | Set-Content -Path (Join-Path $results "machine.txt")
Write-Host $machine

Write-Host "== package results.zip ==" -ForegroundColor Cyan
$zip = Join-Path $repo "results.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $results, $labRuns -DestinationPath $zip
Write-Host "wrote $zip" -ForegroundColor Green
Write-Host "done." -ForegroundColor Green
