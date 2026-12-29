# Live demo: break the platform, let the agent diagnose it and propose a fix, stop at the gate.
# Run from any folder:  powershell -ExecutionPolicy Bypass -File agent\scripts\live_demo.ps1
# The presenter injects the fault. The agent only has the read-only database login.
param(
    [ValidateSet("tiny_batch", "lost_permission", "rename_field", "wrong_clock")]
    [string]$Fault = "tiny_batch",
    [ValidateSet("local", "mock")][string]$Model = "local",
    [switch]$NoBrowser
)
$ErrorActionPreference = "Stop"
$agent = Split-Path $PSScriptRoot -Parent
$root = Split-Path $agent -Parent
$python = Join-Path $root ".venv\Scripts\python.exe"

function Invoke-Compose { docker compose --project-directory $root --progress quiet @args
    if ($LASTEXITCODE -ne 0) { throw "docker compose failed: $args" } }
function Read-Platform([string]$Sql) {
    (Invoke-Compose exec -T db psql -U admin -d logistics -At -c $Sql) -join "; " }
function Show-Step([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }
$state = "SELECT 'ingest.batch_size=' || value || ', pipeline can read package_scans=' ||
  has_table_privilege('pipeline', 'logistics.package_scans', 'SELECT')
  FROM ops.config WHERE key = 'ingest.batch_size'"

Show-Step "1. Start the platform and return it to a healthy baseline"
Invoke-Compose up -d
Invoke-Compose --profile manual run --rm chaos reset
$healthy = "SELECT (SELECT count(*) FROM logistics.hub_metrics WHERE hub = 'BOM'
    AND ts BETWEEN now() - interval '20 minutes' AND now() - interval '2 minutes'
    AND scans_last_minute > 80) >= 24
  AND (SELECT count(*) = 5 AND min(low) > 80 FROM (SELECT min(scans_last_minute) AS low
    FROM logistics.hub_metrics WHERE ts > now() - interval '30 seconds' GROUP BY hub) AS hubs)"
$limit = (Get-Date).AddMinutes(10)
while ((Read-Platform $healthy) -ne "t") {
    if ((Get-Date) -gt $limit) { throw "The platform did not reach a healthy baseline." }
    Write-Host "   waiting for a normal baseline (about 5 minutes after a cold start)"
    Start-Sleep 10
}

Show-Step "2. Inject the fault: $Fault"
$started = Get-Date
Invoke-Compose --profile manual run --rm chaos $Fault
$before = Read-Platform $state
Write-Host "   platform state: $before"

Show-Step "3. Wait for the detector"
$signal = $null
while (-not $signal) {
    if ((Get-Date) -gt $started.AddMinutes(6)) { throw "The detector raised no signal." }
    Start-Sleep 3
    $signal = Get-ChildItem (Join-Path $root "signals") -Filter "INC-*.json" |
        Where-Object { $_.LastWriteTime -gt $started } |
        Sort-Object LastWriteTime | Select-Object -Last 1
}
Write-Host "   $($signal.BaseName) after $([int]((Get-Date) - $started).TotalSeconds) s"

Show-Step "4. The agent investigates, then prepares the approval package"
$run = Join-Path $agent "cases\demo\$($signal.BaseName)"
New-Item -ItemType Directory -Force (Join-Path $run "signals") | Out-Null
Copy-Item $signal.FullName (Join-Path $run "signals")
$line = Get-Content (Join-Path $root ".env") | Where-Object { $_ -match "^AGENT_PASSWORD=" }
$password = [uri]::EscapeDataString(($line -replace "^AGENT_PASSWORD=", "").Trim().Trim("'`""))
$env:EVIDENCE_DATABASE_URL =
    "postgresql+psycopg://agent_ro:$password@127.0.0.1:5433/logistics"
$clock = Get-Date
Push-Location $agent
try {
    & $python -m app investigate --model-provider $Model --signal-dir (Join-Path $run "signals") `
        --cases-dir (Join-Path $run "case") --output-dir reports | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "The investigation failed." }
} finally { Pop-Location; Remove-Item Env:EVIDENCE_DATABASE_URL }
Write-Host "   finished in $([int]((Get-Date) - $clock).TotalSeconds) s"

Show-Step "5. The agent has stopped. The platform is still broken, waiting for a human"
$after = Read-Platform $state
Write-Host "   before the agent ran: $before"
Write-Host "   after the agent ran:  $after"
if ($before -ne $after) { throw "The platform changed while the agent ran." }
$page = Join-Path $agent "reports\$($signal.BaseName).html"
Write-Host "   approval package: $page"
if (-not $NoBrowser) { Start-Process $page }
Write-Host "`nTo restore the platform after the demo:"
Write-Host "   docker compose --project-directory `"$root`" --profile manual run --rm chaos reset"
