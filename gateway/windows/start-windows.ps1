$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Host "ERROR: Please run PowerShell as Administrator." -ForegroundColor Red
  Write-Host "Right-click Start -> Terminal (Admin) or Windows PowerShell (Admin)." -ForegroundColor Yellow
  exit 1
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Host "ERROR: Node.js is not installed or not in PATH." -ForegroundColor Red
  Write-Host "Install Node.js LTS from https://nodejs.org then open a new Admin PowerShell." -ForegroundColor Yellow
  exit 1
}

if ($args -contains "--restore-dns") {
  node "$PSScriptRoot\gateway-agent-win.mjs" --restore-dns
  exit $LASTEXITCODE
}

# Auto-check Python + pydivert for WinDivert kernel hotspot captive popup & DNS interception
$pyCmd = $null
if (Get-Command python -ErrorAction SilentlyContinue) { $pyCmd = "python" }
elseif (Get-Command py -ErrorAction SilentlyContinue) { $pyCmd = "py" }

if ($pyCmd) {
  $pyCheck = if ($pyCmd -eq "py") { & py -3 -c "import pydivert" 2>$null; $LASTEXITCODE } else { & python -c "import pydivert" 2>$null; $LASTEXITCODE }
  if ($pyCheck -ne 0) {
    Write-Host "Installing pydivert (WinDivert kernel driver for guaranteed phone captive portal popup)..." -ForegroundColor Cyan
    if ($pyCmd -eq "py") { & py -3 -m pip install --quiet pydivert } else { & python -m pip install --quiet pydivert }
  }
} else {
  Write-Host "TIP: Install Python 3 (64-bit) from https://python.org (check 'Add Python to PATH') so WinDivert can guarantee automatic phone captive portal popups on Windows Mobile Hotspot." -ForegroundColor Yellow
}

$envLocal = Join-Path $PSScriptRoot "..\..\.env.local"
if (-not $env:SUPABASE_SERVICE_KEY -and -not (Test-Path $envLocal)) {
  $env:SUPABASE_SERVICE_KEY = (Read-Host "Paste SUPABASE_SERVICE_KEY").Trim()
}

if (-not $env:SUPABASE_SERVICE_KEY -and -not (Test-Path $envLocal)) {
  Write-Host "ERROR: SUPABASE_SERVICE_KEY is required (or save it in .env.local)." -ForegroundColor Red
  exit 1
}

Write-Host "Running StudyShield Windows diagnostic check..." -ForegroundColor Cyan
node "$PSScriptRoot\gateway-agent-win.mjs" --check
if ($LASTEXITCODE -ne 0) {
  exit $LASTEXITCODE
}

Write-Host "`nStarting StudyShield Windows Hotspot & NAC Agent (press Ctrl+C to stop and clean up)..." -ForegroundColor Green
node "$PSScriptRoot\gateway-agent-win.mjs" @args
