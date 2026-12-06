#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install Agentum Shield as a Windows Service.

.DESCRIPTION
    Creates a Windows Service entry for the Agentum Shield daemon using sc.exe.
    The service runs agentum-shield.exe in shield mode and auto-starts on boot.

    Requires Administrator privileges.

.PARAMETER GatewayUrl
    URL of the Agentum gateway (e.g. http://your-server:7071).

.PARAMETER ApiKey
    API key for device enrollment.

.PARAMETER BinaryPath
    Path to agentum-shield.exe. Defaults to the binary in the same directory
    as this script, or C:\Program Files\Agentum\agentum-shield.exe.

.EXAMPLE
    .\install-shield.ps1 -GatewayUrl http://agentum.internal:7071 -ApiKey sk-abc123
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$GatewayUrl,

    [Parameter(Mandatory = $true)]
    [string]$ApiKey,

    [string]$BinaryPath
)

$ServiceName = "AgentumShield"
$DisplayName = "Agentum Shield - AI Agent Governance"
$Description = "Device-level governance daemon for AI agents. Enforces tool policies, audits LLM API calls, and provides MCP auto-configuration."

# Resolve binary path
if (-not $BinaryPath) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Candidate = Join-Path $ScriptDir "agentum-shield.exe"
    if (Test-Path $Candidate) {
        $BinaryPath = $Candidate
    } elseif (Test-Path "C:\Program Files\Agentum\agentum-shield.exe") {
        $BinaryPath = "C:\Program Files\Agentum\agentum-shield.exe"
    } else {
        Write-Error "agentum-shield.exe not found. Specify -BinaryPath."
        exit 1
    }
}

if (-not (Test-Path $BinaryPath)) {
    Write-Error "Binary not found at: $BinaryPath"
    exit 1
}

# Check for existing service
# Idempotent reinstall: if the service already exists, stop + remove it so
# the new install picks up updated -GatewayUrl / -ApiKey / -BinaryPath values.
# This matches the macOS/Linux install-shield.sh --uninstall flow and closes
# ISS-036. Stopping cleanly lets the daemon revert system_proxy via its
# shutdown cleanup hook before the new instance starts.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Existing service found (Status: $($existing.Status)) — replacing for reinstall..."
    if ($existing.Status -eq "Running") {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to remove existing service for reinstall (exit code: $LASTEXITCODE)."
        exit 1
    }
    # sc.exe delete is asynchronous — give the SCM a moment to fully drop
    # the service so the subsequent create doesn't race.
    Start-Sleep -Seconds 2
}

# Build the binPath argument for sc.exe.
# sc.exe requires the entire command line (binary + arguments) as a single string.
$BinPath = "`"$BinaryPath`" shield --gateway $GatewayUrl --api-key $ApiKey"

# Create the service
Write-Host "Creating Windows Service '$ServiceName'..."
sc.exe create $ServiceName `
    binPath= "$BinPath" `
    start= auto `
    DisplayName= "$DisplayName"

if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to create service (exit code: $LASTEXITCODE)."
    exit 1
}

# Set description
sc.exe description $ServiceName "$Description"

# Configure recovery: restart on first, second, and subsequent failures
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000

# Set environment variable for logging
[System.Environment]::SetEnvironmentVariable("RUST_LOG", "agentum_shield=info", "Machine")

Write-Host ""
Write-Host "Agentum Shield installed successfully." -ForegroundColor Green
Write-Host ""
Write-Host "To start the service:"
Write-Host "  Start-Service $ServiceName"
Write-Host ""
Write-Host "To check status:"
Write-Host "  Get-Service $ServiceName"
Write-Host ""
Write-Host "To view logs:"
Write-Host "  Get-EventLog -LogName Application -Source $ServiceName -Newest 20"
