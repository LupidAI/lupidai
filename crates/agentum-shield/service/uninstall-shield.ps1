#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uninstall the Agentum Shield Windows Service.

.DESCRIPTION
    Reverses install-shield.ps1: stops + removes the AgentumShield service,
    reverts the system HTTPS proxy registry settings, removes the Agentum CA
    from the Trusted Root cert store, clears the RUST_LOG env var.

    Idempotent — safe to run on a machine that has no prior install.

    Requires Administrator privileges.
#>

$ServiceName = "AgentumShield"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $existing) {
    Write-Host "Service '$ServiceName' is not installed."
} else {
    if ($existing.Status -eq "Running") {
        Write-Host "Stopping service '$ServiceName'..."
        Stop-Service -Name $ServiceName -Force
        # The daemon's shutdown cleanup hook reverts system_proxy here.
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
        Write-Host "Service stopped."
    }

    Write-Host "Removing service '$ServiceName'..."
    sc.exe delete $ServiceName | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to delete service (exit code: $LASTEXITCODE)."
        exit 1
    }
}

# Defense-in-depth: even if the daemon's cleanup hook ran, explicitly clear
# the proxy registry keys here so a crashed daemon can't leave a stale
# 127.0.0.1 proxy that breaks all outbound HTTPS on the machine.
$ProxySettings = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
try {
    $existingProxy = Get-ItemProperty -Path $ProxySettings -Name "ProxyServer" -ErrorAction SilentlyContinue
    if ($existingProxy -and $existingProxy.ProxyServer -match "127\.0\.0\.1") {
        Set-ItemProperty -Path $ProxySettings -Name "ProxyEnable" -Value 0
        Remove-ItemProperty -Path $ProxySettings -Name "ProxyServer" -ErrorAction SilentlyContinue
        Write-Host "Reverted system HTTPS proxy registry settings."
    }
} catch {
    Write-Warning "Could not revert proxy registry: $_"
}

# Clear HTTP_PROXY / HTTPS_PROXY / NODE_EXTRA_CA_CERTS env vars at User scope
# if they were set to Agentum values. Match conservatively — do not clobber
# user-set proxy values that don't reference 127.0.0.1.
foreach ($var in @("HTTP_PROXY", "HTTPS_PROXY")) {
    $val = [System.Environment]::GetEnvironmentVariable($var, "User")
    if ($val -and $val -match "127\.0\.0\.1") {
        [System.Environment]::SetEnvironmentVariable($var, $null, "User")
        Write-Host "Cleared $var (was: $val)"
    }
}
$caEnv = [System.Environment]::GetEnvironmentVariable("NODE_EXTRA_CA_CERTS", "User")
if ($caEnv -and $caEnv -match "agentum") {
    [System.Environment]::SetEnvironmentVariable("NODE_EXTRA_CA_CERTS", $null, "User")
    Write-Host "Cleared NODE_EXTRA_CA_CERTS"
}

# Remove the Agentum CA from the Trusted Root cert store (best-effort).
# certutil -delstore matches by Subject substring; the CA is registered
# with CN containing "Agentum Local CA". A non-zero exit just means the
# cert was never installed, which is fine — uninstall is idempotent.
try {
    certutil -delstore -f Root "Agentum Local CA" 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Removed Agentum CA from Trusted Root store."
    }
} catch {
    Write-Warning "Could not remove CA from trust store: $_"
}

# Clean up RUST_LOG env var if it still matches the value we set.
$currentLog = [System.Environment]::GetEnvironmentVariable("RUST_LOG", "Machine")
if ($currentLog -eq "agentum_shield=info") {
    [System.Environment]::SetEnvironmentVariable("RUST_LOG", $null, "Machine")
}

Write-Host ""
Write-Host "Agentum Shield uninstalled successfully." -ForegroundColor Green
