# Agentum PowerShell SDK
# Requires PowerShell 7+

#region ── Internal State ──────────────────────────────────────────────────────

$script:AgentumConfig = @{
    BaseUrl = $null
    Token   = $null
    ApiKey  = $null
}

#endregion

#region ── Configuration ──────────────────────────────────────────────────────

function Connect-Agentum {
    <#
    .SYNOPSIS
        Configure the Agentum SDK with a base URL and optional token.
    .PARAMETER BaseUrl
        The base URL of the Agentum server (e.g. http://localhost:8080).
    .PARAMETER Token
        Bearer JWT for authenticated calls.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [string]$Token,
        [string]$ApiKey
    )
    $script:AgentumConfig.BaseUrl = $BaseUrl.TrimEnd('/')
    if ($Token) { $script:AgentumConfig.Token = $Token }
    if ($ApiKey) { $script:AgentumConfig.ApiKey = $ApiKey }
}

function Set-AgentumToken {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Token)
    $script:AgentumConfig.Token = $Token
}

function Clear-AgentumToken {
    [CmdletBinding()]
    param()
    $script:AgentumConfig.Token = $null
}

function Set-AgentumApiKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ApiKey)
    $script:AgentumConfig.ApiKey = $ApiKey
}

function Clear-AgentumApiKey {
    [CmdletBinding()]
    param()
    $script:AgentumConfig.ApiKey = $null
}

function Get-AgentumToken {
    return $script:AgentumConfig.Token
}

#endregion

#region ── Internal Helpers ───────────────────────────────────────────────────

function Get-AgentumApiUrl {
    param([string]$Path)
    $p = $Path.TrimStart('/')
    return "$($script:AgentumConfig.BaseUrl)/api/v1/$p"
}

function Get-AgentumHeaders {
    $h = @{
        'Accept'     = 'application/json'
        'User-Agent' = 'agentum-powershell-sdk/0.1.0'
    }
    if ($script:AgentumConfig.Token) {
        $h['Authorization'] = "Bearer $($script:AgentumConfig.Token)"
    }
    if ($script:AgentumConfig.ApiKey) {
        $h['X-API-Key'] = $script:AgentumConfig.ApiKey
    }
    return $h
}

function Invoke-AgentumRequest {
    param(
        [string]$Method,
        [string]$Url,
        [hashtable]$Body = $null
    )
    $params = @{
        Method  = $Method
        Uri     = $Url
        Headers = Get-AgentumHeaders
    }
    if ($Body) {
        $params['Body']        = ($Body | ConvertTo-Json -Depth 10 -Compress)
        $params['ContentType'] = 'application/json'
    }
    try {
        $resp = Invoke-RestMethod @params
        return $resp
    } catch {
        $status = $_.Exception.Response?.StatusCode.value__
        $msg    = $null
        try {
            $errBody = $_ | Select-Object -ExpandProperty ErrorDetails -ErrorAction SilentlyContinue
            if ($errBody) {
                $parsed = $errBody.Message | ConvertFrom-Json -ErrorAction SilentlyContinue
                $msg = $parsed?.error
            }
        } catch {}
        if (-not $msg) { $msg = $_.Exception.Message }

        switch ($status) {
            401 { throw [AgentumUnauthorizedException]::new($msg) }
            403 { throw [AgentumForbiddenException]::new($msg) }
            404 { throw [AgentumNotFoundException]::new($msg) }
            409 { throw [AgentumConflictException]::new($msg) }
            default { throw [AgentumException]::new($msg, $status) }
        }
    }
}

#endregion

#region ── Exception Classes ──────────────────────────────────────────────────

class AgentumException : System.Exception {
    [int]$Status
    AgentumException([string]$msg) : base($msg) { $this.Status = 0 }
    AgentumException([string]$msg, [int]$status) : base($msg) { $this.Status = $status }
}
class AgentumUnauthorizedException : AgentumException {
    AgentumUnauthorizedException([string]$msg) : base($msg, 401) {}
}
class AgentumForbiddenException : AgentumException {
    AgentumForbiddenException([string]$msg) : base($msg, 403) {}
}
class AgentumNotFoundException : AgentumException {
    AgentumNotFoundException([string]$msg) : base($msg, 404) {}
}
class AgentumConflictException : AgentumException {
    AgentumConflictException([string]$msg) : base($msg, 409) {}
}

#endregion

#region ── Health ─────────────────────────────────────────────────────────────

function Invoke-AgentumHealth {
    <#.SYNOPSIS Check that the Agentum API is reachable.#>
    [CmdletBinding()]
    param()
    $url = "$($script:AgentumConfig.BaseUrl)/health"
    return Invoke-AgentumRequest -Method GET -Url $url
}

#endregion

#region ── Agents ─────────────────────────────────────────────────────────────

function Register-AgentumAgent {
    <#.SYNOPSIS Register a new agent.#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$OwnerEmail,
        [Parameter(Mandatory)][string]$Purpose,
        [string]$Team,
        [string[]]$DeclaredTools = @(),
        [string[]]$DataClasses   = @()
    )
    $body = @{
        name           = $Name
        owner_email    = $OwnerEmail
        purpose        = $Purpose
        framework      = 'agentum-powershell-sdk'
        declared_tools = $DeclaredTools
        data_classes   = $DataClasses
    }
    if ($Team) { $body['team'] = $Team }
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl 'agents') -Body $body
}

function Get-AgentumAgent {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AgentId)
    return Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl "agents/$AgentId")
}

function Get-AgentumAgents {
    [CmdletBinding()]
    param(
        [string]$Status,
        [string]$Team,
        [string]$Search,
        [int]$Limit,
        [int]$Offset
    )
    $qs = [System.Collections.Generic.List[string]]::new()
    if ($Status) { $qs.Add("status=$Status") }
    if ($Team)   { $qs.Add("team=$Team") }
    if ($Search) { $qs.Add("search=$Search") }
    if ($Limit)  { $qs.Add("limit=$Limit") }
    if ($Offset) { $qs.Add("offset=$Offset") }
    $url = Get-AgentumApiUrl 'agents'
    if ($qs.Count -gt 0) { $url += '?' + ($qs -join '&') }
    $raw = Invoke-AgentumRequest -Method GET -Url $url
    if ($raw -is [array])          { return $raw }
    if ($raw.PSObject.Properties['agents']) { return $raw.agents }
    return @()
}

function Stop-AgentumAgent {
    <#.SYNOPSIS Trigger the kill-switch on an agent.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AgentId)
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "agents/$AgentId/kill") -Body @{}
}

#endregion

#region ── Sessions ───────────────────────────────────────────────────────────

function Start-AgentumSession {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AgentId)
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl 'sessions') -Body @{agent_id=$AgentId}
}

function Stop-AgentumSession {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SessionId)
    Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "sessions/$SessionId/end") -Body @{} | Out-Null
}

function Get-AgentumSession {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SessionId)
    return Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl "sessions/$SessionId")
}

function Get-AgentumSessions {
    <#.SYNOPSIS List all sessions.#>
    [CmdletBinding()]
    param()
    $raw = Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl 'sessions')
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['sessions']) { return $raw.sessions }
    return @()
}

#endregion

#region ── Policy ─────────────────────────────────────────────────────────────

function Test-AgentumPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Resource
    )
    $body = @{ agent_id=$AgentId; action=$Action; resource=$Resource }
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl 'policies/simulate') -Body $body
}

function Test-AgentumAllowed {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Resource
    )
    $r = Test-AgentumPolicy -AgentId $AgentId -Action $Action -Resource $Resource
    return $r.outcome -eq 'Allow'
}

#endregion

#region ── Audit ──────────────────────────────────────────────────────────────

function Get-AgentumAuditEvents {
    [CmdletBinding()]
    param([int]$Limit = 100, [int]$Offset, [string]$AgentId)
    $qs = [System.Collections.Generic.List[string]]::new()
    $qs.Add("limit=$Limit")
    if ($Offset)  { $qs.Add("offset=$Offset") }
    if ($AgentId) { $qs.Add("agent_id=$AgentId") }
    $url = (Get-AgentumApiUrl 'audit') + '?' + ($qs -join '&')
    $raw = Invoke-AgentumRequest -Method GET -Url $url
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['events']) { return $raw.events }
    return @()
}

function Send-AgentumAuditEvent {
    <#.SYNOPSIS Ingest a custom audit event. Never throws.#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$SessionId,
        [Parameter(Mandatory)][string]$EventType,
        [string]$Outcome = 'ok'
    )
    try {
        $body = @{ agent_id=$AgentId; session_id=$SessionId; event_type=$EventType; outcome=$Outcome }
        Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl 'audit/ingest') -Body $body | Out-Null
    } catch {}
}

#endregion

#region ── Alerts ─────────────────────────────────────────────────────────────

function Get-AgentumAlerts {
    [CmdletBinding()]
    param([string]$Severity, [string]$AgentId, [int]$Limit)
    $qs = [System.Collections.Generic.List[string]]::new()
    if ($Severity) { $qs.Add("severity=$Severity") }
    if ($AgentId)  { $qs.Add("agent_id=$AgentId") }
    if ($Limit)    { $qs.Add("limit=$Limit") }
    $url = Get-AgentumApiUrl 'alerts'
    if ($qs.Count -gt 0) { $url += '?' + ($qs -join '&') }
    $raw = Invoke-AgentumRequest -Method GET -Url $url
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['alerts']) { return $raw.alerts }
    return @()
}

function Confirm-AgentumAlert {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AlertId,
        [string]$AckedBy
    )
    $body = if ($AckedBy) { @{acked_by=$AckedBy} } else { @{} }
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "alerts/$AlertId/ack") -Body $body
}

#endregion

#region ── Vault ──────────────────────────────────────────────────────────────

function New-AgentumCredential {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$ServiceName
    )
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl 'vault/issue') -Body @{agent_id=$AgentId; service_name=$ServiceName}
}

function Revoke-AgentumCredential {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LeaseId)
    Invoke-AgentumRequest -Method Delete -Url (Get-AgentumApiUrl "vault/leases/$LeaseId") | Out-Null
}

#endregion

#region ── Shadow Agents ──────────────────────────────────────────────────────

function Get-AgentumShadowAgents {
    [CmdletBinding()]
    param()
    $raw = Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl 'shadow')
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['shadow_agents']) { return $raw.shadow_agents }
    return @()
}

function Invoke-AgentumShadowPromotion {
    <#.SYNOPSIS Promote a shadow agent to a registered agent.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ShadowId)
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "shadow/$ShadowId/promote") -Body @{}
}

#endregion

#region ── MCP Servers ────────────────────────────────────────────────────────

function Get-AgentumMcpServers {
    [CmdletBinding()]
    param()
    $raw = Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl 'mcp/servers')
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['servers']) { return $raw.servers }
    return @()
}

function Get-AgentumMcpServer {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ServerId)
    return Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl "mcp/servers/$ServerId")
}

#endregion

#region ── HITL ───────────────────────────────────────────────────────────────

function Get-AgentumHitlRequests {
    <#.SYNOPSIS List pending HITL requests.#>
    [CmdletBinding()]
    param()
    $raw = Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl 'hitl/requests')
    if ($raw -is [array]) { return $raw }
    if ($raw.PSObject.Properties['requests']) { return $raw.requests }
    return @()
}

function Get-AgentumHitlRequest {
    <#.SYNOPSIS Get a single HITL request by ID.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RequestId)
    return Invoke-AgentumRequest -Method GET -Url (Get-AgentumApiUrl "hitl/requests/$RequestId")
}

function Invoke-AgentumHitlDecision {
    <#.SYNOPSIS Approve or deny a HITL request.#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RequestId,
        [Parameter(Mandatory)][ValidateSet('approve','deny')][string]$Decision,
        [string]$Reason
    )
    $body = @{ decision=$Decision }
    if ($Reason) { $body['reason'] = $Reason }
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "hitl/requests/$RequestId/decide") -Body $body
}

#endregion

#region ── Delegation ─────────────────────────────────────────────────────────

function New-AgentumDelegation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$DelegateId,
        [Parameter(Mandatory)][string]$Scope
    )
    $body = @{
        delegate_id = $DelegateId
        scope       = $Scope
    }
    return Invoke-AgentumRequest -Method POST -Url (Get-AgentumApiUrl "agents/$AgentId/delegate") -Body $body
}

function Confirm-AgentumDelegation {
    <#.SYNOPSIS Verify a delegation token for an agent.#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AgentId,
        [Parameter(Mandatory)][string]$Token
    )
    $url = (Get-AgentumApiUrl "agents/$AgentId/delegate/verify") + "?token=$Token"
    return Invoke-AgentumRequest -Method GET -Url $url
}

#endregion

Export-ModuleMember -Function @(
    'Connect-Agentum', 'Set-AgentumToken', 'Clear-AgentumToken', 'Get-AgentumToken', 'Set-AgentumApiKey', 'Clear-AgentumApiKey',
    'Invoke-AgentumHealth',
    'Register-AgentumAgent', 'Get-AgentumAgent', 'Get-AgentumAgents', 'Stop-AgentumAgent',
    'Start-AgentumSession', 'Stop-AgentumSession', 'Get-AgentumSession', 'Get-AgentumSessions',
    'Test-AgentumPolicy', 'Test-AgentumAllowed',
    'Get-AgentumAuditEvents', 'Send-AgentumAuditEvent',
    'Get-AgentumAlerts', 'Confirm-AgentumAlert',
    'New-AgentumCredential', 'Revoke-AgentumCredential',
    'Get-AgentumShadowAgents', 'Invoke-AgentumShadowPromotion',
    'Get-AgentumMcpServers', 'Get-AgentumMcpServer',
    'Get-AgentumHitlRequests', 'Get-AgentumHitlRequest', 'Invoke-AgentumHitlDecision',
    'New-AgentumDelegation', 'Confirm-AgentumDelegation'
)
