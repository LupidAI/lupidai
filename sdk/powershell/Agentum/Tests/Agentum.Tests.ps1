#Requires -Module Pester

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..' 'Agentum.psm1'
    Import-Module $modulePath -Force

    # Configure the module with a test base URL
    Connect-Agentum -BaseUrl 'http://localhost:8080'

    # ── Helper: create a fake response object ─────────────────────────────────
    function New-FakeResponse {
        param([hashtable]$Data)
        return [pscustomobject]$Data
    }

    # ── Helper: capture last mock invocation params ────────────────────────────
    $script:LastInvokeParams = $null
}

# ── Token management ──────────────────────────────────────────────────────────

Describe 'Token management' {
    It 'Should start with no token' {
        Clear-AgentumToken
        Get-AgentumToken | Should -BeNullOrEmpty
    }

    It 'Should set and get a token' {
        Set-AgentumToken 'tok123'
        Get-AgentumToken | Should -Be 'tok123'
    }

    It 'Should clear a token' {
        Set-AgentumToken 'tok123'
        Clear-AgentumToken
        Get-AgentumToken | Should -BeNullOrEmpty
    }

    It 'Should include Bearer header when token is set' {
        Set-AgentumToken 'my-jwt'
        InModuleScope Agentum {
            $h = Get-AgentumHeaders
            $h['Authorization'] | Should -Be 'Bearer my-jwt'
        }
        Clear-AgentumToken
    }

    It 'Should omit Authorization header when no token' {
        Clear-AgentumToken
        InModuleScope Agentum {
            $h = Get-AgentumHeaders
            $h.ContainsKey('Authorization') | Should -BeFalse
        }
    }

    It 'Connect-Agentum sets token when provided' {
        Connect-Agentum -BaseUrl 'http://localhost:8080' -Token 'init-tok'
        Get-AgentumToken | Should -Be 'init-tok'
        Clear-AgentumToken
    }
}

# ── Health ────────────────────────────────────────────────────────────────────

Describe 'Health' {
    BeforeEach {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ status = 'ok'; version = '1.0.0' }
        }
    }

    It 'Calls /health endpoint' {
        $r = Invoke-AgentumHealth
        $r.status | Should -Be 'ok'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -eq 'http://localhost:8080/health'
        }
    }
}

# ── Agents ────────────────────────────────────────────────────────────────────

Describe 'Agents' {
    It 'Register-AgentumAgent POSTs to /api/v1/agents with framework' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ agent_id = 'a1'; name = 'bot' }
        }
        $r = Register-AgentumAgent -Name 'bot' -OwnerEmail 'x@example.com' -Purpose 'data'
        $r.agent_id | Should -Be 'a1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/api/v1/agents' -and
            ($Body | ConvertFrom-Json).framework -eq 'agentum-powershell-sdk'
        }
    }

    It 'Get-AgentumAgent GETs /api/v1/agents/{id}' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ agent_id = 'a1' }
        }
        $r = Get-AgentumAgent -AgentId 'a1'
        $r.agent_id | Should -Be 'a1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/agents/a1'
        }
    }

    It 'Get-AgentumAgents handles array response' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return @(
                [pscustomobject]@{ agent_id = 'a1' },
                [pscustomobject]@{ agent_id = 'a2' }
            )
        }
        $list = Get-AgentumAgents
        $list.Count | Should -Be 2
    }

    It 'Get-AgentumAgents handles wrapped response' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{
                agents = @([pscustomobject]@{ agent_id = 'a1' })
            }
        }
        $list = Get-AgentumAgents
        $list.Count | Should -Be 1
    }

    It 'Get-AgentumAgents appends query params' {
        Mock -ModuleName Agentum Invoke-RestMethod { return @() }
        Get-AgentumAgents -Status 'active' -Limit 10
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*status=active*' -and $Uri -like '*limit=10*'
        }
    }

    It 'Stop-AgentumAgent POSTs to kill endpoint' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ agent_id = 'a1'; status = 'killed' }
        }
        $r = Stop-AgentumAgent -AgentId 'a1'
        $r.status | Should -Be 'killed'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/agents/a1/kill'
        }
    }
}

# ── Sessions ──────────────────────────────────────────────────────────────────

Describe 'Sessions' {
    It 'Start-AgentumSession sends agent_id' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ session_id = 's1'; agent_id = 'a1' }
        }
        $r = Start-AgentumSession -AgentId 'a1'
        $r.session_id | Should -Be 's1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            ($Body | ConvertFrom-Json).agent_id -eq 'a1'
        }
    }

    It 'Stop-AgentumSession calls end endpoint' {
        Mock -ModuleName Agentum Invoke-RestMethod { return [pscustomobject]@{} }
        Stop-AgentumSession -SessionId 's1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/sessions/s1/end'
        }
    }

    It 'Get-AgentumSession fetches session by id' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ session_id = 's1' }
        }
        $r = Get-AgentumSession -SessionId 's1'
        $r.session_id | Should -Be 's1'
    }
}

# ── Policy ────────────────────────────────────────────────────────────────────

Describe 'Policy' {
    It 'Test-AgentumPolicy returns simulation result' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ outcome = 'Allow'; reasons = @() }
        }
        $r = Test-AgentumPolicy -AgentId 'a1' -Action 'http.get' -Resource 'https://api.example.com'
        $r.outcome | Should -Be 'Allow'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/policies/simulate'
        }
    }

    It 'Test-AgentumAllowed returns $true for Allow' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ outcome = 'Allow' }
        }
        Test-AgentumAllowed -AgentId 'a1' -Action 'http.get' -Resource 'x' | Should -BeTrue
    }

    It 'Test-AgentumAllowed returns $false for Deny' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ outcome = 'Deny' }
        }
        Test-AgentumAllowed -AgentId 'a1' -Action 'http.get' -Resource 'x' | Should -BeFalse
    }
}

# ── Audit ─────────────────────────────────────────────────────────────────────

Describe 'Audit' {
    It 'Get-AgentumAuditEvents with limit param' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ events = @([pscustomobject]@{id='e1'}) }
        }
        $list = Get-AgentumAuditEvents -Limit 50
        $list.Count | Should -Be 1
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*limit=50*'
        }
    }

    It 'Send-AgentumAuditEvent never throws on error' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            throw [System.Net.WebException]::new('Server error')
        }
        { Send-AgentumAuditEvent -AgentId 'a1' -SessionId 's1' -EventType 'tool_call' } | Should -Not -Throw
    }
}

# ── Alerts ────────────────────────────────────────────────────────────────────

Describe 'Alerts' {
    It 'Get-AgentumAlerts returns list' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ alerts = @([pscustomobject]@{alert_id='al1'}) }
        }
        $list = Get-AgentumAlerts
        $list.Count | Should -Be 1
        $list[0].alert_id | Should -Be 'al1'
    }

    It 'Confirm-AgentumAlert POSTs acked_by' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ alert_id = 'al1'; status = 'acked' }
        }
        $r = Confirm-AgentumAlert -AlertId 'al1' -AckedBy 'operator'
        $r.status | Should -Be 'acked'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/alerts/al1/ack' -and
            ($Body | ConvertFrom-Json).acked_by -eq 'operator'
        }
    }
}

# ── Vault ─────────────────────────────────────────────────────────────────────

Describe 'Vault' {
    It 'New-AgentumCredential issues a lease' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ lease_id = 'l1'; value = 'secret' }
        }
        $r = New-AgentumCredential -AgentId 'a1' -ServiceName 'database'
        $r.lease_id | Should -Be 'l1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/vault/issue'
        }
    }

    It 'Revoke-AgentumCredential sends DELETE to /vault/leases/:id' {
        Mock -ModuleName Agentum Invoke-RestMethod { return [pscustomobject]@{} }
        Revoke-AgentumCredential -LeaseId 'l1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'Delete' -and $Uri -like '*/vault/leases/l1'
        }
    }
}

# ── Shadow Agents ─────────────────────────────────────────────────────────────

Describe 'Shadow Agents' {
    It 'Get-AgentumShadowAgents uses /shadow path' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{
                shadow_agents = @([pscustomobject]@{shadow_id='sh1'})
            }
        }
        $list = Get-AgentumShadowAgents
        $list.Count | Should -Be 1
        $list[0].shadow_id | Should -Be 'sh1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/shadow' -and $Uri -notlike '*agents/shadow*'
        }
    }

    It 'Invoke-AgentumShadowPromotion posts to /shadow/:id/promote' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ agent_id = 'ag1'; status = 'active' }
        }
        $r = Invoke-AgentumShadowPromotion -ShadowId 'sh1'
        $r.agent_id | Should -Be 'ag1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/shadow/sh1/promote'
        }
    }
}

# ── Sessions (list) ───────────────────────────────────────────────────────────

Describe 'Sessions list' {
    It 'Get-AgentumSessions returns array' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return @(
                [pscustomobject]@{ session_id = 's1' },
                [pscustomobject]@{ session_id = 's2' }
            )
        }
        $list = Get-AgentumSessions
        $list.Count | Should -Be 2
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/sessions'
        }
    }
}

# ── MCP Servers ───────────────────────────────────────────────────────────────

Describe 'MCP Servers' {
    It 'Get-AgentumMcpServers returns list' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{
                servers = @(
                    [pscustomobject]@{server_id='srv1'},
                    [pscustomobject]@{server_id='srv2'}
                )
            }
        }
        $list = Get-AgentumMcpServers
        $list.Count | Should -Be 2
    }

    It 'Get-AgentumMcpServer fetches by id' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ server_id = 'srv1'; name = 'My MCP' }
        }
        $r = Get-AgentumMcpServer -ServerId 'srv1'
        $r.server_id | Should -Be 'srv1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/mcp/servers/srv1'
        }
    }
}

# ── HITL ──────────────────────────────────────────────────────────────────────

Describe 'HITL' {
    It 'Get-AgentumHitlRequests GETs /hitl/requests' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{
                requests = @([pscustomobject]@{ request_id = 'r1'; status = 'pending' })
            }
        }
        $list = Get-AgentumHitlRequests
        $list.Count | Should -Be 1
        $list[0].request_id | Should -Be 'r1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'GET' -and $Uri -like '*/hitl/requests'
        }
    }

    It 'Get-AgentumHitlRequest GETs /hitl/requests/:id' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ request_id = 'r1'; status = 'pending' }
        }
        $r = Get-AgentumHitlRequest -RequestId 'r1'
        $r.request_id | Should -Be 'r1'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/hitl/requests/r1'
        }
    }

    It 'Invoke-AgentumHitlDecision POSTs decision with reason' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ request_id = 'r1'; status = 'approved' }
        }
        $r = Invoke-AgentumHitlDecision -RequestId 'r1' -Decision 'approve' -Reason 'looks good'
        $r.status | Should -Be 'approved'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/hitl/requests/r1/decide' -and
            ($Body | ConvertFrom-Json).decision -eq 'approve' -and
            ($Body | ConvertFrom-Json).reason -eq 'looks good'
        }
    }

    It 'Invoke-AgentumHitlDecision omits reason when not provided' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ request_id = 'r1'; status = 'denied' }
        }
        Invoke-AgentumHitlDecision -RequestId 'r1' -Decision 'deny'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            -not ($Body | ConvertFrom-Json).PSObject.Properties['reason']
        }
    }
}

# ── Delegation ────────────────────────────────────────────────────────────────

Describe 'Delegation' {
    It 'New-AgentumDelegation POSTs to /agents/:id/delegate' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ delegation_token = 'deltoken'; expires_at = '2099-01-01T00:00:00Z' }
        }
        $r = New-AgentumDelegation -AgentId 'a1' -DelegateId 'a2' -Scope 'read'
        $r.delegation_token | Should -Be 'deltoken'
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/agents/a1/delegate' -and
            ($Body | ConvertFrom-Json).delegate_id -eq 'a2' -and
            ($Body | ConvertFrom-Json).scope -eq 'read'
        }
    }

    It 'Confirm-AgentumDelegation GETs verify endpoint with token' {
        Mock -ModuleName Agentum Invoke-RestMethod {
            return [pscustomobject]@{ valid = $true }
        }
        $r = Confirm-AgentumDelegation -AgentId 'a1' -Token 'jwt123'
        $r.valid | Should -BeTrue
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -like '*/agents/a1/delegate/verify*' -and $Uri -like '*token=jwt123*'
        }
    }
}

# ── URL helpers ───────────────────────────────────────────────────────────────

Describe 'URL helpers' {
    It 'Trailing slashes are stripped from base URL' {
        Connect-Agentum -BaseUrl 'http://localhost:8080///'
        Mock -ModuleName Agentum Invoke-RestMethod { return [pscustomobject]@{status='ok'} }
        Invoke-AgentumHealth
        Should -Invoke Invoke-RestMethod -ModuleName Agentum -Times 1 -ParameterFilter {
            $Uri -eq 'http://localhost:8080/health'
        }
        Connect-Agentum -BaseUrl 'http://localhost:8080'
    }

    It 'User-Agent header is always set' {
        InModuleScope Agentum {
            $h = Get-AgentumHeaders
            $h['User-Agent'] | Should -BeLike '*agentum-powershell-sdk*'
        }
    }
}
