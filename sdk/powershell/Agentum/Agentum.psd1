@{
    ModuleVersion     = '0.1.0'
    GUID              = '4a7b3c2d-1e5f-4a8b-9c0d-2e3f4a5b6c7d'
    Author            = 'Agentum'
    Description       = 'Agentum PowerShell SDK — full-coverage client for the Agentum AI Agent Governance API'
    PowerShellVersion = '7.0'
    RootModule        = 'Agentum.psm1'
    FunctionsToExport = @(
        'Connect-Agentum', 'Set-AgentumToken', 'Clear-AgentumToken', 'Get-AgentumToken',
        'Invoke-AgentumHealth',
        'Register-AgentumAgent', 'Get-AgentumAgent', 'Get-AgentumAgents', 'Stop-AgentumAgent',
        'Start-AgentumSession', 'Stop-AgentumSession', 'Get-AgentumSession',
        'Test-AgentumPolicy', 'Test-AgentumAllowed',
        'Get-AgentumAuditEvents', 'Send-AgentumAuditEvent',
        'Get-AgentumAlerts', 'Confirm-AgentumAlert',
        'New-AgentumCredential', 'Revoke-AgentumCredential',
        'Get-AgentumShadowAgents',
        'Get-AgentumMcpServers', 'Get-AgentumMcpServer',
        'Request-AgentumApproval',
        'New-AgentumDelegation'
    )
    PrivateData = @{
        PSData = @{
            Tags        = @('Agentum', 'AI', 'Governance', 'Agent', 'Security')
            ProjectUri  = 'https://github.com/agentum/agentum'
        }
    }
}
