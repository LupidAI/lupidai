<?php

declare(strict_types=1);

namespace Agentum\Sdk\Laravel;

/**
 * Laravel Facade for {@see \Agentum\AgentumClient}.
 *
 * Register the service provider and then use the facade statically:
 *
 *   use Agentum\Sdk\Laravel\AgentumFacade as Agentum;
 *
 *   // Policy check
 *   $allowed = Agentum::isAllowed($agentId, 'http.get', 'https://api.example.com');
 *
 *   // Simulate and inspect the full outcome
 *   $result = Agentum::simulatePolicy($agentId, 'resource.read', 'arn:data:users');
 *   // $result['outcome'] === 'Allow' | 'Deny'
 *   // $result['rule_id'] — which Cedar rule matched
 *   // $result['reason']  — human-readable explanation
 *
 *   // Audit
 *   Agentum::ingestAuditEvent($agentId, $sessionId, 'tool.call');
 *
 *   // Credential vault
 *   $lease = Agentum::issueCredential($agentId, 'openai');
 *
 * All methods mirror the {@see \Agentum\AgentumClient} public API exactly.
 *
 * @method static array                               health()
 * @method static array                               registerAgent(string $name, string $ownerEmail, string $purpose, string $framework = 'agentum-php-sdk', array $declaredTools = [], array $dataClasses = [], ?string $ownerTeam = null, ?string $trustLevel = null)
 * @method static \Agentum\Models\Agent               getAgent(string $agentId)
 * @method static \Agentum\Models\Agent[]             listAgents(?string $status = null, ?string $team = null, ?string $search = null, ?int $limit = null, ?int $offset = null)
 * @method static \Agentum\Models\Agent               updateAgent(string $agentId, array $fields)
 * @method static \Agentum\Models\Agent               killAgent(string $agentId)
 * @method static \Agentum\Models\Session             startSession(string $agentId)
 * @method static void                                endSession(string $sessionId)
 * @method static \Agentum\Models\Session             getSession(string $sessionId)
 * @method static array{outcome:string,rule_id:string|null,reason:string|null} simulatePolicy(string $agentId, string $action, string $resource)
 * @method static bool                                isAllowed(string $agentId, string $action, string $resource)
 * @method static \Agentum\Models\AuditEvent[]        listAudit(int $limit = 100, ?int $offset = null, ?string $agentId = null)
 * @method static void                                ingestAuditEvent(string $agentId, string $sessionId, string $eventType, string $outcome = 'ok')
 * @method static \Agentum\Models\Alert[]             listAlerts(?string $severity = null, ?string $agentId = null, ?int $limit = null)
 * @method static \Agentum\Models\Alert               ackAlert(string $alertId, ?string $ackedBy = null)
 * @method static \Agentum\Models\CredentialLease     issueCredential(string $agentId, string $serviceName)
 * @method static void                                revokeCredential(string $leaseId)
 * @method static \Agentum\Models\ShadowAgent[]       listShadowAgents()
 * @method static array                               promoteShadowAgent(string $shadowId)
 * @method static \Agentum\Models\McpServer[]         listMcpServers()
 * @method static \Agentum\Models\McpServer           getMcpServer(string $serverId)
 * @method static \Agentum\Models\Session[]           listSessions()
 * @method static array                               listHitlRequests()
 * @method static array                               getHitlRequest(string $requestId)
 * @method static array                               decideHitlRequest(string $requestId, string $decision, ?string $reason = null)
 * @method static array{delegation_token:string,expires_at:string} issueDelegation(string $agentId, string $delegateId, string $scope)
 * @method static array                               verifyDelegation(string $agentId, string $token)
 * @method static \Agentum\AgentumClient              setToken(string $token)
 * @method static \Agentum\AgentumClient              clearToken()
 * @method static string|null                         getToken()
 *
 * @see \Agentum\AgentumClient
 */
if (class_exists(\Illuminate\Support\Facades\Facade::class)) {
    class AgentumFacade extends \Illuminate\Support\Facades\Facade
    {
        /**
         * Get the registered name of the component in the IoC container.
         *
         * This matches the alias registered in {@see AgentumServiceProvider::register()}.
         */
        protected static function getFacadeAccessor(): string
        {
            return 'agentum';
        }
    }
} // end class_exists guard
