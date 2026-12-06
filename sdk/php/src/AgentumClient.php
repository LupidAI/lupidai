<?php

declare(strict_types=1);

namespace Agentum;

use Agentum\Exceptions\AgentumAuthException;
use Agentum\Exceptions\AgentumConflictException;
use Agentum\Exceptions\AgentumException;
use Agentum\Exceptions\AgentumNotFoundException;
use Agentum\Exceptions\AgentumPermissionException;
use Agentum\Models\Agent;
use Agentum\Models\Alert;
use Agentum\Models\AuditEvent;
use Agentum\Models\CredentialLease;
use Agentum\Models\McpServer;
use Agentum\Models\Session;
use Agentum\Models\ShadowAgent;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Agentum API client for PHP.
 *
 * Depends only on PSR-18 (HTTP client) and PSR-17 (HTTP factory) interfaces.
 * Bring any compatible implementation, e.g. Guzzle 7:
 *
 *   $client = new AgentumClient(
 *       baseUrl:        'http://localhost:8080',
 *       httpClient:     new \GuzzleHttp\Client(),
 *       requestFactory: new \GuzzleHttp\Psr7\HttpFactory(),
 *       streamFactory:  new \GuzzleHttp\Psr7\HttpFactory(),
 *   );
 */
class AgentumClient
{
    private const SDK_VERSION = '0.1.0';

    private ?string $token = null;

    public function __construct(
        private readonly string                  $baseUrl,
        private readonly ClientInterface         $httpClient,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface  $streamFactory,
        private readonly ?string                 $apiKey = null,
    ) {}

    // ── Auth ──────────────────────────────────────────────────────────────────

    /** Set the Bearer JWT for authenticated requests. Returns $this for chaining. */
    public function setToken(string $token): static
    {
        $this->token = $token;
        return $this;
    }

    /** Remove the Bearer JWT. Returns $this for chaining. */
    public function clearToken(): static
    {
        $this->token = null;
        return $this;
    }

    public function getToken(): ?string
    {
        return $this->token;
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    private function url(string $path): string
    {
        return rtrim($this->baseUrl, '/') . '/api/v1/' . ltrim($path, '/');
    }

    /** @param array<string,mixed>|null $body */
    private function request(string $method, string $url, ?array $body = null): array
    {
        $request = $this->requestFactory
            ->createRequest($method, $url)
            ->withHeader('Accept', 'application/json')
            ->withHeader('User-Agent', 'agentum-php-sdk/' . self::SDK_VERSION);

        if ($this->token !== null) {
            $request = $request->withHeader('Authorization', 'Bearer ' . $this->token);
        }

        if ($this->apiKey !== null) {
            $request = $request->withHeader('X-API-Key', $this->apiKey);
        }

        if ($body !== null) {
            $json    = json_encode($body, JSON_THROW_ON_ERROR);
            $stream  = $this->streamFactory->createStream($json);
            $request = $request
                ->withHeader('Content-Type', 'application/json')
                ->withBody($stream);
        }

        $response   = $this->httpClient->sendRequest($request);
        $statusCode = $response->getStatusCode();
        $raw        = (string) $response->getBody();

        $decoded = [];
        if ($raw !== '') {
            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $decoded = [];
            }
        }

        if ($statusCode >= 200 && $statusCode < 300) {
            return is_array($decoded) ? $decoded : [];
        }

        $msg = (is_array($decoded) && isset($decoded['error']))
            ? (string) $decoded['error']
            : "HTTP {$statusCode}";

        throw match ($statusCode) {
            401 => new AgentumAuthException($msg, $decoded),
            403 => new AgentumPermissionException($msg, $decoded),
            404 => new AgentumNotFoundException($msg, $decoded),
            409 => new AgentumConflictException($msg, $decoded),
            default => new AgentumException($msg, $statusCode, $decoded),
        };
    }

    /** @param array<string,mixed> $query */
    private function get(string $path, array $query = []): array
    {
        $url = $this->url($path);
        if ($query !== []) {
            $url .= '?' . http_build_query(array_filter(
                $query,
                static fn ($v) => $v !== null,
            ));
        }
        return $this->request('GET', $url);
    }

    /** @param array<string,mixed>|null $body */
    private function post(string $path, ?array $body = null): array
    {
        return $this->request('POST', $this->url($path), $body);
    }

    /** @param array<string,mixed> $body */
    private function put(string $path, array $body): array
    {
        return $this->request('PUT', $this->url($path), $body);
    }

    private function delete(string $path): array
    {
        return $this->request('DELETE', $this->url($path));
    }

    // ── Health ────────────────────────────────────────────────────────────────

    /** Check that the Agentum API is reachable and healthy. */
    public function health(): array
    {
        $url = rtrim($this->baseUrl, '/') . '/health';
        return $this->request('GET', $url);
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    /**
     * Register a new agent. Returns agent details + an initial session JWT.
     *
     * @return array{agent_id:string,name:string,status:string,session_jwt:string,public_key_pem:string}
     */
    public function registerAgent(
        string  $name,
        string  $ownerEmail,
        string  $purpose,
        string  $framework = 'agentum-php-sdk',
        array   $declaredTools = [],
        array   $dataClasses   = [],
        ?string $ownerTeam     = null,
        ?string $trustLevel    = null,
    ): array {
        $body = array_filter([
            'name'          => $name,
            'owner_email'   => $ownerEmail,
            'purpose'       => $purpose,
            'framework'     => $framework,
            'declared_tools'=> $declaredTools,
            'data_classes'  => $dataClasses,
            'owner_team'    => $ownerTeam,
            'trust_level'   => $trustLevel,
        ], static fn ($v) => $v !== null);

        // Ensure array fields are present even if empty
        $body['declared_tools'] ??= [];
        $body['data_classes']   ??= [];

        return $this->post('agents', $body);
    }

    /** Fetch a single agent by ID. */
    public function getAgent(string $agentId): Agent
    {
        return Agent::fromArray($this->get("agents/{$agentId}"));
    }

    /**
     * List agents, optionally filtered.
     *
     * @return Agent[]
     */
    public function listAgents(
        ?string $status = null,
        ?string $team   = null,
        ?string $search = null,
        ?int    $limit  = null,
        ?int    $offset = null,
    ): array {
        $result = $this->get('agents', array_filter(compact('status', 'team', 'search', 'limit', 'offset')));

        // Handle both [] and {"agents":[]} shapes
        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['agents'] ?? []);

        return array_map(Agent::fromArray(...), $items);
    }

    /** Update mutable fields of an agent. */
    public function updateAgent(string $agentId, array $fields): Agent
    {
        return Agent::fromArray($this->put("agents/{$agentId}", $fields));
    }

    /** Trigger the kill-switch: revoke all credentials and quarantine the agent. */
    public function killAgent(string $agentId): Agent
    {
        return Agent::fromArray($this->post("agents/{$agentId}/kill"));
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    /** Start a new session. Returns Session with a JWT to pass to setToken(). */
    public function startSession(string $agentId): Session
    {
        return Session::fromArray($this->post('sessions', ['agent_id' => $agentId]));
    }

    /** End an active session. */
    public function endSession(string $sessionId): void
    {
        $this->post("sessions/{$sessionId}/end");
    }

    /** Fetch session details. */
    public function getSession(string $sessionId): Session
    {
        return Session::fromArray($this->get("sessions/{$sessionId}"));
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    /**
     * Simulate a Cedar policy decision.
     *
     * @return array{outcome:string,rule_id:string|null,reason:string|null}
     */
    public function simulatePolicy(string $agentId, string $action, string $resource): array
    {
        return $this->post('policies/simulate', [
            'agent_id' => $agentId,
            'action'   => $action,
            'resource' => $resource,
        ]);
    }

    /** Return true if Cedar policy allows the action on the resource. */
    public function isAllowed(string $agentId, string $action, string $resource): bool
    {
        $result = $this->simulatePolicy($agentId, $action, $resource);
        return ($result['outcome'] ?? '') === 'Allow';
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    /**
     * Fetch recent audit events.
     *
     * @return AuditEvent[]
     */
    public function listAudit(int $limit = 100, ?int $offset = null, ?string $agentId = null): array
    {
        $query = array_filter([
            'limit' => $limit,
            'offset' => $offset,
            'agent_id' => $agentId,
        ]);
        $result = $this->get('audit', $query);

        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['events'] ?? []);

        return array_map(AuditEvent::fromArray(...), $items);
    }

    /**
     * Ingest a custom audit event.
     * Best-effort — never throws to avoid blocking agent operations.
     */
    public function ingestAuditEvent(
        string $agentId,
        string $sessionId,
        string $eventType,
        string $outcome = 'ok',
    ): void {
        try {
            $this->post('audit/ingest', [
                'agent_id'   => $agentId,
                'session_id' => $sessionId,
                'event_type' => $eventType,
                'outcome'    => $outcome,
            ]);
        } catch (\Throwable) {
            // Audit must never block the agent
        }
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    /**
     * List security alerts.
     *
     * @return Alert[]
     */
    public function listAlerts(?string $severity = null, ?string $agentId = null, ?int $limit = null): array
    {
        $result = $this->get('alerts', array_filter([
            'severity' => $severity,
            'agent_id' => $agentId,
            'limit'    => $limit,
        ]));

        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['alerts'] ?? []);

        return array_map(Alert::fromArray(...), $items);
    }

    /** Acknowledge an alert. */
    public function ackAlert(string $alertId, ?string $ackedBy = null): Alert
    {
        $body = $ackedBy !== null ? ['acked_by' => $ackedBy] : [];
        return Alert::fromArray($this->post("alerts/{$alertId}/ack", $body));
    }

    // ── Vault / Credentials ───────────────────────────────────────────────────

    /** Issue a short-lived vault credential for an agent / service. */
    public function issueCredential(string $agentId, string $serviceName): CredentialLease
    {
        return CredentialLease::fromArray($this->post('vault/issue', [
            'agent_id'     => $agentId,
            'service_name' => $serviceName,
        ]));
    }

    /** Revoke a vault credential lease before its TTL expires. */
    public function revokeCredential(string $leaseId): void
    {
        $this->delete("vault/leases/{$leaseId}");
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    /**
     * List shadow (unregistered) agents detected by the gateway.
     *
     * @return ShadowAgent[]
     */
    public function listShadowAgents(): array
    {
        $result = $this->get('shadow');

        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['shadow_agents'] ?? []);

        return array_map(ShadowAgent::fromArray(...), $items);
    }

    /** Promote a shadow agent to a registered agent. */
    public function promoteShadowAgent(string $shadowId, array $registration = []): array
    {
        return $this->post("shadow/{$shadowId}/promote", $registration);
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    /**
     * List registered MCP servers.
     *
     * @return McpServer[]
     */
    public function listMcpServers(): array
    {
        $result = $this->get('mcp/servers');

        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['servers'] ?? []);

        return array_map(McpServer::fromArray(...), $items);
    }

    /** Get a single MCP server by ID. */
    public function getMcpServer(string $serverId): McpServer
    {
        return McpServer::fromArray($this->get("mcp/servers/{$serverId}"));
    }

    // ── Sessions (list) ───────────────────────────────────────────────────────

    /**
     * List all sessions.
     *
     * @return Session[]
     */
    public function listSessions(): array
    {
        $result = $this->get('sessions');

        $items = is_array($result) && array_is_list($result)
            ? $result
            : ($result['sessions'] ?? []);

        return array_map(Session::fromArray(...), $items);
    }

    // ── HITL (Human-in-the-Loop) ──────────────────────────────────────────────

    /**
     * List pending HITL requests.
     *
     * @return array<int,array<string,mixed>>
     */
    public function listHitlRequests(): array
    {
        $result = $this->get('hitl/requests');

        return is_array($result) && array_is_list($result)
            ? $result
            : ($result['requests'] ?? []);
    }

    /**
     * Get a single HITL request by ID.
     *
     * @return array<string,mixed>
     */
    public function getHitlRequest(string $requestId): array
    {
        return $this->get("hitl/requests/{$requestId}");
    }

    /**
     * Decide (approve or deny) a HITL request.
     *
     * @return array<string,mixed>
     */
    public function decideHitlRequest(string $requestId, string $decision, ?string $reason = null): array
    {
        $body = ['decision' => $decision];
        if ($reason !== null) {
            $body['reason'] = $reason;
        }
        return $this->post("hitl/requests/{$requestId}/decide", $body);
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    /**
     * Issue a delegation token allowing one agent to act on behalf of another.
     *
     * @return array{delegation_token:string,expires_at:string}
     */
    public function issueDelegation(
        string $agentId,
        string $delegateId,
        string $scope,
    ): array {
        return $this->post("agents/{$agentId}/delegate", [
            'delegate_id' => $delegateId,
            'scope'       => $scope,
        ]);
    }

    /**
     * Verify a delegation token for an agent.
     *
     * @return array<string,mixed>
     */
    public function verifyDelegation(string $agentId, string $token): array
    {
        return $this->get("agents/{$agentId}/delegate/verify", ['token' => $token]);
    }
}
