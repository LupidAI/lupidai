<?php

declare(strict_types=1);

namespace Agentum\Tests;

use Agentum\AgentumClient;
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
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/**
 * A minimal PSR-18 client that always returns one preset response,
 * and records the last request for assertion.
 */
final class FakePsr18Client implements ClientInterface
{
    public ?RequestInterface $lastRequest = null;
    private ResponseInterface $response;

    public function __construct(ResponseInterface $response)
    {
        $this->response = $response;
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->lastRequest = $request;
        return $this->response;
    }
}

/**
 * Build an AgentumClient backed by Guzzle's MockHandler —
 * allows asserting against real PSR-7 request objects.
 *
 * @param array<Response> $responses
 */
function makeClient(array $responses, string $token = 'test-token'): array
{
    $mock    = new MockHandler($responses);
    $stack   = HandlerStack::create($mock);
    $guzzle  = new GuzzleClient(['handler' => $stack]);
    $factory = new HttpFactory();
    $client  = new AgentumClient('http://localhost:8080', $guzzle, $factory, $factory);
    if ($token !== '') {
        $client->setToken($token);
    }
    return [$client, $mock];
}

/**
 * Build a client backed by a FakePsr18Client (simpler, for error tests).
 */
function makeSimpleClient(int $status, string $body, string $token = 'test-token'): array
{
    $factory  = new HttpFactory();
    $response = new Response($status, ['Content-Type' => 'application/json'], $body);
    $fake     = new FakePsr18Client($response);
    $client   = new AgentumClient('http://localhost:8080', $fake, $factory, $factory);
    if ($token !== '') {
        $client->setToken($token);
    }
    return [$client, $fake];
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

class AgentumClientTest extends TestCase
{
    // ── Health ────────────────────────────────────────────────────────────────

    public function testHealthReturnsStatus(): void
    {
        [$client] = makeClient([new Response(200, [], '{"status":"ok","version":"0.5.0"}')]);

        $result = $client->health();

        $this->assertSame('ok', $result['status']);
        $this->assertSame('0.5.0', $result['version']);
    }

    public function testHealthHitsHealthEndpoint(): void
    {
        [$client, $mock] = makeClient([new Response(200, [], '{"status":"ok"}')]);

        $client->health();

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('/health', $req->getUri()->getPath());
    }

    // ── Auth ──────────────────────────────────────────────────────────────────

    public function testSetTokenAttachesAuthorizationHeader(): void
    {
        [$client, $fake] = makeSimpleClient(200, '{"agent_id":"a1","name":"bot","status":"active"}', token: '');
        $client->setToken('my-jwt');

        $client->getAgent('a1');

        $this->assertSame('Bearer my-jwt', $fake->lastRequest?->getHeaderLine('Authorization'));
    }

    public function testClearTokenRemovesHeader(): void
    {
        [$client, $fake] = makeSimpleClient(200, '{"agent_id":"a1","name":"bot","status":"active"}', token: 'initial');
        $client->clearToken();

        $client->getAgent('a1');

        $this->assertSame('', $fake->lastRequest?->getHeaderLine('Authorization'));
    }

    public function testGetTokenReflectsSetValue(): void
    {
        [$client] = makeSimpleClient(200, '{}');
        $client->setToken('abc123');

        $this->assertSame('abc123', $client->getToken());
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    public function testRegisterAgentReturnsData(): void
    {
        $json = '{"agent_id":"ag1","name":"bot","status":"active","session_jwt":"jwt1","public_key_pem":"pem"}';
        [$client] = makeClient([new Response(201, [], $json)]);

        $result = $client->registerAgent('bot', 'owner@example.com', 'testing');

        $this->assertSame('ag1',  $result['agent_id']);
        $this->assertSame('jwt1', $result['session_jwt']);
    }

    public function testGetAgentReturnsAgentModel(): void
    {
        $json = '{"agent_id":"ag1","name":"test-bot","status":"active","owner_email":"e@e.com","purpose":"p","framework":"f","trust_level":"high","declared_tools":[],"data_classes":[],"created_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-01T00:00:00Z"}';
        [$client] = makeClient([new Response(200, [], $json)]);

        $agent = $client->getAgent('ag1');

        $this->assertInstanceOf(Agent::class, $agent);
        $this->assertSame('ag1',      $agent->agentId);
        $this->assertSame('test-bot', $agent->name);
        $this->assertSame('active',   $agent->status);
    }

    public function testListAgentsHandlesArrayShape(): void
    {
        $json = '[{"agent_id":"a1","name":"b1","status":"active","owner_email":"","purpose":"","framework":"","trust_level":"medium","declared_tools":[],"data_classes":[],"created_at":"","updated_at":""},{"agent_id":"a2","name":"b2","status":"active","owner_email":"","purpose":"","framework":"","trust_level":"medium","declared_tools":[],"data_classes":[],"created_at":"","updated_at":""}]';
        [$client] = makeClient([new Response(200, [], $json)]);

        $agents = $client->listAgents();

        $this->assertCount(2, $agents);
        $this->assertInstanceOf(Agent::class, $agents[0]);
        $this->assertSame('a1', $agents[0]->agentId);
    }

    public function testListAgentsHandlesObjectShape(): void
    {
        $json = '{"agents":[{"agent_id":"a1","name":"b1","status":"active","owner_email":"","purpose":"","framework":"","trust_level":"medium","declared_tools":[],"data_classes":[],"created_at":"","updated_at":""}]}';
        [$client] = makeClient([new Response(200, [], $json)]);

        $agents = $client->listAgents();

        $this->assertCount(1, $agents);
        $this->assertSame('a1', $agents[0]->agentId);
    }

    public function testKillAgentPostsToKillEndpoint(): void
    {
        $json = '{"agent_id":"ag1","name":"bot","status":"quarantined","owner_email":"","purpose":"","framework":"","trust_level":"medium","declared_tools":[],"data_classes":[],"created_at":"","updated_at":""}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $client->killAgent('ag1');

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('agents/ag1/kill', $req->getUri()->getPath());
        $this->assertSame('POST', $req->getMethod());
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    public function testStartSessionReturnsSession(): void
    {
        $json = '{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z","status":"active"}';
        [$client] = makeClient([new Response(201, [], $json)]);

        $session = $client->startSession('ag1');

        $this->assertInstanceOf(Session::class, $session);
        $this->assertSame('s1',  $session->sessionId);
        $this->assertSame('ag1', $session->agentId);
    }

    public function testEndSessionPostsToEndEndpoint(): void
    {
        [$client, $mock] = makeClient([new Response(204, [], '')]);

        $client->endSession('s1');

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('sessions/s1/end', $req->getUri()->getPath());
    }

    public function testGetSessionReturnsSession(): void
    {
        $json = '{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z","status":"active"}';
        [$client] = makeClient([new Response(200, [], $json)]);

        $session = $client->getSession('s1');

        $this->assertSame('s1', $session->sessionId);
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    public function testSimulatePolicyReturnsOutcome(): void
    {
        [$client] = makeClient([new Response(200, [], '{"outcome":"Allow","rule_id":"r1"}')]);

        $result = $client->simulatePolicy('ag1', 'http.get', 'https://example.com');

        $this->assertSame('Allow', $result['outcome']);
        $this->assertSame('r1',    $result['rule_id']);
    }

    public function testIsAllowedReturnsTrueOnAllow(): void
    {
        [$client] = makeClient([new Response(200, [], '{"outcome":"Allow"}')]);

        $this->assertTrue($client->isAllowed('ag1', 'http.get', 'https://example.com'));
    }

    public function testIsAllowedReturnsFalseOnDeny(): void
    {
        [$client] = makeClient([new Response(200, [], '{"outcome":"Deny"}')]);

        $this->assertFalse($client->isAllowed('ag1', 'http.delete', 'https://example.com'));
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    public function testListAuditReturnsEvents(): void
    {
        $json = '[{"event_id":"e1","event_type":"http.get","ts":"2024-01-01T00:00:00Z","agent_id":"ag1","outcome":"allow","risk_score":0.1}]';
        [$client] = makeClient([new Response(200, [], $json)]);

        $events = $client->listAudit();

        $this->assertCount(1, $events);
        $this->assertInstanceOf(AuditEvent::class, $events[0]);
        $this->assertSame('e1', $events[0]->eventId);
    }

    public function testListAuditUsesAgentIdQueryParam(): void
    {
        [$client, $mock] = makeClient([new Response(200, [], '[]')]);

        $client->listAudit(limit: 50, offset: 10, agentId: 'ag1');

        $req = $mock->getLastRequest();
        $this->assertSame('limit=50&offset=10&agent_id=ag1', $req->getUri()->getQuery());
    }

    public function testIngestAuditEventNeverThrows(): void
    {
        [$client] = makeSimpleClient(500, '{"error":"server error"}');

        // Must not throw even on server error
        $client->ingestAuditEvent('ag1', 's1', 'custom.event');
        $this->addToAssertionCount(1);
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    public function testListAlertsReturnsAlerts(): void
    {
        $json = '[{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":false,"ts":"2024-01-01T00:00:00Z"}]';
        [$client] = makeClient([new Response(200, [], $json)]);

        $alerts = $client->listAlerts();

        $this->assertCount(1, $alerts);
        $this->assertInstanceOf(Alert::class, $alerts[0]);
        $this->assertSame('al1',     $alerts[0]->alertId);
        $this->assertSame('Anomaly', $alerts[0]->title);
        $this->assertFalse($alerts[0]->acked);
    }

    public function testAckAlertPostsToAckEndpoint(): void
    {
        $json = '{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":true,"ts":"2024-01-01T00:00:00Z"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $alert = $client->ackAlert('al1', 'operator@example.com');

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('alerts/al1/ack', $req->getUri()->getPath());
        $this->assertTrue($alert->acked);
    }

    // ── Vault ─────────────────────────────────────────────────────────────────

    public function testIssueCredentialReturnsLease(): void
    {
        $json = '{"lease_id":"l1","agent_id":"ag1","service_name":"stripe","value":"sk_test_123","expires_at":"2024-01-01T01:00:00Z"}';
        [$client] = makeClient([new Response(201, [], $json)]);

        $lease = $client->issueCredential('ag1', 'stripe');

        $this->assertInstanceOf(CredentialLease::class, $lease);
        $this->assertSame('l1',          $lease->leaseId);
        $this->assertSame('sk_test_123', $lease->value);
    }

    public function testRevokeCredentialDeletesLeaseEndpoint(): void
    {
        [$client, $mock] = makeClient([new Response(204, [], '')]);

        $client->revokeCredential('l1');

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('vault/leases/l1', $req->getUri()->getPath());
        $this->assertSame('DELETE', $req->getMethod());
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    public function testListShadowAgentsReturnsList(): void
    {
        $json = '[{"shadow_id":"sh1","source_ip":"10.0.0.1","detected_framework":"langchain","first_seen":"2024-01-01T00:00:00Z","last_seen":"2024-01-01T00:00:00Z","request_count":5,"promoted":false}]';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $shadows = $client->listShadowAgents();

        $this->assertCount(1, $shadows);
        $this->assertInstanceOf(ShadowAgent::class, $shadows[0]);
        $this->assertSame('sh1',       $shadows[0]->shadowId);
        $this->assertSame('langchain', $shadows[0]->detectedFramework);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('/api/v1/shadow', $req->getUri()->getPath());
        $this->assertStringNotContainsString('agents/shadow', $req->getUri()->getPath());
    }

    public function testPromoteShadowAgentPostsToPromoteEndpoint(): void
    {
        $json = '{"agent_id":"ag1","status":"active"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $client->promoteShadowAgent('sh1');

        $req = $mock->getLastRequest();
        $this->assertStringContainsString('shadow/sh1/promote', $req->getUri()->getPath());
        $this->assertSame('POST', $req->getMethod());
    }

    public function testPromoteShadowAgentSendsRegistrationBody(): void
    {
        $json = '{"agent_id":"ag1","status":"active"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $client->promoteShadowAgent('sh1', ['name' => 'promoted-agent', 'purpose' => 'test']);

        $body = json_decode((string) $mock->getLastRequest()->getBody(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('promoted-agent', $body['name']);
        $this->assertSame('test', $body['purpose']);
    }

    // ── Sessions (list) ───────────────────────────────────────────────────────

    public function testListSessionsReturnsSessions(): void
    {
        $json = '[{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z","status":"active"}]';
        [$client] = makeClient([new Response(200, [], $json)]);

        $sessions = $client->listSessions();

        $this->assertCount(1, $sessions);
        $this->assertInstanceOf(Session::class, $sessions[0]);
        $this->assertSame('s1', $sessions[0]->sessionId);
    }

    // ── HITL ──────────────────────────────────────────────────────────────────

    public function testListHitlRequestsReturnsArray(): void
    {
        $json = '[{"request_id":"r1","status":"pending"}]';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $requests = $client->listHitlRequests();

        $this->assertCount(1, $requests);
        $this->assertSame('r1', $requests[0]['request_id']);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('hitl/requests', $req->getUri()->getPath());
        $this->assertSame('GET', $req->getMethod());
    }

    public function testGetHitlRequestReturnsRequest(): void
    {
        $json = '{"request_id":"r1","status":"pending"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $result = $client->getHitlRequest('r1');

        $this->assertSame('r1', $result['request_id']);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('hitl/requests/r1', $req->getUri()->getPath());
    }

    public function testDecideHitlRequestPostsDecision(): void
    {
        $json = '{"request_id":"r1","status":"approved"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $result = $client->decideHitlRequest('r1', 'approve', 'looks good');

        $this->assertSame('approved', $result['status']);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('hitl/requests/r1/decide', $req->getUri()->getPath());
        $this->assertSame('POST', $req->getMethod());
        $body = json_decode((string) $req->getBody(), true);
        $this->assertSame('approve', $body['decision']);
        $this->assertSame('looks good', $body['reason']);
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    public function testIssueDelegationPostsToAgentDelegate(): void
    {
        $json = '{"delegation_token":"tok","expires_at":"2099-01-01T00:00:00Z"}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $result = $client->issueDelegation('a1', 'a2', 'read');

        $this->assertSame('tok', $result['delegation_token']);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('agents/a1/delegate', $req->getUri()->getPath());
        $this->assertSame('POST', $req->getMethod());
        $body = json_decode((string) $req->getBody(), true);
        $this->assertSame('a2', $body['delegate_id']);
        $this->assertSame('read', $body['scope']);
    }

    public function testVerifyDelegationGetsVerifyEndpoint(): void
    {
        $json = '{"valid":true}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $result = $client->verifyDelegation('a1', 'jwt123');

        $this->assertTrue($result['valid']);
        $req = $mock->getLastRequest();
        $this->assertStringContainsString('agents/a1/delegate/verify', $req->getUri()->getPath());
        $this->assertStringContainsString('token=jwt123', $req->getUri()->getQuery());
    }

    // ── Update Agent (PUT) ────────────────────────────────────────────────────

    public function testUpdateAgentUsesPutMethod(): void
    {
        $json = '{"agent_id":"ag1","name":"new-name","status":"active","owner_email":"","purpose":"","framework":"","trust_level":"medium","declared_tools":[],"data_classes":[],"created_at":"","updated_at":""}';
        [$client, $mock] = makeClient([new Response(200, [], $json)]);

        $agent = $client->updateAgent('ag1', ['name' => 'new-name']);

        $req = $mock->getLastRequest();
        $this->assertSame('PUT', $req->getMethod());
        $this->assertStringContainsString('agents/ag1', $req->getUri()->getPath());
        $this->assertInstanceOf(Agent::class, $agent);
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    public function testListMcpServersReturnsList(): void
    {
        $json = '[{"server_id":"sv1","name":"filesystem","url":"stdio://fs","status":"active"}]';
        [$client] = makeClient([new Response(200, [], $json)]);

        $servers = $client->listMcpServers();

        $this->assertCount(1, $servers);
        $this->assertInstanceOf(McpServer::class, $servers[0]);
        $this->assertSame('sv1',        $servers[0]->serverId);
        $this->assertSame('filesystem', $servers[0]->name);
    }

    // ── Error Handling ────────────────────────────────────────────────────────

    public function testThrowsAgentumNotFoundExceptionOn404(): void
    {
        $this->expectException(AgentumNotFoundException::class);
        [$client] = makeSimpleClient(404, '{"error":"not found"}');
        $client->getAgent('missing');
    }

    public function testThrowsAgentumAuthExceptionOn401(): void
    {
        $this->expectException(AgentumAuthException::class);
        [$client] = makeSimpleClient(401, '{"error":"unauthorized"}');
        $client->getAgent('ag1');
    }

    public function testThrowsAgentumPermissionExceptionOn403(): void
    {
        $this->expectException(AgentumPermissionException::class);
        [$client] = makeSimpleClient(403, '{"error":"forbidden"}');
        $client->getAgent('ag1');
    }

    public function testThrowsAgentumConflictExceptionOn409(): void
    {
        $this->expectException(AgentumConflictException::class);
        [$client] = makeSimpleClient(409, '{"error":"conflict"}');
        $client->registerAgent('dup', 'e@e.com', 'p');
    }

    public function testThrowsAgentumExceptionOn500(): void
    {
        $this->expectException(AgentumException::class);
        [$client] = makeSimpleClient(500, '{"error":"server error"}');
        $client->getAgent('ag1');
    }

    public function testExceptionMessageExtractsErrorField(): void
    {
        [$client] = makeSimpleClient(404, '{"error":"specific message"}');
        try {
            $client->getAgent('ag1');
            $this->fail('Expected AgentumNotFoundException');
        } catch (AgentumNotFoundException $e) {
            $this->assertStringContainsString('specific message', $e->getMessage());
        }
    }

    // ── X-API-Key header ──────────────────────────────────────────────────────

    public function testApiKeyHeaderIsSentWhenConfigured(): void
    {
        $factory  = new HttpFactory();
        $fake     = new FakePsr18Client(new Response(200, ['Content-Type' => 'application/json'], '[]'));
        $client   = new AgentumClient('http://localhost:8080', $fake, $factory, $factory, 'sk-test-key');
        $client->listAgents();
        $this->assertSame('sk-test-key', $fake->lastRequest?->getHeaderLine('X-API-Key'));
    }

    public function testApiKeyAndTokenBothSentWhenConfigured(): void
    {
        $factory  = new HttpFactory();
        $fake     = new FakePsr18Client(new Response(200, ['Content-Type' => 'application/json'], '[]'));
        $client   = new AgentumClient('http://localhost:8080', $fake, $factory, $factory, 'sk-mgmt');
        $client->setToken('bearer-jwt');
        $client->listAgents();
        $this->assertSame('sk-mgmt',          $fake->lastRequest?->getHeaderLine('X-API-Key'));
        $this->assertSame('Bearer bearer-jwt', $fake->lastRequest?->getHeaderLine('Authorization'));
    }
}
