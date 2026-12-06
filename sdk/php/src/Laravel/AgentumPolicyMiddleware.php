<?php

declare(strict_types=1);

namespace Agentum\Sdk\Laravel;

use Agentum\AgentumClient;
use Closure;

/**
 * Laravel HTTP middleware that enforces (or observes) Agentum Cedar policies.
 *
 * Usage — apply globally or per-route:
 *
 *   // Route-level with defaults from config/agentum.php
 *   Route::get('/resource', Handler::class)->middleware('agentum.policy');
 *
 *   // Explicit action + resource override
 *   Route::post('/resource', Handler::class)
 *        ->middleware('agentum.policy:resource.write,https://api.example.com/resource');
 *
 * Middleware parameters (both optional):
 *   $action   — Cedar action string, e.g. "resource.write".
 *               Defaults to "http.<METHOD>" (http.get, http.post, …).
 *   $resource — Cedar resource string, e.g. "https://api.example.com/resource".
 *               Defaults to the full request URL.
 *
 * Modes controlled by config('agentum.enforce'):
 *   true  — Denied requests receive HTTP 403.
 *   false — Denied requests are logged to the audit trail but pass through
 *            (shadow / observe mode).
 */
if (class_exists(\Illuminate\Http\Request::class)) {
    class AgentumPolicyMiddleware
    {
        public function __construct(
            private readonly AgentumClient $client
        ) {}

        /**
         * Handle an incoming HTTP request.
         *
         * @param  \Illuminate\Http\Request  $request
         * @param  Closure(\Illuminate\Http\Request): \Symfony\Component\HttpFoundation\Response  $next
         * @param  string|null  $action    Cedar action override
         * @param  string|null  $resource  Cedar resource override
         * @return \Symfony\Component\HttpFoundation\Response
         */
        public function handle($request, Closure $next, ?string $action = null, ?string $resource = null)
        {
            $agentId = config('agentum.agent_id');
            $enforce = (bool) config('agentum.enforce', false);

            // ── Resolve effective action and resource ─────────────────────────
            $effectiveAction   = $action   ?? ('http.' . strtolower($request->method()));
            $effectiveResource = $resource ?? $request->url();

            // ── Extract JWT from the Authorization header ─────────────────────
            // The client's token is set at construction time (from config), but
            // if the incoming request carries its own bearer token we honour it.
            $authHeader = $request->header('Authorization', '');
            if (str_starts_with((string) $authHeader, 'Bearer ')) {
                $jwt = substr((string) $authHeader, 7);
                // Update the request-scoped token.
                $this->client->setToken($jwt);
            }

            // ── Policy simulation ─────────────────────────────────────────────
            $outcome      = 'Allow';
            $sessionId    = (string) ($request->header('X-Session-Id') ?? 'middleware');
            $eventType    = 'policy.check';
            $auditOutcome = 'ok';

            try {
                $result  = $this->client->simulatePolicy(
                    $agentId,
                    $effectiveAction,
                    $effectiveResource
                );
                $outcome = $result['outcome'] ?? 'Allow';
            } catch (\Throwable $e) {
                // Policy evaluation failure: fail-open in observe mode,
                // fail-closed (403) in enforce mode.
                $outcome      = 'Deny';
                $eventType    = 'policy.error';
                $auditOutcome = 'error';
            }

            // ── Audit ingestion (best-effort, never blocks) ───────────────────
            $this->client->ingestAuditEvent(
                $agentId,
                $sessionId,
                $eventType,
                $outcome === 'Allow' ? $auditOutcome : 'denied',
            );

            // ── Enforcement decision ──────────────────────────────────────────
            if ($outcome === 'Deny' && $enforce) {
                return response()->json(
                    ['error' => 'Policy denied'],
                    403
                );
            }

            // Observe mode: pass through regardless of policy outcome.
            return $next($request);
        }
    }
} // end class_exists guard
