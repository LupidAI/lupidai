<?php

declare(strict_types=1);

/**
 * Agentum SDK — Laravel configuration file.
 *
 * Publish this file with:
 *   php artisan vendor:publish --tag=agentum
 *
 * Every value can be overridden via the corresponding environment variable.
 */
return [
    /*
    |--------------------------------------------------------------------------
    | Agentum API base URL
    |--------------------------------------------------------------------------
    |
    | The root URL of your Agentum deployment.  No trailing slash needed.
    |
    */
    'base_url' => env('AGENTUM_URL', 'http://localhost:7071'),

    /*
    |--------------------------------------------------------------------------
    | API bearer token
    |--------------------------------------------------------------------------
    |
    | A long-lived JWT (or service token) used to authenticate every SDK call.
    | Leave null to initialise the client without a token; you can call
    | AgentumClient::setToken() at runtime after a session is started.
    |
    */
    'token' => env('AGENTUM_TOKEN'),

    /*
    |--------------------------------------------------------------------------
    | Enforcement mode
    |--------------------------------------------------------------------------
    |
    | When true the AgentumPolicyMiddleware will return HTTP 403 for requests
    | that are denied by Cedar policies.  When false the middleware operates in
    | observe/shadow mode: denied requests still pass through but are recorded
    | in the audit log.
    |
    */
    'enforce' => env('AGENTUM_ENFORCE', false),

    /*
    |--------------------------------------------------------------------------
    | Default agent ID
    |--------------------------------------------------------------------------
    |
    | The agent ID that the AgentumPolicyMiddleware will use when no explicit
    | agent ID is provided via the middleware parameter.
    |
    */
    'agent_id' => env('AGENTUM_AGENT_ID'),
];
