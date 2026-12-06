<?php

declare(strict_types=1);

namespace Agentum\Sdk\Laravel;

use Agentum\AgentumClient;

/**
 * Laravel service provider for the Agentum PHP SDK.
 *
 * Registration (config/app.php or auto-discovery via composer.json):
 *
 *   'providers' => [
 *       \Agentum\Sdk\Laravel\AgentumServiceProvider::class,
 *   ],
 *
 * Publish the config file:
 *
 *   php artisan vendor:publish --tag=agentum
 *
 * Required environment variables (or values in config/agentum.php):
 *   AGENTUM_URL      — base URL of the Agentum API
 *   AGENTUM_TOKEN    — bearer JWT for authenticated requests
 *   AGENTUM_ENFORCE  — true to block denied requests, false for observe mode
 *   AGENTUM_AGENT_ID — default agent ID used by the policy middleware
 */
if (class_exists(\Illuminate\Support\ServiceProvider::class)) {
    class AgentumServiceProvider extends \Illuminate\Support\ServiceProvider
    {
        /**
         * Register bindings in the service container.
         *
         * Binds {@see AgentumClient} as a singleton so every part of the
         * application shares one configured instance.
         */
        public function register(): void
        {
            $this->mergeConfigFrom(
                __DIR__ . '/config/agentum.php',
                'agentum'
            );

            $this->app->singleton(AgentumClient::class, function ($app) {
                $config = $app['config']['agentum'];

                // Resolve PSR-18 / PSR-17 implementations.  Guzzle 7 ships
                // both; fall back gracefully to any installed package.
                $httpClient     = $app->make(\Psr\Http\Client\ClientInterface::class);
                $requestFactory = $app->make(\Psr\Http\Message\RequestFactoryInterface::class);
                $streamFactory  = $app->make(\Psr\Http\Message\StreamFactoryInterface::class);

                $client = new AgentumClient(
                    baseUrl:        $config['base_url'] ?? 'http://localhost:7071',
                    httpClient:     $httpClient,
                    requestFactory: $requestFactory,
                    streamFactory:  $streamFactory,
                );

                $token = $config['token'] ?? null;
                if ($token !== null && $token !== '') {
                    $client->setToken((string) $token);
                }

                return $client;
            });

            // Provide a short alias so controllers can type-hint 'agentum'.
            $this->app->alias(AgentumClient::class, 'agentum');
        }

        /**
         * Bootstrap application services.
         *
         * Registers the middleware alias and publishes the config stub.
         */
        public function boot(): void
        {
            // Publish config file.
            if ($this->app->runningInConsole()) {
                $this->publishes([
                    __DIR__ . '/config/agentum.php' => config_path('agentum.php'),
                ], 'agentum');
            }

            // Register the middleware alias so routes can use:
            //   Route::get(...)->middleware('agentum.policy');
            $router = $this->app->make(\Illuminate\Routing\Router::class);
            $router->aliasMiddleware('agentum.policy', AgentumPolicyMiddleware::class);
        }
    }
} // end class_exists guard
