# frozen_string_literal: true

require "json"
require "uri"

module Agentum
  module Frameworks
    # Rack middleware that enforces (or observes) Agentum Cedar policies on
    # every inbound HTTP request.
    #
    # Compatible with any Rack-based framework: Rails, Sinatra, Roda, etc.
    #
    # @example Sinatra / config.ru
    #   require "agentum"
    #   require "agentum/frameworks/rack_middleware"
    #
    #   client = Agentum::Client.new(ENV["AGENTUM_URL"], token: ENV["AGENTUM_TOKEN"])
    #
    #   use Agentum::Frameworks::RackMiddleware,
    #         client:     client,
    #         agent_id:   ENV["AGENTUM_AGENT_ID"],
    #         session_id: "rack-session",
    #         enforce:    ENV.fetch("AGENTUM_ENFORCE", "false") == "true"
    #
    # @example Rails (config/application.rb)
    #   config.middleware.use Agentum::Frameworks::RackMiddleware,
    #     client:   Rails.application.config.agentum_client,
    #     agent_id: ENV["AGENTUM_AGENT_ID"],
    #     enforce:  Rails.env.production?
    class RackMiddleware
      CONTENT_TYPE_JSON = { "Content-Type" => "application/json" }.freeze
      DENY_BODY        = ['{"error":"Policy denied"}'].freeze

      # @param app        [#call]          The next Rack application in the stack.
      # @param client     [Agentum::Client] A configured Agentum client instance.
      # @param agent_id   [String]          Agent ID used for policy simulation.
      # @param session_id [String, nil]     Session ID attached to audit events.
      #                                     Defaults to "rack-middleware".
      # @param enforce    [Boolean]         When +true+, denied requests receive
      #                                     HTTP 403.  When +false+ (default),
      #                                     requests pass through regardless of
      #                                     policy outcome (observe / shadow mode).
      def initialize(app, client:, agent_id:, session_id: nil, enforce: false)
        @app        = app
        @client     = client
        @agent_id   = agent_id
        @session_id = session_id || "rack-middleware"
        @enforce    = enforce
      end

      # Rack entry point.
      #
      # @param env [Hash] Rack environment.
      # @return [Array(Integer, Hash, #each)] Rack response triple.
      def call(env)
        # ── Derive action and resource from the Rack env ──────────────────────
        action   = "http.#{env.fetch('REQUEST_METHOD', 'get').downcase}"
        resource = build_url(env)

        # ── Extract JWT from Authorization header ─────────────────────────────
        auth_header = env["HTTP_AUTHORIZATION"].to_s
        if auth_header.start_with?("Bearer ")
          @client.token = auth_header[7..]
        end

        # ── Policy simulation ─────────────────────────────────────────────────
        outcome     = "Allow"
        event_type  = "policy.check"
        audit_outcome = "ok"

        begin
          result  = @client.simulate_policy(@agent_id, action, resource)
          # Client returns a symbolized hash; guard both key shapes.
          outcome = (result[:outcome] || result["outcome"] || "Allow").to_s
        rescue StandardError
          # Fail-open on network / API errors: log and observe, never crash.
          outcome       = "Deny"
          event_type    = "policy.error"
          audit_outcome = "error"
        end

        # ── Audit ingestion (best-effort, never raises) ───────────────────────
        ingest_audit(event_type, outcome, audit_outcome)

        # ── Enforcement decision ──────────────────────────────────────────────
        if outcome == "Deny" && @enforce
          return [403, CONTENT_TYPE_JSON, DENY_BODY]
        end

        # Observe mode — or allowed — pass through to the inner app.
        @app.call(env)
      end

      private

      # Reconstruct the full request URL from the Rack environment.
      #
      # @param env [Hash] Rack environment.
      # @return [String]
      def build_url(env)
        scheme = env["rack.url_scheme"] || "http"
        host   = env["HTTP_HOST"] || env["SERVER_NAME"] || "localhost"
        path   = env["PATH_INFO"] || "/"
        query  = env["QUERY_STRING"]

        url = "#{scheme}://#{host}#{path}"
        url += "?#{query}" if query && !query.empty?
        url
      end

      # Fire-and-forget audit event; swallows all errors.
      #
      # @param event_type   [String]
      # @param outcome      [String]
      # @param audit_result [String]
      # @return [void]
      def ingest_audit(event_type, outcome, audit_result)
        @client.ingest_audit_event(
          agent_id:   @agent_id,
          session_id: @session_id,
          event_type: event_type,
          outcome:    outcome == "Allow" ? audit_result : "denied"
        )
      rescue StandardError
        nil # audit must never block the request
      end
    end
  end
end
