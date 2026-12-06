# frozen_string_literal: true

module Agentum
  module Frameworks
    # Rails controller concern that adds a +before_action+ policy gate backed
    # by Agentum Cedar policies.
    #
    # @example Application-wide (app/controllers/application_controller.rb)
    #   class ApplicationController < ActionController::Base
    #     include Agentum::Frameworks::AgentumConcern
    #
    #     # Provide the configured client and agent ID.
    #     def agentum_client
    #       Rails.application.config.agentum_client
    #     end
    #
    #     def agentum_agent_id
    #       ENV["AGENTUM_AGENT_ID"]
    #     end
    #
    #     def agentum_enforce?
    #       Rails.env.production?
    #     end
    #   end
    #
    # @example Skip the check for public actions
    #   class PublicController < ApplicationController
    #     skip_before_action :agentum_policy_check
    #   end
    #
    # @example Override action / resource per controller
    #   class ReportsController < ApplicationController
    #     def agentum_action
    #       "report.#{action_name}"
    #     end
    #
    #     def agentum_resource
    #       "urn:reports:#{params[:id]}"
    #     end
    #   end
    if defined?(ActiveSupport::Concern)
      module AgentumConcern
        extend ActiveSupport::Concern

        included do
          # Run the policy gate before every action in the including controller.
          before_action :agentum_policy_check
        end

        # ── Hook methods — override in your controller ───────────────────────

        # @return [Agentum::Client] Configured Agentum client.  Must be
        #   overridden (or delegated) in the including controller.
        def agentum_client
          raise NotImplementedError,
                "#{self.class.name} must implement #agentum_client returning an Agentum::Client"
        end

        # @return [String] Agent ID for policy evaluation.
        #   Override in the controller to supply a dynamic value.
        def agentum_agent_id
          ENV["AGENTUM_AGENT_ID"] || raise(
            NotImplementedError,
            "#{self.class.name} must implement #agentum_agent_id or set AGENTUM_AGENT_ID"
          )
        end

        # @return [String] Cedar action string.
        #   Defaults to "http.<method>" (e.g. "http.get").
        #   Override to use a domain-specific action like "report.read".
        def agentum_action
          "http.#{request.method.downcase}"
        end

        # @return [String] Cedar resource string.
        #   Defaults to the full request URL.  Override for URN-style resources.
        def agentum_resource
          request.url
        end

        # @return [String, nil] Session ID attached to audit events.
        #   Override to return the current user/agent session identifier.
        def agentum_session_id
          "rails-concern"
        end

        # @return [Boolean] When +true+, denied requests are halted with HTTP 403.
        #   When +false+ (default), requests pass through in observe/shadow mode.
        def agentum_enforce?
          ENV.fetch("AGENTUM_ENFORCE", "false") == "true"
        end

        # ── Core policy check ────────────────────────────────────────────────

        # +before_action+ hook — evaluates policy and optionally halts.
        #
        # @return [void]
        def agentum_policy_check
          client    = agentum_client
          agent_id  = agentum_agent_id
          action    = agentum_action
          resource  = agentum_resource
          session   = agentum_session_id
          enforce   = agentum_enforce?

          # Propagate the request bearer token if present.
          auth_header = request.headers["Authorization"].to_s
          if auth_header.start_with?("Bearer ")
            client.token = auth_header[7..]
          end

          # ── Policy simulation ──────────────────────────────────────────────
          outcome    = "Allow"
          event_type = "policy.check"

          begin
            result  = client.allowed?(agent_id, action, resource)
            outcome = result ? "Allow" : "Deny"
          rescue StandardError
            outcome    = "Deny"
            event_type = "policy.error"
          end

          # ── Audit (best-effort) ────────────────────────────────────────────
          begin
            client.ingest_audit_event(
              agent_id:   agent_id,
              session_id: session,
              event_type: event_type,
              outcome:    outcome == "Allow" ? "ok" : "denied"
            )
          rescue StandardError
            nil # audit must never block the request
          end

          # ── Enforcement ────────────────────────────────────────────────────
          return unless outcome == "Deny" && enforce

          render json: { error: "Policy denied" }, status: :forbidden
        end
      end
    else
      # When ActiveSupport::Concern is not available (non-Rails context), define
      # the module as an empty namespace so requires still succeed.
      module AgentumConcern
        def self.included(base)
          raise LoadError,
                "Agentum::Frameworks::AgentumConcern requires ActiveSupport::Concern (Rails). " \
                "Use Agentum::Frameworks::RackMiddleware for non-Rails Rack apps."
        end
      end
    end
  end
end
