# frozen_string_literal: true

module Agentum
  # Base error for all Agentum SDK exceptions.
  class Error < StandardError; end

  # Raised on network-level failures (timeout, connection refused, etc.).
  class NetworkError < Error; end

  # Raised when the API returns a non-2xx HTTP status.
  class ApiError < Error
    attr_reader :status_code, :response_body

    def initialize(message, status_code: nil, response_body: nil)
      super(message)
      @status_code   = status_code
      @response_body = response_body
    end

    def not_found?     = @status_code == 404
    def unauthorized?  = @status_code == 401
    def forbidden?     = @status_code == 403
    def conflict?      = @status_code == 409

    def to_s
      "Agentum::ApiError[#{@status_code}]: #{message}"
    end
  end

  NotFoundError     = Class.new(ApiError)
  UnauthorizedError = Class.new(ApiError)
  ForbiddenError    = Class.new(ApiError)
  ConflictError     = Class.new(ApiError)
end
