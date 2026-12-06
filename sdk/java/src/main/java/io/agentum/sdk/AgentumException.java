package io.agentum.sdk;

/**
 * Exception thrown by the Agentum SDK on API or network errors.
 */
public class AgentumException extends RuntimeException {

    private final int statusCode;
    private final String responseBody;

    public AgentumException(String message) {
        super(message);
        this.statusCode = 0;
        this.responseBody = null;
    }

    public AgentumException(String message, int statusCode, String responseBody) {
        super(message);
        this.statusCode = statusCode;
        this.responseBody = responseBody;
    }

    public AgentumException(String message, Throwable cause) {
        super(message, cause);
        this.statusCode = 0;
        this.responseBody = null;
    }

    /** HTTP status code, or 0 for network-level errors. */
    public int getStatusCode() { return statusCode; }

    /** Raw response body, or null for network-level errors. */
    public String getResponseBody() { return responseBody; }

    public boolean isNotFound()     { return statusCode == 404; }
    public boolean isUnauthorized() { return statusCode == 401; }
    public boolean isForbidden()    { return statusCode == 403; }
    public boolean isConflict()     { return statusCode == 409; }

    @Override
    public String toString() {
        return String.format("AgentumException[status=%d]: %s", statusCode, getMessage());
    }
}
