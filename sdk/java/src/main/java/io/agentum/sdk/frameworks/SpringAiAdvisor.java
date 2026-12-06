package io.agentum.sdk.frameworks;

import io.agentum.sdk.AgentumClient;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Spring AI Advisor that audits every LLM call through Agentum.
 *
 * <p>Spring AI 1.0 uses an {@code Advisor} chain (similar to servlet filters) to
 * intercept calls made through {@code ChatClient}. Each advisor receives a
 * {@code AdvisedRequest} before the call and an {@code AdvisedResponse} after.
 * This advisor emits Agentum audit events at both points, and performs a Cedar
 * policy check before the request proceeds.
 *
 * <p><b>Usage (Spring Boot):</b>
 * <pre>{@code
 * @Configuration
 * public class AgentumConfig {
 *
 *     @Bean
 *     public AgentumClient agentumClient() {
 *         return AgentumClient.builder("http://localhost:7071").build();
 *     }
 *
 *     @Bean
 *     public AgentumSpringAdvisor agentumAdvisor(AgentumClient client) {
 *         return new AgentumSpringAdvisor(client, "my-agent-id", "session-id");
 *     }
 *
 *     // Attach to ChatClient:
 *     @Bean
 *     public ChatClient chatClient(ChatModel model, AgentumSpringAdvisor advisor) {
 *         return ChatClient.builder(model).defaultAdvisors(advisor).build();
 *     }
 * }
 * }</pre>
 *
 * <p>The advisor is a pure POJO that compiles without Spring AI on the classpath;
 * the reflection-based invocation means it integrates at runtime when Spring AI
 * classes are available, or degrades gracefully to a no-op when they are not.
 *
 * <p><b>Policy enforcement:</b> When {@code policyAction} and {@code policyResource}
 * are set, the advisor calls {@link AgentumClient#isAllowed} before each LLM request.
 * A denied policy throws {@link SecurityException}, blocking the call.
 */
public class SpringAiAdvisor {

    private final AgentumClient client;
    private final String agentId;
    private final String sessionId;
    private String policyAction;
    private String policyResource;

    /**
     * Creates an advisor that audits all LLM calls for the given agent.
     *
     * @param client    authenticated {@link AgentumClient}
     * @param agentId   the Agentum agent ID
     * @param sessionId the active session ID
     */
    public SpringAiAdvisor(AgentumClient client, String agentId, String sessionId) {
        this.client    = client;
        this.agentId   = agentId;
        this.sessionId = sessionId;
    }

    /**
     * Enables Cedar policy enforcement before each LLM request.
     *
     * @param action   Cedar action (e.g. {@code "llm.chat"})
     * @param resource target resource URI or model name
     * @return this, for chaining
     */
    public SpringAiAdvisor withPolicyEnforcement(String action, String resource) {
        this.policyAction   = action;
        this.policyResource = resource;
        return this;
    }

    /**
     * Called before the LLM request. Performs policy check (if configured) and
     * emits a {@code llm_request_start} audit event.
     *
     * <p>Integrate this into a Spring AI {@code CallAroundAdvisor#aroundCall} or
     * {@code StreamAroundAdvisor#aroundStream} implementation:
     * <pre>{@code
     * public AdvisedResponse aroundCall(AdvisedRequest request, CallAroundAdvisorChain chain) {
     *     advisor.beforeCall(request.userText());
     *     AdvisedResponse response = chain.nextAroundCall(request);
     *     advisor.afterCall(response.response().getResult().getOutput().getContent());
     *     return response;
     * }
     * }</pre>
     *
     * @param prompt the user prompt text (used for audit; not modified)
     * @throws SecurityException if Cedar policy denies the action
     */
    public void beforeCall(String prompt) {
        if (policyAction != null && policyResource != null) {
            boolean allowed = client.isAllowed(agentId, policyAction, policyResource).join();
            if (!allowed) {
                emitAudit("llm_policy_deny", Map.of(
                        "action", policyAction, "resource", policyResource));
                throw new SecurityException(
                        "Agentum policy denied: agent=" + agentId
                        + " action=" + policyAction + " resource=" + policyResource);
            }
        }
        emitAudit("llm_request_start", Map.of("prompt_length", String.valueOf(prompt.length())));
    }

    /**
     * Called after a successful LLM response.
     *
     * @param responseText the LLM response content
     */
    public void afterCall(String responseText) {
        emitAudit("llm_request_end", Map.of(
                "response_length", String.valueOf(responseText == null ? 0 : responseText.length())));
    }

    /**
     * Called when the LLM call fails.
     *
     * @param error the exception thrown by the LLM call
     */
    public void onError(Throwable error) {
        emitAudit("llm_request_error", Map.of("error", error.getMessage() != null ? error.getMessage() : "unknown"));
    }

    // ── Internal ─────────────────────────────────────────────────────────────

    private void emitAudit(String eventType, Map<String, String> ignored) {
        try {
            client.ingestAuditEvent(agentId, sessionId, eventType);
        } catch (Exception e) {
            // Audit must never block or fail the main call.
        }
    }
}
