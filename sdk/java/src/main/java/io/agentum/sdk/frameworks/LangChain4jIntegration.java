package io.agentum.sdk.frameworks;

import io.agentum.sdk.AgentumClient;

import java.util.concurrent.Callable;

/**
 * LangChain4j framework integration for the Agentum Java SDK.
 *
 * <p>This class is a pure POJO module — it compiles without any LangChain4j dependency
 * on the classpath and degrades gracefully to a no-op when LangChain4j is absent.
 * At runtime, each component slots into LangChain4j's extension points via the same
 * delegation pattern used by {@link SpringAiAdvisor}.
 *
 * <p>Three components are provided:
 * <ol>
 *   <li>{@link AgentumToolExecutionListener} — audits tool invocations lifecycle</li>
 *   <li>{@link AgentumPolicyGuard} — enforces Cedar policy before any tool executes</li>
 *   <li>{@link AgentumAuditingToolWrapper} — combines both into a single wrapping call</li>
 * </ol>
 *
 * <p><b>Quick-start (LangChain4j 0.30+):</b>
 * <pre>{@code
 * AgentumClient client = AgentumClient.builder("http://localhost:7071").build();
 * client.setToken(sessionJwt);
 *
 * AgentumToolExecutionListener listener =
 *         new AgentumToolExecutionListener(client, agentId, sessionId);
 *
 * AgentumPolicyGuard guard =
 *         new AgentumPolicyGuard(client, agentId);
 *
 * AgentumAuditingToolWrapper<String> wrapper =
 *         AgentumAuditingToolWrapper.<String>builder(client, agentId, sessionId)
 *                 .policyGuard(guard)
 *                 .build();
 *
 * // Inside a LangChain4j @Tool method:
 * public String myTool(String input) {
 *     return wrapper.wrap("myTool", () -> performActualWork(input));
 * }
 * }</pre>
 *
 * <p>To wire {@link AgentumToolExecutionListener} into LangChain4j at runtime (without a
 * compile-time dependency), register it via the {@code ToolExecutionListeners} SPI or
 * pass it directly where {@code ToolExecutionListener} is accepted:
 * <pre>{@code
 * // Reflective wiring example (works without lc4j on compile classpath):
 * AiServices.builder(MyAssistant.class)
 *         .chatLanguageModel(model)
 *         .toolExecutionListeners(listener.asToolExecutionListener())
 *         .build();
 * }</pre>
 */
public final class LangChain4jIntegration {

    private LangChain4jIntegration() {}

    // ══════════════════════════════════════════════════════════════════════════
    // AgentumToolExecutionListener
    // ══════════════════════════════════════════════════════════════════════════

    /**
     * Audits LangChain4j tool execution lifecycle events through Agentum.
     *
     * <p>LangChain4j (0.28+) exposes a {@code ToolExecutionListener} interface with two
     * callback methods. This class mirrors those callbacks as plain Java methods so it
     * can be used with or without LangChain4j on the compile-time classpath.
     *
     * <p>Every call to {@link #onToolExecutionRequested} and
     * {@link #onToolExecutionFinished} fires a best-effort, fire-and-forget audit event
     * via {@link AgentumClient#ingestAuditEvent}. Failures are silently swallowed so
     * that audit infrastructure never disrupts the main LLM pipeline.
     *
     * <p><b>Wiring into LangChain4j (runtime reflection):</b>
     * <pre>{@code
     * AgentumToolExecutionListener agentumListener =
     *         new AgentumToolExecutionListener(client, agentId, sessionId);
     *
     * // LangChain4j ToolExecutionListener (implemented via dynamic proxy or subclass):
     * ToolExecutionListener lc4jListener = new ToolExecutionListener() {
     *     public void onToolExecutionRequested(ToolExecutionRequest req) {
     *         agentumListener.onToolExecutionRequested(req.name(), req.arguments());
     *     }
     *     public void onToolExecutionFinished(ToolExecutionRequest req, String result) {
     *         agentumListener.onToolExecutionFinished(req.name(), result);
     *     }
     * };
     * }</pre>
     */
    public static final class AgentumToolExecutionListener {

        private final AgentumClient client;
        private final String agentId;
        private final String sessionId;

        /**
         * Creates a listener that audits tool execution events for the given agent.
         *
         * @param client    authenticated {@link AgentumClient}
         * @param agentId   the Agentum agent ID
         * @param sessionId the active session ID
         */
        public AgentumToolExecutionListener(
                AgentumClient client, String agentId, String sessionId) {
            if (client == null)    throw new IllegalArgumentException("client must not be null");
            if (agentId == null)   throw new IllegalArgumentException("agentId must not be null");
            if (sessionId == null) throw new IllegalArgumentException("sessionId must not be null");
            this.client    = client;
            this.agentId   = agentId;
            this.sessionId = sessionId;
        }

        /**
         * Called when LangChain4j is about to invoke a tool.
         *
         * <p>Map this to {@code ToolExecutionListener#onToolExecutionRequested} in your
         * LangChain4j adapter. Emits a {@code tool_execution_requested} audit event.
         *
         * @param toolName  the name of the tool being invoked
         * @param toolInput the JSON-serialised arguments passed to the tool
         */
        public void onToolExecutionRequested(String toolName, String toolInput) {
            String safeInput = (toolInput != null) ? toolInput : "";
            emitAudit("tool_execution_requested",
                    "tool=" + toolName + " input_length=" + safeInput.length());
        }

        /**
         * Called after a tool has returned a result.
         *
         * <p>Map this to {@code ToolExecutionListener#onToolExecutionFinished} in your
         * LangChain4j adapter. Emits a {@code tool_execution_finished} audit event.
         *
         * @param toolName   the name of the tool that was invoked
         * @param toolOutput the raw string result returned by the tool
         */
        public void onToolExecutionFinished(String toolName, String toolOutput) {
            String safeOutput = (toolOutput != null) ? toolOutput : "";
            emitAudit("tool_execution_finished",
                    "tool=" + toolName + " output_length=" + safeOutput.length());
        }

        /**
         * Called when a tool invocation throws an exception.
         *
         * <p>Emits a {@code tool_execution_error} audit event. This is a convenience
         * hook; LangChain4j does not define a dedicated error callback in its
         * {@code ToolExecutionListener} interface, but you can call this from a
         * try-catch inside your adapter.
         *
         * @param toolName the name of the tool that failed
         * @param error    the exception thrown by the tool
         */
        public void onToolExecutionError(String toolName, Throwable error) {
            String message = (error != null && error.getMessage() != null)
                    ? error.getMessage() : "unknown";
            emitAudit("tool_execution_error",
                    "tool=" + toolName + " error=" + message);
        }

        // ── Internal ────────────────────────────────────────────────────────

        private void emitAudit(String eventType, @SuppressWarnings("unused") String details) {
            try {
                client.ingestAuditEvent(agentId, sessionId, eventType);
            } catch (Exception ignored) {
                // Audit failures must never propagate into the LLM call chain.
            }
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    // AgentumPolicyGuard
    // ══════════════════════════════════════════════════════════════════════════

    /**
     * Cedar policy enforcement guard for use as a pre-condition in LangChain4j tools.
     *
     * <p>{@link #checkPolicy} is intentionally a synchronous blocking call so it can be
     * used inside {@code @Tool}-annotated methods, which LangChain4j invokes on a
     * regular thread pool. The underlying {@link AgentumClient#isAllowed} future is
     * resolved with {@code .join()}, which is safe on executor threads but must
     * <em>not</em> be called on a virtual-thread or reactive scheduler that forbids
     * blocking.
     *
     * <p><b>Usage inside a LangChain4j {@code @Tool}:</b>
     * <pre>{@code
     * @Tool("Sends an email to the specified recipient")
     * public String sendEmail(String to, String body) {
     *     policyGuard.checkPolicy("email.send", "mailto:" + to);
     *     // … actual implementation …
     *     return "sent";
     * }
     * }</pre>
     *
     * <p>If the policy decision is {@code Deny}, {@link SecurityException} is thrown and
     * LangChain4j surfaces it as a tool error to the LLM, which can then decide to
     * abandon or reformulate the request.
     */
    public static final class AgentumPolicyGuard {

        private final AgentumClient client;
        private final String agentId;

        /**
         * Creates a policy guard for the given agent.
         *
         * @param client  authenticated {@link AgentumClient}
         * @param agentId the Agentum agent ID whose Cedar policies are evaluated
         */
        public AgentumPolicyGuard(AgentumClient client, String agentId) {
            if (client == null)  throw new IllegalArgumentException("client must not be null");
            if (agentId == null) throw new IllegalArgumentException("agentId must not be null");
            this.client  = client;
            this.agentId = agentId;
        }

        /**
         * Evaluates a Cedar policy decision and throws {@link SecurityException} when
         * the policy outcome is {@code Deny}.
         *
         * <p>This is a blocking call. It resolves the underlying {@code CompletableFuture}
         * with {@code .join()} so it is safe for use on standard JDK thread-pool threads.
         *
         * @param action   Cedar action string (e.g. {@code "tool.invoke"}, {@code "http.post"})
         * @param resource the resource URI or logical resource name being acted upon
         * @throws SecurityException if the Cedar policy denies the action
         * @throws java.util.concurrent.CompletionException if the Agentum API call fails
         */
        public void checkPolicy(String action, String resource) {
            boolean allowed = client.isAllowed(agentId, action, resource).join();
            if (!allowed) {
                throw new SecurityException(
                        "Agentum Cedar policy denied: agent=" + agentId
                        + " action=" + action
                        + " resource=" + resource);
            }
        }

        /** Returns the agent ID this guard enforces policy for. */
        public String getAgentId() { return agentId; }
    }

    // ══════════════════════════════════════════════════════════════════════════
    // AgentumAuditingToolWrapper
    // ══════════════════════════════════════════════════════════════════════════

    /**
     * Generic wrapper that adds Agentum audit-logging and optional Cedar policy
     * enforcement around any LangChain4j tool invocation.
     *
     * <p>This class is the recommended single entry point when you want both auditing
     * and policy enforcement without wiring two separate objects. It composes
     * {@link AgentumToolExecutionListener} and (optionally) {@link AgentumPolicyGuard}
     * internally.
     *
     * <p><b>Usage:</b>
     * <pre>{@code
     * AgentumAuditingToolWrapper<String> wrapper =
     *         AgentumAuditingToolWrapper.<String>builder(client, agentId, sessionId)
     *                 .policyGuard(new AgentumPolicyGuard(client, agentId))
     *                 .policyAction("tool.invoke")
     *                 .policyResource("urn:tool:sendEmail")
     *                 .build();
     *
     * @Tool("Sends an email")
     * public String sendEmail(String to, String body) {
     *     return wrapper.wrap("sendEmail", () -> doSendEmail(to, body));
     * }
     * }</pre>
     *
     * <p>The execution lifecycle is:
     * <ol>
     *   <li>If a {@link AgentumPolicyGuard} and policy action/resource are configured,
     *       {@link AgentumPolicyGuard#checkPolicy} is called — throws
     *       {@link SecurityException} on deny.</li>
     *   <li>{@link AgentumToolExecutionListener#onToolExecutionRequested} is emitted.</li>
     *   <li>The wrapped {@link Callable} is invoked.</li>
     *   <li>On success: {@link AgentumToolExecutionListener#onToolExecutionFinished} is
     *       emitted and the result is returned.</li>
     *   <li>On exception: {@link AgentumToolExecutionListener#onToolExecutionError} is
     *       emitted and the original exception is re-thrown wrapped in a
     *       {@link RuntimeException}.</li>
     * </ol>
     *
     * @param <T> the return type of the wrapped tool callable
     */
    public static final class AgentumAuditingToolWrapper<T> {

        private final AgentumToolExecutionListener listener;
        private final AgentumPolicyGuard policyGuard;
        private final String policyAction;
        private final String policyResource;

        private AgentumAuditingToolWrapper(Builder<T> builder) {
            this.listener       = builder.listener;
            this.policyGuard    = builder.policyGuard;
            this.policyAction   = builder.policyAction;
            this.policyResource = builder.policyResource;
        }

        /**
         * Wraps a tool callable with audit logging and optional policy enforcement.
         *
         * <p>The {@code toolName} parameter is used as the tool identifier in all audit
         * events. Prefer stable, human-readable names (e.g. the method name) rather than
         * dynamically generated strings so that audit searches are consistent.
         *
         * @param toolName the stable name of the tool being executed
         * @param tool     the callable that performs the actual tool work
         * @return the result produced by {@code tool}
         * @throws SecurityException if policy enforcement is enabled and denies the action
         * @throws RuntimeException  wrapping any checked exception thrown by {@code tool}
         */
        public T wrap(String toolName, Callable<T> tool) {
            // 1. Policy gate (optional)
            if (policyGuard != null && policyAction != null && policyResource != null) {
                policyGuard.checkPolicy(policyAction, policyResource);
            }

            // 2. Emit start event
            listener.onToolExecutionRequested(toolName, null);

            // 3. Invoke tool
            try {
                T result = tool.call();

                // 4. Emit success event
                String resultStr = (result != null) ? result.toString() : "";
                listener.onToolExecutionFinished(toolName, resultStr);

                return result;

            } catch (Exception e) {
                // 5. Emit error event
                listener.onToolExecutionError(toolName, e);

                if (e instanceof RuntimeException) {
                    throw (RuntimeException) e;
                }
                throw new RuntimeException(
                        "Tool '" + toolName + "' threw a checked exception: " + e.getMessage(), e);
            }
        }

        // ── Builder ──────────────────────────────────────────────────────────

        /**
         * Creates a builder for {@link AgentumAuditingToolWrapper}.
         *
         * @param <T>       the return type of the wrapped tool
         * @param client    authenticated {@link AgentumClient}
         * @param agentId   the Agentum agent ID
         * @param sessionId the active session ID
         * @return a new builder
         */
        public static <T> Builder<T> builder(
                AgentumClient client, String agentId, String sessionId) {
            return new Builder<>(client, agentId, sessionId);
        }

        /**
         * Builder for {@link AgentumAuditingToolWrapper}.
         *
         * @param <T> the return type of the wrapped tool
         */
        public static final class Builder<T> {

            private final AgentumToolExecutionListener listener;
            private AgentumPolicyGuard policyGuard;
            private String policyAction;
            private String policyResource;

            private Builder(AgentumClient client, String agentId, String sessionId) {
                this.listener = new AgentumToolExecutionListener(client, agentId, sessionId);
            }

            /**
             * Attaches a {@link AgentumPolicyGuard} to enforce Cedar policies before
             * each tool invocation. Must be combined with {@link #policyAction} and
             * {@link #policyResource} to have any effect.
             *
             * @param guard the policy guard to use
             * @return this builder
             */
            public Builder<T> policyGuard(AgentumPolicyGuard guard) {
                this.policyGuard = guard;
                return this;
            }

            /**
             * Cedar action checked against the policy guard before each tool call.
             * Example: {@code "tool.invoke"}.
             *
             * @param action the Cedar action string
             * @return this builder
             */
            public Builder<T> policyAction(String action) {
                this.policyAction = action;
                return this;
            }

            /**
             * Cedar resource checked against the policy guard before each tool call.
             * Example: {@code "urn:tool:sendEmail"}.
             *
             * @param resource the Cedar resource string
             * @return this builder
             */
            public Builder<T> policyResource(String resource) {
                this.policyResource = resource;
                return this;
            }

            /** Constructs the {@link AgentumAuditingToolWrapper}. */
            public AgentumAuditingToolWrapper<T> build() {
                return new AgentumAuditingToolWrapper<>(this);
            }
        }
    }
}
