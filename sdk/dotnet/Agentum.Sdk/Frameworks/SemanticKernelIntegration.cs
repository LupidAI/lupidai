using System.ComponentModel;

namespace Agentum.Sdk.Frameworks;

// ── Surrogate SK interfaces ────────────────────────────────────────────────────
//
// Microsoft Semantic Kernel ships its own versions of the interfaces below.
// These local definitions mirror the SK API signatures exactly so that this
// file compiles and is fully usable *without* a Semantic Kernel NuGet
// reference.  Once you add the SK package to your project, replace (or alias)
// these with the real SK types — the implementing classes need no changes
// because they depend only on the shapes, not on the concrete SK assembly.
//
// Real SK equivalents:
//   IFunctionInvocationFilter  → Microsoft.SemanticKernel.IFunctionInvocationFilter
//   FunctionInvocationContext  → Microsoft.SemanticKernel.FunctionInvocationContext
//   IKernelBuilder             → Microsoft.SemanticKernel.IKernelBuilder

/// <summary>
/// Surrogate for <c>Microsoft.SemanticKernel.IFunctionInvocationFilter</c>.
/// Matches the SK interface signature so that <see cref="AgentumKernelFilter"/>
/// is a drop-in once the real SK NuGet package is referenced.
/// </summary>
public interface IFunctionInvocationFilter
{
    /// <summary>
    /// Invoked by the SK pipeline around every kernel function call.
    /// Implementations must call <paramref name="next"/> to continue the chain.
    /// </summary>
    /// <param name="context">Invocation context carrying function metadata and result.</param>
    /// <param name="next">Delegate that executes the next filter or the function itself.</param>
    Task OnFunctionInvocationAsync(FunctionInvocationContext context, Func<FunctionInvocationContext, Task> next);
}

/// <summary>
/// Surrogate for <c>Microsoft.SemanticKernel.FunctionInvocationContext</c>.
/// Carries the data SK makes available to <see cref="IFunctionInvocationFilter"/> implementors.
/// </summary>
public sealed class FunctionInvocationContext
{
    /// <summary>Name of the SK function being invoked (e.g., <c>"GetWeather"</c>).</summary>
    public string FunctionName { get; init; } = string.Empty;

    /// <summary>Name of the plugin that owns the function (e.g., <c>"WeatherPlugin"</c>).</summary>
    public string PluginName { get; init; } = string.Empty;

    /// <summary>
    /// Arbitrary metadata bag — equivalent to SK's <c>KernelArguments</c>.
    /// Consumers can stash extra context here (e.g. prompt text, tool input).
    /// </summary>
    public IReadOnlyDictionary<string, object?> Arguments { get; init; } =
        new Dictionary<string, object?>();
}

/// <summary>
/// Surrogate for the builder surface exposed by
/// <c>Microsoft.SemanticKernel.IKernelBuilder</c>.
/// Only the method required by <see cref="AgentumKernelExtensions"/> is
/// declared here; real SK builders expose more members.
/// </summary>
public interface IKernelBuilder
{
    /// <summary>
    /// Register an <see cref="IFunctionInvocationFilter"/> with the kernel
    /// builder so that it participates in the SK function-invocation pipeline.
    /// </summary>
    IKernelBuilder AddFunctionInvocationFilter(IFunctionInvocationFilter filter);
}

// ── AgentumKernelFilter ────────────────────────────────────────────────────────

/// <summary>
/// Semantic Kernel function-invocation filter that emits Agentum audit events
/// before and after every kernel function call.
///
/// <para>
/// Register this filter once at startup and all SK function invocations for the
/// given agent/session will be tracked automatically.
/// </para>
///
/// <example>
/// <code>
/// // --- Dependency Injection (ASP.NET Core / Generic Host) ---
/// builder.Services.AddSingleton(agentumClient);
/// builder.Services.AddSingleton&lt;AgentumKernelFilter&gt;(sp =>
///     new AgentumKernelFilter(
///         sp.GetRequiredService&lt;AgentumClient&gt;(),
///         agentId,
///         sessionId));
///
/// // --- Manual wiring ---
/// var filter = new AgentumKernelFilter(client, agentId, sessionId);
/// kernel.FunctionInvocationFilters.Add(filter);
/// </code>
/// </example>
/// </summary>
public sealed class AgentumKernelFilter : IFunctionInvocationFilter
{
    private readonly AgentumClient _client;
    private readonly string        _agentId;
    private readonly string        _sessionId;

    /// <summary>
    /// Create a new <see cref="AgentumKernelFilter"/>.
    /// </summary>
    /// <param name="client">An authenticated <see cref="AgentumClient"/> instance.</param>
    /// <param name="agentId">The Agentum agent ID whose audit log receives the events.</param>
    /// <param name="sessionId">The active session ID associated with this kernel run.</param>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="client"/>, <paramref name="agentId"/>, or
    /// <paramref name="sessionId"/> is <see langword="null"/>.
    /// </exception>
    public AgentumKernelFilter(AgentumClient client, string agentId, string sessionId)
    {
        _client    = client    ?? throw new ArgumentNullException(nameof(client));
        _agentId   = agentId   ?? throw new ArgumentNullException(nameof(agentId));
        _sessionId = sessionId ?? throw new ArgumentNullException(nameof(sessionId));
    }

    /// <inheritdoc />
    /// <remarks>
    /// Emits a <c>function_invoked</c> audit event before calling <paramref name="next"/>
    /// and a <c>function_completed</c> event after it returns.  If <paramref name="next"/>
    /// throws, a <c>function_failed</c> event is emitted instead and the exception
    /// is re-thrown unchanged.
    ///
    /// All audit calls are best-effort: a failure in the audit path will never
    /// surface to the caller (audit errors are swallowed internally by
    /// <see cref="AgentumClient.IngestAuditEventAsync"/>).
    /// </remarks>
    public async Task OnFunctionInvocationAsync(
        FunctionInvocationContext        context,
        Func<FunctionInvocationContext, Task> next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);

        var qualifiedName = BuildQualifiedName(context.PluginName, context.FunctionName);

        // Pre-invocation audit — fire and forget to avoid blocking the pipeline.
        await _client.IngestAuditEventAsync(
            _agentId,
            _sessionId,
            $"function_invoked:{qualifiedName}").ConfigureAwait(false);

        try
        {
            await next(context).ConfigureAwait(false);
        }
        catch
        {
            await _client.IngestAuditEventAsync(
                _agentId,
                _sessionId,
                $"function_failed:{qualifiedName}").ConfigureAwait(false);

            throw;
        }

        // Post-invocation audit.
        await _client.IngestAuditEventAsync(
            _agentId,
            _sessionId,
            $"function_completed:{qualifiedName}").ConfigureAwait(false);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// <summary>
    /// Produce a canonical "plugin.function" name for use in audit event types.
    /// If <paramref name="pluginName"/> is empty (anonymous plugin), only the
    /// function name is used.
    /// </summary>
    private static string BuildQualifiedName(string pluginName, string functionName)
    {
        if (string.IsNullOrWhiteSpace(pluginName))
            return functionName;

        return $"{pluginName}.{functionName}";
    }
}

// ── AgentumPolicyPlugin ────────────────────────────────────────────────────────

/// <summary>
/// A Semantic Kernel-compatible plugin class that exposes Cedar policy
/// enforcement as a kernel function.
///
/// <para>
/// Register this class as a SK plugin and the kernel can call
/// <see cref="CheckPolicyAsync"/> as a native tool — enabling LLM-driven
/// policy checks within an agent plan.
/// </para>
///
/// <example>
/// <code>
/// var policyPlugin = new AgentumPolicyPlugin(client, agentId);
///
/// // Register with SK (real SK API):
/// kernel.ImportPluginFromObject(policyPlugin, "AgentumPolicy");
///
/// // Or invoke directly from agent code:
/// await policyPlugin.CheckPolicyAsync("http.post", "https://api.partner.com/v1/send");
/// </code>
/// </example>
/// </summary>
public sealed class AgentumPolicyPlugin
{
    private readonly AgentumClient _client;
    private readonly string        _agentId;

    /// <summary>
    /// Create a new <see cref="AgentumPolicyPlugin"/>.
    /// </summary>
    /// <param name="client">An authenticated <see cref="AgentumClient"/> instance.</param>
    /// <param name="agentId">The agent whose Cedar policies are evaluated.</param>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="client"/> or <paramref name="agentId"/> is
    /// <see langword="null"/>.
    /// </exception>
    public AgentumPolicyPlugin(AgentumClient client, string agentId)
    {
        _client  = client  ?? throw new ArgumentNullException(nameof(client));
        _agentId = agentId ?? throw new ArgumentNullException(nameof(agentId));
    }

    /// <summary>
    /// Evaluate the Cedar policy for <paramref name="action"/> on
    /// <paramref name="resource"/> for the bound agent.
    /// </summary>
    /// <param name="action">
    /// The action to check (e.g. <c>"http.get"</c>, <c>"db.write"</c>).
    /// </param>
    /// <param name="resource">
    /// The target resource URI or identifier
    /// (e.g. <c>"https://api.example.com/data"</c>).
    /// </param>
    /// <returns>
    /// The string <c>"ALLOWED"</c> when Cedar permits the action.
    /// </returns>
    /// <exception cref="UnauthorizedAccessException">
    /// Thrown when Cedar denies the action, carrying a human-readable
    /// description of the denial.
    /// </exception>
    /// <exception cref="AgentumException">
    /// Propagated as-is when the Agentum API returns a non-success response.
    /// </exception>
    /// <remarks>
    /// <para>
    /// Decorate this method with SK's <c>[KernelFunction]</c> and
    /// <c>[Description]</c> attributes once the SK NuGet package is present.
    /// The method signature is already compatible with SK's native function
    /// conventions.
    /// </para>
    /// <para>
    /// Example with SK attributes (add after installing the NuGet package):
    /// <code>
    /// [KernelFunction("check_policy")]
    /// [Description("Returns ALLOWED if the agent may perform action on resource; throws otherwise.")]
    /// public async Task&lt;string&gt; CheckPolicyAsync(string action, string resource, ...) { ... }
    /// </code>
    /// </para>
    /// </remarks>
    [Description("Returns ALLOWED if the agent's Cedar policy permits the action on the resource; throws UnauthorizedAccessException otherwise.")]
    public async Task<string> CheckPolicyAsync(string action, string resource)
    {
        if (string.IsNullOrWhiteSpace(action))
            throw new ArgumentException("Action must not be empty.", nameof(action));
        if (string.IsNullOrWhiteSpace(resource))
            throw new ArgumentException("Resource must not be empty.", nameof(resource));

        bool allowed = await _client
            .IsAllowedAsync(_agentId, action, resource)
            .ConfigureAwait(false);

        if (!allowed)
            throw new UnauthorizedAccessException(
                $"Agentum policy denied action '{action}' on resource '{resource}' " +
                $"for agent '{_agentId}'.");

        return "ALLOWED";
    }
}

// ── AgentumKernelExtensions ────────────────────────────────────────────────────

/// <summary>
/// Fluent extension methods for wiring Agentum into a Semantic Kernel builder.
///
/// <para>
/// These helpers keep setup concise and co-locate the Agentum registration
/// alongside other SK builder calls.
/// </para>
///
/// <example>
/// <code>
/// // Typical setup in Program.cs / Startup.cs:
///
/// var agentumClient = new AgentumClient("http://localhost:7071");
/// agentumClient.SetToken(sessionJwt);
///
/// // Option A — using the IKernelBuilder extension:
/// builder.AddAgentumAuditing(agentumClient, agentId, sessionId);
///
/// // Option B — add the policy plugin directly:
/// var policyPlugin = AgentumKernelExtensions.WithAgentumPolicy(agentumClient, agentId);
/// kernel.ImportPluginFromObject(policyPlugin, "AgentumPolicy");
/// </code>
/// </example>
/// </summary>
public static class AgentumKernelExtensions
{
    /// <summary>
    /// Register an <see cref="AgentumKernelFilter"/> with the kernel builder so
    /// that all function invocations are audited via the Agentum API.
    /// </summary>
    /// <param name="builder">The kernel builder to configure.</param>
    /// <param name="client">An authenticated <see cref="AgentumClient"/> instance.</param>
    /// <param name="agentId">The Agentum agent ID that owns the audit trail.</param>
    /// <param name="sessionId">The active session to associate with each audit event.</param>
    /// <returns>
    /// The same <paramref name="builder"/> instance for fluent chaining.
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="builder"/>, <paramref name="client"/>,
    /// <paramref name="agentId"/>, or <paramref name="sessionId"/> is
    /// <see langword="null"/>.
    /// </exception>
    /// <remarks>
    /// This method targets the surrogate <see cref="IKernelBuilder"/> defined in
    /// this file.  When using the real Semantic Kernel NuGet package, call the
    /// equivalent SK builder API (e.g.
    /// <c>builder.Services.AddSingleton&lt;IFunctionInvocationFilter, AgentumKernelFilter&gt;</c>)
    /// or replace the surrogate interfaces with the real SK types.
    /// </remarks>
    public static IKernelBuilder AddAgentumAuditing(
        this IKernelBuilder builder,
        AgentumClient       client,
        string              agentId,
        string              sessionId)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(agentId);
        ArgumentNullException.ThrowIfNull(sessionId);

        var filter = new AgentumKernelFilter(client, agentId, sessionId);
        return builder.AddFunctionInvocationFilter(filter);
    }

    /// <summary>
    /// Create an <see cref="AgentumPolicyPlugin"/> ready to be imported into a
    /// Semantic Kernel instance as a native plugin.
    /// </summary>
    /// <param name="client">An authenticated <see cref="AgentumClient"/> instance.</param>
    /// <param name="agentId">The agent whose Cedar policies are evaluated.</param>
    /// <returns>
    /// A configured <see cref="AgentumPolicyPlugin"/> instance.
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="client"/> or <paramref name="agentId"/> is
    /// <see langword="null"/>.
    /// </exception>
    /// <remarks>
    /// <para>
    /// After obtaining the plugin, import it using the SK API:
    /// </para>
    /// <code>
    /// var policyPlugin = AgentumKernelExtensions.WithAgentumPolicy(client, agentId);
    ///
    /// // Real SK import (requires SK NuGet):
    /// kernel.ImportPluginFromObject(policyPlugin, pluginName: "AgentumPolicy");
    /// </code>
    /// </remarks>
    public static AgentumPolicyPlugin WithAgentumPolicy(
        AgentumClient client,
        string        agentId)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(agentId);

        return new AgentumPolicyPlugin(client, agentId);
    }
}
