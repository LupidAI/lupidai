namespace Agentum.Sdk;

/// <summary>Base exception for all Agentum SDK errors.</summary>
public class AgentumException : Exception
{
    public int StatusCode { get; }
    public string? ResponseBody { get; }

    public AgentumException(string message) : base(message) { }

    public AgentumException(string message, int statusCode, string? responseBody = null)
        : base(message)
    {
        StatusCode   = statusCode;
        ResponseBody = responseBody;
    }

    public AgentumException(string message, Exception inner) : base(message, inner) { }

    public bool IsNotFound     => StatusCode == 404;
    public bool IsUnauthorized => StatusCode == 401;
    public bool IsForbidden    => StatusCode == 403;
    public bool IsConflict     => StatusCode == 409;

    public override string ToString() =>
        $"AgentumException[{StatusCode}]: {Message}";
}

/// <summary>Thrown when an agent or resource is not found (HTTP 404).</summary>
public sealed class AgentumNotFoundException : AgentumException
{
    public AgentumNotFoundException(string message, string? body = null)
        : base(message, 404, body) { }
}

/// <summary>Thrown on HTTP 401 Unauthorized.</summary>
public sealed class AgentumUnauthorizedException : AgentumException
{
    public AgentumUnauthorizedException(string message, string? body = null)
        : base(message, 401, body) { }
}

/// <summary>Thrown on HTTP 403 Forbidden.</summary>
public sealed class AgentumForbiddenException : AgentumException
{
    public AgentumForbiddenException(string message, string? body = null)
        : base(message, 403, body) { }
}

/// <summary>Thrown on HTTP 409 Conflict (e.g. duplicate agent name).</summary>
public sealed class AgentumConflictException : AgentumException
{
    public AgentumConflictException(string message, string? body = null)
        : base(message, 409, body) { }
}
