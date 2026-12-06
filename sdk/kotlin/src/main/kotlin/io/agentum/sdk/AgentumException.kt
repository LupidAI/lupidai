package io.agentum.sdk

/** Base exception for all Agentum SDK errors. */
open class AgentumException(
    message: String,
    val statusCode: Int = 0,
    val responseBody: String? = null,
) : RuntimeException(message)

class AgentumUnauthorizedException(message: String, body: String? = null) :
    AgentumException(message, 401, body)

class AgentumForbiddenException(message: String, body: String? = null) :
    AgentumException(message, 403, body)

class AgentumNotFoundException(message: String, body: String? = null) :
    AgentumException(message, 404, body)

class AgentumConflictException(message: String, body: String? = null) :
    AgentumException(message, 409, body)
