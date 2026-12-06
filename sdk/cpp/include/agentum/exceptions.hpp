#pragma once
#include <stdexcept>
#include <string>

namespace agentum {

/// Base exception for all Agentum SDK errors.
class AgentumException : public std::runtime_error {
public:
    int         status_code;
    std::string response_body;

    AgentumException(const std::string& message, int code = 0, const std::string& body = "")
        : std::runtime_error(message), status_code(code), response_body(body) {}
};

class AgentumUnauthorizedException : public AgentumException {
public:
    AgentumUnauthorizedException(const std::string& msg, const std::string& body = "")
        : AgentumException(msg, 401, body) {}
};

class AgentumForbiddenException : public AgentumException {
public:
    AgentumForbiddenException(const std::string& msg, const std::string& body = "")
        : AgentumException(msg, 403, body) {}
};

class AgentumNotFoundException : public AgentumException {
public:
    AgentumNotFoundException(const std::string& msg, const std::string& body = "")
        : AgentumException(msg, 404, body) {}
};

class AgentumConflictException : public AgentumException {
public:
    AgentumConflictException(const std::string& msg, const std::string& body = "")
        : AgentumException(msg, 409, body) {}
};

} // namespace agentum
