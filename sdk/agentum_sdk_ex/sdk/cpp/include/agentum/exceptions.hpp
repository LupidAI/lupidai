#pragma once

#include <stdexcept>
#include <string>

namespace agentum {

class AgentumException : public std::runtime_error {
public:
    explicit AgentumException(const std::string& msg, int status = 0, const std::string& body = {})
        : std::runtime_error(msg), status_(status), body_(body) {}
    int status() const noexcept { return status_; }
    const std::string& body() const noexcept { return body_; }
private:
    int status_;
    std::string body_;
};

class AgentumUnauthorizedException : public AgentumException {
public:
    explicit AgentumUnauthorizedException(const std::string& m, const std::string& b = {})
        : AgentumException(m, 401, b) {}
};

class AgentumForbiddenException : public AgentumException {
public:
    explicit AgentumForbiddenException(const std::string& m, const std::string& b = {})
        : AgentumException(m, 403, b) {}
};

class AgentumNotFoundException : public AgentumException {
public:
    explicit AgentumNotFoundException(const std::string& m, const std::string& b = {})
        : AgentumException(m, 404, b) {}
};

class AgentumConflictException : public AgentumException {
public:
    explicit AgentumConflictException(const std::string& m, const std::string& b = {})
        : AgentumException(m, 409, b) {}
};

} // namespace agentum
