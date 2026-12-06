/// Base exception for all Agentum SDK errors.
class AgentumException implements Exception {
  final String message;
  final int statusCode;
  final dynamic responseBody;

  const AgentumException(this.message, [this.statusCode = 0, this.responseBody]);

  @override
  String toString() => 'AgentumException($statusCode): $message';
}

class AgentumAuthException extends AgentumException {
  const AgentumAuthException(String message, [dynamic body])
      : super(message, 401, body);
}

class AgentumPermissionException extends AgentumException {
  const AgentumPermissionException(String message, [dynamic body])
      : super(message, 403, body);
}

class AgentumNotFoundException extends AgentumException {
  const AgentumNotFoundException(String message, [dynamic body])
      : super(message, 404, body);
}

class AgentumConflictException extends AgentumException {
  const AgentumConflictException(String message, [dynamic body])
      : super(message, 409, body);
}
