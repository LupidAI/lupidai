import Foundation

/// All errors thrown by `AgentumClient`.
public enum AgentumError: Error, Sendable, CustomStringConvertible {
    case unauthorized(String)
    case forbidden(String)
    case notFound(String)
    case conflict(String)
    case serverError(Int, String)
    case networkError(String)
    case decodingError(String)

    public var description: String {
        switch self {
        case .unauthorized(let msg):        return "Unauthorized: \(msg)"
        case .forbidden(let msg):           return "Forbidden: \(msg)"
        case .notFound(let msg):            return "Not Found: \(msg)"
        case .conflict(let msg):            return "Conflict: \(msg)"
        case .serverError(let code, let msg): return "HTTP \(code): \(msg)"
        case .networkError(let msg):        return "Network error: \(msg)"
        case .decodingError(let msg):       return "Decoding error: \(msg)"
        }
    }
}
