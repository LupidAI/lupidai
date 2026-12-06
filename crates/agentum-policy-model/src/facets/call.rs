//! Records that describe what a call is about.

crate::facet! {
    /// Which MCP server and tool a call is about. All empty when the call
    /// is not an MCP call.
    pub struct Mcp ("mcp", since = 2, families = [Tool, McpTool, McpWire, Program, Unanalyzable]) {
        /// Registered server name, or `~<client name>` for a server that is not registered.
        server: Str,
        /// Tool name on that server.
        tool: Str,
        /// `http` for a request seen on the wire, `""` otherwise.
        transport: Str,
        /// Lower-cased host of the MCP server, `""` when unknown.
        host: Str,
        /// Request path (no query), `""` when unknown.
        path: Str,
        /// Id of the registered server, `""` when not registered.
        server_id: Str @3,
        /// The name the client gave the server.
        client_name: Str @3,
        /// The server is registered.
        registered: Bool @3,
    }
}

crate::facet! {
    /// Which tool descriptor described this call.
    pub struct DescriptorFacts ("descriptor", since = 3, families = [Tool, McpTool, McpWire, Program, Unanalyzable]) {
        /// Descriptor id, `""` when none matched.
        id: Str,
        /// `shell`, `tool` or `mcp`.
        kind: Str,
        /// A descriptor matched the tool.
        known: Bool,
        /// `builtin`, `mcp_import`, `operator` or `env`; `""` when none matched.
        source: Str,
    }
}

crate::facet! {
    /// What happened to the tool arguments on their way into `context.arguments`.
    pub struct ArgumentsMeta ("arguments_meta", since = 3, families = [Tool, McpTool, McpWire, Program, Unanalyzable]) {
        /// The call has arguments.
        present: Bool,
        /// The arguments are not a JSON object.
        unparsed: Bool,
        /// Size of the raw arguments in bytes.
        bytes: Long,
        /// Top-level argument names.
        keys: StrSet,
        /// JSON Pointers of values replaced by `<redacted>`.
        masked: StrSet,
        /// JSON Pointers of strings or sets that were cut. The root pointer `""` means `arguments_text` was cut.
        truncated: StrSet,
        /// JSON Pointers of values that were left out (too deep, too many, arrays of objects).
        dropped: StrSet,
        /// JSON Pointers of declared arguments whose type differs from the descriptor.
        type_mismatch: StrSet,
    }
}

crate::facet! {
    /// The HTTP request of an `http.<method>` action.
    pub struct Http ("http", since = 3, families = [Http]) {
        /// Method, upper-case.
        method: Str,
        /// Host.
        host: Str,
        /// Path, no query. Sent whole up to 8192 bytes; a longer one is cut and `context.truncated` has `http.path`.
        path: Url,
        /// `http` or `https`.
        scheme: Str,
        /// Port; 0 when unknown.
        port: Long,
    }
}
