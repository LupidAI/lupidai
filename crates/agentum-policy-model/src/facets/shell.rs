//! Records that describe a program run.

crate::facet! {
    /// Where a command runs when it was unwrapped from ssm / ssh /
    /// kubectl exec / docker exec. All empty for a local command.
    pub struct Remote ("remote", since = 2, families = [Program]) {
        /// `ssm`, `ssh`, `kexec` or `container`; nested channels joined with `:` outermost first (`ssm:ssh`). `""` = local.
        via: Str,
        /// Target hosts, instance ids, pods or containers (`key=value` for ssm `--targets`). `*` = set at run time.
        targets: StrSet,
        /// SSM document name.
        document: Str,
        /// Remote user, when known (`root` for SSM RunShellScript).
        user: Str,
        /// The remote side is an interactive shell or a tunnel.
        interactive: Bool,
        /// SSM document parameter KEYS (never values).
        parameters: StrSet,
        /// AWS profile of the outer `aws` command that opened the channel. `""` = not given, `*` = set at run time.
        profile: Str @3,
        /// AWS region of the outer `aws` command that opened the channel. `""` = not given, `*` = set at run time.
        region: Str @3,
        /// Container of a `kubectl exec -c`.
        container: Str @3,
    }
}

crate::facet! {
    /// Files a call reads, writes, deletes or runs.
    pub struct Files ("files", since = 2, families = [Tool, McpTool, Program]) {
        /// Paths read.
        read: StrSet,
        /// Paths written.
        write: StrSet,
        /// Paths deleted.
        delete: StrSet,
        /// Paths executed.
        exec: StrSet,
        /// Every path touched.
        touched: StrSet,
        /// Every ancestor directory of a touched path.
        ancestors: StrSet,
        /// File names without their directory.
        basenames: StrSet,
        /// File extensions.
        exts: StrSet,
        /// Directories walked recursively.
        recursive_roots: StrSet,
        /// Sensitive-file classes touched (`ssh_key`, `aws_credentials`, …).
        sensitive: StrSet,
        /// A path is only known at run time.
        dynamic: Bool,
        /// The literal directory prefixes of run-time paths.
        dynamic_roots: StrSet,
        /// Number of paths written.
        write_count: Long,
        /// Every ancestor directory of a written path.
        write_ancestors: StrSet,
        /// Every touched path, one per line, for `like`.
        joined: Joined,
        /// Every written path, one per line, for `like`.
        write_joined: Joined,
    }
}

crate::facet! {
    /// Network endpoints a call talks to.
    pub struct Net ("net", since = 2, families = [Tool, McpTool, Program]) {
        /// Host names and addresses.
        hosts: StrSet,
        /// URL schemes.
        schemes: StrSet,
        /// HTTP methods (upper-case).
        methods: StrSet,
        /// Ports, as strings.
        ports: StrSet,
        /// URL paths.
        paths: StrSet,
        /// Request header NAMES (never values).
        headers: StrSet,
        /// The request carries a body.
        sends_data: Bool,
        /// The request uploads a file or form.
        uploads: Bool,
        /// TLS verification is off.
        insecure: Bool,
        /// Redirects are followed.
        redirected: Bool,
        /// A host is only known at run time.
        dynamic_host: Bool,
        /// The request carries credentials.
        auth: Bool,
        /// Options come from a config file.
        config_file: Bool,
        /// The URL query carries data.
        query_data: Bool,
        /// A local file is sent.
        sends_file: Bool,
        /// The request is a read-only query of a known API.
        read_query: Bool,
        /// The known API of a read-only query (`prometheus`, `elasticsearch`, …).
        api: Str,
        /// A URL path is only known at run time.
        dynamic_path: Bool,
    }
}

crate::facet! {
    /// kubectl / oc facts.
    pub struct Kube ("kube", since = 2, families = [Program]) {
        /// `--context` value. `""` = not given, `*` = set at run time.
        context: Str,
        /// `-n` / `--namespace` value. `""` = not given, `*` = set at run time.
        namespace: Str,
        /// `-A` / `--all-namespaces`.
        all_namespaces: Bool,
        /// Resource types, plural and lower-case (`pods`, `secrets`).
        resources: StrSet,
        /// Resource names.
        names: StrSet,
        /// Second word of a grouped verb (`rollout status`).
        subverb: Str,
        /// `-o` / `--output` value.
        output: Str,
        /// An option overrides the credentials or the API server.
        credential_override: Bool,
        /// The request reads a manifest (`-f`, `-k`).
        file_input: Bool,
        /// `--raw` request.
        raw: Bool,
        /// An option writes a local file.
        writes_local: Bool,
        /// `--kubeconfig` value.
        kubeconfig: Str,
    }
}

crate::facet! {
    /// aws CLI facts.
    pub struct Aws ("aws", since = 2, families = [Program]) {
        /// Service (`s3`, `ssm`).
        service: Str,
        /// Operation (`send-command`).
        operation: Str,
        /// `--profile` value. `""` = not given, `*` = set at run time.
        profile: Str,
        /// `--region` value. `""` = not given, `*` = set at run time.
        region: Str,
        /// `--endpoint-url` is set.
        endpoint_override: Bool,
        /// The operation only reads.
        read_only: Bool,
        /// The request comes from a document (`--cli-input-json`, `file://`).
        input_file: Bool,
        /// The operation returns secret material.
        secret_access: Bool,
    }
}

crate::facet! {
    /// Database client facts.
    pub struct Db ("db", since = 2, families = [Tool, McpTool, Program]) {
        /// `postgres`, `mysql`, `sqlite`, `mongo` or `redis`.
        engine: Str,
        /// Statement kinds (`select`, `drop`, …).
        ops: StrSet,
        /// `read`, `write`, `admin`, `sensitive`, `unknown`.
        classes: StrSet,
        /// Databases named.
        databases: StrSet,
        /// Tables or collections named.
        collections: StrSet,
        /// Servers named. `*` = set at run time.
        hosts: StrSet,
        /// Statements, literals removed.
        statements: StrSet,
        /// Functions called.
        functions: StrSet,
        /// The client opens an interactive session.
        interactive: Bool,
    }
}

crate::facet! {
    /// Interpreter facts (`python -c`, `node -e`, a script file).
    pub struct Code ("code", since = 2, families = [Program]) {
        /// Language (`python`, `node`, …).
        lang: Str,
        /// The code is given inline.
        inline: Bool,
        /// Script file.
        script: Str,
        /// Module run with `-m`.
        module: Str,
        /// What the inline code does (`network`, `subprocess`, `file_write`, …).
        features: StrSet,
    }
}
