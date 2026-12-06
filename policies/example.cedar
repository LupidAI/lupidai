// Example Cedar policy for Agentum
// Place .cedar files in this directory and set policies_dir in agentum.yaml

// Allow a specific agent to use the Stripe read tool
permit(
    principal == Agentum::Agent::"<your-agent-id>",
    action,
    resource is Agentum::Resource
);

// Allow all agents in a team to read S3 objects
// (Use agent_id list or a Cedar entity group for team-based policies)

// Deny all agents from using destructive write operations on production
forbid(
    principal,
    action == Agentum::Action::"tool:s3.objects.delete",
    resource == Agentum::Resource::"s3-production"
);
