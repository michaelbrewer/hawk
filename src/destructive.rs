//! Shell-aware destructive command guard for agent pre-tool hooks.
//!
//! This is a guardrail, not a sandbox: agents can still obfuscate commands,
//! and hosts that do not run the hook are unprotected.

use regex::Regex;
use serde_json::Value;
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const MAX_PARSE_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestructiveHit {
    pub kind: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellEvent {
    Command(Vec<String>),
    EnterSubshell,
    ExitSubshell,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathRoot {
    Relative,
    UnixRoot,
    WindowsDrive(char),
    WindowsDriveRelative(char),
    WindowsRootRelative,
    Unc(String, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormPath {
    root: PathRoot,
    segments: Vec<String>,
    climbed_past_root: bool,
}

#[derive(Debug, Clone)]
enum EffectiveCwd {
    Known(NormPath),
    UnknownRelative(Vec<String>),
    Escaped,
}

fn drop_database_sql() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bDROP\s+DATABASE\b|\bDROP\s+SCHEMA\b[^;]*\bCASCADE\b").unwrap()
    })
}

/// Classify a shell command. `cwd` is the project directory used to decide
/// whether a recursive delete escapes the workspace.
pub fn classify_command(command: &str, cwd: Option<&Path>) -> Option<DestructiveHit> {
    classify_command_with_allow(command, cwd, &[])
}

/// Classify a shell command while suppressing rule kinds listed in `allow`
/// (case-insensitive, or `"all"` to allow every pre-tool rule).
pub fn classify_command_with_allow(
    command: &str,
    cwd: Option<&Path>,
    allow: &[String],
) -> Option<DestructiveHit> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    let project_root = parse_valid_project_root(cwd);
    let initial_cwd = match &project_root {
        Some(root) => EffectiveCwd::Known(root.clone()),
        None => EffectiveCwd::UnknownRelative(Vec::new()),
    };
    classify_script(command, project_root.as_ref(), initial_cwd, 0, allow)
}

fn is_allowed_kind(kind: &str, allow: &[String]) -> bool {
    allow.iter().any(|raw| {
        let entry = raw.trim();
        entry.eq_ignore_ascii_case("all")
            || entry.eq_ignore_ascii_case(kind)
            || (kind == "recursive-delete-outside-project"
                && entry.eq_ignore_ascii_case("recursive-delete"))
    })
}

/// Returns `true` if any simple command (including inside chains, subshells,
/// command substitutions, or `sh -c`) invokes `git` with one of `subcommands`.
pub fn command_invokes_git_subcommand(command: &str, subcommands: &[&str]) -> bool {
    script_invokes_git_subcommand(command, subcommands, 0)
}

fn script_invokes_git_subcommand(command: &str, subcommands: &[&str], depth: usize) -> bool {
    for argv in parse_shell_commands(command, depth) {
        let Some((exe, args)) = unwrap_shell_command(&argv) else {
            continue;
        };
        if exe == "git"
            && let Some((sub, _)) = git_subcommand_and_args(args)
            && subcommands.iter().any(|s| sub.eq_ignore_ascii_case(s))
        {
            return true;
        }
        if let Some(inline) = extract_inline_shell(&exe, args)
            && script_invokes_git_subcommand(inline, subcommands, depth + 1)
        {
            return true;
        }
    }
    false
}

fn classify_script(
    command: &str,
    project_root: Option<&NormPath>,
    mut effective_cwd: EffectiveCwd,
    depth: usize,
    allow: &[String],
) -> Option<DestructiveHit> {
    if depth > MAX_PARSE_DEPTH {
        return None;
    }
    let mut events = Vec::new();
    parse_shell_events(command, depth, &mut events);
    let mut cwd_stack = Vec::new();

    for event in events {
        match event {
            ShellEvent::EnterSubshell => cwd_stack.push(effective_cwd.clone()),
            ShellEvent::ExitSubshell => {
                if let Some(prev) = cwd_stack.pop() {
                    effective_cwd = prev;
                }
            }
            ShellEvent::Command(argv) => {
                let Some((exe, args)) = unwrap_shell_command(&argv) else {
                    continue;
                };
                if matches!(exe.as_str(), "cd" | "pushd" | "set-location" | "sl") {
                    effective_cwd = apply_cd(&exe, args, effective_cwd);
                    continue;
                }
                if let Some(inline) = extract_inline_shell(&exe, args) {
                    if let Some(hit) = classify_script(
                        inline,
                        project_root,
                        effective_cwd.clone(),
                        depth + 1,
                        allow,
                    ) {
                        return Some(hit);
                    }
                    continue;
                }
                if let Some(hit) =
                    classify_simple_command(&exe, args, project_root, &effective_cwd, allow)
                {
                    return Some(hit);
                }
            }
        }
    }
    None
}

fn classify_simple_command(
    exe: &str,
    args: &[String],
    project_root: Option<&NormPath>,
    effective_cwd: &EffectiveCwd,
    allow: &[String],
) -> Option<DestructiveHit> {
    match exe {
        "git" => classify_git(args),
        "rm" => classify_rm(args, project_root, effective_cwd),
        "remove-item" | "ri" | "del" | "erase" => {
            classify_powershell_remove(exe, args, project_root, effective_cwd)
        }
        "rd" | "rmdir" => classify_cmd_rmdir(args, project_root, effective_cwd),
        "prisma" => classify_prisma(args),
        "drizzle-kit" => classify_drizzle(args),
        "supabase" => classify_supabase(args),
        "dropdb" => Some(drop_database_hit()),
        "psql" | "mysql" | "mariadb" | "sqlite3" | "duckdb" => args
            .iter()
            .any(|arg| drop_database_sql().is_match(arg))
            .then(drop_database_hit),
        "terraform" | "tofu" => classify_terraform(args, allow),
        "kubectl" => classify_kubectl(args, allow),
        _ => None,
    }
    .filter(|hit| !is_allowed_kind(hit.kind, allow))
}

fn classify_git(args: &[String]) -> Option<DestructiveHit> {
    let (sub, rest) = git_subcommand_and_args(args)?;
    match sub {
        "reset" => rest
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "--hard")
            .then(|| {
                hit(
                    "git-reset-hard",
                    "Keenrule blocked `git reset --hard` because it discards uncommitted work. Re-run it yourself if this is intentional.",
                )
            }),
        "clean" => {
            let (mut force, mut dry_run) = (false, false);
            for arg in rest.iter().take_while(|a| a.as_str() != "--") {
                if arg == "--force" {
                    force = true;
                } else if arg == "--dry-run" {
                    dry_run = true;
                } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                    force |= arg.as_bytes()[1..].contains(&b'f');
                    dry_run |= arg.as_bytes()[1..].contains(&b'n');
                }
            }
            (force && !dry_run).then(|| {
                hit(
                    "git-clean",
                    "Keenrule blocked `git clean` because it deletes untracked files. Re-run it yourself if this is intentional.",
                )
            })
        }
        "push" => classify_git_push(rest),
        _ => None,
    }
}

const GIT_GLOBAL_VALUE_FLAGS: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
];

fn subcommand_and_args<'a>(
    args: &'a [String],
    value_flags: &[&str],
    accept_single_dash_help: bool,
) -> Option<(&'a str, &'a [String])> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--"
            || arg == "-h"
            || arg == "--help"
            || (accept_single_dash_help && arg == "-help")
        {
            return None;
        }
        if value_flags.contains(&arg) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            return Some((arg, &args[i + 1..]));
        }
    }
    None
}

fn git_subcommand_and_args(args: &[String]) -> Option<(&str, &[String])> {
    subcommand_and_args(args, GIT_GLOBAL_VALUE_FLAGS, false)
}

fn classify_git_push(args: &[String]) -> Option<DestructiveHit> {
    let (mut after_dd, mut skip_next) = (false, false);
    let (mut raw_force, mut force_with_lease) = (false, false);
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with("--") {
            if arg == "--force" {
                raw_force = true;
            } else if arg == "--force-with-lease"
                || arg.starts_with("--force-with-lease=")
                || arg == "--force-if-includes"
            {
                force_with_lease = true;
            } else {
                skip_next = matches!(
                    arg.as_str(),
                    "--push-option" | "--repo" | "--receive-pack" | "--exec"
                );
            }
        } else if !after_dd && arg.starts_with('-') && arg.len() > 1 {
            if arg == "-o" {
                skip_next = true;
            } else if !arg.starts_with("-o") && arg.as_bytes()[1..].contains(&b'f') {
                raw_force = true;
            }
        } else if arg.starts_with('+') && arg.len() > 1 {
            raw_force = true;
        }
    }
    if raw_force {
        Some(hit(
            "git-force-push",
            "Keenrule blocked a force push. Confirm the remote branch and ask a human before rewriting published history.",
        ))
    } else if force_with_lease {
        Some(hit(
            "git-force-with-lease",
            "Keenrule blocked `git push --force-with-lease` / `--force-if-includes`. Confirm the remote branch before rewriting history, or allow `git-force-with-lease` in `.keenrule.toml` `[pretool]`.",
        ))
    } else {
        None
    }
}

fn classify_rm(
    args: &[String],
    project_root: Option<&NormPath>,
    effective_cwd: &EffectiveCwd,
) -> Option<DestructiveHit> {
    let (mut after_dd, mut recursive, mut operands) = (false, false, Vec::new());
    for arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
        } else if !after_dd && arg.starts_with("--") {
            recursive |= arg == "--recursive";
        } else if !after_dd && arg.starts_with('-') && arg.len() > 1 {
            recursive |= arg.as_bytes()[1..].iter().any(|b| matches!(b, b'r' | b'R'));
        } else {
            operands.push(arg.as_str());
        }
    }
    (recursive
        && operands
            .iter()
            .any(|t| target_escapes_project(t, project_root, effective_cwd)))
    .then(recursive_delete_hit)
}

fn classify_powershell_remove(
    exe: &str,
    args: &[String],
    project_root: Option<&NormPath>,
    effective_cwd: &EffectiveCwd,
) -> Option<DestructiveHit> {
    let allow_cmd_switches = matches!(exe, "del" | "erase");
    let (mut after_dd, mut recursive, mut expect_path, mut skip_next) = (false, false, false, false);
    let mut operands = Vec::new();
    for arg in args {
        if expect_path {
            operands.push(arg.as_str());
            expect_path = false;
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && allow_cmd_switches {
            if arg.eq_ignore_ascii_case("/s") {
                recursive = true;
                continue;
            }
            if arg.eq_ignore_ascii_case("/q")
                || arg.eq_ignore_ascii_case("/f")
                || arg.eq_ignore_ascii_case("/p")
            {
                continue;
            }
        }
        if !after_dd && arg.starts_with('-') && arg.len() > 1 {
            let lower = arg.to_ascii_lowercase();
            if lower == "-r"
                || lower == "-recurse"
                || lower == "-recurse:$true"
                || (lower.starts_with("-rec") && "-recurse".starts_with(&lower))
            {
                recursive = true;
            } else if lower == "-path" || lower == "-literalpath" {
                expect_path = true;
            } else if let Some(val) =
                strip_prefix_ci(arg, "-path:").or_else(|| strip_prefix_ci(arg, "-literalpath:"))
            {
                operands.push(val);
            } else if matches!(
                lower.as_str(),
                "-include"
                    | "-exclude"
                    | "-filter"
                    | "-erroraction"
                    | "-ea"
                    | "-warningaction"
                    | "-wa"
                    | "-informationaction"
                    | "-outvariable"
                    | "-errorvariable"
                    | "-credential"
                    | "-stream"
            ) {
                skip_next = true;
            }
            continue;
        }
        operands.push(arg.as_str());
    }
    (recursive
        && operands
            .iter()
            .any(|t| target_escapes_project(t, project_root, effective_cwd)))
    .then(recursive_delete_hit)
}

fn classify_cmd_rmdir(
    args: &[String],
    project_root: Option<&NormPath>,
    effective_cwd: &EffectiveCwd,
) -> Option<DestructiveHit> {
    let mut recursive = false;
    let mut operands = Vec::new();
    for arg in args {
        if arg.eq_ignore_ascii_case("/s") {
            recursive = true;
        } else if !arg.eq_ignore_ascii_case("/q") && !(arg.starts_with('-') && arg.len() > 1) {
            operands.push(arg.as_str());
        }
    }
    (recursive
        && operands
            .iter()
            .any(|t| target_escapes_project(t, project_root, effective_cwd)))
    .then(recursive_delete_hit)
}

fn positional_args<'a>(args: &'a [String], value_flags: &[&str]) -> Vec<&'a str> {
    let (mut out, mut skip_next) = (Vec::new(), false);
    for arg in args {
        if skip_next {
            skip_next = false;
        } else if value_flags.contains(&arg.as_str()) {
            skip_next = true;
        } else if !arg.starts_with('-') {
            out.push(arg.as_str());
        }
    }
    out
}

fn has_flag(args: &[String], value_flags: &[&str], targets: &[&str]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if value_flags.contains(&arg) {
            i += 2;
            continue;
        }
        if targets.contains(&arg) {
            return true;
        }
        i += 1;
    }
    false
}

fn classify_prisma(args: &[String]) -> Option<DestructiveHit> {
    const VALUE_FLAGS: &[&str] = &["--schema", "--config", "--url"];
    if has_flag(args, VALUE_FLAGS, &["--help", "-h"]) {
        return None;
    }
    let pos = positional_args(args, VALUE_FLAGS);
    if matches!(pos.as_slice(), ["migrate", "reset", ..])
        || (matches!(pos.as_slice(), ["db", "push", ..])
            && has_flag(args, VALUE_FLAGS, &["--force-reset", "--accept-data-loss"]))
    {
        Some(schema_reset_hit())
    } else if matches!(pos.as_slice(), ["db", "push", ..])
        && !has_flag(args, VALUE_FLAGS, &["--dry-run"])
    {
        Some(schema_push_hit())
    } else {
        None
    }
}

fn classify_drizzle(args: &[String]) -> Option<DestructiveHit> {
    const VALUE_FLAGS: &[&str] = &["--config", "--dialect", "--schema", "--url", "--out"];
    if has_flag(args, VALUE_FLAGS, &["--help", "-h"]) {
        return None;
    }
    let pos = positional_args(args, VALUE_FLAGS);
    let is_push = matches!(
        pos.first().copied(),
        Some(p) if p == "push" || p.starts_with("push:")
    );
    if !is_push {
        return None;
    }
    if has_flag(args, VALUE_FLAGS, &["--force"]) {
        Some(schema_reset_hit())
    } else if !has_flag(args, VALUE_FLAGS, &["--dry-run"]) {
        Some(schema_push_hit())
    } else {
        None
    }
}

fn classify_supabase(args: &[String]) -> Option<DestructiveHit> {
    const VALUE_FLAGS: &[&str] = &[
        "--project-ref",
        "--workdir",
        "--db-url",
        "--dns-resolver",
        "--profile",
        "-p",
        "--password",
    ];
    if has_flag(args, VALUE_FLAGS, &["--help", "-h"]) {
        return None;
    }
    let pos = positional_args(args, VALUE_FLAGS);
    if matches!(pos.as_slice(), ["db", "reset", ..]) {
        Some(supabase_db_reset_hit())
    } else if matches!(pos.as_slice(), ["db", "push", ..]) {
        let is_dry_run = has_flag(args, VALUE_FLAGS, &["--dry-run"]);
        let targets_remote = has_flag(args, VALUE_FLAGS, &["--linked"])
            || args
                .iter()
                .take_while(|a| a.as_str() != "--")
                .any(|a| a == "--db-url" || a.starts_with("--db-url="));
        let is_local_only = has_flag(args, VALUE_FLAGS, &["--local"]) && !targets_remote;
        if is_dry_run || is_local_only {
            None
        } else {
            Some(supabase_db_push_hit())
        }
    } else {
        None
    }
}

fn schema_reset_hit() -> DestructiveHit {
    hit(
        "schema-reset",
        "Keenrule blocked a destructive schema/database reset or forced push. Confirm the target database with a human first.",
    )
}

fn schema_push_hit() -> DestructiveHit {
    hit(
        "schema-push",
        "Keenrule blocked an unforced ORM schema push (`prisma db push` / `drizzle-kit push`) because it modifies the target schema outside migrations. Confirm the target database with a human first, or allow `schema-push` in `.keenrule.toml` `[pretool]`.",
    )
}

fn supabase_db_reset_hit() -> DestructiveHit {
    hit(
        "supabase-db-reset",
        "Keenrule blocked `supabase db reset` because it wipes and recreates the database. Confirm the target database with a human first, or allow `supabase-db-reset` in `.keenrule.toml` `[pretool]`.",
    )
}

fn supabase_db_push_hit() -> DestructiveHit {
    hit(
        "supabase-db-push",
        "Keenrule blocked `supabase db push` because it applies pending migrations to a remote/linked database. Use `--local` or `--dry-run` to test safely, confirm the target database with a human first, or allow `supabase-db-push` in `.keenrule.toml` `[pretool]`.",
    )
}

fn drop_database_hit() -> DestructiveHit {
    hit(
        "drop-database",
        "Keenrule blocked a destructive database/schema drop command. Confirm the target database with a human first.",
    )
}

fn classify_terraform(args: &[String], allow: &[String]) -> Option<DestructiveHit> {
    let (sub, rest) = subcommand_and_args(args, &["-chdir", "--chdir"], true)?;
    let is_destroy = sub.eq_ignore_ascii_case("destroy");
    if !is_destroy && !sub.eq_ignore_ascii_case("apply") {
        return None;
    }
    let (mut has_destroy, mut has_auto_approve, mut skip_next) = (is_destroy, false, false);
    for arg in rest.iter().take_while(|a| a.as_str() != "--") {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-h" | "-help" | "--help") {
            return None;
        }
        if matches!(
            arg.as_str(),
            "-var"
                | "--var"
                | "-var-file"
                | "--var-file"
                | "-target"
                | "--target"
                | "-replace"
                | "--replace"
                | "-state"
                | "--state"
                | "-state-out"
                | "--state-out"
                | "-backup"
                | "--backup"
                | "-lock-timeout"
                | "--lock-timeout"
                | "-parallelism"
                | "--parallelism"
        ) {
            skip_next = true;
            continue;
        }
        if is_tf_bool_flag_true(arg, "destroy") {
            has_destroy = true;
        } else if is_tf_bool_flag_true(arg, "auto-approve") {
            has_auto_approve = true;
        }
    }
    if has_destroy && !is_allowed_kind("terraform-destroy", allow) {
        Some(terraform_destroy_hit())
    } else if has_auto_approve && !is_allowed_kind("terraform-auto-approve", allow) {
        Some(terraform_auto_approve_hit())
    } else {
        None
    }
}

/// Go `flag`/`pflag` (`strconv.ParseBool`) truthy values: `1`, `t`, `T`, `true`, `TRUE`, `True`.
fn is_go_bool_true(val: &str) -> bool {
    val == "1" || val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("t")
}

fn is_tf_bool_flag_true(arg: &str, name: &str) -> bool {
    let Some(rest) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
        return false;
    };
    let Some(after_name) = strip_prefix_ci(rest, name) else {
        return false;
    };
    after_name.is_empty() || after_name.strip_prefix('=').is_some_and(is_go_bool_true)
}

fn terraform_destroy_hit() -> DestructiveHit {
    hit(
        "terraform-destroy",
        "Keenrule blocked `terraform`/`tofu` destroy because it tears down managed infrastructure. Confirm the workspace and plan with a human first, or allow `terraform-destroy` in `.keenrule.toml` `[pretool]`.",
    )
}

fn terraform_auto_approve_hit() -> DestructiveHit {
    hit(
        "terraform-auto-approve",
        "Keenrule blocked `terraform`/`tofu apply|destroy -auto-approve` because it mutates infrastructure without interactive plan confirmation. Run `plan` or interactive `apply`/`destroy`, or allow `terraform-auto-approve` in `.keenrule.toml` `[pretool]`.",
    )
}

const KUBECTL_GLOBAL_VALUE_FLAGS: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--kubeconfig",
    "--cluster",
    "--user",
    "-s",
    "--server",
    "--token",
    "--as",
    "--as-group",
    "--as-uid",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--cache-dir",
    "--tls-server-name",
    "--request-timeout",
    "-v",
    "--v",
    "--vmodule",
    "--username",
    "--password",
];

const KUBECTL_DELETE_VALUE_FLAGS: &[&str] = &[
    "-f",
    "--filename",
    "-k",
    "--kustomize",
    "-l",
    "--selector",
    "--field-selector",
    "--cascade",
    "--grace-period",
    "--timeout",
    "-o",
    "--output",
    "--raw",
];

fn is_ns_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "namespace"
            | "namespaces"
            | "ns"
            | "namespace.v1"
            | "namespace.v1."
            | "namespaces.v1"
            | "namespaces.v1."
            | "ns.v1"
            | "ns.v1."
    )
}

fn classify_kubectl(args: &[String], allow: &[String]) -> Option<DestructiveHit> {
    let (sub, rest) = subcommand_and_args(args, KUBECTL_GLOBAL_VALUE_FLAGS, false)?;
    if !sub.eq_ignore_ascii_case("delete") {
        return None;
    }
    let (mut after_dd, mut skip_next, mut expect_dry_run, mut has_all) =
        (false, false, false, false);
    let mut dry_run: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
    for arg in rest {
        if expect_dry_run {
            dry_run = Some(arg.as_str());
            expect_dry_run = false;
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            if matches!(arg.as_str(), "-h" | "--help") {
                return None;
            }
            if arg == "--dry-run" {
                expect_dry_run = true;
            } else if let Some(val) = arg.strip_prefix("--dry-run=") {
                dry_run = Some(val);
            } else if arg == "--all" || arg.strip_prefix("--all=").is_some_and(is_go_bool_true) {
                has_all = true;
            } else if KUBECTL_GLOBAL_VALUE_FLAGS.contains(&arg.as_str())
                || KUBECTL_DELETE_VALUE_FLAGS.contains(&arg.as_str())
            {
                skip_next = true;
            }
            continue;
        }
        positionals.push(arg.as_str());
    }
    if dry_run.is_some_and(|v| v.eq_ignore_ascii_case("client") || v.eq_ignore_ascii_case("server"))
    {
        return None;
    }

    let first_is_ns = positionals
        .first()
        .is_some_and(|first| first.split(',').any(is_ns_kind));
    let any_slash_ns = positionals
        .iter()
        .any(|pos| pos.split_once('/').is_some_and(|(kind, _)| is_ns_kind(kind)));

    if (first_is_ns || any_slash_ns) && !is_allowed_kind("kubectl-delete-namespace", allow) {
        Some(hit(
            "kubectl-delete-namespace",
            "Keenrule blocked `kubectl delete namespace` because it deletes an entire Kubernetes namespace and all workloads inside it. Confirm the cluster/context with a human first, or allow `kubectl-delete-namespace` in `.keenrule.toml` `[pretool]`.",
        ))
    } else if has_all && !is_allowed_kind("kubectl-delete-all", allow) {
        Some(hit(
            "kubectl-delete-all",
            "Keenrule blocked `kubectl delete --all` because it deletes every matching resource in the target namespace. Confirm the cluster/context and namespace with a human first, or allow `kubectl-delete-all` in `.keenrule.toml` `[pretool]`.",
        ))
    } else {
        None
    }
}

fn recursive_delete_hit() -> DestructiveHit {
    hit(
        "recursive-delete-outside-project",
        "Keenrule blocked a recursive delete that targets a path outside the project (or a home/root path). Delete project files with a narrower path instead.",
    )
}

fn hit(kind: &'static str, reason: &str) -> DestructiveHit {
    DestructiveHit {
        kind,
        reason: format!(
            "{reason} Pattern matching is a guardrail, not a sandbox: obfuscated commands can still slip through."
        ),
    }
}

fn apply_cd(exe: &str, args: &[String], current: EffectiveCwd) -> EffectiveCwd {
    let mut after_dd = false;
    let target = args.iter().find(|arg| {
        if !after_dd && arg.as_str() == "--" {
            after_dd = true;
            return false;
        }
        after_dd
            || arg.as_str() == "-"
            || !arg.starts_with('-')
            || !(matches!(arg.as_str(), "-L" | "-P" | "-e" | "-@")
                || (exe == "pushd" && arg.as_str() == "-n")
                || arg.eq_ignore_ascii_case("-path")
                || arg.eq_ignore_ascii_case("-literalpath"))
    });
    let Some(dir) = target.map(String::as_str) else {
        return EffectiveCwd::Escaped;
    };
    if dir.trim().is_empty() || dir == "-" || has_home_or_env_expansion(dir) {
        return EffectiveCwd::Escaped;
    }
    let stripped = strip_verbatim_prefix(dir);
    let (root, raw_segs) = split_root_and_raw_segments(&stripped);
    match root {
        PathRoot::UnixRoot | PathRoot::WindowsDrive(_) | PathRoot::Unc(_, _) => {
            EffectiveCwd::Known(resolve_componentwise(root, &[], &raw_segs))
        }
        PathRoot::WindowsDriveRelative(_) | PathRoot::WindowsRootRelative => EffectiveCwd::Escaped,
        PathRoot::Relative => match current {
            EffectiveCwd::Known(base) => {
                EffectiveCwd::Known(resolve_componentwise(base.root, &base.segments, &raw_segs))
            }
            EffectiveCwd::UnknownRelative(mut rel) => {
                for seg in raw_segs {
                    if seg == ".." {
                        if rel.pop().is_none() {
                            return EffectiveCwd::Escaped;
                        }
                    } else if seg != "." {
                        rel.push(seg.to_string());
                    }
                }
                EffectiveCwd::UnknownRelative(rel)
            }
            EffectiveCwd::Escaped => EffectiveCwd::Escaped,
        },
    }
}

fn parse_valid_project_root(cwd: Option<&Path>) -> Option<NormPath> {
    let cwd = cwd?;
    let raw = cwd.to_string_lossy();
    if raw.trim().is_empty() {
        return None;
    }
    let resolved = if let Ok(canon) = fs::canonicalize(cwd) {
        let canon_str = canon.to_string_lossy();
        let stripped = strip_verbatim_prefix(&canon_str);
        let (root, raw_segs) = split_root_and_raw_segments(&stripped);
        resolve_lexical(root, &raw_segs)
    } else {
        let stripped = strip_verbatim_prefix(&raw);
        let (root, raw_segs) = split_root_and_raw_segments(&stripped);
        if root == PathRoot::Relative {
            return None;
        }
        resolve_componentwise(root, &[], &raw_segs)
    };
    if resolved.is_root()
        || matches!(
            resolved.root,
            PathRoot::Relative | PathRoot::WindowsDriveRelative(_) | PathRoot::WindowsRootRelative
        )
    {
        return None;
    }
    Some(resolved)
}

fn target_escapes_project(
    raw: &str,
    project_root: Option<&NormPath>,
    effective_cwd: &EffectiveCwd,
) -> bool {
    if raw.trim().is_empty() || has_home_or_env_expansion(raw) {
        return true;
    }
    let stripped = strip_verbatim_prefix(raw);
    let (raw_root, raw_segs) = split_root_and_raw_segments(&stripped);
    if matches!(
        raw_root,
        PathRoot::WindowsDriveRelative(_) | PathRoot::WindowsRootRelative
    ) {
        return true;
    }
    let Some(root) = project_root else {
        if raw_root != PathRoot::Relative
            || raw_segs.contains(&"..")
            || !matches!(effective_cwd, EffectiveCwd::UnknownRelative(_))
        {
            return true;
        }
        return resolve_lexical(PathRoot::Relative, &raw_segs)
            .segments
            .is_empty();
    };
    let resolved = if raw_root != PathRoot::Relative {
        resolve_componentwise(raw_root, &[], &raw_segs)
    } else {
        let EffectiveCwd::Known(cwd_base) = effective_cwd else {
            return true;
        };
        resolve_componentwise(cwd_base.root.clone(), &cwd_base.segments, &raw_segs)
    };
    resolved.climbed_past_root || resolved.is_root() || !resolved.is_strictly_within(root)
}

impl NormPath {
    fn is_root(&self) -> bool {
        match &self.root {
            PathRoot::UnixRoot
            | PathRoot::WindowsDrive(_)
            | PathRoot::WindowsRootRelative
            | PathRoot::Unc(_, _) => self.segments.is_empty(),
            PathRoot::WindowsDriveRelative(_) => true,
            PathRoot::Relative => false,
        }
    }

    fn is_strictly_within(&self, base: &NormPath) -> bool {
        if self.root != base.root || self.segments.len() <= base.segments.len() {
            return false;
        }
        let ci = matches!(self.root, PathRoot::WindowsDrive(_) | PathRoot::Unc(_, _));
        base.segments
            .iter()
            .zip(self.segments.iter())
            .all(|(b, s)| if ci { b.eq_ignore_ascii_case(s) } else { b == s })
    }

    fn to_native_pathbuf(&self) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            if self.root != PathRoot::UnixRoot {
                return None;
            }
            let mut p = PathBuf::from("/");
            p.extend(&self.segments);
            Some(p)
        }
        #[cfg(windows)]
        {
            let mut p = match &self.root {
                PathRoot::WindowsDrive(d) => PathBuf::from(format!("{}:\\", d.to_ascii_uppercase())),
                PathRoot::Unc(server, share) => PathBuf::from(format!(r"\\{server}\{share}")),
                _ => return None,
            };
            p.extend(&self.segments);
            Some(p)
        }
    }
}

fn canonicalize_if_native_exists(path: &mut NormPath) {
    let Some(native) = path.to_native_pathbuf() else {
        return;
    };
    if let Ok(canon) = fs::canonicalize(native) {
        let canon_str = canon.to_string_lossy();
        let stripped = strip_verbatim_prefix(&canon_str);
        let (root, raw_segs) = split_root_and_raw_segments(&stripped);
        let norm = resolve_lexical(root, &raw_segs);
        path.root = norm.root;
        path.segments = norm.segments;
    }
}

fn resolve_lexical(root: PathRoot, raw_segs: &[&str]) -> NormPath {
    let (mut segments, mut climbed_past_root) = (Vec::<String>::new(), false);
    for &seg in raw_segs {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segments.last().is_some_and(|s| s != "..") {
                segments.pop();
            } else if root == PathRoot::Relative {
                segments.push("..".to_string());
            } else {
                climbed_past_root = true;
            }
        } else {
            segments.push(seg.to_string());
        }
    }
    NormPath {
        root,
        segments,
        climbed_past_root,
    }
}

fn resolve_componentwise(root: PathRoot, initial: &[String], extra: &[&str]) -> NormPath {
    let mut cur = NormPath {
        root,
        segments: initial.to_vec(),
        climbed_past_root: false,
    };
    canonicalize_if_native_exists(&mut cur);
    for &seg in extra {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            canonicalize_if_native_exists(&mut cur);
            if cur.segments.pop().is_none() {
                cur.climbed_past_root = true;
            }
        } else {
            cur.segments.push(seg.to_string());
            canonicalize_if_native_exists(&mut cur);
        }
    }
    cur
}

fn strip_verbatim_prefix(raw: &str) -> Cow<'_, str> {
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
    {
        if rest.len() >= 4
            && rest.as_bytes()[..3].eq_ignore_ascii_case(b"unc")
            && matches!(rest.as_bytes()[3], b'\\' | b'/')
        {
            return Cow::Owned(format!(r"\\{}", &rest[4..]));
        }
        return Cow::Borrowed(rest);
    }
    Cow::Borrowed(raw)
}

fn split_root_and_raw_segments(path: &str) -> (PathRoot, Vec<&str>) {
    if let Some(rest) = path.strip_prefix(r"\\") {
        let mut parts = rest.split(['\\', '/']).filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            return (
                PathRoot::Unc(server.to_ascii_lowercase(), share.to_ascii_lowercase()),
                parts.collect(),
            );
        }
        return (PathRoot::WindowsRootRelative, Vec::new());
    }
    let bytes = path.as_bytes();
    let (root, rest) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        if matches!(bytes.get(2), Some(b'/') | Some(b'\\')) {
            (PathRoot::WindowsDrive(drive), &path[3..])
        } else {
            (PathRoot::WindowsDriveRelative(drive), &path[2..])
        }
    } else if let Some(rest) = path.strip_prefix('/') {
        (PathRoot::UnixRoot, rest)
    } else if let Some(rest) = path.strip_prefix('\\') {
        (PathRoot::WindowsRootRelative, rest)
    } else {
        (PathRoot::Relative, path)
    };
    (
        root,
        rest.split(['/', '\\']).filter(|s| !s.is_empty()).collect(),
    )
}

fn has_home_or_env_expansion(raw: &str) -> bool {
    if raw.starts_with('~') {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    [
        "%userprofile%",
        "%homedrive%",
        "%homepath%",
        "${home}",
        "${userprofile}",
        "${env:home}",
        "${env:userprofile}",
    ]
    .iter()
    .any(|n| lower.contains(n))
        || [
            "$home",
            "${home:",
            "${home/",
            "$userprofile",
            "${userprofile:",
            "$env:home",
            "$env:userprofile",
        ]
        .iter()
        .any(|p| contains_var_reference(&lower, p))
}

fn contains_var_reference(haystack: &str, var: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(var) {
        let end = start + pos + var.len();
        if !haystack
            .as_bytes()
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return true;
        }
        start = end;
    }
    false
}

struct ShellParser<'a> {
    out: &'a mut Vec<ShellEvent>,
    args: Vec<String>,
    subst_events: Vec<ShellEvent>,
    current: String,
    in_token: bool,
    skip_next_word: bool,
}

impl ShellParser<'_> {
    fn flush_token(&mut self) {
        if self.in_token {
            if self.skip_next_word {
                self.skip_next_word = false;
                self.current.clear();
            } else {
                self.args.push(std::mem::take(&mut self.current));
            }
            self.in_token = false;
        }
    }

    fn flush_command(&mut self) {
        self.flush_token();
        self.skip_next_word = false;
        self.out.append(&mut self.subst_events);
        if !self.args.is_empty() {
            self.out
                .push(ShellEvent::Command(std::mem::take(&mut self.args)));
        }
    }

    fn record_subst(&mut self, inner: &str, depth: usize) {
        if depth < MAX_PARSE_DEPTH && !inner.trim().is_empty() {
            self.subst_events.push(ShellEvent::EnterSubshell);
            parse_shell_events(inner, depth + 1, &mut self.subst_events);
            self.subst_events.push(ShellEvent::ExitSubshell);
        }
    }
}

pub(crate) fn parse_shell_commands(command: &str, depth: usize) -> Vec<Vec<String>> {
    if depth > MAX_PARSE_DEPTH {
        return Vec::new();
    }
    let mut events = Vec::new();
    parse_shell_events(command, depth, &mut events);
    events
        .into_iter()
        .filter_map(|event| match event {
            ShellEvent::Command(argv) => Some(argv),
            ShellEvent::EnterSubshell | ShellEvent::ExitSubshell => None,
        })
        .collect()
}

fn parse_shell_events(input: &str, depth: usize, out: &mut Vec<ShellEvent>) {
    let mut p = ShellParser {
        out,
        args: Vec::new(),
        subst_events: Vec::new(),
        current: String::new(),
        in_token: false,
        skip_next_word: false,
    };
    let (mut subshell_depth, mut i) = (0usize, 0usize);

    while i < input.len() {
        let rest = &input[i..];
        let ch = rest.chars().next().unwrap();
        match ch {
            ' ' | '\t' => {
                p.flush_token();
                i += 1;
            }
            '\n' | '\r' | ';' => {
                p.flush_command();
                i += 1;
            }
            '#' if !p.in_token => match rest.find('\n') {
                Some(nl) => i += nl,
                None => break,
            },
            '|' => {
                p.flush_command();
                i += if rest.starts_with("||") || rest.starts_with("|&") {
                    2
                } else {
                    1
                };
            }
            '&' if rest.starts_with("&>") => {
                p.flush_token();
                i += if rest.starts_with("&>>") { 3 } else { 2 };
                p.skip_next_word = true;
            }
            '&' => {
                p.flush_command();
                i += if rest.starts_with("&&") { 2 } else { 1 };
            }
            '>' | '<' => {
                if p.in_token
                    && !p.current.is_empty()
                    && p.current.bytes().all(|b| b.is_ascii_digit())
                {
                    p.current.clear();
                    p.in_token = false;
                } else {
                    p.flush_token();
                }
                if rest.starts_with("<<<") || rest.starts_with("<<-") {
                    i += 3;
                    p.skip_next_word = true;
                } else if rest.starts_with(">>")
                    || rest.starts_with(">|")
                    || rest.starts_with("<>")
                    || rest.starts_with("<<")
                {
                    i += 2;
                    p.skip_next_word = true;
                } else if rest.starts_with(">&") || rest.starts_with("<&") {
                    i += 2;
                    let after = &input[i..];
                    if after.starts_with('-') {
                        i += 1;
                    } else if after.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                        while i < input.len() && input.as_bytes()[i].is_ascii_digit() {
                            i += 1;
                        }
                    } else {
                        p.skip_next_word = true;
                    }
                } else {
                    i += 1;
                    p.skip_next_word = true;
                }
            }
            '(' if !p.in_token && p.args.is_empty() => {
                p.out.push(ShellEvent::EnterSubshell);
                subshell_depth += 1;
                i += 1;
            }
            ')' if subshell_depth > 0 => {
                p.flush_command();
                p.out.push(ShellEvent::ExitSubshell);
                subshell_depth -= 1;
                i += 1;
            }
            '\'' => {
                p.in_token = true;
                i += 1;
                while i < input.len() {
                    let c = input[i..].chars().next().unwrap();
                    i += c.len_utf8();
                    if c == '\'' {
                        break;
                    }
                    p.current.push(c);
                }
            }
            '"' => {
                p.in_token = true;
                i += 1;
                while i < input.len() {
                    let drest = &input[i..];
                    let c = drest.chars().next().unwrap();
                    if c == '"' {
                        i += 1;
                        break;
                    }
                    if c == '\\' {
                        let after = &input[i + 1..];
                        if after.starts_with('\n') {
                            i += 2;
                        } else if after.starts_with("\r\n") {
                            i += 3;
                        } else if let Some(next) = after.chars().next()
                            && matches!(next, '"' | '\\' | '$' | '`')
                        {
                            p.current.push(next);
                            i += 2;
                        } else {
                            p.current.push('\\');
                            i += 1;
                        }
                    } else if c == '$' && drest.starts_with("$(") {
                        let (inner, next_i) = extract_command_subst(input, i + 2, 0);
                        p.record_subst(inner, depth);
                        p.current.push_str("$()");
                        i = next_i;
                    } else if c == '`' {
                        let (inner, next_i) = extract_backtick_subst(input, i + 1);
                        p.record_subst(inner, depth);
                        p.current.push_str("$()");
                        i = next_i;
                    } else {
                        p.current.push(c);
                        i += c.len_utf8();
                    }
                }
            }
            '$' if rest.starts_with("$(") => {
                p.in_token = true;
                let (inner, next_i) = extract_command_subst(input, i + 2, 0);
                p.record_subst(inner, depth);
                p.current.push_str("$()");
                i = next_i;
            }
            '`' => {
                p.in_token = true;
                let (inner, next_i) = extract_backtick_subst(input, i + 1);
                p.record_subst(inner, depth);
                p.current.push_str("$()");
                i = next_i;
            }
            '\\' => {
                let after = &input[i + 1..];
                if after.starts_with('\n') {
                    i += 2;
                    continue;
                }
                if after.starts_with("\r\n") {
                    i += 3;
                    continue;
                }
                p.in_token = true;
                let Some(next) = after.chars().next() else {
                    p.current.push('\\');
                    i += 1;
                    continue;
                };
                if is_windows_drive_colon(&p.current) {
                    p.current.push('\\');
                    i += 1;
                } else if next == '\\' && p.current.is_empty() {
                    p.current.push_str(r"\\");
                    i += 2;
                } else if matches!(
                    next,
                    ' ' | '\t' | ';' | '&' | '|' | '(' | ')' | '\'' | '"' | '`' | '$' | '<' | '>' | '/'
                ) || (p.args.is_empty()
                    && !looks_like_windows_path_prefix(&p.current)
                    && next != '\\')
                {
                    p.current.push(next);
                    i += 1 + next.len_utf8();
                } else {
                    p.current.push('\\');
                    i += 1;
                }
            }
            _ => {
                p.in_token = true;
                p.current.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    p.flush_command();
}

fn extract_command_subst(input: &str, start: usize, depth: usize) -> (&str, usize) {
    let (mut i, mut paren_depth, mut in_single, mut in_double) = (start, 1usize, false, false);
    while i < input.len() {
        let rest = &input[i..];
        let ch = rest.chars().next().unwrap();
        if in_single {
            in_single = ch != '\'';
            i += ch.len_utf8();
        } else if in_double {
            if ch == '\\' {
                i += 1 + input[i + 1..].chars().next().map_or(0, char::len_utf8);
            } else if ch == '"' {
                in_double = false;
                i += 1;
            } else if ch == '$' && rest.starts_with("$(") && depth < MAX_PARSE_DEPTH {
                i = extract_command_subst(input, i + 2, depth + 1).1;
            } else {
                i += ch.len_utf8();
            }
        } else if ch == '\\' {
            i += 1 + input[i + 1..].chars().next().map_or(0, char::len_utf8);
        } else if ch == '\'' {
            in_single = true;
            i += 1;
        } else if ch == '"' {
            in_double = true;
            i += 1;
        } else if ch == '$' && rest.starts_with("$(") && depth < MAX_PARSE_DEPTH {
            i = extract_command_subst(input, i + 2, depth + 1).1;
        } else if ch == '(' {
            paren_depth += 1;
            i += 1;
        } else if ch == ')' {
            paren_depth -= 1;
            if paren_depth == 0 {
                return (&input[start..i], i + 1);
            }
            i += 1;
        } else {
            i += ch.len_utf8();
        }
    }
    (&input[start..], input.len())
}

fn extract_backtick_subst(input: &str, start: usize) -> (&str, usize) {
    let (mut i, mut in_single) = (start, false);
    while i < input.len() {
        let ch = input[i..].chars().next().unwrap();
        if in_single {
            in_single = ch != '\'';
            i += ch.len_utf8();
        } else if ch == '\\' {
            i += 1 + input[i + 1..].chars().next().map_or(0, char::len_utf8);
        } else if ch == '\'' {
            in_single = true;
            i += 1;
        } else if ch == '`' {
            return (&input[start..i], i + 1);
        } else {
            i += ch.len_utf8();
        }
    }
    (&input[start..], input.len())
}

fn is_windows_drive_colon(token: &str) -> bool {
    let trimmed = token
        .strip_prefix(r"\\?\")
        .or_else(|| token.strip_prefix("//?/"))
        .unwrap_or(token);
    let b = trimmed.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn looks_like_windows_path_prefix(token: &str) -> bool {
    token == "."
        || token == ".."
        || token.starts_with('\\')
        || (token.len() >= 2
            && token.as_bytes()[0].is_ascii_alphabetic()
            && token.as_bytes()[1] == b':')
        || token.contains('\\')
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalize_exe(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat"] {
        if let Some(stripped) = base.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            return stripped.to_string();
        }
    }
    base
}

fn strip_npm_version(exe: &str) -> String {
    match exe.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((pos, _)) => exe[..pos].to_string(),
        None => exe.to_string(),
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (bytes, pbytes) = (s.as_bytes(), prefix.as_bytes());
    (bytes.len() >= pbytes.len() && bytes[..pbytes.len()].eq_ignore_ascii_case(pbytes))
        .then(|| &s[pbytes.len()..])
}

fn skip_wrapper_flags(argv: &[String], i: &mut usize, value_flags: &[&str]) {
    while *i < argv.len() {
        let arg = argv[*i].as_str();
        if arg == "--" {
            *i += 1;
            break;
        }
        if value_flags.contains(&arg) {
            *i += 2;
        } else if arg.starts_with('-') {
            *i += 1;
        } else {
            break;
        }
    }
}

pub(crate) fn unwrap_shell_command(argv: &[String]) -> Option<(String, &[String])> {
    let mut i = 0;
    while i < argv.len() {
        let tok = argv[i].as_str();
        if matches!(tok, "{" | "!" | "if" | "then" | "elif" | "else" | "do")
            || is_env_assignment(tok)
        {
            i += 1;
            continue;
        }
        let exe = normalize_exe(tok);
        match exe.as_str() {
            "time" => {
                i += 1;
                skip_wrapper_flags(argv, &mut i, &["-f", "--format", "-o", "--output"]);
            }
            "sudo" => {
                i += 1;
                skip_wrapper_flags(
                    argv,
                    &mut i,
                    &[
                        "-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U", "--user",
                        "--group", "--chdir", "--host", "--prompt", "--role", "--type",
                        "--command-timeout", "--other-user", "--close-from",
                    ],
                );
            }
            "env" => {
                i += 1;
                skip_wrapper_flags(
                    argv,
                    &mut i,
                    &["-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0"],
                );
            }
            "command" => {
                i += 1;
                while i < argv.len() {
                    match argv[i].as_str() {
                        "--" => {
                            i += 1;
                            break;
                        }
                        "-v" | "-V" => return None,
                        a if a.starts_with('-') => i += 1,
                        _ => break,
                    }
                }
            }
            "nohup" => {
                i += 1;
                if argv.get(i).is_some_and(|a| a == "--") {
                    i += 1;
                }
            }
            "exec" => {
                i += 1;
                skip_wrapper_flags(argv, &mut i, &["-a"]);
            }
            "npx" | "pnpx" | "bunx" => {
                i += 1;
                skip_wrapper_flags(argv, &mut i, &["-p", "--package", "-c", "--call", "--userconfig"]);
                return (i < argv.len())
                    .then(|| (strip_npm_version(&normalize_exe(&argv[i])), &argv[i + 1..]));
            }
            "npm" | "pnpm" | "yarn" | "bun" => {
                let mut j = i + 1;
                while j < argv.len() && argv[j].starts_with('-') {
                    j += 1;
                }
                if let Some(sub) = argv.get(j).map(String::as_str) {
                    if matches!(sub, "exec" | "dlx" | "x") {
                        j += 1;
                        skip_wrapper_flags(argv, &mut j, &[]);
                        if j < argv.len() {
                            return Some((
                                strip_npm_version(&normalize_exe(&argv[j])),
                                &argv[j + 1..],
                            ));
                        }
                    } else if matches!(sub, "prisma" | "drizzle-kit" | "supabase") {
                        return Some((sub.to_string(), &argv[j + 1..]));
                    }
                }
                return Some((exe, &argv[i + 1..]));
            }
            _ => return Some((exe, &argv[i + 1..])),
        }
    }
    None
}

pub(crate) fn extract_inline_shell<'a>(exe: &str, args: &'a [String]) -> Option<&'a str> {
    match exe {
        "sh" | "bash" | "zsh" | "dash" | "ksh" => {
            for (idx, arg) in args.iter().enumerate() {
                if arg == "--" || !arg.starts_with('-') || arg.len() <= 1 {
                    break;
                }
                if arg == "-c" || (!arg.starts_with("--") && arg.as_bytes()[1..].contains(&b'c')) {
                    return args.get(idx + 1).map(String::as_str);
                }
            }
            None
        }
        "pwsh" | "powershell" => args
            .iter()
            .position(|a| a.eq_ignore_ascii_case("-c") || a.eq_ignore_ascii_case("-command"))
            .and_then(|idx| args.get(idx + 1).map(String::as_str)),
        "cmd" => args
            .iter()
            .position(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"))
            .and_then(|idx| args.get(idx + 1).map(String::as_str)),
        _ => None,
    }
}

fn is_shell_tool_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "cmd" | "sh" | "zsh" | "pwsh" | "exec")
        || lower.contains("bash")
        || lower.contains("shell")
        || lower.contains("terminal")
        || lower.contains("command")
        || lower.contains("powershell")
}

fn command_from_args_value(args: &Value) -> Option<String> {
    if let Some(raw) = args.as_str() {
        let parsed: Value = serde_json::from_str(raw).ok()?;
        return command_from_args_object(&parsed);
    }
    command_from_args_object(args)
}

fn command_from_args_object(obj: &Value) -> Option<String> {
    for key in ["command", "cmd", "script"] {
        if let Some(cmd) = obj.get(key).and_then(Value::as_str)
            && !cmd.trim().is_empty()
        {
            return Some(cmd.to_string());
        }
    }
    None
}

/// Extract a shell command from common agent hook payloads.
pub fn command_from_hook_payload(stdin_json: &str) -> Option<String> {
    let value: Value = serde_json::from_str(stdin_json).ok()?;
    if let Some(tool_name) = value
        .get("tool_name")
        .or_else(|| value.get("toolName"))
        .and_then(Value::as_str)
    {
        let trimmed = tool_name.trim();
        if !trimmed.is_empty() && !is_shell_tool_name(trimmed) {
            return None;
        }
    }
    for pointer in [
        "/toolInput/command",
        "/tool_input/command",
        "/toolInput/cmd",
        "/tool_input/cmd",
        "/toolInput/script",
        "/tool_input/script",
        "/command",
        "/cmd",
    ] {
        if let Some(cmd) = value.pointer(pointer).and_then(Value::as_str)
            && !cmd.trim().is_empty()
        {
            return Some(cmd.to_string());
        }
    }
    value
        .get("toolArgs")
        .or_else(|| value.get("tool_args"))
        .and_then(command_from_args_value)
}

/// Extract the workspace/working directory from common agent hook payloads,
/// ignoring empty or whitespace-only values.
pub fn cwd_from_hook_payload(stdin_json: &str) -> Option<PathBuf> {
    let value: Value = serde_json::from_str(stdin_json).ok()?;
    for pointer in [
        "/cwd",
        "/workspace_roots/0",
        "/workspaceRoots/0",
        "/workspaceRoot",
        "/project_dir",
        "/working_directory",
    ] {
        if let Some(raw) = value.pointer(pointer).and_then(Value::as_str)
            && !raw.trim().is_empty()
        {
            return Some(PathBuf::from(raw));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn flags_destructive_git_and_schema_commands() {
        for (cmd, expected) in [
            ("git reset --hard HEAD~1", "git-reset-hard"),
            ("git -C repo reset --hard", "git-reset-hard"),
            ("git.exe -c core.autocrlf=false reset --hard", "git-reset-hard"),
            ("git clean -fd", "git-clean"),
            ("git clean -df", "git-clean"),
            ("git clean --force -x", "git-clean"),
            ("git push --force origin main", "git-force-push"),
            ("git push --force-with-lease origin main", "git-force-with-lease"),
            ("git push --force-if-includes origin main", "git-force-with-lease"),
            ("git push --force-with-lease --force origin main", "git-force-push"),
            ("git push --force-with-lease origin +main", "git-force-push"),
            ("git push -fu origin main", "git-force-push"),
            ("git push origin +main", "git-force-push"),
            ("git push origin +HEAD:main", "git-force-push"),
            ("supabase db reset", "supabase-db-reset"),
            ("supabase --project-ref abc123 db reset", "supabase-db-reset"),
            ("supabase db reset --password --help", "supabase-db-reset"),
            ("supabase db push", "supabase-db-push"),
            ("supabase db push --linked", "supabase-db-push"),
            ("supabase db push --linked --local", "supabase-db-push"),
            ("supabase db push --db-url=postgres://prod --local", "supabase-db-push"),
            ("supabase db push --password secret", "supabase-db-push"),
            ("supabase db push --password --local", "supabase-db-push"),
            ("prisma db push", "schema-push"),
            ("npx prisma db push", "schema-push"),
            ("npx drizzle-kit push", "schema-push"),
            ("drizzle-kit push:pg", "schema-push"),
            ("prisma db push --schema=x --force-reset", "schema-reset"),
            ("npx prisma db push --accept-data-loss", "schema-reset"),
            ("prisma migrate reset --force", "schema-reset"),
            ("prisma migrate reset --schema -h", "schema-reset"),
            ("drizzle-kit --force push", "schema-reset"),
            ("dropdb prod", "drop-database"),
            (r#"psql -c "DROP DATABASE prod""#, "drop-database"),
            (r#"psql -c "DROP SCHEMA public CASCADE;""#, "drop-database"),
            (r#"mysql -e "DROP DATABASE app""#, "drop-database"),
        ] {
            assert_eq!(
                classify_command(cmd, None)
                    .unwrap_or_else(|| panic!("expected hit for: {cmd}"))
                    .kind,
                expected,
                "cmd: {cmd}"
            );
        }
        assert_eq!(
            classify_command("rm -r /tmp/outside", Some(Path::new("/tmp/keenrule-project")))
                .expect("Unix absolute delete outside the project must be flagged on every OS")
                .kind,
            "recursive-delete-outside-project"
        );
        for benign in [
            "git status",
            "git push origin main",
            "git push origin main && rm -f tmp.log",
            "git clean -n",
            "git clean --dry-run -fd",
            r#"git commit -m "fix git clean""#,
            r#"rg "DROP DATABASE" src/"#,
            "echo 'git reset --hard && rm -rf /'",
            "prisma db push --help",
            "prisma db push -h",
            "prisma db push --dry-run",
            "drizzle-kit push --help",
            "drizzle-kit push -h",
            "drizzle-kit push --dry-run",
            "drizzle-kit generate --name push",
            "supabase db push --dry-run",
            "supabase db push --local",
            "supabase db push --help",
            "supabase db push -h",
        ] {
            assert!(
                classify_command(benign, None).is_none(),
                "unexpected hit for: {benign}"
            );
        }
    }

    #[test]
    fn allows_recursive_delete_inside_project_but_flags_escape() {
        let cwd = Path::new("/tmp/keenrule-project");
        for safe in [
            "rm -rf node_modules",
            "rm -rf /tmp/keenrule-project/dist",
            "/bin/rm -rf dist",
            "cat /etc/hosts && rm -rf dist",
            "rm -rf dist >/dev/null 2>&1",
            "cd sub && rm -rf dist",
            "(cd .. && pwd) && rm -rf dist",
        ] {
            assert!(
                classify_command(safe, Some(cwd)).is_none(),
                "expected safe: {safe}"
            );
        }
        for escape in [
            "rm -rf /",
            "rm --recursive --force /",
            "rm -f -r /",
            "rm /out -rf",
            "rm --no-preserve-root -rf /",
            "sudo -u root /bin/rm -rf /etc",
            "rm -rf ../outside",
            "rm -rf ./../out",
            "rm -rf a/../../out",
            "rm -rf /tmp/keenrule-project/../*",
            "cd .. && rm -rf target",
            "rm -rf $HOME",
            "rm -rf ${HOME}/data",
            "rm -rf ~user/dir",
            "echo $(rm -rf /)",
            "echo `rm -rf /etc`",
        ] {
            assert_eq!(
                classify_command(escape, Some(cwd))
                    .unwrap_or_else(|| panic!("expected escape hit for: {escape}"))
                    .kind,
                "recursive-delete-outside-project",
                "cmd: {escape}"
            );
        }
    }

    #[test]
    fn handles_missing_empty_and_root_cwd_safely() {
        for bad_cwd in [
            None,
            Some(Path::new("")),
            Some(Path::new("   ")),
            Some(Path::new("/")),
            Some(Path::new(r"C:\")),
        ] {
            for cmd in [
                r#"rm -rf "/""#,
                r#"rm -rf "/etc""#,
                r#"rm -rf "~""#,
                "rm -rf $HOME",
                "rm -rf ./../out",
                "rm -rf a/../../out",
                r"Remove-Item -Recurse C:\repo\dist",
                r"Remove-Item -Recurse \\server\share\dir",
            ] {
                assert_eq!(
                    classify_command(cmd, bad_cwd)
                        .unwrap_or_else(|| panic!("expected hit for `{cmd}` with cwd={bad_cwd:?}"))
                        .kind,
                    "recursive-delete-outside-project"
                );
            }
            assert!(classify_command("rm -rf dist", bad_cwd).is_none());
        }
    }

    #[test]
    fn handles_windows_powershell_and_cmd_recursive_deletes() {
        let win_cwd = Path::new(r"C:\repo");
        for safe in [
            r"Remove-Item -Recurse C:\repo\dist",
            r"Remove-Item -Recurse \\?\C:\repo\dist",
            r"rd /s /q C:\repo\build",
            "rmdir empty_dir",
        ] {
            assert!(classify_command(safe, Some(win_cwd)).is_none(), "cmd: {safe}");
        }
        for escape in [
            r"Remove-Item -Recurse D:\",
            r"Remove-Item -Recurse C:\outside",
            r"Remove-Item -Recurse ..\out",
            r"Remove-Item -Recurse $env:USERPROFILE\Desktop",
            r"Remove-Item -Recurse %USERPROFILE%\Desktop",
            r"rd /s /q ..\out",
            r"rmdir /S /Q C:\Windows",
        ] {
            assert_eq!(
                classify_command(escape, Some(win_cwd))
                    .unwrap_or_else(|| panic!("expected Windows hit for: {escape}"))
                    .kind,
                "recursive-delete-outside-project",
                "cmd: {escape}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn flags_recursive_delete_through_symlink_ancestor() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("keenrule-dest-sym-{}", std::process::id()));
        let proj = base.join("proj");
        let outside = base.join("outside");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, proj.join("escape")).unwrap();

        let hit = classify_command("rm -rf escape/sub", Some(&proj));
        let _ = fs::remove_dir_all(base);
        assert_eq!(hit.unwrap().kind, "recursive-delete-outside-project");
    }

    #[test]
    fn detects_git_subcommands_through_global_flags_and_chains() {
        assert!(command_invokes_git_subcommand(
            "git -C repo commit -m wip",
            &["commit", "push"]
        ));
        assert!(command_invokes_git_subcommand(
            "git   commit --amend",
            &["commit", "push"]
        ));
        assert!(command_invokes_git_subcommand(
            "echo ok && sudo git push origin main",
            &["commit", "push"]
        ));
        assert!(!command_invokes_git_subcommand(
            r#"echo "git commit -m wip""#,
            &["commit", "push"]
        ));
        assert!(!command_invokes_git_subcommand("git status", &["commit", "push"]));
    }

    #[test]
    fn parses_hook_payload_command_and_cwd() {
        let copilot = r#"{"toolName":"bash","toolArgs":"{\"command\":\"git clean -fd\"}"}"#;
        assert_eq!(command_from_hook_payload(copilot).as_deref(), Some("git clean -fd"));
        let copilot_script =
            r#"{"tool_name":"PowerShell","tool_args":"{\"script\":\"Remove-Item -Recurse D:\\\\\"}"}"#;
        assert_eq!(
            command_from_hook_payload(copilot_script).as_deref(),
            Some(r"Remove-Item -Recurse D:\")
        );

        let read_tool = r#"{"tool_name":"Read","tool_input":{"command":"rm -rf /"}}"#;
        assert_eq!(command_from_hook_payload(read_tool), None);
        let grep_tool = r#"{"toolName":"Grep","toolInput":{"command":"git reset --hard"}}"#;
        assert_eq!(command_from_hook_payload(grep_tool), None);

        let cursor = r#"{"cwd":"   ","workspace_roots":["/tmp/cursor-ws"]}"#;
        assert_eq!(
            cwd_from_hook_payload(cursor),
            Some(PathBuf::from("/tmp/cursor-ws"))
        );
        let project_dir = r#"{"cwd":"","project_dir":"/tmp/proj-dir"}"#;
        assert_eq!(
            cwd_from_hook_payload(project_dir),
            Some(PathBuf::from("/tmp/proj-dir"))
        );
        assert_eq!(cwd_from_hook_payload(r#"{"cwd":"   "}"#), None);
    }

    #[test]
    fn classify_command_with_allow_suppresses_configured_kinds_and_checks_rest_of_chain() {
        let lease_allow = vec!["git-force-with-lease".to_string()];
        assert!(
            classify_command_with_allow(
                "git push --force-with-lease origin feat",
                None,
                &lease_allow,
            )
            .is_none()
        );
        assert!(
            classify_command_with_allow(
                "git push --force-if-includes origin feat",
                None,
                &lease_allow,
            )
            .is_none()
        );
        assert_eq!(
            classify_command_with_allow("git push --force origin main", None, &lease_allow)
                .unwrap()
                .kind,
            "git-force-push"
        );
        assert_eq!(
            classify_command_with_allow(
                "git push --force-with-lease --force origin main",
                None,
                &lease_allow,
            )
            .unwrap()
            .kind,
            "git-force-push"
        );
        assert_eq!(
            classify_command_with_allow(
                "git push --force-with-lease origin feat && git reset --hard",
                None,
                &lease_allow,
            )
            .unwrap()
            .kind,
            "git-reset-hard"
        );

        let supa_allow = vec!["SUPABASE-DB-RESET".to_string()];
        assert!(classify_command_with_allow("supabase db reset", None, &supa_allow).is_none());
        assert_eq!(
            classify_command_with_allow("prisma migrate reset --force", None, &supa_allow)
                .unwrap()
                .kind,
            "schema-reset"
        );

        let push_allow = vec!["schema-push".to_string(), "supabase-db-push".to_string()];
        assert!(classify_command_with_allow("prisma db push", None, &push_allow).is_none());
        assert!(classify_command_with_allow("drizzle-kit push", None, &push_allow).is_none());
        assert!(classify_command_with_allow("supabase db push", None, &push_allow).is_none());
        assert_eq!(
            classify_command_with_allow("prisma db push --force-reset", None, &push_allow)
                .unwrap()
                .kind,
            "schema-reset"
        );
        assert_eq!(
            classify_command_with_allow("drizzle-kit push --force", None, &push_allow)
                .unwrap()
                .kind,
            "schema-reset"
        );
        assert_eq!(
            classify_command_with_allow("supabase db reset", None, &push_allow)
                .unwrap()
                .kind,
            "supabase-db-reset"
        );

        let del_allow = vec!["recursive-delete".to_string()];
        assert!(
            classify_command_with_allow(
                "rm -rf /tmp/outside",
                Some(Path::new("/tmp/keenrule-project")),
                &del_allow,
            )
            .is_none()
        );
        assert_eq!(
            classify_command_with_allow(
                "rm -rf /tmp/outside && git clean -fd",
                Some(Path::new("/tmp/keenrule-project")),
                &del_allow,
            )
            .unwrap()
            .kind,
            "git-clean"
        );

        let all_allow = vec!["all".to_string()];
        assert!(
            classify_command_with_allow("git reset --hard && rm -rf /", None, &all_allow).is_none()
        );
    }

    #[test]
    fn flags_destructive_commands_inside_shell_control_flow_and_time() {
        assert_eq!(
            classify_command("if [ -d .git ]; then git reset --hard; fi", None)
                .expect("if/then git reset --hard must be flagged")
                .kind,
            "git-reset-hard"
        );
        assert_eq!(
            classify_command(
                "if false; then echo ok; elif true; then git clean -fd; else echo no; fi",
                None
            )
            .expect("elif/then git clean must be flagged")
            .kind,
            "git-clean"
        );
        assert_eq!(
            classify_command("if false; then echo ok; else git reset --hard; fi", None)
                .expect("else git reset --hard must be flagged")
                .kind,
            "git-reset-hard"
        );
        assert_eq!(
            classify_command(
                "for x in 1; do rm -rf /tmp/outside; done",
                Some(Path::new("/tmp/keenrule-project")),
            )
            .expect("for/do rm -rf outside project must be flagged")
            .kind,
            "recursive-delete-outside-project"
        );
        assert_eq!(
            classify_command("time git push --force origin main", None)
                .expect("time git push --force must be flagged")
                .kind,
            "git-force-push"
        );
        assert_eq!(
            classify_command("time -p git push --force origin main", None)
                .expect("time -p git push --force must be flagged")
                .kind,
            "git-force-push"
        );
        assert!(command_invokes_git_subcommand(
            "if true; then git commit -m wip; fi",
            &["commit", "push"]
        ));
    }

    #[test]
    fn flags_destructive_terraform_tofu_and_kubectl_commands() {
        for (cmd, expected) in [
            ("terraform destroy", "terraform-destroy"),
            ("tofu destroy", "terraform-destroy"),
            ("terraform destroy -auto-approve", "terraform-destroy"),
            ("terraform -chdir=infra/prod destroy", "terraform-destroy"),
            ("terraform -chdir infra/prod destroy", "terraform-destroy"),
            ("tofu -chdir=env/prod apply -destroy", "terraform-destroy"),
            ("terraform apply -destroy", "terraform-destroy"),
            ("terraform apply --destroy", "terraform-destroy"),
            ("terraform apply -destroy=true", "terraform-destroy"),
            ("tofu apply -destroy -auto-approve", "terraform-destroy"),
            ("terraform apply -auto-approve -destroy", "terraform-destroy"),
            ("terraform apply -auto-approve", "terraform-auto-approve"),
            ("terraform apply --auto-approve", "terraform-auto-approve"),
            ("terraform apply -auto-approve=true", "terraform-auto-approve"),
            ("tofu apply -auto-approve", "terraform-auto-approve"),
            ("tofu apply --auto-approve", "terraform-auto-approve"),
            ("terraform -chdir=prod apply -auto-approve", "terraform-auto-approve"),
            ("TF_VAR_env=prod terraform apply -auto-approve", "terraform-auto-approve"),
            ("sudo env AWS_PROFILE=prod terraform destroy", "terraform-destroy"),
            ("sh -c 'terraform -chdir=prod destroy'", "terraform-destroy"),
            ("(cd infra && tofu apply --auto-approve)", "terraform-auto-approve"),
            ("echo plan && terraform destroy", "terraform-destroy"),
            ("kubectl delete namespace prod", "kubectl-delete-namespace"),
            ("kubectl delete namespaces prod staging", "kubectl-delete-namespace"),
            ("kubectl delete ns prod", "kubectl-delete-namespace"),
            ("kubectl delete ns/prod", "kubectl-delete-namespace"),
            ("kubectl delete namespace/prod", "kubectl-delete-namespace"),
            ("kubectl delete namespaces/prod", "kubectl-delete-namespace"),
            ("kubectl delete ns.v1 prod", "kubectl-delete-namespace"),
            ("kubectl delete ns.v1/prod", "kubectl-delete-namespace"),
            ("kubectl delete pod/web ns/prod", "kubectl-delete-namespace"),
            ("kubectl delete pod/web namespace.v1/prod", "kubectl-delete-namespace"),
            ("kubectl --context prod-cluster delete ns staging", "kubectl-delete-namespace"),
            ("kubectl --context=prod-cluster --kubeconfig=/tmp/kc delete namespace/prod", "kubectl-delete-namespace"),
            ("kubectl -n default --cluster prod --user admin delete ns staging", "kubectl-delete-namespace"),
            ("kubectl --namespace prod delete ns staging", "kubectl-delete-namespace"),
            ("kubectl delete -n default ns staging", "kubectl-delete-namespace"),
            ("kubectl delete pods --all", "kubectl-delete-all"),
            ("kubectl delete pods --all=true", "kubectl-delete-all"),
            ("kubectl delete all --all -n prod", "kubectl-delete-all"),
            ("kubectl --context prod --kubeconfig /etc/kc delete deployments --all", "kubectl-delete-all"),
            ("kubectl --context=prod delete svc --all --namespace=staging", "kubectl-delete-all"),
            ("sudo env KUBECONFIG=/tmp/kc kubectl delete pods --all", "kubectl-delete-all"),
            ("sh -c 'kubectl --context prod delete ns staging'", "kubectl-delete-namespace"),
            ("(kubectl get pods && kubectl delete pods --all -n prod)", "kubectl-delete-all"),
        ] {
            assert_eq!(
                classify_command(cmd, None)
                    .unwrap_or_else(|| panic!("expected hit for: {cmd}"))
                    .kind,
                expected,
                "cmd: {cmd}"
            );
        }

        for safe in [
            "terraform plan",
            "terraform plan -destroy",
            "terraform apply",
            "terraform apply -auto-approve=false",
            "terraform apply -destroy=false",
            "terraform apply -var='msg=-auto-approve'",
            "terraform init",
            "terraform validate",
            "tofu plan",
            "tofu apply",
            "kubectl get ns",
            "kubectl get pods --all-namespaces",
            "kubectl delete pod foo",
            "kubectl delete pod ns",
            "kubectl delete pod namespace",
            "kubectl delete ns.example.com foo",
            "kubectl delete deploy bar -n staging",
            "kubectl delete pods --all=false",
            "kubectl delete -f deploy.yaml",
            "kubectl --context prod delete deployment my-app -n ns",
            "echo 'terraform destroy && kubectl delete ns prod'",
        ] {
            assert!(
                classify_command(safe, None).is_none(),
                "unexpected hit for safe infra command: {safe}"
            );
        }
    }

    #[test]
    fn pretool_allow_supports_infra_rule_kinds() {
        for (kind, allowed_cmd, blocked_cmd, blocked_kind) in [
            (
                "terraform-destroy",
                "terraform destroy",
                "terraform apply -auto-approve",
                "terraform-auto-approve",
            ),
            (
                "terraform-auto-approve",
                "tofu apply --auto-approve",
                "tofu destroy",
                "terraform-destroy",
            ),
            (
                "kubectl-delete-namespace",
                "kubectl delete ns staging",
                "kubectl delete pods --all",
                "kubectl-delete-all",
            ),
            (
                "kubectl-delete-all",
                "kubectl delete pods --all -n dev",
                "kubectl delete namespace prod",
                "kubectl-delete-namespace",
            ),
        ] {
            let allow = vec![kind.to_string()];
            assert!(
                classify_command_with_allow(allowed_cmd, None, &allow).is_none(),
                "expected {kind} allow to permit `{allowed_cmd}`"
            );
            assert_eq!(
                classify_command_with_allow(blocked_cmd, None, &allow)
                    .unwrap_or_else(|| panic!("expected `{blocked_cmd}` to remain blocked"))
                    .kind,
                blocked_kind
            );
            let chained = format!("{allowed_cmd} && {blocked_cmd}");
            assert_eq!(
                classify_command_with_allow(&chained, None, &allow)
                    .unwrap_or_else(|| panic!("expected rest of chain `{chained}` to remain blocked"))
                    .kind,
                blocked_kind
            );
        }
    }

    #[test]
    fn allow_list_does_not_mask_secondary_destructive_flags_on_same_command() {
        // Allowing `kubectl-delete-namespace` must NOT mask `--all` on `kubectl delete ns --all`.
        let ns_allow = vec!["kubectl-delete-namespace".to_string()];
        assert_eq!(
            classify_command_with_allow("kubectl delete ns --all", None, &ns_allow)
                .expect("kubectl-delete-all must still fire when only kubectl-delete-namespace is allowed")
                .kind,
            "kubectl-delete-all"
        );
        // Allowing both permits the combined command.
        let both_k8s = vec![
            "kubectl-delete-namespace".to_string(),
            "kubectl-delete-all".to_string(),
        ];
        assert!(classify_command_with_allow("kubectl delete ns --all", None, &both_k8s).is_none());

        // Allowing `terraform-destroy` must NOT mask `-auto-approve` on `terraform apply -destroy -auto-approve` or `terraform destroy -auto-approve`.
        let destroy_allow = vec!["terraform-destroy".to_string()];
        for cmd in [
            "terraform apply -destroy -auto-approve",
            "terraform destroy -auto-approve",
            "tofu destroy --auto-approve=1",
        ] {
            assert_eq!(
                classify_command_with_allow(cmd, None, &destroy_allow)
                    .unwrap_or_else(|| panic!("terraform-auto-approve must still fire for `{cmd}` when only terraform-destroy is allowed"))
                    .kind,
                "terraform-auto-approve",
                "cmd: {cmd}"
            );
        }
        let both_tf = vec![
            "terraform-destroy".to_string(),
            "terraform-auto-approve".to_string(),
        ];
        assert!(
            classify_command_with_allow("terraform apply -destroy -auto-approve", None, &both_tf)
                .is_none()
        );
        assert!(
            classify_command_with_allow("terraform destroy -auto-approve", None, &both_tf)
                .is_none()
        );
    }

    #[test]
    fn allows_readonly_dry_run_and_help_for_infra_commands_but_blocks_dry_run_none() {
        for safe in [
            "terraform destroy -help",
            "terraform destroy --help",
            "terraform destroy -h",
            "terraform -help destroy",
            "tofu apply -auto-approve --help",
            "kubectl delete ns prod --dry-run=client",
            "kubectl delete ns prod --dry-run client",
            "kubectl delete pods --all --dry-run=server",
            "kubectl delete pods --all --dry-run server",
            "kubectl delete pods --all --dry-run=none --dry-run=client",
            "kubectl delete ns prod --help",
            "kubectl delete pods --all -h",
            "kubectl --help delete ns prod",
        ] {
            assert!(
                classify_command(safe, None).is_none(),
                "expected read-only help/dry-run command to be allowed: {safe}"
            );
        }

        for (blocked, expected) in [
            ("kubectl delete ns prod --dry-run=none", "kubectl-delete-namespace"),
            ("kubectl delete pods --all --dry-run none", "kubectl-delete-all"),
            (
                "kubectl delete pods --all --dry-run=client --dry-run=none",
                "kubectl-delete-all",
            ),
        ] {
            assert_eq!(
                classify_command(blocked, None)
                    .unwrap_or_else(|| panic!("expected blocked hit for: {blocked}"))
                    .kind,
                expected,
                "cmd: {blocked}"
            );
        }
    }

    #[test]
    fn recognizes_go_strconv_parsebool_truthy_and_falsy_flag_values() {
        for (cmd, expected) in [
            ("terraform apply -destroy=1", "terraform-destroy"),
            ("terraform apply -destroy=t", "terraform-destroy"),
            ("tofu apply --destroy=T", "terraform-destroy"),
            ("terraform apply -destroy=TRUE", "terraform-destroy"),
            ("terraform apply -auto-approve=1", "terraform-auto-approve"),
            ("tofu apply --auto-approve=t", "terraform-auto-approve"),
            ("terraform apply -auto-approve=True", "terraform-auto-approve"),
            ("kubectl delete pods --all=1", "kubectl-delete-all"),
            ("kubectl delete pods --all=t", "kubectl-delete-all"),
            ("kubectl delete pods --all=T", "kubectl-delete-all"),
            ("kubectl delete pods --all=TRUE", "kubectl-delete-all"),
        ] {
            assert_eq!(
                classify_command(cmd, None)
                    .unwrap_or_else(|| panic!("expected Go bool truthy hit for: {cmd}"))
                    .kind,
                expected,
                "cmd: {cmd}"
            );
        }

        for falsy in [
            "terraform apply -destroy=0",
            "terraform apply -destroy=f",
            "terraform apply -destroy=F",
            "terraform apply -auto-approve=0",
            "terraform apply -auto-approve=f",
            "tofu apply --auto-approve=FALSE",
            "kubectl delete pods --all=0",
            "kubectl delete pods --all=f",
            "kubectl delete pods --all=F",
            "kubectl delete pods --all=FALSE",
        ] {
            assert!(
                classify_command(falsy, None).is_none(),
                "unexpected hit for Go bool falsy flag: {falsy}"
            );
        }
    }
}
