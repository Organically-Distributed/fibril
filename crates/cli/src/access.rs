//! `fibrilctl access`: the access policy from a terminal.
//!
//! Every command goes through the admin API, so the caller needs the same
//! rights as on the dashboard: the configured admin login, or a user whose
//! `access.edit` covers the change. A policy file is the document the API
//! takes, as JSON or TOML, so a file can be kept in version control and
//! applied from a pipeline.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Subcommand, ValueEnum};
use fibril_access::{PolicyDocument, RoleSpec, RuleSpec};
use serde::Deserialize;

use crate::AdminClient;

#[derive(Debug, Subcommand)]
pub enum AccessCommand {
    /// Print the stored policy with its version and the users who may
    /// change everything.
    Show,
    /// Write the stored policy as a file that `apply` takes back.
    Export(ExportArgs),
    /// Replace the stored policy with the one in a file.
    Apply(ApplyArgs),
    /// Ask whether a user may do something, and which rule decides.
    Check(CheckArgs),
    /// Create, replace or remove one role.
    Role {
        #[command(subcommand)]
        command: RoleCommand,
    },
    /// Set the roles of one user. The list replaces the roles the user holds.
    Assign(AssignArgs),
    /// Remove a user from the policy. Under a policy they are then refused
    /// everything.
    Unassign(UnassignArgs),
    /// Remove the policy. Every user may then do everything.
    Off(OffArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyFormat {
    Json,
    Toml,
}

#[derive(Debug, clap::Args)]
pub struct ExportArgs {
    /// File to write. Prints to standard output when absent.
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Defaults to the output file's extension, then JSON.
    #[arg(long, value_enum)]
    format: Option<PolicyFormat>,
}

#[derive(Debug, clap::Args)]
pub struct ApplyArgs {
    /// Policy file, JSON or TOML by extension.
    file: PathBuf,

    /// Validate the file as a write would, without storing it.
    #[arg(long)]
    dry_run: bool,

    /// Defaults to the file's extension, then JSON.
    #[arg(long, value_enum)]
    format: Option<PolicyFormat>,
}

#[derive(Debug, clap::Args)]
pub struct CheckArgs {
    /// User to ask about.
    user: String,

    /// Action, such as publish or access.edit.
    action: String,

    /// Topic, required for data actions.
    topic: Option<String>,

    /// Consumer group. Absent means the default group.
    #[arg(long)]
    group: Option<String>,

    /// Answer from this policy file instead of the stored policy.
    #[arg(long)]
    policy: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum RoleCommand {
    /// Create a role or replace its rules.
    Set(RoleSetArgs),
    /// Delete a role.
    Remove(RoleRemoveArgs),
}

#[derive(Debug, clap::Args)]
pub struct RoleSetArgs {
    /// Role name.
    role: String,

    /// Allow rule, such as "publish, declare: orders.**". Repeatable.
    #[arg(long)]
    allow: Vec<String>,

    /// Deny rule, such as "*: orders.audit.**". Repeatable.
    #[arg(long)]
    deny: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub struct RoleRemoveArgs {
    /// Role name.
    role: String,
}

#[derive(Debug, clap::Args)]
pub struct AssignArgs {
    /// User name.
    user: String,

    /// Roles the user holds afterwards.
    #[arg(required = true)]
    roles: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub struct UnassignArgs {
    /// User name.
    user: String,
}

#[derive(Debug, clap::Args)]
pub struct OffArgs {
    /// Confirms that enforcement stops for every user.
    #[arg(long)]
    yes: bool,
}

/// The stored policy as the API returns it.
#[derive(Debug, Deserialize)]
struct PolicyView {
    version: u64,
    policy: Option<PolicyDocument>,
    #[serde(default)]
    root_editors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CheckResult {
    allowed: bool,
    explanation: String,
}

/// Returns the process exit code. A refused check is an answer, not a
/// failure, yet a script needs to branch on it, so it exits with 1 while an
/// error exits through `Err`.
pub async fn run(admin: &AdminClient, command: AccessCommand) -> anyhow::Result<i32> {
    match command {
        AccessCommand::Show => {
            let body = admin.access_request(reqwest::Method::GET, "", None).await?;
            let value: serde_json::Value = serde_json::from_str(&body)?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        AccessCommand::Export(args) => {
            let view = stored(admin).await?;
            let Some(policy) = view.policy else {
                bail!("no policy is stored, access control is off");
            };
            let format = args
                .format
                .unwrap_or_else(|| format_of(args.output.as_deref()));
            let text = render(&policy, format)?;
            match args.output {
                Some(path) => {
                    std::fs::write(&path, text)
                        .with_context(|| format!("failed to write {}", path.display()))?;
                    println!(
                        "Wrote policy version {} to {}.",
                        view.version,
                        path.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        AccessCommand::Apply(args) => {
            let policy = read_policy(&args.file, args.format)?;
            if args.dry_run {
                let body = admin
                    .access_request(
                        reqwest::Method::POST,
                        "/validate",
                        Some(serde_json::json!({ "policy": policy })),
                    )
                    .await?;
                let editors = root_editors(&body);
                println!("Valid. Users who could change everything afterwards: {editors}.");
                return Ok(0);
            }
            let current = stored(admin).await?;
            let body = admin
                .access_request(
                    reqwest::Method::PUT,
                    "",
                    Some(serde_json::json!({
                        "expected_version": current.version,
                        "policy": policy,
                    })),
                )
                .await?;
            report_write(&body, "Applied")?;
        }
        AccessCommand::Check(args) => {
            let mut request = serde_json::json!({ "user": args.user, "action": args.action });
            if let Some(topic) = args.topic {
                request["topic"] = topic.into();
            }
            if let Some(group) = args.group {
                request["group"] = group.into();
            }
            if let Some(path) = args.policy {
                request["policy"] = serde_json::to_value(read_policy(&path, None)?)?;
            }
            let body = admin
                .access_request(reqwest::Method::POST, "/check", Some(request))
                .await?;
            let result: CheckResult =
                serde_json::from_str(&body).context("failed to decode the check result")?;
            let word = if result.allowed { "allowed" } else { "refused" };
            println!("{word}: {}", result.explanation);
            return Ok(if result.allowed { 0 } else { 1 });
        }
        AccessCommand::Role { command } => match command {
            RoleCommand::Set(args) => {
                let spec = RoleSpec {
                    allow: args.allow.into_iter().map(RuleSpec::Line).collect(),
                    deny: args.deny.into_iter().map(RuleSpec::Line).collect(),
                };
                let body = admin
                    .access_request(
                        reqwest::Method::PUT,
                        &format!("/roles/{}", args.role),
                        Some(serde_json::to_value(spec)?),
                    )
                    .await?;
                report_write(&body, &format!("Saved role {}", args.role))?;
            }
            RoleCommand::Remove(args) => {
                let body = admin
                    .access_request(
                        reqwest::Method::DELETE,
                        &format!("/roles/{}", args.role),
                        None,
                    )
                    .await?;
                report_write(&body, &format!("Removed role {}", args.role))?;
            }
        },
        AccessCommand::Assign(args) => {
            let body = set_roles(admin, &args.user, &args.roles).await?;
            report_write(&body, &format!("Saved roles of {}", args.user))?;
        }
        AccessCommand::Unassign(args) => {
            let body = set_roles(admin, &args.user, &[]).await?;
            report_write(&body, &format!("Removed {} from the policy", args.user))?;
        }
        AccessCommand::Off(args) => {
            if !args.yes {
                bail!(
                    "this removes the policy, after which every user may do everything. \
                     Pass --yes to confirm"
                );
            }
            let current = stored(admin).await?;
            admin
                .access_request(
                    reqwest::Method::PUT,
                    "",
                    Some(serde_json::json!({
                        "expected_version": current.version,
                        "policy": null,
                    })),
                )
                .await?;
            println!("Access control is off.");
        }
    }
    Ok(0)
}

async fn stored(admin: &AdminClient) -> anyhow::Result<PolicyView> {
    let body = admin.access_request(reqwest::Method::GET, "", None).await?;
    serde_json::from_str(&body).context("failed to decode the stored policy")
}

async fn set_roles(admin: &AdminClient, user: &str, roles: &[String]) -> anyhow::Result<String> {
    admin
        .access_request(
            reqwest::Method::PUT,
            &format!("/users/{user}"),
            Some(serde_json::json!({ "roles": roles })),
        )
        .await
}

fn report_write(body: &str, done: &str) -> anyhow::Result<()> {
    let view: PolicyView =
        serde_json::from_str(body).context("failed to decode the stored policy")?;
    println!(
        "{done}. Policy version {}, users who may change everything: {}.",
        view.version,
        join_or_none(&view.root_editors)
    );
    Ok(())
}

fn root_editors(body: &str) -> String {
    #[derive(Deserialize)]
    struct Valid {
        #[serde(default)]
        root_editors: Vec<String>,
    }
    serde_json::from_str::<Valid>(body)
        .map(|valid| join_or_none(&valid.root_editors))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn join_or_none(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

fn format_of(path: Option<&Path>) -> PolicyFormat {
    match path
        .and_then(|path| path.extension())
        .and_then(|ext| ext.to_str())
    {
        Some(ext) if ext.eq_ignore_ascii_case("toml") => PolicyFormat::Toml,
        _ => PolicyFormat::Json,
    }
}

fn read_policy(path: &Path, format: Option<PolicyFormat>) -> anyhow::Result<PolicyDocument> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    parse(&text, format.unwrap_or_else(|| format_of(Some(path))))
        .with_context(|| format!("{} is not a policy document", path.display()))
}

fn parse(text: &str, format: PolicyFormat) -> anyhow::Result<PolicyDocument> {
    Ok(match format {
        PolicyFormat::Json => serde_json::from_str(text)?,
        PolicyFormat::Toml => toml::from_str(text)?,
    })
}

fn render(policy: &PolicyDocument, format: PolicyFormat) -> anyhow::Result<String> {
    Ok(match format {
        PolicyFormat::Json => format!("{}\n", serde_json::to_string_pretty(policy)?),
        PolicyFormat::Toml => toml::to_string(policy)
            .context("the policy cannot be written as TOML, export it as JSON instead")?,
    })
}

/// Turn a refusal into lines a person can act on. The API lists every
/// problem of an invalid policy at once, and each gets its own line.
pub fn refusal(status: reqwest::StatusCode, body: &str) -> String {
    #[derive(Deserialize)]
    struct Refusal {
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        problems: Vec<String>,
    }
    if status == reqwest::StatusCode::CONFLICT {
        return "the policy changed while this command ran, run it again".to_string();
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return "the admin API did not accept --username and --password".to_string();
    }
    match serde_json::from_str::<Refusal>(body) {
        Ok(refusal) if !refusal.problems.is_empty() => refusal
            .problems
            .iter()
            .map(|problem| format!("\n  - {problem}"))
            .collect::<String>(),
        Ok(Refusal {
            message: Some(message),
            ..
        }) => message,
        _ if body.trim().is_empty() => format!("HTTP {status}"),
        _ => format!("HTTP {status}: {body}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PolicyDocument {
        serde_json::from_str(
            r#"{
                "roles": {
                    "admin": { "allow": ["*"] },
                    "orders-writer": {
                        "allow": ["publish, declare: orders.**"],
                        "deny": ["*: orders.audit.**"]
                    }
                },
                "users": { "alice": ["admin"], "bob": ["orders-writer"] }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn a_policy_survives_both_file_formats() {
        for format in [PolicyFormat::Json, PolicyFormat::Toml] {
            let text = render(&sample(), format).unwrap();
            assert_eq!(parse(&text, format).unwrap(), sample(), "{text}");
        }
    }

    #[test]
    fn the_format_follows_the_extension() {
        assert_eq!(
            format_of(Some(Path::new("policy.TOML"))),
            PolicyFormat::Toml
        );
        assert_eq!(
            format_of(Some(Path::new("policy.json"))),
            PolicyFormat::Json
        );
        assert_eq!(format_of(Some(Path::new("policy"))), PolicyFormat::Json);
        assert_eq!(format_of(None), PolicyFormat::Json);
    }

    #[test]
    fn a_misspelled_field_is_refused_before_any_request() {
        let error = parse(
            r#"{ "roles": { "a": { "alow": ["view"] } } }"#,
            PolicyFormat::Json,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("alow"), "{error}");
    }

    #[test]
    fn toml_rules_may_be_lines_or_tables() {
        let policy = parse(
            r#"
            [roles.reader]
            allow = ["view", { actions = ["consume"], resources = ["orders.*"] }]

            [users]
            bob = ["reader"]
            "#,
            PolicyFormat::Toml,
        )
        .unwrap();
        assert_eq!(policy.roles["reader"].allow.len(), 2);
        assert_eq!(policy.users["bob"], ["reader"]);
    }

    #[test]
    fn refusals_read_as_sentences() {
        let invalid = r#"{"code":"invalid_access_policy","message":"a; b","problems":["a","b"]}"#;
        assert_eq!(
            refusal(reqwest::StatusCode::BAD_REQUEST, invalid),
            "\n  - a\n  - b"
        );
        let forbidden = r#"{"code":"access_forbidden","message":"outside the resources"}"#;
        assert_eq!(
            refusal(reqwest::StatusCode::FORBIDDEN, forbidden),
            "outside the resources"
        );
        assert!(refusal(reqwest::StatusCode::CONFLICT, "{}").contains("run it again"));
        assert_eq!(
            refusal(reqwest::StatusCode::NOT_FOUND, ""),
            "HTTP 404 Not Found"
        );
    }
}
