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
    /// List everything a user may do: administration actions, and data
    /// actions by resource pattern with deny rules applied.
    User(UserArgs),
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
    /// List the current version and the versions kept before it, with who
    /// changed what and when.
    History(HistoryArgs),
    /// Make an earlier version current again. It is stored as a new
    /// version, so a rollback can itself be rolled back.
    Rollback(RollbackArgs),
}

#[derive(Debug, clap::Args)]
pub struct UserArgs {
    /// User name.
    user: String,

    /// Also answer for this queue, as TOPIC or TOPIC/GROUP. Repeatable.
    #[arg(long)]
    topic: Vec<String>,

    /// Answer from this policy file instead of the stored policy.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Print the answer as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub struct HistoryArgs {
    /// Print the history as JSON, including each version's policy.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub struct RollbackArgs {
    /// A version from `fibrilctl access history`.
    version: u64,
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
struct Change {
    at_ms: u64,
    by: String,
    note: String,
}

#[derive(Debug, Deserialize)]
struct Revision {
    version: u64,
    policy: Option<PolicyDocument>,
    #[serde(default)]
    change: Option<Change>,
}

#[derive(Debug, Deserialize)]
struct History {
    version: u64,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    change: Option<Change>,
    #[serde(default)]
    revisions: Vec<Revision>,
}

#[derive(Debug, Deserialize)]
struct AdministrationAccess {
    action: String,
    allowed: bool,
}

#[derive(Debug, Deserialize)]
struct EditScope {
    patterns: Vec<String>,
    #[serde(default)]
    except: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Denial {
    actions: Vec<String>,
    pattern: Option<String>,
    role: String,
}

#[derive(Debug, Deserialize)]
struct Grant {
    pattern: String,
    actions: Vec<String>,
    #[serde(default)]
    denied: Vec<Denial>,
    #[serde(default)]
    except: Vec<Denial>,
}

#[derive(Debug, Deserialize)]
struct EffectiveAccess {
    roles: Vec<String>,
    administration: Vec<AdministrationAccess>,
    #[serde(default)]
    edit_scope: Option<EditScope>,
    grants: Vec<Grant>,
}

#[derive(Debug, Deserialize)]
struct TopicActions {
    topic: String,
    group: String,
    actions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Effective {
    enabled: bool,
    access: Option<EffectiveAccess>,
    #[serde(default)]
    topics: Vec<TopicActions>,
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
        AccessCommand::User(args) => {
            let topics: Vec<serde_json::Value> = args
                .topic
                .iter()
                .map(|entry| match entry.split_once('/') {
                    Some((topic, group)) => serde_json::json!({ "topic": topic, "group": group }),
                    None => serde_json::json!({ "topic": entry }),
                })
                .collect();
            let mut request = serde_json::json!({ "user": args.user, "topics": topics });
            if let Some(path) = args.policy {
                request["policy"] = serde_json::to_value(read_policy(&path, None)?)?;
            }
            let body = admin
                .access_request(reqwest::Method::POST, "/effective", Some(request))
                .await?;
            if args.json {
                let value: serde_json::Value = serde_json::from_str(&body)?;
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                let effective: Effective =
                    serde_json::from_str(&body).context("failed to decode the answer")?;
                print!("{}", user_report(&args.user, &effective));
            }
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
        AccessCommand::History(args) => {
            let body = admin
                .access_request(reqwest::Method::GET, "/history", None)
                .await?;
            if args.json {
                let value: serde_json::Value = serde_json::from_str(&body)?;
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                let history: History =
                    serde_json::from_str(&body).context("failed to decode the history")?;
                print!("{}", history_table(&history));
            }
        }
        AccessCommand::Rollback(args) => {
            let body = admin
                .access_request(
                    reqwest::Method::POST,
                    "/rollback",
                    Some(serde_json::json!({ "version": args.version })),
                )
                .await?;
            report_write(&body, &format!("Rolled back to version {}", args.version))?;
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

fn or_nothing(names: &[String]) -> String {
    if names.is_empty() {
        "nothing".to_string()
    } else {
        names.join(", ")
    }
}

/// What a user may do, as indented sections. Deny rules that only take
/// something away print under the grant they act on, so a grant never reads
/// as wider than it is.
fn user_report(user: &str, effective: &Effective) -> String {
    let Some(access) = effective.access.as_ref().filter(|_| effective.enabled) else {
        return "No policy is set, so every user may do everything.\n".to_string();
    };
    if access.roles.is_empty() {
        return format!("{user} has no roles in the policy and is refused everything.\n");
    }
    let mut out = format!("{user} holds: {}\n", access.roles.join(", "));

    let admin: Vec<String> = access
        .administration
        .iter()
        .filter(|entry| entry.allowed)
        .map(|entry| entry.action.clone())
        .collect();
    out.push_str("\nAdministration\n");
    // A delegated administrator holds no whole action, and "nothing" above
    // the scope line would contradict it.
    if !admin.is_empty() || access.edit_scope.is_none() {
        out.push_str(&format!("  {}\n", or_nothing(&admin)));
    }
    if let Some(scope) = &access.edit_scope {
        out.push_str(&format!(
            "  access.edit, for roles inside: {}\n",
            scope.patterns.join(", ")
        ));
        if !scope.except.is_empty() {
            out.push_str(&format!("      except: {}\n", scope.except.join(", ")));
        }
    }

    out.push_str("\nTopics\n");
    if access.grants.is_empty() {
        out.push_str("  nothing\n");
    }
    let width = access
        .grants
        .iter()
        .map(|grant| grant.pattern.len())
        .max()
        .unwrap_or(0);
    let place = |denial: &Denial| match &denial.pattern {
        Some(pattern) => format!("on {pattern}"),
        None => "everywhere".to_string(),
    };
    for grant in &access.grants {
        out.push_str(&format!(
            "  {:<width$}  {}\n",
            grant.pattern,
            or_nothing(&grant.actions)
        ));
        for denial in &grant.except {
            out.push_str(&format!(
                "      except {} {} (role {})\n",
                denial.actions.join(", "),
                place(denial),
                denial.role
            ));
        }
        for denial in &grant.denied {
            out.push_str(&format!(
                "      not {}, denied {} by role {}\n",
                denial.actions.join(", "),
                place(denial),
                denial.role
            ));
        }
    }

    if !effective.topics.is_empty() {
        out.push_str("\nNamed queues\n");
        let names: Vec<String> = effective
            .topics
            .iter()
            .map(|entry| format!("{}/{}", entry.topic, entry.group))
            .collect();
        let width = names.iter().map(String::len).max().unwrap_or(0);
        for (name, entry) in names.iter().zip(&effective.topics) {
            out.push_str(&format!(
                "  {name:<width$}  {}\n",
                or_nothing(&entry.actions)
            ));
        }
    }
    out
}

#[derive(Debug, clap::Args)]
pub struct AuditArgs {
    /// Only entries by this user. `operator` is the configured admin login.
    #[arg(long)]
    actor: Option<String>,

    /// Only requests that were refused.
    #[arg(long)]
    refused: bool,

    /// Entries to print.
    #[arg(long, default_value_t = 50)]
    limit: usize,

    /// Print the entries as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize, serde::Serialize)]
struct AuditEntry {
    at_ms: u64,
    kind: String,
    severity: String,
    subject: String,
    detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor: Option<String>,
    #[serde(default = "done")]
    outcome: String,
}

fn done() -> String {
    "done".to_string()
}

pub fn print_audit(audit: serde_json::Value, args: &AuditArgs) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct Audit {
        entries: Vec<AuditEntry>,
    }
    let audit: Audit = serde_json::from_value(audit).context("failed to decode the audit")?;
    let entries: Vec<AuditEntry> = audit
        .entries
        .into_iter()
        .filter(|entry| !args.refused || entry.outcome == "refused")
        .filter(|entry| {
            args.actor
                .as_deref()
                .is_none_or(|actor| entry.actor.as_deref() == Some(actor))
        })
        .take(args.limit)
        .collect();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
    } else {
        print!("{}", audit_table(&entries));
    }
    Ok(())
}

/// One line per entry. Entries the broker derived itself have no actor and
/// print a dash.
fn audit_table(entries: &[AuditEntry]) -> String {
    if entries.is_empty() {
        return "No matching entries.\n".to_string();
    }
    let width = |pick: fn(&AuditEntry) -> usize, least: usize| {
        entries.iter().map(pick).max().unwrap_or(0).max(least)
    };
    let by = width(|e| e.actor.as_deref().map_or(1, str::len), 2);
    let kind = width(|e| e.kind.len(), 4);
    let subject = width(|e| e.subject.len(), 7);
    let mut out = format!(
        "{:<19}  {:<by$}  {:<7}  {:<kind$}  {:<subject$}  {}\n",
        "WHEN (UTC)", "BY", "OUTCOME", "KIND", "SUBJECT", "DETAIL"
    );
    for entry in entries {
        out.push_str(&format!(
            "{:<19}  {:<by$}  {:<7}  {:<kind$}  {:<subject$}  {}\n",
            utc(entry.at_ms),
            entry.actor.as_deref().unwrap_or("-"),
            entry.outcome,
            entry.kind,
            entry.subject,
            entry.detail
        ));
    }
    out
}

/// One line per version, newest first, the current one marked.
fn history_table(history: &History) -> String {
    let line = |version: u64, mark: &str, on: bool, change: Option<&Change>| {
        let (when, by, note) = match change {
            Some(change) => (utc(change.at_ms), change.by.as_str(), change.note.as_str()),
            None => ("-".to_string(), "-", "-"),
        };
        let policy = if on { "on" } else { "off" };
        format!("{version:>7}{mark:<9} {policy:<6} {when:<20} {by:<16} {note}\n")
    };
    if history.version == 0 {
        return "No policy has been written.\n".to_string();
    }
    let mut out = format!(
        "{:>7}{:<9} {:<6} {:<20} {:<16} {}\n",
        "VERSION", "", "POLICY", "WHEN (UTC)", "BY", "CHANGE"
    );
    out.push_str(&line(
        history.version,
        " current",
        history.enabled,
        history.change.as_ref(),
    ));
    for revision in &history.revisions {
        out.push_str(&line(
            revision.version,
            "",
            revision.policy.is_some(),
            revision.change.as_ref(),
        ));
    }
    out
}

/// `2026-12-15 09:30:00` from milliseconds since the epoch. Written out by
/// hand to keep a date library out of the CLI for one column.
pub(crate) fn utc(at_ms: u64) -> String {
    let secs = at_ms / 1000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Civil date from a day count, after Howard Hinnant's algorithm.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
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
    fn the_user_report_puts_deny_rules_under_the_grant_they_act_on() {
        let effective: Effective = serde_json::from_str(
            r#"{
                "enabled": true,
                "access": {
                    "roles": ["billing-app", "payments-admin"],
                    "administration": [
                        { "action": "settings.view", "allowed": true, "explanation": "" },
                        { "action": "users.edit", "allowed": false, "explanation": "" }
                    ],
                    "edit_scope": { "patterns": ["payments.**"], "except": ["payments.cards.**"] },
                    "grants": [{
                        "pattern": "billing.**",
                        "actions": ["publish", "consume"],
                        "roles": ["billing-app"],
                        "denied": [{ "actions": ["purge"], "pattern": "**", "role": "billing-app" }],
                        "except": [{ "actions": ["consume"], "pattern": "billing.audit", "role": "x" }]
                    }]
                },
                "topics": [{ "topic": "billing.audit", "group": "default", "actions": ["publish"] },
                           { "topic": "orders", "group": "g", "actions": [] }]
            }"#,
        )
        .unwrap();
        assert_eq!(
            user_report("svc", &effective),
            "svc holds: billing-app, payments-admin\n\
             \n\
             Administration\n\
             \x20 settings.view\n\
             \x20 access.edit, for roles inside: payments.**\n\
             \x20     except: payments.cards.**\n\
             \n\
             Topics\n\
             \x20 billing.**  publish, consume\n\
             \x20     except consume on billing.audit (role x)\n\
             \x20     not purge, denied on ** by role billing-app\n\
             \n\
             Named queues\n\
             \x20 billing.audit/default  publish\n\
             \x20 orders/g               nothing\n"
        );

        let off: Effective =
            serde_json::from_str(r#"{ "enabled": false, "access": null }"#).unwrap();
        assert!(user_report("svc", &off).starts_with("No policy is set"));
    }

    #[test]
    fn the_audit_table_lines_up_and_marks_entries_without_an_actor() {
        let entries: Vec<AuditEntry> = serde_json::from_str(
            r#"[
                { "at_ms": 1797327000000, "kind": "client_refused", "severity": "warning",
                  "subject": "orders.new", "detail": "`publish` denied", "actor": "pat",
                  "outcome": "refused" },
                { "at_ms": 0, "kind": "node_left", "severity": "warning", "subject": "2",
                  "detail": "Unreachable" }
            ]"#,
        )
        .unwrap();
        assert_eq!(
            audit_table(&entries),
            "WHEN (UTC)           BY   OUTCOME  KIND            SUBJECT     DETAIL\n\
             2026-12-15 09:30:00  pat  refused  client_refused  orders.new  `publish` denied\n\
             1970-01-01 00:00:00  -    done     node_left       2           Unreachable\n"
        );
        assert_eq!(audit_table(&[]), "No matching entries.\n");
    }

    #[test]
    fn timestamps_print_as_utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00");
        assert_eq!(utc(1_797_327_000_000), "2026-12-15 09:30:00");
    }

    #[test]
    fn the_history_lists_the_current_version_first() {
        let history: History = serde_json::from_str(
            r#"{
                "version": 3,
                "enabled": true,
                "change": { "at_ms": 0, "by": "alice", "note": "saved role support" },
                "revisions": [
                    { "version": 2, "policy": null,
                      "change": { "at_ms": 0, "by": "operator", "note": "turned access control off" } },
                    { "version": 1, "policy": { "roles": {}, "users": {} } }
                ]
            }"#,
        )
        .unwrap();
        let table = history_table(&history);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 4, "{table}");
        assert!(lines[1].contains("3 current  on "), "{table}");
        assert!(lines[1].ends_with("saved role support"), "{table}");
        assert!(
            lines[2].contains(" off ") && lines[2].contains("operator"),
            "{table}"
        );
        assert!(
            lines[3].trim_start().starts_with('1') && lines[3].contains(" on "),
            "{table}"
        );
        let empty: History = serde_json::from_str(r#"{ "version": 0 }"#).unwrap();
        assert_eq!(history_table(&empty), "No policy has been written.\n");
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
