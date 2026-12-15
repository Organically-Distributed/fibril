//! `fibrilctl user token`: service tokens of a user, through the admin API.

use anyhow::{Context, bail};
use clap::Subcommand;
use serde::Deserialize;

use crate::AdminClient;
use crate::access::utc;

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create a token. It is printed once and cannot be shown again.
    Create(CreateArgs),
    /// List a user's tokens: id, label, roles, expiry and last use.
    List(ListArgs),
    /// Revoke a token. Connections that logged in with it lose access at
    /// once.
    Revoke(RevokeArgs),
}

#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    /// The user the token logs in as.
    user: String,

    /// A note on what the token is for, shown in listings.
    #[arg(long, default_value = "")]
    label: String,

    /// Limit the token to this role of the user. Repeatable. Without it the
    /// token carries every role of the user.
    #[arg(long)]
    role: Vec<String>,

    /// Lifetime, as a number and a unit: 90d, 12h, 30m. Two years at most.
    #[arg(long, default_value = "90d", value_parser = parse_lifetime)]
    expires: u64,

    /// Print the whole answer as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub struct ListArgs {
    user: String,

    /// Print the listing as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub struct RevokeArgs {
    user: String,

    /// The token id, from `fibrilctl user token list`.
    id: String,
}

#[derive(Debug, Deserialize)]
struct Created {
    token: String,
    id: String,
    expires_ms: u64,
}

#[derive(Debug, Deserialize)]
struct Token {
    id: String,
    label: String,
    roles: Option<Vec<String>>,
    created_ms: u64,
    created_by: String,
    expires_ms: u64,
    expired: bool,
    last_used_ms: Option<u64>,
}

/// Seconds in a lifetime such as `90d`.
fn parse_lifetime(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("`{text}` is not a lifetime, write one like 90d, 12h or 30m"))?;
    let seconds = match unit {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        _ => return Err(format!("`{text}` needs a unit: d, h or m")),
    };
    match number.checked_mul(seconds) {
        Some(total) if total > 0 => Ok(total),
        _ => Err(format!("`{text}` is not a usable lifetime")),
    }
}

/// One request to the token routes. A refusal becomes an error carrying the
/// broker's own message.
async fn request(
    admin: &AdminClient,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> anyhow::Result<String> {
    let mut request = admin
        .http
        .request(method, admin.url(path))
        .basic_auth(&admin.username, Some(&admin.password));
    if let Some(body) = &body {
        request = request.json(body);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("failed to connect to admin API at {}", admin.addr))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .context("failed to read admin API response")?;
    if status.is_success() {
        return Ok(text);
    }
    let message = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|body| body["message"].as_str().map(str::to_string));
    match message {
        Some(message) => bail!("refused: {message}"),
        None if status == reqwest::StatusCode::FORBIDDEN => {
            bail!("refused: managing tokens needs an administrator")
        }
        None => bail!("admin API returned HTTP {status}: {text}"),
    }
}

fn roles_text(roles: Option<&[String]>) -> String {
    match roles {
        None => "all roles of the user".to_string(),
        Some([]) => "no roles".to_string(),
        Some(roles) => roles.join(", "),
    }
}

pub async fn run(admin: &AdminClient, command: TokenCommand) -> anyhow::Result<()> {
    match command {
        TokenCommand::Create(args) => {
            let mut body = serde_json::json!({
                "label": args.label,
                "expires_in_secs": args.expires,
            });
            if !args.role.is_empty() {
                body["roles"] = serde_json::json!(args.role);
            }
            let path = format!("/admin/api/users/{}/tokens", args.user);
            let text = request(admin, reqwest::Method::POST, &path, Some(body)).await?;
            if args.json {
                println!("{text}");
                return Ok(());
            }
            let created: Created =
                serde_json::from_str(&text).context("failed to decode the created token")?;
            // Only the token goes to standard output, so a script can
            // capture it without parsing anything.
            eprintln!(
                "Token {} for {}, expires {} UTC. Roles: {}.",
                created.id,
                args.user,
                utc(created.expires_ms),
                roles_text((!args.role.is_empty()).then_some(args.role.as_slice()))
            );
            eprintln!(
                "It is shown this once. The service logs in as `{}` with it as the password.",
                args.user
            );
            println!("{}", created.token);
        }
        TokenCommand::List(args) => {
            let path = format!("/admin/api/users/{}/tokens", args.user);
            let text = request(admin, reqwest::Method::GET, &path, None).await?;
            if args.json {
                println!("{text}");
                return Ok(());
            }
            let tokens: Vec<Token> =
                serde_json::from_str(&text).context("failed to decode the token listing")?;
            print!("{}", token_table(&tokens));
        }
        TokenCommand::Revoke(args) => {
            let path = format!("/admin/api/users/{}/tokens/{}", args.user, args.id);
            request(admin, reqwest::Method::DELETE, &path, None).await?;
            println!("Revoked token {} of {}.", args.id, args.user);
        }
    }
    Ok(())
}

/// One line per token, newest first as the API lists them.
fn token_table(tokens: &[Token]) -> String {
    if tokens.is_empty() {
        return "No tokens.\n".to_string();
    }
    let width = |pick: fn(&Token) -> usize, least: usize| {
        tokens.iter().map(pick).max().unwrap_or(0).max(least)
    };
    let label = width(|t| t.label.chars().count().max(1), 5);
    let roles = width(|t| roles_text(t.roles.as_deref()).len(), 5);
    let by = width(|t| t.created_by.len().max(1), 2);
    let mut out = format!(
        "{:<12}  {:<label$}  {:<roles$}  {:<19}  {:<by$}  {:<19}  {}\n",
        "ID", "LABEL", "ROLES", "CREATED (UTC)", "BY", "EXPIRES (UTC)", "LAST USED (UTC)"
    );
    let or_dash = |text: &str| {
        if text.is_empty() {
            "-".to_string()
        } else {
            text.to_string()
        }
    };
    for token in tokens {
        let expires = if token.expired {
            "expired".to_string()
        } else {
            utc(token.expires_ms)
        };
        out.push_str(&format!(
            "{:<12}  {:<label$}  {:<roles$}  {:<19}  {:<by$}  {:<19}  {}\n",
            token.id,
            or_dash(&token.label),
            roles_text(token.roles.as_deref()),
            utc(token.created_ms),
            or_dash(&token.created_by),
            expires,
            token.last_used_ms.map_or("-".to_string(), utc),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetimes_take_a_number_and_a_unit() {
        assert_eq!(parse_lifetime("90d"), Ok(90 * 86_400));
        assert_eq!(parse_lifetime("12h"), Ok(12 * 3_600));
        assert_eq!(parse_lifetime(" 30m "), Ok(1_800));
        for bad in ["", "90", "d", "0d", "1w", "-1d", "1.5h"] {
            assert!(parse_lifetime(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_table_lines_up_and_marks_expired_and_unused_tokens() {
        let tokens = vec![
            Token {
                id: "aa11bb22cc33".to_string(),
                label: "invoice writer".to_string(),
                roles: Some(vec!["producer".to_string(), "worker".to_string()]),
                created_ms: 1_700_000_000_000,
                created_by: "operator".to_string(),
                expires_ms: 1_800_000_000_000,
                expired: false,
                last_used_ms: Some(1_700_000_100_000),
            },
            Token {
                id: "dd44ee55ff66".to_string(),
                label: String::new(),
                roles: None,
                created_ms: 1_600_000_000_000,
                created_by: "alice".to_string(),
                expires_ms: 1_650_000_000_000,
                expired: true,
                last_used_ms: None,
            },
        ];
        assert_eq!(
            token_table(&tokens),
            "\
ID            LABEL           ROLES                  CREATED (UTC)        BY        EXPIRES (UTC)        LAST USED (UTC)
aa11bb22cc33  invoice writer  producer, worker       2023-11-14 22:13:20  operator  2027-01-15 08:00:00  2023-11-14 22:15:00
dd44ee55ff66  -               all roles of the user  2020-09-13 12:26:40  alice     expired              -
"
        );
        assert_eq!(token_table(&[]), "No tokens.\n");
    }
}
