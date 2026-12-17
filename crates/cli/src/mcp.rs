//! `fibrilctl mcp`: a stdio MCP server that forwards to a broker's `/mcp`.
//!
//! Some agent clients only start a local process and talk to it over its
//! standard input and output. Others cannot attach a token to a remote
//! server, or cannot reach or trust the broker's address from where they
//! run. This command covers those cases: the client starts it, and it
//! passes each message to the broker and each answer back.
//!
//! It holds no protocol logic. A message is one line of JSON in, sent as
//! one POST, and the response body is one line out. Keeping the broker as
//! the only implementation means the stdio and HTTP paths cannot drift.

use std::path::PathBuf;

use anyhow::{Context, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, clap::Args)]
pub struct McpArgs {
    /// The broker's MCP endpoint, for example https://broker:8081/mcp.
    /// Defaults to /mcp on the admin address over plain HTTP.
    #[arg(long)]
    pub url: Option<String>,

    /// Service token to sign in with. Prefer the FIBRIL_TOKEN environment
    /// variable, which keeps the token out of the process list.
    #[arg(long, env = "FIBRIL_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// PEM file with the CA that signed the broker's certificate, for a
    /// broker serving HTTPS with a CA this machine does not trust yet.
    #[arg(long)]
    ca_file: Option<PathBuf>,
}

/// How the proxy signs in: a token alone, or the admin login.
pub enum Credentials {
    Token(String),
    Basic { username: String, password: String },
}

/// The headers a stateless MCP request repeats from its body. The broker
/// refuses such a request when they are missing, and a stdio client has no
/// headers to send, so they are derived here.
fn mirrored_headers(message: &serde_json::Value) -> Vec<(&'static str, String)> {
    let mut headers = Vec::new();
    let Some(version) = message
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(|version| version.as_str())
    else {
        return headers;
    };
    headers.push(("MCP-Protocol-Version", version.to_string()));
    if let Some(method) = message.get("method").and_then(|method| method.as_str()) {
        headers.push(("Mcp-Method", method.to_string()));
        if matches!(method, "tools/call" | "prompts/get")
            && let Some(name) = message
                .pointer("/params/name")
                .and_then(|name| name.as_str())
        {
            headers.push(("Mcp-Name", name.to_string()));
        }
    }
    headers
}

/// A JSON-RPC error for a request that never got an answer from the broker,
/// so the client is not left waiting on it.
fn transport_error(message: &serde_json::Value, text: String) -> Option<String> {
    let id = message.get("id")?;
    Some(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": text }
        })
        .to_string(),
    )
}

pub async fn run(args: McpArgs, default_url: String, fallback: Credentials) -> anyhow::Result<()> {
    let url = args.url.unwrap_or(default_url);
    let credentials = match args.token {
        Some(token) => Credentials::Token(token),
        None => fallback,
    };
    let mut builder = reqwest::Client::builder();
    if let Some(path) = &args.ca_file {
        let pem = std::fs::read(path)
            .with_context(|| format!("failed to read the CA file {}", path.display()))?;
        let certificate = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("{} is not a PEM certificate", path.display()))?;
        builder = builder.add_root_certificate(certificate);
    }
    let http = builder.build().context("failed to build the HTTP client")?;

    // Standard output carries the protocol and nothing else. Anything meant
    // for a person goes to standard error.
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await.context("failed to read stdin")? {
        if line.trim().is_empty() {
            continue;
        }
        let message: serde_json::Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(err) => {
                eprintln!("fibrilctl mcp: ignoring a line that is not JSON: {err}");
                continue;
            }
        };
        let mut request = http
            .post(&url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(line.clone());
        request = match &credentials {
            Credentials::Token(token) => request.bearer_auth(token),
            Credentials::Basic { username, password } => {
                request.basic_auth(username, Some(password))
            }
        };
        for (name, value) in mirrored_headers(&message) {
            request = request.header(name, value);
        }
        let answer = match request.send().await {
            Ok(response) => {
                let status = response.status();
                match response.text().await {
                    Ok(body) if !body.trim().is_empty() => {
                        // The broker answers with one JSON-RPC object, also
                        // on an error status. Anything else, such as a
                        // proxy's error page, is reported in its place.
                        if serde_json::from_str::<serde_json::Value>(&body).is_ok() {
                            Some(body.replace(['\r', '\n'], " "))
                        } else {
                            transport_error(&message, format!("{url} answered {status}"))
                        }
                    }
                    Ok(_) => None,
                    Err(err) => {
                        transport_error(&message, format!("failed to read from {url}: {err}"))
                    }
                }
            }
            Err(err) => transport_error(&message, format!("failed to reach {url}: {err}")),
        };
        if let Some(answer) = answer {
            stdout.write_all(answer.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Refuse a URL that cannot be an MCP endpoint before the client starts
/// sending to it.
pub fn check_url(url: &str) -> anyhow::Result<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        bail!("--url must start with http:// or https://, got `{url}`");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stateless_requests_get_their_mirrored_headers() {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "attention",
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
            }
        });
        assert_eq!(
            mirrored_headers(&call),
            vec![
                ("MCP-Protocol-Version", "2026-07-28".to_string()),
                ("Mcp-Method", "tools/call".to_string()),
                ("Mcp-Name", "attention".to_string()),
            ]
        );
        let handshake = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        assert!(mirrored_headers(&handshake).is_empty());
    }

    #[test]
    fn only_requests_get_a_transport_error() {
        let request = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" });
        let error = transport_error(&request, "down".into()).expect("an answer");
        assert!(error.contains("\"id\":7") && error.contains("down"));
        let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(transport_error(&notification, "down".into()).is_none());
    }

    #[test]
    fn urls_need_a_scheme() {
        assert!(check_url("https://broker:8081/mcp").is_ok());
        assert!(check_url("broker:8081/mcp").is_err());
    }
}
