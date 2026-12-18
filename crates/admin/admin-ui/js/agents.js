// What to run to connect each agent client to this broker's MCP endpoint.
//
// Every client wants the same three facts, the address, the transport and
// the sign-in, in a format of its own. Keeping the formats in one table
// lets the Agents page fill in the address and token and offer a command
// that works as pasted.
//
// A step is { text, code, link }. `text` is trusted markup written here.
// `code` is shown verbatim and copied by its button.
//
// setup: { url, auth: "none" | "bearer" | "basic", token, inline, shell }
//   inline false leaves the token out of the commands, which then read it
//   from the FIBRIL_TOKEN environment variable where the client can.
//   shell is "posix" (bash, zsh) or "powershell". A command that is right in
//   one is wrong in the other in three ways: how a line continues, how an
//   environment variable is read, and whether the double quotes of a JSON
//   argument reach the program. Each is handled by a helper below.

const AGENT_TOKEN_VAR = "FIBRIL_TOKEN";

function agentBase64(text) {
  if (typeof btoa === "function") return btoa(text);
  return Buffer.from(text, "utf8").toString("base64");
}

// The Authorization header value, with `variable` in place of the token
// when it is not to appear in the command.
function agentAuthorization(setup, variable) {
  if (setup.auth === "none") return null;
  if (setup.auth === "basic") {
    return setup.inline
      ? `Basic ${agentBase64(setup.token)}`
      : "Basic <base64 of user:password>";
  }
  return `Bearer ${setup.inline ? setup.token : variable}`;
}

function agentHeaders(setup, variable) {
  const value = agentAuthorization(setup, variable);
  return value ? { Authorization: value } : undefined;
}

// Parts of one command, on continued lines.
function agentCommand(parts, setup) {
  return parts.join(setup.shell === "powershell" ? " `\n  " : " \\\n  ");
}

// A reference to the token's environment variable inside a command.
function agentTokenRef(setup) {
  return setup.shell === "powershell" ? `$env:${AGENT_TOKEN_VAR}` : `$${AGENT_TOKEN_VAR}`;
}

// A JSON value as one command argument. PowerShell strips unescaped double
// quotes on the way to a program, which leaves the program with invalid JSON.
function agentJsonArgument(value, setup) {
  const json = JSON.stringify(value);
  return `'${setup.shell === "powershell" ? json.replace(/"/g, '\\"') : json}'`;
}

function agentJson(value) {
  return JSON.stringify(value, null, 2);
}

// A sentence about where the token comes from when it is not inline.
function agentTokenHint(setup) {
  if (setup.auth !== "bearer" || setup.inline) return "";
  return ` The token is read from the <span class="mono">${AGENT_TOKEN_VAR}</span> environment variable.`;
}

// Arguments for the stdio bridge, which signs in by itself.
function agentStdio(setup) {
  const entry = { command: "fibrilctl", args: ["mcp", "--url", setup.url] };
  if (setup.auth === "bearer") {
    entry.env = { [AGENT_TOKEN_VAR]: setup.inline ? setup.token : "<token>" };
  } else if (setup.auth === "basic") {
    const [user, ...rest] = (setup.inline ? setup.token : "<user>:<password>").split(":");
    entry.args = ["--username", user, "--password", rest.join(":"), ...entry.args];
  }
  return entry;
}

const AGENT_CLIENTS = [
  {
    id: "claude-code",
    label: "Claude Code",
    steps(setup) {
      const header = agentAuthorization(setup, agentTokenRef(setup));
      const parts = [`claude mcp add --transport http fibril ${setup.url}`];
      if (header) parts.push(`--header "Authorization: ${header}"`);
      return [
        {
          text: `Run in a terminal, in the project to add it to. Add <span class="mono">--scope user</span> to have it in every project.${agentTokenHint(setup)}`,
          code: agentCommand(parts, setup),
        },
        { text: "Then ask it something, for example: what needs attention on the broker?" },
      ];
    },
  },
  {
    id: "cursor",
    label: "Cursor",
    steps(setup) {
      const variable = `\${env:${AGENT_TOKEN_VAR}}`;
      const entry = { url: setup.url };
      const headers = agentHeaders(setup, variable);
      if (headers) entry.headers = headers;
      const link = `cursor://anysphere.cursor-deeplink/mcp/install?name=fibril&config=${encodeURIComponent(agentBase64(JSON.stringify(entry)))}`;
      return [
        {
          text: "Open the install link and confirm in Cursor.",
          link: { href: link, label: "Add to Cursor" },
        },
        {
          text: `Or add this to <span class="mono">~/.cursor/mcp.json</span>, or to <span class="mono">.cursor/mcp.json</span> in one project.${agentTokenHint(setup)}`,
          code: agentJson({ mcpServers: { fibril: entry } }),
        },
      ];
    },
  },
  {
    id: "vscode",
    label: "VS Code",
    steps(setup) {
      const entry = { name: "fibril", type: "http", url: setup.url };
      const headers = agentHeaders(setup, "<token>");
      if (headers) entry.headers = headers;
      const { name: _name, ...server } = entry;
      return [
        {
          text: "Run in a terminal. It adds the server to the user profile, for Copilot's agent mode.",
          code: `code --add-mcp ${agentJsonArgument(entry, setup)}`,
        },
        {
          text: "Or open the install link and confirm in VS Code.",
          link: { href: `vscode:mcp/install?${encodeURIComponent(JSON.stringify(entry))}`, label: "Add to VS Code" },
        },
        {
          text: `Or add it to <span class="mono">.vscode/mcp.json</span> in one workspace.`,
          code: agentJson({ servers: { fibril: server } }),
        },
      ];
    },
  },
  {
    id: "codex",
    label: "Codex",
    steps(setup) {
      let auth = "";
      if (setup.auth === "bearer" && !setup.inline) {
        auth = `\nbearer_token_env_var = "${AGENT_TOKEN_VAR}"`;
      } else if (setup.auth !== "none") {
        auth = `\nhttp_headers = { "Authorization" = "${agentAuthorization(setup, "")}" }`;
      }
      return [
        {
          text: `Add this to <span class="mono">~/.codex/config.toml</span>.${agentTokenHint(setup)}`,
          code: `[mcp_servers.fibril]\nurl = "${setup.url}"${auth}`,
        },
      ];
    },
  },
  {
    id: "gemini",
    label: "Gemini CLI",
    steps(setup) {
      const header = agentAuthorization(setup, agentTokenRef(setup));
      const parts = ["gemini mcp add --transport http"];
      if (header) parts.push(`--header "Authorization: ${header}"`);
      parts.push(`fibril ${setup.url}`);
      return [
        {
          text: `Run in a terminal. Add <span class="mono">--scope user</span> to have it in every project.${agentTokenHint(setup)}`,
          code: agentCommand(parts, setup),
        },
      ];
    },
  },
  {
    id: "windsurf",
    label: "Windsurf",
    steps(setup) {
      const entry = { serverUrl: setup.url };
      const headers = agentHeaders(setup, `\${env:${AGENT_TOKEN_VAR}}`);
      if (headers) entry.headers = headers;
      return [
        {
          text: `Open the MCP configuration from Cascade's settings and add this.${agentTokenHint(setup)}`,
          code: agentJson({ mcpServers: { fibril: entry } }),
        },
      ];
    },
  },
  {
    id: "claude-desktop",
    label: "Claude Desktop",
    steps(setup) {
      return [
        {
          text: `Claude Desktop starts a local program, so it goes through <span class="mono">fibrilctl</span>, which must be installed on the same machine. Open Settings, Developer, Edit Config, and add this.`,
          code: agentJson({ mcpServers: { fibril: agentStdio(setup) } }),
        },
        { text: "Restart Claude Desktop to load it." },
      ];
    },
  },
  {
    id: "other",
    label: "Other",
    steps(setup) {
      const entry = { type: "http", url: setup.url };
      const headers = agentHeaders(setup, "<token>");
      if (headers) entry.headers = headers;
      const header = agentAuthorization(setup, agentTokenRef(setup));
      // In Windows PowerShell 5 a bare `curl` is another command altogether.
      const curl = [`${setup.shell === "powershell" ? "curl.exe" : "curl"} -s ${setup.url}`];
      if (header) curl.push(`-H "Authorization: ${header}"`);
      curl.push('-H "Content-Type: application/json"');
      curl.push(`-d ${agentJsonArgument({ jsonrpc: "2.0", id: 1, method: "tools/list" }, setup)}`);
      return [
        {
          text: `A client that speaks MCP over Streamable HTTP needs the address${header ? " and one header" : ""}. Most accept this form.`,
          code: agentJson({ mcpServers: { fibril: entry } }),
        },
        {
          text: `A client that only starts a local program can use the bridge in <span class="mono">fibrilctl</span>.`,
          code: agentJson({ mcpServers: { fibril: agentStdio(setup) } }),
        },
        {
          text: "To check the endpoint by hand:",
          code: agentCommand(curl, setup),
        },
      ];
    },
  },
];

if (typeof module !== "undefined") {
  module.exports = { AGENT_CLIENTS, agentAuthorization, agentStdio, agentJsonArgument };
}
