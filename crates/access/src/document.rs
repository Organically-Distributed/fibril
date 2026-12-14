//! The policy as it is written, stored and returned by the API.
//!
//! The same field names serve the TOML file form and the JSON form, so a
//! policy copied between a file, the API and the dashboard needs no changes.
//! The document holds no secrets: credentials stay in the user document.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Roles and their assignment to users.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    #[serde(default)]
    pub roles: BTreeMap<String, RoleSpec>,
    /// User name to role names.
    #[serde(default)]
    pub users: BTreeMap<String, Vec<String>>,
}

/// One role as written. Unknown fields are refused so a misspelled `allow`
/// cannot silently produce a role that grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<RuleSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<RuleSpec>,
}

/// One rule, either as a line such as `"publish, consume: billing.**"` or as
/// a table for tools that generate policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleSpec {
    Line(String),
    Table(RuleTable),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTable {
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
}

impl From<&str> for RuleSpec {
    fn from(line: &str) -> Self {
        RuleSpec::Line(line.to_string())
    }
}

impl RuleSpec {
    /// Split the rule into action names and resource patterns, both trimmed.
    /// A line is `actions` or `actions: resources`, each a comma list.
    pub(crate) fn parts(&self) -> (Vec<&str>, Vec<&str>) {
        fn list(text: &str) -> Vec<&str> {
            text.split(',').map(str::trim).collect()
        }
        match self {
            RuleSpec::Line(line) => match line.split_once(':') {
                Some((actions, resources)) => (list(actions), list(resources)),
                None => (list(line), Vec::new()),
            },
            RuleSpec::Table(table) => (
                table.actions.iter().map(|action| action.trim()).collect(),
                table
                    .resources
                    .iter()
                    .map(|resource| resource.trim())
                    .collect(),
            ),
        }
    }
}
