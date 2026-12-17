//! The Grafana dashboards and Prometheus alert rules under
//! `deploy/monitoring` refer to metrics by name. Nothing ties those names to
//! the exporter at build time, so a renamed or removed metric would leave a
//! panel empty or an alert silent with no error anywhere. This test reads
//! every preset and fails when one names a metric the exporter does not
//! define.
//!
//! The exporter's metric names are taken from its source text, where each is
//! a string literal. That keeps the check free of a running server and of
//! families that only appear in cluster mode.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const EXPORTER_SOURCE: &str = include_str!("../src/metrics_route.rs");

/// Metric name prefixes the exporter owns. `up` and other series Prometheus
/// adds by itself are not checked.
const OWNED_PREFIXES: [&str; 2] = ["fibril_", "process_"];

fn presets_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/monitoring")
}

/// Every identifier in `text` that starts with an owned prefix.
fn metric_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let is_name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut rest = text;
    while let Some(start) = OWNED_PREFIXES
        .iter()
        .filter_map(|prefix| rest.find(prefix))
        .min()
    {
        let preceded = rest[..start].chars().next_back().is_some_and(is_name_char);
        let tail = &rest[start..];
        let end = tail.find(|c: char| !is_name_char(c)).unwrap_or(tail.len());
        if !preceded {
            names.insert(tail[..end].to_string());
        }
        rest = &tail[end.max(1)..];
    }
    names
}

fn exported() -> BTreeSet<String> {
    // Only quoted names count, so a mention in a comment does not make a
    // metric look exported.
    EXPORTER_SOURCE
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|literal| OWNED_PREFIXES.iter().any(|prefix| literal.starts_with(prefix)))
        .filter(|literal| literal.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .map(str::to_string)
        .collect()
}

/// PromQL expressions of one dashboard, from every panel target.
fn dashboard_expressions(dashboard: &serde_json::Value) -> Vec<String> {
    fn walk(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(fields) => {
                for (key, field) in fields {
                    match (key.as_str(), field) {
                        ("expr" | "query" | "definition", serde_json::Value::String(text)) => {
                            found.push(text.clone())
                        }
                        _ => walk(field, found),
                    }
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(dashboard, &mut found);
    found
}

fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("read {}: {err}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == extension))
        .collect();
    found.sort();
    found
}

#[test]
fn the_exporter_source_yields_metric_names() {
    let exported = exported();
    for name in [
        "fibril_broker_published_total",
        "fibril_queue_ready",
        "fibril_attention_items",
        "process_resident_memory_bytes",
    ] {
        assert!(exported.contains(name), "{name} missing from {exported:?}");
    }
}

#[test]
fn dashboards_refer_only_to_exported_metrics() {
    let exported = exported();
    let dashboards = files(&presets_dir().join("grafana/dashboards"), "json");
    assert!(!dashboards.is_empty(), "no dashboards found");
    let mut uids = BTreeSet::new();
    for path in dashboards {
        let text = std::fs::read_to_string(&path).expect("read dashboard");
        let dashboard: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or_else(|err| panic!("{} is not valid JSON: {err}", path.display()));
        let uid = dashboard["uid"].as_str().expect("dashboard uid").to_string();
        assert_eq!(
            path.file_stem().and_then(|stem| stem.to_str()),
            Some(uid.as_str()),
            "a dashboard file is named after its uid"
        );
        assert!(uids.insert(uid), "duplicate uid in {}", path.display());

        let expressions = dashboard_expressions(&dashboard);
        assert!(!expressions.is_empty(), "{} has no queries", path.display());
        for expression in expressions {
            for name in metric_names(&expression) {
                assert!(
                    exported.contains(&name),
                    "{} uses `{name}`, which the broker does not export, in: {expression}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn alert_rules_refer_only_to_exported_metrics() {
    let exported = exported();
    let path = presets_dir().join("prometheus/fibril-alerts.yml");
    let text = std::fs::read_to_string(&path).expect("read alert rules");
    let expressions: Vec<&str> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("expr:"))
        .collect();
    assert!(!expressions.is_empty(), "no alert expressions found");
    for expression in expressions {
        for name in metric_names(expression) {
            assert!(
                exported.contains(&name),
                "the alert rules use `{name}`, which the broker does not export, in: {expression}"
            );
        }
    }
    // Every alert explains itself in the documentation.
    let alerts = text.matches("- alert:").count();
    assert_eq!(alerts, text.matches("runbook_url:").count());
}
