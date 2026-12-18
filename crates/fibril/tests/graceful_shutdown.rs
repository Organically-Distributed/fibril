//! A planned stop, against real broker processes sent SIGTERM.
//!
//! In a cluster, the stopping broker reports not ready, hands its partitions
//! to the others before it exits, and exits cleanly. Clients keep publishing
//! to the queues it owned. Started again, it reports ready once the
//! partitions it follows have caught up.
//!
//! A standalone broker has nowhere to hand off to: it syncs and exits, and
//! what was confirmed is there after the restart.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fibril_client::{Client, ClientOptions, NewMessage, QueueConfig, SubEvent};
use tokio::process::{Child, Command};

#[allow(dead_code)]
mod common;

const SECRET: &str = "graceful-shutdown-test-secret";

struct Node {
    name: String,
    broker: String,
    admin: String,
    child: Child,
    log: PathBuf,
}

fn spawn(config: &Path, log: &Path) -> Child {
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    Command::new(env!("CARGO_BIN_EXE_fibril-server"))
        .env("FIBRIL_CONFIG", config)
        .env("FIBRIL_CLUSTER_SECRET", SECRET)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn fibril-server")
}

fn cluster_node(root: &Path, id: u64, raft: &[String; 3], broker: &str, admin: &str) -> Node {
    let toml = format!(
        r#"[server]
data_dir = "{data}"

[broker.listener]
bind = "{broker}"
advertise = ["{broker}"]

[admin.listener]
bind = "{admin}"

[coordination]
mode = "ganglion"
node_id = "node-{id}"

[coordination.ganglion]
raft_node_id = {id}
listen = "{listen}"
bootstrap = {bootstrap}
heartbeat_interval_ms = 300
liveness_ttl_ms = 2000
controller_tick_ms = 300
controller_startup_grace_ms = 0
target_followers = 1

[coordination.ganglion.peers]
"1" = "{r1}"
"2" = "{r2}"
"3" = "{r3}"

[coordination.ganglion.assignment_durability]
mode = "majority_durable"
"#,
        data = root.join(format!("data-{id}")).display(),
        listen = raft[id as usize - 1],
        bootstrap = id == 1,
        r1 = raft[0],
        r2 = raft[1],
        r3 = raft[2],
    );
    let config = root.join(format!("node-{id}.toml"));
    std::fs::write(&config, toml).unwrap();
    let log = root.join(format!("node-{id}.log"));
    Node {
        name: format!("node-{id}"),
        broker: broker.to_string(),
        admin: admin.to_string(),
        child: spawn(&config, &log),
        log,
    }
}

/// The status and body of `/readyz`, or `None` while the listener is down.
async fn readyz(admin: &str) -> Option<(u16, String)> {
    let response = reqwest::Client::new()
        .get(format!("http://{admin}/readyz"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .ok()?;
    let status = response.status().as_u16();
    Some((status, response.text().await.unwrap_or_default()))
}

/// Owner of partition 0 of each queue, by topic, as one broker sees it.
async fn owners(admin: &str) -> Vec<(String, String)> {
    let Ok(response) = reqwest::get(format!("http://{admin}/admin/api/topology")).await else {
        return Vec::new();
    };
    let Ok(topology) = response.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    topology["coordination"]["assignments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|assignment| assignment["partition"].as_u64() == Some(0))
        .map(|assignment| {
            (
                assignment["topic"].as_str().unwrap_or_default().to_string(),
                assignment["owner"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

async fn wait_until<F, Fut>(what: &str, timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn terminate(child: &Child) {
    let pid = child.id().expect("the process is running").to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("run kill");
    assert!(sent.success(), "kill -TERM {pid}");
}

async fn publish_until_confirmed(client: &Client, topic: &str, payload: &str) {
    let publisher = client.publisher(topic).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match publisher.publish_confirmed(NewMessage::text(payload)).await {
            Ok(_) => return,
            Err(err) => {
                assert!(
                    Instant::now() < deadline,
                    "publish of {payload} never confirmed: {err}"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn dump_logs(nodes: &[Node]) {
    for node in nodes {
        let log = std::fs::read_to_string(&node.log).unwrap_or_default();
        let tail: Vec<&str> = log.lines().rev().take(60).collect();
        eprintln!("--- {} ---", node.name);
        for line in tail.into_iter().rev() {
            eprintln!("{line}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_node_hands_off_and_exits_cleanly_on_sigterm() {
    let root = common::temp_root("fibril-graceful", "cluster");
    std::fs::create_dir_all(&root).unwrap();
    let raft: [String; 3] = std::array::from_fn(|_| common::free_loopback_addr().to_string());
    let mut nodes: Vec<Node> = (1..=3)
        .map(|id| {
            cluster_node(
                &root,
                id,
                &raft,
                &common::free_loopback_addr().to_string(),
                &common::free_loopback_addr().to_string(),
            )
        })
        .collect();

    let outcome =
        tokio::time::timeout(Duration::from_secs(240), scenario(&root, &raft, &mut nodes)).await;
    if outcome.is_err() {
        dump_logs(&nodes);
        panic!("the scenario did not finish in time");
    }
}

async fn scenario(root: &Path, raft: &[String; 3], nodes: &mut Vec<Node>) {
    for node in nodes.iter() {
        let admin = node.admin.clone();
        wait_until(
            &format!("{} to be ready", node.name),
            Duration::from_secs(90),
            || {
                let admin = admin.clone();
                async move { matches!(readyz(&admin).await, Some((200, _))) }
            },
        )
        .await;
    }

    let topics: Vec<String> = (0..6).map(|n| format!("handoff.{n}")).collect();
    let client = loop {
        match ClientOptions::new()
            .auth("fibril", "fibril")
            .connect(nodes[0].broker.clone())
            .await
        {
            Ok(client) => break client,
            Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
        }
    };
    for topic in &topics {
        let deadline = Instant::now() + Duration::from_secs(60);
        while let Err(err) = client.declare_queue(QueueConfig::new(topic).unwrap()).await {
            assert!(Instant::now() < deadline, "declare {topic}: {err}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        publish_until_confirmed(&client, topic, "before").await;
    }

    // Stop a node that owns something and is not the one the client is on.
    let deadline = Instant::now() + Duration::from_secs(60);
    let victim_name = loop {
        let owner = owners(&nodes[0].admin)
            .await
            .into_iter()
            .map(|(_, owner)| owner)
            .find(|owner| owner != "node-1" && !owner.is_empty());
        if let Some(owner) = owner {
            break owner;
        }
        assert!(
            Instant::now() < deadline,
            "no queue is owned by another node"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let index = nodes
        .iter()
        .position(|node| node.name == victim_name)
        .unwrap();
    let (victim_broker, victim_admin) = (nodes[index].broker.clone(), nodes[index].admin.clone());

    // Everything the victim follows has caught up, so it reports a plain ok.
    wait_until("the victim to report ok", Duration::from_secs(60), || {
        let admin = victim_admin.clone();
        async move {
            readyz(&admin)
                .await
                .is_some_and(|(status, body)| status == 200 && body == "ok")
        }
    })
    .await;

    terminate(&nodes[index].child);

    // While it hands off, it reports that it is going away.
    let mut saw_draining = false;
    let exited = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some((status, body)) = readyz(&victim_admin).await {
                if status == 503 && body.contains("draining") {
                    saw_draining = true;
                }
            }
            if let Ok(Some(status)) = nodes[index].child.try_wait() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the node exits after SIGTERM");
    // Only the lines about the stop: a whole broker log buries the failure.
    let log: String = std::fs::read_to_string(&nodes[index].log)
        .unwrap_or_default()
        .lines()
        .filter(|line| {
            [
                "SIGTERM",
                "shutting down",
                "handed off",
                "drain",
                "shutdown complete",
                "ERROR",
                "WARN",
            ]
            .iter()
            .any(|needle| line.contains(needle))
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(exited.success(), "exit status {exited:?}\n{log}");
    assert!(saw_draining, "/readyz never reported draining\n{log}");
    assert!(log.contains("shutdown complete"), "{log}");
    assert!(
        log.contains("handoff_complete=true") && log.contains("owned_partitions_remaining=0"),
        "ownership was not handed off before the exit\n{log}"
    );

    // Its queues have owners elsewhere, and clients carry on.
    let after = owners(&nodes[0].admin).await;
    assert!(
        after.iter().all(|(_, owner)| owner != &victim_name),
        "{victim_name} still owns a queue: {after:?}"
    );
    for topic in &topics {
        publish_until_confirmed(&client, topic, "after").await;
    }
    let mut sub = client
        .subscribe(&topics[0])
        .unwrap()
        .sub()
        .await
        .expect("subscribe");
    let mut received = 0;
    while received < 2 {
        match tokio::time::timeout(Duration::from_secs(30), sub.recv()).await {
            Ok(SubEvent::Delivery(delivery)) => {
                delivery.complete().await.expect("complete");
                received += 1;
            }
            other => panic!("expected both messages of {}, got {other:?}", topics[0]),
        }
    }

    // Back up, it becomes ready once what it follows has caught up.
    nodes[index] = cluster_node(root, index as u64 + 1, raft, &victim_broker, &victim_admin);
    wait_until(
        "the restarted node to be ready",
        Duration::from_secs(90),
        || {
            let admin = victim_admin.clone();
            async move { matches!(readyz(&admin).await, Some((200, _))) }
        },
    )
    .await;

    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standalone_broker_exits_cleanly_and_keeps_what_it_confirmed() {
    let root = common::temp_root("fibril-graceful", "standalone");
    std::fs::create_dir_all(&root).unwrap();
    let broker = common::free_loopback_addr().to_string();
    let admin = common::free_loopback_addr().to_string();
    let config = root.join("standalone.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\ndata_dir = \"{}\"\n\n[broker.listener]\nbind = \"{broker}\"\n\n[admin.listener]\nbind = \"{admin}\"\n",
            root.join("data").display()
        ),
    )
    .unwrap();
    let log = root.join("standalone.log");
    let wait_ready = || async {
        wait_until("the broker to be ready", Duration::from_secs(60), || {
            let admin = admin.clone();
            async move { matches!(readyz(&admin).await, Some((200, _))) }
        })
        .await;
    };

    let mut child = spawn(&config, &log);
    wait_ready().await;
    let client = ClientOptions::new()
        .auth("fibril", "fibril")
        .connect(broker.clone())
        .await
        .expect("connect");
    publish_until_confirmed(&client, "kept.across.restart", "payload").await;

    terminate(&child);
    let exited = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("the broker exits after SIGTERM")
        .expect("wait");
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(exited.success(), "exit status {exited:?}\n{text}");
    assert!(text.contains("shutdown complete"), "{text}");
    drop(client);

    let _restarted = spawn(&config, &log);
    wait_ready().await;
    let client = ClientOptions::new()
        .auth("fibril", "fibril")
        .connect(broker.clone())
        .await
        .expect("reconnect");
    let mut sub = client
        .subscribe("kept.across.restart")
        .unwrap()
        .sub()
        .await
        .expect("subscribe");
    match tokio::time::timeout(Duration::from_secs(20), sub.recv()).await {
        Ok(SubEvent::Delivery(_)) => {}
        other => {
            panic!("the confirmed message should be delivered after the restart, got {other:?}")
        }
    }
    client.shutdown().await;
}
