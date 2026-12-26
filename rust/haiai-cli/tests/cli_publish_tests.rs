//! `haiai publish` from start to end: the files that the binary writes, served
//! by a stand-in on this machine, must pass the binary's own check.
//!
//! Only a debug build can check a stand-in; see `test_server_port`.
#![cfg(debug_assertions)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

const SERVICE: &str = r#"{
    "protocolVersion": "1.0",
    "messagingUrl": "https://agent.example.com/a2a",
    "skills": [{"id": "echo", "name": "Echo", "description": "Repeats a message", "tags": ["test"]}],
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"]
}"#;

/// An agent in its own folder, and a server for `public` and its DNS record.
struct Owner {
    folder: PathBuf,
    records: Arc<Mutex<Vec<String>>>,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Owner {
    fn new(algorithm: &str) -> (Self, String) {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().canonicalize().unwrap();
        let records = Arc::new(Mutex::new(Vec::new()));
        let owner = Self {
            port: serve(folder.join("public"), records.clone()),
            records,
            folder,
            _dir: dir,
        };
        let init = ["init", "--name", "publish-agent", "--register", "false"];
        let options = ["--domain", "agent.example.com", "--algorithm", algorithm];
        let output = owner
            .command(&[&init[..], &options].concat())
            .env("JACS_PRIVATE_KEY_PASSWORD", common::NEW_AGENT_PASSWORD)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        (owner, text(&output))
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(common::haiai_bin());
        command
            .args(args)
            .current_dir(&self.folder)
            .env("HOME", &self.folder)
            .env("JACS_KEYCHAIN_BACKEND", "disabled")
            .env("HAIAI_TEST_PUBLISH_PORT", self.port.to_string())
            .env_remove("JACS_PRIVATE_KEY_PASSWORD")
            .stdin(Stdio::null());
        command
    }

    /// Run `haiai publish` without the password.
    fn publish(&self, args: &[&str]) -> Output {
        let output = self.command(&[&["publish"], args].concat()).output();
        output.unwrap()
    }

    /// Without a signed card nothing is written.
    fn refuses_card(&self, args: &[&str], reason: &str) {
        let before = contents(&self.folder.join("public"));
        let output = self.publish(args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
        assert!(error.contains("nothing was written"), "{error}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(contents(&self.folder.join("public")) == before);
    }

    fn publish_json(&self, args: &[&str], exit_code: i32) -> Value {
        let output = self.publish(&[args, &["--json"]].concat());
        assert_eq!(output.status.code(), Some(exit_code), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

/// Every file below a folder, with its bytes.
fn contents(folder: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder).into_iter().flatten() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(contents(&path));
        } else {
            files.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    files.sort();
    files
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Serve the files below `site`, and `records` at `/resolve`.
fn serve(site: PathBuf, records: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let Some(Ok(request)) = lines.next() else {
                continue;
            };
            while lines
                .next()
                .is_some_and(|line| line.is_ok_and(|line| !line.is_empty()))
            {}
            let path = request.split(' ').nth(1).unwrap_or_default();
            let body = if path.starts_with("/resolve?") {
                let records = records.lock().unwrap();
                let records: Vec<_> = records
                    .iter()
                    .map(|record| json!({"type": 16, "data": record}))
                    .collect();
                Some(json!({"Status": 0, "AD": false, "Answer": records}).to_string())
            } else {
                std::fs::read_to_string(site.join(path.trim_start_matches('/'))).ok()
            };
            let status = if body.is_some() {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let body = body.unwrap_or_default();
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

fn part<'a>(report: &'a Value, name: &str) -> &'a Value {
    let mut checks = report["checks"].as_array().unwrap().iter();
    checks.find(|check| check["part"] == name).expect(name)
}

#[test]
fn owner_publishes_and_checks_an_identity_without_the_password() {
    let (owner, init) = Owner::new("ed25519");
    assert!(
        init.contains("haiai publish --domain agent.example.com --out ./public"),
        "{init}"
    );

    // Nothing is published yet.
    let report = owner.publish_json(&["--check"], 1);
    assert_eq!(report["ok"], false);
    for name in ["DNS record", "Key document", "Web identity"] {
        assert_eq!(part(&report, name)["status"], "not_published", "{report}");
    }

    // The domain comes from the agent.
    let published = owner.publish_json(&["--out", "public", "--provider", "route53"], 0);
    assert_eq!(published["domain"], "agent.example.com");
    assert_eq!(published["dns_record"]["type"], "TXT");
    assert_eq!(published["agent_card"]["written"], false);
    let value = published["dns_record"]["value"].as_str().unwrap();
    assert!(
        init.contains(value),
        "init and publish print the same record"
    );
    let command = published["provider_command"].as_str().unwrap();
    assert!(command.contains("UPSERT"), "{command}");
    for file in published["files"].as_array().unwrap() {
        assert!(owner
            .folder
            .join("public")
            .join(file.as_str().unwrap())
            .is_file());
    }

    // The files are there, the record is not.
    let output = owner.publish(&["--check"]);
    assert_eq!(output.status.code(), Some(1));
    let shown = text(&output);
    assert!(shown.contains("not published  DNS record"), "{shown}");
    assert!(shown.contains("ok             Key document"), "{shown}");
    assert!(
        shown.contains(value),
        "the next step names the record: {shown}"
    );

    owner.records.lock().unwrap().push(value.to_string());
    let report = owner.publish_json(&["--check"], 0);
    assert_eq!(report["ok"], true);
    assert_eq!(report["dnssec"], false);
    assert_eq!(part(&report, "A2A Agent Card")["status"], "not_published");
    let output = owner.publish(&["--check", "--domain", "agent.example.com"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output).contains("The identity is published correctly."));

    // The web identity contains the domain.
    let report = owner.publish_json(&["--check", "--domain", "other.example.com"], 1);
    assert_eq!(part(&report, "Web identity")["status"], "failed");

    // An agent with this algorithm cannot sign a card, and then nothing changes.
    std::fs::write(owner.folder.join("service.json"), SERVICE).unwrap();
    owner.refuses_card(&["--out", "public", "--a2a", "service.json"], "pq2025");

    // Wrong use writes nothing.
    assert_eq!(owner.publish(&[]).status.code(), Some(2));
    let output = owner.publish(&["--out", "keep/../jacs_keys"]);
    assert_eq!(output.status.code(), Some(1));
    let output = owner.publish(&["--out", "."]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!Path::new(&owner.folder).join(".well-known").exists());
}

#[test]
fn only_an_agent_card_needs_the_password() {
    let (owner, _) = Owner::new("pq2025");
    std::fs::write(owner.folder.join("service.json"), SERVICE).unwrap();
    let args = ["--out", "public", "--a2a", "service.json"];

    owner.refuses_card(&args, "JACS_PRIVATE_KEY_PASSWORD is not set");
    assert!(!owner.folder.join("public").exists());

    let output = owner
        .command(&[&["publish"], &args[..]].concat())
        .env("JACS_PRIVATE_KEY_PASSWORD", common::NEW_AGENT_PASSWORD)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown = text(&output);
    assert!(
        shown.contains("Agent Card:   written and signed"),
        "{shown}"
    );

    let printed = shown.lines().find_map(|line| line.split_once("Value: "));
    let value = printed.expect("the DNS record").1;
    owner.records.lock().unwrap().push(value.to_string());
    let report = owner.publish_json(&["--check"], 0);
    assert_eq!(part(&report, "A2A Agent Card")["status"], "ok", "{report}");

    // No password now: the files stay as they are, each with the others.
    owner.refuses_card(&args, "JACS_PRIVATE_KEY_PASSWORD is not set");

    // The storage flag names the storage of the agent, as in other commands.
    // `remote` holds documents only, never the agent.
    for (storage, configured) in [("fs", "memory"), ("remote", "fs")] {
        let output = owner
            .command(&[&["--storage", storage, "publish"], &args[..]].concat())
            .env("JACS_DEFAULT_STORAGE", configured)
            .env("JACS_PRIVATE_KEY_PASSWORD", common::NEW_AGENT_PASSWORD)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{storage}: {output:?}");
    }

    // Without --a2a the signed card stays, and the check still passes.
    owner.publish_json(&["--out", "public"], 0);
    let report = owner.publish_json(&["--check"], 0);
    assert_eq!(part(&report, "A2A Agent Card")["status"], "ok", "{report}");
}
