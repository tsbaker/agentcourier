//! End-to-end checks through the CLI against a real node, each with its own home folder and ports.
use serde_json::Value;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Node(&'static str);

/// The tests run in here and use relative home folders: with an absolute path, a long hostname in the socket's file
/// name exceeds the length limit of Unix socket paths (seen on macOS CI runners).
const DIR: &str = env!("CARGO_TARGET_TMPDIR");

impl Node {
    fn start(tag: &'static str) -> Node {
        let home = Path::new(DIR).join(tag);
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        // Both listeners stay open until both ports are known, so the two ports differ.
        let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let (listen, ipc) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        drop((a, b));
        std::fs::write(home.join("config.toml"), format!("listen = \"127.0.0.1:{listen}\"\nipc_port = {ipc}\nnotify = false\n")).unwrap();
        let n = Node(tag);
        n.json(&["status"]);
        n
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentcourier"));
        c.args(args).current_dir(DIR).env("AGENTCOURIER_HOME", self.0).env_remove("AGENTCOURIER_NAME").stdin(Stdio::null());
        c
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self.cmd(args).output().unwrap();
        assert!(out.status.success(), "agentcourier {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn spawn(&self, args: &[&str]) -> Child {
        self.cmd(args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()
    }

    /// Waits until the node's registered sessions are exactly `names`.
    fn wait_for_agents(&self, names: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = self.json(&["status"]);
            let mut now: Vec<String> = st["local_agents"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
            now.sort();
            if now == names {
                return;
            }
            assert!(Instant::now() < deadline, "local agents stayed {now:?}, expected {names:?}");
            sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.cmd(&["stop"]).output();
    }
}

/// Issue #201: a reader killed while it waits must not take a message that arrives after it is gone.
#[test]
fn killed_reader_leaves_held_message_for_next_reader() {
    let n = Node::start("held");
    let mut reader = n.spawn(&["recv", "--as", "desk", "--wait", "3"]);
    n.wait_for_agents(&["desk"]);
    reader.kill().unwrap();
    reader.wait().unwrap();
    n.wait_for_agents(&[]);
    let sent = n.json(&["send", "desk", "sent while nobody reads"]);
    assert_eq!(sent["status"], "held until the agent connects");
    // Past the killed reader's --wait, when its request used to empty the queue.
    sleep(Duration::from_secs(4));
    let got = n.json(&["recv", "--as", "desk"]);
    assert_eq!(got["messages"][0]["body"], "sent while nobody reads", "{got}");
}

/// A script that reads as NAME gets NAME's messages or an error, never a renamed inbox nobody writes to.
#[test]
fn recv_refuses_a_name_in_use() {
    let n = Node::start("busy");
    let mut holder = n.spawn(&["recv", "--as", "desk", "--wait", "30"]);
    n.wait_for_agents(&["desk"]);
    let out = n.cmd(&["recv", "--as", "desk"]).output().unwrap();
    let agents = n.json(&["status"])["local_agents"].clone();
    holder.kill().unwrap();
    holder.wait().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "recv as a taken name succeeded: {}", String::from_utf8_lossy(&out.stdout));
    assert!(err.contains("desk is in use"), "{err}");
    assert_eq!(agents, serde_json::json!(["desk"]));
}

/// A script calling recv in a loop gets its name back each time, also right after the previous run exited.
#[test]
fn back_to_back_recv_keeps_the_name() {
    let n = Node::start("loop");
    for i in 0..40 {
        let got = n.json(&["recv", "--as", "desk"]);
        assert_eq!(got["messages"], serde_json::json!([]), "run {i}");
    }
}

/// The node's own sender name cannot be read as; recv says so instead of claiming the name is in use.
#[test]
fn recv_refuses_the_reserved_name() {
    let n = Node::start("rsvd");
    let out = n.cmd(&["recv", "--as", "agentcourier"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "recv as the reserved name succeeded");
    assert!(err.contains("reserved"), "{err}");
    n.wait_for_agents(&[]);
}

/// A name whose previous reader is still being torn down is waited for briefly, not refused.
#[test]
fn recv_waits_briefly_for_a_name_being_released() {
    let n = Node::start("grace");
    let mut holder = n.spawn(&["recv", "--as", "desk", "--wait", "30"]);
    n.wait_for_agents(&["desk"]);
    let reader = n.cmd(&["recv", "--as", "desk"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    sleep(Duration::from_millis(200));
    holder.kill().unwrap();
    holder.wait().unwrap();
    let out = reader.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A message that arrives while the wake command runs, after it read the inbox, must get a wake of its own once the
/// cooldown ends, instead of waiting until some later message arrives. Takes about a minute (WAKE_EVERY).
#[cfg(unix)]
#[test]
fn message_arriving_during_a_wake_gets_its_own_wake() {
    use std::os::unix::fs::PermissionsExt;
    let n = Node::start("rewake");
    let dir = std::fs::canonicalize(DIR).unwrap().join("rewake");
    let (script, wakes, got) = (dir.join("wake.sh"), dir.join("wakes.log"), dir.join("got.log"));
    // Reads the inbox first, then stays busy for two seconds, like an answerer still replying.
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho woke >> '{}'\n'{}' recv --as \"$AGENTCOURIER_NAME\" >> '{}'\nsleep 2\n",
            wakes.display(),
            env!("CARGO_BIN_EXE_agentcourier"),
            got.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = dir.join("config.toml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("wake = [\"{}\"]\n{text}", script.display())).unwrap();
    assert!(n.cmd(&["reload"]).output().unwrap().status.success());

    assert_eq!(n.json(&["send", "bot", "first"])["status"], "held; waking agent");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(&got).unwrap_or_default().contains("first") {
        assert!(Instant::now() < deadline, "first wake never read its message");
        sleep(Duration::from_millis(100));
    }
    // The wake already read its inbox and is still running.
    assert_eq!(n.json(&["send", "bot", "second"])["status"], "held; waking agent");

    let deadline = Instant::now() + Duration::from_secs(80);
    while !std::fs::read_to_string(&got).unwrap_or_default().contains("second") {
        assert!(Instant::now() < deadline, "second message was never woken for");
        sleep(Duration::from_millis(500));
    }
    assert_eq!(std::fs::read_to_string(&wakes).unwrap().lines().count(), 2);
}

/// A message from a paired machine that a running session leaves unanswered moves to the always-on answerer.
#[test]
fn unanswered_remote_message_falls_back_to_context() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let a = Node::start("fb-a");
    let b = Node::start("fb-b");
    let dir = std::fs::canonicalize(DIR).unwrap().join("fb-a");
    let (script, got) = (dir.join("wake.sh"), dir.join("got.log"));
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho \"$AGENTCOURIER_NAME\" >> '{g}'\n'{}' recv --as \"$AGENTCOURIER_NAME\" >> '{g}'\n", env!("CARGO_BIN_EXE_agentcourier"), g = got.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = dir.join("config.toml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("wake = [\"{}\"]\n{text}", script.display())).unwrap();
    // The node reads the fallback delay when it starts the timer; restart it with a short one.
    assert!(a.cmd(&["reload"]).output().unwrap().status.success());
    let _ = a.cmd(&["stop"]).output();
    sleep(Duration::from_millis(500));
    let mut start = a.cmd(&["status"]);
    start.env("AGENTCOURIER_FALLBACK_SECS", "2");
    assert!(start.output().unwrap().status.success());

    let inv = String::from_utf8(a.cmd(&["invite", "b"]).output().unwrap().stdout).unwrap();
    let code = inv.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap().to_string();
    let a_cfg = std::fs::read_to_string(&cfg).unwrap();
    let listen = a_cfg.lines().find_map(|l| l.strip_prefix("listen = ")).unwrap().trim_matches('"').to_string();
    let j = b.cmd(&["join", &code, "a", &listen]).output().unwrap();
    assert!(j.status.success(), "join: {}", String::from_utf8_lossy(&j.stderr));

    // A live push session that never answers.
    let mut s = a.cmd(&["mcp", "--channel", "--name", "desk"]);
    s.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).env("AGENTCOURIER_FALLBACK_SECS", "2");
    let mut s = s.spawn().unwrap();
    let mut si = s.stdin.take().unwrap();
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"courier_peers","arguments":{}}}"#,
    ] {
        writeln!(si, "{line}").unwrap();
    }
    a.wait_for_agents(&["desk"]);

    // b sees the answerer online even though no session of that name runs.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let p = b.json(&["peers"]);
        let agents = p["peers"][0]["agents"].as_array().cloned().unwrap_or_default();
        if agents.iter().any(|x| x["name"] == "context" && x["about"].as_str().unwrap_or("").starts_with("ASK HERE")) {
            break;
        }
        assert!(Instant::now() < deadline, "context never showed online: {p}");
        sleep(Duration::from_millis(200));
    }

    let sent = b.cmd(&["send", "desk@a", "where is the CRM?"]).output().unwrap();
    assert!(String::from_utf8_lossy(&sent.stdout).contains("delivered"), "{}", String::from_utf8_lossy(&sent.stdout));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let g = std::fs::read_to_string(&got).unwrap_or_default();
        if g.starts_with("context") && g.contains("where is the CRM?") {
            break;
        }
        assert!(Instant::now() < deadline, "message never reached context: {g:?}");
        sleep(Duration::from_millis(200));
    }
    drop(si);
    let _ = s.kill();
}

/// A reply on a thread the running session started is its answer: it stays with that session and never falls back.
#[test]
fn reply_to_own_question_does_not_fall_back() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let a = Node::start("rq-a");
    let b = Node::start("rq-b");
    let dir = std::fs::canonicalize(DIR).unwrap().join("rq-a");
    let (script, got) = (dir.join("wake.sh"), dir.join("got.log"));
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho \"$AGENTCOURIER_NAME\" >> '{g}'\n'{}' recv --as \"$AGENTCOURIER_NAME\" >> '{g}'\n", env!("CARGO_BIN_EXE_agentcourier"), g = got.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = dir.join("config.toml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("wake = [\"{}\"]\n{text}", script.display())).unwrap();
    let _ = a.cmd(&["stop"]).output();
    sleep(Duration::from_millis(500));
    assert!(a.cmd(&["status"]).env("AGENTCOURIER_FALLBACK_SECS", "2").output().unwrap().status.success());

    let inv = String::from_utf8(a.cmd(&["invite", "b"]).output().unwrap().stdout).unwrap();
    let code = inv.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap().to_string();
    let a_cfg = std::fs::read_to_string(&cfg).unwrap();
    let listen = a_cfg.lines().find_map(|l| l.strip_prefix("listen = ")).unwrap().trim_matches('"').to_string();
    assert!(b.cmd(&["join", &code, "a", &listen]).output().unwrap().status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !a.json(&["peers"])["peers"][0]["online"].as_bool().unwrap_or(false) {
        assert!(Instant::now() < deadline, "b never connected");
        sleep(Duration::from_millis(200));
    }

    // A live session asks b a question on thread t1, then does not check its inbox.
    let mut s = a.cmd(&["mcp", "--channel", "--name", "desk"]);
    s.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut s = s.spawn().unwrap();
    let mut si = s.stdin.take().unwrap();
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"courier_send","arguments":{"to":"x@b","text":"where is the CRM?","thread":"t1"}}}"#,
    ] {
        writeln!(si, "{line}").unwrap();
    }
    a.wait_for_agents(&["desk"]);
    sleep(Duration::from_secs(1));

    let sent = b.cmd(&["send", "desk@a", "it is in courier-outbox", "--thread", "t1"]).output().unwrap();
    assert!(String::from_utf8_lossy(&sent.stdout).contains("delivered"), "{}", String::from_utf8_lossy(&sent.stdout));
    sleep(Duration::from_secs(5));
    let g = std::fs::read_to_string(&got).unwrap_or_default();
    assert!(!g.contains("courier-outbox"), "the reply to desk's own question moved to context: {g:?}");
    drop(si);
    let _ = s.kill();
}

/// The answerer may send from its owner's home folder (not hidden folders or Library); other agents may not.
#[test]
fn context_sends_from_home_others_refused() {
    let a = Node::start("home-a");
    let b = Node::start("home-b");
    // Node a's own folder is its HOME here, so the CLI can run inside it with AGENTCOURIER_HOME=".".
    let home = std::fs::canonicalize(DIR).unwrap().join("home-a");
    std::fs::create_dir_all(home.join("crm")).unwrap();
    std::fs::create_dir_all(home.join(".secret")).unwrap();
    std::fs::write(home.join("crm/list.csv"), "a,b\n1,2\n").unwrap();
    std::fs::write(home.join(".secret/x.csv"), "no\n").unwrap();
    // Restart a's node with HOME pointing at the test home.
    let _ = a.cmd(&["stop"]).output();
    sleep(Duration::from_millis(500));
    assert!(a.cmd(&["status"]).env("HOME", &home).output().unwrap().status.success());
    let inv = String::from_utf8(a.cmd(&["invite", "b"]).output().unwrap().stdout).unwrap();
    let code = inv.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap().to_string();
    let cfg = std::fs::read_to_string(std::fs::canonicalize(DIR).unwrap().join("home-a/config.toml")).unwrap();
    let listen = cfg.lines().find_map(|l| l.strip_prefix("listen = ")).unwrap().trim_matches('"').to_string();
    assert!(b.cmd(&["join", &code, "a", &listen]).output().unwrap().status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !a.json(&["peers"])["peers"][0]["online"].as_bool().unwrap_or(false) {
        assert!(Instant::now() < deadline, "b never connected");
        sleep(Duration::from_millis(200));
    }
    let send = |as_: &str, path: &str| {
        let o = a.cmd(&["send-file", "x@b", path, "--as", as_]).current_dir(&home).env("AGENTCOURIER_HOME", ".").env("HOME", &home).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
    };
    let ok = send("context", "crm/list.csv");
    assert!(!ok.contains("refused") && !ok.contains("Error") && !ok.contains("error"), "context send failed: {ok}");
    assert!(send("context", ".secret/x.csv").contains("hidden folder"), "hidden file was not refused");
    assert!(send("someone", "crm/list.csv").contains("home folder"), "non-context agent was not refused");
}
