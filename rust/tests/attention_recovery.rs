use serde_json::{json, Value};
use std::collections::BTreeSet;
use vorda::{store::Store, surfaces::mcp};
fn finding(key: &str, scope: &str) -> vorda::domain::Record {
    json!({"key":key,"asset":key,"title":key,"scan_scope":scope})
        .as_object()
        .unwrap()
        .clone()
}
#[test]
fn saved_attention_recovers_seen_delivery_without_mutation_and_ack_keeps_current() {
    let t = tempfile::tempdir().unwrap();
    let mut store = Store::open(t.path()).unwrap();
    store
        .reconcile(
            &[finding("a", "A"), finding("b", "B")],
            &BTreeSet::new(),
            &[],
        )
        .unwrap();
    store.mail("agent", "read", &0.into(), &0.into()).unwrap();
    drop(store);
    let mut store = Store::open(t.path()).unwrap();
    assert_eq!(
        store.mail("agent", "list", &0.into(), &0.into()).unwrap(),
        json!([])
    );
    let response=mcp::call(t.path(),&json!({"method":"tools/call","params":{"name":"attention","arguments":{"reader":"agent","mode":"pending","scope":"A","limit":1}}}),None,None).unwrap();
    let data: Value =
        serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(data["items"].as_array().unwrap().len(), 1);
    assert_eq!(data["items"][0]["key"], "a");
    let id = data["items"][0]["id"].as_i64().unwrap();
    assert_eq!(
        store
            .attention("agent", "pending", Some("A"), 0, 1)
            .unwrap(),
        data
    );
    store.mail("agent", "ack", &id.into(), &0.into()).unwrap();
    assert_eq!(
        store
            .attention("agent", "pending", Some("A"), 0, 1)
            .unwrap()["items"],
        json!([])
    );
    assert_eq!(
        store
            .attention("agent", "current", Some("A"), 0, 1)
            .unwrap()["items"][0]["state"],
        "open"
    );
    let mut writer = Store::open(t.path()).unwrap();
    writer
        .reconcile(&[finding("c", "A")], &BTreeSet::new(), &[])
        .unwrap();
    let page = store
        .attention("agent", "current", Some("A"), 0, 1)
        .unwrap();
    assert!(page["next_cursor"].is_i64());
    assert_eq!(
        store
            .attention(
                "agent",
                "current",
                Some("A"),
                page["next_cursor"].as_i64().unwrap(),
                1
            )
            .unwrap()["items"][0]["key"],
        "c"
    );
}
#[test]
fn concurrent_legacy_open_and_new_schema_refusal() {
    let t = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(t.path().join("mail.db")).unwrap();
    db.execute_batch("CREATE TABLE receipts(reader TEXT,message INTEGER,ack INTEGER DEFAULT 0,snooze REAL DEFAULT 0,PRIMARY KEY(reader,message)); PRAGMA user_version=1;").unwrap();
    drop(db);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let workers = (0..4)
        .map(|_| {
            let path = t.path().to_owned();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                Store::open(&path).unwrap();
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap();
    }
    let store = Store::open(t.path()).unwrap();
    store.db.pragma_update(None, "user_version", 99).unwrap();
    drop(store);
    assert!(Store::open(t.path()).is_err());
}

fn health_open(store: &Store, channel: &str) -> bool {
    let key = format!("health:delivery:{channel}");
    store
        .active()
        .unwrap()
        .iter()
        .any(|f| f["key"] == key.as_str())
}

/// (attempts, last_error present, delivered) of every queued row of a channel.
fn outbox(store: &Store, channel: &str) -> Vec<(i64, bool, i64)> {
    store
        .db
        .prepare("SELECT attempts,last_error IS NOT NULL,delivered FROM outbox WHERE channel=? ORDER BY message")
        .unwrap()
        .query_map([channel], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// A local webhook endpoint bound once for the whole test, so no port is freed and
/// re-bound. It answers 503 until `set_up(true)`, then 200, and keeps the request
/// bodies it accepted. Its accept loop gives up after a deadline, so a regression fails the test
/// instead of hanging it.
struct Hook {
    port: u16,
    up: std::sync::Arc<std::sync::atomic::AtomicBool>,
    bodies: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Hook {
    fn start() -> Self {
        use std::io::{Read, Write};
        use std::sync::{atomic::Ordering, Arc, Mutex};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let (up, stop, bodies) = (up.clone(), stop.clone(), bodies.clone());
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
                while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let text = String::from_utf8_lossy(&request).into_owned();
                        if let Some((header, body)) = text.split_once("\r\n\r\n") {
                            let length = header
                                .lines()
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if body.len() >= length {
                                if up.load(Ordering::SeqCst) {
                                    bodies.lock().unwrap().push(body.to_string());
                                }
                                break;
                            }
                        }
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => request.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let status = if up.load(Ordering::SeqCst) {
                        "200 OK"
                    } else {
                        "503 Service Unavailable"
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                }
            })
        };
        Hook {
            port,
            up,
            bodies,
            stop,
            thread: Some(thread),
        }
    }
    fn url(&self, name: &str) -> String {
        format!("http://127.0.0.1:{}/{name}", self.port)
    }
    fn set_up(&self, up: bool) {
        self.up.store(up, std::sync::atomic::Ordering::SeqCst);
    }
    fn options(&self) -> vorda::delivery::Options {
        vorda::delivery::Options {
            webhook: Some(self.url("hook")),
            ..Default::default()
        }
    }

    fn channel(&self) -> String {
        webhook_channel(&self.url("hook"))
    }

    fn sent(&self) -> Vec<String> {
        self.bodies()
            .iter()
            .flat_map(|body| {
                let batch: Value = serde_json::from_str(body).unwrap();
                batch["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["title"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn bodies(&self) -> Vec<String> {
        self.bodies.lock().unwrap().clone()
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn webhook_channel(url: &str) -> String {
    vorda::delivery::channel_keys(&vorda::delivery::Options {
        webhook: Some(url.into()),
        ..Default::default()
    })
    .unwrap()
    .remove(0)
}

#[test]
fn a_message_stops_retrying_after_24_failed_attempts_and_the_warning_clears() {
    use vorda::delivery::{drain, expire, Options};
    let t = tempfile::tempdir().unwrap();
    let mut store = Store::open(t.path()).unwrap();
    let hook = Hook::start();
    let options = Options {
        webhook: Some(hook.url("hook")),
        ..Default::default()
    };
    let channel = webhook_channel(&hook.url("hook"));
    store
        .reconcile(
            &[finding("f", "s")],
            &BTreeSet::new(),
            std::slice::from_ref(&channel),
        )
        .unwrap();
    assert_eq!(
        drain(&mut store, &options)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    expire(&mut store, std::slice::from_ref(&channel)).unwrap();
    assert!(health_open(&store, &channel), "still retrying");
    let ready = |store: &Store| {
        store
            .db
            .execute(
                "UPDATE outbox SET next_attempt=0 WHERE channel=?",
                [&channel],
            )
            .unwrap();
    };
    store
        .db
        .execute("UPDATE outbox SET attempts=23 WHERE channel=?", [&channel])
        .unwrap();
    ready(&store);
    drain(&mut store, &options).unwrap();
    expire(&mut store, std::slice::from_ref(&channel)).unwrap();
    assert!(!health_open(&store, &channel), "nothing left to retry");
    assert_eq!(outbox(&store, &channel), [(24, true, -1)]);
    ready(&store);
    assert!(drain(&mut store, &options)
        .unwrap()
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        outbox(&store, &channel),
        [(24, true, -1)],
        "no 25th attempt"
    );
}

#[test]
fn a_quiet_week_clears_only_that_channels_warning_and_the_queued_message_sends_when_it_returns() {
    use vorda::{
        cli,
        delivery::{drain, Options},
        domain::ScanOptions,
    };
    let t = tempfile::tempdir().unwrap();
    let project = t.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let mut store = Store::open(&t.path().join("state")).unwrap();
    let hook = Hook::start();
    let (url, other_url) = (hook.url("a"), hook.url("b"));
    let (channel, other) = (webhook_channel(&url), webhook_channel(&other_url));
    store
        .reconcile(
            &[finding("f", "s")],
            &BTreeSet::new(),
            &[channel.clone(), other.clone()],
        )
        .unwrap();
    for endpoint in [&url, &other_url] {
        let failing = Options {
            webhook: Some(endpoint.clone()),
            ..Default::default()
        };
        assert_eq!(
            drain(&mut store, &failing)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    assert!(health_open(&store, &channel) && health_open(&store, &other));
    let queued = outbox(&store, &channel);
    let other_queued = outbox(&store, &other);
    assert!(queued.iter().all(|row| *row == (1, true, 0)));
    // `other` stays recently attempted while `channel` ages: both are unused by every
    // check below, so only the age of the last attempt can tell them apart.
    let age = |store: &Store, days: i64| {
        store
            .db
            .execute(
                "UPDATE outbox SET next_attempt=next_attempt-?1*86400 WHERE channel=?2",
                rusqlite::params![days, channel],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE messages SET created=created-?1*86400",
                rusqlite::params![days],
            )
            .unwrap();
    };
    let mut options = ScanOptions::default();
    options.inventory.roots = vec![project];
    options.offline = true;
    // Under a week quiet: nothing is cleared and every row is untouched.
    age(&store, 6);
    cli::check(&options, &mut store).unwrap();
    assert!(
        health_open(&store, &channel),
        "6 quiet days keep the warning"
    );
    assert!(health_open(&store, &other));
    assert_eq!(outbox(&store, &channel), queued);
    assert_eq!(outbox(&store, &other), other_queued);
    // Over a week quiet: only that channel's warning clears; its rows are kept.
    age(&store, 2);
    cli::check(&options, &mut store).unwrap();
    assert!(!health_open(&store, &channel), "8 quiet days clear it");
    assert!(
        health_open(&store, &other),
        "a recently used channel keeps its warning"
    );
    assert_eq!(
        outbox(&store, &channel),
        queued,
        "no queued message dropped or abandoned"
    );
    assert_eq!(outbox(&store, &other), other_queued);
    cli::check(&options, &mut store).unwrap();
    assert!(
        !health_open(&store, &channel),
        "not raised again without a new failure"
    );
    // The channel returns while its endpoint is still down: a new failure raises the warning.
    options.webhook = Some(url);
    let result = cli::check(&options, &mut store).unwrap();
    assert_eq!(result["delivery_errors"].as_array().unwrap().len(), 1);
    assert!(health_open(&store, &channel));
    assert!(matches!(outbox(&store, &channel)[0], (n, true, 0) if n >= 2));
    // The endpoint comes back: the kept message is delivered.
    hook.set_up(true);
    store
        .db
        .execute(
            "UPDATE outbox SET next_attempt=0 WHERE channel=?",
            [&channel],
        )
        .unwrap();
    let result = cli::check(&options, &mut store).unwrap();
    assert!(result["delivery_errors"].as_array().unwrap().is_empty());
    assert!(hook.bodies().iter().any(|b| b.contains("\"title\":\"f\"")));
    assert!(outbox(&store, &channel).iter().all(|row| row.2 == 1));
    assert!(!health_open(&store, &channel));
    assert_eq!(
        outbox(&store, &other),
        other_queued,
        "the other channel's rows are untouched"
    );
}

#[test]
fn a_webhook_only_gets_messages_from_checks_that_selected_it() {
    use vorda::delivery::drain;
    for failed_first in [false, true] {
        let t = tempfile::tempdir().unwrap();
        let mut store = Store::open(t.path()).unwrap();
        let one = Hook::start();
        let two = Hook::start();
        one.set_up(!failed_first);
        two.set_up(true);
        let queue = |s: &mut Store, title: &str, channels: &[String]| {
            s.reconcile(&[finding(title, title)], &BTreeSet::new(), channels)
                .unwrap();
        };
        queue(&mut store, "prior", &[]);
        queue(&mut store, "A", &[one.channel()]);
        let first = drain(&mut store, &one.options()).unwrap();
        assert_eq!(first.as_array().unwrap().len(), usize::from(failed_first));
        queue(&mut store, "B", &[]);
        queue(&mut store, "C", &[two.channel()]);
        drain(&mut store, &two.options()).unwrap();
        assert_eq!(two.sent(), ["C"]);
        drop(store);
        let mut store = Store::open(t.path()).unwrap();
        one.set_up(true);
        store
            .db
            .execute("UPDATE outbox SET next_attempt=0", [])
            .unwrap();
        queue(&mut store, "D", &[one.channel()]);
        drain(&mut store, &one.options()).unwrap();
        assert_eq!(one.sent(), ["A", "D"], "failed first = {failed_first}");
        assert_eq!(one.bodies().len(), if failed_first { 1 } else { 2 });
    }
}

#[test]
fn unverified_pending_mail_from_an_older_database_stays_local() {
    use vorda::delivery::drain;
    let t = tempfile::tempdir().unwrap();
    let mut store = Store::open(t.path()).unwrap();
    let hook = Hook::start();
    hook.set_up(true);
    let channel = hook.channel();
    store
        .reconcile(
            &[
                finding("never selected", "A"),
                finding("already tried", "B"),
            ],
            &BTreeSet::new(),
            &[],
        )
        .unwrap();
    store
        .persist_assessment("current", &json!({"scan_scope":"current"}))
        .unwrap();
    store.recover_exports().unwrap();
    let export = t.path().join("last-scan.json");
    std::fs::write(&export, r#"{"scan_scope":"older"}"#).unwrap();
    // This version recorded only the first use of a channel. Even a previous
    // attempt is no proof the message was meant for that destination.
    store.db.execute_batch("DROP TABLE outbox;
        CREATE TABLE outbox(message INTEGER,channel TEXT,attempts INTEGER DEFAULT 0,last_error TEXT,next_attempt REAL DEFAULT 0,delivered INTEGER DEFAULT 0,PRIMARY KEY(message,channel));
        CREATE TABLE IF NOT EXISTS delivery_channels(channel TEXT PRIMARY KEY,watermark INTEGER NOT NULL);
        PRAGMA user_version=3;").unwrap();
    store
        .db
        .execute("INSERT INTO delivery_channels VALUES(?,0)", [&channel])
        .unwrap();
    store.db.execute("INSERT INTO outbox(message,channel,attempts,last_error) VALUES(1,?1,0,NULL),(2,?1,1,'timeout')", [&channel]).unwrap();
    drop(store);
    for _ in 0..2 {
        let mut store = Store::open(t.path()).unwrap();
        drain(&mut store, &hook.options()).unwrap();
        assert!(hook.bodies().is_empty(), "{:?}", hook.sent());
        assert_eq!(store.active().unwrap().len(), 2);
        assert_eq!(outbox(&store, &channel), [(0, false, -2), (1, true, -2)]);
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(&export).unwrap()).unwrap()
                ["scan_scope"],
            "current"
        );
    }
    let mut store = Store::open(t.path()).unwrap();
    store
        .reconcile(&[finding("new", "C")], &BTreeSet::new(), &[channel])
        .unwrap();
    drain(&mut store, &hook.options()).unwrap();
    assert_eq!(hook.sent(), ["new"]);
}

#[test]
fn opting_back_in_never_replays_other_updates_to_the_same_finding() {
    use vorda::delivery::drain;
    let t = tempfile::tempdir().unwrap();
    let mut store = Store::open(t.path()).unwrap();
    let one = Hook::start();
    let two = Hook::start();
    one.set_up(true);
    two.set_up(true);
    let both = [one.channel(), two.channel()];
    let update = |title: &str| {
        let mut f = finding("key", "scope");
        f.insert("title".into(), json!(title));
        f
    };
    let empty = BTreeSet::new();
    store.reconcile(&[update("shared")], &empty, &both).unwrap();
    store.reconcile(&[update("private")], &empty, &[]).unwrap();
    store
        .reconcile(&[update("private")], &empty, &both)
        .unwrap();
    store
        .reconcile(&[update("second")], &empty, &both[1..])
        .unwrap();
    let mut health = finding("health", "scope");
    health.insert("kind".into(), json!("health"));
    store.reconcile(&[health], &empty, &[]).unwrap();
    store
        .reconcile(&[], &BTreeSet::from(["key".into()]), &both)
        .unwrap();
    store
        .reconcile(
            &[update("reopened")],
            &empty,
            &[one.channel(), one.channel()],
        )
        .unwrap();
    store
        .reconcile(&[update("first")], &empty, &both[..1])
        .unwrap();
    store.reconcile(&[], &empty, &both).unwrap();
    for hook in [&one, &two] {
        drain(&mut store, &hook.options()).unwrap();
        drain(&mut store, &hook.options()).unwrap();
    }
    assert_eq!(one.sent(), ["shared", "reopened", "first"]);
    assert_eq!(two.sent(), ["shared", "second"]);
}

#[test]
fn a_successful_batch_keeps_the_warning_until_the_queue_is_settled() {
    use vorda::delivery::{drain, expire};
    for count in [1, 49, 50, 51, 101] {
        for delayed in [true, false] {
            let t = tempfile::tempdir().unwrap();
            let mut store = Store::open(t.path()).unwrap();
            let hook = Hook::start();
            let channels = [hook.channel()];
            let options = hook.options();
            store
                .reconcile(&[finding("retry", "A")], &BTreeSet::new(), &channels)
                .unwrap();
            let failed = drain(&mut store, &options).unwrap();
            assert_eq!(failed[0]["channel"], "webhook");
            assert!(health_open(&store, &channels[0]));
            store
                .db
                .execute(
                    "UPDATE outbox SET next_attempt=?",
                    [if delayed {
                        vorda::store::now() + 86400.0
                    } else {
                        0.0
                    }],
                )
                .unwrap();
            hook.set_up(true);
            let newer: Vec<_> = (0..count).map(|n| finding(&n.to_string(), "B")).collect();
            store
                .reconcile(&newer, &BTreeSet::new(), &channels)
                .unwrap();
            let mut due = count + usize::from(!delayed);
            while due > 0 {
                assert_eq!(drain(&mut store, &options).unwrap(), json!([]));
                due = due.saturating_sub(50);
                assert_eq!(
                    health_open(&store, &channels[0]),
                    delayed || due > 0,
                    "new={count}, delayed={delayed}, due={due}"
                );
                expire(&mut store, &channels).unwrap();
                assert_eq!(health_open(&store, &channels[0]), delayed || due > 0);
            }
            if delayed {
                drop(store);
                store = Store::open(t.path()).unwrap();
                assert_eq!(drain(&mut store, &options).unwrap(), json!([]));
                assert!(health_open(&store, &channels[0]));
                assert!(!hook.sent().iter().any(|s| s == "retry"));
                store
                    .db
                    .execute("UPDATE outbox SET next_attempt=0", [])
                    .unwrap();
                assert_eq!(drain(&mut store, &options).unwrap(), json!([]));
            }
            assert_eq!(hook.sent().len(), count + 1);
            assert_eq!(hook.sent().iter().filter(|s| *s == "retry").count(), 1);
            assert!(!health_open(&store, &channels[0]));
        }
    }
}
