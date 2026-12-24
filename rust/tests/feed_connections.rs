//! How online feed requests use the network: shared connections, order, and failed batches.
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use vorda::{
    domain::Package,
    scanner::feeds::{self, FeedSource, Fetch, KEV, OSV},
    Result,
};

type Answer = dyn Fn(&str, &Value) -> (u16, Value) + Send + Sync;

/// A local HTTP/1.1 server that keeps connections open and counts the ones it accepted.
struct Server {
    base: String,
    connections: Arc<AtomicUsize>,
}
impl Server {
    fn start(answer: impl Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static) -> Self {
        Self::start_closing(usize::MAX, answer)
    }
    /// Each connection answers `limit` requests and is dropped when the next one arrives.
    fn start_closing(
        limit: usize,
        answer: impl Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let (count, answer) = (connections.clone(), Arc::new(answer));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let answer = answer.clone();
                thread::spawn(move || serve(stream, limit, &*answer));
            }
        });
        Self { base, connections }
    }
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}
fn serve(mut stream: TcpStream, limit: usize, answer: &Answer) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    for served in 0.. {
        let (mut path, mut length) = (String::new(), 0);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if path.is_empty() {
                path = line.split(' ').nth(1).unwrap().to_owned();
            } else if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            } else if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        if served == limit {
            return;
        }
        let (status, data) = answer(&path, &serde_json::from_slice(&body).unwrap_or_default());
        let data = data.to_string();
        let sent = write!(
            stream,
            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{data}",
            data.len()
        );
        if sent.is_err() {
            return;
        }
    }
}

/// Later requests are answered sooner, so an order taken from arrival would be wrong.
fn sooner_when_later(index: usize) {
    thread::sleep(Duration::from_millis(40 - 5 * (index % 8) as u64));
}

#[test]
fn feed_requests_share_connections_and_keep_their_order() {
    let server = Server::start(|path, _| {
        let index = path.rsplit('/').next().unwrap().parse().unwrap();
        sooner_when_later(index);
        (200, json!({"index": index}))
    });
    let cache = tempfile::tempdir().unwrap();
    let mut fetch = Fetch::new(cache.path(), false);
    let urls: Vec<_> = (0..40)
        .map(|i| format!("{}/detail/{i}", server.base))
        .collect();
    for (i, response) in fetch.get_many(&urls).into_iter().enumerate() {
        assert_eq!(response.unwrap()["data"], json!({"index": i}));
    }
    // One request at a time afterwards needs no new connection either.
    let several = server.connections();
    for i in 40..45 {
        fetch
            .get(&format!("{}/detail/{i}", server.base), None)
            .unwrap();
    }
    assert!(several <= 8, "{several} connections for 40 requests");
    assert_eq!(server.connections(), several);
}

#[test]
fn a_retry_does_not_use_another_connection_the_server_dropped() {
    let server = Server::start_closing(1, |_, _| {
        thread::sleep(Duration::from_millis(100));
        (200, json!({"ok": true}))
    });
    let cache = tempfile::tempdir().unwrap();
    let mut fetch = Fetch::new(cache.path(), false);
    let urls: Vec<_> = (0..8).map(|i| format!("{}/{i}", server.base)).collect();
    assert!(fetch.get_many(&urls).iter().all(|r| r.is_ok()));
    // More dead connections are now open than one request has tries.
    assert!(server.connections() > 3, "{}", server.connections());
    let next = fetch.get(&format!("{}/next", server.base), None);
    assert_eq!(next.unwrap()["data"], json!({"ok": true}));
}

/// The real fetcher, with OSV's address replaced by a local server.
struct LocalOsv {
    fetch: Fetch,
    base: String,
}
impl FeedSource for LocalOsv {
    fn get(&mut self, url: &str, body: Option<&Value>) -> Result<Value> {
        if url == KEV {
            return Ok(json!({"data": {"vulnerabilities": []}, "source_url": url,
                "fetched_at": "2026-12-23T00:00:00Z"}));
        }
        self.fetch.get(&url.replace(OSV, &self.base), body)
    }
    fn get_many(&mut self, urls: &[String]) -> Vec<Result<Value>> {
        let urls: Vec<_> = urls.iter().map(|u| u.replace(OSV, &self.base)).collect();
        self.fetch.get_many(&urls)
    }
    fn post_many(&mut self, url: &str, bodies: &[Value]) -> Vec<Result<Value>> {
        self.fetch.post_many(&url.replace(OSV, &self.base), bodies)
    }
}
fn package(i: usize) -> Package {
    Package {
        name: format!("demo-{i:03}"),
        version: "1.0.0".into(),
        ecosystem: "npm".into(),
        path: "package-lock.json".into(),
        scope: "project".into(),
        extra: Default::default(),
    }
}

#[test]
fn package_batches_run_together_and_one_failure_leaves_coverage_incomplete() {
    // Four batches of 200, 200, 200 and 50 packages; the second always fails.
    let (in_flight, together) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
    let seen = together.clone();
    let server = Server::start(move |path, body| {
        if let Some(id) = path.strip_prefix("/vulns/") {
            let name = id.replace("OSV-", "demo-");
            return (
                200,
                json!({"id": id, "affected": [{"package": {"ecosystem": "npm", "name": name},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}),
            );
        }
        if path != "/querybatch" {
            return (200, json!({"data": []}));
        }
        // Hold every batch until four are held at once; one at a time, that never happens.
        in_flight.fetch_add(1, Ordering::SeqCst);
        let give_up = Instant::now() + Duration::from_secs(5);
        while seen.load(Ordering::SeqCst) < 4 && Instant::now() < give_up {
            seen.fetch_max(in_flight.load(Ordering::SeqCst), Ordering::SeqCst);
            thread::sleep(Duration::from_millis(5));
        }
        in_flight.fetch_sub(1, Ordering::SeqCst);
        let names: Vec<_> = body["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| q["package"]["name"].as_str().unwrap().to_owned())
            .collect();
        let first: usize = names[0].strip_prefix("demo-").unwrap().parse().unwrap();
        sooner_when_later(first / 200);
        if first == 200 {
            return (400, json!({"message": "batch refused"}));
        }
        let vulns = |n: &String| json!({"vulns": [{"id": n.replace("demo-", "OSV-")}]});
        let one_each = names.iter().enumerate();
        (
            200,
            json!({"results": one_each
                .map(|(i, n)| if i == 0 { vulns(n) } else { json!({}) })
                .collect::<Vec<_>>()}),
        )
    });
    let cache = tempfile::tempdir().unwrap();
    let packages: Vec<_> = (0..650).map(package).collect();
    let mut feed = LocalOsv {
        fetch: Fetch::new(cache.path(), false),
        base: server.base.clone(),
    };
    let result = Value::Object(feeds::scan(&packages, &mut feed).unwrap());
    assert_eq!(together.load(Ordering::SeqCst), 4, "batches ran one by one");
    // Each answer still belongs to its own batch.
    let found: BTreeSet<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["package"]["name"].as_str().unwrap(),
                f["advisory"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        found,
        BTreeSet::from([
            ("demo-000", "OSV-000"),
            ("demo-400", "OSV-400"),
            ("demo-600", "OSV-600")
        ])
    );
    // The refused batch is one error, and its 200 packages are failed, never clean.
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["source"], "osv");
    assert!(errors[0]["error"]
        .as_str()
        .unwrap()
        .starts_with("HTTP Error 400:"));
    assert_eq!(
        result["ecosystems"]["npm"],
        json!({"found": 650, "assessed": 450, "failed": 200, "not_assessed": 0})
    );
    let outcomes = result["coverage_evidence"]["package_outcomes"]
        .as_array()
        .unwrap();
    for (i, outcome) in outcomes.iter().enumerate() {
        let expected = if (200..400).contains(&i) {
            "failed"
        } else {
            "checked"
        };
        assert_eq!(outcome, expected, "package {i}");
    }
}
