//! Online scans only: downloads the parent POMs and imported BOMs a `pom.xml` names from outside
//! the project, and the POMs of its dependencies, from Maven Central (never `~/.m2` or another
//! repository). One scan downloads at most `MAX_FETCHES` POMs of up to `MAX_POM` bytes each,
//! `MAX_BYTES` in all, within `BUDGET`, and asks for each `groupId:artifactId:version` once.

use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, Instant};

pub(super) const MAVEN_CENTRAL: &str = "https://repo.maven.apache.org/maven2";
const MAX_FETCHES: usize = 1024;
const MAX_POM: u64 = 2 * 1024 * 1024;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(120);
const PER_REQUEST: Duration = Duration::from_secs(15);

pub(super) struct Central {
    base: String,
    deadline: Instant,
    fetches: usize,
    bytes: u64,
    client: Option<reqwest::blocking::Client>,
    /// Every answer of this scan, failures included, by `groupId:artifactId:version`.
    answers: HashMap<String, Result<String, String>>,
}

/// A name Maven Central can hold: letters, digits and `-_.+`, not starting with `.`.
fn plain(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && !part.contains("..")
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
}

impl Central {
    pub(super) fn new(base: &str) -> Self {
        Central {
            base: base.trim_end_matches('/').to_string(),
            deadline: Instant::now() + BUDGET,
            fetches: 0,
            bytes: 0,
            client: None,
            answers: HashMap::new(),
        }
    }

    /// The POM text, or why it could not be downloaded.
    pub(super) fn pom(
        &mut self,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> Result<String, String> {
        let key = format!("{group}:{artifact}:{version}");
        if let Some(answer) = self.answers.get(&key) {
            return answer.clone();
        }
        let answer = self.download(group, artifact, version);
        self.answers.insert(key, answer.clone());
        answer
    }

    fn download(&mut self, group: &str, artifact: &str, version: &str) -> Result<String, String> {
        if ![group, artifact, version].iter().all(|p| plain(p)) {
            return Err("its coordinates are not plain Maven names".into());
        }
        if self.fetches >= MAX_FETCHES {
            return Err(format!("this scan already downloaded {MAX_FETCHES} POMs"));
        }
        if self.bytes >= MAX_BYTES {
            return Err(format!(
                "this scan already downloaded {} MB of POMs",
                MAX_BYTES / 1024 / 1024
            ));
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "this scan spent its {} seconds of POM downloads",
                BUDGET.as_secs()
            ));
        }
        self.fetches += 1;
        let url = format!(
            "{}/{}/{artifact}/{version}/{artifact}-{version}.pom",
            self.base,
            group.replace('.', "/")
        );
        if self.client.is_none() {
            self.client = reqwest::blocking::Client::builder()
                .min_tls_version(reqwest::tls::Version::TLS_1_2)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok();
        }
        let client = self.client.as_ref().ok_or("the download failed")?;
        let response = client
            .get(&url)
            .header("User-Agent", "vorda/0.1")
            .timeout(remaining.min(PER_REQUEST))
            .send()
            .map_err(|e| {
                if e.is_timeout() {
                    "the download timed out".to_string()
                } else {
                    "the download failed".to_string()
                }
            })?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        // Every byte read counts, a rejected or failed body included, and no read goes past
        // what is left of the scan's allowance.
        let limit = MAX_POM.min(MAX_BYTES - self.bytes);
        let mut bytes = Vec::new();
        let read = response.take(limit + 1).read_to_end(&mut bytes);
        self.bytes += bytes.len() as u64;
        read.map_err(|_| "the download failed".to_string())?;
        if bytes.len() as u64 > limit {
            return Err(if limit < MAX_POM {
                format!(
                    "this scan already downloaded {} MB of POMs",
                    MAX_BYTES / 1024 / 1024
                )
            } else {
                format!("the POM is larger than {} MB", MAX_POM / 1024 / 1024)
            });
        }
        String::from_utf8(bytes).map_err(|_| "the POM is not UTF-8 text".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, Mutex};

    /// A local repository answering each request with `answer(path)`; returns its base and the paths asked.
    fn repository(
        answer: impl Fn(&str) -> (u16, Vec<u8>) + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/maven2", server.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in server.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                }
                let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                log.lock().unwrap().push(path.clone());
                let (status, body) = answer(&path);
                let mut out = stream;
                let _ = write!(
                    out,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = out.write_all(&body);
            }
        });
        (base, seen)
    }

    #[test]
    fn downloads_each_pom_once_from_the_repository_layout() {
        let (base, seen) = repository(|path| match path {
            "/maven2/org/example/parent/1.0/parent-1.0.pom" => (200, b"<project/>".to_vec()),
            _ => (404, vec![]),
        });
        let mut central = Central::new(&base);
        assert_eq!(
            central.pom("org.example", "parent", "1.0"),
            Ok("<project/>".into())
        );
        assert_eq!(
            central.pom("org.example", "parent", "1.0"),
            Ok("<project/>".into())
        );
        assert_eq!(
            central.pom("org.example", "gone", "2"),
            Err("HTTP 404".into())
        );
        assert_eq!(
            central.pom("org.example", "gone", "2"),
            Err("HTTP 404".into())
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [
                "/maven2/org/example/parent/1.0/parent-1.0.pom",
                "/maven2/org/example/gone/2/gone-2.pom"
            ]
        );
    }

    #[test]
    fn refuses_odd_coordinates_large_poms_and_too_many_downloads() {
        let (base, seen) = repository(|path| {
            if path.contains("big") {
                (200, vec![b' '; MAX_POM as usize + 1])
            } else if path.contains("full") {
                (200, vec![b' '; MAX_POM as usize])
            } else {
                (200, b"<project/>".to_vec())
            }
        });
        let mut central = Central::new(&base);
        for (g, a, v) in [
            ("org/x", "a", "1"),
            ("org.x", "a", "../1"),
            ("org.x", "${a}", "1"),
            ("", "a", "1"),
            (".x", "a", "1"),
        ] {
            assert_eq!(
                central.pom(g, a, v),
                Err("its coordinates are not plain Maven names".into())
            );
        }
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(
            central.pom("org.x", "big", "1"),
            Err("the POM is larger than 2 MB".into())
        );
        assert_eq!(
            central.pom("org.x", "full", "1").map(|t| t.len()),
            Ok(MAX_POM as usize)
        );
        assert_eq!(central.pom("org.x", "fits", "1"), Ok("<project/>".into()));
        for n in 3..MAX_FETCHES {
            assert!(central.pom("org.x", "a", &n.to_string()).is_ok());
        }
        assert_eq!(
            central.pom("org.x", "a", "last"),
            Err(format!("this scan already downloaded {MAX_FETCHES} POMs"))
        );
        assert_eq!(seen.lock().unwrap().len(), MAX_FETCHES);
        // Answers already given still come from this scan's cache.
        assert_eq!(central.pom("org.x", "fits", "1"), Ok("<project/>".into()));
    }

    #[test]
    fn stops_once_the_byte_budget_is_spent() {
        let (base, seen) = repository(|_| (200, b"<project/>".to_vec()));
        let mut central = Central::new(&base);
        central.bytes = MAX_BYTES - 10;
        assert_eq!(central.pom("org.x", "a", "1"), Ok("<project/>".into()));
        assert_eq!(central.bytes, MAX_BYTES);
        central.bytes = MAX_BYTES - 9;
        // A body larger than what is left is refused, and what was read still counts.
        assert_eq!(
            central.pom("org.x", "a", "2"),
            Err("this scan already downloaded 64 MB of POMs".into())
        );
        assert_eq!(central.bytes, MAX_BYTES + 1);
        assert_eq!(
            central.pom("org.x", "a", "3"),
            Err("this scan already downloaded 64 MB of POMs".into())
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn stops_once_the_time_budget_is_spent() {
        let (base, seen) = repository(|_| (200, b"<project/>".to_vec()));
        let mut central = Central::new(&base);
        central.deadline = Instant::now();
        assert_eq!(
            central.pom("org.x", "a", "1"),
            Err("this scan spent its 120 seconds of POM downloads".into())
        );
        assert!(seen.lock().unwrap().is_empty());
    }
}
