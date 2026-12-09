use serde_json::{json, Value};
use vorda::{
    domain::Package,
    scanner::feeds::{self, FeedSource},
    Result,
};

/// OSV.dev's version query returns GHSA-vgf2-gvx8-xwc3 for vyper 0.4.1, past GitHub's
/// `< 0.4.1`, because its export leaves the range open and keeps GitHub's end only on the side.
struct Feed(&'static str);
impl FeedSource for Feed {
    fn get(&mut self, url: &str, _: Option<&Value>) -> Result<Value> {
        let data = if url == feeds::KEV {
            json!({"vulnerabilities":[]})
        } else if url.starts_with(feeds::EPSS) {
            json!({"data":[]})
        } else if url.ends_with("/querybatch") {
            json!({"results":[{"vulns":[{"id":"GHSA-vgf2-gvx8-xwc3"}]}]})
        } else if url.ends_with("/vulns/GHSA-vgf2-gvx8-xwc3") {
            json!({"id":"GHSA-vgf2-gvx8-xwc3","affected":[{"package":{"name":"vyper","ecosystem":"PyPI"},
                "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
                "database_specific":{"last_known_affected_version_range":self.0}}]})
        } else {
            panic!("unexpected feed route: {url}");
        };
        Ok(json!({"data":data,"source_url":url,"fetched_at":"2026-11-28T00:00:00Z"}))
    }
}

fn findings(version: &str, bound: &'static str) -> usize {
    let package: Package = serde_json::from_value(json!({"name":"vyper","version":version,"ecosystem":"PyPI","path":"/selected/requirements.txt","scope":"runtime"})).unwrap();
    let result = feeds::scan(&[package], &mut Feed(bound)).unwrap();
    assert_eq!(result["errors"], json!([]));
    // A dropped match still leaves the package checked, not unassessed.
    assert_eq!(result["covered"].as_array().map(Vec::len), Some(1));
    result["findings"].as_array().unwrap().len()
}

#[test]
fn an_online_match_past_githubs_end_of_an_open_range_is_dropped() {
    assert_eq!(findings("0.4.0", "< 0.4.1"), 1);
    assert_eq!(findings("0.4.1", "< 0.4.1"), 0);
    // `<=` names no fix, so a later version is not cleared and OSV's match stands.
    assert_eq!(findings("0.4.2", "<= 0.4.1"), 1);
}
