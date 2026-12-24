use super::{scan, write};
use serde_json::Value;

const VIP: &str = r#"viewer_certificate {
  iam_certificate_id = "ASCA12345678901234567"
  ssl_support_method = "vip"
  minimum_protocol_version = "SSLv3"
}"#;
const ELB: &str = r#"load_balancer_name = "primary"
policy_name = "clients"
policy_type_name = "SSLNegotiationPolicyType"
"#;
const VERSION: &str = r#"bucket = "orders-store"
versioning_configuration {
  status = "Suspended"
}"#;

fn policy(name: &str) -> String {
    format!("{ELB}policy_attribute {{\n name = \"{name}\"\n value = \"true\"\n}}")
}

fn resource(kind: &str, body: &str) -> String {
    format!("resource aws_{kind} example {{\n{body}\n}}\n")
}

fn inspect(source: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, report) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(report["errors"], serde_json::json!([]), "{report}");
    report
}

#[test]
fn only_explicit_weak_settings_fail_and_approvals_follow_the_target() {
    let protocols = policy("Protocol-TLSv1");
    let cipher = policy("DES-CBC3-SHA");
    for (kind, body, switch, safe, old, new, rule) in [
        (
            "guardduty_detector",
            "enable = false",
            "enable = false",
            "enable = true",
            "example",
            "other",
            "guardduty-suspended",
        ),
        (
            "ebs_encryption_by_default",
            "enabled = false",
            "enabled = false",
            "enabled = true",
            "example",
            "other",
            "ebs-default-encryption-disabled",
        ),
        (
            "api_gateway_domain_name",
            "domain_name = \"api.example.org\"\nsecurity_policy = \"TLS_1_0\"",
            "security_policy = \"TLS_1_0\"",
            "security_policy = \"TLS_1_2\"",
            "api.example.org",
            "api.other.org",
            "api-gateway-tls-1-0",
        ),
        (
            "s3_bucket_versioning",
            VERSION,
            "status = \"Suspended\"",
            "status = \"Enabled\"",
            "Suspended",
            "Disabled",
            "s3-versioning-off",
        ),
        (
            "load_balancer_policy",
            protocols.as_str(),
            "value = \"true\"",
            "value = \"false\"",
            "Protocol-TLSv1",
            "Protocol-SSLv3",
            "elb-legacy-protocols",
        ),
        (
            "load_balancer_policy",
            cipher.as_str(),
            "value = \"true\"",
            "value = \"false\"",
            "primary",
            "secondary",
            "elb-3des",
        ),
        (
            "cloudfront_distribution",
            VIP,
            "minimum_protocol_version = \"SSLv3\"",
            "minimum_protocol_version = \"TLSv1.2_2021\"",
            "ASCA1234",
            "ASCA5678",
            "cloudfront-sslv3",
        ),
    ] {
        let source = resource(kind, body);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let save = |source: &str| write(root, "main.tf", source);
        save(&source);
        let (code, report) = scan(
            root,
            &["main.tf", "--write-baseline", "base.json"],
            "--json",
        );
        assert_eq!(code, 3, "{source}\n{report}");
        assert_eq!(report["unchecked"], serde_json::json!([]), "{report}");
        let rows = report["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["rule"], format!("tf-aws-{rule}"));
        assert_eq!(
            rows[0]["severity"],
            if kind == "s3_bucket_versioning" {
                "medium"
            } else {
                "high"
            }
        );
        assert_eq!(
            rows[0]["line"],
            source.lines().position(|l| l.contains(switch)).unwrap() + 1
        );
        let mut baseline: Value =
            serde_json::from_slice(&std::fs::read(root.join("base.json")).unwrap()).unwrap();
        baseline["accepted"][0]["reason"] = "Reviewed test configuration".into();
        write(root, "base.json", baseline.to_string());
        let args = ["main.tf", "--baseline", "base.json"];
        assert_eq!(scan(root, &args, "--json").0, 0);
        save(&source.replace(old, new));
        let (code, changed) = scan(root, &args, "--json");
        assert_eq!(code, 3, "{source}\n{changed}");
        assert_eq!(changed["findings"][0]["accepted"], false);
        let key = switch.split_whitespace().next().unwrap();
        for replacement in ["", safe, &format!("{key} = var.setting")] {
            let absent = source.replace(switch, replacement);
            assert_eq!(
                inspect(&absent)["findings"],
                serde_json::json!([]),
                "{absent}"
            );
        }
    }
}

#[test]
fn policy_groups_only_explicitly_enabled_protocols_and_separates_cipher_approval() {
    let a = policy("Protocol-TLSv1.1");
    let b = policy("Protocol-SSLv3");
    let c = policy("DES-CBC3-SHA");
    let combine = |x: &str, y: &str| format!("{x}\n{}\n{}", &y[ELB.len()..], &c[ELB.len()..]);
    let check = |body: &str| inspect(&resource("load_balancer_policy", body))["findings"].clone();
    let hits = check(&combine(&a, &b));
    assert_eq!(hits.as_array().unwrap().len(), 2);
    assert_eq!(
        hits[1]["message"],
        "This Classic ELB policy enables legacy protocols Protocol-SSLv3, Protocol-TLSv1.1."
    );
    let renamed = check(&combine(&a, &b).replace("clients", "other"));
    let reordered = check(&combine(&b, &a));
    for i in 0..2 {
        assert_ne!(hits[i]["fingerprint"], renamed[i]["fingerprint"]);
        assert_eq!(hits[i]["fingerprint"], reordered[i]["fingerprint"]);
    }
    let fewer = check(&combine(&a, &b.replace("true", "false")));
    assert_eq!(hits[0]["fingerprint"], fewer[0]["fingerprint"]);
    assert_ne!(hits[1]["fingerprint"], fewer[1]["fingerprint"]);
    for invalid in [
        combine(&a, &policy("Reference-Security-Policy")),
        combine(&a, &a.replace("true", "false")),
        combine(&a, &b.replace("\"true\"", "var.flag")),
        format!("{a}\ndynamic \"policy_attribute\" {{}}"),
        a.replace("SSLNegotiationPolicyType", "PublicKeyPolicyType"),
    ] {
        assert_eq!(check(&invalid), serde_json::json!([]), "{invalid}");
    }
}

#[test]
fn only_unique_unexpanded_direct_targets_with_literal_names_are_checked() {
    let policy = policy("Protocol-TLSv1");
    for (kind, body, original, target, field, key, id) in [
        (
            "s3_bucket_versioning",
            VERSION,
            "\"orders-store\"",
            "s3_bucket",
            "id",
            "bucket",
            "s3-versioning-off",
        ),
        (
            "load_balancer_policy",
            policy.as_str(),
            "\"primary\"",
            "elb",
            "name",
            "name",
            "elb-legacy-protocols",
        ),
    ] {
        let config = resource(
            kind,
            &body.replace(original, &format!("aws_{target}.wu-tang.{field}")),
        );
        let declare =
            |settings: &str| format!("resource aws_{target} wu-tang {{\n{settings}\n}}\n");
        let named = format!("{key} = \"orders-store\"");
        let good = declare(&named);
        let hits = |target: &str| {
            inspect(&format!("{target}{config}"))["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["rule"] == format!("tf-aws-{id}"))
                .cloned()
                .collect::<Vec<_>>()
        };
        let found = hits(&good);
        assert_eq!(found.len(), 1);
        assert_ne!(
            found[0]["fingerprint"],
            hits(&good.replace("orders-store", "archive-store"))[0]["fingerprint"]
        );
        for invalid in [
            String::new(),
            good.replace("wu-tang", "positive1"),
            good.repeat(2),
            declare(&format!("count = 1\n{named}")),
            declare(&format!("for_each = var.items\n{named}")),
            declare(&format!("{key} = var.name")),
            declare(&format!("{key} = local.name")),
            declare(&format!("{key} = lower(\"EXAMPLE\")")),
        ] {
            assert!(hits(&invalid).is_empty(), "{invalid}");
        }
    }
}

#[test]
fn default_conflicting_or_unresolved_viewer_certificates_are_excluded() {
    let cert = "iam_certificate_id = \"ASCA12345678901234567\"";
    let acm = "acm_certificate_arn = \"arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000001\"";
    let check =
        |body: &str| inspect(&resource("cloudfront_distribution", body))["findings"].clone();
    assert_eq!(check(&VIP.replace(cert, acm)).as_array().unwrap().len(), 1);
    for config in [
        VIP.replace(cert, ""),
        VIP.replace(cert, "cloudfront_default_certificate = true"),
        VIP.replace(
            cert,
            &format!("{cert}\n cloudfront_default_certificate = true"),
        ),
        VIP.replace(cert, &format!("{cert}\n {acm}")),
        VIP.replace(cert, "iam_certificate_id = var.cert"),
        VIP.replace("vip", "static-ip"),
        VIP.replace(cert, &acm.replace("us-east-1", "us-west-2")),
        VIP.replace(
            cert,
            &format!("{cert}\n cloudfront_default_certificate = var.default"),
        ),
        VIP.replace("vip", "sni-only"),
        VIP.replace("ssl_support_method = \"vip\"", ""),
        format!("{VIP}\ndynamic \"viewer_certificate\" {{}}"),
        format!("{VIP}\n{VIP}"),
    ] {
        let report = inspect(&resource("cloudfront_distribution", &config));
        assert_eq!(report["findings"], serde_json::json!([]), "{config}");
        assert_eq!(
            report["unchecked"][0]["object"],
            "aws_cloudfront_distribution.example"
        );
    }
}

#[test]
fn approvals_follow_the_region_and_uncertain_deployments_stay_silent() {
    let check = |region: &str| {
        inspect(&format!(
            "provider aws {{ region = {region} }}\n{}",
            resource("guardduty_detector", "enable = false")
        ))["findings"]
            .clone()
    };
    assert_ne!(
        check("\"us-west-2\"")[0]["fingerprint"],
        check("\"us-east-1\"")[0]["fingerprint"]
    );
    assert_eq!(check("var.region"), serde_json::json!([]));
    let computed = inspect("provider aws { region = var.region }\nresource aws_guardduty_detector test { enable = false }");
    assert_eq!(
        computed["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["object"] == "aws_guardduty_detector.test")
            .unwrap()["value"],
        "region"
    );
    for extra in [
        "provider = aws.alias",
        "count = 0",
        "for_each = var.detectors",
        "dynamic \"enable\" {}",
    ] {
        let source = resource("guardduty_detector", &format!("enable = false\n{extra}"));
        assert_eq!(
            inspect(&source)["findings"],
            serde_json::json!([]),
            "{source}"
        );
    }
    for extra in [
        "dynamic \"versioning_configuration\" {}",
        "versioning_configuration { status = \"Enabled\" }",
    ] {
        let source = resource("s3_bucket_versioning", &format!("{VERSION}\n{extra}"));
        assert_eq!(
            inspect(&source)["findings"],
            serde_json::json!([]),
            "{source}"
        );
    }
}

fn elb(options: &[&str]) -> String {
    let mut body = ELB.to_owned();
    for name in options {
        body.push_str(&policy(name)[ELB.len()..]);
        body.push('\n');
    }
    resource("load_balancer_policy", &body)
}

fn check_cipher(name: &str) {
    let out = inspect(&elb(&[name]));
    assert_eq!(out["findings"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["findings"][0]["rule"], "tf-aws-elb-3des");
    assert_eq!(
        out["findings"][0]["message"],
        format!("This Classic ELB policy enables 3DES ciphers {name}.")
    );
    assert_eq!(out["unchecked"], serde_json::json!([]));
}

#[test]
fn des_cbc3_sha() {
    check_cipher("DES-CBC3-SHA");
}
#[test]
fn des_cbc3_md5() {
    check_cipher("DES-CBC3-MD5");
}
#[test]
fn adh_des_cbc3_sha() {
    check_cipher("ADH-DES-CBC3-SHA");
}
#[test]
fn edh_dss_des_cbc3_sha() {
    check_cipher("EDH-DSS-DES-CBC3-SHA");
}
#[test]
fn edh_rsa_des_cbc3_sha() {
    check_cipher("EDH-RSA-DES-CBC3-SHA");
}
#[test]
fn krb5_des_cbc3_sha() {
    check_cipher("KRB5-DES-CBC3-SHA");
}
#[test]
fn krb5_des_cbc3_md5() {
    check_cipher("KRB5-DES-CBC3-MD5");
}
#[test]
fn psk_3des_ede_cbc_sha() {
    check_cipher("PSK-3DES-EDE-CBC-SHA");
}

#[test]
fn adding_a_cipher_reopens_approval_but_reordering_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (a, b) = ("PSK-3DES-EDE-CBC-SHA", "DES-CBC3-SHA");
    write(root, "main.tf", elb(&[a]));
    assert_eq!(
        scan(
            root,
            &["main.tf", "--write-baseline", "base.json"],
            "--json"
        )
        .0,
        3
    );
    let mut base: Value =
        serde_json::from_slice(&std::fs::read(root.join("base.json")).unwrap()).unwrap();
    base["accepted"][0]["reason"] = "Reviewed one cipher".into();
    write(root, "base.json", base.to_string());
    let args = ["main.tf", "--baseline", "base.json"];
    assert_eq!(scan(root, &args, "--json").0, 0);
    write(root, "main.tf", elb(&[a, b]));
    let (code, changed) = scan(root, &args, "--json");
    assert_eq!(code, 3, "{changed}");
    let hit = &changed["findings"][0];
    assert_eq!(hit["accepted"], false);
    assert_eq!(
        hit["message"],
        format!("This Classic ELB policy enables 3DES ciphers {b}, {a}.")
    );
    assert_eq!(
        hit["fingerprint"],
        inspect(&elb(&[b, a]))["findings"][0]["fingerprint"]
    );
}

#[test]
fn uncovered_weak_settings_stay_unchecked_even_beside_a_finding() {
    for name in [
        "RC4-MD5",
        "ECDHE-RSA-RC4-SHA",
        "Protocol-SSLv2",
        "DES-CBC-SHA",
        "EXP-RC2-CBC-MD5",
        "ADH-AES128-SHA",
        "IDEA-CBC-SHA",
        "TLS_RSA_ARCFOUR_128_SHA1",
    ] {
        let out = inspect(&elb(&[name]));
        assert_eq!(out["findings"], serde_json::json!([]), "{out}");
        assert_eq!(out["unchecked"][0]["value"], "policy_attribute", "{name}");
        let mixed = inspect(&elb(&[name, "DES-CBC3-SHA"]));
        assert_eq!(mixed["findings"].as_array().unwrap().len(), 1);
        assert_eq!(mixed["unchecked"][0]["value"], "policy_attribute");
        let off = inspect(&elb(&[name]).replace("\"true\"", "\"false\""));
        assert_eq!(off["unchecked"], serde_json::json!([]));
    }
    for version in ["TLSv1", "TLSv1_2016", "TLSv1.1_2016"] {
        let out = inspect(&resource(
            "cloudfront_distribution",
            &VIP.replace("SSLv3", version),
        ));
        assert_eq!(out["findings"], serde_json::json!([]));
        assert_eq!(out["unchecked"][0]["value"], "minimum_protocol_version");
    }
}

#[test]
fn overrides_and_uncertain_module_calls_do_not_prove_a_setting() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "child/main.tf",
        resource("guardduty_detector", "enable = false"),
    );
    let call = "module detector {\n source = \"./child\"\n count = var.count\n}";
    write(root, "main.tf", call);
    let report = || scan(root, &["."], "--json").1;
    let uncertain = report();
    assert_eq!(uncertain["findings"], serde_json::json!([]));
    assert!(uncertain["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["value"] == "module" && r["object"] == "aws_guardduty_detector.example"));
    write(root, "main.tf", "module detector { source = \"./child\" }");
    assert_eq!(report()["findings"].as_array().unwrap().len(), 1);
    write(root, "child/override.tf", "");
    let overridden = report();
    assert_eq!(overridden["findings"], serde_json::json!([]));
    assert_eq!(overridden["status"], "incomplete");
}
