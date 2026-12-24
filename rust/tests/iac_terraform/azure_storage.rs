use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const PUBLIC: &str = "tf-azure-storage-container-public";
const CONTAINER: &str = "azurerm_storage_container.c";
const ACCOUNT: &str = "azurerm_storage_account.acct";
const UNREAD: (&str, &str) = (CONTAINER, "storage_account");

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

/// Asserts whether the container is reported (at its `container_access_type` line) and the
/// exact unchecked rows.
fn expect(text: &str, public: bool, unchecked: &[(&str, &str)]) {
    let (exit, result) = run(text);
    let all_rows = result["findings"].as_array().unwrap();
    let rows: Vec<&Value> = all_rows
        .iter()
        .filter(|row| row["object"] == CONTAINER)
        .collect();
    if public {
        assert_eq!(exit, 3, "{text}\n{result}");
    } else {
        let expected_exit = if all_rows.is_empty() { 0 } else { 3 };
        assert_eq!(exit, expected_exit, "{text}\n{result}");
    }
    if public {
        let line = text
            .lines()
            .position(|line| line.trim_start().starts_with("container_access_type "))
            .unwrap()
            + 1;
        assert_eq!(rows.len(), 1, "{text}\n{result}");
        assert_eq!(rows[0]["rule"], PUBLIC, "{text}\n{result}");
        assert_eq!(rows[0]["object"], CONTAINER, "{text}\n{result}");
        assert_eq!(
            rows[0]["attribute"], "container_access_type",
            "{text}\n{result}"
        );
        assert_eq!(rows[0]["line"], line, "{text}\n{result}");
        assert_eq!(rows[0]["severity"], "high", "{text}\n{result}");
    } else {
        assert_eq!(rows.len(), 0, "{text}\n{result}");
    }
    assert_unchecked(&result, unchecked);
}

/// A container whose account setting is `reference`, with `access` as its access level line.
fn container(reference: &str, access: &str) -> String {
    format!("resource \"azurerm_storage_container\" \"c\" {{\n  name = \"c\"\n  {reference}\n  {access}\n}}\n")
}

fn account(settings: &str) -> String {
    format!(
        "resource \"azurerm_storage_account\" \"acct\" {{\n  name = \"acct\"\n  account_tier = \"Standard\"\n  {settings}\n}}\n"
    )
}

const BY_NAME: &str = "storage_account_name = azurerm_storage_account.acct.name";
const BY_ID: &str = "storage_account_id = azurerm_storage_account.acct.id";

#[test]
fn blob_and_container_access_levels_are_public() {
    for reference in [BY_NAME, BY_ID] {
        for level in ["blob", "container"] {
            let text = account("")
                + &container(reference, &format!("container_access_type = \"{level}\""));
            expect(&text, true, &[]);
        }
        let paren = account("") + &container(reference, "container_access_type = (\"blob\")");
        expect(&paren, true, &[]);
        expect(&(account("") + &container(reference, "")), false, &[]);
        let null_access = account("") + &container(reference, "container_access_type = null");
        expect(&null_access, false, &[]);
        let private = account("") + &container(reference, "container_access_type = \"private\"");
        expect(&private, false, &[]);
        for unclear in ["\"Blob\"", "\"public\"", "var.access", "\"${var.access}\""] {
            let text =
                account("") + &container(reference, &format!("container_access_type = {unclear}"));
            expect(&text, false, &[(CONTAINER, "container_access_type")]);
        }
    }
}

#[test]
fn an_account_that_blocks_public_access_settles_the_container_as_clean() {
    let public = "container_access_type = \"blob\"";
    for settings in [
        "allow_nested_items_to_be_public = false",
        "allow_nested_items_to_be_public = \"false\"",
        "allow_blob_public_access = false",
        "public_network_access_enabled = false",
    ] {
        let text = account(settings) + &container(BY_NAME, public);
        expect(&text, false, &[]);
    }
    // The same settings turned on, like their default, do not block anything.
    for settings in [
        "allow_nested_items_to_be_public = true",
        "allow_blob_public_access = true",
        "public_network_access_enabled = true",
        "allow_nested_items_to_be_public = null",
    ] {
        let text = account(settings) + &container(BY_NAME, public);
        expect(&text, true, &[]);
    }
    for block in [
        "network_rules {\n    default_action = \"Deny\"\n  }",
        "network_rules {\n    default_action = \"Deny\"\n    ip_rules = []\n  }",
        "network_rules {\n    default_action = \"Deny\"\n    ip_rules = null\n  }",
    ] {
        let deny = account(block) + &container(BY_ID, public);
        expect(&deny, false, &[]);
    }
    let allow =
        account("network_rules {\n    default_action = \"Allow\"\n  }") + &container(BY_ID, public);
    expect(&allow, true, &[]);
    // Deny with public ip_rules still lets listed public IPs read anonymously.
    for ip_rule in [
        "ip_rules = [\"203.0.113.10\"]",
        "ip_rules = [\"0.0.0.0/0\"]",
    ] {
        let text = account(&format!(
            "network_rules {{\n    default_action = \"Deny\"\n    {ip_rule}\n  }}"
        )) + &container(BY_ID, public);
        expect(&text, true, &[]);
    }
    // Unreadable ip_rules under Deny fails closed to finding + unchecked.
    for ip_rule in ["ip_rules = var.ips", "ip_rules = [var.ip]"] {
        let text = account(&format!(
            "network_rules {{\n    default_action = \"Deny\"\n    {ip_rule}\n  }}"
        )) + &container(BY_ID, public);
        expect(&text, true, &[(ACCOUNT, "ip_rules"), UNREAD]);
    }
    // A readable blocking control wins over an unreadable one.
    let mixed =
        account("allow_nested_items_to_be_public = var.p\n  public_network_access_enabled = false")
            + &container(BY_ID, public);
    expect(&mixed, false, &[]);
}

#[test]
fn standalone_network_rules_for_the_account_are_read() {
    let public = container(BY_NAME, "container_access_type = \"container\"");
    let rules = |name: &str, body: &str| {
        format!("resource \"azurerm_storage_account_network_rules\" \"{name}\" {{\n{body}\n}}\n")
    };
    let r1 = "azurerm_storage_account_network_rules.r1";
    let own = "  storage_account_id = azurerm_storage_account.acct.id";
    let own_name = "  storage_account_name = azurerm_storage_account.acct.name";
    let other = "  storage_account_id = azurerm_storage_account.other.id";

    let text = account("") + &public + &rules("r1", &format!("{own}\n  default_action = \"Deny\""));
    expect(&text, false, &[]);

    // Legacy storage_account_name reference also matches.
    let text =
        account("") + &public + &rules("r1", &format!("{own_name}\n  default_action = \"Deny\""));
    expect(&text, false, &[]);

    let text =
        account("") + &public + &rules("r1", &format!("{own}\n  default_action = \"Allow\""));
    expect(&text, true, &[]);

    let text =
        account("") + &public + &rules("r1", &format!("{other}\n  default_action = \"Deny\""));
    expect(&text, true, &[]);

    // Deny with public ip_rules never clears the finding.
    let text = account("")
        + &public
        + &rules(
            "r1",
            &format!("{own}\n  default_action = \"Deny\"\n  ip_rules = [\"198.51.100.5\"]"),
        );
    expect(&text, true, &[]);

    // Expanded or non-azurerm standalone network rules never suppress the finding.
    for (extra, key) in [
        ("count = 0", "count"),
        ("count = 1", "count"),
        ("for_each = toset([])", "for_each"),
        ("for_each = var.rules", "for_each"),
        ("provider = google", "provider"),
        ("provider = var.prov", "provider"),
    ] {
        let text = account("")
            + &public
            + &rules(
                "r1",
                &format!("{own}\n  default_action = \"Deny\"\n  {extra}"),
            );
        expect(
            &text,
            true,
            &[(ACCOUNT, "network_rules"), UNREAD, (r1, key)],
        );
    }

    // Aliased HashiCorp azurerm standalone rule is accepted.
    let text = account("")
        + &public
        + &rules(
            "r1",
            &format!("{own}\n  default_action = \"Deny\"\n  provider = azurerm.west"),
        );
    expect(&text, false, &[]);

    for (body, expected_unchecked) in [
        (
            "  storage_account_id = var.account\n  default_action = \"Deny\"".to_owned(),
            [(ACCOUNT, "network_rules"), UNREAD],
        ),
        (
            format!("{own}\n  default_action = var.action"),
            [UNREAD, (r1, "default_action")],
        ),
        (
            format!("{own}\n  default_action = \"Deny\"\n  ip_rules = var.ips"),
            [UNREAD, (r1, "ip_rules")],
        ),
    ] {
        let text = account("") + &public + &rules("r1", &body);
        expect(&text, true, &expected_unchecked);
    }

    // Whatever order they are read in, one valid denying rule settles it.
    let text = account("")
        + &public
        + &rules(
            "r1",
            "  storage_account_id = var.account\n  default_action = \"Deny\"",
        )
        + &rules("r2", &format!("{own}\n  default_action = \"Deny\""));
    expect(&text, false, &[(ACCOUNT, "network_rules")]);
}

#[test]
fn lifecycle_ignore_changes_prevents_crediting_an_ignored_blocker() {
    let public = "container_access_type = \"blob\"";
    let lifecycle_row = format!("{ACCOUNT}.lifecycle");

    // Ignored blocking attribute leaves the finding standing with an unchecked row.
    for ignore in [
        "all",
        "[allow_nested_items_to_be_public]",
        "[\"allow_nested_items_to_be_public\"]",
        "var.ignored",
    ] {
        let text = account(&format!(
            "allow_nested_items_to_be_public = false\n  lifecycle {{\n    ignore_changes = {ignore}\n  }}"
        )) + &container(BY_NAME, public);
        expect(&text, true, &[(&lifecycle_row, "lifecycle"), UNREAD]);
    }

    // Ignored network_rules (block or nested path) prevents crediting inline Deny.
    for ignore in [
        "[network_rules]",
        "[network_rules[0].default_action]",
        "[\"network_rules.ip_rules\"]",
        "all",
    ] {
        let text = account(&format!(
            "network_rules {{\n    default_action = \"Deny\"\n  }}\n  lifecycle {{\n    ignore_changes = {ignore}\n  }}"
        )) + &container(BY_NAME, public);
        expect(&text, true, &[(&lifecycle_row, "lifecycle"), UNREAD]);
    }

    // Ignoring an unrelated attribute (tags) still lets an unignored blocker settle clean.
    let unrelated = account(
        "allow_nested_items_to_be_public = false\n  lifecycle {\n    ignore_changes = [tags]\n  }",
    ) + &container(BY_NAME, public);
    expect(&unrelated, false, &[(&lifecycle_row, "lifecycle")]);

    // Ignoring one control while an independent control is not ignored still settles clean.
    let backup = account(
        "allow_nested_items_to_be_public = false\n  public_network_access_enabled = false\n  lifecycle {\n    ignore_changes = [allow_nested_items_to_be_public]\n  }",
    ) + &container(BY_NAME, public);
    expect(&backup, false, &[(&lifecycle_row, "lifecycle")]);

    // Ignored default_action or ip_rules on standalone network rules prevents crediting it.
    let rules_res = "azurerm_storage_account_network_rules.r1";
    let rules_lc = format!("{rules_res}.lifecycle");
    for ignore in ["[default_action]", "[ip_rules]", "all"] {
        let text = account("")
            + &container(BY_NAME, public)
            + &format!(
                "resource \"azurerm_storage_account_network_rules\" \"r1\" {{\n  storage_account_id = azurerm_storage_account.acct.id\n  default_action = \"Deny\"\n  lifecycle {{\n    ignore_changes = {ignore}\n  }}\n}}\n"
            );
        expect(&text, true, &[UNREAD, (&rules_lc, "lifecycle")]);
    }
}

#[test]
fn fingerprint_binds_target_storage_account() {
    let public = "container_access_type = \"blob\"";
    let fp = |text: &str| {
        let (exit, result) = run(text);
        assert_eq!(exit, 3, "{text}\n{result}");
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["rule"] == PUBLIC)
            .unwrap()["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let acct_a = "resource \"azurerm_storage_account\" \"a\" {\n  name = \"a\"\n}\n";
    let acct_b = "resource \"azurerm_storage_account\" \"b\" {\n  name = \"b\"\n}\n";
    let fp_a = fp(&(acct_a.to_owned()
        + &container(
            "storage_account_name = azurerm_storage_account.a.name",
            public,
        )));
    let fp_b = fp(&(acct_b.to_owned()
        + &container(
            "storage_account_name = azurerm_storage_account.b.name",
            public,
        )));
    assert_ne!(fp_a, fp_b);

    let fp_lit_a = fp(&container("storage_account_name = \"acct-a\"", public));
    let fp_lit_b = fp(&container("storage_account_name = \"acct-b\"", public));
    assert_ne!(fp_lit_a, fp_lit_b);

    let fp_var_a = fp(&container("storage_account_id = var.acct_a", public));
    let fp_var_b = fp(&container("storage_account_id = var.acct_b", public));
    assert_ne!(fp_var_a, fp_var_b);

    // Moving lines without changing the account keeps the fingerprint identical.
    let shifted = format!(
        "\n\n# comment\n{acct_a}\n{}",
        container(
            "storage_account_name = azurerm_storage_account.a.name",
            public
        )
    );
    assert_eq!(fp_a, fp(&shifted));
}

#[test]
fn an_account_the_scan_cannot_read_leaves_the_finding_with_an_unchecked_row() {
    let public = "container_access_type = \"blob\"";
    // Literal names, variables, data sources, the wrong attribute, or both settings.
    for reference in [
        "storage_account_name = \"acct\"",
        "storage_account_name = var.account",
        "storage_account_name = data.azurerm_storage_account.acct.name",
        "storage_account_name = azurerm_storage_account.acct.id",
        "storage_account_id = azurerm_storage_account.acct.name",
        "storage_account_name = azurerm_storage_account.missing.name",
    ] {
        let text =
            account("allow_nested_items_to_be_public = false") + &container(reference, public);
        expect(&text, true, &[UNREAD]);
    }
    let both = account("allow_nested_items_to_be_public = false")
        + &container(&format!("{BY_NAME}\n  {BY_ID}"), public);
    expect(&both, true, &[UNREAD]);
    // An expanded account, an unreadable flag or network block, or another provider.
    let expanded = account("count = 2\n  allow_nested_items_to_be_public = false")
        + &container(BY_NAME, public);
    expect(&expanded, true, &[(ACCOUNT, "count"), UNREAD]);
    let flag = account("allow_nested_items_to_be_public = var.p") + &container(BY_NAME, public);
    expect(
        &flag,
        true,
        &[(ACCOUNT, "allow_nested_items_to_be_public"), UNREAD],
    );
    let attribute = account("network_rules = var.rules") + &container(BY_NAME, public);
    expect(&attribute, true, &[(ACCOUNT, "network_rules"), UNREAD]);
    let provider = account("provider = google\n  allow_nested_items_to_be_public = false")
        + &container(BY_NAME, public);
    expect(&provider, true, &[(ACCOUNT, "provider"), UNREAD]);
}

#[test]
fn only_unexpanded_hashicorp_azurerm_containers_are_checked() {
    let public = "container_access_type = \"blob\"";
    for extra in ["provider = azurerm", "provider = azurerm.west"] {
        let text = account("") + &container(&format!("{BY_NAME}\n  {extra}"), public);
        expect(&text, true, &[]);
    }
    for (extra, key) in [
        ("provider = google", "provider"),
        ("count = 2", "count"),
        ("for_each = var.c", "for_each"),
    ] {
        let text = account("") + &container(&format!("{BY_NAME}\n  {extra}"), public);
        expect(&text, false, &[(CONTAINER, key)]);
    }
}

#[test]
fn container_rule_is_in_the_sarif_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_storage_container\" \"c\" {}\n",
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let ids: Vec<_> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| *id == PUBLIC)
        .collect();
    assert_eq!(ids, [PUBLIC]);
}
