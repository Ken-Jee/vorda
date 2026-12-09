use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const PASSWORD: &str = "tf-azure-vm-password-login";
const RBAC: &str = "tf-azure-aks-rbac-disabled";
const ACR_ADMIN: &str = "tf-azure-acr-admin-user";
const ACR_ANONYMOUS: &str = "tf-azure-acr-anonymous-pull";

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

/// The 1-based line of the first setting named `key`.
fn line_of(text: &str, key: &str) -> usize {
    text.lines()
        .position(|line| line.trim_start().starts_with(&format!("{key} ")))
        .unwrap_or_else(|| panic!("{key} not in\n{text}"))
        + 1
}

/// Asserts at most one finding, as (rule, attribute) at that setting's line, and the exact
/// unchecked rows as (object, value).
fn expect(text: &str, finding: Option<(&str, &str)>, unchecked: &[(&str, &str)]) {
    let (exit, result) = run(text);
    let rows = result["findings"].as_array().unwrap();
    match finding {
        Some((rule, key)) => {
            assert_eq!(exit, 3, "{text}\n{result}");
            assert_eq!(rows.len(), 1, "{text}\n{result}");
            assert_eq!(rows[0]["rule"], rule, "{text}\n{result}");
            assert_eq!(rows[0]["attribute"], key, "{text}\n{result}");
            assert_eq!(rows[0]["line"], line_of(text, key), "{text}\n{result}");
            assert_eq!(rows[0]["severity"], "high", "{text}\n{result}");
        }
        None => {
            assert_eq!(exit, 0, "{text}\n{result}");
            assert_eq!(rows.len(), 0, "{text}\n{result}");
        }
    }
    assert_unchecked(&result, unchecked);
}

fn resource(kind: &str, body: &str) -> String {
    format!("resource \"{kind}\" \"r\" {{\n  name = \"r\"\n  {body}\n}}\n")
}

/// Literal spellings of a boolean and whether they read as true; `None` is unreadable.
const BOOLEANS: [(&str, Option<bool>); 8] = [
    ("true", Some(true)),
    ("false", Some(false)),
    ("\"true\"", Some(true)),
    ("\"false\"", Some(false)),
    ("(false)", Some(false)),
    ("var.flag", None),
    ("\"${var.flag}\"", None),
    ("\"no\"", None),
];

#[test]
fn linux_vms_report_password_logins_only_when_turned_on() {
    for kind in [
        "azurerm_linux_virtual_machine",
        "azurerm_linux_virtual_machine_scale_set",
    ] {
        let object = format!("{kind}.r");
        expect(&resource(kind, ""), None, &[]);
        for (value, read) in BOOLEANS {
            let key = "disable_password_authentication";
            let text = resource(kind, &format!("{key} = {value}"));
            match read {
                Some(false) => expect(&text, Some((PASSWORD, key)), &[]),
                Some(true) => expect(&text, None, &[]),
                None => expect(&text, None, &[(&object, key)]),
            }
        }
        // An SSH key next to a password login does not turn the password off.
        let text = resource(
            kind,
            "disable_password_authentication = false\n  admin_ssh_key {\n    username = \"u\"\n  }",
        );
        let (_, result) = run(&text);
        assert_eq!(result["findings"][0]["rule"], PASSWORD, "{result}");
    }
}

#[test]
fn legacy_vms_read_the_linux_configuration_block() {
    for kind in [
        "azurerm_virtual_machine",
        "azurerm_virtual_machine_scale_set",
    ] {
        let object = format!("{kind}.r");
        let linux = |inner: &str| {
            resource(
                kind,
                &format!("os_profile_linux_config {{\n    {inner}\n  }}"),
            )
        };
        let key = "disable_password_authentication";
        for (value, read) in BOOLEANS {
            let text = linux(&format!("{key} = {value}"));
            match read {
                Some(false) => expect(&text, Some((PASSWORD, key)), &[]),
                Some(true) => expect(&text, None, &[]),
                None => expect(&text, None, &[(&object, key)]),
            }
        }
        // Required in the block, so leaving it out is not a valid configuration.
        expect(&linux(""), None, &[(&object, key)]);
        // A Windows machine has no Linux block to check.
        expect(&resource(kind, ""), None, &[]);
        let windows = resource(
            kind,
            "os_profile_windows_config {\n    provision_vm_agent = true\n  }",
        );
        let nested = format!("{object}.os_profile_windows_config");
        expect(&windows, None, &[(&nested, "os_profile_windows_config")]);
        // Shapes the check cannot read.
        let block = "os_profile_linux_config";
        let two = resource(
            kind,
            &format!("{block} {{\n    {key} = true\n  }}\n  {block} {{\n    {key} = false\n  }}"),
        );
        let nested = format!("{object}.{block}");
        expect(
            &two,
            None,
            &[(&object, block), (&nested, block), (&nested, block)],
        );
        let attribute = resource(kind, &format!("{block} = var.linux"));
        expect(&attribute, None, &[(&object, block)]);
        let dynamic = resource(
            kind,
            &format!("dynamic \"{block}\" {{\n    for_each = var.l\n    content {{\n      {key} = false\n    }}\n  }}"),
        );
        let (_, result) = run(&dynamic);
        assert_eq!(result["findings"], json!([]), "{result}");
        assert_eq!(
            result["unchecked"][0]["object"],
            object.as_str(),
            "{result}"
        );
        assert_eq!(result["unchecked"][0]["value"], block, "{result}");
    }
}

#[test]
fn aks_clusters_report_rbac_turned_off_in_either_spelling() {
    let object = "azurerm_kubernetes_cluster.r";
    let key = "role_based_access_control_enabled";
    expect(&resource("azurerm_kubernetes_cluster", ""), None, &[]);
    for (value, read) in BOOLEANS {
        let text = resource("azurerm_kubernetes_cluster", &format!("{key} = {value}"));
        match read {
            Some(false) => expect(&text, Some((RBAC, key)), &[]),
            Some(true) => expect(&text, None, &[]),
            None => expect(&text, None, &[(object, key)]),
        }
        let text = resource(
            "azurerm_kubernetes_cluster",
            &format!("role_based_access_control {{\n    enabled = {value}\n  }}"),
        );
        match read {
            Some(false) => expect(&text, Some((RBAC, "enabled")), &[]),
            Some(true) => expect(&text, None, &[]),
            None => expect(&text, None, &[(object, "enabled")]),
        }
    }
    let empty = resource("azurerm_kubernetes_cluster", "role_based_access_control {}");
    expect(&empty, None, &[(object, "role_based_access_control")]);
    // Other nested blocks of the cluster stay unchecked beside the finding.
    let pool = resource(
        "azurerm_kubernetes_cluster",
        &format!("{key} = false\n  default_node_pool {{\n    name = \"default\"\n  }}"),
    );
    let (exit, result) = run(&pool);
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["findings"][0]["rule"], RBAC, "{result}");
    assert_unchecked(
        &result,
        &[(
            "azurerm_kubernetes_cluster.r.default_node_pool",
            "default_node_pool",
        )],
    );
}

#[test]
fn container_registries_report_the_admin_account_only_when_turned_on() {
    let object = "azurerm_container_registry.r";
    expect(&resource("azurerm_container_registry", ""), None, &[]);
    for (value, read) in BOOLEANS {
        let text = resource(
            "azurerm_container_registry",
            &format!("admin_enabled = {value}"),
        );
        match read {
            Some(true) => expect(&text, Some((ACR_ADMIN, "admin_enabled")), &[]),
            Some(false) => expect(&text, None, &[]),
            None => expect(&text, None, &[(object, "admin_enabled")]),
        }
    }
}

#[test]
fn container_registries_report_anonymous_pull_beside_the_admin_account() {
    let object = "azurerm_container_registry.r";
    let key = "anonymous_pull_enabled";
    for (value, read) in BOOLEANS {
        let text = resource("azurerm_container_registry", &format!("{key} = {value}"));
        match read {
            Some(true) => expect(&text, Some((ACR_ANONYMOUS, key)), &[]),
            Some(false) => expect(&text, None, &[]),
            None => expect(&text, None, &[(object, key)]),
        }
    }
    // Both settings on one registry are two findings.
    let both = resource(
        "azurerm_container_registry",
        "admin_enabled = true\n  anonymous_pull_enabled = true",
    );
    let (exit, result) = run(&both);
    assert_eq!(exit, 3, "{result}");
    let mut rules: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["rule"].as_str().unwrap(), row["line"].as_u64().unwrap()))
        .collect();
    rules.sort();
    assert_eq!(rules, [(ACR_ADMIN, 3), (ACR_ANONYMOUS, 4)], "{result}");
}

#[test]
fn only_unexpanded_hashicorp_azurerm_resources_are_checked() {
    let open =
        "resource \"azurerm_container_registry\" \"r\" {\n  admin_enabled = true\n  EXTRA\n}\n";
    for extra in ["", "provider = azurerm", "provider = azurerm.west"] {
        expect(
            &open.replace("EXTRA", extra),
            Some((ACR_ADMIN, "admin_enabled")),
            &[],
        );
    }
    for (extra, key) in [
        ("provider = google", "provider"),
        ("provider = azurerm.west.x", "provider"),
        ("count = 2", "count"),
        ("for_each = var.r", "for_each"),
    ] {
        expect(
            &open.replace("EXTRA", extra),
            None,
            &[("azurerm_container_registry.r", key)],
        );
    }
    let foreign = format!(
        "terraform {{\n  required_providers {{\n    azurerm = {{\n      source = \"example/azurerm\"\n    }}\n  }}\n}}\n{}",
        open.replace("EXTRA", "")
    );
    let (exit, result) = run(&foreign);
    assert_eq!((exit, &result["findings"]), (0, &json!([])), "{result}");
}

#[test]
fn compute_rules_are_in_the_sarif_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_container_registry\" \"r\" {}\n",
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let ids: Vec<_> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| [PASSWORD, RBAC, ACR_ADMIN, ACR_ANONYMOUS].contains(id))
        .collect();
    assert_eq!(ids, [PASSWORD, RBAC, ACR_ADMIN, ACR_ANONYMOUS]);
}
