//! Google Compute Engine (`google_compute_instance`, `google_compute_project_metadata`,
//! and `google_compute_project_metadata_item`) checks:
//! - IP forwarding enabled (`can_ip_forward = true`)
//! - default Compute Engine service account (`service_account.email`)
//! - full `cloud-platform` OAuth scope on the default service account (`service_account.scopes`)
//! - interactive serial port access enabled (`metadata.serial-port-enable`)
//! - OS Login disabled (`metadata.enable-oslogin`)
//! - project-wide SSH keys allowed (`metadata.block-project-ssh-keys`)
//! - Shielded VM protections explicitly disabled (`shielded_instance_config`)

use super::google::{attribute, boolean, single, span, string, Assessment, Rule};
use super::{direct_resource_attribute, label, unparen, Resources};
use hcl_edit::{
    expr::{Expression, ObjectKey},
    structure::{Block, Body},
};
use std::ops::Range;

pub(super) fn supported(kind: &str) -> bool {
    matches!(
        kind,
        "google_compute_instance"
            | "google_compute_project_metadata"
            | "google_compute_project_metadata_item"
    )
}

const DEFAULT_SA: Rule = Rule {
    id: "tf-gcp-compute-default-service-account",
    message: "This virtual machine uses the default Compute Engine service account, which often has broad project-wide permissions. Create a dedicated least-privilege service account and assign its email in the service_account block.",
    severity: "medium",
};
const FULL_CLOUD_ACCESS: Rule = Rule {
    id: "tf-gcp-compute-full-cloud-access",
    message: "This virtual machine grants the default service account full access to all Google Cloud APIs, widening the impact if the machine is compromised. Switch to a custom service account or narrow service_account.scopes to only the APIs needed.",
    severity: "medium",
};
const IP_FORWARDING: Rule = Rule {
    id: "tf-gcp-compute-ip-forwarding-enabled",
    message: "This virtual machine allows IP forwarding, letting it send and receive traffic for other IP addresses and act as an unintended router. Remove can_ip_forward or set it to false unless this machine is a network appliance.",
    severity: "medium",
};
const SERIAL_PORT: Rule = Rule {
    id: "tf-gcp-compute-serial-port-enabled",
    message: "Serial port access is turned on, allowing interactive console login outside normal SSH controls. Remove serial-port-enable or set it to false.",
    severity: "medium",
};
const OS_LOGIN: Rule = Rule {
    id: "tf-gcp-compute-os-login-disabled",
    message: "OS Login is turned off, falling back to manual SSH keys in metadata instead of central IAM-managed login access. Set enable-oslogin to true in project metadata and do not disable it on individual machines.",
    severity: "medium",
};
const PROJECT_SSH_KEYS: Rule = Rule {
    id: "tf-gcp-compute-project-ssh-keys-enabled",
    message: "This virtual machine does not block project-wide SSH keys, so unless OS Login is on for the project, anyone with a project SSH key can log in to it. Set block-project-ssh-keys to true in metadata or turn on OS Login.",
    severity: "medium",
};
const SHIELDED_VM: Rule = Rule {
    id: "tf-gcp-compute-shielded-vm-disabled",
    message: "This virtual machine turns off Shielded VM protections, weakening defense against boot-level tampering. Set enable_secure_boot, enable_vtpm, and enable_integrity_monitoring to true in shielded_instance_config.",
    severity: "medium",
};

pub(super) static RULES: [&Rule; 7] = [
    &DEFAULT_SA,
    &FULL_CLOUD_ACCESS,
    &IP_FORWARDING,
    &SERIAL_PORT,
    &OS_LOGIN,
    &PROJECT_SSH_KEYS,
    &SHIELDED_VM,
];

pub(super) fn check(resource: &Block, kind: &str, resources: &Resources<'_>, out: &mut Assessment) {
    match kind {
        "google_compute_instance" => instance(resource, resources, out),
        "google_compute_project_metadata" => project_metadata(resource, out),
        "google_compute_project_metadata_item" => project_metadata_item(&resource.body, out),
        _ => {}
    }
}

fn instance(resource: &Block, resources: &Resources<'_>, out: &mut Assessment) {
    let body = &resource.body;
    ip_forwarding(body, out);
    service_account(body, out);
    instance_metadata(resource, resources, out);
    shielded_vm(body, out);
}

fn ip_forwarding(body: &Body, out: &mut Assessment) {
    match attribute(body, "can_ip_forward") {
        Ok(None) => {}
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => out.report(&IP_FORWARDING, "can_ip_forward", span(attr)),
            None => {
                out.unchecked
                    .insert(("can_ip_forward", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn service_account(body: &Body, out: &mut Assessment) {
    // Omitting service_account attaches no service account in Compute Engine.
    let sa = match single(body, "service_account") {
        Ok(Some(block)) => block,
        Ok(None) => return,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let uses_default_sa = match attribute(&sa.body, "email") {
        Ok(None) => {
            out.report(&DEFAULT_SA, "service_account.email", span(sa));
            Some(true)
        }
        Ok(Some(attr)) => {
            if let Some(value) = string(&attr.value) {
                let lower = value.trim().to_ascii_lowercase();
                if lower.is_empty()
                    || lower == "default"
                    || lower.ends_with("@developer.gserviceaccount.com")
                {
                    out.report(&DEFAULT_SA, "service_account.email", span(attr));
                    Some(true)
                } else if lower.contains('@') {
                    Some(false)
                } else {
                    out.unchecked
                        .insert(("email", "expected a service account email or reference"));
                    None
                }
            } else if matches!(
                direct_resource_attribute(&attr.value),
                Some(("google_service_account", _, "email" | "name"))
            ) {
                Some(false)
            } else {
                out.unchecked.insert((
                    "email",
                    "expected a literal email or google_service_account reference",
                ));
                None
            }
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            None
        }
    };

    // Full cloud-platform scope on a custom least-privilege service account is Google's
    // recommended pattern (IAM controls access); only flag cloud-platform on the default SA.
    if uses_default_sa != Some(true) {
        return;
    }

    match attribute(&sa.body, "scopes") {
        Ok(None) => {}
        Ok(Some(attr)) => match unparen(&attr.value) {
            Expression::Array(items) => {
                let mut has_full = false;
                let mut unreadable = false;
                for item in items.iter() {
                    match string(item) {
                        Some(scope) if is_cloud_platform_scope(&scope) => has_full = true,
                        Some(_) => {}
                        None => unreadable = true,
                    }
                }
                if has_full {
                    out.report(&FULL_CLOUD_ACCESS, "service_account.scopes", span(attr));
                }
                if unreadable {
                    out.unchecked
                        .insert(("scopes", "expected literal OAuth scope entries"));
                }
            }
            _ => {
                out.unchecked
                    .insert(("scopes", "expected a literal list of OAuth scopes"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn is_cloud_platform_scope(scope: &str) -> bool {
    matches!(
        scope.trim().to_ascii_lowercase().as_str(),
        "cloud-platform" | "https://www.googleapis.com/auth/cloud-platform"
    )
}

fn metadata_bool(value: &Expression) -> Option<bool> {
    match unparen(value) {
        Expression::Bool(flag) => Some(*flag.value()),
        Expression::String(text) => match text.value().trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        Expression::Number(num) => match num.value().to_string().as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

struct MetadataEntries<'a> {
    serial_port: Option<&'a Expression>,
    os_login: Option<&'a Expression>,
    block_ssh_keys: Option<&'a Expression>,
    has_computed_key: bool,
}

fn read_metadata_object<'a>(
    object: &'a hcl_edit::expr::Object,
    out: &mut Assessment,
) -> MetadataEntries<'a> {
    let mut entries = MetadataEntries {
        serial_port: None,
        os_login: None,
        block_ssh_keys: None,
        has_computed_key: false,
    };
    for (key, value) in object.iter() {
        let name = match key {
            ObjectKey::Ident(id) => Some(id.as_str()),
            ObjectKey::Expression(expr) => expr.as_str(),
        };
        match name {
            Some("serial-port-enable") => {
                if entries.serial_port.is_some() {
                    out.unchecked
                        .insert(("serial-port-enable", "duplicate metadata key"));
                } else {
                    entries.serial_port = Some(value.expr());
                }
            }
            Some("enable-oslogin") => {
                if entries.os_login.is_some() {
                    out.unchecked
                        .insert(("enable-oslogin", "duplicate metadata key"));
                } else {
                    entries.os_login = Some(value.expr());
                }
            }
            Some("block-project-ssh-keys") => {
                if entries.block_ssh_keys.is_some() {
                    out.unchecked
                        .insert(("block-project-ssh-keys", "duplicate metadata key"));
                } else {
                    entries.block_ssh_keys = Some(value.expr());
                }
            }
            Some(_) => {}
            None => {
                entries.has_computed_key = true;
                out.unchecked
                    .insert(("metadata", "computed key in metadata map"));
            }
        }
    }
    entries
}

/// `metadata` written as a block (Terraform 0.11) is not read: say so instead of calling it left out.
fn metadata_block_form(body: &Body, out: &mut Assessment) -> bool {
    let found = body.blocks().any(|block| {
        block.ident.as_str() == "metadata"
            || (block.ident.as_str() == "dynamic" && label(block, 0) == Some("metadata"))
    });
    if found {
        out.unchecked
            .insert(("metadata", "expected a map setting, not a block"));
    }
    found
}

/// What one project metadata resource says about OS Login: `Ok(None)` when it does not set
/// `enable-oslogin`, `Err` when that cannot be told.
fn declared_os_login(kind: &str, body: &Body) -> Result<Option<bool>, ()> {
    if ["count", "for_each"]
        .into_iter()
        .any(|key| body.get_attribute(key).is_some())
    {
        return Err(());
    }
    let value = if kind == "google_compute_project_metadata" {
        let Ok(Some(attr)) = attribute(body, "metadata") else {
            return Err(());
        };
        let Expression::Object(object) = unparen(&attr.value) else {
            return Err(());
        };
        let mut scratch = Assessment::default();
        let entries = read_metadata_object(object, &mut scratch);
        if entries.has_computed_key || !scratch.unchecked.is_empty() {
            return Err(());
        }
        match entries.os_login {
            Some(expr) if !unparen(expr).is_null() => expr,
            _ => return Ok(None),
        }
    } else {
        let key = match attribute(body, "key") {
            Ok(Some(attr)) => string(&attr.value).ok_or(())?,
            _ => return Err(()),
        };
        if key != "enable-oslogin" {
            return Ok(None);
        }
        match attribute(body, "value") {
            Ok(Some(attr)) => &attr.value,
            _ => return Err(()),
        }
    };
    metadata_bool(value).map(Some).ok_or(())
}

/// Both resources name the same project: no `provider` on either, and the same `project`
/// expression or none on both (`project = null` counts as omitted).
fn same_project(a: &Body, b: &Body) -> bool {
    fn project(body: &Body) -> Result<Option<&Expression>, ()> {
        attribute(body, "project")
            .map(|opt| opt.map(|attr| unparen(&attr.value)))
            .map_err(|_| ())
    }
    let (Ok(pa), Ok(pb)) = (project(a), project(b)) else {
        return false;
    };
    a.get_attribute("provider").is_none() && b.get_attribute("provider").is_none() && pa == pb
}

/// Whether project metadata declared in this folder turns on OS Login for the machine's
/// project. With OS Login on, Compute Engine ignores SSH keys kept in metadata, so
/// `block-project-ssh-keys` no longer matters. `None` when the folder leaves it open.
fn project_os_login(instance: &Body, resources: &Resources<'_>) -> Option<bool> {
    let mut answer = Some(false);
    for (&(kind, _), block) in resources {
        if !matches!(
            kind,
            "google_compute_project_metadata" | "google_compute_project_metadata_item"
        ) {
            continue;
        }
        match block.map(|block| (declared_os_login(kind, &block.body), &block.body)) {
            Some((Ok(None | Some(false)), _)) => {}
            Some((Ok(Some(true)), project)) if same_project(instance, project) => {
                return Some(true)
            }
            _ => answer = None,
        }
    }
    answer
}

/// Reports project-wide SSH keys on a machine that does not set `enable-oslogin` itself,
/// unless project metadata in the same folder turns OS Login on (or might).
fn report_project_ssh_keys(
    instance: &Body,
    resources: &Resources<'_>,
    at: Range<usize>,
    out: &mut Assessment,
) {
    match project_os_login(instance, resources) {
        Some(false) => out.report(&PROJECT_SSH_KEYS, "metadata.block-project-ssh-keys", at),
        Some(true) => {}
        None => {
            out.unchecked.insert((
                "enable-oslogin",
                "project metadata in this folder may turn on OS Login for this machine",
            ));
        }
    }
}

fn instance_metadata(resource: &Block, resources: &Resources<'_>, out: &mut Assessment) {
    let body = &resource.body;
    let attr = match attribute(body, "metadata") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            if !metadata_block_form(body, out) {
                report_project_ssh_keys(body, resources, span(resource), out);
            }
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let Expression::Object(object) = unparen(&attr.value) else {
        out.unchecked
            .insert(("metadata", "expected a literal metadata map"));
        return;
    };

    let entries = read_metadata_object(object, out);

    if let Some(expr) = entries.serial_port {
        if !unparen(expr).is_null() {
            match metadata_bool(expr) {
                Some(true) => out.report(&SERIAL_PORT, "metadata.serial-port-enable", span(expr)),
                Some(false) => {}
                None => {
                    out.unchecked
                        .insert(("serial-port-enable", "expected a literal boolean value"));
                }
            }
        }
    }

    // `Some(Some(flag))`: set on the machine, which wins over the project. `Some(None)`: left
    // out, so the project decides. `None`: cannot be told (already listed as unchecked).
    let os_login = match entries.os_login {
        Some(expr) if !unparen(expr).is_null() => match metadata_bool(expr) {
            Some(true) => Some(Some(true)),
            Some(false) => {
                out.report(&OS_LOGIN, "metadata.enable-oslogin", span(expr));
                Some(Some(false))
            }
            None => {
                out.unchecked
                    .insert(("enable-oslogin", "expected a literal boolean value"));
                None
            }
        },
        _ if entries.has_computed_key => None,
        _ => Some(None),
    };

    if os_login == Some(Some(true)) {
        return;
    }

    let at = match entries.block_ssh_keys {
        Some(expr) if !unparen(expr).is_null() => match metadata_bool(expr) {
            Some(true) => return,
            Some(false) => span(expr),
            None => {
                out.unchecked
                    .insert(("block-project-ssh-keys", "expected a literal boolean value"));
                return;
            }
        },
        _ if entries.has_computed_key => return,
        _ => span(attr),
    };
    match os_login {
        Some(Some(true)) | None => {}
        Some(Some(false)) => out.report(&PROJECT_SSH_KEYS, "metadata.block-project-ssh-keys", at),
        Some(None) => report_project_ssh_keys(body, resources, at, out),
    }
}

fn shielded_vm(body: &Body, out: &mut Assessment) {
    let cfg = match single(body, "shielded_instance_config") {
        Ok(Some(block)) => block,
        Ok(None) => return,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    for (key, setting) in [
        (
            "enable_secure_boot",
            "shielded_instance_config.enable_secure_boot",
        ),
        ("enable_vtpm", "shielded_instance_config.enable_vtpm"),
        (
            "enable_integrity_monitoring",
            "shielded_instance_config.enable_integrity_monitoring",
        ),
    ] {
        match attribute(&cfg.body, key) {
            Ok(None) => {}
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(&SHIELDED_VM, setting, span(attr)),
                None => {
                    out.unchecked
                        .insert((key, "expected a literal true or false"));
                }
            },
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }
    }
}

fn project_metadata(resource: &Block, out: &mut Assessment) {
    let attr = match attribute(&resource.body, "metadata") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            if !metadata_block_form(&resource.body, out) {
                out.report(&OS_LOGIN, "metadata.enable-oslogin", span(resource));
            }
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let Expression::Object(object) = unparen(&attr.value) else {
        out.unchecked
            .insert(("metadata", "expected a literal metadata map"));
        return;
    };

    let entries = read_metadata_object(object, out);

    if let Some(expr) = entries.serial_port {
        if !unparen(expr).is_null() {
            match metadata_bool(expr) {
                Some(true) => out.report(&SERIAL_PORT, "metadata.serial-port-enable", span(expr)),
                Some(false) => {}
                None => {
                    out.unchecked
                        .insert(("serial-port-enable", "expected a literal boolean value"));
                }
            }
        }
    }

    match entries.os_login {
        Some(expr) if !unparen(expr).is_null() => match metadata_bool(expr) {
            Some(true) => {}
            Some(false) => out.report(&OS_LOGIN, "metadata.enable-oslogin", span(expr)),
            None => {
                out.unchecked
                    .insert(("enable-oslogin", "expected a literal boolean value"));
            }
        },
        _ if !entries.has_computed_key => {
            out.report(&OS_LOGIN, "metadata.enable-oslogin", span(attr));
        }
        _ => {}
    }
}

fn project_metadata_item(body: &Body, out: &mut Assessment) {
    let key = match attribute(body, "key") {
        Ok(Some(attr)) => match string(&attr.value) {
            Some(key) => key,
            None => {
                out.unchecked
                    .insert(("key", "expected a literal metadata key"));
                return;
            }
        },
        Ok(None) => {
            out.unchecked.insert(("key", "expected a key attribute"));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let value_attr = match attribute(body, "value") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            if matches!(key.as_str(), "serial-port-enable" | "enable-oslogin") {
                out.unchecked
                    .insert(("value", "expected a value attribute"));
            }
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    match key.as_str() {
        "serial-port-enable" => match metadata_bool(&value_attr.value) {
            Some(true) => out.report(&SERIAL_PORT, "value", span(value_attr)),
            Some(false) => {}
            None => {
                out.unchecked
                    .insert(("value", "expected a literal boolean value"));
            }
        },
        "enable-oslogin" => match metadata_bool(&value_attr.value) {
            Some(true) => {}
            Some(false) => out.report(&OS_LOGIN, "value", span(value_attr)),
            None => {
                out.unchecked
                    .insert(("value", "expected a literal boolean value"));
            }
        },
        _ => {}
    }
}
