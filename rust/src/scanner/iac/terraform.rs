mod aws_scope;
mod azure_compute;
mod azure_network;
mod azure_provider;
mod azure_transport;
mod deployment;
mod ebs;
mod encryption;
mod google;
mod google_sql;
mod iam_attachment;
mod iam_document;
mod iam_identity;
mod iam_resource;
mod iam_trust;
mod ingress;
mod kubernetes;
mod lambda;
mod s3;

use deployment::{Deployment, Deployments};

use super::{fingerprint, link, open, redact, redact_cut, shown, Report};
use hcl_edit::{
    expr::{Expression, ObjectKey, TraversalOperator},
    structure::{Attribute, Block, BlockLabel, Body},
    Span,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    fs,
    io::Read,
    ops::Range,
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 2 << 20;

pub(super) struct Rule {
    pub id: &'static str,
    pub message: &'static str,
    resources: &'static [&'static str],
    check: Check,
    /// What a finding's line range covers: the matched attribute, or the whole block
    /// that holds it (a security group rule is the block, not one of its settings).
    anchor: Anchor,
}

enum Anchor {
    Attribute,
    Block,
}

enum Check {
    Literal(&'static str, fn(&Expression) -> Option<bool>),
    Ingress,
    LambdaPermission,
    IamAttachment,
    IamIdentity,
    IamTrust,
    IamResource,
    BlockDevice,
    Azure,
    AtRest,
}

pub(super) const RULES: [Rule; 17] = [
    Rule {
        id: "tf-aws-rds-public",
        message: "sets publicly_accessible to true on an RDS database",
        resources: &["aws_db_instance", "aws_rds_cluster_instance"],
        anchor: Anchor::Attribute,
        check: Check::Literal("publicly_accessible", Expression::as_bool),
    },
    Rule {
        id: "tf-aws-redshift-public",
        message: "sets publicly_accessible to true on a Redshift cluster",
        resources: &["aws_redshift_cluster"],
        anchor: Anchor::Attribute,
        check: Check::Literal("publicly_accessible", Expression::as_bool),
    },
    Rule {
        id: "tf-aws-mq-public",
        message: "sets publicly_accessible to true on an MQ broker",
        resources: &["aws_mq_broker"],
        anchor: Anchor::Attribute,
        check: Check::Literal("publicly_accessible", Expression::as_bool),
    },
    Rule {
        id: "tf-aws-dms-public",
        message: "sets publicly_accessible to true on a DMS replication instance",
        resources: &["aws_dms_replication_instance"],
        anchor: Anchor::Attribute,
        check: Check::Literal("publicly_accessible", Expression::as_bool),
    },
    Rule {
        id: "tf-aws-lambda-url-no-auth",
        message: "sets authorization_type to NONE on a Lambda function URL",
        resources: &["aws_lambda_function_url"],
        anchor: Anchor::Attribute,
        check: Check::Literal("authorization_type", |value| match value.as_str()? {
            "NONE" => Some(true),
            "AWS_IAM" => Some(false),
            _ => None,
        }),
    },
    SG_INGRESS,
    Rule {
        id: "tf-aws-lambda-permission-public",
        message: "grants Lambda permissions to a wildcard principal without a fixed source or organization",
        resources: &["aws_lambda_permission"],
        anchor: Anchor::Attribute,
        check: Check::LambdaPermission,
    },
    Rule {
        id: "tf-aws-iam-admin-managed-policy-attached",
        message: "declares an attachment of the AWS-managed AdministratorAccess or IAMFullAccess policy",
        resources: &[],
        anchor: Anchor::Attribute,
        check: Check::IamAttachment,
    },
    iam_identity::ADMIN,
    iam_identity::FULL_IAM,
    iam_identity::PASS_ROLE,
    iam_trust::PUBLIC,
    iam_resource::ECR,
    iam_resource::SQS,
    iam_resource::SNS,
    iam_resource::KMS,
    ebs::RULE,
];

pub(super) fn rule_catalogue() -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES
        .iter()
        .chain(azure_network::RULES)
        .chain(encryption::RULES)
        .map(|rule| (rule.id, rule.message))
        .chain(s3::RULES)
        .chain(ebs::RULES)
        .chain(ingress::RULES)
        .chain(azure_compute::RULES)
        .chain(azure_transport::RULES)
        .chain(google::rule_catalogue())
}

const SG_INGRESS: Rule = Rule {
    id: "tf-aws-sg-admin-port-open",
    message: "allows ingress from a public CIDR to an administrative TCP port",
    resources: &[
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
    ],
    anchor: Anchor::Block,
    check: Check::Ingress,
};

pub(super) fn configuration(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let name = name.as_encoded_bytes();
        name.ends_with(b".tf") || name.ends_with(b".tf.json")
    })
}

pub(super) fn hidden_configuration(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
        && configuration(path)
}

fn discovered_configuration(path: &Path) -> bool {
    configuration(path) && !hidden_configuration(path)
}

pub(super) fn unchecked_row(row: &Value) -> bool {
    row["format"] == "terraform"
}

struct MatchedSetting<'a> {
    attribute: &'a Attribute,
    fingerprint_value: Cow<'a, str>,
    baseline_eligible: bool,
}

struct File {
    path: PathBuf,
    body: Body,
    starts: Vec<usize>,
}

impl File {
    fn read(path: PathBuf) -> Result<Self, String> {
        let mut data = Vec::new();
        open(&path)
            .and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut data))
            .map_err(|error| error.to_string())?;
        if data.len() as u64 > MAX_FILE {
            return Err(format!("larger than {MAX_FILE} bytes (not read)"));
        }
        let text = std::str::from_utf8(&data).map_err(|_| "not valid UTF-8 text".to_string())?;
        let body = hcl_edit::parser::parse_body(text).map_err(|error| {
            let at = error.location();
            format!(
                "not valid HCL at line {}, column {}",
                at.line(),
                at.column()
            )
        })?;
        let starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(i, _)| i + 1))
            .collect();
        Ok(Self { path, body, starts })
    }

    fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|&start| start <= offset)
    }

    fn span(&self, node: &impl Span) -> Range<usize> {
        node.span().expect("parsed Terraform has source spans")
    }

    fn finding(
        &self,
        block: &Block,
        setting: MatchedSetting<'_>,
        object: &str,
        rule: &Rule,
        report: &mut Report,
        ordinals: &mut HashMap<String, u64>,
    ) {
        let attribute = setting.attribute;
        let span = match rule.anchor {
            Anchor::Attribute => self.span(attribute),
            Anchor::Block => self.span(block),
        };
        self.finding_at(
            (rule.id, rule.message),
            (attribute.key.as_str(), span, &setting.fingerprint_value),
            object,
            report,
            ordinals,
        );
        if !setting.baseline_eligible {
            if let Some(finding) = report.findings.last_mut() {
                finding["baseline_eligible"] = json!(false);
            }
        }
    }

    fn finding_at(
        &self,
        (rule, message): (&str, &str),
        place: (&str, Range<usize>, &str),
        object: &str,
        report: &mut Report,
        ordinals: &mut HashMap<String, u64>,
    ) {
        let severity = ingress::severity(rule);
        self.rated_finding_at((rule, message, severity), place, object, report, ordinals);
    }

    fn rated_finding_at(
        &self,
        (rule, message, severity): (&str, &str, &str),
        (attribute, span, value): (&str, Range<usize>, &str),
        object: &str,
        report: &mut Report,
        ordinals: &mut HashMap<String, u64>,
    ) {
        let line = self.line(span.start);
        let path = shown(&self.path);
        let mut finding = json!({
            "rule": rule,
            "format": "terraform",
            "severity": severity,
            "path": path,
            "line": line,
            "end_line": self.line(span.end.saturating_sub(1).max(span.start)),
            "column": span.start - self.starts[line - 1] + 1,
            "object": redact(object),
            "attribute": attribute,
            "message": message,
            "value": value,
        });
        finding["fingerprint"] = json!(fingerprint(ordinals, &path, &finding));
        finding.as_object_mut().unwrap().remove("value");
        report.findings.push(finding);
    }

    /// A finding of a manifest rule on a Kubernetes resource, shown like a manifest finding
    /// but named by its Terraform address.
    fn manifest_finding(
        &self,
        found: super::k8s::Found,
        object: &str,
        report: &mut Report,
        ordinals: &mut HashMap<String, u64>,
    ) {
        let path = shown(&self.path);
        let mut finding = json!({
            "rule": found.rule,
            "format": "terraform",
            "severity": found.severity,
            "path": path,
            "line": found.line,
            "end_line": found.end_line,
            "column": found.column,
            "object": redact(object),
            "message": found.message,
        });
        if let Some(container) = found.container {
            finding["container"] = json!(container);
        }
        if !found.key.is_empty() {
            finding[found.key] = json!(found.value);
        }
        finding["value"] = json!(found.id);
        finding["fingerprint"] = json!(fingerprint(ordinals, &path, &finding));
        finding.as_object_mut().unwrap().remove("value");
        report.findings.push(finding);
    }
}

fn unchecked(
    report: &mut Report,
    path: &Path,
    line: usize,
    object: &str,
    value: &str,
    reason: &str,
) {
    report.unchecked.push(json!({
        "format": "terraform",
        "path": shown(path),
        "line": line,
        "object": redact(object),
        "value": redact(value),
        "reason": reason,
    }));
}

fn label(block: &Block, index: usize) -> Option<&str> {
    block.labels.get(index).map(|label| match label {
        BlockLabel::String(value) => value.value().as_str(),
        BlockLabel::Ident(value) => value.as_str(),
    })
}

fn resource(block: &Block) -> Option<(&str, &str)> {
    if block.ident.as_str() != "resource" || block.labels.len() != 2 {
        return None;
    }
    label(block, 0).zip(label(block, 1))
}

fn declared_aws(body: &Body) -> bool {
    body.blocks()
        .filter(|block| block.ident.as_str() == "terraform")
        .flat_map(|block| block.body.blocks())
        .filter(|block| block.ident.as_str() == "required_providers")
        .all(|block| {
            block
                .body
                .attributes()
                .filter(|attr| attr.key.as_str() == "aws")
                .all(|attr| {
                    attr.value.as_object().is_some_and(|object| {
                        object.iter().all(|(key, value)| match key {
                            ObjectKey::Ident(id) if id.as_str() == "source" => {
                                aws_source(value.expr())
                            }
                            ObjectKey::Expression(expr) => match expr.as_str() {
                                Some("source") => aws_source(value.expr()),
                                Some(_) => true,
                                None => false,
                            },
                            ObjectKey::Ident(_) => true,
                        })
                    })
                })
        })
}

fn aws_source(value: &Expression) -> bool {
    matches!(
        value.as_str(),
        Some("hashicorp/aws" | "registry.terraform.io/hashicorp/aws")
    )
}

#[derive(Default)]
struct Scope {
    all: bool,
    named: HashMap<OsString, PathBuf>,
}

struct Folder {
    scope: Scope,
    files: Vec<File>,
    complete: bool,
}

impl Folder {
    fn s3(&self) -> s3::Module<'_> {
        let (aws, resources, ..) = folder_resources(&self.files);
        s3::Module::new(&self.files, aws, duplicates(&resources))
    }
}

pub(super) fn scan(report: &mut Report) {
    let mut folders = BTreeMap::<_, (PathBuf, Scope)>::new();
    for (path, named) in std::mem::take(&mut report.terraform) {
        if named && !discovered_configuration(&path) {
            if let Some(file) = read_configuration(path, report) {
                assess(
                    &[file],
                    &Scope {
                        all: true,
                        ..Scope::default()
                    },
                    true,
                    Deployment::ROOT,
                    &s3::ExternalControls::default(),
                    report,
                );
            }
            continue;
        }
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let (display, scope) = folders
            .entry(key)
            .or_insert_with(|| (dir.into(), Scope::default()));
        if named {
            scope
                .named
                .insert(path.file_name().expect("Terraform filename").into(), path);
        } else {
            *display = dir.into();
            scope.all = true;
        }
    }
    let mut paths = Vec::new();
    let mut loaded = Vec::new();
    for (path, (dir, scope)) in folders {
        if let Some(folder) = read_folder(&dir, scope, report) {
            paths.push(path);
            loaded.push(folder);
        }
    }
    let keys: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
    let deployment = Deployments::new(&loaded, &keys);
    for (index, folder) in loaded.iter().enumerate() {
        let group = &deployment.groups[deployment.membership[index]];
        let external = s3::ExternalControls {
            folder: index,
            unknown: group.unknown,
            controls: &group.controls,
            unread: &group.unread,
        };
        assess(
            &folder.files,
            &folder.scope,
            folder.complete,
            deployment.states[index],
            &external,
            report,
        );
    }
}

fn read_folder(dir: &Path, scope: Scope, report: &mut Report) -> Option<Folder> {
    let mut entries =
        match fs::read_dir(dir).and_then(|dirs| dirs.collect::<std::io::Result<Vec<_>>>()) {
            Ok(entries) => entries,
            Err(error) => {
                report.error(&shown(dir), &error.to_string());
                return None;
            }
        };
    entries.sort_by_cached_key(fs::DirEntry::file_name);
    let errors_before = report.errors.len();
    let unchecked_before = report.unchecked.len();
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.path();
        if !discovered_configuration(&path) {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if link(kind, &path) => {
                report.error(&shown(&path), "symbolic link (not followed)")
            }
            Ok(kind) if kind.is_dir() => {}
            Ok(kind) if kind.is_file() => {
                let path = scope.named.get(&entry.file_name()).cloned().unwrap_or(path);
                files.extend(read_configuration(path, report));
            }
            Ok(_) => report.error(&shown(&path), "not a regular file"),
            Err(error) => report.error(&shown(&path), &error.to_string()),
        }
    }
    let complete =
        report.errors.len() == errors_before && report.unchecked.len() == unchecked_before;
    Some(Folder {
        scope,
        files,
        complete,
    })
}

fn read_configuration(path: PathBuf, report: &mut Report) -> Option<File> {
    let name = path
        .file_name()
        .expect("Terraform filename")
        .as_encoded_bytes();
    if matches!(name, b"override.tf" | b"override.tf.json")
        || name.ends_with(b"_override.tf")
        || name.ends_with(b"_override.tf.json")
    {
        unchecked(
            report,
            &path,
            1,
            "module",
            "override",
            "Terraform override files are not yet checked",
        );
    } else if name.ends_with(b".tf.json") {
        unchecked(
            report,
            &path,
            1,
            "module",
            "configuration",
            "Terraform JSON syntax is not yet checked",
        );
    } else {
        match File::read(path.clone()) {
            Ok(file) => return Some(file),
            Err(error) => report.error(&shown(&path), &redact_cut(&error, 200)),
        }
    }
    None
}

type FolderResources<'a> = (
    bool,
    Resources<'a>,
    iam_document::Provenance<'a>,
    aws_scope::Providers<'a>,
);

fn folder_resources(files: &[File]) -> FolderResources<'_> {
    let aws = files.iter().all(|file| declared_aws(&file.body));
    let mut addresses = Resources::new();
    let mut provenance = iam_document::Provenance::default();
    let mut providers = aws_scope::Providers::default();
    for block in files.iter().flat_map(|file| file.body.blocks()) {
        provenance.index(block);
        providers.index(block);
        if let Some(address) = resource(block) {
            addresses
                .entry(address)
                .and_modify(|declaration| *declaration = None)
                .or_insert(Some(block));
        }
    }
    (aws, addresses, provenance, providers)
}

fn duplicates<'a>(resources: &Resources<'a>) -> HashSet<(&'a str, &'a str)> {
    resources
        .iter()
        .filter(|(_, declaration)| declaration.is_none())
        .map(|(address, _)| *address)
        .collect()
}

fn assess(
    files: &[File],
    scope: &Scope,
    complete: bool,
    deployment: Deployment,
    external: &s3::ExternalControls<'_>,
    report: &mut Report,
) {
    let (aws, addresses, provenance, providers) = folder_resources(files);
    let account_default = addresses
        .keys()
        .any(|(rtype, _)| *rtype == "aws_ebs_encryption_by_default");
    let azurerm = files
        .iter()
        .all(|file| azure_provider::declared(&file.body));
    let s3 = complete.then(|| s3::Module::new(files, aws, duplicates(&addresses)));
    let kubernetes_declared = files.iter().all(|file| kubernetes::declared(&file.body));
    let google_declared = files.iter().all(|file| google::declared(&file.body));
    let mut ordinals = HashMap::new();
    for file in files {
        if !scope.all
            && !file
                .path
                .file_name()
                .is_some_and(|name| scope.named.contains_key(name))
        {
            continue;
        }
        report.files += 1;
        if deployment.absent() {
            continue;
        }
        if file.body.blocks().next().is_none() {
            unchecked(
                report,
                &file.path,
                1,
                "configuration",
                "block",
                "no Terraform blocks to check",
            );
        } else if let Some(attribute) = file.body.attributes().next() {
            let line = file.line(file.span(attribute).start);
            unchecked(
                report,
                &file.path,
                line,
                "configuration",
                "attribute",
                "top-level Terraform attributes are not checked",
            );
        }
        let mut levels = vec![file.body.blocks()];
        let mut inline_group = None;
        let mut inline_role = None;
        let mut inline_devices = false;
        let mut inline_nsg = None;
        let mut consumed: Option<&Block> = None;
        let mut owner = None;
        while let Some(blocks) = levels.last_mut() {
            let Some(block) = blocks.next() else {
                levels.pop();
                continue;
            };
            let top_level = levels.len() == 1;
            if top_level {
                // Per-resource inline-block state never carries across top-level blocks.
                inline_group = None;
                inline_role = None;
                inline_devices = false;
                inline_nsg = None;
                consumed = None;
                owner = None;
            }
            if consumed.is_some_and(|other| std::ptr::eq(block, other)) {
                consumed = None;
                continue;
            }
            let kind = block.ident.as_str();
            let address = if top_level { resource(block) } else { None };
            let inline = inline_group.filter(|_| levels.len() == 2 && kind == "ingress");
            let role = inline_role.filter(|_| levels.len() == 2);
            let device = inline_devices
                && levels.len() == 2
                && ebs::device_block(kind)
                && block.labels.is_empty();
            let object = match (address, inline, role) {
                (Some((rtype, name)), _, _) => format!("{rtype}.{name}"),
                (None, Some(name), _) => {
                    format!("aws_security_group.{name}.ingress")
                }
                (_, _, Some(name)) if kind == "inline_policy" => {
                    format!("aws_iam_role.{name}.inline_policy")
                }
                _ => {
                    // A nested block names the resource that holds it, so the reader can
                    // tell which resource the row leaves incomplete.
                    let mut object = match owner.filter(|_| !top_level) {
                        Some((rtype, name)) => format!("{rtype}.{name}.{kind}"),
                        None => kind.to_owned(),
                    };
                    for index in 0..block.labels.len() {
                        if let Some(part) = label(block, index) {
                            object.push('.');
                            object.push_str(part);
                        }
                    }
                    object
                }
            };
            if let (Some(s3), Some(address)) = (&s3, address) {
                let azure =
                    azure_compute::supports(address.0) || azure_transport::supports(address.0);
                if azure || s3::supported(address.0) {
                    let mut assessment = if deployment.present {
                        if azure {
                            if azure_compute::supports(address.0) {
                                azure_compute::check(block, address, azurerm, &addresses)
                            } else {
                                azure_transport::check(block, address, azurerm, &addresses)
                            }
                        } else {
                            s3.check(block, address, external)
                        }
                        .unwrap_or_else(|reason| s3::Assessment {
                            unchecked: [reason].into(),
                            ..Default::default()
                        })
                    } else {
                        s3::Assessment::default()
                    };
                    if deployment.unresolved {
                        assessment.unchecked.insert((
                            "module",
                            "could not prove the Terraform module deployment and provider context",
                        ));
                    }
                    for finding in assessment.matches {
                        file.finding_at(
                            finding.rule,
                            (finding.attribute, finding.span, &finding.identity),
                            &object,
                            report,
                            &mut ordinals,
                        );
                    }
                    for (value, reason) in assessment.unchecked {
                        unchecked(
                            report,
                            &file.path,
                            file.line(file.span(block).start),
                            &object,
                            value,
                            reason,
                        );
                    }
                    consumed = assessment.consumed;
                    owner = Some(address);
                    levels.push(block.body.blocks());
                    continue;
                }
            }
            if let Some(address) =
                address.filter(|address| complete && kubernetes::supported(address.0))
            {
                // The whole resource is rebuilt as its manifest, so its children are not walked.
                match kubernetes::check(block, address, kubernetes_declared, &addresses, file) {
                    Ok(checked) => {
                        for found in checked.found {
                            file.manifest_finding(found, &object, report, &mut ordinals);
                        }
                        for row in checked.unchecked {
                            let value = row.container.as_deref().unwrap_or("object");
                            let line = row.line as usize;
                            unchecked(report, &file.path, line, &object, value, row.reason);
                        }
                        for (line, setting) in checked.computed {
                            let reason = "computed value: rules that read it are not checked";
                            unchecked(report, &file.path, line as usize, &object, setting, reason);
                        }
                    }
                    Err((_, reason)) if reason == kubernetes::TOO_MUCH_WORK => {
                        let line = file.line(file.span(block).start);
                        let error = format!("{object} (line {line}) {reason}");
                        report.error(&shown(&file.path), &error);
                    }
                    Err((value, reason)) => {
                        let line = file.line(file.span(block).start);
                        unchecked(report, &file.path, line, &object, value, reason);
                    }
                }
                continue;
            }
            if let Some(address) =
                address.filter(|address| complete && google::supported(address.0))
            {
                // The family module reads every nested block its rules depend on and reports
                // unreadable ones itself, so the resource's children are not walked.
                let assessment = google::check(block, address, google_declared, &addresses);
                for found in assessment.matches {
                    file.rated_finding_at(
                        (found.rule.id, found.rule.message, found.rule.severity),
                        (found.setting, found.span, found.setting),
                        &object,
                        report,
                        &mut ordinals,
                    );
                }
                for (value, reason) in assessment.unchecked {
                    let line = file.line(file.span(block).start);
                    unchecked(report, &file.path, line, &object, value, reason);
                }
                continue;
            }
            if top_level && kind == "module" && complete && s3::deployed(&block.body) == Some(false)
            {
                continue;
            }
            let checked = if !complete {
                Err((kind, "Terraform folder context could not be fully read"))
            } else if let Some(address) = address {
                check_resource(
                    block,
                    address,
                    (aws, azurerm),
                    &addresses,
                    &provenance,
                    &providers,
                )
            } else if inline.is_some()
                && block.labels.is_empty()
                && block.body.blocks().next().is_none()
            {
                ingress::check(&block.body, ingress::Form::Inline).map(Checked::ingress)
            } else if device {
                block_device(
                    (file, block, &object),
                    &ebs::DEVICE,
                    account_default,
                    report,
                    &mut ordinals,
                )
            } else if let Some(name) = role.filter(|_| kind == "inline_policy") {
                if !aws {
                    Err((
                        "provider",
                        "only the default HashiCorp AWS provider is checked",
                    ))
                } else if let Some(body) =
                    unexpanded_default_resource(&addresses, "aws_iam_role", name)
                {
                    iam_identity::inline(block, body, name, &provenance)
                } else {
                    Err((
                        "inline_policy",
                        "expected a unique unexpanded role using the default AWS provider",
                    ))
                }
            } else if inline_nsg.is_some()
                && levels.len() == 2
                && kind == "security_rule"
                && block.labels.is_empty()
                && block.body.blocks().next().is_none()
            {
                azure_network::security_rule(&block.body).map(|matched| Checked {
                    finding: matched.map(|setting| (&azure_network::NSG_PORT, setting)),
                    more: Vec::new(),
                    unchecked: None,
                })
            } else if levels.len() == 2
                && owner.is_some_and(|(rtype, _)| encryption::switch_block(rtype, kind))
            {
                // Read with its resource by the encryption-at-rest check.
                Ok(Checked::default())
            } else if !top_level {
                Err((kind, "nested Terraform block is not yet checked"))
            } else if kind == "resource" {
                Err((kind, "expected a resource type and name"))
            } else {
                Err((kind, "Terraform block type is not yet checked"))
            };
            if let Some(address) =
                address.filter(|(rtype, _)| complete && encryption::supports(rtype))
            {
                at_rest(
                    (file, block, &object),
                    address,
                    aws,
                    &addresses,
                    report,
                    &mut ordinals,
                );
            }
            if top_level {
                owner = address;
                inline_role = match address {
                    Some(("aws_iam_role", name)) => Some(name),
                    _ => None,
                };
                if complete && inline_role.is_some() {
                    if let Some(attribute) = block.body.get_attribute("assume_role_policy") {
                        let address = address.expect("inline role has a resource address");
                        let coverage = match resource_context(block, address, aws, &addresses)
                            .map_err(|(_, reason)| ("assume_role_policy", reason))
                            .and_then(|()| iam_trust::check(&block.body, address.1, &provenance))
                        {
                            Ok(trust) => {
                                if let Some((rule, setting)) = trust.finding {
                                    file.finding(
                                        block,
                                        setting,
                                        &object,
                                        rule,
                                        report,
                                        &mut ordinals,
                                    );
                                }
                                trust.unchecked
                            }
                            Err(reason) => Some(reason),
                        };
                        if let Some((value, reason)) = coverage {
                            unchecked(
                                report,
                                &file.path,
                                file.line(file.span(attribute).start),
                                &object,
                                value,
                                reason,
                            );
                        }
                    }
                    if let Some(attribute) = block.body.get_attribute("inline_policy") {
                        unchecked(
                            report,
                            &file.path,
                            file.line(file.span(attribute).start),
                            &object,
                            "inline_policy",
                            "expected literal inline IAM policy blocks",
                        );
                    }
                }
                inline_group = match address {
                    Some(("aws_security_group", name)) if checked.is_ok() => Some(name),
                    _ => None,
                };
                inline_devices =
                    checked.is_ok() && address.is_some_and(|(rtype, _)| ebs::host(rtype));
                if inline_devices && !ebs::has_root(&block.body) {
                    let (value, reason) = ebs::NO_ROOT;
                    let line = file.line(file.span(block).start);
                    unchecked(report, &file.path, line, &object, value, reason);
                }
                inline_nsg = address
                    .filter(|(kind, _)| azure_network::nsg(kind) && checked.is_ok())
                    .map(|(_, name)| name);
            }
            let checked = match (checked, address) {
                (Ok(_), Some((rtype, _))) if ebs::volume(rtype) => block_device(
                    (file, block, &object),
                    &ebs::RULE,
                    account_default,
                    report,
                    &mut ordinals,
                ),
                (checked, _) => checked,
            };
            let coverage = match checked {
                Ok(checked) => {
                    for (rule, setting) in checked.finding.into_iter().chain(checked.more) {
                        file.finding(block, setting, &object, rule, report, &mut ordinals);
                    }
                    checked.unchecked
                }
                Err(reason) => Some(reason),
            };
            if let Some((value, reason)) = coverage {
                let line = file.line(file.span(block).start);
                unchecked(report, &file.path, line, &object, value, reason);
            }
            levels.push(block.body.blocks());
        }
    }
}

/// Reports storage that is not encrypted at rest: on the setting that turns it off, on the
/// encryption block that leaves `enabled` out, or on the whole resource when it is left out.
fn at_rest(
    (file, block, object): (&File, &Block, &str),
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
    report: &mut Report,
    ordinals: &mut HashMap<String, u64>,
) {
    let covered = RULES.iter().any(|rule| rule.resources.contains(&address.0));
    let checked = match resource_context(block, address, aws, resources) {
        // Another rule on this resource already names the same gap.
        Err(_) if covered => return,
        Err(reason) => Err(reason),
        Ok(()) => encryption::check(address.0, &block.body),
    };
    match checked {
        Ok(Some((rule, spot))) => {
            let (key, span, value) = match spot {
                encryption::Spot::Setting(attr) => (attr.key.as_str(), file.span(attr), "false"),
                encryption::Spot::Block(nested) => {
                    (nested.ident.as_str(), file.span(nested), "enabled:unset")
                }
                encryption::Spot::Missing(key) => (key, file.span(block), "unset"),
            };
            file.finding_at(
                (rule.id, rule.message),
                (key, span, value),
                object,
                report,
                ordinals,
            );
        }
        Ok(None) => {}
        Err((value, reason)) => {
            let line = file.line(file.span(block).start);
            unchecked(report, &file.path, line, object, value, reason);
        }
    }
}

/// Reports an EBS volume declared without encryption: on `encrypted = false` when it is set, or
/// on the whole device block when it is left out.
fn block_device<'a>(
    (file, block, object): (&File, &'a Block, &str),
    rule: &Rule,
    account_default: bool,
    report: &mut Report,
    ordinals: &mut HashMap<String, u64>,
) -> Result<Checked<'a>, Unchecked> {
    if let Some(attribute) = ebs::check(&block.body, account_default)? {
        let (key, span, value, message) = match attribute {
            Some(attr) => (
                attr.key.as_str(),
                file.span(attr),
                "encrypted:false",
                rule.message,
            ),
            None => (
                "encrypted",
                file.span(block),
                "encrypted:unset",
                if rule.id == ebs::DEVICE.id {
                    ebs::DEVICE_UNSET
                } else {
                    ebs::RULE_UNSET
                },
            ),
        };
        file.finding_at(
            (rule.id, message),
            (key, span, value),
            object,
            report,
            ordinals,
        );
    }
    Ok(Checked::default())
}

type Unchecked = (&'static str, &'static str);
#[derive(Default)]
struct Checked<'a> {
    finding: Option<(&'static Rule, MatchedSetting<'a>)>,
    /// Further findings on the same block (an ingress rule can break several port rules).
    more: Vec<(&'static Rule, MatchedSetting<'a>)>,
    unchecked: Option<Unchecked>,
}

impl<'a> Checked<'a> {
    fn ingress(mut findings: Vec<(&'static Rule, MatchedSetting<'a>)>) -> Self {
        let more = findings.split_off(findings.len().min(1));
        Self {
            finding: findings.pop(),
            more,
            unchecked: None,
        }
    }
}

type Resources<'a> = HashMap<(&'a str, &'a str), Option<&'a Block>>;

fn check_resource<'a>(
    block: &'a Block,
    address: (&str, &str),
    (aws, azurerm): (bool, bool),
    resources: &Resources<'_>,
    provenance: &iam_document::Provenance<'_>,
    providers: &aws_scope::Providers<'_>,
) -> Result<Checked<'a>, Unchecked> {
    if azure_network::supports(address.0) {
        return azure_network::check(block, address, azurerm, resources).map(|finding| Checked {
            finding,
            more: Vec::new(),
            unchecked: None,
        });
    }
    let rule = RULES
        .iter()
        .find(|rule| match rule.check {
            Check::IamAttachment => iam_attachment::supports(address.0),
            Check::IamIdentity => iam_identity::supports(address.0),
            Check::IamTrust => false,
            _ => rule.resources.contains(&address.0),
        })
        .ok_or(("resource", "resource type is not yet checked"));
    let rule = match rule {
        // Encryption at rest is assessed on its own; other rules may still cover the type.
        Err(_) if encryption::supports(address.0) => return Ok(Checked::default()),
        rule => rule?,
    };
    if matches!(rule.check, Check::IamResource) {
        unexpanded(block, address, resources)?;
        if !aws {
            return Err(("provider", "expected a HashiCorp AWS provider"));
        }
        return iam_resource::check(rule, &block.body, address, resources, provenance, providers);
    }
    resource_context(block, address, aws, resources)?;
    let matched = match rule.check {
        Check::Literal(key, test) => {
            let attr = setting(&block.body, key)?.ok_or((key, "expected exactly one setting"))?;
            let exposed =
                test(&attr.value).ok_or((key, "expected an explicit supported literal"))?;
            exposed.then_some(MatchedSetting {
                attribute: attr,
                fingerprint_value: attr.key.as_str().into(),
                baseline_eligible: true,
            })
        }
        Check::Ingress => match address.0 {
            "aws_security_group" => {
                if block.body.get_attribute("ingress").is_some()
                    || !block
                        .body
                        .blocks()
                        .any(|child| child.ident.as_str() == "ingress")
                {
                    return Err(("ingress", "expected inline ingress blocks"));
                }
                None
            }
            form => {
                let form = if form == "aws_security_group_rule" {
                    ingress::Form::Legacy
                } else {
                    ingress::Form::Standalone
                };
                return ingress::check(&block.body, form).map(Checked::ingress);
            }
        },
        Check::LambdaPermission => lambda::check(&block.body, resources)?,
        Check::IamAttachment => iam_attachment::check(&block.body, address, resources)?,
        Check::IamIdentity => {
            return iam_identity::check(&block.body, address, resources, provenance)
        }
        Check::BlockDevice => None,
        Check::IamResource => unreachable!("resource policy checked with provider scope"),
        Check::IamTrust => unreachable!("role trust checked alongside resource rules"),
        Check::Azure => unreachable!("Azure resources checked before the AWS rules"),
        Check::AtRest => unreachable!("encryption at rest checked on its own"),
    };
    Ok(Checked {
        finding: matched.map(|setting| (rule, setting)),
        ..Default::default()
    })
}

fn resource_context(
    block: &Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
) -> Result<(), Unchecked> {
    unexpanded(block, address, resources)?;
    if !aws || block.body.get_attribute("provider").is_some() {
        return Err((
            "provider",
            "only the default HashiCorp AWS provider is checked",
        ));
    }
    Ok(())
}

fn unexpanded(
    block: &Block,
    address: (&str, &str),
    resources: &Resources<'_>,
) -> Result<(), Unchecked> {
    if resources.get(&address).is_some_and(Option::is_none) {
        return Err(("resource", "duplicate resource address"));
    }
    if let Some(key) = ["count", "for_each"]
        .into_iter()
        .find(|key| block.body.get_attribute(key).is_some())
    {
        return Err((key, "resource expansion is not yet checked"));
    }
    Ok(())
}

fn setting<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Attribute>, Unchecked> {
    let mut matching = body.attributes().filter(|attr| attr.key.as_str() == key);
    let attr = matching.next();
    if matching.next().is_some() {
        return Err((key, "expected exactly one setting"));
    }
    Ok(attr)
}

fn unparen(mut expression: &Expression) -> &Expression {
    while let Some(group) = expression.as_parenthesis() {
        expression = group.inner();
    }
    expression
}

fn direct_resource_attribute(expression: &Expression) -> Option<(&str, &str, &str)> {
    let traversal = unparen(expression).as_traversal()?;
    let kind = traversal.expr.as_variable()?.as_str();
    let [name, attribute] = traversal.operators.as_slice() else {
        return None;
    };
    let (TraversalOperator::GetAttr(name), TraversalOperator::GetAttr(attribute)) =
        (name.value(), attribute.value())
    else {
        return None;
    };
    Some((kind, name.as_str(), attribute.as_str()))
}

fn unexpanded_default_resource<'a>(
    resources: &Resources<'a>,
    kind: &str,
    name: &str,
) -> Option<&'a Body> {
    resources
        .get(&(kind, name))
        .and_then(|block| *block)
        .filter(|block| {
            ["count", "for_each", "provider"]
                .into_iter()
                .all(|key| block.body.get_attribute(key).is_none())
        })
        .map(|block| &block.body)
}
