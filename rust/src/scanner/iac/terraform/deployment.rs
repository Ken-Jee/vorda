use super::{label, s3, setting, unparen, Block, Expression, Folder, ObjectKey, TraversalOperator};
use std::{collections::VecDeque, fs, path::Path};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallState {
    Absent,
    Unresolved,
    Present,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Deployment {
    pub(super) present: bool,
    pub(super) unresolved: bool,
}

impl Deployment {
    pub(super) const ROOT: Self = Self {
        present: true,
        unresolved: false,
    };

    pub(super) fn absent(self) -> bool {
        !self.present && !self.unresolved
    }
}

struct Call {
    child: usize,
    state: CallState,
}

#[derive(Default)]
pub(super) struct Group<'a> {
    pub(super) controls: Vec<(usize, s3::PossibleControl<'a>)>,
    pub(super) unknown: bool,
    /// Deployed module calls whose source was not read.
    pub(super) unread: Vec<(usize, &'a Block)>,
}

pub(super) struct Deployments<'a> {
    pub(super) states: Vec<Deployment>,
    pub(super) groups: Vec<Group<'a>>,
    pub(super) membership: Vec<usize>,
}

// Exact versions and ~> constraints with at least two components stay within a major.
pub(super) fn major_version(text: &str) -> Option<u32> {
    parse_version(version_floor(text)).map(|(major, _, _)| major)
}

pub(super) fn version_floor(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix("~>")
        .or_else(|| text.strip_prefix('='))
        .unwrap_or(text)
        .trim()
}

pub(super) fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.');
    let number = |part: &str| {
        let n = part.parse::<u32>().ok()?;
        (part == n.to_string()).then_some(n)
    };
    let major = number(parts.next()?)?;
    let minor = number(parts.next()?)?;
    let patch = number(parts.next().unwrap_or("0"))?;
    parts.next().is_none().then_some((major, minor, patch))
}

pub(super) fn source(block: &Block) -> Option<&str> {
    if block.ident.as_str() != "module" || block.labels.len() != 1 {
        return None;
    }
    setting(&block.body, "source").ok()??.value.as_str()
}

/// A literal `providers` map whose entries all name provider configurations, such as
/// `{ aws = aws }` or `{ aws = aws.west, aws.east = aws }`. Terraform checks that each
/// passed configuration has the provider type the child requires, so forwarding keeps the
/// child's declarations evaluable. Anything computed stays unresolved.
fn forwarded(value: &Expression) -> bool {
    let Some(object) = unparen(value).as_object() else {
        return false;
    };
    object.len() <= 64
        && object.iter().all(|(key, value)| {
            let key = match key {
                ObjectKey::Ident(_) => true,
                ObjectKey::Expression(expr) => provider_reference(expr),
            };
            key && provider_reference(value.expr())
        })
}

fn provider_reference(expr: &Expression) -> bool {
    if expr.as_variable().is_some() {
        return true;
    }
    expr.as_traversal().is_some_and(|traversal| {
        traversal.expr.as_variable().is_some()
            && matches!(
                traversal.operators.as_slice(),
                [alias] if matches!(alias.value(), TraversalOperator::GetAttr(_))
            )
    })
}

fn configures_aws(folder: &Folder) -> bool {
    folder
        .files
        .iter()
        .flat_map(|file| file.body.blocks())
        .any(|block| block.ident.as_str() == "provider" && label(block, 0) == Some("aws"))
}

impl<'a> Deployments<'a> {
    pub(super) fn new(folders: &'a [Folder], keys: &[&Path]) -> Self {
        let mut calls: Vec<Vec<Call>> = (0..folders.len()).map(|_| Vec::new()).collect();
        let mut incoming = vec![0; folders.len()];
        let mut missing = vec![Vec::new(); folders.len()];
        for (index, folder) in folders.iter().enumerate() {
            for block in folder
                .files
                .iter()
                .flat_map(|file| file.body.blocks())
                .filter(|block| block.ident.as_str() == "module")
            {
                let providers = setting(&block.body, "providers");
                let mut state = match s3::deployed(&block.body) {
                    Some(false) if folder.complete => CallState::Absent,
                    Some(true)
                        if folder.complete
                            && match providers {
                                Ok(None) => true,
                                Ok(Some(attr)) => forwarded(&attr.value),
                                Err(_) => false,
                            } =>
                    {
                        CallState::Present
                    }
                    _ => CallState::Unresolved,
                };
                let child = source(block)
                    .filter(|source| {
                        source.starts_with("./")
                            || source.starts_with("../")
                            || Path::new(source).is_absolute()
                    })
                    .and_then(|source| fs::canonicalize(keys[index].join(source)).ok())
                    .and_then(|path| keys.binary_search(&path.as_path()).ok());
                if let Some(child) = child {
                    // A mapped provider replaces the child's inherited configuration. That
                    // only stays provable when the child declares no AWS provider of its own.
                    if state == CallState::Present
                        && matches!(providers, Ok(Some(_)))
                        && configures_aws(&folders[child])
                    {
                        state = CallState::Unresolved;
                    }
                    incoming[child] += 1;
                    calls[index].push(Call { child, state });
                } else if state != CallState::Absent {
                    missing[index].push((index, block));
                }
            }
        }

        let mut states = vec![Deployment::default(); folders.len()];
        let mut queue = VecDeque::new();
        for (index, count) in incoming.iter().enumerate() {
            if *count == 0 {
                states[index] = Deployment::ROOT;
                queue.push_back(index);
            }
        }
        while let Some(parent) = queue.pop_front() {
            for call in &calls[parent] {
                incoming[call.child] -= 1;
                let parent_state = states[parent];
                let child_state = &mut states[call.child];
                match call.state {
                    CallState::Present => {
                        child_state.present |= parent_state.present;
                        child_state.unresolved |= parent_state.unresolved;
                    }
                    CallState::Unresolved => child_state.unresolved |= !parent_state.absent(),
                    CallState::Absent => {}
                }
                if incoming[call.child] == 0 {
                    queue.push_back(call.child);
                }
            }
        }
        let mut neighbors = vec![Vec::new(); folders.len()];
        for (parent, outgoing) in calls.iter().enumerate() {
            if incoming[parent] > 0 {
                states[parent].unresolved = true;
            }
            for call in outgoing {
                if call.state != CallState::Absent {
                    neighbors[parent].push(call.child);
                    neighbors[call.child].push(parent);
                }
            }
        }

        let mut membership = vec![usize::MAX; folders.len()];
        let mut groups = Vec::new();
        for index in 0..folders.len() {
            if membership[index] != usize::MAX {
                continue;
            }
            let mut group = Group::default();
            queue.push_back(index);
            membership[index] = groups.len();
            while let Some(member) = queue.pop_front() {
                if states[member].absent() {
                    continue;
                }
                let folder = &folders[member];
                group.unknown |= !folder.complete;
                group.unread.extend(&missing[member]);
                let module = folder.s3();
                group.unknown |= !module.controls_complete();
                if !group.unknown {
                    group.controls.extend(
                        module
                            .possible_controls(!states[member].unresolved)
                            .map(|control| (member, control)),
                    );
                    if group.controls.len() > 1024 {
                        group.unknown = true;
                        group.controls.clear();
                    }
                }
                for &neighbor in &neighbors[member] {
                    if !states[neighbor].absent() && membership[neighbor] == usize::MAX {
                        membership[neighbor] = groups.len();
                        queue.push_back(neighbor);
                    }
                }
            }
            groups.push(group);
        }
        Self {
            states,
            groups,
            membership,
        }
    }
}
