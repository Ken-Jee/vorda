//! The CPython version an online requirements resolution targets.
//!
//! Evidence comes only from the requirements file's own folder: a `Dockerfile` or
//! `Containerfile` that names the file and builds from the official `python` image,
//! `.python-version` (pyenv) and `runtime.txt` (`python-X.Y.Z`). With no evidence, or a
//! version Vorda cannot read (an `ARG` tag, `latest`), the resolution keeps the documented
//! default and says so in `resolved_python_source`. A hint file that exists but cannot be
//! read, or hints that name different minor versions, make the version unknown: the
//! caller reports transitive coverage as incomplete rather than guessing.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::super::rx;
use super::solve::Target;

/// One piece of evidence: `Some((major, minor, patch))`, or `None` when the file
/// speaks about the interpreter in a way Vorda cannot pin down.
type Version = Option<(u64, u64, Option<u64>)>;

/// A file next to the requirements: `None` when it does not exist, `Some(None)` when it
/// exists but cannot be read as text (a symlink, a read error, not UTF-8).
pub(crate) type Sibling = Option<Option<String>>;

pub(super) fn declared(path: &Path, read: &dyn Fn(&Path) -> Sibling) -> Result<Target, String> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Target::default_target());
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut evidence: Vec<(&str, Version)> = vec![];
    let mut unreadable: Vec<&str> = vec![];
    for file in [
        "Dockerfile",
        "Containerfile",
        ".python-version",
        "runtime.txt",
    ] {
        let text = match read(&dir.join(file)) {
            None => continue,
            Some(None) => {
                unreadable.push(file);
                continue;
            }
            Some(Some(text)) => text,
        };
        match file {
            ".python-version" => evidence.push((file, python_version_file(&text))),
            "runtime.txt" => {
                evidence.push((file, text.trim().strip_prefix("python-").and_then(numeric)))
            }
            _ => evidence.extend(dockerfile(&text, name).into_iter().map(|v| (file, v))),
        }
    }
    if !unreadable.is_empty() {
        return Err(format!(
            "{} next to {name} could not be read (a symlink, a read error or not UTF-8), so the Python version is unknown; scan a lockfile",
            unreadable.join(", ")
        ));
    }
    combine(&evidence)
}

fn combine(evidence: &[(&str, Version)]) -> Result<Target, String> {
    if let Some((source, _)) = evidence
        .iter()
        .find(|(_, v)| v.is_some_and(|(major, _, _)| major == 2))
    {
        return Err(format!(
            "{source} declares Python 2, which online resolution does not support; scan a lockfile"
        ));
    }
    let known: Vec<_> = evidence
        .iter()
        .filter_map(|(source, v)| v.filter(|(major, _, _)| *major == 3).map(|v| (*source, v)))
        .collect();
    if known.is_empty() || known.len() != evidence.len() {
        let source = if evidence.is_empty() {
            "default".to_string()
        } else {
            format!(
                "default (unrecognized Python version in {})",
                sources(evidence)
            )
        };
        return Ok(default_with(&source));
    }
    let (_, minor, _) = known[0].1;
    let mut minors: Vec<u64> = known.iter().map(|(_, (_, m, _))| *m).collect();
    minors.sort_unstable();
    minors.dedup();
    if minors.len() > 1 {
        let listed: Vec<String> = minors.iter().map(|m| format!("3.{m}")).collect();
        return Err(format!(
            "{} name different Python versions ({}), so the Python version is unknown; scan a lockfile",
            sources(evidence),
            listed.join(", ")
        ));
    }
    let mut patches: Vec<u64> = known.iter().filter_map(|(_, (_, _, p))| *p).collect();
    patches.sort_unstable();
    patches.dedup();
    // One exact patch only when every source states the same one; `python:3.9` means any
    // 3.9, and sources that differ only in patch agree on 3.9.
    let patch = match patches[..] {
        [p] if known.iter().all(|(_, (_, _, q))| q.is_some()) => p,
        _ => 0,
    };
    let mut names: Vec<&str> = known.iter().map(|(s, _)| *s).collect();
    names.dedup();
    Ok(Target::new(3, minor, patch, &names.join(", ")))
}

fn default_with(source: &str) -> Target {
    let (major, minor, patch) = Target::DEFAULT;
    Target::new(major, minor, patch, source)
}

fn sources(evidence: &[(&str, Version)]) -> String {
    let mut names: Vec<&str> = evidence.iter().map(|(s, _)| *s).collect();
    names.dedup();
    names.join(", ")
}

/// `X.Y` or `X.Y.Z` with no suffix.
fn numeric(text: &str) -> Version {
    static NUMERIC: LazyLock<&Regex> =
        LazyLock::new(|| rx(r"^(\d{1,2})\.(\d{1,3})(?:\.(\d{1,3}))?$"));
    let caps = NUMERIC.captures(text)?;
    Some((
        caps[1].parse().ok()?,
        caps[2].parse().ok()?,
        caps.get(3).and_then(|p| p.as_str().parse().ok()),
    ))
}

/// pyenv: one version per line; more than one line means several interpreters.
fn python_version_file(text: &str) -> Version {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let first = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    numeric(first)
}

/// Versions from `FROM python:TAG` lines of a Dockerfile that names `requirements`.
/// A Dockerfile that does not mention the file says nothing about it.
fn dockerfile(text: &str, requirements: &str) -> Vec<Version> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let lines: Vec<&str> = joined
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    let names_file = lines.iter().any(|line| {
        line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '[' | ']' | ',' | '='))
            .any(|token| token.rsplit('/').next() == Some(requirements))
    });
    if !names_file {
        return vec![];
    }
    let mut versions = vec![];
    for line in lines {
        let mut words = line.split_whitespace();
        if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
            continue;
        }
        let Some(image) = words.find(|w| !w.starts_with("--")) else {
            versions.push(None);
            continue;
        };
        if let Some(version) = python_image(image) {
            versions.push(version);
        }
    }
    versions
}

/// `None`: not the official Python image. `Some(None)`: the Python image, or an image
/// reference with a variable, whose version Vorda cannot read.
fn python_image(image: &str) -> Option<Version> {
    if image.contains('$') {
        return Some(None);
    }
    let image = image
        .split('@')
        .next()
        .unwrap_or(image)
        .to_ascii_lowercase();
    let (repository, tag) = match image.rfind(':') {
        Some(i) if !image[i..].contains('/') => (&image[..i], Some(&image[i + 1..])),
        _ => (image.as_str(), None),
    };
    let repository = ["docker.io/", "index.docker.io/", "registry-1.docker.io/"]
        .iter()
        .find_map(|registry| repository.strip_prefix(registry))
        .unwrap_or(repository);
    if repository != "python" && repository != "library/python" {
        return None;
    }
    static TAG: LazyLock<&Regex> =
        LazyLock::new(|| rx(r"^(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)(?:-[a-z][a-z0-9.-]*)?$"));
    Some(
        tag.and_then(|tag| TAG.captures(tag))
            .and_then(|caps| numeric(&caps[1])),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn target(files: &[(&str, &str)]) -> Result<(String, String), String> {
        let files: HashMap<_, _> = files
            .iter()
            .map(|(name, text)| (Path::new("app").join(name), text.to_string()))
            .collect();
        declared(Path::new("app/requirements.txt"), &|p| {
            files
                .get(p)
                .map(|text| (text != UNREADABLE).then(|| text.clone()))
        })
        .map(|t| (t.full().to_string(), t.source.clone()))
    }

    fn ok(full: &str, source: &str) -> Result<(String, String), String> {
        Ok((full.into(), source.into()))
    }

    /// Stands for a file that exists but cannot be read.
    const UNREADABLE: &str = "\0unreadable";

    const INSTALL: &str = "COPY requirements.txt .\nRUN pip install -r requirements.txt\n";

    #[test]
    fn dockerfile_that_installs_the_file_sets_the_interpreter() {
        for (from, full) in [
            ("FROM python:3.9-alpine", "3.9.0"),
            ("FROM python:3.11-slim-bookworm AS builder", "3.11.0"),
            ("from python:3.8-slim", "3.8.0"),
            ("FROM python:3.12.4", "3.12.4"),
            ("FROM python:3.10.13-slim", "3.10.13"),
            ("FROM docker.io/library/python:3.9", "3.9.0"),
            ("FROM library/python:3.13-alpine3.20", "3.13.0"),
            ("FROM --platform=linux/amd64 python:3.9-alpine", "3.9.0"),
            ("FROM python:3.9@sha256:abc", "3.9.0"),
            ("FROM PYTHON:3.9-ALPINE", "3.9.0"),
        ] {
            assert_eq!(
                target(&[("Dockerfile", &format!("{from}\n{INSTALL}"))]),
                ok(full, "Dockerfile"),
                "{from}"
            );
        }
    }

    #[test]
    fn multi_stage_builds_must_agree_and_other_images_are_ignored() {
        let same = format!("FROM python:3.11 AS b\nRUN x\nFROM python:3.11-slim\n{INSTALL}");
        assert_eq!(target(&[("Dockerfile", &same)]), ok("3.11.0", "Dockerfile"));
        let mixed = format!("FROM node:20 AS ui\nFROM python:3.9-alpine\n{INSTALL}");
        assert_eq!(target(&[("Dockerfile", &mixed)]), ok("3.9.0", "Dockerfile"));
        let differ = format!("FROM python:3.9 AS b\nFROM python:3.12\n{INSTALL}");
        let err = target(&[("Dockerfile", &differ)]).unwrap_err();
        assert!(
            err.contains("Dockerfile name different Python versions (3.9, 3.12)"),
            "{err}"
        );
    }

    #[test]
    fn unreadable_versions_keep_the_default_and_say_so() {
        for from in [
            "FROM python",
            "FROM python:latest",
            "FROM python:3",
            "FROM python:alpine",
            "FROM python:3.13.0rc1-slim",
            "FROM python:${PY}-slim",
            "ARG BASE=python:3.9\nFROM $BASE",
            "FROM",
        ] {
            assert_eq!(
                target(&[("Dockerfile", &format!("{from}\n{INSTALL}"))]),
                ok(
                    "3.11.0",
                    "default (unrecognized Python version in Dockerfile)"
                ),
                "{from}"
            );
        }
    }

    #[test]
    fn dockerfiles_that_do_not_name_the_file_or_use_other_images_say_nothing() {
        for text in [
            "FROM python:3.9\nCOPY other.txt .\nRUN pip install -r other.txt\n",
            "FROM python:3.9\n# COPY requirements.txt .\n",
            "FROM python:3.9\nCOPY requirements.txt.bak .\n",
            "FROM ubuntu:22.04\nCOPY requirements.txt .\n",
            "FROM mirror.example/python:3.9\nCOPY requirements.txt .\n",
            "FROM python-base:3.9\nCOPY requirements.txt .\n",
        ] {
            assert_eq!(
                target(&[("Dockerfile", text)]),
                ok("3.11.0", "default"),
                "{text}"
            );
        }
        assert_eq!(target(&[]), ok("3.11.0", "default"));
    }

    #[test]
    fn requirements_references_in_any_form_link_the_dockerfile() {
        for install in [
            "COPY ./requirements.txt /app/",
            "ADD requirements.txt /tmp/requirements.txt",
            "COPY [\"requirements.txt\", \"./\"]",
            "RUN --mount=type=bind,source=requirements.txt,target=/r pip install -r /r",
            "RUN pip install \\\n  -r requirements.txt",
            "RUN pip install -r 'app/requirements.txt'",
        ] {
            assert_eq!(
                target(&[("Dockerfile", &format!("FROM python:3.9\n{install}\n"))]),
                ok("3.9.0", "Dockerfile"),
                "{install}"
            );
        }
        assert_eq!(
            target(&[("Containerfile", &format!("FROM python:3.10\n{INSTALL}"))]),
            ok("3.10.0", "Containerfile")
        );
    }

    #[test]
    fn pyenv_and_runtime_files() {
        assert_eq!(
            target(&[(".python-version", "3.9.7\n")]),
            ok("3.9.7", ".python-version")
        );
        assert_eq!(
            target(&[(".python-version", "# pin\n3.10\n")]),
            ok("3.10.0", ".python-version")
        );
        assert_eq!(
            target(&[("runtime.txt", "python-3.12.1\n")]),
            ok("3.12.1", "runtime.txt")
        );
        for text in ["pypy3.9-7.3.11", "system", "3.11-dev", "3.9.7\n3.11.2", ""] {
            assert_eq!(
                target(&[(".python-version", text)]),
                ok(
                    "3.11.0",
                    "default (unrecognized Python version in .python-version)"
                ),
                "{text:?}"
            );
        }
        assert_eq!(
            target(&[("runtime.txt", "3.9.7")]),
            ok(
                "3.11.0",
                "default (unrecognized Python version in runtime.txt)"
            )
        );
    }

    #[test]
    fn sources_combine_when_they_agree_and_fall_back_when_they_do_not() {
        let docker = format!("FROM python:3.9-slim\n{INSTALL}");
        assert_eq!(
            target(&[("Dockerfile", &docker), (".python-version", "3.9.18")]),
            ok("3.9.0", "Dockerfile, .python-version")
        );
        assert_eq!(
            target(&[
                (".python-version", "3.9.18"),
                ("runtime.txt", "python-3.9.18")
            ]),
            ok("3.9.18", ".python-version, runtime.txt")
        );
        let err = target(&[("Dockerfile", &docker), (".python-version", "3.12.1")]).unwrap_err();
        assert!(
            err.contains("Dockerfile, .python-version name different Python versions (3.9, 3.12)"),
            "{err}"
        );
        assert_eq!(
            target(&[("Dockerfile", &docker), (".python-version", "pypy3.9")]),
            ok(
                "3.11.0",
                "default (unrecognized Python version in Dockerfile, .python-version)"
            )
        );
    }

    #[test]
    fn sources_that_differ_only_in_patch_agree_on_the_minor_version() {
        assert_eq!(
            target(&[
                (".python-version", "3.9.18"),
                ("runtime.txt", "python-3.9.19")
            ]),
            ok("3.9.0", ".python-version, runtime.txt")
        );
        let docker = format!("FROM python:3.9.18 AS b\nFROM python:3.9.19-slim\n{INSTALL}");
        assert_eq!(
            target(&[("Dockerfile", &docker)]),
            ok("3.9.0", "Dockerfile")
        );
    }

    #[test]
    fn a_hint_file_that_cannot_be_read_makes_the_version_unknown() {
        let docker = format!("FROM python:3.9\n{INSTALL}");
        for file in [
            "Dockerfile",
            "Containerfile",
            ".python-version",
            "runtime.txt",
        ] {
            // Readable evidence elsewhere in the folder does not cover for it.
            let other = if file == ".python-version" {
                ("Dockerfile", docker.as_str())
            } else {
                (".python-version", "3.9")
            };
            let err = target(&[other, (file, UNREADABLE)]).unwrap_err();
            assert!(
                err.starts_with(&format!(
                    "{file} next to requirements.txt could not be read"
                )),
                "{file}: {err}"
            );
            assert!(target(&[(file, UNREADABLE)]).is_err(), "{file}");
        }
    }

    #[test]
    fn python_two_is_refused_rather_than_resolved_as_python_three() {
        let err =
            target(&[("Dockerfile", &format!("FROM python:2.7-slim\n{INSTALL}"))]).unwrap_err();
        assert!(err.contains("Dockerfile declares Python 2"), "{err}");
        assert!(target(&[(".python-version", "2.7.18")]).is_err());
    }
}
