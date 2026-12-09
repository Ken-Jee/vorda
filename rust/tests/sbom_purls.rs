//! CycloneDX and SPDX package URLs (`purl`) against the Package URL specification for Maven,
//! NuGet, and existing ecosystems.

use serde_json::{Map, Value};
use std::{fs, path::Path, process::Command};
use vorda::{
    domain::Package,
    scanner::outputs::{cyclonedx, purl, spdx},
};

fn pkg(ecosystem: &str, name: &str, version: &str) -> Package {
    Package {
        name: name.into(),
        version: version.into(),
        ecosystem: ecosystem.into(),
        path: "fixture".into(),
        scope: "direct".into(),
        extra: Map::new(),
    }
}

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

#[test]
fn maven_purls_follow_the_purl_spec() {
    // Standard Maven coordinate: groupId is the required namespace, artifactId is the name.
    assert_eq!(
        purl(&pkg(
            "Maven",
            "org.apache.logging.log4j:log4j-core",
            "2.17.1"
        )),
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"
    );
    // Maven groupId and artifactId are case-sensitive in the purl spec.
    assert_eq!(
        purl(&pkg("Maven", "org.Apache.XmlGraphics:Batik-Anim", "1.9.1")),
        "pkg:maven/org.Apache.XmlGraphics/Batik-Anim@1.9.1"
    );
    // Unreserved characters stay literal; `+` in version metadata is percent-encoded.
    assert_eq!(
        purl(&pkg("Maven", "com.example:demo_app", "1.0.0-SNAPSHOT")),
        "pkg:maven/com.example/demo_app@1.0.0-SNAPSHOT"
    );
    assert_eq!(
        purl(&pkg("Maven", "com.example:demo", "1.0.0+build.1")),
        "pkg:maven/com.example/demo@1.0.0%2Bbuild.1"
    );
    // Slashes inside either coordinate segment are percent-encoded so they cannot forge a segment.
    assert_eq!(
        purl(&pkg("Maven", "org/foo:bar/baz", "1.0")),
        "pkg:maven/org%2Ffoo/bar%2Fbaz@1.0"
    );
    // An empty version omits `@`.
    assert_eq!(
        purl(&pkg("Maven", "org.apache.commons:commons-io", "")),
        "pkg:maven/org.apache.commons/commons-io"
    );
    // Fail closed: Maven requires a single non-empty groupId:artifactId coordinate; malformed
    // names fall back to pkg:generic instead of emitting an invalid pkg:maven purl.
    for malformed in ["log4j-core", ":log4j-core", "org.apache:", "a:b:c", ""] {
        let got = purl(&pkg("Maven", malformed, "1.0.0"));
        assert!(
            got.starts_with("pkg:generic/"),
            "expected generic fallback for malformed Maven coordinate {malformed:?}, got {got}"
        );
    }
}

#[test]
fn nuget_purls_follow_the_purl_spec() {
    // Standard NuGet package: no namespace, case-preserving name.
    assert_eq!(
        purl(&pkg("NuGet", "Newtonsoft.Json", "13.0.1")),
        "pkg:nuget/Newtonsoft.Json@13.0.1"
    );
    assert_eq!(
        purl(&pkg("NuGet", "EnterpriseLibrary.Common", "6.0.1304")),
        "pkg:nuget/EnterpriseLibrary.Common@6.0.1304"
    );
    // Prerelease and SemVer 2.0 build metadata (`+` percent-encoded).
    assert_eq!(
        purl(&pkg(
            "NuGet",
            "Microsoft.AspNetCore.App",
            "8.0.0-preview.1+abc"
        )),
        "pkg:nuget/Microsoft.AspNetCore.App@8.0.0-preview.1%2Babc"
    );
    // NuGet prohibits namespaces: a slash in the name is percent-encoded, never a path separator.
    assert_eq!(
        purl(&pkg("NuGet", "Foo/Bar", "1.0.0")),
        "pkg:nuget/Foo%2FBar@1.0.0"
    );
    // An empty version omits `@`.
    assert_eq!(
        purl(&pkg("NuGet", "Newtonsoft.Json", "")),
        "pkg:nuget/Newtonsoft.Json"
    );
    // Fail closed: an empty NuGet name cannot form a valid pkg:nuget purl.
    assert!(purl(&pkg("NuGet", "", "1.0.0")).starts_with("pkg:generic/"));
}

#[test]
fn existing_ecosystem_purls_stay_intact() {
    assert_eq!(
        purl(&pkg("PyPI", "Django_REST.Framework", "3.15.2")),
        "pkg:pypi/django-rest-framework@3.15.2"
    );
    assert_eq!(
        purl(&pkg("npm", "@scope/pkg", "1.2.3")),
        "pkg:npm/%40scope/pkg@1.2.3"
    );
    assert_eq!(
        purl(&pkg("crates.io", "serde_json", "1.0.154")),
        "pkg:cargo/serde_json@1.0.154"
    );
    assert_eq!(
        purl(&pkg("Go", "github.com/gin-gonic/gin", "1.10.0")),
        "pkg:golang/github.com/gin-gonic/gin@1.10.0"
    );
    assert_eq!(
        purl(&pkg("RubyGems", "rack", "3.1.8")),
        "pkg:gem/rack@3.1.8"
    );
    assert_eq!(
        purl(&pkg("Packagist", "symfony/http-foundation", "7.1.0")),
        "pkg:composer/symfony/http-foundation@7.1.0"
    );
    assert_eq!(
        purl(&pkg("Debian:12", "openssl", "3.0.11-1~deb12u2")),
        "pkg:deb/debian/openssl@3.0.11-1~deb12u2"
    );
    assert_eq!(
        purl(&pkg("Homebrew", "minisign", "0.12")),
        "pkg:brew/minisign@0.12"
    );
    assert_eq!(
        purl(&pkg("CustomEcosystem", "widget", "0.1.0")),
        "pkg:generic/widget@0.1.0"
    );
}

#[test]
fn cyclonedx_and_spdx_emit_maven_and_nuget_purls_end_to_end() {
    // Unit-level check of CycloneDX 1.5 and SPDX 2.3 document structures.
    let packages = vec![
        pkg("Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"),
        pkg("NuGet", "Newtonsoft.Json", "13.0.1"),
    ];
    let cdx = cyclonedx(&packages);
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.5");
    let cdx_purls: Vec<&str> = cdx["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    assert_eq!(
        cdx_purls,
        vec![
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
            "pkg:nuget/Newtonsoft.Json@13.0.1",
        ]
    );

    let doc = spdx(&packages);
    assert_eq!(doc["spdxVersion"], "SPDX-2.3");
    let spdx_purls: Vec<&str> = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let ext = &p["externalRefs"][0];
            assert_eq!(ext["referenceCategory"], "PACKAGE-MANAGER");
            assert_eq!(ext["referenceType"], "purl");
            ext["referenceLocator"].as_str().unwrap()
        })
        .collect();
    assert_eq!(spdx_purls, cdx_purls);

    // End-to-end CLI check on pom.xml, gradle.lockfile, packages.lock.json, and pom.properties.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    write(
        &root,
        "pom.xml",
        r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.17.1</version>
    </dependency>
  </dependencies>
</project>
"#,
    );
    write(
        &root,
        "gradle.lockfile",
        "# Gradle lockfile\ncom.fasterxml.jackson.core:jackson-databind:2.15.2=compileClasspath\nempty=\n",
    );
    write(
        &root,
        "packages.lock.json",
        r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.1, )",
        "resolved": "13.0.1",
        "contentHash": "ppPFpBcvxdsfUonNcvITKqLl3bqxWbDCZIzDWHzjpdAHRFfZe0Dw9HmA0+za13IdyrgJwpkDTDA9fHaxOrt20A=="
      }
    }
  }
}
"#,
    );
    let pom_props = dir.path().join("meta/pom.properties");
    write(
        dir.path(),
        "meta/pom.properties",
        "groupId=org.apache.commons\nartifactId=commons-io\nversion=2.16.1\n",
    );

    let expected = vec![
        "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2",
        "pkg:maven/org.apache.commons/commons-io@2.16.1",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
        "pkg:nuget/Newtonsoft.Json@13.0.1",
    ];

    for format in ["cyclonedx", "spdx"] {
        let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
            .args([
                "inventory",
                "--root",
                root.to_str().unwrap(),
                "--installed-root",
                pom_props.to_str().unwrap(),
                "--format",
                format,
            ])
            .output()
            .unwrap();
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "{format}: {e}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        let mut purls: Vec<String> = if format == "cyclonedx" {
            doc["components"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["purl"].as_str().unwrap().to_string())
                .collect()
        } else {
            doc["packages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| {
                    p["externalRefs"][0]["referenceLocator"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect()
        };
        purls.sort();
        assert_eq!(purls, expected, "format={format}: {doc}");
    }
}
