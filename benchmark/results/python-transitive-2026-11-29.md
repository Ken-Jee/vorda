# Python requirements against osv-scanner 2.7.0

| Input | Unique PyPI coordinates, main → branch / osv-scanner | osv-scanner advisory groups matched, main → branch / total | New advisories |
| --- | ---: | ---: | ---: |
| [PyGoat](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251), full project | 58 → 58 / 98 | 369 → 369 / 395 | 0 |
| [Tornado 6.3.3](https://github.com/tornadoweb/tornado/blob/e4d698433b44f350d4908da9ca2cac475c92dfdc/requirements.txt), compiled developer requirements | 50 → 50 / 54 | 54 → 54 / 58 | 0 |
| [TASK_FT](https://github.com/MJRaviraj1/TASK_FT/blob/1d12d7d2b3ef930499fdd92cbb9147018ce0b1a4/backend/requirements.txt), backend requirements | 15 → 16 / 84 | 79 → 79 / 160 | 0 |

The branch adds `pydantic-core==2.27.1` on TASK_FT, pinned in Pydantic 2.10.3's [PyPI release metadata](https://pypi.org/pypi/pydantic/2.10.3/json) and listed by both scanners. No new advisory groups or out-of-rival package coordinates were reported. PyGoat's 26 unmatched groups remain on versions of certifi, filelock, idna, setuptools and virtualenv outside Vorda's exact-pin coverage. PyPI ranges and markers need a target environment and dependency solver. This slice reports them as partial coverage.

## Reproduction

Use the linked revisions and osv-scanner 2.7.0 against the same inputs. Scan PyGoat recursively with `osv-scanner scan source --all-packages --format json -r <root>`. For the other two, use `osv-scanner scan source --all-packages --format json -L <requirements.txt>`. Run Vorda on each with `vorda --state <fresh-state> scan --json --online --root <same-input>` before and after the transitive-pin change.

The comparison uses unique PyPI name and version pairs across input paths, folds PEP 503 name spellings and trailing zeros in numeric releases, and groups advisories by intersecting IDs or aliases per pair. Counts reflect the OSV advisory feed queried on 2026-11-29 UTC.
