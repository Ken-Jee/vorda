# KICS workflow injection scoring (2026-11-29)

Vorda already reported all seven `actions/github-script` findings that the product scorecard counted as misses. KICS labels the `script:` key on line 17. Vorda points to the expression on line 19. The old one-line window misses those findings and can credit an unrelated rule. The updated scorer matches the start of a `template-injection` finding to the labelled key or its block scalar.

## Product scorecard

The same Vorda SARIF was scored both ways on the pinned product cases. zizmor 1.33.1 was rerun offline with config and ignores disabled. Checkov's archived SARIF and its line-matching policy were used for comparison.

| KICS expectations | Vorda by line | Vorda by labelled block |
| --- | ---: | ---: |
| Script Block Injection | 5/12 | 12/12 |
| Run Block Injection | 13/14 | 13/14 |
| Unsecured Commands | 2/3 | 2/3 |
| All GitHub Actions cases | 20/29 | 27/29 |

zizmor scores 28/29 with either scoring method. Checkov scores 12/29. The remaining KICS run-block label uses a GitHub login. Vorda treats logins as constrained identifiers, consistent with its findings policy for this rule.

On zizmor's own snapshots, Vorda finds 6/10 template-injection expectations and 66/212 overall, with 10 extras. The score change applies to the KICS injection cases. A separate run adding PowerShell script and CodeQL input sinks finds 8/10 template-injection expectations. The two remaining expectations use an API response's workflow-run ID and a matrix string based on the repository owner's login.

## Labelled and real workflows

Vorda reports 38/38 labelled injection cases, with six existing false alarms. zizmor reports 36/38 and 14 false alarms in its regular persona. On the 15 pinned real repositories, all scans exited 3 with zero scanner errors. Vorda reported injection at 50 places and zizmor at 153. The patch changes only benchmark scoring, so the runtime scanner findings, fingerprints and exit codes are identical.

Run `python3 -m unittest discover -s benchmark/product` for the regression test. It fails against the old scorer on the body-line finding and the unrelated warning, then passes with the corrected scorer.
