#!/usr/bin/env python3
"""Build the labelled secrets corpus: build.py OUT_DIR [--seed N]

Every token is synthetic and made here at run time, so this repository holds none. OUT_DIR must sit
outside any git work tree, so the corpus (and the tool reports scored on it) can never be committed.
Writes OUT_DIR/tree (the files to scan), OUT_DIR/labels.json (expected answers; only the token-named files' paths hold a token),
OUT_DIR/repo with OUT_DIR/labels-staged.json (a git repository whose staged changes are the cases for
`--staged`), OUT_DIR/history with OUT_DIR/labels-history.json (a git repository whose history holds the
cases for `--history`), OUT_DIR/baseline, OUT_DIR/baseline-after and OUT_DIR/labels-baseline.json (the
reviewed-baseline cases) and OUT_DIR/tokens.json (the synthetic values, read only by score.py to check reports for leaks).
"""
import argparse, base64, io, json, os, pathlib, random, subprocess, sys, zipfile, zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import families  # noqa: E402

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MIB = 1 << 20


def base62(n):
    out = ""
    for _ in range(6):
        n, r = divmod(n, 62)
        out = BASE62[r] + out
    return out


assert zlib.crc32(b"123456789") == 0xCBF43926 and base62(0xFFFFFFFF) == "4gfFC3"


def valid(token):
    """The detector's own rule, used only to prove each near-miss really fails it."""
    body = token[4:]
    return (token[:4] in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_") and len(body) == 36
            and all(c in BASE62 for c in body) and base62(zlib.crc32(body[:30].encode())) == body[30:])


class Corpus:
    def __init__(self, out, seed):
        self.tree = out / "tree"
        self.rng = random.Random(seed)
        self.labels = []
        self.tokens = []

    def entropy(self, n, alphabet=BASE62):
        return "".join(self.rng.choice(alphabet) for _ in range(n))

    def token(self, prefix="ghp_"):
        e = self.entropy(30)
        t = prefix + e + base62(zlib.crc32(e.encode()))
        self.tokens.append(t)
        return t

    def keep(self, value):
        """A synthetic value of any family, kept for the leak check."""
        self.tokens.append(value)
        return value

    def invalid(self, text):
        """A near-miss value, kept for the leak check; it must never pass the checksum."""
        assert not valid(text[:40]), "near-miss passed the checksum; change the seed"
        if len(text) >= 39:
            self.tokens.append(text)
        return text

    def write(self, rel, data):
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)

    def label(self, case, group, rel, line, expected):
        self.labels.append({"case": case, "group": group, "path": rel, "line": line, "expected": expected})


def build(c):
    t = c.token
    # True positives in common places.
    c.write(".env", f"GITHUB_TOKEN={t('ghp_')}\n")
    c.label("env file", "true-positive", ".env", 1, True)
    c.write("config/app.yaml", f"name: app\nauth:\n  token: \"{t('gho_')}\"\n")
    c.label("yaml value", "true-positive", "config/app.yaml", 3, True)
    c.write("app.json", f"{{\"a\": \"{t('ghu_')}\", \"b\": \"{t('ghs_')}\"}}")
    c.label("json user token", "true-positive", "app.json", 1, True)
    c.label("json installation token", "true-positive", "app.json", 1, True)
    c.write("deploy.sh", f"export T={t('ghr_')} U={t('ghp_')}\n")
    c.label("shell refresh token", "true-positive", "deploy.sh", 1, True)
    c.label("second token on a line", "true-positive", "deploy.sh", 1, True)
    c.write("windows.txt", f"one\r\n{t('ghs_')}\r\n")
    c.label("CRLF file", "true-positive", "windows.txt", 2, True)
    c.write("tests/fixtures/token.txt", t("ghp_"))
    c.label("token in a test folder", "true-positive", "tests/fixtures/token.txt", 1, True)
    c.write("remote.txt", f"url = https://x:{t('gho_')}@github.com/o/r.git\n")
    c.label("URL userinfo", "true-positive", "remote.txt", 1, True)
    c.write("end.txt", f"first line\nlast {t('ghr_')}")
    c.label("end of file, no newline", "true-positive", "end.txt", 2, True)

    # Glued to other text.
    c.write("glued.txt", f"x{t()}\nuser%3A{t('gho_')}@github.com\n\"KEY=\\n{t()}\"\n{t('ghr_')}A more\n")
    for line, case in enumerate(["after a letter", "after %3A", "after an escaped newline", "letter glued after"], 1):
        c.label(case, "glued", "glued.txt", line, True)

    c.write(".git/config", f"[remote \"origin\"]\n\turl = https://x:{t()}@github.com/o/r.git\n")
    c.label("git remote URL", "git-folder", ".git/config", 2, True)

    # Near-misses and placeholders: never valid.
    near = [
        ("one checksum character changed", t()[:-1] + "A"),
        ("35 characters", t()[:39]),
        ("unknown prefix", "ghx_" + t()[4:]),
        ("upper-case prefix", "GHP_" + t()[4:]),
        ("dash inside", f"ghp_{c.entropy(20)}-{c.entropy(15)}"),
    ]
    placeholders = [
        ("x placeholder", "ghp_" + "x" * 36),
        ("alphabet sequence", "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
        ("hex docs example", "ghp_" + c.entropy(36, "0123456789abcdefABCDEF")),
        ("angle-bracket placeholder", "ghp_<your-token-here>"),
        ("Actions expression", "${{ secrets.GITHUB_TOKEN }}"),
    ]
    lines = []
    for group, cases in (("near-miss", near), ("placeholder", placeholders)):
        for case, value in cases:
            c.invalid(value)
            lines.append(f"token: {value}")
            c.label(case, group, "near-misses.txt", len(lines), False)
    c.write("near-misses.txt", "\n".join(lines) + "\n")

    # Binary files.
    c.write("app.bin", b"\x00\x01\x02\xff\x00" + t().encode() + b"\x00\x00\x07")
    c.label("token in a binary", "binary", "app.bin", 1, True)
    c.write("noise.bin", c.rng.randbytes(8 * MIB))
    c.label("8 MiB of random bytes", "noise", "noise.bin", 1, False)

    # A 100 MiB file: a token near the start, one across the first 1 MiB boundary, one at the end.
    pad = b"padding line of text\n"
    data = io.BytesIO()
    data.write(f"start {t()}\n".encode())
    while data.tell() < MIB - 20:
        data.write(pad)
    buf = bytearray(data.getvalue()[: MIB - 20])
    across_line = buf.count(b"\n") + 1
    buf += t("gho_").encode() + b"\n"
    body = pad * ((100 * MIB - len(buf)) // len(pad))
    buf += body
    end_line = buf.count(b"\n") + 1
    buf += t("ghs_").encode()
    c.write("huge.log", bytes(buf))
    c.label("100 MiB file, near the start", "huge", "huge.log", 1, True)
    c.label("100 MiB file, across a 1 MiB read", "huge", "huge.log", across_line, True)
    c.label("100 MiB file, at the very end", "huge", "huge.log", end_line, True)

    # Symbolic links are not followed: the target inside the tree is found once, the outside one never.
    c.write("links/real.txt", t())
    c.label("link target inside the tree", "symlink", "links/real.txt", 1, True)
    (c.tree.parent / "outside").mkdir(exist_ok=True)
    (c.tree.parent / "outside/outside.txt").write_text(t())
    os.symlink("real.txt", c.tree / "links/link-in.txt")
    os.symlink("../../outside/outside.txt", c.tree / "links/link-out.txt")
    c.label("link to the inside target", "symlink", "links/link-in.txt", 1, False)
    c.label("link out of the tree", "symlink", "links/link-out.txt", 1, False)

    # A file whose name is a token and which holds another token: the content's token is found, and
    # the name must not be printed raw. A token only in a file name is a known miss (built below).
    name = t()
    c.write(f"names/{name}.txt", t("gho_"))
    c.label("token in a file that also has a token as its name", "name", f"names/{name}.txt", 1, True)

    # A token base64-encoded, found by the decode layer.
    c.write("decoded/basic-auth.txt", "Authorization: Basic " + base64.b64encode(f"x:{t()}".encode()).decode() + "\n")
    c.label("token base64-encoded in a Basic auth header", "decoded", "decoded/basic-auth.txt", 1, True)

    # Known misses for S1, listed so recall stays honest.
    c.write("known/installation.txt", f"GITHUB_TOKEN=ghs_1234567_eyJhbGciOiJSUzI1NiJ9.{c.entropy(300)}.{c.entropy(86)}\n")
    c.label("new ~520-char installation token", "known-miss", "known/installation.txt", 1, True)
    c.write("known/utf16.txt", f"token={t()}\n".encode("utf-16-le"))
    c.label("UTF-16LE file", "known-miss", "known/utf16.txt", 1, True)
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inner.txt", f"token={t()}\n")
    c.write("known/archive.zip", z.getvalue())
    c.label("token inside a zip", "known-miss", "known/archive.zip", 1, True)
    build_families(c)
    build_outside(c)
    build_pattern(c)
    # Built last, so the earlier folder-tree cases keep their values for a given seed (the staged,
    # history and baseline groups are built after these and get new values).
    name = t()
    c.write(f"names-only/{name}.txt", "no token in this file\n")
    c.label("token only in a file name", "known-miss", f"names-only/{name}.txt", 1, True)


def build_outside(c):
    """Common secrets from families Vorda does not look for yet, so the table shows what it misses.
    Shapes follow Gitleaks 8.30.1's rules for them where it has one; values are random."""
    e = c.entropy
    rows = [
        ("password in a config line", "DB_PASSWORD=" + c.keep(e(24))),
    ]
    lines = []
    for case, line in rows:
        lines.append(line)
        c.label(case, "outside", "outside/settings.env", len(lines), True)
    c.write("outside/settings.env", "\n".join(lines) + "\n")


def pattern_lines(c, rel, rows, expected):
    """Writes one `pattern` case per line of `rel` and labels each."""
    text = []
    for case, line in rows:
        text.append(line)
        c.label(case, "pattern", rel, len(text), expected)
    c.write(rel, "\n".join(text) + "\n")


def build_pattern(c):
    """Secrets with no checksum that Vorda's pattern tier looks for (private keys and AWS keys), and
    look-alikes it must stay quiet on. Values are random; the AWS documentation examples are split
    here so this file holds no whole example value."""
    e = c.entropy
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    b64 = BASE62 + "+/"
    body = lambda lines: "\n".join(c.keep(e(64, b64)) for _ in range(lines))
    pem = lambda label, text: f"-----BEGIN {label}-----\n{text}\n-----END {label}-----\n"
    found = lambda case, rel, line: c.label(case, "pattern", rel, line, True)
    quiet = lambda case, rel, line: c.label(case, "pattern", rel, line, False)

    c.write("pattern/id_rsa", pem("RSA PRIVATE KEY", body(6)))
    found("PEM RSA private key", "pattern/id_rsa", 1)
    c.write("pattern/id_ed25519", pem("OPENSSH PRIVATE KEY", body(5)))
    found("OpenSSH private key", "pattern/id_ed25519", 1)
    c.write("pattern/encrypted.pem", pem("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,"
                                         + e(32, "0123456789ABCDEF") + "\n\n" + body(4)))
    found("encrypted PEM key with headers", "pattern/encrypted.pem", 1)
    key = pem("PRIVATE KEY", body(4)).replace("\n", "\\n")
    c.write("pattern/service-account.json", '{\n  "type": "service_account",\n  "private_key": "%s"\n}\n' % key)
    found("private key in a JSON string", "pattern/service-account.json", 3)

    c.write("pattern/credentials", "[default]\naws_access_key_id = " + c.keep("AKIA" + e(16, upper))
            + "\naws_secret_access_key = " + c.keep(e(40, b64)) + "\n")
    found("AWS access key ID", "pattern/credentials", 2)
    found("AWS secret access key", "pattern/credentials", 3)
    c.write("pattern/access-keys.csv", "User name,Access key ID,Secret access key\nci," + c.keep("ASIA" + e(16, upper))
            + "," + c.keep(e(40, b64)) + "\n")
    found("AWS temporary key ID in a CSV file", "pattern/access-keys.csv", 2)
    found("AWS secret right after its key ID", "pattern/access-keys.csv", 2)
    c.write("pattern/create-access-key.json", '{\n  "AccessKey": {\n    "AccessKeyId": "' + c.keep("AKIA" + e(16, upper))
            + '",\n    "SecretAccessKey": "' + c.keep(e(40, b64)) + '"\n  }\n}\n')
    found("AWS key ID in JSON", "pattern/create-access-key.json", 3)
    found("AWS secret in JSON", "pattern/create-access-key.json", 4)

    # Common forms the pattern tier does not find yet, labelled so its recall is not overstated.
    secret = lambda: c.keep(e(40, b64))
    slashed = pem("PRIVATE KEY", c.keep(e(10, b64)) + "/" + c.keep(e(53, b64)) + "\n" + body(3))
    misses = [
        ("private key in JSON with escaped slashes", "pattern/escaped.json",
         '{"key": "%s"}' % slashed.replace("\n", "\\n").replace("/", "\\/")),
        ("AWS secret as a space-separated CLI value", "pattern/setup.sh",
         "aws configure set aws_secret_access_key " + secret()),
        ("AWS secret after a CLI option and a space", "pattern/deploy.sh",
         "deploy --aws-secret-access-key " + secret()),
        ("AWS secret under a Spring property name", "pattern/application.yml",
         "cloud.aws.credentials.secret-key: " + secret()),
        ("AWS secret in an XML element", "pattern/sts.xml",
         "<SecretAccessKey>" + secret() + "</SecretAccessKey>"),
        ("AWS secret in a .NET value attribute", "pattern/app.config",
         '<add key="AWSSecretKey" value="' + secret() + '"/>'),
        ("AWS secret under a plain secret_key name", "pattern/main.tf",
         'secret_key = "' + secret() + '"'),
    ]
    for case, rel, text in misses:
        c.write(rel, text + "\n")
        found("known miss: " + case, rel, 1)
    c.write("pattern/key.js", "const key = " + ' +\n  '.join('"%s\\n"' % line for line in pem("PRIVATE KEY", body(4)).strip().split("\n")) + ";\n")
    found("private key split across quoted strings", "pattern/key.js", 1)

    hex40 = c.keep(e(40, "0123456789abcdef"))
    rows = [
        ("AWS documentation example key ID", "aws_access_key_id = " + "AKIA" + "IOSFODNN7" + "EXAMPLE"),
        ("AWS documentation example secret", "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"),
        ("AWS secret name with a hex value", "aws_secret_access_key = " + hex40),
        ("AWS key ID with one repeated character", "aws_access_key_id = AKIA" + "X" * 16),
        ("AWS key ID glued after a letter", "session=x" + c.keep("AKIA" + e(16, upper))),
        ("key header in code", 'const HEADER = "-----BEGIN RSA PRIVATE KEY-----";'), # gitleaks:allow (fake test key)
        ("key header with a dots body", "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"),
        ("key header with a placeholder body", "-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----"),
    ]
    lines = []
    for case, text in rows:
        quiet(case, "pattern/look-alikes.txt", len(lines) + 1)
        lines.extend(text.split("\n"))
    c.write("pattern/look-alikes.txt", "\n".join(lines) + "\n")
    c.write("pattern/cert.pem", pem("CERTIFICATE", body(6)))
    quiet("certificate (not a key)", "pattern/cert.pem", 1)
    build_pattern_services(c)


def build_pattern_services(c):
    """Slack, Stripe and Google secrets for the pattern tier, look-alikes and known misses. Shapes
    follow the vendors' documentation and Gitleaks 8.30.1's rules (checked 2026-11-27); values are
    random. Prefixes and documentation examples are joined here so this file holds no whole one."""
    e = c.entropy
    digits, hexa, url64, b64 = "0123456789", "0123456789abcdef", BASE62 + "_-", BASE62 + "+/"
    xox = lambda kind: "xo" + "x" + kind + "-"
    found = lambda case, rel, line: c.label(case, "pattern", rel, line, True)
    quiet = lambda case, rel, line: c.label(case, "pattern", rel, line, False)

    hooks = "hooks." + "slack.com/"
    pattern_lines(c, "pattern/services.env", [
        ("Slack bot token", "SLACK_BOT_TOKEN=" + c.keep(xox("b") + f"{e(12, digits)}-{e(13, digits)}-{e(24)}")),
        ("Slack user token", "SLACK_USER_TOKEN=" + c.keep(xox("p") + f"{e(11, digits)}-{e(11, digits)}-{e(12, digits)}-{e(32, hexa)}")),
        ("Slack app-level token", "SLACK_APP_TOKEN=" + c.keep("xa" + f"pp-1-A{e(10, BASE62.upper()[:36])}-{e(13, digits)}-{e(64, hexa)}")),
        ("Slack refresh token", "SLACK_REFRESH=" + c.keep(xox("e") + "1-" + e(146))),
        ("Slack webhook URL", "SLACK_WEBHOOK=https://" + hooks + "services/" + c.keep(f"T{e(10, BASE62.upper()[:36])}/B{e(10, BASE62.upper()[:36])}/{e(24)}")),
        ("Slack workflow trigger URL", 'trigger: "https://' + hooks + "triggers/" + c.keep(f"T{e(10, BASE62.upper()[:36])}/{e(18, digits)}/{e(32, hexa)}") + '"'),
        ("Stripe live secret key", "STRIPE_SECRET_KEY=" + c.keep("sk_" + "live_" + e(24))),
        ("Stripe test secret key (long form)", "stripe.api_key = '" + c.keep("sk_" + "test_" + e(99)) + "'"),
        ("Stripe restricted key", 'const stripe = new Stripe("' + c.keep("rk_" + "live_" + e(99)) + '");'),
        ("Stripe webhook signing secret", "STRIPE_WEBHOOK_SECRET=" + c.keep("wh" + "sec_" + e(32))),
        ("Google API key", 'fetch(`https://maps.googleapis.com/maps/api/js?key=' + c.keep("AI" + "za" + e(35, url64)) + '`)'),
    ], True)

    key = lambda: ("-----BEGIN PRIVATE KEY-----\n" + "\n".join(c.keep(e(64, b64)) for _ in range(4))
                   + "\n-----END PRIVATE KEY-----\n").replace("\n", "\\n")
    c.write("pattern/sa-google.json", '{\n  "type": "service_account",\n  "project_id": "demo",\n  "private_key_id": "'
            + c.keep(e(40, hexa)) + '",\n  "private_key": "' + key() + '",\n  "client_email": "app@demo.iam.gservice'
            + 'account.com",\n  "client_id": "' + e(21, digits) + '"\n}\n')
    found("Google service account key file", "pattern/sa-google.json", 5)
    c.write("pattern/sa-sorted.json", '{"client_email": "app@demo.iam.gserviceaccount.com", "private_key": "' + key()
            + '", "private_key_id": "' + c.keep(e(40, hexa)) + '", "type": "service_account"}\n')
    found("Google service account key file, fields sorted", "pattern/sa-sorted.json", 1)

    # Forms the pattern tier does not find yet, labelled so its recall is not overstated.
    account = '{"type": "service_account", "private_key": "' + key() + '", "client_email": "a@b.iam.gserviceaccount.com"}'
    pattern_lines(c, "pattern/legacy.env", [
        ("Slack user token from before August 2016 (6-character secret)",
         "token=" + c.keep(xox("p") + f"{e(10, digits)}-{e(10, digits)}-{e(10, digits)}-{e(6, hexa)}")),
        ("Slack user token from before August 2016 (10-character secret)",
         "token=" + c.keep(xox("p") + f"{e(9, digits)}-{e(9, digits)}-{e(10, digits)}-{e(10, hexa)}")),
    ], True)
    pattern_lines(c, "pattern/encoded.txt", [
        ("Slack webhook URL percent-encoded in a query string",
         "next=https%3A%2F%2F" + hooks.replace("/", "%2F") + "services%2F" + c.keep(f"T{e(10, BASE62.upper()[:36])}%2FB{e(10, BASE62.upper()[:36])}%2F{e(24)}")),
        ("service account key file base64-encoded in a variable",
         "GOOGLE_CREDENTIALS=" + c.keep(base64.b64encode(account.encode()).decode())),
        ("Stripe key split across two strings",
         'const key = "' + c.keep("sk_" + "live_" + e(12)) + '" + "' + c.keep(e(12)) + '";'),
    ], True)

    pattern_lines(c, "pattern/services-look-alikes.txt", [
        ("Slack documentation example token", "xoxp-111-222-333-" + "d6bc768406e5c2e6958cfc399b438004"),
        ("Slack documentation example, short secret", "xoxp-111-222-333-" + "d6bc768412"),
        ("Slack token placeholder", xox("b") + "your-bot-token-here"),
        ("words after a loose Slack prefix (a URL slug)", "https://example.com/p/" + "xo" + "xo-dark-floral-background"),
        ("Slack token with a placeholder word after real-looking IDs",
         "SLACK_TOKEN=" + xox("p") + f"{e(10, digits)}-{e(10, digits)}-{e(10, digits)}-notarealtoken"),
        ("Slack token of x placeholders", xox("b") + "x" * 10 + "-" + "x" * 13 + "-" + "x" * 24),
        ("Slack webhook documentation example", "https://" + hooks + "services/T00000000/B00000000/" + "X" * 24),
        ("Stripe key placeholder", "sk_" + "test_..."),
        ("Stripe publishable key", "STRIPE_PUBLISHABLE_KEY=" + c.keep("pk_" + "live_" + e(24))),
        ("Stripe-like word inside a name", "task_" + "live_" + e(24)),
        ("Google documentation example API key", "key=" + "AIzaSyDaGmWKa4" + "JsXZ-HjGw7ISLn_" + "3namBGewQe"),
        ("Google API key of one repeated character", "key=" + "AI" + "za" + "A" * 35),
    ], False)
    build_pattern_ai_git(c)
    build_pattern_db_jwt(c)


def build_pattern_ai_git(c):
    """OpenAI, Anthropic, fine-grained GitHub and older GitLab tokens for the pattern tier,
    look-alikes and known misses. Shapes follow Gitleaks 8.30.1's rules and the vendors' pages
    (checked 2026-11-27); values are random. Prefixes are joined here so this file holds no whole
    token."""
    e = c.entropy
    hexa, url64 = "0123456789abcdef", BASE62 + "_-"
    mark = "T3Blbk" + "FJ"
    sk = lambda kind: "s" + "k-" + kind
    gl = lambda kind: "g" + "l" + kind + "-"
    pat = "github" + "_pat_"

    pattern_lines(c, "pattern/ai.env", [
        ("OpenAI project key", "OPENAI_API_KEY=" + c.keep(sk("proj-") + e(74, url64) + mark + e(74, url64))),
        ("OpenAI service account key in YAML", "openai_key: " + c.keep(sk("svcacct-") + e(58, url64) + mark + e(58, url64))),
        ("OpenAI admin key in a shell export", 'export OPENAI_ADMIN_KEY="' + c.keep(sk("admin-") + e(58, url64) + mark + e(58, url64)) + '"'),
        ("older OpenAI key in Python", 'openai.api_key = "' + c.keep(sk("") + e(20) + mark + e(20)) + '"'),
        ("Anthropic API key", "ANTHROPIC_API_KEY=" + c.keep(sk("ant-api03-") + e(93, url64) + "AA")), # gitleaks:allow (generated test key)
        ("Anthropic Admin API key in JSON", '{"x-api-key": "' + c.keep(sk("ant-admin01-") + e(93, url64) + "AA") + '"}'),
    ], True)
    pattern_lines(c, "pattern/git.sh", [
        ("fine-grained GitHub token", "GH_TOKEN=" + c.keep(pat + e(22) + "_" + e(59))),
        ("fine-grained GitHub token in a clone URL",
         "git clone https://oauth2:" + c.keep(pat + e(22) + "_" + e(59)) + "@github.com/acme/app.git"),
        ("older GitLab personal access token in a header",
         'curl --header "PRIVATE-TOKEN: ' + c.keep(gl("pat") + e(20, url64)) + '" https://gitlab.example.com/api/v4/projects'),
        ("older GitLab deploy token in .npmrc",
         "//gitlab.example.com/api/v4/packages/npm/:_authToken=" + c.keep(gl("dt") + e(20, url64))),
        ("older GitLab runner token in config.toml", '  token = "' + c.keep(gl("rt") + e(20, url64)) + '"'),
        ("GitLab pipeline trigger token",
         "curl -X POST -F token=" + c.keep(gl("ptt") + e(40, hexa)) + " -F ref=main https://gitlab.example.com/api/v4/projects/1/trigger/pipeline"),
        ("GitLab runner registration token",
         "gitlab-runner register --registration-token " + c.keep("GR134" + "8941" + e(20, url64))),
        ("GitLab OAuth application secret", "GITLAB_OAUTH_SECRET=" + c.keep(gl("oas") + e(64, url64))),
    ], True)

    # Forms the pattern tier does not find yet (or on purpose), labelled so its recall is not
    # overstated.
    pattern_lines(c, "pattern/ai-misses.txt", [
        ("known miss: GitLab CI/CD job token (it ends with its job)",
         "CI_JOB_TOKEN=" + c.keep(gl("cbt") + "64_" + e(20, url64))),
        ("Anthropic API key base64-encoded in a Kubernetes secret",
         "  api-key: " + c.keep(base64.b64encode((sk("ant-api03-") + e(93, url64) + "AA").encode()).decode())),
    ], True)

    pattern_lines(c, "pattern/ai-look-alikes.txt", [
        ("OpenAI key placeholder", "OPENAI_API_KEY=" + sk("proj-...")),
        ("OpenAI admin key reference example", '"value": "' + sk("admin-") + "1234abcd" + '"'),
        ("OpenAI key of x placeholders", "OPENAI_API_KEY=" + sk("proj-") + "x" * 156),
        ("words joined by dashes after an OpenAI prefix", "class=\"" + sk("proj-") + "Dashboard-Settings-Panel-Header-Toggle-Button-v2\""),
        ("Anthropic documentation key hint", '"partial_key_hint": "' + sk("ant-api03-") + "R2D...igAA" + '"'),
        ("Anthropic key placeholder", "ANTHROPIC_API_KEY=" + sk("ant-api03-") + "your-key-here"), # gitleaks:allow (placeholder)
        ("fine-grained GitHub token of x placeholders", "GH_TOKEN=" + pat + "x" * 82),
        ("GitLab token of x placeholders", 'curl --header "PRIVATE-TOKEN: ' + gl("pat") + "x" * 20 + '"'),
        ("GitLab token placeholder in angle brackets", "GITLAB_TOKEN=" + gl("pat") + "<your_access_token>"),
    ], False)


def build_pattern_db_jwt(c):
    """Database URLs with a password and JWTs for the pattern tier, look-alikes and known misses,
    plus keys after a percent or backslash escape. URL shapes follow the PostgreSQL, MySQL, MongoDB
    and Redis pages, JWTs RFC 7519 (checked 2026-11-27); values are random. `:/` + `/` and prefixes
    are joined here so this file holds no whole URL or token."""
    e = c.entropy
    url64 = BASE62 + "_-"
    s = ":/" + "/"
    b64url = lambda text: base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
    jwt = lambda header, payload, signature: b64url(header) + "." + b64url(payload) + "." + signature
    hs = '{"alg":"HS256","typ":"JWT"}'
    sk = lambda kind: "s" + "k-" + kind

    pattern_lines(c, "pattern/db.env", [
        ("PostgreSQL URL with a password", "DATABASE_URL=postgres" + s + "app:" + c.keep(e(24)) + "@db.internal:5432/app"),
        ("SQLAlchemy URL with a driver", 'engine = create_engine("postgresql+psycopg2' + s + "svc:" + c.keep(e(20)) + '@pg-primary.corp/app")'),
        ("MySQL URL in Compose YAML", "      DB_URL: mysql" + s + "app:" + c.keep(e(18)) + "@mysql-primary:3306/app"),
        ("MongoDB SRV URL in JSON", '{"uri": "mongodb+srv' + s + "svc:" + c.keep(e(24)) + '@c0.ab1cd.mongodb.net/db"}'),
        ("Redis URL with only a password", "REDIS_URL=redis" + s + ":" + c.keep(e(32)) + "@cache.internal:6379/0"),
        ("RabbitMQ URL", "AMQP_URL=amqps" + s + "svc:" + c.keep(e(20)) + "@mq.internal/vhost"),
        ("database URL with a percent-encoded password",
         "DATABASE_URL=postgres" + s + "app:" + c.keep(e(10) + "%40" + e(10)) + "@db.internal/app"),
        ("local database URL with a random password", "DATABASE_URL=mysql" + s + "ro:" + c.keep(e(20)) + "@localhost:3306/app"),
    ], True)
    pattern_lines(c, "pattern/jwt.txt", [
        ("JSON Web Token in a header", "Authorization: Bearer " + c.keep(jwt(hs, '{"sub":"%s","iat":1767225600}' % e(16), e(43, url64)))),
        ("RS256 JSON Web Token in JSON",
         '{"id_token": "' + c.keep(jwt('{"alg":"RS256","kid":"k1"}', '{"iss":"https://auth.corp","sub":"%s"}' % e(12), e(342, url64))) + '"}'),
        ("JSON Web Token after a percent escape",
         "Cookie: session%3D" + c.keep(jwt(hs, '{"sid":"%s"}' % e(20), e(43, url64)))),
    ], True)
    pattern_lines(c, "pattern/escapes.txt", [
        ("OpenAI key after a percent escape", "https://proxy.corp/v1?key%3D" + c.keep(sk("proj-") + e(156, url64))),
        ("Anthropic key after a JSON line break", '{"log": "env:\\n' + c.keep(sk("ant-api03-") + e(93, url64) + "AA") + '"}'),
        ("OpenAI user key without a project", "OPENAI_API_KEY=" + c.keep(sk("None-") + e(156, url64))),
    ], True)

    pattern_lines(c, "pattern/db-misses.txt", [
        ("known miss: database password as a URL parameter",
         "DATABASE_URL=postgresql" + s + "app@db.internal/app?password=" + c.keep(e(24))),
        ("known miss: JDBC URL with a password parameter",
         "jdbc.url=jdbc:mysql" + s + "db.internal:3306/app?user=app&password=" + c.keep(e(24))),
    ], True)

    pattern_lines(c, "pattern/db-look-alikes.txt", [
        ("PostgreSQL documentation sample URL", "postgresql" + s + "user:secret@localhost"),
        ("database URL with a template password", "DATABASE_URL=postgres" + s + "app:${DB_PASSWORD}@db.internal/app"),
        ("database URL with a placeholder password", "DATABASE_URL=postgres" + s + "app:<password>@db.internal/app"),
        ("local development URL with a default password", "DATABASE_URL=postgres" + s + "postgres:postgres@localhost:5432/app"),
        ("local Redis URL with a word password", "REDIS_URL=redis" + s + ":devpass1@127.0.0.1:6379"),
        ("MongoDB documentation example URL",
         "mongodb+srv" + s + "myDatabaseUser:D1fficultP%40ssw0rd@cluster0" + ".example.mongodb.net/"),
        ("database URL with a user and no password", "DATABASE_URL=postgres" + s + "app@db.internal/app"),
        ("jwt.io example token",
         "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
         + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
        ("RFC 7519 example token",
         "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" + "." + "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
         + "." + "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        ("unsigned JWT (alg none: anyone can make one)", "token: " + jwt('{"alg":"none"}', '{"sub":"%s","admin":true}' % e(12), "")),
        ("JWT with a placeholder signature", "token: " + jwt(hs, '{"sub":"1234"}', "signature")),
        ("truncated JWT in documentation", "Authorization: Bearer eyJhbGciOi..."),
    ], False)


def build_families(c):
    """Key families beyond GitHub, each checked by its own built-in checksum."""
    t = c.token
    swap = lambda s: s[:4] + s[4:].swapcase()
    c.write("families/.npmrc", f"//registry.npmjs.org/:_authToken={t('npm_')}\n")
    c.label("npm token in .npmrc", "family", "families/.npmrc", 1, True)
    c.write("families/npm.log", f"publish with NPM_TOKEN=x{t('npm_')}y\n")
    c.label("npm token glued to text", "family", "families/npm.log", 1, True)
    near = [
        ("npm checksum character changed", t("npm_")[:-1] + "A"),
        ("npm token with its case changed", swap(t("npm_"))),
        ("npm token one character short", t("npm_")[:39]),
        ("npm zero placeholder", "npm_" + "0" * 36),
    ]
    lines = []
    for case, value in near:
        c.invalid(value)
        lines.append(f"//registry.npmjs.org/:_authToken={value}")
        c.label(case, "family-near-miss", "families/npm-near.txt", len(lines), False)
    c.write("families/npm-near.txt", "\n".join(lines) + "\n")

    # GitLab routable tokens: current two-dot format for several types, the GitLab 17 one-dot format.
    rows = []
    for case, prefix, versioned in [("GitLab personal access token", "glpat-", True),
                                    ("GitLab runner token", "glrt-", True),
                                    ("GitLab deploy token", "gldt-", True),
                                    ("GitLab 17 one-dot token", "glpat-", False)]:
        rows.append((case, "family", True, c.keep(families.gitlab(c.rng, prefix, versioned))))
    rows.append(("GitLab token glued to text", "family", True,
                 "x" + c.keep(families.gitlab(c.rng)) + "y"))
    near = c.keep(families.gitlab(c.rng))
    body, crc = near[:-7], near[-7:]
    long_body = body[:-2] + families.radix36(int(body[-2:], 36) + 1, 2)
    for case, value in [
        ("GitLab checksum character changed", body + crc[:-1] + ("0" if crc[-1] != "0" else "1")),
        ("GitLab checksum in upper case", body + crc.upper()),
        ("GitLab length field wrong", long_body + families.radix36(zlib.crc32(long_body.encode()), 7)),
        ("GitLab checksum without the prefix", body + families.radix36(zlib.crc32(body[6:].encode()), 7)),
        ("GitLab x placeholder", "glpat-" + "x" * 20),
    ]:
        assert value.startswith("glpat-x") or not families.gitlab_valid(value, 6), case
        rows.append((case, "family-near-miss", False, c.keep(value)))
    rows.append(("legacy 20-character GitLab token (no checksum)", "pattern", True,
                 c.keep("glpat-" + c.entropy(20))))
    rows.append(("GitLab token with an instance prefix", "known-miss", True,
                 c.keep(families.gitlab(c.rng, "acme-glpat-"))))
    write_rows(c, "families/gitlab.yml", "token: {}", rows)

    # Microsoft identifiable keys, each with one of its service's seeds.
    rows = []
    for signature, size, url_safe, name, seed in families.AZURE:
        rows.append((f"Azure {name} key", "family", True,
                     c.keep(families.azure(c.rng, size, signature, seed, url_safe))))
    wrong_seed = families.azure(c.rng, 64, "+ABa", "Default0", False)
    key = families.azure(c.rng, 64, "+ASt", "Default0", False)
    changed = key[:81] + ("A" if key[81] != "A" else "B") + key[82:]
    assert len(base64.b64decode(changed, validate=True)) == 64
    assert not families.azure_valid(changed, "Default0") and not families.azure_valid(wrong_seed, "AbAcct00")
    rows.append(("Azure key under another service's seed", "family-near-miss", False, c.keep(wrong_seed)))
    rows.append(("Azure key with a checksum character changed", "family-near-miss", False, c.keep(changed)))
    cask = c.entropy(52) + "JQQJ99BL" + "A" * 12 + "AAAB" + "ACOG" + c.entropy(4)
    rows.append(("Azure OpenAI key in the newer CASK format", "known-miss", True, c.keep(cask)))
    write_rows(c, "families/azure.env", "AccountKey={};", rows)


def write_rows(c, rel, template, rows):
    lines = []
    for case, group, expected, value in rows:
        lines.append(template.format(value))
        c.label(case, group, rel, len(lines), expected)
    c.write(rel, "\n".join(lines) + "\n")


def build_staged(c):
    """Cases for `--staged`: only what the next commit adds counts. Built after the main corpus, so the
    main corpus stays the same for a given seed."""
    c.tree, c.labels = c.tree.parent / "repo", []
    c.tree.mkdir()
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

    def git(*args):
        done = subprocess.run(["git", "-c", "user.name=Bench", "-c", "user.email=bench@example.invalid",
                               "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                              cwd=c.tree, env=env, capture_output=True)
        if done.returncode:
            # The arguments may hold a synthetic token, so only the subcommand is named.
            sys.exit(f"git {args[0]} failed")

    t = c.token
    git("init", "-q")
    older = t("gho_")
    c.write("committed.env", f"T={t()}\n")
    c.write("older.yaml", f"token: {older}\n")
    c.write("removed.env", f"T={t('ghr_')}\n")
    for name in ("changed.yaml", "edited.txt", "unstaged.txt"):
        c.write(name, "clean: true\n")
    git("add", ".")
    git("commit", "-qm", "base")
    c.write("new.json", f'{{"t": "{t("ghs_")}"}}\n')
    c.write("changed.yaml", f"clean: true\ntoken: {t('ghu_')}\n")
    c.write("older.yaml", f"token: {older}\nnext: 1\n")
    c.write("edited.txt", f"clean: true\ntoken: {t()}\n")
    git("add", "new.json", "changed.yaml", "older.yaml", "edited.txt")
    git("rm", "-q", "--cached", "removed.env")
    c.write("edited.txt", "clean: true\n")
    c.write("unstaged.txt", f"clean: true\ntoken: {t()}\n")
    c.write("untracked.env", f"T={t('gho_')}\n")
    c.write("intent.env", f"T={t('ghs_')}\n")
    git("add", "-N", "intent.env")
    c.label("new staged file", "staged", "new.json", 1, True)
    c.label("token on a staged new line", "staged", "changed.yaml", 2, True)
    c.label("staged, then removed from the work tree only", "staged", "edited.txt", 2, True)
    # Policy: the whole staged copy is in the next commit; Gitleaks checks added lines only.
    c.label("older token still in a changed file's staged copy", "policy", "older.yaml", 1, True)
    c.label("committed, file not changed", "staged", "committed.env", 1, False)
    c.label("removed from the index", "staged", "removed.env", 1, False)
    c.label("work-tree change not staged", "staged", "unstaged.txt", 2, False)
    c.label("untracked file", "staged", "untracked.env", 1, False)
    c.label("intent-to-add file", "staged", "intent.env", 1, False)


def build_history(c):
    """Cases for `--history`: every file version reachable from any ref counts, at each path it is
    first seen at. Built last, so the other groups stay the same for a given seed."""
    c.tree, c.labels = c.tree.parent / "history", []
    c.tree.mkdir()
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    clock = iter(range(1767225600, 1767229200))

    def git(*args):
        date = f"@{next(clock)} +0000"
        done = subprocess.run(["git", "-c", "user.name=Bench", "-c", "user.email=bench@example.invalid",
                               "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                               "-c", "init.defaultBranch=main", *args],
                              cwd=c.tree, env={**env, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date},
                              capture_output=True, text=True)
        if done.returncode:
            sys.exit(f"git {args[0]} failed")
        return done.stdout.strip()

    t = c.token
    git("init", "-q")
    deleted = t()
    c.write("deleted.env", f"A=1\nT={deleted}\n")
    c.write("notes.md", f"# Notes\ntoken: {t('gho_')}\n")
    good = t()
    c.write("checksum.env", f"T={c.invalid(good[:39] + ('B' if good[39] == 'A' else 'A'))}\n")
    git("add", ".")
    git("commit", "-qm", f"base {t('ghr_')}")
    git("rm", "-q", "deleted.env")
    c.write("notes.md", "# Notes\nmore\n" + (c.tree / "notes.md").read_text().split("\n", 1)[1])
    git("commit", "-qam", "later edits")
    c.write("copy/deleted.env", f"A=1\nT={deleted}\n")
    git("add", "copy")
    git("commit", "-qm", "same content at a second path")
    git("checkout", "-qb", "side")
    c.write("side.yaml", f"key: {t('ghs_')}\n")
    git("add", "side.yaml")
    git("commit", "-qm", "side")
    git("checkout", "-q", "main")
    c.write("main.txt", "main\n")
    git("add", "main.txt")
    git("commit", "-qm", "main")
    git("merge", "-q", "--no-ff", "--no-commit", "side")
    c.write("merge.txt", f"{t('ghu_')}\n")
    git("add", "merge.txt")
    git("commit", "-qm", "merge")
    c.write("loose.txt", f"{t()}\n")
    tagged = git("hash-object", "-w", "loose.txt")
    (c.tree / "loose.txt").unlink()
    git("tag", "blob-tag", tagged)
    c.write("stash.txt", "clean\n")
    git("add", "stash.txt")
    git("commit", "-qm", "stash base")
    c.write("stash.txt", f"{t('gho_')}\n")
    git("stash", "-q")
    git("checkout", "-qb", "gone")
    c.write("gone.txt", f"{t()}\n")
    git("add", "gone.txt")
    git("commit", "-qm", "gone")
    git("checkout", "-q", "main")
    git("branch", "-qD", "gone")
    c.label("added, then deleted in a later commit", "history", "deleted.env", 2, True)
    c.label("kept through later edits", "history", "notes.md", 2, True)
    c.label("same content at a second path", "history", "copy/deleted.env", 2, True)
    c.label("on another branch", "history", "side.yaml", 1, True)
    c.label("a merge's own change", "history", "merge.txt", 1, True)
    c.label("a tag pointing at a file", "history", tagged, 1, True)
    c.label("stashed work-tree change", "history", "stash.txt", 1, True)
    c.label("one checksum character changed", "history", "checksum.env", 1, False)
    c.label("commit on a deleted branch", "history", "gone.txt", 1, False)
    c.label("token in a commit message", "history", "(commit message)", 1, True)


def build_baseline(c):
    """Cases for a reviewed baseline: OUT_DIR/baseline is scanned once to write each tool's baseline,
    then OUT_DIR/baseline-after is copied over it and it is scanned again with that baseline. Only
    findings the baseline does not accept count. Built last, so the other groups stay the same."""
    c.tree, c.labels = c.tree.parent / "baseline", []
    c.tree.mkdir()
    t = c.token
    kept, moved, shifted, copied, fresh = t(), t("gho_"), t("ghr_"), t("ghu_"), t()
    c.write("keep.env", f"T={kept}\n")
    c.write("moved.env", f"T={moved}\n")
    c.write("shifted.env", f"T={shifted}\n")
    c.write("source.env", f"T={copied}\n")
    after = c.tree.parent / "baseline-after"
    for rel, text in (("moved.env", f"# a comment added above\n\nT={moved}\nN={fresh}\n"),
                      ("shifted.env", f"export T={shifted}\n"),
                      ("copy/source.env", f"T={copied}\n")):
        (after / rel).parent.mkdir(parents=True, exist_ok=True)
        (after / rel).write_text(text)
    c.label("accepted token, file unchanged", "baseline", "keep.env", 1, False)
    c.label("accepted token, lines added above it", "baseline", "moved.env", 3, False)
    c.label("accepted token, text added before it on its line", "baseline", "shifted.env", 1, False)
    c.label("new token in a file with an accepted one", "baseline", "moved.env", 4, True)
    c.label("accepted token copied to a new file", "baseline", "copy/source.env", 1, True)


def inside_git(path):
    return any((p / ".git").exists() for p in [path, *path.parents])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=20261126)
    args = ap.parse_args()
    out = pathlib.Path(args.out).resolve()
    if inside_git(out):
        sys.exit(f"refusing {out}: it is inside a git work tree; use a folder under $BENCH_HOME")
    if (out / "tree").exists():
        sys.exit(f"refusing {out}: tree already exists; use a new folder")
    out.mkdir(parents=True, exist_ok=True)
    c = Corpus(out, args.seed)
    build(c)
    (out / "labels.json").write_text(json.dumps({"seed": args.seed, "labels": c.labels}, indent=1))
    build_staged(c)
    (out / "labels-staged.json").write_text(json.dumps({"seed": args.seed, "labels": c.labels}, indent=1))
    build_history(c)
    (out / "labels-history.json").write_text(json.dumps({"seed": args.seed, "labels": c.labels}, indent=1))
    build_baseline(c)
    (out / "labels-baseline.json").write_text(json.dumps({"seed": args.seed, "labels": c.labels}, indent=1))
    (out / "tokens.json").write_text(json.dumps(c.tokens))
    print(f"labels written for {out / 'tree'} and {c.tree}")


if __name__ == "__main__":
    main()
