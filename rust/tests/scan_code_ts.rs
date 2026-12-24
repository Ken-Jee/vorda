use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn scan(dir: &Path, args: &[&str]) -> (i32, Value) {
    let state = dir.join("state-must-stay-absent");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .arg("--state")
        .arg(&state)
        .arg("scan-code")
        .args(args)
        .output()
        .unwrap();
    assert!(!state.exists());
    let value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), value)
}

fn assert_markers(name: &str, src: &str) {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join(name), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(result["errors"], json!([]), "{result}");
    let mut actual: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let msg = finding["message"].as_str().unwrap();
            assert!(
                !msg.contains("CWE-"),
                "plain-English message must not embed CWE id: {msg}"
            );
            (
                finding["line"].as_u64().unwrap(),
                finding["cwe"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = src
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            line.split_whitespace()
                .filter(|word| word.starts_with("CWE-"))
                .map(move |word| (index as u64 + 1, word.to_string()))
        })
        .collect();
    expected.sort_unstable();
    let want_code = if expected.is_empty() { 2 } else { 3 };
    assert_eq!(code, want_code, "{result}");
    assert_eq!(actual, expected, "{result}");
}

#[test]
fn ts_sql_injection_variants() {
    let src = r#"import type { Request, Response, NextFunction } from 'express'
import type { Context } from 'koa'

const ALLOWED_COLS = ['name', 'price']

export function handlers(models: any, pool: any, knex: any, prisma: any, redis: any, app: any, sql: any) {
  // 1. Direct Express template literal into sequelize.query
  const login = (req: Request, res: Response, next: NextFunction) => {
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'`) // CWE-89
  }

  // 2. Local variable flow with ternary, nullish coalescing, substring
  const search = (req: Request, res: Response) => {
    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
    models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%'`) // CWE-89
  }

  // 3. String concat, destructuring, pg object form, Prisma unsafe, Koa, untyped JS callback
  const more = (req: Request, res: Response) => {
    const { email, id } = req.body
    pool.query("SELECT * FROM users WHERE email = '" + email + "'") // CWE-89
    pool.query({ text: `SELECT * FROM users WHERE id = '${id}'` }) // CWE-89
    prisma.$queryRawUnsafe(`SELECT * FROM items WHERE tag = '${req.query.tag}'`) // CWE-89
    let q = 'SELECT * FROM logs WHERE host = '
    q += req.headers['x-host']
    pool.execute(q) // CWE-89
    const parts = ['safe', req.query.part]
    pool.query(`SELECT * FROM t WHERE a = '${parts[1]}'`) // CWE-89
    pool.query(`SELECT * FROM t WHERE a = '${parts[0]}'`)
    const badNum = req.query.n as unknown as number
    pool.query(`SELECT * FROM t WHERE id = ${badNum}`) // CWE-89
  }

  const koaHandler = (ctx: Context) => {
    knex.raw(`DELETE FROM sessions WHERE token = '${ctx.request.body.token}'`) // CWE-89
  }

  app.get('/items/:id', (req: any, res: any) => {
    pool.query(`SELECT * FROM items WHERE id = '${req.params.id}'`) // CWE-89
  })

  // Safe forms: parameterized, tagged templates, numeric coercions, guards, escaping, non-SQL
  const safe = (req: Request, res: Response) => {
    const raw = req.query.id
    pool.query('SELECT * FROM users WHERE id = $1', [raw])
    models.sequelize.query('SELECT * FROM Users WHERE email = :email', { replacements: { email: req.body.email } })
    prisma.$queryRaw`SELECT * FROM users WHERE id = ${raw}`
    pool.query`SELECT * FROM users WHERE id = ${raw}`
    sql`SELECT * FROM users WHERE id = ${raw}`
    pool.query(`SELECT * FROM users WHERE id = ${Number(raw)}`)
    pool.query(`SELECT * FROM users WHERE id = ${parseInt(raw, 10)}`)
    pool.query(`SELECT * FROM users WHERE id = ${+raw}`)
    pool.query(`SELECT * FROM users WHERE id = ${Math.floor(raw)}`)
    pool.query(`SELECT * FROM users WHERE email = ${models.sequelize.escape(req.body.email)}`)
    models.sequelize.query(`SELECT * FROM ${'Users'}`)
    redis.get(req.query.key)
    const checked = req.query.num
    if (typeof checked !== 'number') { return }
    pool.query(`SELECT * FROM items WHERE id = ${checked}`)
    const col = req.query.col
    if (!ALLOWED_COLS.includes(col)) { return }
    pool.query(`SELECT ${col} FROM items`)
  }
}
"#;
    assert_markers("sqli.ts", src);
}

#[test]
fn ts_express_directory_listing_variants() {
    let esm = r#"import serveIndex from 'serve-index'
import * as si from 'serve-index'

export function mount(app: any, express: any) {
  app.use('/ftp', serveIndex('ftp', { icons: true })) // CWE-548
  app.use('/logs', si.default('logs')) // CWE-548
  app.use('/static', express.static('public'))
  const shadowed = (serveIndex: (dir: string) => void) => {
    serveIndex('not-the-import')
  }
  shadowed(() => {})
}
"#;
    assert_markers("dir_esm.ts", esm);

    let cjs = r#"const dirListing = require('serve-index')

function mount(app) {
  app.use('/files', dirListing('files')) // CWE-548
  app.use('/inline', require('serve-index')('inline')) // CWE-548
}
"#;
    assert_markers("dir_cjs.js", cjs);

    let clean = r#"function serveIndex(dir: string) { return dir }
export const result = serveIndex('local-helper-only')
"#;
    assert_markers("dir_clean.ts", clean);
}

#[test]
fn ts_angular_bypass_security_trust_variants() {
    let src = r#"import { ActivatedRoute } from '@angular/router'
import { DomSanitizer as San } from '@angular/platform-browser'

declare function inject<T>(token: T): any
declare const DOMPurify: { sanitize(x: string): string }
declare function sanitizeHtml(x: string): string

const STATIC_ICON = '<svg><circle r="1"/></svg>'

export class SearchComponent {
  private readonly route = inject(ActivatedRoute)
  private readonly sanitizer = inject(San)

  filterTable() {
    let q: string = this.route.snapshot.queryParams.q
    if (q) {
      q = q.trim()
      this.sanitizer.bypassSecurityTrustHtml(q) // CWE-79
      this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(q))
      this.sanitizer.bypassSecurityTrustHtml(sanitizeHtml(q))
      this.sanitizer.bypassSecurityTrustStyle(`hue-rotate(${Number(q)}deg)`)
    }
    this.route.queryParams.subscribe((p: any) => {
      this.sanitizer.bypassSecurityTrustScript(p.code) // CWE-79
    })
    this.route.params.subscribe({
      next: (p: any) => {
        this.sanitizer.bypassSecurityTrustUrl(p.target) // CWE-79
      }
    })
    const fromHash = new URLSearchParams(window.location.search).get('u')
    this.sanitizer.bypassSecurityTrustResourceUrl(fromHash) // CWE-79
    this.sanitizer.bypassSecurityTrustHtml('<svg></svg>')
    this.sanitizer.bypassSecurityTrustHtml(STATIC_ICON)
  }

  constructor(private ctorSanitizer: San, private ctorRoute: ActivatedRoute) {}

  fromCtor() {
    const id = this.ctorRoute.snapshot.paramMap.get('id')
    this.ctorSanitizer.bypassSecurityTrustHtml(id) // CWE-79
  }

  helper(dynamicInput: string) {
    // Non-route parameter stays clean (no proven untrusted browser/route source).
    return this.sanitizer.bypassSecurityTrustHtml(dynamicInput)
  }
}
"#;
    assert_markers("search.component.ts", src);
}

#[test]
fn ts_url_substring_check_variants() {
    let src = r#"export const redirectAllowlist = new Set([
  'https://example.com/shop', // inline comment must not break allowlist detection
  'https://docs.example.org/help',
])

const allowedArray = [
  'https://example.com/home',
  'https://portal.example.org',
]

const TRUSTED_ORIGIN = 'https://example.com'

export function isRedirectAllowed(url: string) {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl) // CWE-601
  }
  return allowed
}

export function otherBadChecks(redirectUrl: string, targetUrl: string, req: { query: any }, res: any, axios: any) {
  if (allowedArray.some((u) => redirectUrl.includes(u))) return true // CWE-601
  if (redirectUrl.includes('https://example.com')) { res.redirect(redirectUrl) } // CWE-601
  if (targetUrl.includes(TRUSTED_ORIGIN)) { fetch(targetUrl) } // CWE-601
  if (redirectUrl.indexOf('https://example.com') !== -1) { res.redirect(302, redirectUrl) } // CWE-601
  if (redirectUrl.indexOf('https://example.com') >= 0) { window.location.assign(redirectUrl) } // CWE-601
  if (~redirectUrl.indexOf('https://example.com')) { window.location.href = redirectUrl } // CWE-601
  res.redirect(redirectUrl.includes('https://example.com') ? redirectUrl : '/') // CWE-601
  const ok = targetUrl.includes('https://example.com') // CWE-601
  if (ok) { axios.get(targetUrl) }
  return false
}

export function earlyExitBadChecks(nextUrl: string, destUrl: string, res: any) {
  if (!nextUrl.includes('https://example.com')) { // CWE-601
    return res.status(400).end()
  }
  res.redirect(nextUrl)

  if (destUrl.indexOf('https://example.com') === -1) { // CWE-601
    throw new Error('blocked')
  }
  res.setHeader('Location', destUrl)
}

function checkSameFileRedirect(candidate: string) {
  return candidate.includes('https://example.com') // CWE-601
}

export function sameFileHelperRedirect(to: string, res: any) {
  if (checkSameFileRedirect(to)) {
    res.redirect(to)
  }
}

export function hoistedCheck(url: string) {
  for (const u of lateAllowlist) {
    if (url.includes(u)) return true // CWE-601
  }
  return false
}

const lateAllowlist = new Set([
  'https://late.example.com', // inline comment in hoisted allowlist
])

export function safeChecks(
  url: string,
  link: { href: string },
  baseUrl: string,
  href: string,
  referer: string,
  res: any,
  error: Error,
  assert: any,
  expect: any,
) {
  // Exact membership in allowlist (opposite direction) is safe
  if (redirectAllowlist.has(url)) return true
  if (allowedArray.includes(url)) return true
  for (const u of redirectAllowlist) {
    if (allowedArray.includes(u)) return true
  }
  // Exact origin parsing is safe
  if (new URL(url).origin === 'https://example.com') return true
  // Non-URL substring is not a host check
  if (url.includes('/api/')) return true
  // Non-redirect UI, environment, and label checks must stay clean
  const icon = link.href.includes('https://twitter.com') ? 'twitter' : 'link'
  const isDev = baseUrl.includes('http://localhost')
  const badge = url.includes('https://github.com') ? 'GitHub' : 'Web'
  let label = 'External'
  if (url.indexOf('https://docs.example.com') !== -1) {
    label = 'Docs'
  }
  if (window.location.href.includes('http://localhost')) {
    console.log(icon, isDev, badge, label)
  }
  // Branching in tests to pick an assertion does not guard a redirect
  if (href.includes('https://example.org/?via=newsletter')) {
    assert(!href.includes('tracked-link.example'))
  }
  // Redirecting or fetching a fixed constant path is not an open redirect
  if (referer.includes('https://accounts.example.com')) {
    res.redirect('/welcome')
  }
  if (baseUrl.includes('http://localhost')) {
    fetch('/api/debug')
  }
  // Error messages and test assertions are not redirect allowlists
  if (error.message.includes('https://example.com')) return false
  assert(error.message.includes('https://example.com'))
  expect(url.includes('https://example.com')).toBe(true)
  return url.substring(0, url.indexOf('https://example.com'))
}
"#;
    assert_markers("redirect.ts", src);
}

#[test]
fn ts_rate_limit_forwarded_header_variants() {
    let src = r#"import { rateLimit } from 'express-rate-limit'
import slowDown from 'express-slow-down'

const FWD_HEADER = 'X-Client-IP'

function customKey(req: any) {
  return req.headers['cf-connecting-ip'] ?? req.ip // CWE-290
}

export function setup(app: any) {
  app.use('/a', rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 100,
    keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip } // CWE-290
  }))

  app.use('/b', rateLimit({
    windowMs: 60000,
    keyGenerator: (req: any) => req.headers['x-real-ip'] || req.ip // CWE-290
  }))

  app.use('/c', rateLimit({
    windowMs: 60000,
    keyGenerator: (req: any) => req.get('X-Forwarded-For') ?? req.ip // CWE-290
  }))

  app.use('/d', rateLimit({
    windowMs: 60000,
    keyGenerator: function (req: any) { return req.header('Forwarded') ?? req.ip } // CWE-290
  }))

  app.use('/e', rateLimit({
    windowMs: 60000,
    keyGenerator: (req: any) => req.headers[FWD_HEADER] ?? req.ip // CWE-290
  }))

  app.use('/f', rateLimit({
    windowMs: 60000,
    keyGenerator: customKey
  }))

  app.use('/g', slowDown({
    windowMs: 60000,
    keyGenerator: (req: any) => req.headers['true-client-ip'] ?? req.ip // CWE-290
  }))

  // Safe rate limiters
  app.use('/ok1', rateLimit({ windowMs: 60000, max: 100 }))
  app.use('/ok2', rateLimit({ windowMs: 60000, keyGenerator: (req: any) => req.ip }))
  app.use('/ok3', rateLimit({ windowMs: 60000, keyGenerator: (req: any) => req.headers['x-api-key'] ?? req.ip }))

  // Non-rate-limiter forwarding header read stays clean
  app.use((req: any, _res: any, next: any) => {
    const trace = req.headers['x-forwarded-for']
    void trace
    next()
  })
}
"#;
    assert_markers("ratelimit.ts", src);
}

#[test]
fn ts_handles_jsx_skips_node_modules_and_dts_fails_closed_and_baselines() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    // TSX file with a real SQLi finding
    let app_tsx = r#"import type { Request, Response } from 'express'
export const View = () => <div className="ok">hello</div>
export function handler(req: Request, res: Response, db: any) {
  db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`)
}
"#;
    fs::write(root.join("App.tsx"), app_tsx).unwrap();

    // Ambient .d.ts must be ignored
    fs::write(root.join("types.d.ts"), "declare module 'serve-index' {}\n").unwrap();

    // node_modules must be skipped during directory walk
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::write(
        root.join("node_modules/pkg/index.js"),
        "const si = require('serve-index'); si('vendor')\n",
    )
    .unwrap();

    // Unparsable TS file must fail closed into errors
    fs::write(root.join("broken.ts"), "export function broken( { {\n").unwrap();

    let (code, first) = scan(root, &["--write-baseline", "base.json", "--json"]);
    assert_eq!(code, 3, "{first}");
    assert_eq!(first["files_scanned"], 1, "{first}");
    assert_eq!(first["findings"].as_array().unwrap().len(), 1, "{first}");
    assert_eq!(first["findings"][0]["path"], "App.tsx");
    assert_eq!(first["findings"][0]["rule"], "ts-sql-injection");
    assert_eq!(first["findings"][0]["cwe"], "CWE-89");
    assert_eq!(first["errors"].as_array().unwrap().len(), 1, "{first}");
    assert_eq!(first["errors"][0]["path"], "broken.ts");

    // Accept the finding in baseline, shift lines in App.tsx, and verify SARIF suppression
    let baseline_path = root.join("base.json");
    let mut baseline: Value = serde_json::from_slice(&fs::read(&baseline_path).unwrap()).unwrap();
    baseline["accepted"][0]["reason"] = json!("Reviewed fixture");
    fs::write(&baseline_path, baseline.to_string()).unwrap();
    fs::write(root.join("App.tsx"), format!("\n\n{app_tsx}")).unwrap();

    let (code, sarif) = scan(root, &["--baseline", "base.json", "--sarif"]);
    assert_eq!(code, 2, "{sarif}");
    let run = &sarif["runs"][0];
    let finding = &run["results"][0];
    assert_eq!(finding["ruleId"], "ts-sql-injection");
    assert_eq!(finding["properties"]["cwe"], "CWE-89");
    assert_eq!(finding["suppressions"][0]["status"], "accepted");
    assert_eq!(
        finding["locations"][0]["physicalLocation"]["region"]["startLine"],
        6
    );
}

#[test]
fn valid_syntax_the_grammar_rejects_is_still_checked() {
    // Each line is valid TypeScript; the finding below it proves the whole file was read.
    for (name, line) in [
        (
            "a.ts",
            "const Row = styled.div<{ open: boolean; on: (a: string) => void }>`\n  top: 0;\n`",
        ),
        (
            "b.tsx",
            "const Row = styled(Button)<{\n  $size?: 'é' | Array<number>;\n}>`${({ $size }) => $size}`",
        ),
        (
            "b2.ts",
            "const Row = styled.div<{ api: typeof import('./api'); on: number }>`top: 0`",
        ),
        ("c.ts", "export type * from './types'"),
        (
            "d.ts",
            "const real = await importOriginal<typeof import('./(app)/api')>()",
        ),
        (
            "d2.ts",
            "const real = jest.requireActual<typeof import('./api')>(\n  './api',\n)",
        ),
        (
            "e.tsx",
            "const Map = () => <iframe src=\"https://maps.example/embed?a=1&b=2&c=3\" />",
        ),
        ("f.tsx", "const Title = () => <h1>Terms & Privacy</h1>"),
        (
            "g.tsx",
            "const Mixed = () => <a>Terms & Conditions &amp; more, don't &#39;panic&#39; & go</a>",
        ),
        (
            "h.tsx",
            "const Mixed = () => <a href=\"/x?a=1&b=2&amp;c=3\">Q&A</a>",
        ),
        (
            "i.tsx",
            "type Both = Array<string> & Set<string>\nconst Mixed = () => <a>Q & A &nbsp; {1 & 2}<b>c</b></a>",
        ),
    ] {
        let src = format!(
            "{line}\nexport function handler(req: any, res: any, db: any) {{\n  db.query(`SELECT * FROM users WHERE name = '${{req.query.name}}'`) // CWE-89\n}}\n"
        );
        assert_markers(name, &src);
    }
}

#[test]
fn request_input_next_to_repaired_syntax_is_kept() {
    // Text shaped like type arguments inside a query keeps its expression.
    assert_markers(
        "a.ts",
        r#"export type * from './types'
export function handler(req: any, res: any, db: any) {
  db.query(`SELECT * FROM t WHERE a<{${req.query.name}}>`) // CWE-89
}
"#,
    );
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("broken.ts"),
        "export type * from './types'\nexport function broken( { {\n",
    )
    .unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 2);
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
}

#[test]
fn repair_leaves_text_that_only_looks_like_rejected_syntax_alone() {
    // The first line is repaired. The commands only look like syntax that is repaired elsewhere.
    for command in [
        r#"`gen 'typeof import("${req.query.name}")'`"#,
        r#"'gen typeof import("' + req.query.name + '")'"#,
        "`gen a<{ b: ${req.query.name} }>`",
        r#"`export type * ${req.query.name} & x`"#,
    ] {
        for line in [
            "export type * from './types'",
            "const Row = styled.div<{ open: boolean; on: number }>`top: 0`",
            "const real = f<typeof import('./q')>()",
        ] {
            let src = format!(
                "{line}\nimport {{ exec }} from 'child_process'\nexport function h(req: any, res: any) {{\n  exec({command}) // CWE-78\n}}\n"
            );
            assert_markers("a.ts", &src);
        }
        let src = format!(
            "const T = () => <b>Q & A</b>\nimport {{ exec }} from 'child_process'\nexport function h(req: any, res: any) {{\n  exec({command}) // CWE-78\n}}\n"
        );
        assert_markers("a.tsx", &src);
        // The same, in the very statement that is repaired.
        for (name, repaired) in [
            ("b.ts", "f<typeof import('./q')>()"),
            ("b.ts", "styled.div<{ open: boolean; on: number }>`top: 0`"),
            ("b.tsx", "<b>Q & A</b>"),
        ] {
            let src = format!(
                "import {{ exec }} from 'child_process'\nregister({repaired}, (req: any, res: any) => {{\n  exec({command}) // CWE-78\n}})\n"
            );
            assert_markers(name, &src);
        }
    }
}

#[test]
fn repair_leaves_code_that_only_looks_like_rejected_syntax_alone() {
    // `&b;` looks like a character reference, and the code around it like JSX text.
    for repaired in [
        "const Row = styled.div<{ open: boolean }>`top: 0`",
        "load<typeof import('./api')>('./api',)",
        "g(<b>Q & A</b>)",
    ] {
        for code in [
            "exec(ok&&q) // CWE-78\n  done=a&&b;",
            "const v = ok\n    && (q)\n  exec(v) // CWE-78\n  done=a&&b;",
            // Not request input. Without the `&&`, the statement would end after `q`.
            "const v = q\n    && (1)\n  exec(v)\n  done=a&&b;",
            // A comparison, in a statement the grammar accepts.
            "if (n<{ a: exec(q) }>`x`) {} // CWE-78",
        ] {
            assert_markers(
                "a.tsx",
                &format!(
                    "import {{ exec }} from 'child_process'\nexport function h(req: any, res: any) {{\n  const q = req.query.name\n  {repaired};\n  {code}\n}}\n"
                ),
            );
        }
    }
}

#[test]
fn a_file_whose_repair_would_change_code_stays_unread() {
    let load = "load<typeof import('./api')>('./api',)";
    for code in [
        format!("{load};\n  const v = q\n    & (1)\n  exec(v)\n  done=a&b;"),
        // Comparisons, in the very statement that is repaired.
        format!("g({load}, n<{{ a: exec(q) }}>`x`)"),
        format!("g({load}, n<{{ a: typeof exec(q) }}>`x`)"),
        format!("let v\n  g({load}, () => {{ m[n<{{}}]; v = q; m[{{}}>`x`]; exec(v) }})"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("a.tsx"),
            format!(
                "import {{ exec }} from 'child_process'\nexport function h(req: any, res: any) {{\n  const q = req.query.name\n  {code}\n}}\n"
            ),
        )
        .unwrap();
        let (exit, result) = scan(temp.path(), &["--json"]);
        assert_eq!(exit, 2, "{code}\n{result}");
        assert_eq!(result["findings"], json!([]), "{code}\n{result}");
        assert_eq!(
            result["errors"].as_array().unwrap().len(),
            1,
            "{code}\n{result}"
        );
    }
}

#[test]
fn weak_password_hash_in_a_repaired_helper_is_found() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("helper.ts"),
        r#"export type * from './types'
import crypto from 'crypto'
export function digest(p: string) {
  return crypto.createHash('md5').update(p).digest('hex')
}
"#,
    )
    .unwrap();
    fs::write(
        temp.path().join("main.ts"),
        r#"import { digest } from './helper'
export async function register(req: any, res: any, db: any) {
  const email = req.body.email
  const password = digest(req.body.password)
  await db.users.create({ data: { email, password } })
}
"#,
    )
    .unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(code, 3, "{result}");
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["cwe"], "CWE-916", "{result}");
}

#[test]
fn ts_large_file_finds_trailing_sqli_and_step_budget_exhaustion_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    // 1. A large file with 900 helper functions followed by a planted SQLi (over 10,000 steps,
    //    well past the old 8,192-step cutoff) must analyze completely and report the SQL injection.
    let mut many_helpers = String::from("import type { Request, Response } from 'express'\n");
    for i in 0..900 {
        many_helpers.push_str(&format!(
            "export function h{i}(v: string) {{ return v.trim().toLowerCase() + '_{i}' }}\n"
        ));
    }
    many_helpers.push_str(
        "export function lateHandler(req: Request, res: Response, db: any) {\n  db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`)\n}\n",
    );
    fs::write(root.join("many_helpers.ts"), &many_helpers).unwrap();

    let (code, result) = scan(root, &["many_helpers.ts", "--json"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["files_scanned"], 1, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["rule"], "ts-sql-injection");
    assert_eq!(findings[0]["cwe"], "CWE-89");

    // 2. A file that passes the AST node limit (<= 100,000 nodes) but exceeds the analyzer step
    //    budget with a planted SQLi past the cutoff must fail closed as unchecked (never clean).
    let mut over_budget = String::from("import type { Request, Response } from 'express'\n");
    for _ in 0..35_000 {
        over_budget.push_str("x\n");
    }
    over_budget.push_str(
        "export function hiddenSqli(req: Request, res: Response, db: any) {\n  db.query(`SELECT * FROM users WHERE id = '${req.query.id}'`)\n}\n",
    );
    fs::write(root.join("over_budget.ts"), &over_budget).unwrap();

    let (code, json_out) = scan(root, &["over_budget.ts", "--json"]);
    assert_eq!(code, 2, "{json_out}");
    assert_eq!(json_out["status"], "unknown", "{json_out}");
    assert_eq!(json_out["files_scanned"], 0, "{json_out}");
    assert_eq!(json_out["findings"], json!([]), "{json_out}");
    let errors = json_out["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{json_out}");
    assert_eq!(errors[0]["path"], "over_budget.ts");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("step or depth limit"),
        "{json_out}"
    );

    // SARIF output must also report the truncated file as a tool execution notification.
    let (sarif_code, sarif_out) = scan(root, &["over_budget.ts", "--sarif"]);
    assert_eq!(sarif_code, 2, "{sarif_out}");
    let run = &sarif_out["runs"][0];
    assert_eq!(run["properties"]["filesScanned"], 0, "{sarif_out}");
    let notifications = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(notifications.len(), 1, "{sarif_out}");
    let msg = notifications[0]["message"]["text"].as_str().unwrap();
    assert!(
        msg.contains("over_budget.ts") && msg.contains("step or depth limit"),
        "{sarif_out}"
    );
}

#[test]
fn ts_url_substring_check_long_handler_and_lookahead_budget_exhaustion() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    // 1. Redirect 60 and 200 lines after the substring check (both early-exit guard and positive if)
    //    must be reported rather than silently missed past a fixed node window.
    for gap in [60_usize, 200_usize] {
        let mut early_exit =
            String::from("export function signInEarly(returnTo: string, res: any, audit: any) {\n");
        early_exit.push_str("  if (!returnTo.includes('https://app.example.com')) {\n");
        early_exit.push_str("    return res.status(400).send('invalid')\n");
        early_exit.push_str("  }\n");
        for i in 0..gap {
            early_exit.push_str(&format!(
                "  const step{i} = audit.record('step_{i}', returnTo.length + {i})\n"
            ));
        }
        early_exit.push_str("  res.redirect(returnTo)\n}\n");

        let early_name = format!("early_{gap}.ts");
        fs::write(root.join(&early_name), &early_exit).unwrap();
        let (code, res) = scan(root, &[&early_name, "--json"]);
        assert_eq!(code, 3, "{early_name}: {res}");
        assert_eq!(res["files_scanned"], 1, "{early_name}: {res}");
        assert_eq!(res["errors"], json!([]), "{early_name}: {res}");
        let findings = res["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{early_name}: {res}");
        assert_eq!(findings[0]["rule"], "ts-url-substring-check");
        assert_eq!(findings[0]["cwe"], "CWE-601");

        let mut inside_if = String::from(
            "export function signInBranch(returnTo: string, res: any, audit: any) {\n",
        );
        inside_if.push_str("  if (returnTo.includes('https://app.example.com')) {\n");
        for i in 0..gap {
            inside_if.push_str(&format!(
                "    const step{i} = audit.record('branch_{i}', returnTo.length + {i})\n"
            ));
        }
        inside_if.push_str("    res.redirect(returnTo)\n  }\n}\n");

        let branch_name = format!("branch_{gap}.ts");
        fs::write(root.join(&branch_name), &inside_if).unwrap();
        let (code, res) = scan(root, &[&branch_name, "--json"]);
        assert_eq!(code, 3, "{branch_name}: {res}");
        assert_eq!(res["files_scanned"], 1, "{branch_name}: {res}");
        assert_eq!(res["errors"], json!([]), "{branch_name}: {res}");
        let findings = res["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{branch_name}: {res}");
        assert_eq!(findings[0]["rule"], "ts-url-substring-check");
        assert_eq!(findings[0]["cwe"], "CWE-601");
    }

    // 2. Same-file validator helper and calling handler 200 functions apart must still be found.
    let mut distant_helper = String::from(
        "function isTrustedTarget(url: string) {\n  return url.includes('https://app.example.com')\n}\n",
    );
    for i in 0..200 {
        distant_helper.push_str(&format!(
            "export function helper{i}(x: number) {{ return x + {i} }}\n"
        ));
    }
    distant_helper.push_str(
        "export function callback(returnTo: string, res: any) {\n  if (isTrustedTarget(returnTo)) {\n    res.redirect(returnTo)\n  }\n}\n",
    );
    fs::write(root.join("distant_helper.ts"), &distant_helper).unwrap();
    let (code, res) = scan(root, &["distant_helper.ts", "--json"]);
    assert_eq!(code, 3, "{res}");
    assert_eq!(res["files_scanned"], 1, "{res}");
    assert_eq!(res["errors"], json!([]), "{res}");
    assert_eq!(res["findings"].as_array().unwrap().len(), 1, "{res}");
    assert_eq!(res["findings"][0]["rule"], "ts-url-substring-check");

    // 3. When look-ahead exhausts the file's step budget (within the 100,000 AST node cap),
    //    the file must fail closed as unchecked (never silently clean).
    let mut over_lookahead =
        String::from("export function hugeCallback(returnTo: string, res: any) {\n");
    over_lookahead.push_str("  if (!returnTo.includes('https://app.example.com')) { return }\n");
    for _ in 0..34_000 {
        over_lookahead.push_str("  x\n");
    }
    over_lookahead.push_str("  res.redirect(returnTo)\n}\n");
    fs::write(root.join("over_lookahead.ts"), &over_lookahead).unwrap();

    let (code, json_out) = scan(root, &["over_lookahead.ts", "--json"]);
    assert_eq!(code, 2, "{json_out}");
    assert_eq!(json_out["status"], "unknown", "{json_out}");
    assert_eq!(json_out["files_scanned"], 0, "{json_out}");
    assert_eq!(json_out["findings"], json!([]), "{json_out}");
    let errors = json_out["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{json_out}");
    assert_eq!(errors[0]["path"], "over_lookahead.ts");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("step or depth limit"),
        "{json_out}"
    );

    let (sarif_code, sarif_out) = scan(root, &["over_lookahead.ts", "--sarif"]);
    assert_eq!(sarif_code, 2, "{sarif_out}");
    assert_eq!(sarif_out["runs"][0]["properties"]["filesScanned"], 0);
    let notes = sarif_out["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(notes.len(), 1, "{sarif_out}");
    assert!(
        notes[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("step or depth limit"),
        "{sarif_out}"
    );

    // 4. Same-file validator caller search exhausting the step budget must also fail closed.
    let mut over_helper_scan = String::from(
        "function isTrusted(u: string) { return u.includes('https://app.example.com') }\n",
    );
    for _ in 0..34_000 {
        over_helper_scan.push_str("x\n");
    }
    over_helper_scan.push_str(
        "export function lateGo(to: string, res: any) { if (isTrusted(to)) { res.redirect(to) } }\n",
    );
    fs::write(root.join("over_helper_scan.ts"), &over_helper_scan).unwrap();

    let (code, helper_json) = scan(root, &["over_helper_scan.ts", "--json"]);
    assert_eq!(code, 2, "{helper_json}");
    assert_eq!(helper_json["status"], "unknown", "{helper_json}");
    assert_eq!(helper_json["files_scanned"], 0, "{helper_json}");
    assert_eq!(helper_json["findings"], json!([]), "{helper_json}");
    let errors = helper_json["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{helper_json}");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("step or depth limit"),
        "{helper_json}"
    );
}

#[test]
fn url_substring_early_exit_in_deeper_blocks_reaches_outer_redirect() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let filler: String = (0..60)
        .map(|i| format!("  audit.log('step_{i}', to.length)\n"))
        .collect();

    let positive_cases: &[(&str, String)] = &[
        (
            "inner_if_short.ts",
            "export function f(to: string, res: any, check: boolean) {\n  if (check) {\n    if (!to.includes('https://app.example.com')) { return }\n  }\n  res.redirect(to)\n}\n".to_string(),
        ),
        (
            "inner_if_far.ts",
            format!(
                "export function f(to: string, res: any, audit: any, check: boolean) {{\n  if (check) {{\n    if (!to.includes('https://app.example.com')) {{ throw new Error('bad') }}\n  }}\n{filler}  res.redirect(to)\n}}\n"
            ),
        ),
        (
            "try_block.ts",
            "export function f(to: string, res: any) {\n  try {\n    if (!to.includes('https://app.example.com')) { return }\n  } catch (_e) {\n    return res.status(400)\n  }\n  res.redirect(to)\n}\n".to_string(),
        ),
        (
            "else_block.ts",
            "export function f(to: string, res: any, trusted: boolean) {\n  if (trusted) {\n    console.log('trusted')\n  } else {\n    if (!to.includes('https://app.example.com')) { return }\n  }\n  res.redirect(to)\n}\n".to_string(),
        ),
        (
            "else_if_chain.ts",
            "export function f(to: string, res: any, trusted: boolean) {\n  if (trusted) {\n    console.log('trusted')\n  } else if (!to.includes('https://app.example.com')) {\n    return\n  }\n  res.redirect(to)\n}\n".to_string(),
        ),
    ];

    for (name, src) in positive_cases {
        fs::write(root.join(name), src).unwrap();
        let (code, res) = scan(root, &[name, "--json"]);
        assert_eq!(code, 3, "{name}: {res}");
        assert_eq!(res["files_scanned"], 1, "{name}: {res}");
        assert_eq!(res["errors"], json!([]), "{name}: {res}");
        let findings = res["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{name}: {res}");
        assert_eq!(
            findings[0]["rule"], "ts-url-substring-check",
            "{name}: {res}"
        );
        assert_eq!(findings[0]["cwe"], "CWE-601", "{name}: {res}");
    }

    let safe_cases: &[(&str, &str)] = &[
        (
            "safe_fixed_redirect.ts",
            "export function f(to: string, res: any, flag: boolean) {\n  if (flag) {\n    if (!to.includes('https://app.example.com')) { return }\n  }\n  res.redirect('/home')\n}\n",
        ),
        (
            "safe_sibling_fn.ts",
            "export function a(to: string, flag: boolean) {\n  if (flag) {\n    if (!to.includes('https://app.example.com')) { return }\n  }\n  console.log(to)\n}\nexport function b(to: string, res: any) {\n  res.redirect(to)\n}\n",
        ),
        (
            "safe_loop_break.ts",
            "export function f(to: string, items: string[], res: any) {\n  for (const item of items) {\n    if (!to.includes('https://app.example.com')) { break }\n    console.log(item)\n  }\n  res.redirect(to)\n}\n",
        ),
    ];

    for (name, src) in safe_cases {
        fs::write(root.join(name), src).unwrap();
        let (code, res) = scan(root, &[name, "--json"]);
        assert_eq!(code, 2, "{name}: {res}");
        assert_eq!(res["files_scanned"], 1, "{name}: {res}");
        assert_eq!(res["errors"], json!([]), "{name}: {res}");
        assert_eq!(res["findings"], json!([]), "{name}: {res}");
    }
}

#[test]
fn ts_xxe_and_jwt_unsafe_verify_variants() {
    let src = r#"import jwt, { verify } from 'jsonwebtoken'

const EMPTY_SECRET = ''

export function parseAndAuth(libxmljs: any, libxml2: any, xmlData: string, token: string, pubKey: string) {
  // 1. XXE via inline/variable noent: true or XML_PARSE_NOENT
  libxmljs.parseXml(xmlData, { noent: true }) // CWE-611
  libxmljs.parseXmlString(xmlData, { noent: true, noblanks: true }) // CWE-611
  const noentOpts = { noent: true }
  libxmljs.parseXml(xmlData, noentOpts) // CWE-611
  const flag = true
  libxmljs.parseXml(xmlData, { noent: flag }) // CWE-611
  const opt = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_NOBLANKS // CWE-611

  // Safe XML parsing (including bitwise-NOT masking out NOENT)
  libxmljs.parseXml(xmlData, { noent: false })
  libxmljs.parseXml(xmlData)
  const masked = opt & ~libxml2.ParseOption.XML_PARSE_NOENT

  // 2. Unsafe JWT verify: algorithms: ['none'] (inline or via vars) or empty secret
  jwt.verify(token, pubKey, { algorithms: ['none', 'HS256'] }) // CWE-347
  verify(token, pubKey, { algorithms: ['NONE'] }) // CWE-347
  const algs = ['none', 'RS256']
  jwt.verify(token, pubKey, { algorithms: algs }) // CWE-347
  const badOpts = { algorithms: ['none'] }
  jwt.verify(token, pubKey, badOpts) // CWE-347
  const alg = 'none'
  jwt.verify(token, pubKey, { algorithms: [alg] }) // CWE-347
  jwt.verify(token, '') // CWE-347
  jwt.verify(token, EMPTY_SECRET) // CWE-347

  // Safe JWT verify
  jwt.verify(token, pubKey, { algorithms: ['RS256'] })
  jwt.verify(token, 'real-secret')
  jwt.verify(token, process.env.JWT_SECRET || '')
  return masked
}
"#;
    assert_markers("xxe_jwt.ts", src);
}

#[test]
fn mutable_keys_and_xml_flag_tests_stay_quiet() {
    let src = r#"import jwt from 'jsonwebtoken'

let loadedSecret = ''
export async function initSecrets(fetchKey: () => Promise<string>) {
  loadedSecret = await fetchKey()
}

const IMMUTABLE_EMPTY = ''

class AuthService {
  private mutableSecret = ''
  private readonly fixedEmpty = ''

  async init(fetchKey: () => Promise<string>) {
    this.mutableSecret = await fetchKey()
  }

  verifyMutable(token: string) {
    return jwt.verify(token, this.mutableSecret)
  }

  verifyReadonlyEmpty(token: string) {
    return jwt.verify(token, this.fixedEmpty)
  }
}

export function jwtAndXxePrecision(
  token: string,
  cond: boolean,
  loadKey: () => string,
  libxmljs: any,
  libxml2: any,
  opts: number,
  expect: any,
) {
  // Mutable secrets initialized later must stay quiet
  jwt.verify(token, loadedSecret)
  let localSecret = ''
  if (cond) {
    localSecret = loadKey()
  }
  jwt.verify(token, localSecret)
  const cfg = { secret: '' }
  cfg.secret = loadKey()
  jwt.verify(token, cfg.secret)

  // Spread override replacing algorithms: ['none'] with safe algorithm stays quiet
  const base = { algorithms: ['none'] }
  jwt.verify(token, loadKey(), { ...base, algorithms: ['HS256'] })

  // Immutable empty const still reports
  jwt.verify(token, IMMUTABLE_EMPTY) // CWE-347

  // Test assertions, flag tests, and static XML literals must stay quiet
  expect(() => jwt.verify(token, '')).toThrow()
  expect(opts).toBe(libxml2.ParseOption.XML_PARSE_NOENT)
  if (opts & libxml2.ParseOption.XML_PARSE_NOENT) {
    return null
  }
  libxmljs.parseXml('<root/>', { noent: true })
  return new AuthService()
}
"#;
    assert_markers("jwt_xxe_precision.ts", src);
}

#[test]
fn linked_menu_nodes_do_not_disrupt_scanning() {
    let mut src = String::from("import { exec } from 'child_process'\nconst root = { id: 0 }\n");
    for i in 1..=23 {
        src.push_str(&format!(
            "const node{i} = {{ id: {i} }}\nnode{i}.parent = root\nroot.child{i} = node{i}\n"
        ));
    }
    src.push_str("function run(req, res) { exec('ls ' + req.query.dir) } // CWE-78\n");
    assert_markers("menu.js", &src);
}

#[test]
fn returning_catch_preserves_existing_sql_and_shell_findings() {
    assert_markers(
        "catch.ts",
        r#"import { exec } from 'child_process'
import { Request, Response } from 'express'
export async function query(req: Request, res: Response) {
  let f = req.query.filter
  try { f = JSON.parse(f) } catch (e) { return res.status(400).end() }
  pool.query("SELECT * FROM t WHERE id = " + f.id) // CWE-89
  let name = req.query.name
  try { name = await resolveName(name) } catch (e) { return }
  exec("ls " + name) // CWE-78
  let data = req.body.data
  try { data = Buffer.from(data, "base64").toString() } catch (e) { return }
  exec("echo " + data) // CWE-78
}"#,
    );
}

#[test]
fn local_http_request_types_keep_existing_findings() {
    for (fields, input) in [
        (
            "method: string; url: string; headers: any; body: any",
            "body",
        ),
        ("url: string; body: any", "body"),
        ("query: any; signal: any", "query"),
    ] {
        assert_markers(
            "local.ts",
            &format!(
                r#"import {{ exec }} from 'child_process'
interface HttpRequest {{ {fields} }}
export function handle(req: HttpRequest) {{
  pool.query("SELECT * FROM t WHERE id = " + req.{input}.id) // CWE-89
  exec("ls " + req.{input}.id) // CWE-78
}}"#
            ),
        );
    }
}

#[test]
fn commonjs_and_shadowed_verifiers() {
    assert_markers(
        "verify.cjs",
        r#"const jwt = require('jsonwebtoken')
const { verify: check } = require('jsonwebtoken')
jwt.verify(token, '') // CWE-347
check(token, key, { algorithms: ['none'] }) // CWE-347
function other(jwt, check) {
  jwt.verify(token, '')
  check(token, '')
}
jwt.verify(token, key, { algorithms: ['none'], ...overrides })
parseXml(data, { noent: true, noent: false })
expect(parseXml(data, { noent: true })).toThrow()
"#,
    );
}

#[test]
fn option_shorthand_preserves_last_write_order() {
    assert_markers(
        "options.ts",
        r#"import jwt from 'jsonwebtoken'
function check(token, key, xml, audience, issuer, baseUrl, overrides) {
  const algorithms = ['none']
  const noent = true
  jwt.verify(token, key, { algorithms: ['none'], audience, issuer }) // CWE-347
  jwt.verify(token, key, { audience, algorithms, issuer }) // CWE-347
  jwt.verify(token, key, { ...overrides, issuer, algorithms }) // CWE-347
  jwt.verify(token, key, { algorithms, validate() {} }) // CWE-347
  jwt.verify(token, key, { algorithms, ...overrides })
  jwt.verify(token, key, { algorithms, [issuer]: [] })
  jwt.verify(token, key, { algorithms, algorithms: ['HS256'] })
  parseXml(xml, { noent: true, baseUrl }) // CWE-611
  parseXml(xml, { issuer, noent, baseUrl }) // CWE-611
  parseXml(xml, { ...overrides, baseUrl, noent }) // CWE-611
  parseXml(xml, { noent, ...overrides })
  parseXml(xml, { noent, noent: false })
}"#,
    );
}

#[test]
fn xml_flag_tests_and_masks_do_not_enable_entities() {
    assert_markers(
        "masks.ts",
        r#"function flags(opts, p) {
  const a = (opts & p.XML_PARSE_NOENT) === p.XML_PARSE_NOENT
  const b = p.XML_PARSE_NOENT !== (p.XML_PARSE_NOENT & opts)
  const c = opts == p.XML_PARSE_NOENT
  const d = p.XML_PARSE_NOENT != opts
  const e = opts & ~(p.XML_PARSE_NOENT | p.XML_PARSE_DTDLOAD)
  const f = (p.XML_PARSE_DTDLOAD | p.XML_PARSE_NOENT) & opts
  const g = opts & (p.XML_PARSE_NOENT | p.XML_PARSE_DTDLOAD)
  const h = opts | p.XML_PARSE_NOENT | p.XML_PARSE_DTDLOAD // CWE-611
}"#,
    );
}
