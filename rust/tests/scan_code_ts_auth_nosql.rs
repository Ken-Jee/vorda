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
fn ts_nosql_injection_variants() {
    let src = r#"import type { Request, Response } from 'express'
import { Body, Query, Controller, Post } from '@nestjs/common'
import { ObjectId } from 'mongodb'
import mongoose from 'mongoose'
import { Sequelize } from 'sequelize'

export function routes(reviews: any, users: any, orders: any, sequelizeModel: any) {
  // 1. Direct req.body property in Mongo/NeDB update filter
  const updateReview = (req: Request, res: Response) => {
    reviews.update(
      { _id: req.body.id }, // CWE-943
      { $set: { message: req.body.message } }
    )
  }

  // 2. Direct req.body email in findOne
  const login = (req: Request, res: Response) => {
    users.findOne({ email: req.body.email }) // CWE-943
  }

  // 3. Local variable and shorthand property from req.query / req.body
  const lookup = (req: Request, res: Response) => {
    const qid = req.query.id
    reviews.find({ _id: qid }) // CWE-943
    const { slug } = req.body
    reviews.deleteOne({ slug }) // CWE-943
  }

  // 4. $where dynamic JS expression (even from req.params string)
  const track = (req: Request, res: Response) => {
    orders.find({ $where: `this.orderId == '${req.params.id}'` }) // CWE-943
    orders.find({ $where: 'this.user == ' + req.query.u }) // CWE-943
  }

  // 5. findOneAndUpdate / countDocuments / whole body / variable filter / $or & $and arrays
  const mutate = (req: Request, res: Response) => {
    users.findOneAndUpdate({ name: req.body.name }, { $set: { active: true } }) // CWE-943
    users.countDocuments({ role: req.query.role }) // CWE-943
    users.find(req.body) // CWE-943
    users.findOne(req.query) // CWE-943
    const filter = { email: req.body.email }
    users.findOne(filter) // CWE-943
    users.find({ $or: [{ email: req.body.email }, { status: 'active' }] }) // CWE-943
    const andFilter = { $and: [{ role: req.query.role }] }
    users.findOne(andFilter) // CWE-943
  }

  // 6. Safe: single & compound typeof guards, mongoose.isValidObjectId, validator.isEmail, $-prefixed key
  const guardedEarly = (req: Request, res: Response, validator: any) => {
    if (typeof req.body.id !== 'string') {
      return res.status(400).end()
    }
    reviews.update({ _id: req.body.id }, { $set: { message: 'ok' } })

    const { a, b, c, oid, mail } = req.body
    if (!a || typeof a !== 'string') {
      return res.status(400).end()
    }
    users.findOne({ a })

    if (typeof b !== 'string' || typeof c !== 'string') {
      return res.status(400).end()
    }
    users.findOne({ b, c })

    if (mongoose.isValidObjectId(oid)) {
      users.findOne({ _id: oid })
    }
    if (ObjectId.isValid(oid)) {
      users.findOne({ _id: oid })
    }
    if (validator.isEmail(mail)) {
      users.findOne({ email: mail })
    }
    // $-prefixed metadata/operator keys other than $where/$or/$and/$nor are skipped
    reviews.findOne({ $comment: req.body.note, _id: 'fixed' })
    // Array.isArray(req.body) is an array of keys, not a MongoDB operator filter object
    if (Array.isArray(req.body)) {
      users.deleteMany(req.body)
    }
  }

  // 7. Safe inside positive single & compound typeof === 'string' branches, still unsafe after non-exiting if
  const guardedBranch = (req: Request, res: Response) => {
    const id = req.body.id
    if (typeof id === 'string') {
      reviews.findOne({ _id: id })
    }
    if (typeof req.body.email === 'string' && typeof req.body.name === 'string') {
      users.findOne({ email: req.body.email, name: req.body.name })
    }
    users.findOne({ email: req.body.email }) // CWE-943
  }

  // 8. Safe: explicit String(), Number(), parseInt(), ObjectId(), req.params
  const coerced = (req: Request, res: Response) => {
    reviews.update({ _id: String(req.body.id) }, { $set: { ok: true } })
    reviews.findOne({ count: Number(req.body.count) })
    reviews.findOne({ page: parseInt(req.query.page as string, 10) })
    reviews.findOne({ _id: new ObjectId(req.body.id) })
    reviews.findOne({ _id: mongoose.Types.ObjectId(req.body.id) })
    reviews.findOne({ _id: req.params.id })
    reviews.findOne({ _id: 'constant-id', active: true })
  }

  // 9. Safe: Sequelize / TypeORM { where: ... } options object and 1-arg ORM instance update
  const ormSafe = (req: Request, res: Response) => {
    const seq = new Sequelize('sqlite::memory:')
    sequelizeModel.findOne({ where: { email: req.body.email } })
    sequelizeModel.findOne({ where: req.body.filter })
    sequelizeModel.update({ profileImage: req.body.url })
    sequelizeModel.update({ name: req.body.name }, { where: { id: 1 } })
    seq.query('SELECT 1')
  }

  return { updateReview, login, lookup, track, mutate, guardedEarly, guardedBranch, coerced, ormSafe }
}

@Controller('items')
export class ItemsController {
  @Post()
  find(@Body() body: any, @Query() query: any, collection: any) {
    collection.findOne({ name: body.name }) // CWE-943
    collection.find({ tag: query.tag }) // CWE-943
  }
}
"#;
    assert_markers("nosql.ts", src);

    // Without Mongo/Mongoose imports, unrelated RPC services and 1-arg ORM updates stay clean,
    // while explicit MongoDB collection/filter patterns (`db.*Collection`, `_id`, `$where`) still fire.
    let non_nosql_src = r#"import { Body, Controller, Post } from '@nestjs/common'
import type { Request, Response } from 'express'

@Controller()
export class GrpcProxyController {
  client: any

  @Post()
  call(@Body() id: number) {
    const svc = this.client.getService('OrderService')
    return svc.find({ id })
  }
}

export async function ormAndSnippets(req: Request, res: Response, user: any, db: any, service: any) {
  await user.update({ profileImage: req.body.url })
  // Sequelize & TypeORM `db.*` receivers without MongoDB import/collection stay clean
  await db.User.update({ name: req.body.name }, { where: { id: 1 } })
  await db.users.update({ id: req.body.id }, { name: 'safe' })
  // Non-Mongo service `deleteMany(req.body)` stays clean (Directus pattern)
  await service.deleteMany(req.body)
  db.reviewsCollection.update({ _id: req.body.id }, { $set: { message: req.body.message } }) // CWE-943
  db.ordersCollection.find({ $where: `this.id == '${req.params.id}'` }) // CWE-943
}
"#;
    assert_markers("grpc_and_orm.ts", non_nosql_src);
}

#[test]
fn ts_webauthn_unverified_variants() {
    let src = r#"import type { Request, Response } from 'express'
import jwt from 'jsonwebtoken'
import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'

declare function afterLogin(user: any, res: Response): void
declare function signIn(user: any): void
declare function createSession(user: any): void
declare const secret: string

// 1. Direct unguarded login after verifyAuthenticationResponse
export async function vulnDirect(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  afterLogin(user, res) // CWE-287
}

// 2. Unguarded response inside try block
export async function vulnInsideTry(req: Request, res: Response, opts: any) {
  try {
    const verification = await verifyAuthenticationResponse(opts)
    res.json({ ok: true }) // CWE-287
  } catch (err) {
    res.status(400).json({ error: 'failed' })
  }
}

// 3. Outer variable assigned in try block, then unguarded signIn
export async function vulnAfterTry(req: Request, res: Response, user: any, opts: any) {
  let verification: any
  try {
    verification = await verifyAuthenticationResponse(opts)
  } catch (err) {
    return res.status(400).end()
  }
  signIn(user) // CWE-287
}

// 4. Ignored verification return value followed by jwt.sign
export async function vulnIgnoredReturn(req: Request, res: Response, user: any, opts: any) {
  await verifyAuthenticationResponse(opts)
  const token = jwt.sign({ sub: user.id }, secret) // CWE-287
  res.json({ token })
}

// 5. Registration response unguarded cookie issuance
export async function vulnRegistration(req: Request, res: Response, opts: any) {
  const reg = await verifyRegistrationResponse(opts)
  res.cookie('session', 'abc') // CWE-287
}

// 6. Destructured verified never checked
export async function vulnDestructured(req: Request, res: Response, user: any, opts: any) {
  const { verified } = await verifyAuthenticationResponse(opts)
  createSession(user) // CWE-287
}

// 7. Safe: early return when !verification.verified
export async function safeEarlyReturn(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  if (!verification.verified) {
    return res.status(401).json({ error: 'Verification failed' })
  }
  afterLogin(user, res)
}

// 8. Safe: early throw when verified !== true inside try block
export async function safeInsideTryGuard(req: Request, res: Response, user: any, opts: any) {
  try {
    const verification = await verifyAuthenticationResponse(opts)
    if (verification.verified !== true) {
      throw new Error('Invalid assertion')
    }
    afterLogin(user, res)
  } catch (err) {
    res.status(401).json({ error: 'failed' })
  }
}

// 9. Safe: if (verified) { signIn } else { return 401 }
export async function safeIfElse(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  if (verification.verified) {
    signIn(user)
  } else {
    return res.status(401).end()
  }
  res.json({ ok: true })
}

// 10. Safe: if (verified) { signIn } then send { verified } (simplewebauthn example pattern)
export async function safeSendVerifiedFlag(req: Request, res: Response, user: any, opts: any) {
  let verification: any
  try {
    verification = await verifyAuthenticationResponse(opts)
  } catch (err) {
    return res.status(400).send({ error: 'bad' })
  }
  const { verified } = verification
  if (verified) {
    signIn(user)
  }
  res.send({ verified })
}

// 11. Safe: helper returning verification result to caller
export async function safeDelegateToCaller(opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  return verification
}

// 12. Safe: only returning 401 error response
export async function safeErrorOnly(req: Request, res: Response, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  res.status(401).json({ error: 'disabled' })
}

// 13. Safe: read/lookup calls containing `session` or `login` before the guard
export async function safeLookupBeforeGuard(req: Request, res: Response, opts: any, store: any) {
  const verification = await verifyAuthenticationResponse(opts)
  const session = await store.getSession(req, res)
  const user = await store.findByLogin(session.email)
  if (!verification.verified) {
    return res.status(401).end()
  }
  afterLogin(user, res)
}

// 14. Safe: sign in inside `if (verified) { ... return }` then answer with failure JSON or redirect
export async function safeIfVerifiedReturnThenFailJson(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  if (verification.verified) {
    signIn(user)
    return res.json({ ok: true })
  }
  res.json({ ok: false })
}

export async function safeIfVerifiedReturnThenRedirect(req: Request, res: Response, user: any, opts: any) {
  const { verified } = await verifyAuthenticationResponse(opts)
  if (verified) {
    createSession(user)
    return
  }
  res.redirect('/login?error=passkey')
}

// 15. Safe: combined boolean flag (`const ok = verification.verified && user`)
export async function safeCombinedFlag(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  const ok = verification.verified && user
  if (!ok) {
    return res.status(401).end()
  }
  signIn(user)
}

// 16. Safe: assertion guards (`assert`, `assert.ok`, `assert.strictEqual`)
declare const assert: any
export async function safeAssertGuard(req: Request, res: Response, user: any, opts: any) {
  const verification = await verifyAuthenticationResponse(opts)
  assert(verification.verified, 'unverified')
  signIn(user)
}

export async function safeAssertStrictEqual(req: Request, res: Response, user: any, opts: any) {
  const { verified } = await verifyAuthenticationResponse(opts)
  assert.strictEqual(verified, true)
  createSession(user)
}
"#;
    assert_markers("passkey.ts", src);

    // Namespace import (`import * as webauthn from '@simplewebauthn/server'`) must also be checked.
    let ns_src = r#"import * as webauthn from '@simplewebauthn/server'
import type { Request, Response } from 'express'

export async function vulnNamespace(req: Request, res: Response, opts: any) {
  await webauthn.verifyAuthenticationResponse(opts)
  res.json({ ok: true }) // CWE-287
}

export async function safeNamespace(req: Request, res: Response, opts: any) {
  const v = await webauthn.verifyAuthenticationResponse(opts)
  if (!v.verified) return res.status(401).end()
  res.json({ ok: true })
}
"#;
    assert_markers("passkey_ns.ts", ns_src);
}

#[test]
fn ts_weak_password_hash_variants() {
    let src = r#"import crypto, { createHash } from 'node:crypto'

function sameFileWeakHash(pw: string) {
  return createHash('md5').update(pw).digest('hex')
}

export async function hashCases(
  password: string,
  clearTextPassword: string,
  newPassword: string,
  user: any,
  User: any,
  db: any,
  salt: string,
  key: string,
  apiToken: string,
  passwordResetToken: string,
  hashedPassword: string,
  tokenPassword: string,
  fileContents: string,
  bcrypt: any,
  pool: any,
  request: any,
) {
  // 1. Direct MD5 stored on user.password
  user.password = crypto.createHash('md5').update(password).digest('hex') // CWE-916

  // 2. Direct SHA-1 compared against stored user.passwordHash
  const sha1Digest = crypto.createHash('sha1').update(password).digest('hex') // CWE-916
  if (sha1Digest === user.passwordHash) {
    return true
  }

  // 3. Direct SHA-256 stored via ORM User.create
  const sha256Digest = crypto.createHash('sha256').update(clearTextPassword).digest('hex') // CWE-916
  await User.create({ email: 'a@b.c', password: sha256Digest })

  // 4. Named createHash SHA-512 stored via Sequelize setDataValue
  user.setDataValue('password', createHash('sha512').update(newPassword).digest('base64')) // CWE-916

  // 5. Two-statement hash object stored on user.password
  const h = crypto.createHash('md5')
  h.update(user.passwd) // CWE-916
  user.password = h.digest('hex')

  // 6. CJS inline require('crypto') in SQL query comparing password
  await db.query(`SELECT * FROM users WHERE password = '${require('crypto').createHash('sha-256').update(password).digest('hex')}'`) // CWE-916

  // 7. Same-file helper stored on user.password
  user.password = sameFileWeakHash(password) // CWE-916

  // 8. Safe: slow password KDFs
  const s1 = crypto.scryptSync(password, salt, 64)
  const s2 = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512')

  // 9. Safe: non-password digests (tokens, already-hashed/encrypted values, file checksums)
  user.password = crypto.createHash('sha256').update(apiToken).digest('hex')
  user.password = crypto.createHash('sha256').update(passwordResetToken).digest('hex')
  user.password = crypto.createHash('md5').update(fileContents).digest('hex')
  user.password = crypto.createHash('sha256').update(hashedPassword).digest('hex')
  user.password = crypto.createHash('sha256').update(tokenPassword).digest('hex')
  // Standard Notes: digest of already-stored encryptedPassword for session claim / timingSafeEqual
  const encDigest = crypto.createHash('sha256').update(user.encryptedPassword).digest('hex')
  crypto.timingSafeEqual(Buffer.from(encDigest), Buffer.from(user.pw_hash))

  // 10. Safe: SHA pre-hash before bcrypt or worker-pool bcrypt (NodeBB pattern)
  const preBcrypt = crypto.createHash('sha512').update(password).digest('hex')
  user.password = await bcrypt.hash(preBcrypt, 10)
  const prePool = crypto.createHash('sha512').update(password).digest('hex')
  await pool.exec('hash', [prePool, 12])

  // 11. Safe: Have I Been Pwned SHA-1 k-anonymity breach lookup (Overleaf / Infisical pattern)
  const hibp = crypto.createHash('sha1').update(password).digest('hex').toUpperCase()
  const prefix = hibp.slice(0, 5)
  const suffix = hibp.slice(5)

  // 12. Safe: client-side SHA-256 over HTTP (Rocket.Chat / Meteor protocol)
  await request.post('/api/users.deleteOwnAccount').send({
    password: crypto.createHash('sha256').update(password, 'utf8').digest('hex'),
  })

  // 13. Safe: OpenSSL EVP_BytesToKey AES key derivation (n8n pattern, even when var is named `password`)
  const derived = evpBytesToKey(Buffer.from(salt), key)

  return { s1, s2, prefix, suffix, derived }
}

function evpBytesToKey(salt: Buffer, key: string): [Buffer, Buffer] {
  const password = Buffer.concat([Buffer.from(key, 'binary'), salt])
  const hash1 = createHash('md5').update(password).digest()
  const hash2 = createHash('md5').update(Buffer.concat([hash1, password])).digest()
  const iv = createHash('md5').update(Buffer.concat([hash2, password])).digest()
  return [Buffer.concat([hash1, hash2]), iv]
}
"#;
    assert_markers("passwords.ts", src);
}

#[test]
fn ts_weak_password_hash_local_helper_module() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("lib")).unwrap();
    fs::create_dir_all(temp.path().join("models")).unwrap();

    // Weak MD5/SHA1 helpers + safe KDF / pre-hash+bcrypt / worker-pool / breach-lookup / unrelated helpers
    fs::write(
        temp.path().join("lib/insecurity.ts"),
        r#"import crypto from 'crypto'
declare const bcrypt: any
declare const pool: any
declare function fetchRange(prefix: string): Promise<string>
declare function verifyOther(pw: string, id: string): boolean

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export function hashSha1(data: string) {
  return crypto.createHash('sha1').update(data).digest('hex')
}
function reexportedMd5(data: string) {
  return crypto.createHash('md5').update(data).digest('hex')
}
export { reexportedMd5 }
export const safeHash = (data: string, salt: string) => crypto.scryptSync(data, salt, 64).toString('hex')
export const safePreHashBcrypt = async (data: string) => {
  const pre = crypto.createHash('sha512').update(data).digest('hex')
  return await bcrypt.hash(pre, 10)
}
export const safeWorkerCompare = async (password: string, stored: string) => {
  const pre = crypto.createHash('sha512').update(password).digest('hex')
  return await pool.exec('compare', [pre, stored])
}
export const safeBreachLookup = async (password: string) => {
  const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase()
  return await fetchRange(sha1.slice(0, 5))
}
export const safeUnrelatedHash = (password: string) => {
  const tag = crypto.createHash('md5').update('constant-tag').digest('hex')
  return verifyOther(password, tag)
}
"#,
    )
    .unwrap();

    // Dotted filename helper (verifies extension append preserves dots)
    fs::write(
        temp.path().join("lib/hash.utils.ts"),
        r#"import { createHash } from 'node:crypto'
export const digestPassword = (value: string) => createHash('sha256').update(value).digest('hex')
"#,
    )
    .unwrap();

    // CJS helper with `exports.md5` and `module.exports = { ... }`
    fs::write(
        temp.path().join("lib/legacy.js"),
        r#"const crypto = require('crypto')
exports.md5 = (s) => crypto.createHash('md5').update(s).digest('hex')
"#,
    )
    .unwrap();

    fs::write(
        temp.path().join("lib/legacy_obj.js"),
        r#"const crypto = require('crypto')
function weak(s) {
  return crypto.createHash('md5').update(s).digest('hex')
}
module.exports = { weak }
"#,
    )
    .unwrap();

    let model_src = r#"import * as security from '../lib/insecurity'
import {
  hashSha1,
  reexportedMd5,
  safeHash,
  safePreHashBcrypt,
  safeWorkerCompare,
  safeBreachLookup,
  safeUnrelatedHash,
} from '../lib/insecurity'
import { digestPassword } from '../lib/hash.utils'
const legacy = require('../lib/legacy')
const { weak } = require('../lib/legacy_obj')

export async function setPassword(clearTextPassword: string, apiToken: string, user: any, User: any) {
  user.setDataValue('password', security.hash(clearTextPassword)) // CWE-916
  user.password = hashSha1(clearTextPassword) // CWE-916
  await User.create({ email: 'u@example.com', password: digestPassword(clearTextPassword) }) // CWE-916
  if (legacy.md5(clearTextPassword) !== user.password) { return } // CWE-916
  user.password = reexportedMd5(clearTextPassword) // CWE-916
  user.password = weak(clearTextPassword) // CWE-916
  // Safe: slow KDF, bcrypt pre-hash, worker-pool compare, breach lookup, unrelated hash, non-password token
  user.password = safeHash(clearTextPassword, 'salt')
  user.password = await safePreHashBcrypt(clearTextPassword)
  await safeWorkerCompare(clearTextPassword, user.password)
  await safeBreachLookup(clearTextPassword)
  safeUnrelatedHash(clearTextPassword)
  user.password = security.hash(apiToken)
}
"#;
    fs::write(temp.path().join("models/user.ts"), model_src).unwrap();

    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    let mut actual: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().replace('\\', "/"),
                f["line"].as_u64().unwrap(),
                f["cwe"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort();
    assert_eq!(
        actual,
        vec![
            ("models/user.ts".to_string(), 16, "CWE-916".to_string()),
            ("models/user.ts".to_string(), 17, "CWE-916".to_string()),
            ("models/user.ts".to_string(), 18, "CWE-916".to_string()),
            ("models/user.ts".to_string(), 19, "CWE-916".to_string()),
            ("models/user.ts".to_string(), 20, "CWE-916".to_string()),
            ("models/user.ts".to_string(), 21, "CWE-916".to_string()),
        ],
        "{result}"
    );
}

#[test]
fn ts_webauthn_cjs_and_helper_boundary_refuses_escape() {
    let cjs_src = r#"const { verifyAuthenticationResponse } = require('@simplewebauthn/server')
async function handler(req, res, opts) {
  const verification = await verifyAuthenticationResponse(opts)
  res.json({ ok: true }) // CWE-287
}
"#;
    assert_markers("passkey.cjs", cjs_src);

    // Helper outside scan root must never be read via `../` traversal.
    let outer = tempfile::tempdir().unwrap();
    let project = outer.path().join("project");
    fs::create_dir_all(&project).unwrap();
    fs::write(
        outer.path().join("outside.ts"),
        "import crypto from 'crypto'\nexport const hash = (s: string) => crypto.createHash('md5').update(s).digest('hex')\n",
    )
    .unwrap();
    fs::write(
        project.join("user.ts"),
        "import { hash } from '../outside'\nexport function f(password: string, user: any) { user.password = hash(password) }\n",
    )
    .unwrap();
    let (code, result) = scan(&project, &["--json"]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_project = outer.path().join("sym_project");
        fs::create_dir_all(sym_project.join("models")).unwrap();
        fs::create_dir_all(sym_project.join("lib")).unwrap();
        symlink(
            outer.path().join("outside.ts"),
            sym_project.join("lib/linked.ts"),
        )
        .unwrap();
        fs::write(
            sym_project.join("models/user.ts"),
            "import { hash } from '../lib/linked'\nexport function f(password: string, user: any) { user.password = hash(password) }\n",
        )
        .unwrap();
        let (code, result) = scan(&sym_project, &["models/user.ts", "--json"]);
        assert_eq!(code, 2, "{result}");
        assert_eq!(result["findings"], json!([]), "{result}");
    }
}

#[test]
fn ts_command_injection_variants() {
    let src = r#"import type { Request, Response } from 'express'
import cp, { exec, execSync, spawn, execFile, execFileSync } from 'node:child_process'

export function routes(req: Request, res: Response) {
  // 1. Direct exec / execSync with tainted template or concat
  exec(`ls -la ${req.query.dir}`) // CWE-78
  cp.execSync('convert ' + req.body.file) // CWE-78
  execSync(`ping -c 1 ${req.params.host}`) // CWE-78

  // 2. Inline CJS require('child_process').exec
  require('child_process').exec(`cat ${req.query.name}`) // CWE-78

  // 3. Tainted binary in spawn / execFile
  spawn(req.body.bin, ['--version']) // CWE-78
  execFile(req.query.tool as string, ['--help']) // CWE-78

  // 4. shell: true or shell: '/bin/sh' with tainted args
  spawn('grep', [req.query.pattern as string], { shell: true }) // CWE-78
  execFile('convert', [req.body.file], { shell: '/bin/sh' }) // CWE-78

  // 5. Explicit shell wrapper with -c / /c
  spawn('sh', ['-c', req.query.cmd as string]) // CWE-78
  cp.execFileSync('cmd.exe', ['/c', req.body.cmd]) // CWE-78

  // 6. Safe: execFile / spawn with fixed binary, separate array args, shell disabled
  execFile('git', ['log', '-n', '1', req.query.branch as string])
  spawn('convert', [req.body.file, 'out.png'], { shell: false })
  spawn('/usr/bin/ls', ['-la', req.query.dir as string])
  spawn('bash', ['./report.sh', req.query.name as string])
  exec('git rev-parse HEAD')
  execSync('uname -a')

  // 7. Full-match safe regex allowlist guards vs unsafe partial/wildcard/multiline regexes
  const host = req.query.host as string
  if (/^[a-zA-Z0-9.-]+$/.test(host)) {
    exec(`ping -c 1 ${host}`)
  }
  const SAFE_TAG = /^[a-zA-Z0-9._-]+$/
  const tag = req.query.tag as string
  if (SAFE_TAG.test(tag)) {
    exec(`git show ${tag}`)
  }
  if ((req.query.user as string).match(/^\w+$/)) {
    exec(`id ${req.query.user}`)
  }
  if (/^[a-z]+/.test(host)) {
    exec(`ping -c 1 ${host}`) // CWE-78
  }
  if (/^.*$/.test(host)) {
    exec(`ping -c 1 ${host}`) // CWE-78
  }
  if (/^[a-z]+$/m.test(host)) {
    exec(`ping -c 1 ${host}`) // CWE-78
  }
  if (/^foo|bar$/.test(host)) {
    exec(`ping -c 1 ${host}`) // CWE-78
  }
  res.end()
}
"#;
    assert_markers("cmd.ts", src);
}

#[test]
fn ts_code_injection_variants() {
    let src = r#"import type { Request, Response } from 'express'
import vm, { runInThisContext } from 'node:vm'

export function routes(req: Request, res: Response) {
  // 1. Direct eval with request input
  eval(req.body.expr) // CWE-94
  eval(`1 + ${req.query.x}`) // CWE-94

  // 2. new Function with request input
  const fn1 = new Function('x', req.body.code) // CWE-94

  // 3. Node vm module execution with request input
  vm.runInNewContext(req.body.script, {}) // CWE-94
  vm.runInContext(req.query.code as string, vm.createContext({})) // CWE-94
  runInThisContext(req.query.expr as string) // CWE-94
  const sc = new vm.Script(req.body.code) // CWE-94
  vm.compileFunction(req.query.fn as string) // CWE-94

  // 4. Safe: static code or numeric-coerced input
  eval('2 + 2')
  const fn2 = new Function('a', 'return a + 1')
  vm.runInNewContext('a + b', { a: 1, b: 2 })
  const safeNum = Number(req.query.n)
  eval(`1 + ${safeNum}`)

  res.json({ fn1, fn2, sc })
}
"#;
    assert_markers("code_eval.ts", src);
}

#[test]
fn ts_webauthn_deep_block_and_large_response_not_silently_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. Nested 10 blocks deep (beyond old silent depth > 8 cap): must still flag unchecked verify.
    let mut deep = String::from(
        "import { verifyAuthenticationResponse } from '@simplewebauthn/server'\n\
         export async function handler(req: any, res: any, flags: boolean[]) {\n",
    );
    for i in 0..10 {
        deep.push_str(&format!("  if (flags[{i}]) {{\n"));
    }
    deep.push_str("    const v = await verifyAuthenticationResponse({ response: req.body })\n");
    deep.push_str("    res.json({ ok: true, id: req.body.id })\n");
    for _ in 0..10 {
        deep.push_str("  }\n");
    }
    deep.push_str("}\n");
    fs::write(root.join("deep_webauthn.ts"), &deep).unwrap();
    let (code, res) = scan(root, &["deep_webauthn.ts", "--json"]);
    assert_eq!(code, 3, "{res}");
    assert_eq!(res["errors"], json!([]), "{res}");
    assert_eq!(res["findings"].as_array().unwrap().len(), 1, "{res}");
    assert_eq!(res["findings"][0]["rule"], "ts-webauthn-unverified");

    // 2. Large payload (>300 AST nodes before `verified` in LIFO walk) must stay clean (not truncated).
    let mut big_safe = String::from(
        "import { verifyAuthenticationResponse } from '@simplewebauthn/server'\n\
         export async function status(req: any, res: any) {\n\
           const { verified } = await verifyAuthenticationResponse({ response: req.body })\n\
           res.json({\n\
             verified,\n",
    );
    for i in 0..150 {
        big_safe.push_str(&format!("     field{i}: {i},\n"));
    }
    big_safe.push_str("  })\n}\n");
    fs::write(root.join("big_safe_webauthn.ts"), &big_safe).unwrap();
    let (code, res) = scan(root, &["big_safe_webauthn.ts", "--json"]);
    assert_eq!(code, 2, "{res}");
    assert_eq!(res["errors"], json!([]), "{res}");
    assert_eq!(res["findings"], json!([]), "{res}");
}
