//! Provider tokens with a prefix of their own: a fixed start (`shpat_`, `dop_v1_`, `hf_`) and then
//! parts of a known alphabet and length, sometimes joined by fixed text (`PMAK-` 24 hex `-` 34
//! hex). One table row per kind of token and one matcher for all of them, so a new provider is a
//! row, not new code. Formats are from each provider's documentation where it gives one and from
//! Gitleaks' rules (MIT) otherwise; a row is stricter than Gitleaks' rule where the provider's
//! format is known (a SendGrid key is 22 and 43 characters joined by `.`).
//!
//! Tokens found only by the name they are given (Telegram bot tokens, Mailchimp keys, Heroku's
//! older UUID keys) are not here: their shape alone is not enough to tell them from other text.

use super::{entropy, fingerprint, glued, mixed, placeholder, Match};

/// The characters a part of a token may hold.
#[derive(Clone, Copy, PartialEq)]
enum Chars {
    /// `0-9 a-f`, either case.
    Hex,
    /// `0-9 a-f`.
    LowerHex,
    /// `0-9 a-f` and `-`, for UUIDs.
    Uuid,
    Digits,
    /// Letters of either case.
    Letters,
    /// Letters and digits.
    Alnum,
    /// Capital letters and digits.
    Upper,
    /// Small letters and digits.
    Lower,
    /// Letters, digits, `_` and `-`.
    Url64,
    /// Letters, digits, `+` and `/`.
    Base64,
    /// Letters, digits, `_`, `-`, `=` and `.` (PlanetScale, Duffel, Frame.io).
    Loose,
    /// Bech32's alphabet in capitals, for `age` keys.
    Bech32,
}

impl Chars {
    const fn has(self, b: u8) -> bool {
        let lower_hex = b.is_ascii_digit() || (b >= b'a' && b <= b'f');
        match self {
            Chars::Hex => b.is_ascii_hexdigit(),
            Chars::LowerHex => lower_hex,
            Chars::Uuid => lower_hex || b == b'-',
            Chars::Digits => b.is_ascii_digit(),
            Chars::Letters => b.is_ascii_alphabetic(),
            Chars::Alnum => b.is_ascii_alphanumeric(),
            Chars::Upper => b.is_ascii_digit() || b.is_ascii_uppercase(),
            Chars::Lower => b.is_ascii_digit() || b.is_ascii_lowercase(),
            Chars::Url64 => b.is_ascii_alphanumeric() || b == b'_' || b == b'-',
            Chars::Base64 => b.is_ascii_alphanumeric() || b == b'+' || b == b'/',
            Chars::Loose => {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'=' || b == b'.'
            }
            // Bech32's 32 characters: every digit and capital but 1, B, I and O.
            Chars::Bech32 => {
                (b.is_ascii_digit() && b != b'1')
                    || (b.is_ascii_uppercase() && b != b'B' && b != b'I' && b != b'O')
            }
        }
    }
}

/// Fixed text (`before`, the token's prefix for the first part) and then `min..=max` characters
/// of `chars`.
struct Part {
    before: &'static [u8],
    chars: Chars,
    min: usize,
    max: usize,
}

const fn part(before: &'static [u8], chars: Chars, min: usize, max: usize) -> Part {
    Part {
        before,
        chars,
        min,
        max,
    }
}

/// One kind of token: its rule id, the kind shown to people, its parts, fixed text after the last
/// part (`-X` for Flutterwave), whether base64 padding (`=`, up to 3) may end it, whether its prefix
/// is a host name (so a subdomain's `.` may come before it), and how random the parts' characters
/// must look together: bits per character and how many of digits, capitals and small letters they
/// hold.
struct Token {
    id: &'static str,
    kind: &'static str,
    parts: &'static [Part],
    after: &'static [u8],
    pad: bool,
    host: bool,
    bits: f64,
    kinds: usize,
}

const fn token(id: &'static str, kind: &'static str, parts: &'static [Part], bits: f64) -> Token {
    Token {
        id,
        kind,
        parts,
        after: b"",
        pad: false,
        host: false,
        bits,
        kinds: 2,
    }
}

const fn padded(id: &'static str, kind: &'static str, parts: &'static [Part], bits: f64) -> Token {
    Token {
        pad: true,
        ..token(id, kind, parts, bits)
    }
}

/// A URL whose prefix starts at its host name: `contoso.webhook.office.com/…` is one too.
const fn url(id: &'static str, kind: &'static str, parts: &'static [Part], bits: f64) -> Token {
    Token {
        host: true,
        ..token(id, kind, parts, bits)
    }
}

use Chars::*;

const LEGACY_VAULT: &[u8] = b"s.";

/// Every provider token, grouped by provider. Rows of one provider may share an id when they are
/// one kind of secret in two forms.
const TOKENS: &[Token] = &[
    token(
        "pattern/1password-service-account-token",
        "1Password service account token",
        &[part(b"ops_eyJ", Base64, 250, 4000)],
        4.0,
    ),
    token(
        "pattern/adobe-client-secret",
        "Adobe client secret",
        &[part(b"p8e-", Alnum, 32, 32)],
        3.0,
    ),
    token(
        "pattern/age-secret-key",
        "age secret key",
        &[part(b"AGE-SECRET-KEY-1", Bech32, 58, 58)],
        3.5,
    ),
    token(
        "pattern/airtable-personal-access-token",
        "Airtable personal access token",
        &[part(b"pat", Alnum, 14, 14), part(b".", LowerHex, 64, 64)],
        3.5,
    ),
    token(
        "pattern/alibaba-access-key-id",
        "Alibaba Cloud AccessKey ID",
        &[part(b"LTAI", Alnum, 12, 20)],
        2.5,
    ),
    token(
        "pattern/artifactory-api-key",
        "JFrog Artifactory API key",
        &[part(b"AKCp", Alnum, 69, 69)],
        4.5,
    ),
    token(
        "pattern/artifactory-reference-token",
        "JFrog Artifactory reference token",
        &[part(b"cmVmd", Alnum, 59, 59)],
        4.5,
    ),
    token(
        "pattern/clojars-api-token",
        "Clojars deploy token",
        &[part(b"CLOJARS_", Lower, 60, 60)],
        3.5,
    ),
    token(
        "pattern/cloudflare-origin-ca-key",
        "Cloudflare Origin CA key",
        &[
            part(b"v1.0-", LowerHex, 24, 24),
            part(b"-", LowerHex, 146, 146),
        ],
        3.5,
    ),
    token(
        "pattern/databricks-token",
        "Databricks access token",
        &[part(b"dapi", LowerHex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/digitalocean-token",
        "DigitalOcean token",
        &[part(b"dop_v1_", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/digitalocean-token",
        "DigitalOcean token",
        &[part(b"doo_v1_", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/digitalocean-token",
        "DigitalOcean token",
        &[part(b"dor_v1_", LowerHex, 64, 64)],
        3.4,
    ),
    url(
        "pattern/discord-webhook-url",
        "Discord webhook URL",
        &[
            part(b"discord.com/api/webhooks/", Digits, 17, 20),
            part(b"/", Url64, 60, 80),
        ],
        3.5,
    ),
    url(
        "pattern/discord-webhook-url",
        "Discord webhook URL",
        &[
            part(b"discordapp.com/api/webhooks/", Digits, 17, 20),
            part(b"/", Url64, 60, 80),
        ],
        3.5,
    ),
    token(
        "pattern/docker-hub-token",
        "Docker Hub access token",
        &[part(b"dckr_pat_", Url64, 27, 27)],
        3.5,
    ),
    token(
        "pattern/docker-hub-token",
        "Docker Hub access token",
        &[part(b"dckr_oat_", Url64, 32, 32)],
        3.5,
    ),
    token(
        "pattern/doppler-token",
        "Doppler token",
        &[part(b"dp.pt.", Alnum, 43, 43)],
        3.5,
    ),
    token(
        "pattern/doppler-token",
        "Doppler token",
        &[part(b"dp.st.", Url64, 40, 60)],
        3.5,
    ),
    token(
        "pattern/doppler-token",
        "Doppler token",
        &[part(b"dp.ct.", Alnum, 43, 43)],
        3.5,
    ),
    token(
        "pattern/doppler-token",
        "Doppler token",
        &[part(b"dp.sa.", Alnum, 43, 43)],
        3.5,
    ),
    token(
        "pattern/duffel-token",
        "Duffel access token",
        &[part(b"duffel_live_", Loose, 43, 43)],
        3.5,
    ),
    token(
        "pattern/duffel-token",
        "Duffel access token",
        &[part(b"duffel_test_", Loose, 43, 43)],
        3.5,
    ),
    token(
        "pattern/dynatrace-token",
        "Dynatrace token",
        &[part(b"dt0c01.", Upper, 24, 24), part(b".", Upper, 64, 64)],
        3.5,
    ),
    token(
        "pattern/easypost-api-key",
        "EasyPost API key",
        &[part(b"EZAK", Alnum, 54, 54)],
        3.5,
    ),
    token(
        "pattern/easypost-api-key",
        "EasyPost API key",
        &[part(b"EZTK", Alnum, 54, 54)],
        3.5,
    ),
    token(
        "pattern/facebook-access-token",
        "Facebook access token",
        &[part(b"EAAC", Alnum, 100, 400)],
        4.0,
    ),
    token(
        "pattern/facebook-access-token",
        "Facebook access token",
        &[part(b"EAAM", Alnum, 100, 400)],
        4.0,
    ),
    Token {
        after: b"-X",
        ..token(
            "pattern/flutterwave-secret-key",
            "Flutterwave secret key",
            &[part(b"FLWSECK_TEST-", Hex, 32, 32)],
            3.0,
        )
    },
    Token {
        after: b"-X",
        ..token(
            "pattern/flutterwave-secret-key",
            "Flutterwave secret key",
            &[part(b"FLWSECK-", Hex, 32, 32)],
            3.0,
        )
    },
    token(
        "pattern/flyio-token",
        "Fly.io access token",
        &[part(b"fo1_", Url64, 43, 43)],
        3.5,
    ),
    padded(
        "pattern/flyio-token",
        "Fly.io access token",
        &[part(b"fm1a_", Base64, 100, 4000)],
        4.0,
    ),
    padded(
        "pattern/flyio-token",
        "Fly.io access token",
        &[part(b"fm1r_", Base64, 100, 4000)],
        4.0,
    ),
    padded(
        "pattern/flyio-token",
        "Fly.io access token",
        &[part(b"fm2_", Base64, 100, 4000)],
        4.0,
    ),
    token(
        "pattern/frameio-token",
        "Frame.io API token",
        &[part(b"fio-u-", Loose, 64, 64)],
        3.5,
    ),
    token(
        "pattern/google-oauth-client-secret",
        "Google OAuth client secret",
        &[part(b"GOCSPX-", Url64, 28, 28)],
        3.5,
    ),
    padded(
        "pattern/grafana-token",
        "Grafana token",
        &[part(b"glc_", Base64, 32, 400)],
        3.5,
    ),
    token(
        "pattern/grafana-token",
        "Grafana token",
        &[part(b"glsa_", Alnum, 32, 32), part(b"_", Hex, 8, 8)],
        3.5,
    ),
    padded(
        "pattern/grafana-token",
        "Grafana token",
        &[part(b"eyJrIjoi", Alnum, 70, 400)],
        3.5,
    ),
    token(
        "pattern/groq-api-key",
        "Groq API key",
        &[part(b"gsk_", Alnum, 52, 52)],
        3.5,
    ),
    token(
        "pattern/harness-token",
        "Harness access token",
        &[
            part(b"pat.", Url64, 22, 22),
            part(b".", Alnum, 24, 24),
            part(b".", Alnum, 20, 20),
        ],
        3.5,
    ),
    token(
        "pattern/harness-token",
        "Harness access token",
        &[
            part(b"sat.", Url64, 22, 22),
            part(b".", Alnum, 24, 24),
            part(b".", Alnum, 20, 20),
        ],
        3.5,
    ),
    token(
        "pattern/heroku-api-key",
        "Heroku API key",
        &[part(b"HRKU-AA", Url64, 58, 58)],
        3.5,
    ),
    token(
        "pattern/huggingface-token",
        "Hugging Face token",
        &[part(b"hf_", Letters, 34, 34)],
        3.5,
    ),
    token(
        "pattern/huggingface-token",
        "Hugging Face token",
        &[part(b"api_org_", Letters, 34, 34)],
        3.5,
    ),
    token(
        "pattern/infracost-api-key",
        "Infracost API key",
        &[part(b"ico-", Alnum, 32, 32)],
        3.5,
    ),
    token(
        "pattern/intra42-client-secret",
        "42 Intra client secret",
        &[part(b"s-s4t2ud-", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/intra42-client-secret",
        "42 Intra client secret",
        &[part(b"s-s4t2af-", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/linear-api-key",
        "Linear API key",
        &[part(b"lin_api_", Alnum, 40, 40)],
        3.5,
    ),
    url(
        "pattern/microsoft-teams-webhook-url",
        "Microsoft Teams webhook URL",
        &[
            part(b"webhook.office.com/webhookb2/", Uuid, 36, 36),
            part(b"@", Uuid, 36, 36),
            part(b"/IncomingWebhook/", Alnum, 32, 32),
            part(b"/", Uuid, 36, 36),
        ],
        3.0,
    ),
    url(
        "pattern/microsoft-teams-webhook-url",
        "Microsoft Teams webhook URL",
        &[
            part(b"outlook.office.com/webhook/", Uuid, 36, 36),
            part(b"@", Uuid, 36, 36),
            part(b"/IncomingWebhook/", Alnum, 32, 32),
            part(b"/", Uuid, 36, 36),
        ],
        3.0,
    ),
    token(
        "pattern/notion-token",
        "Notion integration token",
        &[part(b"ntn_", Alnum, 46, 46)],
        3.5,
    ),
    token(
        "pattern/nuget-api-key",
        "NuGet API key",
        &[part(b"oy2", Lower, 43, 43)],
        3.5,
    ),
    token(
        "pattern/octopus-deploy-api-key",
        "Octopus Deploy API key",
        &[part(b"API-", Upper, 26, 26)],
        3.4,
    ),
    token(
        "pattern/openrouter-api-key",
        "OpenRouter API key",
        &[part(b"sk-or-v1-", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/openshift-token",
        "OpenShift user token",
        &[part(b"sha256~", Url64, 43, 43)],
        3.5,
    ),
    token(
        "pattern/perplexity-api-key",
        "Perplexity API key",
        &[part(b"pplx-", Alnum, 48, 48)],
        3.5,
    ),
    token(
        "pattern/planetscale-token",
        "PlanetScale token or password",
        &[part(b"pscale_tkn_", Loose, 32, 64)],
        3.5,
    ),
    token(
        "pattern/planetscale-token",
        "PlanetScale token or password",
        &[part(b"pscale_oauth_", Loose, 32, 64)],
        3.5,
    ),
    token(
        "pattern/planetscale-token",
        "PlanetScale token or password",
        &[part(b"pscale_pw_", Loose, 32, 64)],
        3.5,
    ),
    token(
        "pattern/postman-api-key",
        "Postman API key",
        &[
            part(b"PMAK-", LowerHex, 24, 24),
            part(b"-", LowerHex, 34, 34),
        ],
        3.4,
    ),
    token(
        "pattern/prefect-api-key",
        "Prefect API key",
        &[part(b"pnu_", Alnum, 36, 36)],
        3.5,
    ),
    token(
        "pattern/pulumi-access-token",
        "Pulumi access token",
        &[part(b"pul-", LowerHex, 40, 40)],
        3.2,
    ),
    token(
        "pattern/pypi-token",
        "PyPI API token",
        &[part(b"pypi-AgEIcHlwaS5vcmc", Url64, 50, 1000)],
        4.0,
    ),
    token(
        "pattern/readme-api-key",
        "ReadMe API key",
        &[part(b"rdme_", Lower, 70, 70)],
        3.5,
    ),
    token(
        "pattern/replicate-api-token",
        "Replicate API token",
        &[part(b"r8_", Alnum, 37, 37)],
        3.5,
    ),
    token(
        "pattern/rubygems-api-key",
        "RubyGems API key",
        &[part(b"rubygems_", LowerHex, 48, 48)],
        3.3,
    ),
    token(
        "pattern/scalingo-api-token",
        "Scalingo API token",
        &[part(b"tk-us-", Url64, 48, 48)],
        3.5,
    ),
    token(
        "pattern/sendgrid-api-key",
        "SendGrid API key",
        &[part(b"SG.", Url64, 22, 22), part(b".", Url64, 43, 43)],
        3.5,
    ),
    token(
        "pattern/sendinblue-api-key",
        "Brevo (Sendinblue) API key",
        &[
            part(b"xkeysib-", LowerHex, 64, 64),
            part(b"-", Alnum, 16, 16),
        ],
        3.5,
    ),
    token(
        "pattern/sentry-token",
        "Sentry token",
        &[
            part(b"sntrys_eyJpYXQiO", Base64, 20, 400),
            part(b"_", Base64, 43, 43),
        ],
        4.0,
    ),
    token(
        "pattern/sentry-token",
        "Sentry token",
        &[
            part(b"sntrys_eyJpYXQiO", Base64, 20, 400),
            part(b"=_", Base64, 43, 43),
        ],
        4.0,
    ),
    token(
        "pattern/sentry-token",
        "Sentry token",
        &[
            part(b"sntrys_eyJpYXQiO", Base64, 20, 400),
            part(b"==_", Base64, 43, 43),
        ],
        4.0,
    ),
    token(
        "pattern/sentry-token",
        "Sentry token",
        &[part(b"sntryu_", LowerHex, 64, 64)],
        3.4,
    ),
    token(
        "pattern/settlemint-token",
        "SettleMint access token",
        &[part(b"sm_aat_", Alnum, 16, 16)],
        2.9,
    ),
    token(
        "pattern/settlemint-token",
        "SettleMint access token",
        &[part(b"sm_pat_", Alnum, 16, 16)],
        2.9,
    ),
    token(
        "pattern/settlemint-token",
        "SettleMint access token",
        &[part(b"sm_sat_", Alnum, 16, 16)],
        2.9,
    ),
    token(
        "pattern/shippo-api-token",
        "Shippo API token",
        &[part(b"shippo_live_", Hex, 40, 40)],
        3.5,
    ),
    token(
        "pattern/shippo-api-token",
        "Shippo API token",
        &[part(b"shippo_test_", Hex, 40, 40)],
        3.5,
    ),
    token(
        "pattern/shopify-token",
        "Shopify access token or shared secret",
        &[part(b"shpat_", Hex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/shopify-token",
        "Shopify access token or shared secret",
        &[part(b"shpca_", Hex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/shopify-token",
        "Shopify access token or shared secret",
        &[part(b"shppa_", Hex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/shopify-token",
        "Shopify access token or shared secret",
        &[part(b"shpss_", Hex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/square-token",
        "Square access token",
        &[part(b"sq0atp-", Url64, 22, 60)],
        3.5,
    ),
    token(
        "pattern/square-token",
        "Square access token",
        &[part(b"EAAA", Url64, 22, 60)],
        3.5,
    ),
    token(
        "pattern/square-token",
        "Square access token",
        &[part(b"sq0csp-", Url64, 43, 43)],
        3.5,
    ),
    token(
        "pattern/supabase-token",
        "Supabase access token or secret key",
        &[part(b"sbp_", LowerHex, 40, 40)],
        3.2,
    ),
    token(
        "pattern/supabase-token",
        "Supabase access token or secret key",
        &[part(b"sb_secret_", Url64, 20, 64)],
        3.3,
    ),
    token(
        "pattern/twilio-api-key",
        "Twilio API key",
        &[part(b"SK", Hex, 32, 32)],
        3.0,
    ),
    token(
        "pattern/vault-token",
        "HashiCorp Vault token",
        &[part(b"hvs.", Url64, 90, 120)],
        4.0,
    ),
    token(
        "pattern/vault-token",
        "HashiCorp Vault token",
        &[part(b"hvs.", Alnum, 24, 24)],
        3.5,
    ),
    token(
        "pattern/vault-token",
        "HashiCorp Vault token",
        &[part(b"hvr.", Alnum, 24, 24)],
        3.5,
    ),
    token(
        "pattern/vault-token",
        "HashiCorp Vault token",
        &[part(LEGACY_VAULT, Alnum, 24, 24)],
        3.5,
    ),
    token(
        "pattern/vault-token",
        "HashiCorp Vault token",
        &[part(b"hvb.", Url64, 138, 300)],
        4.0,
    ),
    token(
        "pattern/xai-api-key",
        "xAI API key",
        &[part(b"xai-", Alnum, 80, 80)],
        3.5,
    ),
];

/// The most bytes any token row looks at from where it starts.
pub(super) const SPAN: usize = {
    let (mut most, mut i) = (0, 0);
    while i < TOKENS.len() {
        let t = &TOKENS[i];
        let mut len = t.after.len() + if t.pad { 3 } else { 0 } + 1;
        let mut j = 0;
        while j < t.parts.len() {
            len += t.parts[j].before.len() + t.parts[j].max + 1;
            j += 1;
        }
        if len > most {
            most = len;
        }
        i += 1;
    }
    most
};

/// The first two bytes of row `i`'s prefix as one number.
const fn pair_of(i: usize) -> u16 {
    let prefix = TOKENS[i].parts[0].before;
    (prefix[0] as u16) << 8 | prefix[1] as u16
}

/// One bit for the first two bytes of each row's prefix.
pub(super) static STARTS: [u64; 1024] = {
    let mut bits = [0u64; 1024];
    let mut i = 0;
    while i < TOKENS.len() {
        let pair = pair_of(i) as usize;
        bits[pair >> 6] |= 1 << (pair & 63);
        i += 1;
    }
    bits
};

/// The bit of `QUADS` for four bytes.
#[inline]
pub(super) const fn quad(a: u8, b: u8, c: u8, d: u8) -> usize {
    (u32::from_le_bytes([a, b, c, d]).wrapping_mul(0x9E37_79B1) >> 16) as usize
}

/// One bit (hashed) for each first four bytes a row's token can have: its prefix, then bytes its
/// first part may hold where the prefix is shorter than four. A place whose bit is clear starts no
/// token; a set bit is checked against the rows.
pub(super) static QUADS: [u64; 1024] = {
    let mut bits = [0u64; 1024];
    let mut i = 0;
    while i < TOKENS.len() {
        let p = &TOKENS[i].parts[0];
        let pre = p.before;
        // Every byte the first part may hold, as candidates for the bytes after the prefix.
        let mut pool = [0u8; 128];
        let mut n = 0;
        let mut b = 0u8;
        while b < 128 {
            if p.chars.has(b) {
                pool[n] = b;
                n += 1;
            }
            b += 1;
        }
        let n2 = if pre.len() > 2 { 1 } else { n };
        let n3 = if pre.len() > 3 { 1 } else { n };
        let mut x = 0;
        while x < n2 {
            let mut y = 0;
            while y < n3 {
                // Bytes after a short prefix come from the pool.
                let c = if pre.len() > 2 { pre[2] } else { pool[x] };
                let d = if pre.len() > 3 { pre[3] } else { pool[y] };
                let q = quad(pre[0], pre[1], c, d);
                bits[q >> 6] |= 1 << (q & 63);
                y += 1;
            }
            x += 1;
        }
        i += 1;
    }
    bits
};

/// Row numbers sorted by the first two bytes of their prefix, so the rows that may start at a
/// place are found by a binary search instead of trying every row.
static ORDER: [u8; TOKENS.len()] = {
    let mut order = [0u8; TOKENS.len()];
    let mut i = 0;
    while i < TOKENS.len() {
        order[i] = i as u8;
        i += 1;
    }
    let mut i = 1;
    while i < TOKENS.len() {
        let mut j = i;
        while j > 0 && pair_of(order[j - 1] as usize) > pair_of(order[j] as usize) {
            let t = order[j - 1];
            order[j - 1] = order[j];
            order[j] = t;
            j -= 1;
        }
        i += 1;
    }
    order
};
const _: () = assert!(TOKENS.len() <= 256);
const _: () = {
    let mut i = 0;
    while i < TOKENS.len() {
        assert!(TOKENS[i].parts.len() <= 4);
        i += 1;
    }
};

/// The first two bytes of `rest` as one number, if some row's prefix starts with them.
#[inline]
fn pair_at(rest: &[u8]) -> Option<u16> {
    match rest {
        [a, b, ..]
            if STARTS[(*a as usize) << 2 | (*b as usize) >> 6] >> (*b as usize & 63) & 1 == 1 =>
        {
            Some((*a as u16) << 8 | *b as u16)
        }
        _ => None,
    }
}

/// The rows whose whole prefix starts `rest`.
fn rows_at(rest: &[u8]) -> impl Iterator<Item = &'static Token> + '_ {
    let pair = pair_at(rest);
    let from = pair.map_or(ORDER.len(), |pair| {
        ORDER.partition_point(|&i| pair_of(i as usize) < pair)
    });
    ORDER[from..]
        .iter()
        .map(|&i| &TOKENS[i as usize])
        .take_while(move |t| pair.is_some_and(|pair| t.parts[0].before[..2] == pair.to_be_bytes()))
        .filter(move |t| rest.starts_with(t.parts[0].before))
}

/// Whether a whole token of some row starts at `rest`, once its first two bytes are a row's, so
/// the slower scan of every rule runs only where one does: prefixes as short as `pat` or `SK`
/// start many words in source code.
#[inline(never)]
pub(super) fn starts(rest: &[u8]) -> bool {
    rows_at(rest).any(|t| matches(t, rest).is_some())
}

/// Each token rule's id and kind, once per id, in table order.
pub(super) fn rules() -> Vec<(&'static str, &'static str)> {
    let mut rules: Vec<(&str, &str)> = Vec::new();
    for t in TOKENS {
        if !rules.iter().any(|r| r.0 == t.id) {
            rules.push((t.id, t.kind));
        }
    }
    rules
}

/// Adds the token that starts at `at` (`rest` is the text from there), if any row matches it
/// whole: not glued to a letter, digit, `_`, `-` or `.` before it, every part's length in range, and
/// not followed by another character the last part could hold (or a letter or digit). Nor is a
/// row whose characters are not base64's found inside base64 text, between its `+` and `/`.
pub(super) fn at(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if pair_at(rest).is_none() {
        return;
    }
    // A `.` before is glued too (`video.ico-…` is a file name, not an Infracost key), but for a
    // host name, where it ends a subdomain.
    let glued = [glued(behind, b"_-."), glued(behind, b"_-")];
    let base64 = base64_behind(behind);
    for t in rows_at(rest) {
        if glued[t.host as usize] || (base64 && in_base64(t, t.parts[0].chars, b'+')) {
            continue;
        }
        if let Some(len) = matches(t, rest) {
            let prefix = t.parts[0].before;
            if prefix == LEGACY_VAULT && !legacy_vault_context(behind, &rest[len..]) {
                continue;
            }
            let prefix = String::from_utf8_lossy(prefix);
            found.push(Match {
                id: t.id,
                kind: t.kind,
                pattern: true,
                start: at,
                len,
                redacted: format!("{prefix}…"),
                fingerprint: fingerprint(&rest[..len]),
                key: fingerprint(&rest[..len]),
                suppressed: false,
            });
            return;
        }
    }
}

/// Unlike the modern prefixes, `s.` also looks like a source-code selector. Require
/// a literal boundary or a Vault-specific setting before treating it as a token.
fn legacy_vault_context(behind: &[u8], after: &[u8]) -> bool {
    behind
        .last()
        .is_some_and(|quote| matches!(quote, b'"' | b'\'' | b'`') && after.first() == Some(quote))
        || ((behind.is_empty() || behind.ends_with(b"\n"))
            && (after.is_empty() || after.starts_with(b"\n") || after.starts_with(b"\r\n")))
        || behind.ends_with(b"VAULT_TOKEN=")
        || behind
            .get(behind.len().saturating_sub(b"x-vault-token: ".len())..)
            .is_some_and(|name| name.eq_ignore_ascii_case(b"x-vault-token: "))
}

/// Whether `b`, next to a token of row `t` whose part next to it holds `chars`, makes the token a
/// stretch of base64 text (a font, image or binary encoded in base64): `+` and `/` are base64
/// characters but not the part's. A host name is left alone: a URL may end in `/`.
fn in_base64(t: &Token, chars: Chars, b: u8) -> bool {
    !t.host && !chars.has(b'+') && (b == b'+' || b == b'/')
}

/// How many base64 characters before a `/` make it part of base64 text rather than a path or URL.
pub(super) const BASE64_RUN: usize = 16;

/// Whether `behind` ends in base64 text: a `+`, or a `/` after `BASE64_RUN` base64 characters.
/// A URL or a short path before a `/` breaks the run with a `.`, `:` or other byte; a dotless path
/// of 16 or more characters (`/` counts as base64) does not, so a token after it is skipped.
fn base64_behind(behind: &[u8]) -> bool {
    match behind.split_last() {
        Some((b'+', _)) => true,
        Some((b'/', run)) => {
            run.len() >= BASE64_RUN && run[run.len() - BASE64_RUN..].iter().all(|b| Base64.has(*b))
        }
        _ => false,
    }
}

/// The first part after a prefix is an MD5, SHA-1 or SHA-256 digest in small hex, although its
/// alphabet has more, and a file extension follows: a hashed asset file name (`ico-<md5>.png`), not
/// a token. A hex token on its own is still found (Adobe client secrets are hex). Later parts are
/// left alone: a Teams webhook URL's key part is hex.
fn hash_name(chars: Chars, part: &[u8], next: Option<&u8>) -> bool {
    !matches!(chars, Hex | LowerHex | Uuid | Digits)
        && matches!(part.len(), 32 | 40 | 64)
        && part.iter().all(|b| LowerHex.has(*b))
        && next == Some(&b'.')
}

/// The length of the token `t` at the start of `rest`, if it is one. The parts' places are found
/// first and their characters copied only once the shape fits.
fn matches(t: &Token, rest: &[u8]) -> Option<usize> {
    let mut i = 0;
    let mut spans = [(0, 0); 4];
    let mut last = Alnum;
    for (k, p) in t.parts.iter().enumerate() {
        if !rest[i..].starts_with(p.before) {
            return None;
        }
        i += p.before.len();
        let n = rest[i..]
            .iter()
            .take(p.max + 1)
            .take_while(|b| p.chars.has(**b))
            .count();
        if n < p.min
            || n > p.max
            || (k == 0 && hash_name(p.chars, &rest[i..i + n], rest.get(i + n)))
        {
            return None;
        }
        spans[k] = (i, i + n);
        i += n;
        last = p.chars;
    }
    if t.pad {
        i += rest[i..].iter().take(3).take_while(|b| **b == b'=').count();
    }
    if !rest[i..].starts_with(t.after) {
        return None;
    }
    i += t.after.len();
    let next = rest.get(i).copied();
    if next.is_some_and(|b| {
        b.is_ascii_alphanumeric() || (t.after.is_empty() && last.has(b)) || in_base64(t, last, b)
    }) {
        return None;
    }
    let body: Vec<u8> = spans[..t.parts.len()]
        .iter()
        .flat_map(|&(from, to)| rest[from..to].iter().copied())
        .collect();
    (entropy(&body) >= t.bits && mixed(&body, t.kinds) && !placeholder(&body, 0.0)).then_some(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text of `len` characters from `chars`, from a fixed seed, made at run time so no
    /// token-shaped text is in the source.
    fn fill(chars: Chars, len: usize, mut n: u64) -> String {
        let pool: Vec<u8> = (0u8..128).filter(|b| chars.has(*b) && *b != b'-').collect();
        let mut out = String::new();
        while out.len() < len {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            out.push(pool[(n % pool.len() as u64) as usize] as char);
        }
        out
    }

    /// A random lower-case UUID.
    fn uuid(seed: u64) -> String {
        let mut value = fill(LowerHex, 36, seed);
        for at in [8, 13, 18, 23] {
            value.replace_range(at..at + 1, "-");
        }
        value
    }

    /// A token that fits row `t`, each part `extra` characters longer than its minimum (UUIDs
    /// keep their dashes).
    fn make(t: &Token, extra: usize, seed: u64) -> String {
        let mut out = String::new();
        for (k, p) in t.parts.iter().enumerate() {
            out.push_str(std::str::from_utf8(p.before).unwrap());
            let len = p.min.saturating_add(extra).min(p.max);
            let seed = seed + k as u64 * 7919;
            let value = if p.chars == Uuid {
                uuid(seed)
            } else {
                fill(p.chars, len, seed)
            };
            out.push_str(&value);
        }
        out.push_str(std::str::from_utf8(t.after).unwrap());
        out
    }

    fn found(text: &str) -> Vec<(&'static str, usize, usize)> {
        let bytes = text.as_bytes();
        let mut all = Vec::new();
        for i in 0..bytes.len() {
            super::super::at(
                bytes,
                i,
                &bytes[i.saturating_sub(super::super::BEHIND)..i],
                &mut all,
            );
        }
        all.iter().map(|m| (m.id, m.start, m.len)).collect()
    }

    #[test]
    fn every_row_finds_its_own_shape_whole_in_common_contexts() {
        for (r, t) in TOKENS.iter().enumerate() {
            for extra in [0, 1] {
                let value = make(t, extra, 0x9E37_79B9 + r as u64);
                let contexts: &[(&str, &str)] = if t.parts[0].before == LEGACY_VAULT {
                    &[("X-Vault-Token: ", "\n"), ("`", "`"), ("", "")]
                } else {
                    &[
                        ("KEY=", "\n"),
                        ("key: \"", "\""),
                        ("{\"token\":\"", "\"}"),
                        ("https://x.example.com/", "?a=1"),
                        ("ENV\\n", "\\n"),
                        ("", ""),
                    ]
                };
                for &(before, after) in contexts {
                    let text = format!("{before}{value}{after}");
                    assert_eq!(
                        found(&text),
                        vec![(t.id, before.len(), value.len())],
                        "row {r} ({}) in {text:?}",
                        t.id
                    );
                }
            }
        }
    }

    #[test]
    fn each_alphabet_holds_exactly_its_characters() {
        let digits = "0123456789";
        let small = "abcdefghijklmnopqrstuvwxyz";
        let capitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let letters = format!("{capitals}{small}");
        let alnum = format!("{digits}{capitals}{small}");
        for (chars, want) in [
            (Hex, format!("{digits}ABCDEFabcdef")),
            (LowerHex, format!("{digits}abcdef")),
            (Uuid, format!("-{digits}abcdef")),
            (Digits, digits.to_string()),
            (Letters, letters),
            (Alnum, alnum.clone()),
            (Upper, format!("{digits}{capitals}")),
            (Lower, format!("{digits}{small}")),
            (Url64, format!("-{digits}{capitals}_{small}")),
            (Base64, format!("+/{digits}{capitals}{small}")),
            (Loose, format!("-.{digits}={capitals}_{small}")),
            (Bech32, "023456789ACDEFGHJKLMNPQRSTUVWXYZ".to_string()),
        ] {
            let got: String = (0u8..=255)
                .filter(|b| chars.has(*b))
                .map(char::from)
                .collect();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn a_fixed_tail_and_base64_padding_end_the_token() {
        let hex = fill(Hex, 32, 0x1234_5678);
        for prefix in ["FLWSECK-", "FLWSECK_TEST-"] {
            let tailed = format!("{prefix}{hex}-X");
            assert_eq!(
                found(&tailed),
                vec![("pattern/flutterwave-secret-key", 0, tailed.len())]
            );
            assert!(found(&format!("{prefix}{hex}")).is_empty());
        }
        let body = fill(Base64, 40, 0x8765_4321);
        for pad in ["=", "=="] {
            let padded = format!("glc_{body}{pad}");
            assert_eq!(
                found(&padded),
                vec![("pattern/grafana-token", 0, padded.len())]
            );
        }
        // A row without padding stops before `=`.
        let lower = fill(LowerHex, 64, 0x0BAD_CAFE);
        let unpadded = format!("dop_v1_{lower}");
        assert_eq!(
            found(&format!("{unpadded}=")),
            vec![("pattern/digitalocean-token", 0, unpadded.len())]
        );
    }

    #[test]
    fn a_url_token_may_follow_a_subdomain_but_not_a_letter() {
        let (a, b, c, d) = (
            uuid(0x0A11),
            uuid(0x0B22),
            // Real Teams keys are small hex: a hash-like later part is still found.
            fill(LowerHex, 32, 0x0C33),
            uuid(0x0D44),
        );
        let hook = format!("webhook.office.com/webhookb2/{a}@{b}/IncomingWebhook/{c}/{d}");
        let text = format!("url = \"https://contoso.{hook}\"");
        let at = text.find("webhook.").unwrap();
        assert_eq!(
            found(&text),
            vec![("pattern/microsoft-teams-webhook-url", at, hook.len())]
        );
        assert!(found(&format!("https://contosowebhook{}", &hook[7..])).is_empty());
    }

    #[test]
    fn a_prefilter_lets_every_rows_token_through() {
        for (r, t) in TOKENS.iter().enumerate() {
            let value = make(t, 0, 0x7E57 + r as u64);
            assert!(
                super::super::may_start(value.as_bytes()),
                "row {r} ({})",
                t.id
            );
        }
    }

    #[test]
    fn the_longest_token_of_every_row_fits_in_span() {
        for (r, t) in TOKENS.iter().enumerate() {
            let longest = make(t, usize::MAX / 2, 1).len() + if t.pad { 3 } else { 0 };
            // One more byte is read to see that the token ends.
            assert!(longest < SPAN, "row {r} ({}) is {longest} bytes", t.id);
        }
    }

    #[test]
    fn nearly_every_random_token_of_a_rows_shape_is_found() {
        // Real tokens are random, so a row's gates (entropy floor, mixed characters, no ascending
        // run) must let almost all random values of its shape through, not only most of them.
        for (r, t) in TOKENS.iter().enumerate() {
            let missed = (1..=1000u64)
                .filter(|n| {
                    let seed = (n * 1000 + r as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                    matches(t, make(t, 0, seed).as_bytes()).is_none()
                })
                .count();
            assert!(missed <= 1, "row {r} ({}) missed {missed} of 1000", t.id);
        }
    }

    #[test]
    fn a_token_glued_to_more_text_or_cut_short_or_too_long_is_not_found() {
        for (r, t) in TOKENS.iter().enumerate() {
            let value = make(t, usize::MAX / 2, 0x51ED + r as u64);
            for text in [
                format!("x{value}"),
                format!("_{value}"),
                format!("file.{value}"),
                format!("{value}7"),
                format!("{value}Q"),
                value[..value.len() - 1].to_string(),
            ] {
                // A shorter cut can still fit a row whose part has a range.
                let short = text.len() < value.len()
                    && t.parts.last().is_some_and(|p| p.min < p.max)
                    && t.after.is_empty();
                // A host name may follow a subdomain's `.`.
                let subdomain = t.host && text.starts_with("file.");
                if !short && !subdomain {
                    assert!(found(&text).is_empty(), "row {r} ({}) in {text:?}", t.id);
                }
            }
        }
    }

    #[test]
    fn placeholders_and_words_in_a_tokens_shape_are_not_found() {
        for (r, t) in TOKENS.iter().enumerate() {
            let mut same = String::new();
            let mut steps = String::new();
            for p in t.parts {
                same.push_str(std::str::from_utf8(p.before).unwrap());
                steps.push_str(std::str::from_utf8(p.before).unwrap());
                let c = if p.chars.has(b'x') {
                    'x'
                } else if p.chars.has(b'X') {
                    'X'
                } else {
                    '0'
                };
                same.extend(std::iter::repeat_n(c, p.min));
                let pool: Vec<char> = (0u8..128)
                    .filter(|b| p.chars.has(*b) && *b != b'-')
                    .map(char::from)
                    .collect();
                steps.extend((0..p.min).map(|k| pool[k % pool.len()]));
            }
            same.push_str(std::str::from_utf8(t.after).unwrap());
            steps.push_str(std::str::from_utf8(t.after).unwrap());
            assert!(found(&same).is_empty(), "row {r} ({}) {same:?}", t.id);
            assert!(found(&steps).is_empty(), "row {r} ({}) {steps:?}", t.id);
        }
    }

    #[test]
    fn a_hashed_file_name_after_a_prefix_is_not_a_token() {
        for (prefix, len) in [
            ("ico-", 32),
            ("lin_api_", 40),
            ("glc_", 64),
            ("dckr_oat_", 32),
        ] {
            let digest = fill(LowerHex, len, len as u64);
            let name = format!("public/assets/{prefix}{digest}.png");
            assert!(found(&name).is_empty(), "{name}");
            for value in [digest, fill(Alnum, len, len as u64)] {
                let token = format!("KEY={prefix}{value}\n");
                assert_eq!(found(&token).len(), 1, "{token}");
            }
        }
    }

    #[test]
    fn a_token_inside_base64_text_is_not_found() {
        // Base64 of a font or binary is full of prefixes like Square's `EAAA`, between `+` and `/`.
        let blob = fill(Base64, 40, 0xB64);
        for (r, t) in TOKENS.iter().enumerate() {
            let value = make(t, usize::MAX / 2, 0xB64 + r as u64);
            let (first, last) = (t.parts[0].chars, t.parts[t.parts.len() - 1].chars);
            let mut quiet = Vec::new();
            if !t.host && !first.has(b'+') {
                quiet.extend([format!("{blob}/{value}\n"), format!("+{value}\n")]);
            }
            if !t.host && !last.has(b'+') {
                quiet.extend([format!("\n{value}+{blob}"), format!("\n{value}/{blob}")]);
            }
            for text in quiet {
                assert!(found(&text).is_empty(), "row {r} ({}) in {text:?}", t.id);
            }
            // Between other text, or after a short path segment, it is a token: 15 base64
            // characters after a `.` are not a run of 16.
            let visible = if t.parts[0].before == LEGACY_VAULT {
                [
                    format!("{blob} '{value}' {blob}"),
                    format!("X-Vault-Token: {value}\n"),
                    format!("x-vault-token: {value}"),
                ]
            } else {
                [
                    format!("{blob} {value} {blob}"),
                    format!("/run/x/{value}\n"),
                    format!("x.abcdefghijklmno/{value}\n"),
                ]
            };
            for text in visible {
                assert_eq!(found(&text).len(), 1, "row {r} ({}) in {text:?}", t.id);
            }
        }
    }

    #[test]
    fn the_table_has_95_rows_and_57_rule_ids() {
        assert_eq!(TOKENS.len(), 95);
        assert_eq!(rules().len(), 57);
    }

    #[test]
    fn rows_have_an_ascii_prefix_and_a_pattern_id() {
        for t in TOKENS {
            assert!(t.parts[0].before.len() >= 2 && t.parts[0].before.is_ascii());
            assert!(t.id.starts_with("pattern/"));
        }
    }
}
