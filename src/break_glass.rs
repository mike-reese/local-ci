use crate::config::{now, slug, trusted_owned, MAIN};
use crate::receipt::{lower_hex, BreakGlassPayload, BreakGlassReceipt, BREAK_GLASS_KIND};
use crate::store::{
    make_id, BreakGlassChallengeRow, BreakGlassExceptionRow, EventBus, Store, StoreReadOnly,
};
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const POLKIT_ACTION_ID: &str = "org.local-ci.break-glass";
pub const SYSTEM_BUS_SOCKET: &str = "/run/dbus/system_bus_socket";
pub const PASSKEYS_FILE: &str = "operator-passkeys.json";
pub const DEFAULT_TTL_SECS: u64 = 3600;
pub const MAX_TTL_SECS: u64 = 86_400;
pub const CHALLENGE_TTL_SECS: u64 = 300;

#[derive(Args)]
pub struct BreakGlass {
    #[command(subcommand)]
    pub action: BreakGlassAction,
}

#[derive(Subcommand)]
pub enum BreakGlassAction {
    /// Authorize an exact-SHA V-04-BREAK-GLASS exception via desktop polkitd (auth_admin only)
    Desktop(BreakGlassDesktopArgs),
    /// Issue a single-use WebAuthn/FIDO2 challenge for mobile passkey authorization
    Challenge(BreakGlassChallengeArgs),
    /// Verify a raw WebAuthn/FIDO2 assertion against operator-passkeys.json and mint exception
    Verify(BreakGlassVerifyArgs),
    /// List recorded V-04-BREAK-GLASS exceptions (read-only)
    List(BreakGlassListArgs),
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakGlassDesktopArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub sha: String,
    #[arg(long)]
    pub reason: String,
    #[arg(long, default_value_t = DEFAULT_TTL_SECS)]
    pub ttl_secs: u64,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakGlassChallengeArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub sha: String,
    #[arg(long)]
    pub reason: String,
    #[arg(long, default_value_t = DEFAULT_TTL_SECS)]
    pub ttl_secs: u64,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakGlassVerifyArgs {
    #[arg(long)]
    pub challenge_id: String,
    /// Raw WebAuthnAssertion JSON or @/path/to/assertion.json
    #[arg(long)]
    pub assertion: String,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakGlassListArgs {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub sha: Option<String>,
    #[arg(long)]
    pub active_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    PolkitDesktop,
    WebAuthnMobile,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolkitDesktop => "polkit_desktop",
            Self::WebAuthnMobile => "web_authn_mobile",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub repo: String,
    pub sha: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub caller_pid: u32,
    pub caller_uid: u32,
}

impl AuthorizationRequest {
    pub fn validate(&self) -> Result<()> {
        slug(&self.repo)?;
        ensure!(
            lower_hex(&self.sha, 40),
            "break-glass requires a lowercase 40-char commit SHA"
        );
        ensure!(
            !self.reason.trim().is_empty() && self.reason.len() <= 1024,
            "break-glass requires a non-empty reason (<= 1024 bytes)"
        );
        ensure!(
            (1..=MAX_TTL_SECS).contains(&self.ttl_secs),
            "break-glass ttl_secs must be between 1 and {MAX_TTL_SECS}"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationProof {
    pub method: AuthMethod,
    pub subject: String,
    pub challenge_id: Option<String>,
    pub verified_at: u64,
}

/// Cryptographic desktop operator authorization boundary (polkitd D-Bus `CheckAuthorization`).
/// Never checks TTY interactivity, never trusts `cg-serve`, and never loops waiting for agents.
pub trait DesktopAuthorizer: Send + Sync {
    fn authorize_desktop(&self, req: &AuthorizationRequest) -> Result<AuthorizationProof>;
}

/// Cryptographic mobile FIDO2/WebAuthn operator authorization boundary.
pub trait WebAuthnVerifier: Send + Sync {
    fn verify_assertion(
        &self,
        passkeys: &PasskeysConfig,
        challenge: &BreakGlassChallengeRow,
        assertion: &WebAuthnAssertion,
        prev_sign_count: u32,
        now_secs: u64,
    ) -> Result<(AuthorizationProof, u32)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    /// COSE -7: ECDSA P-256 w/ SHA-256 (65-byte uncompressed SEC1 public key `0x04 || X || Y`)
    Es256,
    /// COSE -8: Ed25519 (32-byte raw public key)
    Ed25519,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPasskey {
    pub credential_id: String,
    pub label: String,
    pub algorithm: PasskeyAlgorithm,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeysConfig {
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
    pub credentials: Vec<OperatorPasskey>,
}

impl PasskeysConfig {
    pub fn read_trusted(etc_dir: &Path, expected_uid: u32) -> Result<Self> {
        let path = etc_dir.join(PASSKEYS_FILE);
        trusted_owned(&path, false, expected_uid).with_context(|| {
            format!(
                "verifying operator passkeys {} (expected uid {expected_uid}, non-group/world-writable regular file)",
                path.display()
            )
        })?;
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("reading operator passkeys {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parsing operator passkeys {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.rp_id.trim().is_empty(), "passkeys rp_id is empty");
        ensure!(
            !self.allowed_origins.is_empty()
                && self
                    .allowed_origins
                    .iter()
                    .all(|o| o.starts_with("https://")),
            "passkeys allowed_origins must contain non-empty https:// origins"
        );
        ensure!(
            !self.credentials.is_empty(),
            "operator-passkeys.json must configure at least one credential"
        );
        for cred in &self.credentials {
            ensure!(
                !cred.credential_id.trim().is_empty() && !cred.label.trim().is_empty(),
                "passkey credential_id and label must be non-empty"
            );
            match cred.algorithm {
                PasskeyAlgorithm::Es256 => {
                    ensure!(
                        lower_hex(&cred.public_key_hex, 130)
                            && cred.public_key_hex.starts_with("04"),
                        "ES256 public key must be 65-byte uncompressed SEC1 lowercase hex (130 chars starting with 04)"
                    );
                }
                PasskeyAlgorithm::Ed25519 => {
                    ensure!(
                        lower_hex(&cred.public_key_hex, 64),
                        "Ed25519 public key must be 32-byte lowercase hex (64 chars)"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn find_credential(&self, credential_id: &str) -> Option<&OperatorPasskey> {
        self.credentials
            .iter()
            .find(|c| c.credential_id == credential_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAssertion {
    pub credential_id: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

/// Pure-Rust RFC 4648 §5 base64url encoder (no padding).
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

/// Pure-Rust RFC 4648 §5 base64url decoder (strict, unpadded).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    ensure!(
        !input.is_empty() && !input.contains('='),
        "expected non-empty unpadded base64url"
    );
    let bytes = input.as_bytes();
    ensure!(bytes.len() % 4 != 1, "invalid base64url length");
    let decode_val = |b: u8| -> Result<u8> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => bail!("invalid base64url byte 0x{b:02x}"),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let v0 = decode_val(bytes[i])? as u32;
        let v1 = decode_val(bytes[i + 1])? as u32;
        let v2 = decode_val(bytes[i + 2])? as u32;
        let v3 = decode_val(bytes[i + 3])? as u32;
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let v0 = decode_val(bytes[i])? as u32;
        let v1 = decode_val(bytes[i + 1])? as u32;
        ensure!(v1 & 0x0f == 0, "non-canonical trailing base64url bits");
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
    } else if rem == 3 {
        let v0 = decode_val(bytes[i])? as u32;
        let v1 = decode_val(bytes[i + 1])? as u32;
        let v2 = decode_val(bytes[i + 2])? as u32;
        ensure!(v2 & 0x03 == 0, "non-canonical trailing base64url bits");
        let n = (v0 << 10) | (v1 << 4) | (v2 >> 2);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    Ok(out)
}

#[derive(Default)]
pub struct Fido2WebAuthnVerifier;

impl WebAuthnVerifier for Fido2WebAuthnVerifier {
    fn verify_assertion(
        &self,
        passkeys: &PasskeysConfig,
        challenge: &BreakGlassChallengeRow,
        assertion: &WebAuthnAssertion,
        prev_sign_count: u32,
        now_secs: u64,
    ) -> Result<(AuthorizationProof, u32)> {
        ensure!(
            challenge.consumed_at.is_none(),
            "break-glass challenge has already been consumed"
        );
        ensure!(
            now_secs < challenge.expires_at,
            "break-glass challenge has expired"
        );
        ensure!(
            challenge.rp_id == passkeys.rp_id,
            "challenge rp_id disagrees with operator-passkeys.json"
        );
        let cred = passkeys
            .find_credential(&assertion.credential_id)
            .with_context(|| {
                format!(
                    "unregistered passkey credential {}",
                    assertion.credential_id
                )
            })?;

        let client_data_bytes = base64url_decode(&assertion.client_data_json_b64url)
            .context("decoding clientDataJSON")?;
        let client_data: ClientData =
            serde_json::from_slice(&client_data_bytes).context("parsing clientDataJSON")?;
        ensure!(
            client_data.kind == "webauthn.get",
            "expected clientData.type == webauthn.get"
        );
        ensure!(
            client_data.challenge == challenge.challenge_b64url,
            "WebAuthn challenge mismatch"
        );
        ensure!(
            passkeys
                .allowed_origins
                .iter()
                .any(|o| o == &client_data.origin),
            "WebAuthn origin {:?} is not in allowed_origins",
            client_data.origin
        );

        let auth_data = base64url_decode(&assertion.authenticator_data_b64url)
            .context("decoding authenticatorData")?;
        ensure!(auth_data.len() >= 37, "truncated authenticatorData");
        let expected_rp_hash = Sha256::digest(passkeys.rp_id.as_bytes());
        ensure!(
            auth_data[..32] == expected_rp_hash[..],
            "WebAuthn rpIdHash mismatch"
        );
        let flags = auth_data[32];
        const FLAG_UP: u8 = 0x01;
        const FLAG_UV: u8 = 0x04;
        ensure!(
            flags & FLAG_UP != 0 && flags & FLAG_UV != 0,
            "WebAuthn assertion requires both User Present (UP) and User Verified (UV) flags"
        );
        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        if prev_sign_count > 0 || sign_count > 0 {
            ensure!(
                sign_count > prev_sign_count,
                "WebAuthn sign counter did not advance ({sign_count} <= {prev_sign_count})"
            );
        }

        let signature =
            base64url_decode(&assertion.signature_b64url).context("decoding WebAuthn signature")?;
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
        signed_data.extend_from_slice(&auth_data);
        signed_data.extend_from_slice(&client_data_hash);

        let pubkey_bytes = hex::decode(&cred.public_key_hex)?;
        match cred.algorithm {
            PasskeyAlgorithm::Es256 => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey_bytes)
                    .verify(&signed_data, &signature)
                    .map_err(|_| anyhow::anyhow!("invalid WebAuthn ES256 signature"))?;
            }
            PasskeyAlgorithm::Ed25519 => {
                UnparsedPublicKey::new(&ED25519, &pubkey_bytes)
                    .verify(&signed_data, &signature)
                    .map_err(|_| anyhow::anyhow!("invalid WebAuthn Ed25519 signature"))?;
            }
        }

        Ok((
            AuthorizationProof {
                method: AuthMethod::WebAuthnMobile,
                subject: format!("passkey:{}:{}", cred.label, cred.credential_id),
                challenge_id: Some(challenge.challenge_id.clone()),
                verified_at: now_secs,
            },
            sign_count,
        ))
    }
}

/// Desktop polkit D-Bus `CheckAuthorization` authorizer over `AF_UNIX` system bus.
/// Targets `org.local-ci.break-glass` with strict `auth_admin`-only enforcement.
pub struct PolkitDbusAuthorizer {
    socket_path: PathBuf,
    timeout: Duration,
}

impl Default for PolkitDbusAuthorizer {
    fn default() -> Self {
        Self::system()
    }
}

impl PolkitDbusAuthorizer {
    pub fn system() -> Self {
        Self {
            socket_path: PathBuf::from(SYSTEM_BUS_SOCKET),
            timeout: Duration::from_secs(60),
        }
    }

    pub fn with_socket(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path,
            timeout,
        }
    }
}

fn read_proc_start_time(pid: u32) -> u64 {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    let Some((_, tail)) = stat.rsplit_once(") ") else {
        return 0;
    };
    // Field 22 in /proc/<pid>/stat is index 19 after ") " (since field 2 ends at ')').
    tail.split_whitespace()
        .nth(19)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

impl DesktopAuthorizer for PolkitDbusAuthorizer {
    fn authorize_desktop(&self, req: &AuthorizationRequest) -> Result<AuthorizationProof> {
        req.validate()?;
        let start_time = read_proc_start_time(req.caller_pid);
        let details = BTreeMap::from([
            ("repo".to_owned(), req.repo.clone()),
            ("head_sha".to_owned(), req.sha.clone()),
            ("reason".to_owned(), req.reason.clone()),
        ]);
        let reply = match dbus::check_authorization(
            &self.socket_path,
            self.timeout,
            req.caller_pid,
            start_time,
            req.caller_uid,
            POLKIT_ACTION_ID,
            &details,
        ) {
            Ok(reply) => reply,
            Err(err)
                if !rustix::process::geteuid().is_root()
                    && err
                        .to_string()
                        .contains("org.freedesktop.PolicyKit1.Error.NotAuthorized")
                    && err.to_string().contains("pass details") =>
            {
                // Rootless TrustMode::User callers are rejected by polkitd when passing non-empty
                // `details` unless the action XML declares `org.freedesktop.policykit.owner`.
                // Retry the same CheckAuthorization with empty details; polkitd still enforces
                // auth_admin and (repo, sha, reason) remain signed into the BreakGlassReceipt.
                dbus::check_authorization(
                    &self.socket_path,
                    self.timeout,
                    req.caller_pid,
                    start_time,
                    req.caller_uid,
                    POLKIT_ACTION_ID,
                    &BTreeMap::new(),
                )?
            }
            Err(err) => return Err(err),
        };
        ensure!(
            reply.is_authorized && !reply.is_challenge,
            "polkit denied authorization for {POLKIT_ACTION_ID} (authorized={}, challenge={})",
            reply.is_authorized,
            reply.is_challenge
        );
        ensure!(
            reply
                .details
                .get("polkit.retains_authorization_after_challenge")
                .map(String::as_str)
                != Some("true"),
            "polkit policy must enforce auth_admin (auth_admin_keep/retained auth is forbidden)"
        );
        Ok(AuthorizationProof {
            method: AuthMethod::PolkitDesktop,
            subject: format!(
                "polkit:action={POLKIT_ACTION_ID}:pid={}:uid={}",
                req.caller_pid, req.caller_uid
            ),
            challenge_id: None,
            verified_at: now(),
        })
    }
}

/// Issue a single-use WebAuthn challenge bound to `(repo, sha, reason, ttl_secs)` and persist it.
pub fn issue_webauthn_challenge(
    store: &Store,
    passkeys: &PasskeysConfig,
    repo: &str,
    sha: &str,
    reason: &str,
    ttl_secs: u64,
    now_secs: u64,
) -> Result<Value> {
    let req = AuthorizationRequest {
        repo: repo.to_owned(),
        sha: sha.to_owned(),
        reason: reason.to_owned(),
        ttl_secs,
        caller_pid: 0,
        caller_uid: 0,
    };
    req.validate()?;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("failed to generate WebAuthn challenge nonce"))?;
    let challenge_b64url = base64url_encode(&nonce);
    let challenge_id = make_id("bgc", &nonce);
    let row = BreakGlassChallengeRow {
        challenge_id: challenge_id.clone(),
        challenge_b64url: challenge_b64url.clone(),
        repo: repo.to_owned(),
        sha: sha.to_owned(),
        reason: reason.to_owned(),
        ttl_secs,
        rp_id: passkeys.rp_id.clone(),
        issued_at: now_secs,
        expires_at: now_secs.saturating_add(CHALLENGE_TTL_SECS),
        consumed_at: None,
    };
    store.insert_break_glass_challenge(&row)?;
    Ok(json!({
        "ok": true,
        "challenge_id": row.challenge_id,
        "challenge": row.challenge_b64url,
        "rp_id": row.rp_id,
        "allowed_origins": passkeys.allowed_origins,
        "allow_credentials": passkeys.credentials.iter().map(|c| json!({
            "credential_id": c.credential_id,
            "label": c.label,
            "algorithm": c.algorithm,
        })).collect::<Vec<_>>(),
        "repo": row.repo,
        "sha": row.sha,
        "reason": row.reason,
        "ttl_secs": row.ttl_secs,
        "issued_at": row.issued_at,
        "expires_at": row.expires_at,
    }))
}

pub struct ExceptionGrant<'a> {
    pub repo: &'a str,
    pub sha: &'a str,
    pub reason: &'a str,
    pub ttl_secs: u64,
    pub proof: &'a AuthorizationProof,
}

pub fn mint_and_record_exception(
    store: &Store,
    bus: Option<&EventBus>,
    key: &Ed25519KeyPair,
    grant: &ExceptionGrant<'_>,
) -> Result<(BreakGlassReceipt, BreakGlassExceptionRow, u64)> {
    ensure!(
        (1..=MAX_TTL_SECS).contains(&grant.ttl_secs),
        "ttl_secs must be between 1 and {MAX_TTL_SECS}"
    );
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("failed generating exception id entropy"))?;
    let mut seed = Vec::new();
    seed.extend_from_slice(grant.repo.as_bytes());
    seed.extend_from_slice(grant.sha.as_bytes());
    seed.extend_from_slice(&grant.proof.verified_at.to_le_bytes());
    seed.extend_from_slice(&salt);
    let exception_id = make_id("bg", &seed);
    let payload = BreakGlassPayload {
        version: 1,
        kind: BREAK_GLASS_KIND.to_owned(),
        exception_id,
        repo: grant.repo.to_owned(),
        git_ref: MAIN.to_owned(),
        sha: grant.sha.to_owned(),
        reason: grant.reason.to_owned(),
        auth_method: grant.proof.method.as_str().to_owned(),
        auth_subject: grant.proof.subject.clone(),
        issued_at: grant.proof.verified_at,
        expires_at: grant.proof.verified_at.saturating_add(grant.ttl_secs),
    };
    let receipt = BreakGlassReceipt::issue(key, payload)?;
    let (row, seq) = store.record_break_glass_exception(&receipt)?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    Ok((receipt, row, seq))
}

pub fn execute_desktop_break_glass(
    store: &Store,
    bus: Option<&EventBus>,
    key: &Ed25519KeyPair,
    authorizer: &dyn DesktopAuthorizer,
    req: &AuthorizationRequest,
) -> Result<Value> {
    req.validate()?;
    let proof = authorizer.authorize_desktop(req)?;
    let (receipt, row, seq) = mint_and_record_exception(
        store,
        bus,
        key,
        &ExceptionGrant {
            repo: &req.repo,
            sha: &req.sha,
            reason: &req.reason,
            ttl_secs: req.ttl_secs,
            proof: &proof,
        },
    )?;
    Ok(json!({
        "ok": true,
        "kind": BREAK_GLASS_KIND,
        "exception_id": row.exception_id,
        "receipt_sha256": row.receipt_sha256,
        "event_seq": seq,
        "receipt": receipt,
    }))
}

pub struct WebAuthnVerifyInput<'a> {
    pub passkeys: &'a PasskeysConfig,
    pub verifier: &'a dyn WebAuthnVerifier,
    pub challenge_id: &'a str,
    pub assertion: &'a WebAuthnAssertion,
    pub now_secs: u64,
}

pub fn execute_webauthn_verify(
    store: &Store,
    bus: Option<&EventBus>,
    key: &Ed25519KeyPair,
    input: &WebAuthnVerifyInput<'_>,
) -> Result<Value> {
    let challenge = store
        .get_break_glass_challenge(input.challenge_id)?
        .with_context(|| format!("unknown break-glass challenge {}", input.challenge_id))?;
    let prev_sign_count = store.get_passkey_sign_count(&input.assertion.credential_id)?;
    let (proof, new_sign_count) = input.verifier.verify_assertion(
        input.passkeys,
        &challenge,
        input.assertion,
        prev_sign_count,
        input.now_secs,
    )?;
    // Atomically consume single-use challenge & advance sign counter before minting receipt.
    let consumed = store.consume_break_glass_challenge(
        input.challenge_id,
        &input.assertion.credential_id,
        new_sign_count,
        input.now_secs,
    )?;
    let (receipt, row, seq) = mint_and_record_exception(
        store,
        bus,
        key,
        &ExceptionGrant {
            repo: &consumed.repo,
            sha: &consumed.sha,
            reason: &consumed.reason,
            ttl_secs: consumed.ttl_secs,
            proof: &proof,
        },
    )?;
    Ok(json!({
        "ok": true,
        "kind": BREAK_GLASS_KIND,
        "exception_id": row.exception_id,
        "challenge_id": input.challenge_id,
        "receipt_sha256": row.receipt_sha256,
        "event_seq": seq,
        "receipt": receipt,
    }))
}

pub fn parse_assertion_arg(raw: &str) -> Result<WebAuthnAssertion> {
    let json_text = if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).with_context(|| format!("reading assertion file {path}"))?
    } else {
        raw.to_owned()
    };
    serde_json::from_str(&json_text).context("parsing WebAuthn assertion JSON")
}

pub fn list_exceptions_ro(
    ro: Option<&StoreReadOnly>,
    repo: Option<&str>,
    sha: Option<&str>,
    active_only: bool,
) -> Result<Value> {
    let active_at = active_only.then(now);
    let rows = match ro {
        Some(ro) => ro.list_break_glass_exceptions(repo, sha, active_at)?,
        None => Vec::new(),
    };
    Ok(json!({
        "ok": true,
        "repo": repo,
        "sha": sha,
        "active_only": active_only,
        "exceptions": rows,
    }))
}

pub fn load_exception_receipts(
    store: &Store,
    repo: &str,
    sha: &str,
) -> Result<Vec<BreakGlassReceipt>> {
    let rows = store.list_break_glass_exceptions(Some(repo), Some(sha), None)?;
    let mut receipts = Vec::new();
    for row in rows {
        if let Ok(r) = serde_json::from_str::<BreakGlassReceipt>(&row.receipt_json) {
            receipts.push(r);
        }
    }
    Ok(receipts)
}

/// Minimal pure-Rust D-Bus v1 wire client over `AF_UNIX` for `org.freedesktop.PolicyKit1.Authority.CheckAuthorization`.
pub(crate) mod dbus {
    use super::*;

    pub const MSG_METHOD_CALL: u8 = 1;
    pub const MSG_METHOD_RETURN: u8 = 2;
    pub const MSG_ERROR: u8 = 3;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PolkitReply {
        pub is_authorized: bool,
        pub is_challenge: bool,
        pub details: BTreeMap<String, String>,
    }

    pub struct Encoder {
        buf: Vec<u8>,
    }

    impl Encoder {
        pub fn new() -> Self {
            Self { buf: Vec::new() }
        }

        pub fn align(&mut self, align: usize) {
            let rem = self.buf.len() % align;
            if rem != 0 {
                self.buf.resize(self.buf.len() + (align - rem), 0);
            }
        }

        pub fn write_u8(&mut self, v: u8) {
            self.buf.push(v);
        }

        pub fn write_u32(&mut self, v: u32) {
            self.align(4);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        pub fn write_i32(&mut self, v: i32) {
            self.align(4);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        pub fn write_u64(&mut self, v: u64) {
            self.align(8);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        #[cfg(test)]
        pub fn write_bool(&mut self, v: bool) {
            self.write_u32(u32::from(v));
        }

        pub fn write_string(&mut self, s: &str) {
            self.write_u32(s.len() as u32);
            self.buf.extend_from_slice(s.as_bytes());
            self.buf.push(0);
        }

        pub fn write_signature(&mut self, sig: &str) {
            self.write_u8(sig.len() as u8);
            self.buf.extend_from_slice(sig.as_bytes());
            self.buf.push(0);
        }

        pub fn write_array(&mut self, elem_align: usize, f: impl FnOnce(&mut Self)) {
            self.align(4);
            let len_pos = self.buf.len();
            self.buf.extend_from_slice(&0u32.to_le_bytes());
            self.align(elem_align);
            let start = self.buf.len();
            f(self);
            let len = (self.buf.len() - start) as u32;
            self.buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
        }

        pub fn into_bytes(self) -> Vec<u8> {
            self.buf
        }
    }

    pub struct Decoder<'a> {
        buf: &'a [u8],
        pos: usize,
        big_endian: bool,
    }

    impl<'a> Decoder<'a> {
        pub fn new(buf: &'a [u8], big_endian: bool) -> Self {
            Self {
                buf,
                pos: 0,
                big_endian,
            }
        }

        fn align(&mut self, align: usize) -> Result<()> {
            let rem = self.pos % align;
            if rem != 0 {
                self.pos += align - rem;
            }
            ensure!(self.pos <= self.buf.len(), "truncated D-Bus payload");
            Ok(())
        }

        pub fn read_u8(&mut self) -> Result<u8> {
            ensure!(self.pos < self.buf.len(), "truncated D-Bus u8");
            let v = self.buf[self.pos];
            self.pos += 1;
            Ok(v)
        }

        pub fn read_u32(&mut self) -> Result<u32> {
            self.align(4)?;
            ensure!(self.pos + 4 <= self.buf.len(), "truncated D-Bus u32");
            let bytes: [u8; 4] = self.buf[self.pos..self.pos + 4].try_into().unwrap();
            self.pos += 4;
            Ok(if self.big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            })
        }

        pub fn read_bool(&mut self) -> Result<bool> {
            match self.read_u32()? {
                0 => Ok(false),
                1 => Ok(true),
                other => bail!("invalid D-Bus boolean {other}"),
            }
        }

        pub fn read_string(&mut self) -> Result<String> {
            let len = self.read_u32()? as usize;
            ensure!(self.pos + len < self.buf.len(), "truncated D-Bus string");
            let s = std::str::from_utf8(&self.buf[self.pos..self.pos + len])
                .context("non-UTF8 D-Bus string")?
                .to_owned();
            ensure!(self.buf[self.pos + len] == 0, "unterminated D-Bus string");
            self.pos += len + 1;
            Ok(s)
        }

        pub fn read_signature(&mut self) -> Result<String> {
            let len = self.read_u8()? as usize;
            ensure!(self.pos + len < self.buf.len(), "truncated D-Bus signature");
            let s = std::str::from_utf8(&self.buf[self.pos..self.pos + len])
                .context("non-UTF8 D-Bus signature")?
                .to_owned();
            ensure!(
                self.buf[self.pos + len] == 0,
                "unterminated D-Bus signature"
            );
            self.pos += len + 1;
            Ok(s)
        }
    }

    pub fn build_method_call(
        serial: u32,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(b'l');
        enc.write_u8(MSG_METHOD_CALL);
        enc.write_u8(0);
        enc.write_u8(1);
        enc.write_u32(body.len() as u32);
        enc.write_u32(serial);
        enc.write_array(8, |e| {
            // Field 1: PATH ('o')
            e.align(8);
            e.write_u8(1);
            e.write_signature("o");
            e.write_string(path);
            // Field 2: INTERFACE ('s')
            e.align(8);
            e.write_u8(2);
            e.write_signature("s");
            e.write_string(iface);
            // Field 3: MEMBER ('s')
            e.align(8);
            e.write_u8(3);
            e.write_signature("s");
            e.write_string(member);
            // Field 6: DESTINATION ('s')
            e.align(8);
            e.write_u8(6);
            e.write_signature("s");
            e.write_string(dest);
            if let Some(sig) = sig {
                // Field 8: SIGNATURE ('g')
                e.align(8);
                e.write_u8(8);
                e.write_signature("g");
                e.write_signature(sig);
            }
        });
        enc.align(8);
        let mut out = enc.into_bytes();
        out.extend_from_slice(body);
        out
    }

    pub fn encode_check_authorization_body(
        pid: u32,
        start_time: u64,
        uid: u32,
        action_id: &str,
        details: &BTreeMap<String, String>,
    ) -> Vec<u8> {
        let mut enc = Encoder::new();
        // Subject: (sa{sv})
        enc.align(8);
        enc.write_string("unix-process");
        enc.write_array(8, |e| {
            e.align(8);
            e.write_string("pid");
            e.write_signature("u");
            e.write_u32(pid);

            e.align(8);
            e.write_string("start-time");
            e.write_signature("t");
            e.write_u64(start_time);

            e.align(8);
            e.write_string("uid");
            e.write_signature("i");
            e.write_i32(uid as i32);
        });
        // Action ID: s
        enc.write_string(action_id);
        // Details: a{ss}
        enc.write_array(8, |e| {
            for (k, v) in details {
                e.align(8);
                e.write_string(k);
                e.write_string(v);
            }
        });
        // Flags: u (AllowUserInteraction = 1)
        enc.write_u32(1);
        // Cancellation ID: s
        enc.write_string("");
        enc.into_bytes()
    }

    pub struct RawMessage {
        pub msg_type: u8,
        pub big_endian: bool,
        pub reply_serial: Option<u32>,
        pub error_name: Option<String>,
        pub signature: Option<String>,
        pub body: Vec<u8>,
    }

    pub fn read_message(reader: &mut impl Read) -> Result<RawMessage> {
        let mut fixed = [0u8; 16];
        reader
            .read_exact(&mut fixed)
            .context("reading D-Bus message header")?;
        let big_endian = match fixed[0] {
            b'l' => false,
            b'B' => true,
            other => bail!("invalid D-Bus endianness byte 0x{other:02x}"),
        };
        let msg_type = fixed[1];
        ensure!(
            fixed[3] == 1,
            "unsupported D-Bus protocol version {}",
            fixed[3]
        );
        let read_u32 = |slice: &[u8]| -> u32 {
            let b: [u8; 4] = slice.try_into().unwrap();
            if big_endian {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let body_len = read_u32(&fixed[4..8]) as usize;
        let fields_len = read_u32(&fixed[12..16]) as usize;
        ensure!(
            fields_len <= 64 * 1024 && body_len <= 1024 * 1024,
            "oversized D-Bus message"
        );
        let pad = (8 - (fields_len % 8)) % 8;
        let mut fields_and_pad = vec![0u8; fields_len + pad];
        reader
            .read_exact(&mut fields_and_pad)
            .context("reading D-Bus header fields")?;
        let mut body = vec![0u8; body_len];
        reader
            .read_exact(&mut body)
            .context("reading D-Bus message body")?;

        let mut dec = Decoder::new(&fields_and_pad[..fields_len], big_endian);
        let mut reply_serial = None;
        let mut error_name = None;
        let mut signature = None;
        while dec.pos < fields_len {
            dec.align(8)?;
            if dec.pos >= fields_len {
                break;
            }
            let code = dec.read_u8()?;
            let vsig = dec.read_signature()?;
            match (code, vsig.as_str()) {
                (4, "s") => error_name = Some(dec.read_string()?),
                (5, "u") => reply_serial = Some(dec.read_u32()?),
                (8, "g") => signature = Some(dec.read_signature()?),
                (_, "s") | (_, "o") => {
                    let _ = dec.read_string()?;
                }
                (_, "g") => {
                    let _ = dec.read_signature()?;
                }
                (_, "u") => {
                    let _ = dec.read_u32()?;
                }
                (_, other) => bail!("unsupported D-Bus header field variant signature {other:?}"),
            }
        }
        Ok(RawMessage {
            msg_type,
            big_endian,
            reply_serial,
            error_name,
            signature,
            body,
        })
    }

    pub fn parse_polkit_reply(body: &[u8], big_endian: bool) -> Result<PolkitReply> {
        let mut dec = Decoder::new(body, big_endian);
        dec.align(8)?;
        let is_authorized = dec.read_bool()?;
        let is_challenge = dec.read_bool()?;
        let dict_len = dec.read_u32()? as usize;
        dec.align(8)?;
        let dict_end = dec.pos + dict_len;
        ensure!(dict_end <= body.len(), "truncated polkit details dict");
        let mut details = BTreeMap::new();
        while dec.pos < dict_end {
            dec.align(8)?;
            let k = dec.read_string()?;
            let v = dec.read_string()?;
            details.insert(k, v);
        }
        Ok(PolkitReply {
            is_authorized,
            is_challenge,
            details,
        })
    }

    pub fn check_authorization(
        socket_path: &Path,
        timeout: Duration,
        pid: u32,
        start_time: u64,
        uid: u32,
        action_id: &str,
        details: &BTreeMap<String, String>,
    ) -> Result<PolkitReply> {
        let stream = UnixStream::connect(socket_path).with_context(|| {
            format!("polkit system bus unavailable at {}", socket_path.display())
        })?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);

        // SASL EXTERNAL authentication over AF_UNIX.
        let euid_hex = hex::encode(rustix::process::geteuid().as_raw().to_string().as_bytes());
        writer.write_all(format!("\0AUTH EXTERNAL {euid_hex}\r\n").as_bytes())?;
        writer.flush()?;
        let mut sasl_line = String::new();
        reader
            .read_line(&mut sasl_line)
            .context("reading D-Bus SASL reply")?;
        ensure!(
            sasl_line.starts_with("OK "),
            "D-Bus SASL EXTERNAL authentication rejected: {}",
            sasl_line.trim()
        );
        writer.write_all(b"BEGIN\r\n")?;
        writer.flush()?;

        // 1. org.freedesktop.DBus.Hello (serial = 1)
        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );
        writer.write_all(&hello)?;
        writer.flush()?;
        wait_reply(&mut reader, 1)?;

        // 2. org.freedesktop.PolicyKit1.Authority.CheckAuthorization (serial = 2)
        let body = encode_check_authorization_body(pid, start_time, uid, action_id, details);
        let call = build_method_call(
            2,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
            "CheckAuthorization",
            Some("(sa{sv})sa{ss}us"),
            &body,
        );
        writer.write_all(&call)?;
        writer.flush()?;
        let reply = wait_reply(&mut reader, 2)?;
        if let Some(sig) = &reply.signature {
            ensure!(
                sig == "(bba{ss})",
                "unexpected polkit CheckAuthorization reply signature {sig:?}"
            );
        }
        parse_polkit_reply(&reply.body, reply.big_endian)
    }

    fn wait_reply(reader: &mut impl Read, serial: u32) -> Result<RawMessage> {
        for _ in 0..64 {
            let msg = read_message(reader)?;
            if msg.reply_serial != Some(serial) {
                continue;
            }
            if msg.msg_type == MSG_ERROR {
                let err_name = msg
                    .error_name
                    .unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".to_owned());
                let detail = Decoder::new(&msg.body, msg.big_endian)
                    .read_string()
                    .unwrap_or_default();
                bail!("D-Bus error {err_name}: {detail}");
            }
            ensure!(
                msg.msg_type == MSG_METHOD_RETURN,
                "unexpected D-Bus reply type {}",
                msg.msg_type
            );
            return Ok(msg);
        }
        bail!("D-Bus reply for serial {serial} not received")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn mock_polkit_server(
        dir: &Path,
        is_authorized: bool,
        is_challenge: bool,
        details: BTreeMap<String, String>,
        dbus_error: Option<(&'static str, &'static str)>,
    ) -> (PathBuf, thread::JoinHandle<Vec<u8>>) {
        let sock = dir.join("mock-system-bus.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            // Expect NUL byte + AUTH EXTERNAL ...
            let mut nul = [0u8; 1];
            reader.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            assert!(auth_line.starts_with("AUTH EXTERNAL "));
            writer.write_all(b"OK 0123456789abcdef\r\n").unwrap();
            writer.flush().unwrap();
            let mut begin = String::new();
            reader.read_line(&mut begin).unwrap();
            assert_eq!(begin.trim(), "BEGIN");

            // Read Hello (serial 1)
            let hello = dbus::read_message(&mut reader).unwrap();
            assert_eq!(hello.msg_type, dbus::MSG_METHOD_CALL);
            let mut hello_body = dbus::Encoder::new();
            hello_body.write_string(":1.42");
            let hello_reply = build_reply(
                1,
                dbus::MSG_METHOD_RETURN,
                Some("s"),
                None,
                &hello_body.into_bytes(),
            );
            writer.write_all(&hello_reply).unwrap();
            writer.flush().unwrap();

            // Read CheckAuthorization (serial 2)
            let check = dbus::read_message(&mut reader).unwrap();
            assert_eq!(check.msg_type, dbus::MSG_METHOD_CALL);
            let captured_body = check.body.clone();

            let reply_bytes = if let Some((err_name, err_msg)) = dbus_error {
                let mut err_body = dbus::Encoder::new();
                err_body.write_string(err_msg);
                build_reply(
                    2,
                    dbus::MSG_ERROR,
                    Some("s"),
                    Some(err_name),
                    &err_body.into_bytes(),
                )
            } else {
                let mut body = dbus::Encoder::new();
                body.align(8);
                body.write_bool(is_authorized);
                body.write_bool(is_challenge);
                body.write_array(8, |e| {
                    for (k, v) in &details {
                        e.align(8);
                        e.write_string(k);
                        e.write_string(v);
                    }
                });
                build_reply(
                    2,
                    dbus::MSG_METHOD_RETURN,
                    Some("(bba{ss})"),
                    None,
                    &body.into_bytes(),
                )
            };
            writer.write_all(&reply_bytes).unwrap();
            writer.flush().unwrap();
            captured_body
        });
        (sock, handle)
    }

    fn build_reply(
        reply_serial: u32,
        msg_type: u8,
        sig: Option<&str>,
        error_name: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut enc = dbus::Encoder::new();
        enc.write_u8(b'l');
        enc.write_u8(msg_type);
        enc.write_u8(0);
        enc.write_u8(1);
        enc.write_u32(body.len() as u32);
        enc.write_u32(100 + reply_serial);
        enc.write_array(8, |e| {
            e.align(8);
            e.write_u8(5);
            e.write_signature("u");
            e.write_u32(reply_serial);
            if let Some(err) = error_name {
                e.align(8);
                e.write_u8(4);
                e.write_signature("s");
                e.write_string(err);
            }
            if let Some(sig) = sig {
                e.align(8);
                e.write_u8(8);
                e.write_signature("g");
                e.write_signature(sig);
            }
        });
        enc.align(8);
        let mut out = enc.into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn polkit_dbus_authorizer_enforces_auth_admin_and_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let sha = "a".repeat(40);
        let req = AuthorizationRequest {
            repo: "lifeos".into(),
            sha: sha.clone(),
            reason: "emergency hotfix".into(),
            ttl_secs: 600,
            caller_pid: std::process::id(),
            caller_uid: 1000,
        };

        // 1. Authorized without retained auth -> succeeds and embeds action + repo + sha + reason
        let (sock, handle) = mock_polkit_server(dir.path(), true, false, BTreeMap::new(), None);
        let auth = PolkitDbusAuthorizer::with_socket(sock, Duration::from_secs(5));
        let proof = auth.authorize_desktop(&req)?;
        assert_eq!(proof.method, AuthMethod::PolkitDesktop);
        assert!(proof.subject.contains(POLKIT_ACTION_ID));
        let body = handle.join().unwrap();
        let body_lossy = String::from_utf8_lossy(&body);
        assert!(body_lossy.contains(POLKIT_ACTION_ID));
        assert!(body_lossy.contains("lifeos"));
        assert!(body_lossy.contains(&sha));
        assert!(body_lossy.contains("emergency hotfix"));

        // 2. Denied (is_authorized = false) -> fails closed
        let sub2 = dir.path().join("d2");
        fs::create_dir(&sub2)?;
        let (sock2, h2) = mock_polkit_server(&sub2, false, false, BTreeMap::new(), None);
        let auth2 = PolkitDbusAuthorizer::with_socket(sock2, Duration::from_secs(5));
        assert!(auth2.authorize_desktop(&req).is_err());
        let _ = h2.join();

        // 3. auth_admin_keep (retains_authorization_after_challenge = true) -> fails closed
        let sub3 = dir.path().join("d3");
        fs::create_dir(&sub3)?;
        let retained = BTreeMap::from([(
            "polkit.retains_authorization_after_challenge".to_owned(),
            "true".to_owned(),
        )]);
        let (sock3, h3) = mock_polkit_server(&sub3, true, false, retained, None);
        let auth3 = PolkitDbusAuthorizer::with_socket(sock3, Duration::from_secs(5));
        let err = auth3.authorize_desktop(&req).unwrap_err();
        assert!(err.to_string().contains("auth_admin_keep"));
        let _ = h3.join();

        // 4. D-Bus error -> fails closed
        let sub4 = dir.path().join("d4");
        fs::create_dir(&sub4)?;
        let (sock4, h4) = mock_polkit_server(
            &sub4,
            false,
            false,
            BTreeMap::new(),
            Some(("org.freedesktop.PolicyKit1.Error.Failed", "no auth agent")),
        );
        let auth4 = PolkitDbusAuthorizer::with_socket(sock4, Duration::from_secs(5));
        assert!(auth4
            .authorize_desktop(&req)
            .unwrap_err()
            .to_string()
            .contains("no auth agent"));
        let _ = h4.join();

        // 5. Missing bus socket -> fails closed
        let missing = PolkitDbusAuthorizer::with_socket(
            dir.path().join("missing.sock"),
            Duration::from_secs(1),
        );
        assert!(missing.authorize_desktop(&req).is_err());
        Ok(())
    }

    fn make_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(37);
        out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        out.push(flags);
        out.extend_from_slice(&sign_count.to_be_bytes());
        out
    }

    #[test]
    fn webauthn_es256_and_ed25519_verification_and_replay_protection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("local-ci.db"))?;
        let rng = SystemRandom::new();

        // Real ECDSA P-256 (ES256) keypair
        let es256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| anyhow::anyhow!("es256 keygen"))?;
        let es256_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, es256_pkcs8.as_ref(), &rng)
                .map_err(|_| anyhow::anyhow!("es256 parse"))?;

        // Real Ed25519 keypair
        let ed_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow::anyhow!("ed25519 keygen"))?;
        let ed_key = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref())
            .map_err(|_| anyhow::anyhow!("ed25519 parse"))?;

        let signer = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let rp_id = "omarchy-desktop.tail16fb9a.ts.net";
        let origin = "https://omarchy-desktop.tail16fb9a.ts.net:8443";
        let passkeys = PasskeysConfig {
            rp_id: rp_id.into(),
            allowed_origins: vec![origin.into()],
            credentials: vec![
                OperatorPasskey {
                    credential_id: "cred-zfold8-es256".into(),
                    label: "Z Fold8".into(),
                    algorithm: PasskeyAlgorithm::Es256,
                    public_key_hex: hex::encode(es256_key.public_key().as_ref()),
                },
                OperatorPasskey {
                    credential_id: "cred-yubikey-ed25519".into(),
                    label: "Backup Key".into(),
                    algorithm: PasskeyAlgorithm::Ed25519,
                    public_key_hex: hex::encode(ed_key.public_key().as_ref()),
                },
            ],
        };
        passkeys.validate()?;

        let sha = "b".repeat(40);
        let t0 = 1_800_000_000u64;
        let issued = issue_webauthn_challenge(
            &store,
            &passkeys,
            "lifeos",
            &sha,
            "mobile override",
            900,
            t0,
        )?;
        let cid = issued["challenge_id"].as_str().unwrap().to_owned();
        let challenge_b64 = issued["challenge"].as_str().unwrap().to_owned();

        let sign_es256 =
            |ch: &str, orig: &str, rp: &str, flags: u8, sc: u32| -> WebAuthnAssertion {
                let client_data = serde_json::to_vec(&json!({
                    "type": "webauthn.get",
                    "challenge": ch,
                    "origin": orig,
                }))
                .unwrap();
                let auth_data = make_auth_data(rp, flags, sc);
                let mut msg = auth_data.clone();
                msg.extend_from_slice(&Sha256::digest(&client_data));
                let sig = es256_key.sign(&rng, &msg).unwrap();
                WebAuthnAssertion {
                    credential_id: "cred-zfold8-es256".into(),
                    client_data_json_b64url: base64url_encode(&client_data),
                    authenticator_data_b64url: base64url_encode(&auth_data),
                    signature_b64url: base64url_encode(sig.as_ref()),
                }
            };

        let verifier = Fido2WebAuthnVerifier;

        let verify_with = |challenge_id: &str, assertion: &WebAuthnAssertion, now_secs: u64| {
            execute_webauthn_verify(
                &store,
                None,
                &signer,
                &WebAuthnVerifyInput {
                    passkeys: &passkeys,
                    verifier: &verifier,
                    challenge_id,
                    assertion,
                    now_secs,
                },
            )
        };

        // Wrong origin -> rejected
        let bad_origin = sign_es256(&challenge_b64, "https://evil.invalid", rp_id, 0x05, 1);
        assert!(verify_with(&cid, &bad_origin, t0 + 5).is_err());

        // Missing UV flag (only UP = 0x01) -> rejected
        let no_uv = sign_es256(&challenge_b64, origin, rp_id, 0x01, 1);
        assert!(verify_with(&cid, &no_uv, t0 + 5).is_err());

        // Wrong rpIdHash -> rejected
        let bad_rp = sign_es256(&challenge_b64, origin, "wrong.example", 0x05, 1);
        assert!(verify_with(&cid, &bad_rp, t0 + 5).is_err());

        // Valid ES256 assertion -> succeeds & mints signed V-04-BREAK-GLASS receipt!
        let valid = sign_es256(&challenge_b64, origin, rp_id, 0x05, 5);
        let minted = verify_with(&cid, &valid, t0 + 10)?;
        assert_eq!(minted["ok"], true);
        assert_eq!(minted["kind"], BREAK_GLASS_KIND);
        let receipt: BreakGlassReceipt = serde_json::from_value(minted["receipt"].clone())?;
        receipt.verify_at(signer.public_key().as_ref(), "lifeos", &sha, t0 + 10)?;
        assert!(receipt
            .verify_at(signer.public_key().as_ref(), "lifeos", &sha, t0 + 911)
            .is_err());

        // Replay of the exact same challenge -> fails closed!
        assert!(verify_with(&cid, &valid, t0 + 11).is_err());

        // New challenge with regressed signCount (5 <= 5) -> fails closed!
        let issued2 =
            issue_webauthn_challenge(&store, &passkeys, "lifeos", &sha, "second", 600, t0 + 20)?;
        let cid2 = issued2["challenge_id"].as_str().unwrap().to_owned();
        let ch2 = issued2["challenge"].as_str().unwrap().to_owned();
        let regressed = sign_es256(&ch2, origin, rp_id, 0x05, 5);
        assert!(verify_with(&cid2, &regressed, t0 + 25).is_err());

        // Ed25519 credential on challenge 2 -> succeeds!
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": ch2,
            "origin": origin,
        }))?;
        let auth_data = make_auth_data(rp_id, 0x05, 1);
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&Sha256::digest(&client_data));
        let sig = ed_key.sign(&msg);
        let ed_assertion = WebAuthnAssertion {
            credential_id: "cred-yubikey-ed25519".into(),
            client_data_json_b64url: base64url_encode(&client_data),
            authenticator_data_b64url: base64url_encode(&auth_data),
            signature_b64url: base64url_encode(sig.as_ref()),
        };
        let minted2 = verify_with(&cid2, &ed_assertion, t0 + 26)?;
        assert_eq!(minted2["ok"], true);
        Ok(())
    }

    #[test]
    fn polkit_rootless_retries_without_details_when_polkitd_rejects_nonroot_details() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("mock-rootless-polkit.sock");
        let listener = UnixListener::bind(&sock)?;
        let handle = thread::spawn(move || {
            let mut bodies = Vec::new();
            for attempt in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);

                let mut nul = [0u8; 1];
                reader.read_exact(&mut nul).unwrap();
                let mut auth_line = String::new();
                reader.read_line(&mut auth_line).unwrap();
                writer.write_all(b"OK 0123456789abcdef\r\n").unwrap();
                writer.flush().unwrap();
                let mut begin = String::new();
                reader.read_line(&mut begin).unwrap();

                let _hello = dbus::read_message(&mut reader).unwrap();
                let mut hello_body = dbus::Encoder::new();
                hello_body.write_string(":1.99");
                writer
                    .write_all(&build_reply(
                        1,
                        dbus::MSG_METHOD_RETURN,
                        Some("s"),
                        None,
                        &hello_body.into_bytes(),
                    ))
                    .unwrap();
                writer.flush().unwrap();

                let check = dbus::read_message(&mut reader).unwrap();
                bodies.push(check.body.clone());

                let reply_bytes = if attempt == 0 {
                    let mut err_body = dbus::Encoder::new();
                    err_body.write_string(
                        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() and pass details",
                    );
                    build_reply(
                        2,
                        dbus::MSG_ERROR,
                        Some("s"),
                        Some("org.freedesktop.PolicyKit1.Error.NotAuthorized"),
                        &err_body.into_bytes(),
                    )
                } else {
                    let mut body = dbus::Encoder::new();
                    body.align(8);
                    body.write_bool(true);
                    body.write_bool(false);
                    body.write_array(8, |_| {});
                    build_reply(
                        2,
                        dbus::MSG_METHOD_RETURN,
                        Some("(bba{ss})"),
                        None,
                        &body.into_bytes(),
                    )
                };
                writer.write_all(&reply_bytes).unwrap();
                writer.flush().unwrap();
            }
            bodies
        });

        let sha = "c".repeat(40);
        let req = AuthorizationRequest {
            repo: "lifeos".into(),
            sha: sha.clone(),
            reason: "rootless polkit test".into(),
            ttl_secs: 300,
            caller_pid: std::process::id(),
            caller_uid: rustix::process::geteuid().as_raw(),
        };
        let auth = PolkitDbusAuthorizer::with_socket(sock, Duration::from_secs(5));
        let proof = auth.authorize_desktop(&req)?;
        assert_eq!(proof.method, AuthMethod::PolkitDesktop);
        let bodies = handle.join().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(String::from_utf8_lossy(&bodies[0]).contains(&sha));
        assert!(!String::from_utf8_lossy(&bodies[1]).contains(&sha));
        Ok(())
    }

    #[test]
    fn passkeys_read_trusted_enforces_user_uid_and_reports_user_etc_path() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let euid = rustix::process::geteuid().as_raw();
        let missing_err = PasskeysConfig::read_trusted(dir.path(), euid).unwrap_err();
        let missing_msg = format!("{missing_err:#}");
        assert!(
            missing_msg.contains(&dir.path().join(PASSKEYS_FILE).display().to_string()),
            "expected user etc path in error: {missing_msg}"
        );
        assert!(
            !missing_msg.contains("/etc/local-ci"),
            "rootless passkeys error must not mention /etc/local-ci: {missing_msg}"
        );

        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("keygen"))?;
        let ed_key =
            Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).map_err(|_| anyhow::anyhow!("parse"))?;
        let cfg = PasskeysConfig {
            rp_id: "omarchy-desktop.tail16fb9a.ts.net".into(),
            allowed_origins: vec!["https://omarchy-desktop.tail16fb9a.ts.net:8443".into()],
            credentials: vec![OperatorPasskey {
                credential_id: "cred-1".into(),
                label: "Phone".into(),
                algorithm: PasskeyAlgorithm::Ed25519,
                public_key_hex: hex::encode(ed_key.public_key().as_ref()),
            }],
        };
        let path = dir.path().join(PASSKEYS_FILE);
        fs::write(&path, serde_json::to_vec(&cfg)?)?;

        fs::set_permissions(&path, fs::Permissions::from_mode(0o664))?;
        assert!(
            PasskeysConfig::read_trusted(dir.path(), euid).is_err(),
            "group-writable passkeys file must be rejected"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let loaded = PasskeysConfig::read_trusted(dir.path(), euid)?;
        assert_eq!(loaded, cfg);
        Ok(())
    }
}
