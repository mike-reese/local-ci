use crate::config::{now, slug, trusted_owned, MAIN};
use anyhow::{bail, ensure, Context, Result};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

pub const BREAK_GLASS_KIND: &str = "V-04-BREAK-GLASS";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakGlassPayload {
    pub version: u32,
    pub kind: String,
    pub exception_id: String,
    pub repo: String,
    pub git_ref: String,
    pub sha: String,
    pub reason: String,
    pub auth_method: String,
    pub auth_subject: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakGlassReceipt {
    pub payload: BreakGlassPayload,
    pub signature: String,
}

impl BreakGlassReceipt {
    fn signing_bytes(payload: &BreakGlassPayload) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&("local-ci.break-glass.v1", payload))?)
    }

    pub fn issue(key: &Ed25519KeyPair, payload: BreakGlassPayload) -> Result<Self> {
        let signature = hex::encode(key.sign(&Self::signing_bytes(&payload)?).as_ref());
        let receipt = Self { payload, signature };
        receipt.verify_at(
            key.public_key().as_ref(),
            &receipt.payload.repo,
            &receipt.payload.sha,
            receipt.payload.issued_at,
        )?;
        Ok(receipt)
    }

    pub fn verify_at(
        &self,
        public: &[u8],
        expected_repo: &str,
        expected_sha: &str,
        at_unix_secs: u64,
    ) -> Result<()> {
        ensure!(
            lower_hex(&self.signature, 128),
            "invalid break-glass signature encoding"
        );
        UnparsedPublicKey::new(&ED25519, public)
            .verify(
                &Self::signing_bytes(&self.payload)?,
                &hex::decode(&self.signature)?,
            )
            .map_err(|_| anyhow::anyhow!("invalid break-glass signature"))?;
        let p = &self.payload;
        slug(&p.repo)?;
        ensure!(
            p.version == 1
                && p.kind == BREAK_GLASS_KIND
                && !p.exception_id.trim().is_empty()
                && p.git_ref == MAIN
                && lower_hex(&p.sha, 40)
                && !p.reason.trim().is_empty()
                && matches!(
                    p.auth_method.as_str(),
                    "polkit_desktop" | "web_authn_mobile"
                )
                && !p.auth_subject.trim().is_empty()
                && p.issued_at > 0
                && p.expires_at > p.issued_at,
            "malformed break-glass receipt"
        );
        ensure!(
            p.repo == expected_repo && p.sha == expected_sha,
            "break-glass receipt repo or SHA mismatch"
        );
        ensure!(
            at_unix_secs >= p.issued_at && at_unix_secs < p.expires_at,
            "break-glass receipt expired or not yet valid"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authorization", rename_all = "snake_case")]
pub enum Plane2Authorization {
    PassedReceipt {
        job_id: u64,
        sha: String,
    },
    BreakGlassException {
        exception_id: String,
        sha: String,
        expires_at: u64,
        auth_method: String,
    },
}

/// Cryptographic Plane 2 release verification boundary:
/// accepts ONLY a cryptographically valid `verdict == passed` Landed receipt
/// OR an unexpired, cryptographically signed exact-SHA `V-04-BREAK-GLASS` exception.
#[allow(clippy::too_many_arguments)]
pub fn verify_plane2_authorization(
    repo: &str,
    sha: &str,
    active_pubkey: &[u8],
    legacy_pubkeys: &[LegacyPubkey],
    landed_receipt: Option<(&Receipt, &Identity, bool)>,
    break_glass_candidates: &[BreakGlassReceipt],
    at_unix_secs: u64,
) -> Result<Plane2Authorization> {
    slug(repo)?;
    ensure!(lower_hex(sha, 40), "expected lowercase 40-char commit SHA");
    if let Some((receipt, identity, require_artifacts)) = landed_receipt {
        let r = &identity.revision;
        if r.repo == repo
            && r.scope == Scope::Landed
            && r.git_ref == MAIN
            && r.sha == sha
            && receipt.payload.verdict == Verdict::Passed
            && receipt
                .verify_with_keys(
                    Some(active_pubkey),
                    legacy_pubkeys,
                    identity,
                    require_artifacts,
                    None,
                )
                .is_ok()
        {
            return Ok(Plane2Authorization::PassedReceipt {
                job_id: receipt.payload.job_id.unwrap_or(identity.run_id),
                sha: sha.to_owned(),
            });
        }
    }
    for candidate in break_glass_candidates {
        if candidate
            .verify_at(active_pubkey, repo, sha, at_unix_secs)
            .is_ok()
        {
            return Ok(Plane2Authorization::BreakGlassException {
                exception_id: candidate.payload.exception_id.clone(),
                sha: candidate.payload.sha.clone(),
                expires_at: candidate.payload.expires_at,
                auth_method: candidate.payload.auth_method.clone(),
            });
        }
    }
    bail!(
        "Plane 2 verification failed for {repo}@{sha}: requires a verified passed Landed receipt or an unexpired exact-SHA {BREAK_GLASS_KIND} exception"
    )
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Landed,
    Review,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub repo: String,
    pub scope: Scope,
    pub git_ref: String,
    pub sha: String,
    pub tree: String,
    pub prior_sha: String,
    pub policy_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub revision: Revision,
    pub run_id: u64,
    pub attempt: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Passed,
    Failed,
}

fn nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    version: u32,
    repo: String,
    scope: Scope,
    git_ref: String,
    sha: String,
    tree: String,
    prior_sha: String,
    run_id: u64,
    attempt: u32,
    policy_sha256: String,
    issued_at: u64,
    pub verdict: Verdict,
    #[serde(deserialize_with = "nullable")]
    pub rust_sha256: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub web_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<crate::verdict::Envelope>,
}

pub struct Evidence {
    pub preparation: Option<String>,
    pub job_id: u64,
    pub runner_binary_sha256: String,
    pub gate: Option<crate::verdict::Envelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub payload: Payload,
    signature: String,
}

pub fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedWith {
    Active,
    Legacy(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyPubkey {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
}

#[cfg(test)]
pub fn load_key(dir: &Path) -> Result<Ed25519KeyPair> {
    load_key_for_uid(dir, 0)
}

pub fn load_key_for_uid(dir: &Path, expected_uid: u32) -> Result<Ed25519KeyPair> {
    let private = dir.join("ci-signer.key");
    let public = dir.join("ci-signer.pub");
    trusted_owned(&private, false, expected_uid)?;
    trusted_owned(&public, false, expected_uid)?;
    let meta = private.metadata()?;
    ensure!(
        meta.mode() & 0o7777 == 0o600 && meta.nlink() == 1,
        "signer requires a private 0600 key"
    );
    let key = Ed25519KeyPair::from_pkcs8(&fs::read(private)?)
        .ok()
        .context("invalid Ed25519 key")?;
    ensure!(
        key.public_key().as_ref() == fs::read(public)?,
        "signer public key mismatch"
    );
    Ok(key)
}

pub fn load_pubkey_file(path: &Path, expected_uid: Option<u32>) -> Result<Vec<u8>> {
    match expected_uid {
        Some(uid) => trusted_owned(path, false, uid)?,
        None => {
            let meta = path
                .symlink_metadata()
                .with_context(|| path.display().to_string())?;
            ensure!(
                meta.is_file() && meta.mode() & 0o022 == 0,
                "untrusted public key file {}",
                path.display()
            );
        }
    }
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    ensure!(
        bytes.len() == 32,
        "invalid Ed25519 public key length in {}",
        path.display()
    );
    Ok(bytes)
}

pub fn load_legacy_pubkeys(dir: &Path, expected_uid: Option<u32>) -> Result<Vec<LegacyPubkey>> {
    let legacy_dir = dir.join("legacy-pubkeys");
    if !legacy_dir.try_exists()? {
        return Ok(Vec::new());
    }
    if let Some(uid) = expected_uid {
        trusted_owned(&legacy_dir, true, uid)?;
    } else {
        let meta = legacy_dir.symlink_metadata()?;
        ensure!(
            meta.is_dir() && meta.mode() & 0o022 == 0,
            "untrusted legacy-pubkeys directory {}",
            legacy_dir.display()
        );
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(&legacy_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("pub") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut keys = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = load_pubkey_file(&path, expected_uid)?;
        keys.push(LegacyPubkey { path, bytes });
    }
    Ok(keys)
}

fn write_noclobber(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().context("missing parent")?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .with_context(|| format!("refusing to overwrite {}", path.display()))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn init_key(dir: &Path) -> Result<Value> {
    let euid = rustix::process::geteuid().as_raw();
    fs::create_dir_all(dir)?;
    trusted_owned(dir, true, euid)?;
    let private = dir.join("ci-signer.key");
    let public = dir.join("ci-signer.pub");
    ensure!(
        !private.try_exists()? && !public.try_exists()?,
        "signing key already exists in {}",
        dir.display()
    );
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("failed generating Ed25519 keypair"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("failed parsing generated Ed25519 keypair"))?;
    let pub_bytes = pair.public_key().as_ref().to_vec();
    write_noclobber(&private, pkcs8.as_ref(), 0o600)?;
    if let Err(err) = write_noclobber(&public, &pub_bytes, 0o644) {
        let _ = fs::remove_file(&private);
        return Err(err);
    }
    load_key_for_uid(dir, euid)?;
    Ok(json!({
        "ok": true,
        "etc_dir": dir,
        "private_key": private,
        "public_key": public,
        "public_key_hex": hex::encode(&pub_bytes),
    }))
}

impl Receipt {
    fn signing_bytes(payload: &Payload, preparation: Option<&str>) -> Result<Vec<u8>> {
        Ok(match preparation {
            Some(binding) => serde_json::to_vec(&("local-ci.prepare.v1", binding, payload))?,
            None => serde_json::to_vec(payload)?,
        })
    }

    pub(crate) fn promote(
        mut self,
        key: &Ed25519KeyPair,
        expected: &Identity,
        artifacts: bool,
        binding: &str,
    ) -> Result<Self> {
        self.verify_preparation(
            key.public_key().as_ref(),
            expected,
            artifacts,
            Some(binding),
        )?;
        ensure!(
            self.payload.verdict == Verdict::Passed && self.payload.version == 2,
            "expected a verified preparation"
        );
        self.signature = hex::encode(
            key.sign(&Self::signing_bytes(&self.payload, None)?)
                .as_ref(),
        );
        Ok(self)
    }

    pub fn issue(
        key: &Ed25519KeyPair,
        id: &Identity,
        verdict: Verdict,
        artifacts: Option<(String, String)>,
        require_artifacts: bool,
        evidence: Evidence,
    ) -> Result<Self> {
        let r = &id.revision;
        let (rust_sha256, web_sha256) = artifacts.unzip();
        let payload = Payload {
            version: 2,
            job_id: Some(evidence.job_id),
            runner_binary_sha256: Some(evidence.runner_binary_sha256),
            verification_policy_sha256: Some(r.policy_sha256.clone()),
            gate: evidence.gate,
            repo: r.repo.clone(),
            scope: r.scope,
            git_ref: r.git_ref.clone(),
            sha: r.sha.clone(),
            tree: r.tree.clone(),
            prior_sha: r.prior_sha.clone(),
            run_id: id.run_id,
            attempt: id.attempt,
            policy_sha256: r.policy_sha256.clone(),
            issued_at: now(),
            verdict,
            rust_sha256,
            web_sha256,
        };
        let binding = evidence.preparation.as_deref();
        let signature = hex::encode(key.sign(&Self::signing_bytes(&payload, binding)?).as_ref());
        let receipt = Self { payload, signature };
        receipt.verify_preparation(key.public_key().as_ref(), id, require_artifacts, binding)?;
        Ok(receipt)
    }

    #[cfg(test)]
    pub fn verify(
        &self,
        public: &[u8],
        expected: &Identity,
        require_artifacts: bool,
    ) -> Result<()> {
        self.verify_preparation(public, expected, require_artifacts, None)
    }

    pub fn verify_with_keys(
        &self,
        active: Option<&[u8]>,
        legacy: &[LegacyPubkey],
        expected: &Identity,
        require_artifacts: bool,
        binding: Option<&str>,
    ) -> Result<VerifiedWith> {
        let mut last_err = None;
        if let Some(public) = active {
            match self.verify_preparation(public, expected, require_artifacts, binding) {
                Ok(()) => return Ok(VerifiedWith::Active),
                Err(err) => last_err = Some(err),
            }
        }
        if self.payload.version == 1 && binding.is_none() {
            for key in legacy {
                match self.verify_preparation(&key.bytes, expected, require_artifacts, None) {
                    Ok(()) => return Ok(VerifiedWith::Legacy(key.path.clone())),
                    Err(err) => {
                        if last_err.is_none() {
                            last_err = Some(err);
                        }
                    }
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => bail!("no trusted public key available to verify receipt"),
        }
    }

    pub(crate) fn verify_preparation(
        &self,
        public: &[u8],
        expected: &Identity,
        require_artifacts: bool,
        binding: Option<&str>,
    ) -> Result<()> {
        let p = &self.payload;
        ensure!(
            lower_hex(&self.signature, 128),
            "invalid signature encoding"
        );
        UnparsedPublicKey::new(&ED25519, public)
            .verify(
                &Self::signing_bytes(p, binding)?,
                &hex::decode(&self.signature)?,
            )
            .map_err(|_| anyhow::anyhow!("invalid signature"))?;
        let r = &expected.revision;
        slug(&p.repo)?;
        let version_ok = match p.version {
            1 => {
                p.job_id.is_none()
                    && p.runner_binary_sha256.is_none()
                    && p.verification_policy_sha256.is_none()
                    && p.gate.is_none()
            }
            2 => {
                p.job_id.is_some_and(|job| job > 0)
                    && p.runner_binary_sha256
                        .as_ref()
                        .is_some_and(|hash| lower_hex(hash, 64))
                    && p.verification_policy_sha256.as_ref() == Some(&p.policy_sha256)
                    && p.gate.as_ref().is_none_or(|gate| {
                        Some(gate.job_id) == p.job_id
                            && (p.verdict != Verdict::Passed
                                || gate.verdict == crate::verdict::Outcome::Passed)
                    })
            }
            _ => false,
        };
        ensure!(
            version_ok
                && p.run_id != 0
                && p.attempt != 0
                && p.issued_at != 0
                && p.issued_at <= now()
                && [&p.sha, &p.tree, &p.prior_sha]
                    .iter()
                    .all(|v| lower_hex(v, 40))
                && lower_hex(&p.policy_sha256, 64)
                && p.git_ref.starts_with("refs/heads/")
                && (p.scope != Scope::Landed
                    || p.git_ref == MAIN
                    || (p.version == 1 && p.git_ref == "refs/heads/master")),
            "malformed receipt"
        );
        ensure!(
            p.repo == r.repo
                && p.scope == r.scope
                && p.git_ref == r.git_ref
                && p.sha == r.sha
                && p.tree == r.tree
                && p.prior_sha == r.prior_sha
                && p.run_id == expected.run_id
                && p.attempt == expected.attempt
                && p.policy_sha256 == r.policy_sha256,
            "stale or mismatched receipt"
        );
        let required =
            p.verdict == Verdict::Passed && p.scope == Scope::Landed && require_artifacts;
        for value in [&p.rust_sha256, &p.web_sha256] {
            ensure!(
                match value {
                    Some(s) => required && lower_hex(s, 64),
                    None => !required,
                },
                "invalid artifact digest"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prior_version_signatures_preserve_exact_payload_bytes() -> Result<()> {
        let key = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
        let sha = "a".repeat(40);
        let tree = "b".repeat(40);
        let prior = "c".repeat(40);
        let policy = "d".repeat(64);
        let raw = format!(
            r#"{{"version":1,"repo":"example","scope":"landed","git_ref":"refs/heads/main","sha":"{sha}","tree":"{tree}","prior_sha":"{prior}","run_id":1,"attempt":1,"policy_sha256":"{policy}","issued_at":1,"verdict":"passed","rust_sha256":null,"web_sha256":null}}"#
        );
        let signature = hex::encode(key.sign(raw.as_bytes()).as_ref());
        let receipt: Receipt =
            serde_json::from_str(&format!(r#"{{"payload":{raw},"signature":"{signature}"}}"#))?;
        assert_eq!(serde_json::to_string(&receipt.payload)?, raw);
        let id = Identity {
            run_id: 1,
            attempt: 1,
            revision: Revision {
                repo: "example".into(),
                scope: Scope::Landed,
                git_ref: MAIN.into(),
                sha,
                tree,
                prior_sha: prior,
                policy_sha256: policy,
            },
        };
        receipt.verify(key.public_key().as_ref(), &id, false)?;
        let mut injected = receipt;
        injected.payload.runner_binary_sha256 = Some("e".repeat(64));
        assert!(injected
            .verify(key.public_key().as_ref(), &id, false)
            .is_err());
        Ok(())
    }
}
