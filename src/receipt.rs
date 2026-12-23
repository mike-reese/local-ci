use crate::config::{now, root_owned, slug, MAIN};
use anyhow::{ensure, Context, Result};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Deserializer, Serialize};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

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

pub fn load_key(dir: &Path) -> Result<Ed25519KeyPair> {
    let private = dir.join("ci-signer.key");
    let public = dir.join("ci-signer.pub");
    root_owned(&private, false)?;
    root_owned(&public, false)?;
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

    pub fn verify(
        &self,
        public: &[u8],
        expected: &Identity,
        require_artifacts: bool,
    ) -> Result<()> {
        self.verify_preparation(public, expected, require_artifacts, None)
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
                && (p.scope != Scope::Landed || p.git_ref == MAIN),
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
