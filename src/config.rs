use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::NamedTempFile;

pub const DATA: &str = "/var/lib/local-ci";
pub const ETC: &str = "/etc/local-ci";
pub const SOCKET: &str = "/run/local-ci.sock";
pub const BIN: &str = "/usr/local/lib/local-ci/local-ci";
pub const MAIN: &str = "refs/heads/main";
pub const DEFAULT_BUILDER_USER: &str = "local-ci";
pub const DEFAULT_MERGIRAF_PATH: &str = "/usr/bin/mergiraf";
pub const DEFAULT_MERGE_EXCLUDES: &[&str] =
    &["adapters/schema/**", "data/schema/**", "**/routes*.blood"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustMode {
    Root,
    User,
}

impl TrustMode {
    pub fn current() -> Self {
        if rustix::process::geteuid().is_root() {
            Self::Root
        } else {
            Self::User
        }
    }

    pub fn expected_uid(self) -> u32 {
        match self {
            Self::Root => 0,
            Self::User => rustix::process::geteuid().as_raw(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeLayout {
    pub mode: TrustMode,
    pub data: PathBuf,
    pub etc: PathBuf,
    pub socket: PathBuf,
    pub bin: PathBuf,
}

fn env_abs_path(key: &str) -> Result<Option<PathBuf>> {
    let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(val);
    ensure!(path.is_absolute(), "{key} must be an absolute path");
    Ok(Some(path))
}

impl RuntimeLayout {
    pub fn resolve() -> Result<Self> {
        let mode = TrustMode::current();
        let euid = rustix::process::geteuid().as_raw();
        let data = env_abs_path("LOCAL_CI_DATA_DIR")?.unwrap_or_else(|| PathBuf::from(DATA));
        let etc = match env_abs_path("LOCAL_CI_ETC_DIR")? {
            Some(path) => path,
            None if mode == TrustMode::Root => PathBuf::from(ETC),
            None => match env_abs_path("XDG_CONFIG_HOME")? {
                Some(xdg) => xdg.join("local-ci"),
                None => home()?.join(".config/local-ci"),
            },
        };
        let socket = match env_abs_path("LOCAL_CI_SOCKET")? {
            Some(path) => path,
            None if mode == TrustMode::Root => PathBuf::from(SOCKET),
            None => match env_abs_path("XDG_RUNTIME_DIR")? {
                Some(xdg) => xdg.join("local-ci.sock"),
                None => PathBuf::from(format!("/run/user/{euid}/local-ci.sock")),
            },
        };
        let bin = match env_abs_path("LOCAL_CI_BIN")? {
            Some(path) => path,
            None if mode == TrustMode::Root => PathBuf::from(BIN),
            None => match std::env::current_exe() {
                Ok(exe) => exe,
                Err(_) => home()?.join(".local/bin/local-ci"),
            },
        };
        Ok(Self {
            mode,
            data,
            etc,
            socket,
            bin,
        })
    }

    pub fn expected_uid(&self) -> u32 {
        self.mode.expected_uid()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integrator_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repair_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_cmd: Vec<String>,
    pub repos: BTreeMap<String, Repo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub id: u64,
    pub path: String,
    pub job: String,
}

fn default_noop_prefixes() -> Vec<String> {
    [
        "docs/",
        "scripts/checks/",
        "scripts/dev/",
        ".github/",
        "verification/",
        "content/",
        "pipelines/",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_noop_suffixes() -> Vec<String> {
    vec![".md".to_owned()]
}

fn default_web_prefixes() -> Vec<String> {
    vec!["web/".to_owned()]
}

fn default_web_dist() -> String {
    "web/dist".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRules {
    #[serde(default = "default_noop_prefixes")]
    pub noop_prefixes: Vec<String>,
    #[serde(default = "default_noop_suffixes")]
    pub noop_suffixes: Vec<String>,
    #[serde(default = "default_web_prefixes")]
    pub web_prefixes: Vec<String>,
}

impl Default for DeployRules {
    fn default() -> Self {
        Self {
            noop_prefixes: default_noop_prefixes(),
            noop_suffixes: default_noop_suffixes(),
            web_prefixes: default_web_prefixes(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSpec {
    pub binary: String,
    pub web_archive: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binary_build: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_build: Vec<String>,
    #[serde(default = "default_web_dist")]
    pub web_dist: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_state: Option<PathBuf>,
    #[serde(default)]
    pub rules: DeployRules,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preview_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub production_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rehearse_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
}

impl PublishConfig {
    pub fn has_stage_commands(&self) -> bool {
        !self.build_cmd.is_empty()
            || !self.rehearse_cmd.is_empty()
            || !self.diff_cmd.is_empty()
            || !self.production_cmd.is_empty()
            || !self.release_cmd.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NetworkFetch(Vec<String>);

impl NetworkFetch {
    pub fn argv(&self) -> Result<(&Path, &[String])> {
        let (program, args) = self
            .0
            .split_first()
            .context("empty network_fetch command")?;
        ensure!(
            program.starts_with("/usr/")
                && program
                    .split('/')
                    .skip(1)
                    .all(|part| !matches!(part, "" | "." | ".."))
                && self.0.iter().all(|arg| !arg.contains('\0')),
            "network_fetch needs an absolute helper under /usr"
        );
        Ok((Path::new(program), args))
    }

    pub fn check_helper(&self) -> Result<()> {
        let (program, _) = self.argv()?;
        for parent in program.ancestors().skip(1) {
            root_owned(parent, true)?;
        }
        root_owned(program, false)?;
        ensure!(
            program.metadata()?.mode() & 0o111 != 0,
            "network_fetch helper is not executable"
        );
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeDriver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
}

impl MergeDriver {
    pub fn program_and_args(&self) -> Result<(&Path, &[String])> {
        match (&self.command, self.argv.split_first()) {
            (Some(cmd), None) => {
                ensure!(
                    cmd.is_absolute() && !cmd.as_os_str().is_empty(),
                    "merge driver command must be an absolute path"
                );
                Ok((cmd.as_path(), &[]))
            }
            (None, Some((prog, rest))) => {
                ensure!(
                    !prog.is_empty()
                        && Path::new(prog).is_absolute()
                        && self.argv.iter().all(|a| !a.contains('\0')),
                    "merge driver argv[0] must be an absolute path without NUL bytes"
                );
                Ok((Path::new(prog), rest))
            }
            (Some(_), Some(_)) => {
                anyhow::bail!("merge driver must specify either command or argv, not both")
            }
            (None, None) => {
                anyhow::bail!("merge driver must specify either command or non-empty argv")
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.program_and_args().map(|_| ())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MergeConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub driver: BTreeMap<String, MergeDriver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mergiraf: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub auto_mergiraf: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

impl Default for MergeConfig {
    fn default() -> Self {
        Self {
            driver: BTreeMap::new(),
            mergiraf: None,
            auto_mergiraf: true,
            exclude: Vec::new(),
        }
    }
}

impl MergeConfig {
    pub fn validate(&self) -> Result<()> {
        for (ext, driver) in &self.driver {
            ensure!(
                !ext.is_empty()
                    && ext
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "invalid merge driver extension {ext:?}"
            );
            driver.validate()?;
        }
        if let Some(mergiraf) = &self.mergiraf {
            ensure!(
                mergiraf.is_absolute(),
                "merge.mergiraf must be an absolute path"
            );
        }
        Ok(())
    }

    pub fn effective_mergiraf(&self) -> Option<&Path> {
        if let Some(path) = &self.mergiraf {
            return Some(path.as_path());
        }
        if self.auto_mergiraf {
            let default = Path::new(DEFAULT_MERGIRAF_PATH);
            if default.is_file() {
                return Some(default);
            }
        }
        None
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<Workflow>,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review_steps: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pnpm: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incremental: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_fetch: Option<NetworkFetch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<crate::verdict::Verification>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<PublishConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_worktree_create: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_landed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_deployed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge: Option<MergeConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integrator_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repair_cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_cmd: Vec<String>,
}

impl Repo {
    pub fn requires_sealed_artifacts(&self, scope: crate::receipt::Scope) -> bool {
        scope == crate::receipt::Scope::Landed && self.artifacts.is_some()
    }
}

pub fn slug(s: &str) -> Result<()> {
    ensure!(
        s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
        "invalid repository name"
    );
    Ok(())
}

pub(crate) fn safe_rel_path(raw: &str) -> Result<()> {
    let p = Path::new(raw);
    ensure!(
        !raw.is_empty()
            && !p.is_absolute()
            && p.components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
        "invalid relative path {raw}"
    );
    Ok(())
}

pub fn default_source_root() -> Result<PathBuf> {
    if let Some(root) = std::env::var_os("LOCAL_CI_SOURCE_ROOT").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(root));
    }
    Ok(home()?.join("code"))
}

pub fn builder_user_name() -> String {
    std::env::var("LOCAL_CI_BUILDER_USER")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BUILDER_USER.to_owned())
}

impl Registry {
    pub fn resolved_source_root(&self) -> Result<PathBuf> {
        if let Some(root) = &self.source_root {
            return Ok(root.clone());
        }
        default_source_root()
    }

    pub fn resolved_owner_user(&self) -> Result<String> {
        if let Some(user) = &self.owner_user {
            ensure!(!user.trim().is_empty(), "empty owner_user");
            return Ok(user.clone());
        }
        if let Ok(user) = std::env::var("LOCAL_CI_OWNER_USER") {
            if !user.trim().is_empty() {
                return Ok(user);
            }
        }
        anyhow::bail!("missing owner_user in repos.toml or LOCAL_CI_OWNER_USER")
    }

    pub fn resolved_builder_user(&self) -> String {
        self.builder_user
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(builder_user_name)
    }

    pub fn resolve_accounts(&self, mode: TrustMode) -> Result<(u32, u32)> {
        match mode {
            TrustMode::Root => {
                let owner = uid(&self.resolved_owner_user()?)?;
                let builder = uid(&self.resolved_builder_user())?;
                ensure!(owner != builder, "builder must not be owner");
                Ok((owner, builder))
            }
            TrustMode::User => {
                let euid = rustix::process::geteuid().as_raw();
                let owner = match self.owner_user.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(user) => uid(user)?,
                    None => match std::env::var("LOCAL_CI_OWNER_USER")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                    {
                        Some(user) => uid(&user)?,
                        None => euid,
                    },
                };
                let builder = match self
                    .builder_user
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(user) => uid(user)?,
                    None => match std::env::var("LOCAL_CI_BUILDER_USER")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                    {
                        Some(user) => uid(&user)?,
                        None => euid,
                    },
                };
                ensure!(
                    owner == euid && builder == euid,
                    "user-mode owner and builder must match current uid ({euid})"
                );
                Ok((owner, builder))
            }
        }
    }

    pub fn check_sources(&self, root: &Path) -> Result<()> {
        for repo in self.repos.values() {
            ensure!(
                repo.path.starts_with(root)
                    && repo.path.canonicalize()? == repo.path
                    && repo.path.join(".git").symlink_metadata()?.is_dir(),
                "register a primary checkout visible under {}",
                root.display()
            );
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
        let mut registry: toml::Table = toml::from_str(&text)?;
        // Accept only the retired settings from older registries. They never
        // enter a worker request, a policy hash or a rewritten registry.
        if let Some(socket) = registry.remove("broker_socket") {
            ensure!(
                socket.as_str().is_some_and(|s| Path::new(s).is_absolute()),
                "broker_socket must be an absolute path"
            );
        }
        if let Some(repos) = registry
            .get_mut("repos")
            .and_then(toml::Value::as_table_mut)
        {
            for repo in repos
                .iter_mut()
                .filter_map(|(_, value)| value.as_table_mut())
            {
                for key in ["threads", "memory_mib"] {
                    if let Some(value) = repo.remove(key) {
                        ensure!(value.as_integer().is_some_and(|n| n >= 0), "invalid {key}");
                    }
                }
            }
        }
        let cfg: Self = registry.try_into()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(root) = &self.source_root {
            ensure!(root.is_absolute(), "source_root must be an absolute path");
        }
        for (hook_name, argv) in [
            ("integrator_cmd", &self.integrator_cmd),
            ("repair_cmd", &self.repair_cmd),
            ("alert_cmd", &self.alert_cmd),
        ] {
            if !argv.is_empty() {
                ensure!(
                    argv.first().is_some_and(|s| !s.is_empty())
                        && argv.iter().all(|a| !a.contains('\0')),
                    "invalid global {hook_name}"
                );
            }
        }
        for (name, repo) in &self.repos {
            slug(name)?;
            ensure!(
                repo.path.is_absolute(),
                "expected an absolute path for {name}"
            );
            if let Some(workflow) = &repo.workflow {
                ensure!(
                    workflow.id > 0
                        && !workflow.job.trim().is_empty()
                        && !workflow.path.trim().is_empty(),
                    "invalid policy identity"
                );
            }
            if let Some(remote) = &repo.github {
                let (owner, short) = remote
                    .split_once('/')
                    .context("expected owner/repository")?;
                slug(owner)?;
                slug(short)?;
            }
            if let Some(fetch) = &repo.network_fetch {
                fetch.argv()?;
            }
            if let Some(verification) = &repo.verification {
                verification.validate()?;
            }
            let has_check = repo.check.first().is_some_and(|s| !s.is_empty());
            let has_steps = !repo.steps.is_empty()
                && repo
                    .steps
                    .iter()
                    .all(|step| step.first().is_some_and(|s| !s.is_empty()));
            ensure!(has_check || has_steps, "missing check command for {name}");
            ensure!(
                repo.review_steps
                    .iter()
                    .all(|step| step.first().is_some_and(|s| !s.is_empty())),
                "empty review step for {name}"
            );
            if let Some(artifacts) = &repo.artifacts {
                slug(&artifacts.binary)?;
                slug(&artifacts.web_archive)?;
                ensure!(
                    artifacts.binary != artifacts.web_archive,
                    "artifact names must be distinct"
                );
                safe_rel_path(&artifacts.web_dist)?;
                if let Some(out) = &artifacts.binary_output {
                    safe_rel_path(out)?;
                }
            }
            if let Some(publish) = &repo.publish {
                ensure!(
                    !publish.dirs.is_empty() || publish.has_stage_commands(),
                    "publish requires at least one dir or release stage command"
                );
                for dir in &publish.dirs {
                    safe_rel_path(dir)?;
                }
                for file in &publish.required_files {
                    safe_rel_path(file)?;
                }
                for (cmd_name, argv) in [
                    ("preview_cmd", &publish.preview_cmd),
                    ("production_cmd", &publish.production_cmd),
                    ("build_cmd", &publish.build_cmd),
                    ("rehearse_cmd", &publish.rehearse_cmd),
                    ("diff_cmd", &publish.diff_cmd),
                    ("release_cmd", &publish.release_cmd),
                ] {
                    if !argv.is_empty() {
                        ensure!(
                            argv.first().is_some_and(|s| !s.is_empty())
                                && argv.iter().all(|a| !a.contains('\0')),
                            "invalid publish.{cmd_name} for {name}"
                        );
                    }
                }
            }
            if let Some(merge) = &repo.merge {
                merge.validate()?;
            }
            for (hook_name, argv) in [
                ("on_worktree_create", &repo.on_worktree_create),
                ("on_landed", &repo.on_landed),
                ("on_deployed", &repo.on_deployed),
                ("integrator_cmd", &repo.integrator_cmd),
                ("repair_cmd", &repo.repair_cmd),
                ("alert_cmd", &repo.alert_cmd),
            ] {
                if !argv.is_empty() {
                    ensure!(
                        argv.first().is_some_and(|s| !s.is_empty())
                            && argv.iter().all(|a| !a.contains('\0')),
                        "invalid {hook_name} hook for {name}"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn repo(&self, name: &str) -> Result<&Repo> {
        self.repos
            .get(name)
            .with_context(|| format!("{name} is not registered"))
    }

    pub fn effective_integrator_cmd<'a>(&'a self, repo: &'a Repo) -> &'a [String] {
        if !repo.integrator_cmd.is_empty() {
            &repo.integrator_cmd
        } else {
            &self.integrator_cmd
        }
    }

    pub fn effective_repair_cmd<'a>(&'a self, repo: &'a Repo) -> &'a [String] {
        if !repo.repair_cmd.is_empty() {
            &repo.repair_cmd
        } else {
            &self.repair_cmd
        }
    }

    pub fn effective_alert_cmd<'a>(&'a self, repo: &'a Repo) -> &'a [String] {
        if !repo.alert_cmd.is_empty() {
            &repo.alert_cmd
        } else {
            &self.alert_cmd
        }
    }

    pub fn resolve(&self, raw: &str) -> Result<(&str, &Repo)> {
        if let Some((name, repo)) = self.repos.get_key_value(raw) {
            return Ok((name, repo));
        }
        let common = crate::vcs::git(
            Path::new(raw),
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )?;
        let base = Path::new(&common).canonicalize()?;
        self.repos
            .iter()
            .find(|(_, r)| r.path.join(".git").canonicalize().is_ok_and(|p| p == base))
            .map(|(name, repo)| (name.as_str(), repo))
            .context("unregistered checkout")
    }
}

pub fn home() -> Result<PathBuf> {
    Ok(std::env::var_os("HOME").context("HOME unset")?.into())
}

pub fn trusted_owned(path: &Path, directory: bool, expected_uid: u32) -> Result<()> {
    let meta = path
        .symlink_metadata()
        .with_context(|| path.display().to_string())?;
    ensure!(
        meta.uid() == expected_uid
            && meta.mode() & 0o022 == 0
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        "untrusted owner, type or permissions on {}",
        path.display()
    );
    Ok(())
}

pub fn trusted_ancestor(path: &Path, expected_uid: u32) -> Result<()> {
    let meta = path
        .symlink_metadata()
        .with_context(|| path.display().to_string())?;
    ensure!(
        (meta.uid() == expected_uid || meta.uid() == 0)
            && meta.mode() & 0o022 == 0
            && meta.is_dir(),
        "untrusted ancestor directory {}",
        path.display()
    );
    Ok(())
}

pub fn root_owned(path: &Path, directory: bool) -> Result<()> {
    trusted_owned(path, directory, 0)
}

pub fn chown_if_needed(path: &Path, target_uid: u32) -> Result<()> {
    if target_uid != rustix::process::geteuid().as_raw() {
        std::os::unix::fs::chown(path, Some(target_uid), None)?;
    }
    Ok(())
}

pub fn lchown_if_needed(path: &Path, target_uid: u32) -> Result<()> {
    if target_uid != rustix::process::geteuid().as_raw() {
        std::os::unix::fs::lchown(path, Some(target_uid), None)?;
    }
    Ok(())
}

pub fn uid(user: &str) -> Result<u32> {
    let result = Command::new("/usr/bin/id").args(["-u", user]).output()?;
    ensure!(result.status.success(), "missing account {user}");
    let id: u32 = std::str::from_utf8(&result.stdout)?.trim().parse()?;
    ensure!(id != 0, "refusing root as {user}");
    Ok(id)
}

fn staged(path: &Path, data: &[u8], mode: u32) -> Result<(NamedTempFile, File)> {
    let dir = path.parent().context("missing parent")?;
    fs::create_dir_all(dir)?;
    let mut file = NamedTempFile::new_in(dir)?;
    file.write_all(data)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.as_file().sync_all()?;
    Ok((file, File::open(dir)?))
}

pub fn atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let (file, dir) = staged(path, data, mode)?;
    file.persist(path)?;
    dir.sync_all()?;
    Ok(())
}

pub fn publish_evidence(path: &Path, data: &[u8]) -> Result<()> {
    let (file, dir) = staged(path, data, 0o600)?;
    file.persist_noclobber(path)?;
    dir.sync_all()?;
    Ok(())
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(
        &fs::read(path).with_context(|| path.display().to_string())?,
    )?)
}

pub fn digest(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn hash_file(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub fn run_declarative_hook(
    hook_name: &str,
    argv: &[String],
    cwd: &Path,
    env: &[(&str, String)],
) -> Result<()> {
    let Some((program, args)) = argv.split_first() else {
        return Ok(());
    };
    ensure!(!program.is_empty(), "empty {hook_name} command");
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(cwd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .with_context(|| format!("running {hook_name} hook {program}"))?;
    ensure!(
        out.status.success(),
        "{hook_name} hook {program} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}
