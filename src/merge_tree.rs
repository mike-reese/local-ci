use crate::config::safe_rel_path;
use crate::receipt::lower_hex;
use crate::vcs::{checked, git_bytes, git_command};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

#[derive(clap::Args)]
pub(crate) struct MergeTree {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long, value_name = "OID")]
    base: String,
    #[arg(long, value_name = "OID")]
    ours: String,
    #[arg(long, value_name = "OID")]
    theirs: String,
    /// Trusted, absolute path to driver policy outside the checkout
    #[arg(long)]
    drivers: Option<PathBuf>,
    /// Directory moved by our side (repeatable)
    #[arg(long, num_args = 2, value_names = ["FROM", "TO"])]
    ours_move: Vec<String>,
    /// Directory moved by their side (repeatable)
    #[arg(long, num_args = 2, value_names = ["FROM", "TO"])]
    theirs_move: Vec<String>,
}

#[derive(Serialize)]
struct Move<'a> {
    side: &'a str,
    from: &'a str,
    to: &'a str,
}

#[derive(Deserialize)]
struct Policy {
    merge: Rules,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Rules {
    driver: BTreeMap<String, Driver>,
    mergiraf: Option<PathBuf>,
    exclude: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Driver {
    command: PathBuf,
}

#[derive(Default)]
struct Stages<'a> {
    mode: &'a str,
    blobs: [&'a str; 3],
}

struct Git {
    scratch: TempDir,
    common: PathBuf,
    checkout: PathBuf,
    width: usize,
}

impl Git {
    fn open(repo: &Path) -> Result<Self> {
        let info = String::from_utf8(git_bytes(
            repo,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--show-object-format",
                "--is-bare-repository",
                "--show-cdup",
                "--git-common-dir",
            ],
        )?)?;
        let mut fields = info.lines();
        let format = fields.next().context("object format")?;
        let width = match format {
            "sha1" => 40,
            "sha256" => 64,
            _ => bail!("unsupported Git object format"),
        };
        let bare: bool = fields.next().context("repository type")?.parse()?;
        let checkout = if bare {
            repo.canonicalize()?
        } else {
            repo.join(fields.next().context("checkout root")?)
                .canonicalize()?
        };
        let common = Path::new(fields.next().context("common Git directory")?).canonicalize()?;
        ensure!(fields.next().is_none(), "unsupported Git directory name");
        let scratch = tempfile::tempdir()?;
        checked(git_command(scratch.path()).args([
            "init",
            "--bare",
            "--template=",
            "--quiet",
            &format!("--object-format={format}"),
        ]))?;
        Ok(Self {
            scratch,
            common,
            checkout,
            width,
        })
    }

    // Share only objects. The source index, refs, attributes and configured Git drivers stay out.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = git_command(self.scratch.path());
        cmd.env("GIT_OBJECT_DIRECTORY", self.common.join("objects"))
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .arg("--literal-pathspecs")
            .args(args);
        cmd
    }

    fn input(&self, args: &[&str], data: &[u8]) -> Result<Vec<u8>> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().unwrap().write_all(data);
        let output = child.wait_with_output()?;
        sent?;
        ensure!(output.status.success(), "git {} failed", args[0]);
        Ok(output.stdout)
    }

    fn validate_commits(&self, oids: [&str; 3]) -> Result<()> {
        ensure!(
            oids.iter().all(|oid| lower_hex(oid, self.width)),
            "expected full lowercase commit OIDs"
        );
        let query = format!("{}\n", oids.join("\n"));
        let types = self.input(
            &["cat-file", "--batch-check=%(objectname) %(objecttype)"],
            query.as_bytes(),
        )?;
        ensure!(
            std::str::from_utf8(&types)?
                .lines()
                .eq(oids.map(|oid| format!("{oid} commit"))),
            "expected three existing commit objects"
        );
        Ok(())
    }

    fn unique_base(&self, opts: &MergeTree) -> Result<bool> {
        let out = self
            .command(&["merge-base", "--all", &opts.ours, &opts.theirs])
            .output()?;
        ensure!(
            matches!(out.status.code(), Some(0 | 1)),
            "git merge-base failed"
        );
        Ok(out.status.success() && String::from_utf8(out.stdout)?.trim_end() == opts.base)
    }

    fn trusted(&self, path: &Path) -> Result<PathBuf> {
        ensure!(
            path.is_absolute(),
            "driver policy and programs must use absolute paths"
        );
        let outside = |p: &Path| !p.starts_with(&self.checkout) && !p.starts_with(&self.common);
        let resolved = path.canonicalize()?;
        ensure!(
            outside(path) && outside(&resolved) && resolved.is_file(),
            "driver policy and programs must be regular files outside the repository"
        );
        Ok(resolved)
    }
}

fn moves<'a>(side: &'a str, pairs: &'a [String]) -> Result<Vec<Move<'a>>> {
    let (moves, _) = pairs.as_chunks::<2>();
    moves
        .iter()
        .map(|[from, to]| {
            let from = from.trim_end_matches('/');
            let to = to.trim_end_matches('/');
            safe_rel_path(from)?;
            safe_rel_path(to)?;
            ensure!(from != to, "expected different move prefixes");
            Ok(Move { side, from, to })
        })
        .collect()
}

fn overlaps(repo: &Git, opts: &MergeTree, moves: &[Move<'_>]) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for (side, sibling) in [("ours", &opts.theirs), ("theirs", &opts.ours)] {
        let prefixes: Vec<_> = moves
            .iter()
            .filter(|m| m.side == side)
            .map(|m| m.from)
            .collect();
        if !prefixes.is_empty() {
            let changed = checked(
                repo.command(&[
                    "diff",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    &opts.base,
                    sibling,
                    "--",
                ])
                .args(prefixes),
            )?;
            paths.extend(changed.split_terminator('\0').map(String::from));
        }
    }
    for (i, a) in moves.iter().enumerate() {
        for b in &moves[..i] {
            for first in [a.from, a.to] {
                for second in [b.from, b.to] {
                    if Path::new(first).starts_with(second) || Path::new(second).starts_with(first)
                    {
                        paths.extend([first.to_owned(), second.to_owned()]);
                    }
                }
            }
        }
    }
    Ok(paths)
}

impl MergeTree {
    pub(crate) fn run(self) -> Result<(Value, bool)> {
        let repo = Git::open(&self.repo)?;
        let commits = [self.base.as_str(), self.ours.as_str(), self.theirs.as_str()];
        repo.validate_commits(commits)?;
        let mut intents = moves("ours", &self.ours_move)?;
        intents.extend(moves("theirs", &self.theirs_move)?);
        let mut result = json!({
            "signed": false, "base": self.base, "ours": self.ours, "theirs": self.theirs,
            "structural_move": intents, "paths": [], "policy_sha256": null,
            "route": "neutral", "tree": null, "reason": null
        });
        if !repo.unique_base(&self)? {
            result["reason"] = json!("base is not the unique merge base");
            return Ok((result, false));
        }
        let overlap = overlaps(&repo, &self, &intents)?;
        if !overlap.is_empty() {
            result["paths"] = json!(overlap);
            result["reason"] = json!("structural move overlap");
            return Ok((result, false));
        }
        let out = repo
            .command(&[
                "merge-tree",
                "--write-tree",
                "--merge-base",
                &self.base,
                "-z",
                "--no-messages",
                &self.ours,
                &self.theirs,
            ])
            .output()?;
        ensure!(
            matches!(out.status.code(), Some(0 | 1)),
            "git merge-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        let Some((tree, records)) = std::str::from_utf8(&out.stdout)
            .ok()
            .and_then(|s| s.split_once('\0'))
        else {
            result["reason"] = json!("unsupported merge output or path");
            return Ok((result, false));
        };
        ensure!(lower_hex(tree, repo.width), "invalid tree object");
        if out.status.success() {
            ensure!(records.is_empty(), "unexpected conflict records");
            result["route"] = json!("text");
            result["tree"] = json!(tree);
            return Ok((result, true));
        }
        let paths: BTreeSet<_> = records
            .split_terminator('\0')
            .filter_map(|s| s.split_once('\t').map(|(_, p)| p))
            .collect();
        result["paths"] = json!(paths);
        let resolved = self.resolve(&repo, tree, records, &mut result);
        match resolved {
            Ok(oid) => {
                result["route"] = json!("driver");
                result["tree"] = json!(oid);
                Ok((result, true))
            }
            Err(err) => {
                result["reason"] = json!(err.to_string());
                Ok((result, false))
            }
        }
    }

    fn resolve(&self, repo: &Git, tree: &str, records: &str, result: &mut Value) -> Result<String> {
        let conflicts = parse_conflicts(records, repo.width)?;
        let policy = self.drivers.as_ref().context("no trusted merge drivers")?;
        let raw = fs::read_to_string(repo.trusted(policy)?)?;
        result["policy_sha256"] = json!(hex::encode(Sha256::digest(raw.as_bytes())));
        let rules = toml::from_str::<Policy>(&raw)
            .context("invalid merge policy")?
            .merge;
        let mut commands = BTreeMap::new();
        for &path in conflicts.keys() {
            commands.insert(path, rules.command(repo, path)?);
        }

        // Reject synthetic rename paths and stages that do not match the three input trees.
        let mut args = vec![
            "diff-tree",
            "-r",
            "--raw",
            "--no-renames",
            "--no-abbrev",
            "--no-commit-id",
            "-z",
            "--stdin",
            "--",
        ];
        args.extend(conflicts.keys().copied());
        let pairs = format!(
            "{} {}\n{} {}\n",
            self.ours, self.base, self.theirs, self.base
        );
        let mut expected = String::new();
        for side in [1, 2] {
            for (path, file) in &conflicts {
                expected.push_str(&format!(
                    ":{} {} {} {} M\0{path}\0",
                    file.mode, file.mode, file.blobs[0], file.blobs[side]
                ));
            }
        }
        ensure!(
            repo.input(&args, pairs.as_bytes())? == expected.as_bytes(),
            "conflict stages differ from input paths or modes"
        );
        let mut updates = String::new();
        for (path, mut command) in commands {
            let stages = &conflicts[path];
            let blob = run_driver(repo, &mut command, stages)?;
            updates.push_str(&format!("{} {blob}\t{path}\0", stages.mode));
        }

        // Use only the disposable bare index, starting from Git's clean edits.
        checked(&mut repo.command(&["read-tree", tree]))?;
        repo.input(&["update-index", "-z", "--index-info"], updates.as_bytes())?;
        checked(&mut repo.command(&["write-tree"]))
    }
}

fn parse_conflicts(records: &str, width: usize) -> Result<BTreeMap<&str, Stages<'_>>> {
    let mut conflicts = BTreeMap::<&str, Stages>::new();
    for line in records.split_terminator('\0') {
        let (header, path) = line.split_once('\t').context("invalid stage record")?;
        safe_rel_path(path)?;
        ensure!(
            !path.starts_with('-') && !path.split('/').any(|part| part == ".git"),
            "unsafe driver path"
        );
        let (mode, rest) = header.split_once(' ').context("missing conflict mode")?;
        let (oid, stage) = rest.split_once(' ').context("missing conflict stage")?;
        ensure!(lower_hex(oid, width), "invalid stage OID");
        let file = conflicts.entry(path).or_default();
        ensure!(
            matches!(mode, "100644" | "100755") && (file.mode.is_empty() || file.mode == mode),
            "unsupported conflict type or mode change"
        );
        file.mode = mode;
        let idx = match stage {
            "1" => 0,
            "2" => 1,
            "3" => 2,
            _ => bail!("unknown conflict stage"),
        };
        ensure!(file.blobs[idx].is_empty(), "duplicate conflict stage");
        file.blobs[idx] = oid;
    }
    ensure!(
        !conflicts.is_empty()
            && conflicts
                .values()
                .all(|s| s.blobs.iter().all(|oid| !oid.is_empty())),
        "requires all three stages of a regular file"
    );
    Ok(conflicts)
}

impl Rules {
    fn command(&self, repo: &Git, path: &str) -> Result<Command> {
        let ext = Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        ensure!(
            !matches!(ext.as_str(), "md" | "markdown" | "sql" | "tsv"),
            "excluded conflict type"
        );
        for pattern in &self.exclude {
            ensure!(!excluded(pattern, path)?, "excluded conflict path");
        }
        let mut command = if let Some(driver) = self.driver.get(&ext) {
            let mut cmd = Command::new(repo.trusted(&driver.command)?);
            cmd.arg(path);
            cmd
        } else {
            ensure!(
                matches!(
                    ext.as_str(),
                    "rs" | "ts" | "mts" | "cts" | "tsx" | "json" | "toml" | "py" | "sh" | "bash"
                ),
                "no driver for conflict type"
            );
            let binary = self
                .mergiraf
                .as_ref()
                .context("no configured driver for conflict type")?;
            let mut cmd = Command::new(repo.trusted(binary)?);
            cmd.args([
                "merge",
                "--allow-parse-errors=false",
                &format!("--path-name={path}"),
            ]);
            cmd
        };
        command.env_clear().env("PATH", "/usr/bin:/bin");
        Ok(command)
    }
}

fn excluded(pattern: &str, path: &str) -> Result<bool> {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        safe_rel_path(prefix)?;
        ensure!(!prefix.contains('*'), "invalid directory exclusion");
        return Ok(Path::new(path).starts_with(prefix));
    }
    let name = path.rsplit('/').next().unwrap();
    let pattern = pattern.strip_prefix("**/").unwrap_or(pattern);
    ensure!(
        !pattern.is_empty() && !pattern.contains('/'),
        "invalid filename exclusion"
    );
    match pattern.split_once('*') {
        None => Ok(pattern == name),
        Some((prefix, suffix)) => {
            ensure!(!suffix.contains('*'), "invalid filename wildcard");
            Ok(name
                .strip_prefix(prefix)
                .is_some_and(|s| s.ends_with(suffix)))
        }
    }
}

fn run_driver(repo: &Git, command: &mut Command, stages: &Stages<'_>) -> Result<String> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path().canonicalize()?;
    command.current_dir(&dir).env("HOME", &dir);
    let query = format!("{}\n", stages.blobs.join("\n"));
    let bytes = repo.input(&["cat-file", "--batch=%(objectsize)"], query.as_bytes())?;
    let mut input = bytes.as_slice();
    for name in ["base", "ours", "theirs"] {
        let mut header = String::new();
        input.read_line(&mut header)?;
        let size = header.trim_end().parse()?;
        let (blob, rest) = input
            .split_at_checked(size)
            .context("missing conflict blob")?;
        input = rest
            .strip_prefix(b"\n")
            .context("truncated conflict blob")?;
        ensure!(!blob.contains(&0), "binary conflict blob");
        let file = dir.join(name);
        fs::write(&file, blob)?;
        command.arg(file);
    }
    let output = command.output().context("cannot launch merge driver")?;
    match output.status.code() {
        Some(0) => {
            let raw = repo.input(&["hash-object", "-w", "--stdin"], &output.stdout)?;
            Ok(String::from_utf8(raw)?.trim_end().to_owned())
        }
        Some(1) => bail!("merge driver declined"),
        _ => bail!("merge driver failed"),
    }
}
