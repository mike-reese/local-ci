use local_ci::config::{ArtifactSpec, DeployRules, Registry, Repo, TrustMode, MAIN};
use local_ci::engine::{
    plane1_scope_unit_name, plane1_slice_argv, plane2_slice_argv, Engine, MonotoneRepairTracker,
    RepairProgress, LAND_SLICE,
};
use local_ci::gc;
use local_ci::land::{
    self, advance_release, mark_landed, LandCancelArgs, LandSubmitArgs, ReleaseAdvance,
};
use local_ci::receipt::{
    verify_plane2_authorization, Evidence, Identity, Plane2Authorization, Receipt, Revision, Scope,
    Verdict, VerifiedWith,
};
use local_ci::store::{LeaseState, Plane1State, Plane2State, Store};
use local_ci::wt::{self, WtGcArgs, WtNewArgs};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use walkdir::WalkDir;

const CI_BIN: &str = env!("CARGO_BIN_EXE_local-ci");
static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, val: &Path) -> Self {
        let prev = std::env::var_os(key);
        std::env::set_var(key, val);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/git")
        .env("GIT_AUTHOR_NAME", "Acme Dev")
        .env("GIT_AUTHOR_EMAIL", "dev@acme.example")
        .env("GIT_COMMITTER_NAME", "Acme Dev")
        .env("GIT_COMMITTER_EMAIL", "dev@acme.example")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_synthetic_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "# acme-widget\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial commit"]);
    git(dir, &["rev-parse", "HEAD"])
}

fn make_registry(name: &str, repo_path: PathBuf, plane2: bool) -> Registry {
    let mut repos = BTreeMap::new();
    repos.insert(
        name.to_owned(),
        Repo {
            workflow: None,
            path: repo_path,
            github: None,
            check: vec!["/usr/bin/true".into()],
            review: vec![],
            steps: vec![],
            review_steps: vec![],
            max_bytes: None,
            pnpm: false,
            incremental: false,
            network_fetch: None,
            verification: None,
            env: BTreeMap::new(),
            artifacts: if plane2 {
                Some(ArtifactSpec {
                    binary: "widget".into(),
                    web_archive: "web.tar".into(),
                    binary_build: vec![],
                    binary_output: None,
                    version_prefix: None,
                    web_build: vec![],
                    web_dist: "web/dist".into(),
                    deploy_state: None,
                    rules: DeployRules::default(),
                })
            } else {
                None
            },
            publish: None,
            on_worktree_create: vec![],
            on_landed: vec![],
            on_deployed: vec![],
            merge: None,
            integrator_cmd: vec![],
            repair_cmd: vec![],
            alert_cmd: vec![],
        },
    );
    Registry {
        source_root: None,
        owner_user: None,
        builder_user: None,
        integrator_cmd: vec![],
        repair_cmd: vec![],
        alert_cmd: vec![],
        repos,
    }
}

/// Strips `#[cfg(test)]` items from Rust source while respecting comments and strings
/// so production-code property scans never trip on unit-test fixtures.
fn strip_cfg_test_items(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // Line comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        // Block comment (nested)
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i = skip_block_comment(bytes, i);
            out.push_str(&src[start..i]);
            continue;
        }
        // Raw string literal r#"..."#
        if let Some(end) = match_raw_string(bytes, i) {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        // Regular string literal
        if bytes[i] == b'"' {
            let start = i;
            i = skip_quoted(bytes, i, b'"');
            out.push_str(&src[start..i]);
            continue;
        }
        // Check for #[cfg(test)] attribute
        if src[i..].starts_with("#[cfg(test)]") {
            let mut j = i + "#[cfg(test)]".len();
            // Skip whitespace, comments, and additional attributes on the same item
            loop {
                j = skip_ws_and_comments(bytes, j);
                if j + 1 < len && bytes[j] == b'#' && bytes[j + 1] == b'[' {
                    j = skip_balanced(bytes, j + 1, b'[', b']');
                    continue;
                }
                break;
            }
            // Advance to either item body `{ ... }` or item terminator `;`
            while j < len {
                j = skip_ws_and_comments(bytes, j);
                if j >= len {
                    break;
                }
                if let Some(end) = match_raw_string(bytes, j) {
                    j = end;
                } else if bytes[j] == b'"' {
                    j = skip_quoted(bytes, j, b'"');
                } else if bytes[j] == b'{' {
                    j = skip_balanced(bytes, j, b'{', b'}');
                    break;
                } else if bytes[j] == b';' {
                    j += 1;
                    break;
                } else {
                    j += 1;
                }
            }
            // Preserve newlines so reported line numbers stay accurate
            for &b in &bytes[i..j] {
                if b == b'\n' {
                    out.push('\n');
                }
            }
            i = j;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    let mut depth = 0usize;
    while i < len {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                break;
            }
        } else {
            i += 1;
        }
    }
    i
}

fn skip_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    let len = bytes.len();
    i += 1;
    while i < len {
        if bytes[i] == b'\\' {
            i = (i + 2).min(len);
        } else if bytes[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    len
}

fn match_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let mut j = i;
    if j < len && bytes[j] == b'b' {
        j += 1;
    }
    if j >= len || bytes[j] != b'r' {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= len || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    while j < len {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0;
            while matched < hashes && k < len && bytes[k] == b'#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return Some(k);
            }
        }
        j += 1;
    }
    Some(len)
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
        } else {
            break;
        }
    }
    i
}

fn skip_balanced(bytes: &[u8], mut i: usize, open: u8, close: u8) -> usize {
    let len = bytes.len();
    let mut depth = 0usize;
    while i < len {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
        } else if let Some(end) = match_raw_string(bytes, i) {
            i = end;
        } else if bytes[i] == b'"' {
            i = skip_quoted(bytes, i, b'"');
        } else if bytes[i] == b'\'' {
            // Skip char literal like `'{'` or `'\''` without confusing lifetimes `'a`
            if i + 2 < len && bytes[i + 1] == b'\\' && i + 3 < len && bytes[i + 3] == b'\'' {
                i += 4;
            } else if i + 2 < len && bytes[i + 2] == b'\'' {
                i += 3;
            } else {
                i += 1;
            }
        } else if bytes[i] == open {
            depth += 1;
            i += 1;
        } else if bytes[i] == close {
            depth -= 1;
            i += 1;
            if depth == 0 {
                break;
            }
        } else {
            i += 1;
        }
    }
    i
}

fn production_rust_sources() -> Vec<(PathBuf, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    for entry in WalkDir::new(&root).into_iter().filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = path.strip_prefix(&root).unwrap();
        let rel_str = rel.to_string_lossy();
        // Exclude `#[cfg(test)] mod tests;` backing files under `src/engine/tests*`.
        if rel_str == "engine/tests.rs" || rel_str.starts_with("engine/tests/") {
            continue;
        }
        let raw = fs::read_to_string(path).unwrap();
        files.push((rel.to_path_buf(), strip_cfg_test_items(&raw)));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !files.is_empty(),
        "expected production Rust sources under src/"
    );
    files
}

// ---------------------------------------------------------------------------
// 1. Repo- and language-agnostic contract (B-06, RA-01)
// ---------------------------------------------------------------------------

#[test]
fn repo_and_language_agnostic_contract() {
    // Behavioral check: run real `local-ci direct` and `local-ci merge-tree`
    // against a synthetic unrelated repository with declarative `local-ci.toml`.
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("acme-widget");
    let base = init_synthetic_repo(&repo);

    let workflow = r#"
[[step]]
name = "Check marker"
argv = ["/usr/bin/test", "-f", "README.md"]

[[step]]
name = "Emit synthetic output"
argv = ["/usr/bin/printf", "acme-ok\n"]
"#;
    fs::write(repo.join("local-ci.toml"), workflow).unwrap();

    let direct_out = Command::new(CI_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "direct",
            "--repo",
            repo.to_str().unwrap(),
            "--workflow",
            "local-ci.toml",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        direct_out.status.code(),
        Some(0),
        "direct failed: {direct_out:?}"
    );
    let direct_json: Value = serde_json::from_slice(&direct_out.stdout).unwrap();
    assert_eq!(direct_json["ok"], true);
    assert_eq!(direct_json["signed"], false);
    assert_eq!(
        direct_json["workflow"]["steps"].as_array().unwrap().len(),
        2
    );

    // Disjoint branches in the same synthetic repo
    git(&repo, &["checkout", "-b", "feat-alpha", &base]);
    fs::write(repo.join("alpha.txt"), "alpha\n").unwrap();
    git(&repo, &["add", "alpha.txt"]);
    git(&repo, &["commit", "-m", "add alpha"]);
    let ours = git(&repo, &["rev-parse", "HEAD"]);

    git(&repo, &["checkout", "-b", "feat-beta", &base]);
    fs::write(repo.join("beta.txt"), "beta\n").unwrap();
    git(&repo, &["add", "beta.txt"]);
    git(&repo, &["commit", "-m", "add beta"]);
    let theirs = git(&repo, &["rev-parse", "HEAD"]);

    let mt_out = Command::new(CI_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "merge-tree",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base,
            "--ours",
            &ours,
            "--theirs",
            &theirs,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mt_out.status.code(),
        Some(0),
        "merge-tree failed: {mt_out:?}"
    );
    let mt_json: Value = serde_json::from_slice(&mt_out.stdout).unwrap();
    assert_eq!(mt_json["route"], "text");
    assert!(mt_json["tree"].as_str().is_some_and(|t| t.len() == 40));

    // Property check: zero hardcoded personal/business repo names in production src/.
    let forbidden_names = ["choose-greatness", "subconscious-gtm", "lifeos", "pstack"];
    let mut violations = Vec::new();
    for (rel, prod_code) in production_rust_sources() {
        for (idx, line) in prod_code.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            for token in forbidden_names {
                if lower.contains(token) {
                    violations.push(format!(
                        "src/{}:{}: forbidden repo token '{}' -> {}",
                        rel.display(),
                        idx + 1,
                        token,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "production code must stay repo-agnostic (B-06/RA-01):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// 2. Zero hardcoded resource/concurrency/cache caps (B-01, AP-06, P2-02)
// ---------------------------------------------------------------------------

#[test]
fn zero_hardcoded_caps_and_monotone_repair_termination() {
    let forbidden_caps = [
        "CPUQuota",
        "MemoryHigh",
        "CARGO_BUILD_JOBS=",
        "BLOOD_JOBS=",
        "GTM_VERIFY_NO_CACHE",
        "gtm-compute-broker",
        "WIP_CAP",
        "sccache",
    ];
    let mut violations = Vec::new();
    for (rel, prod_code) in production_rust_sources() {
        for (idx, line) in prod_code.lines().enumerate() {
            for token in forbidden_caps {
                if line.contains(token) {
                    violations.push(format!(
                        "src/{}:{}: forbidden static cap/legacy token '{}' -> {}",
                        rel.display(),
                        idx + 1,
                        token,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "production code must contain zero legacy static caps (B-01/AP-06/P2-02):\n{}",
        violations.join("\n")
    );

    // Behavioral check on MonotoneRepairTracker: strict proper-subset shrinking + cycle detection.
    let set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_owned()).collect() };

    // Strictly shrinking chain terminates in Passed.
    let mut tracker = MonotoneRepairTracker::new(4);
    assert_eq!(
        tracker.record_fail_set(set(&["e1", "e2", "e3"])),
        RepairProgress::Improved { remaining: 3 }
    );
    assert_eq!(
        tracker.record_fail_set(set(&["e1", "e3"])),
        RepairProgress::Improved { remaining: 2 }
    );
    assert_eq!(
        tracker.record_fail_set(set(&["e3"])),
        RepairProgress::Improved { remaining: 1 }
    );
    assert_eq!(tracker.record_fail_set(set(&[])), RepairProgress::Passed);

    // Non-shrinking (disjoint replacement of equal size) is rejected.
    let mut non_mono = MonotoneRepairTracker::new(4);
    assert_eq!(
        non_mono.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::Improved { remaining: 2 }
    );
    assert_eq!(
        non_mono.record_fail_set(set(&["e1", "e9"])),
        RepairProgress::StalledNonMonotone
    );

    // Superset regression is rejected.
    let mut superset = MonotoneRepairTracker::new(4);
    assert_eq!(
        superset.record_fail_set(set(&["e1"])),
        RepairProgress::Improved { remaining: 1 }
    );
    assert_eq!(
        superset.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::StalledNonMonotone
    );

    // Oscillating / previously seen set triggers StalledCycle.
    let mut cycle = MonotoneRepairTracker::new(4);
    assert_eq!(
        cycle.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::Improved { remaining: 2 }
    );
    assert_eq!(
        cycle.record_fail_set(set(&["e1"])),
        RepairProgress::Improved { remaining: 1 }
    );
    assert_eq!(
        cycle.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::StalledCycle
    );

    // Exhaustion bound caps repairs even when each step strictly shrinks.
    let mut bounded = MonotoneRepairTracker::new(1);
    assert_eq!(
        bounded.record_fail_set(set(&["a", "b", "c"])),
        RepairProgress::Improved { remaining: 3 }
    );
    assert_eq!(
        bounded.record_fail_set(set(&["a", "b"])),
        RepairProgress::Improved { remaining: 2 }
    );
    assert_eq!(
        bounded.record_fail_set(set(&["a"])),
        RepairProgress::Exhausted
    );
}

// ---------------------------------------------------------------------------
// 3. Disjoint-first bare git merge-tree & structural move safety (P1-04, M-08, WT-02)
// ---------------------------------------------------------------------------

#[test]
fn disjoint_merge_tree_structural_move_and_fail_closed_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("merge-repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    fs::create_dir_all(repo.join("old")).unwrap();
    fs::write(repo.join("old/sibling.txt"), "v0\n").unwrap();
    fs::write(repo.join("schema.sql"), "CREATE TABLE t (id INT);\n").unwrap();
    fs::write(repo.join("notes.md"), "# Notes\nbase\n").unwrap();
    fs::write(repo.join("metrics.tsv"), "k\tv\nbase\t1\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);

    // Disjoint branches
    git(&repo, &["checkout", "-b", "ours-disjoint", &base]);
    fs::write(repo.join("left.txt"), "left\n").unwrap();
    git(&repo, &["add", "left.txt"]);
    git(&repo, &["commit", "-m", "left"]);
    let ours_disjoint = git(&repo, &["rev-parse", "HEAD"]);

    git(&repo, &["checkout", "-b", "theirs-disjoint", &base]);
    fs::write(repo.join("right.txt"), "right\n").unwrap();
    git(&repo, &["add", "right.txt"]);
    git(&repo, &["commit", "-m", "right"]);
    let theirs_disjoint = git(&repo, &["rev-parse", "HEAD"]);

    git(&repo, &["checkout", "main"]);
    let wt_before = git(&repo, &["worktree", "list", "--porcelain"]);
    let refs_before = git(&repo, &["show-ref"]);
    let head_before = git(&repo, &["rev-parse", "HEAD"]);
    let index_before = git(&repo, &["ls-files", "-s"]);

    let out = Command::new(CI_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "merge-tree",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base,
            "--ours",
            &ours_disjoint,
            "--theirs",
            &theirs_disjoint,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["route"], "text");
    assert_eq!(val["signed"], false);
    assert!(val["tree"].as_str().is_some_and(|t| t.len() == 40));
    assert_eq!(git(&repo, &["worktree", "list", "--porcelain"]), wt_before);
    assert_eq!(git(&repo, &["show-ref"]), refs_before);
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), head_before);
    assert_eq!(git(&repo, &["ls-files", "-s"]), index_before);

    // Structural move overlap: --ours-move old/ new/ while theirs edits old/sibling.txt
    git(&repo, &["checkout", "-b", "theirs-old-edit", &base]);
    fs::write(repo.join("old/sibling.txt"), "v1-sibling\n").unwrap();
    git(&repo, &["add", "old/sibling.txt"]);
    git(&repo, &["commit", "-m", "edit old/sibling.txt"]);
    let theirs_old_edit = git(&repo, &["rev-parse", "HEAD"]);

    let move_out = Command::new(CI_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "merge-tree",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base,
            "--ours",
            &ours_disjoint,
            "--theirs",
            &theirs_old_edit,
            "--ours-move",
            "old/",
            "new/",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(move_out.status.code(), Some(1), "{move_out:?}");
    let move_val: Value = serde_json::from_slice(&move_out.stdout).unwrap();
    assert_eq!(move_val["route"], "neutral");
    assert!(move_val["tree"].is_null());
    assert_eq!(move_val["reason"], "structural move overlap");
    let paths: Vec<&str> = move_val["paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(paths.contains(&"old/sibling.txt"), "{move_val}");

    // External trusted driver policy attempting to claim .sql, .md, .tsv still fails closed.
    let policy_dir = tempfile::tempdir().unwrap();
    let driver_script = policy_dir.path().join("accept-driver.sh");
    fs::write(&driver_script, "#!/usr/bin/env sh\ncat \"$3\"\n").unwrap();
    fs::set_permissions(&driver_script, fs::Permissions::from_mode(0o755)).unwrap();
    let policy_file = policy_dir.path().join("drivers.toml");
    fs::write(
        &policy_file,
        format!(
            "[merge.driver.sql]\ncommand = \"{}\"\n[merge.driver.md]\ncommand = \"{}\"\n[merge.driver.tsv]\ncommand = \"{}\"\n",
            driver_script.display(),
            driver_script.display(),
            driver_script.display()
        ),
    )
    .unwrap();

    for (file, ours_body, theirs_body) in [
        (
            "schema.sql",
            "CREATE TABLE t (id INT, a TEXT);\n",
            "CREATE TABLE t (id INT, b TEXT);\n",
        ),
        ("notes.md", "# Notes\nours\n", "# Notes\ntheirs\n"),
        ("metrics.tsv", "k\tv\nours\t2\n", "k\tv\ntheirs\t3\n"),
    ] {
        git(&repo, &["checkout", "-B", "conflict-ours", &base]);
        fs::write(repo.join(file), ours_body).unwrap();
        git(&repo, &["add", file]);
        git(&repo, &["commit", "-m", "ours conflict"]);
        let c_ours = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "-B", "conflict-theirs", &base]);
        fs::write(repo.join(file), theirs_body).unwrap();
        git(&repo, &["add", file]);
        git(&repo, &["commit", "-m", "theirs conflict"]);
        let c_theirs = git(&repo, &["rev-parse", "HEAD"]);

        let c_out = Command::new(CI_BIN)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args([
                "merge-tree",
                "--repo",
                repo.to_str().unwrap(),
                "--base",
                &base,
                "--ours",
                &c_ours,
                "--theirs",
                &c_theirs,
                "--drivers",
                policy_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            c_out.status.code(),
            Some(1),
            "{file} conflict must fail closed: {c_out:?}"
        );
        let c_val: Value = serde_json::from_slice(&c_out.stdout).unwrap();
        assert_eq!(c_val["route"], "neutral", "{file}: {c_val}");
        assert!(c_val["tree"].is_null(), "{file}: {c_val}");
    }
}

// ---------------------------------------------------------------------------
// 4. Conveyor auto-supersede, cancel safety & terminal-lineage GC (P1-02, WT-03, AP-11)
// ---------------------------------------------------------------------------

#[test]
fn conveyor_auto_supersede_cancel_safety_and_terminal_lineage_gc() {
    let _env_guard_lock = ENV_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("acme-service");
    let targets_root = dir.path().join("build-targets");
    fs::create_dir_all(&targets_root).unwrap();
    let _targets_env = EnvVarGuard::set("LOCAL_CI_BUILD_TARGETS_DIR", &targets_root);

    init_synthetic_repo(&repo_dir);
    let reg = make_registry("acme-service", repo_dir.clone(), true);
    let store = Store::open(&dir.path().join("local-ci.db")).unwrap();

    // 4a. Auto-supersede on same (task_id, branch)
    let wt_sup = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "sup-feature".into(),
            repo: "acme-service".into(),
            task: Some("task-101".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_sup_path = PathBuf::from(wt_sup["lease"]["worktree_path"].as_str().unwrap());
    let wt_sup_target = PathBuf::from(wt_sup["lease"]["target_dir"].as_str().unwrap());

    fs::write(wt_sup_path.join("a.txt"), "rev-a\n").unwrap();
    git(&wt_sup_path, &["add", "a.txt"]);
    git(&wt_sup_path, &["commit", "-m", "rev A"]);
    let sub_a = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_sup_path.to_string_lossy().into_owned(),
            task: Some("task-101".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_a_id = sub_a["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    fs::write(wt_sup_path.join("a.txt"), "rev-b\n").unwrap();
    git(&wt_sup_path, &["add", "a.txt"]);
    git(&wt_sup_path, &["commit", "-m", "rev B"]);
    let rev_b_sha = git(&wt_sup_path, &["rev-parse", "HEAD"]);
    let sub_b = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_sup_path.to_string_lossy().into_owned(),
            task: Some("task-101".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_b_id = sub_b["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(sub_b["superseded_id"], sub_a_id);
    let ro = store.open_readonly().unwrap();
    assert_eq!(
        ro.get_submission(&sub_a_id).unwrap().unwrap().state,
        Plane1State::Superseded
    );
    assert_eq!(
        ro.get_submission(&sub_b_id).unwrap().unwrap().state,
        Plane1State::Queued
    );

    // 4b. Cancel preserves worktree & target dir (NEVER auto-reaped)
    let wt_cancel = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "cancel-feature".into(),
            repo: "acme-service".into(),
            task: Some("task-102".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_cancel_path = PathBuf::from(wt_cancel["lease"]["worktree_path"].as_str().unwrap());
    let wt_cancel_target = PathBuf::from(wt_cancel["lease"]["target_dir"].as_str().unwrap());
    fs::write(wt_cancel_path.join("c.txt"), "cancel\n").unwrap();
    git(&wt_cancel_path, &["add", "c.txt"]);
    git(&wt_cancel_path, &["commit", "-m", "cancel commit"]);
    let sub_cancel = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_cancel_path.to_string_lossy().into_owned(),
            task: Some("task-102".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_cancel_id = sub_cancel["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    land::cancel(
        &store,
        None,
        &LandCancelArgs {
            id: sub_cancel_id.clone(),
            reason: "operator pause".into(),
        },
    )
    .unwrap();

    // 4c. Dirty worktree protection
    let wt_dirty = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "dirty-feature".into(),
            repo: "acme-service".into(),
            task: Some("task-103".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_dirty_path = PathBuf::from(wt_dirty["lease"]["worktree_path"].as_str().unwrap());
    fs::write(wt_dirty_path.join("d.txt"), "dirty-base\n").unwrap();
    git(&wt_dirty_path, &["add", "d.txt"]);
    git(&wt_dirty_path, &["commit", "-m", "dirty base"]);
    let dirty_sha = git(&wt_dirty_path, &["rev-parse", "HEAD"]);
    let sub_dirty = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_dirty_path.to_string_lossy().into_owned(),
            task: Some("task-103".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_dirty_id = sub_dirty["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4d. Unsubmitted follow-up commit protection (HEAD != terminal_sha)
    let wt_follow = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "followup-feature".into(),
            repo: "acme-service".into(),
            task: Some("task-104".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_follow_path = PathBuf::from(wt_follow["lease"]["worktree_path"].as_str().unwrap());
    fs::write(wt_follow_path.join("f.txt"), "v1\n").unwrap();
    git(&wt_follow_path, &["add", "f.txt"]);
    git(&wt_follow_path, &["commit", "-m", "v1"]);
    let follow_sha = git(&wt_follow_path, &["rev-parse", "HEAD"]);
    let sub_follow = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_follow_path.to_string_lossy().into_owned(),
            task: Some("task-104".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_follow_id = sub_follow["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Transition sub_b, sub_dirty, sub_follow through Plane 1 to Landed
    let repo_cfg = reg.repo("acme-service").unwrap();
    for (sub_id, sha) in [
        (&sub_b_id, &rev_b_sha),
        (&sub_dirty_id, &dirty_sha),
        (&sub_follow_id, &follow_sha),
    ] {
        store
            .transition_submission(sub_id, Plane1State::Integrating, "integrate", None, None)
            .unwrap();
        store
            .transition_submission(sub_id, Plane1State::Verifying, "verify", None, None)
            .unwrap();
        store
            .transition_submission(sub_id, Plane1State::Publishing, "publish", None, None)
            .unwrap();
        mark_landed(&store, None, "acme-service", repo_cfg, sub_id, sha).unwrap();
    }

    // Dirty wt_dirty and add unsubmitted follow-up commit to wt_follow
    fs::write(wt_dirty_path.join("scratch-untracked.txt"), "keep me\n").unwrap();
    fs::write(wt_follow_path.join("f.txt"), "v2-unsubmitted\n").unwrap();
    git(&wt_follow_path, &["add", "f.txt"]);
    git(&wt_follow_path, &["commit", "-m", "unsubmitted follow-up"]);

    // Before Plane 2 release is `live`, even clean terminal `sup-feature` MUST be retained (`deploy_not_live`)
    let gc_before_live = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("acme-service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(
        gc_before_live["reaped"].as_array().unwrap().is_empty(),
        "must not reap before Plane 2 deploy is live: {gc_before_live}"
    );
    let reason_for = |gc_val: &Value, slug: &str| -> Option<String> {
        gc_val["retained"].as_array().unwrap().iter().find_map(|r| {
            (r["slug"].as_str() == Some(slug)).then(|| r["reason"].as_str().unwrap().to_owned())
        })
    };
    assert_eq!(
        reason_for(&gc_before_live, "sup-feature").as_deref(),
        Some("deploy_not_live")
    );
    assert_eq!(
        reason_for(&gc_before_live, "cancel-feature").as_deref(),
        Some("cancelled_preserved")
    );

    // Advance Plane 2 release to Live for all three landed submissions
    let (rel, _) = store
        .create_release("rel_arch_1", "acme-service", &rev_b_sha, None, 3, None)
        .unwrap();
    for stage in [
        Plane2State::Building,
        Plane2State::Rehearsing,
        Plane2State::Diffing,
        Plane2State::CuttingOver,
    ] {
        store
            .transition_release(&rel.release_id, stage, false, &[])
            .unwrap();
    }
    let live_ids = vec![sub_b_id, sub_dirty_id, sub_follow_id];
    advance_release(
        &store,
        None,
        ReleaseAdvance {
            repo_name: "acme-service",
            repo_cfg,
            release_id: &rel.release_id,
            next: Plane2State::Live,
            auto_reverted: false,
            submission_ids: &live_ids,
        },
    )
    .unwrap();

    // Now GC: clean terminal live `sup-feature` is reaped; cancelled, dirty, and follow-up stay protected!
    let gc_after_live = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("acme-service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    let reaped_slugs: Vec<&str> = gc_after_live["reaped"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["slug"].as_str())
        .collect();
    assert_eq!(reaped_slugs, vec!["sup-feature"], "{gc_after_live}");
    assert!(!wt_sup_path.exists(), "reaped worktree should be deleted");
    assert!(
        !wt_sup_target.exists(),
        "reaped paired target_dir should be deleted"
    );

    assert_eq!(
        reason_for(&gc_after_live, "cancel-feature").as_deref(),
        Some("cancelled_preserved")
    );
    assert!(wt_cancel_path.exists() && wt_cancel_target.exists());

    assert_eq!(
        reason_for(&gc_after_live, "dirty-feature").as_deref(),
        Some("retained_dirty")
    );
    assert!(wt_dirty_path.exists());

    assert_eq!(
        reason_for(&gc_after_live, "followup-feature").as_deref(),
        Some("head_diverged_from_terminal_sha")
    );
    assert!(wt_follow_path.exists());

    let leases = store
        .open_readonly()
        .unwrap()
        .list_leases(Some("acme-service"))
        .unwrap();
    let sup_lease = leases.iter().find(|l| l.slug == "sup-feature").unwrap();
    assert_eq!(sup_lease.state, LeaseState::Reaped);
    let dirty_lease = leases.iter().find(|l| l.slug == "dirty-feature").unwrap();
    assert_eq!(dirty_lease.state, LeaseState::RetainedDirty);
}

// ---------------------------------------------------------------------------
// 5. Zero-amplification idle reads (AP-07, TM-01)
// ---------------------------------------------------------------------------

#[test]
fn zero_amplification_idle_reads() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();

    // Seed representative state across submissions, waves, releases, leases.
    let sha = "a".repeat(40);
    let base = "b".repeat(40);
    store
        .create_wave("wav_ro_1", "acme-ro", &base, "building", &[])
        .unwrap();
    store
        .create_release("rel_ro_1", "acme-ro", &sha, Some(&base), 1, None)
        .unwrap();
    store
        .create_lease(local_ci::store::NewLease {
            lease_id: "lease_ro_1".into(),
            repo: "acme-ro".into(),
            slug: "ro-slug".into(),
            worktree_path: dir.path().join("wt").to_string_lossy().into_owned(),
            target_dir: dir.path().join("target").to_string_lossy().into_owned(),
            task_id: Some("task-ro".into()),
        })
        .unwrap();
    store
        .submit_conveyor(
            local_ci::store::NewSubmission {
                submission_id: "sub_ro_1".into(),
                repo: "acme-ro".into(),
                repair_of_id: None,
                fixes_breaker_id: None,
                task_id: Some("task-ro".into()),
                branch: "refs/heads/wt/ro-slug".into(),
                worktree_path: Some(dir.path().join("wt").to_string_lossy().into_owned()),
                base_sha: base,
                head_sha: sha,
                pin_ref: "refs/local-ci/pins/ro".into(),
                deploy_state: Some("pending".into()),
                intent_json: "{}".into(),
            },
            &["src/lib.rs".into()],
        )
        .unwrap();

    let snapshot_counts = || -> BTreeMap<String, i64> {
        let conn = Connection::open(&db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut counts = BTreeMap::new();
        for table in tables {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| {
                    r.get(0)
                })
                .unwrap();
            counts.insert(table, count);
        }
        counts
    };

    let ro = store.open_readonly().unwrap();
    let seq_before = ro.max_event_seq().unwrap();
    let counts_before = snapshot_counts();
    let outbox_before = counts_before["events_outbox"];

    for _ in 0..50 {
        assert_eq!(ro.list_submissions(Some("acme-ro")).unwrap().len(), 1);
        assert_eq!(ro.list_waves(Some("acme-ro")).unwrap().len(), 1);
        assert_eq!(ro.list_releases(Some("acme-ro")).unwrap().len(), 1);
        assert_eq!(ro.list_leases(Some("acme-ro")).unwrap().len(), 1);
        assert_eq!(
            land::status_ro(Some(&ro), Some("acme-ro")).unwrap()["ok"],
            true
        );
        assert_eq!(
            land::release_status_ro(Some(&ro), Some("acme-ro"), None).unwrap()["ok"],
            true
        );
        assert_eq!(wt::list_ro(Some(&ro), Some("acme-ro")).unwrap()["ok"], true);
    }

    let seq_after = ro.max_event_seq().unwrap();
    let counts_after = snapshot_counts();
    assert_eq!(
        seq_after, seq_before,
        "read-only queries must never advance events_outbox sequence"
    );
    assert_eq!(
        counts_after["events_outbox"], outbox_before,
        "read-only queries must emit zero outbox events"
    );
    assert_eq!(
        counts_after, counts_before,
        "50 read-only queries must produce zero row delta across all SQLite tables"
    );
}

// ---------------------------------------------------------------------------
// 6. Split runner_binary_sha256 vs verification_policy_sha256 & Ed25519 trust boundary
//    (C-04, F-03, PB-04)
// ---------------------------------------------------------------------------

#[test]
fn split_runner_and_policy_digests_and_ed25519_trust_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("acme-trust");
    let tip = init_synthetic_repo(&repo_dir);
    let reg = make_registry("acme-trust", repo_dir.clone(), false);

    let key = Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).unwrap();
    let other_key = Ed25519KeyPair::from_seed_unchecked(&[99u8; 32]).unwrap();

    let runner_v1 = "1".repeat(64);
    let runner_v2 = "2".repeat(64);

    let e1 = Engine::open_configured(
        &dir.path().join("data1"),
        dir.path().join("etc1"),
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        reg.clone(),
        Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).unwrap(),
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        runner_v1.clone(),
    )
    .unwrap();
    let e2 = Engine::open_configured(
        &dir.path().join("data2"),
        dir.path().join("etc2"),
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        reg,
        Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).unwrap(),
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        runner_v2.clone(),
    )
    .unwrap();

    let d1 = e1.doctor_at("acme-trust", None).unwrap();
    let d2 = e2.doctor_at("acme-trust", None).unwrap();
    assert_eq!(d1["sha"], tip);
    assert_eq!(d2["sha"], tip);
    assert_eq!(d1["runner_binary_sha256"], runner_v1);
    assert_eq!(d2["runner_binary_sha256"], runner_v2);
    assert_eq!(
        d1["verification_policy_sha256"], d2["verification_policy_sha256"],
        "changing runner_binary_sha256 must leave verification_policy_sha256 invariant"
    );

    let policy_sha = d1["verification_policy_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let tree = git(&repo_dir, &["rev-parse", "HEAD^{tree}"]);
    let id = Identity {
        revision: Revision {
            repo: "acme-trust".into(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: tip.clone(),
            tree: tree.clone(),
            prior_sha: tip.clone(),
            policy_sha256: policy_sha.clone(),
        },
        run_id: 7,
        attempt: 1,
    };
    let receipt = Receipt::issue(
        &key,
        &id,
        Verdict::Passed,
        None,
        false,
        Evidence {
            preparation: None,
            job_id: 7,
            runner_binary_sha256: runner_v1.clone(),
            gate: None,
        },
    )
    .unwrap();
    assert_eq!(
        receipt.payload.runner_binary_sha256.as_deref(),
        Some(runner_v1.as_str())
    );
    assert_eq!(
        receipt.payload.verification_policy_sha256.as_deref(),
        Some(policy_sha.as_str())
    );
    assert_eq!(
        receipt
            .verify_with_keys(Some(key.public_key().as_ref()), &[], &id, false, None)
            .unwrap(),
        VerifiedWith::Active
    );

    // Wrong signing key rejected.
    assert!(receipt
        .verify_with_keys(Some(other_key.public_key().as_ref()), &[], &id, false, None)
        .is_err());

    // Tampering any signed field fails Ed25519 verification.
    let base_val = serde_json::to_value(&receipt).unwrap();
    let tamper_cases: Vec<(&str, Value)> = vec![
        ("sha", Value::String("f".repeat(40))),
        ("tree", Value::String("e".repeat(40))),
        ("verdict", Value::String("failed".into())),
        ("scope", Value::String("review".into())),
        ("policy_sha256", Value::String("9".repeat(64))),
        ("verification_policy_sha256", Value::String("8".repeat(64))),
        ("runner_binary_sha256", Value::String(runner_v2)),
    ];
    for (field, mutated) in tamper_cases {
        let mut tampered_val = base_val.clone();
        tampered_val["payload"][field] = mutated;
        let tampered: Receipt = serde_json::from_value(tampered_val).unwrap();
        assert!(
            tampered
                .verify_with_keys(Some(key.public_key().as_ref()), &[], &id, false, None)
                .is_err(),
            "tampered field '{field}' must be rejected by Ed25519 verification"
        );
    }

    // Plane 2 authorization boundary accepts valid Landed Passed receipt and rejects Review / Failed / tampered.
    let auth = verify_plane2_authorization(
        "acme-trust",
        &tip,
        key.public_key().as_ref(),
        &[],
        Some((&receipt, &id, false)),
        &[],
        local_ci::config::now(),
    )
    .unwrap();
    assert!(matches!(
        auth,
        Plane2Authorization::PassedReceipt { job_id: 7, .. }
    ));

    let mut review_id = id.clone();
    review_id.revision.scope = Scope::Review;
    review_id.revision.git_ref = "refs/heads/topic".into();
    let review_receipt = Receipt::issue(
        &key,
        &review_id,
        Verdict::Passed,
        None,
        false,
        Evidence {
            preparation: None,
            job_id: 8,
            runner_binary_sha256: runner_v1,
            gate: None,
        },
    )
    .unwrap();
    assert!(verify_plane2_authorization(
        "acme-trust",
        &tip,
        key.public_key().as_ref(),
        &[],
        Some((&review_receipt, &review_id, false)),
        &[],
        local_ci::config::now(),
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// 7. Plane 2 slice isolation (P2-02)
// ---------------------------------------------------------------------------

#[test]
fn plane2_slice_isolation_without_static_caps() {
    let raw: Vec<String> = vec![
        "/usr/local/bin/acme-release".into(),
        "--stage".into(),
        "cutover".into(),
        "--target".into(),
        "deadbeef".into(),
    ];
    let wrapped = plane2_slice_argv(&raw, true);
    assert_eq!(
        &wrapped[..7],
        &[
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--collect",
            "--quiet",
            "--slice=local-ci-release.slice",
            "--",
        ]
    );
    assert_eq!(&wrapped[7..], raw.as_slice());

    for arg in &wrapped[..7] {
        for forbidden in [
            "CPUQuota",
            "MemoryHigh",
            "MemoryMax",
            "IOWeight",
            "TasksMax",
            "CARGO_BUILD_JOBS",
            "-p",
            "--property",
        ] {
            assert!(
                !arg.contains(forbidden),
                "plane2_slice_argv must not inject static cap '{forbidden}': {wrapped:?}"
            );
        }
    }

    assert_eq!(plane2_slice_argv(&raw, false), raw);
    assert!(plane2_slice_argv(&[], true).is_empty());
}

// ---------------------------------------------------------------------------
// 8. Plane 1 slice isolation without static caps (ADR-04, P1)
// ---------------------------------------------------------------------------

#[test]
fn plane1_slice_isolation_without_static_caps() {
    assert_eq!(LAND_SLICE, "local-ci-land.slice");

    // Unique unit naming per step and retry, with unsafe characters sanitized.
    let u1 = plane1_scope_unit_name("42", 0);
    let u2 = plane1_scope_unit_name("42", 0);
    let u3 = plane1_scope_unit_name("42", 1);
    let u_bad = plane1_scope_unit_name("job/42:retry bad", 2);
    for unit in [&u1, &u2, &u3, &u_bad] {
        assert!(
            unit.starts_with("local-ci-wave-"),
            "unexpected prefix: {unit}"
        );
        assert!(unit.ends_with(".scope"), "unexpected suffix: {unit}");
        let body = unit
            .strip_prefix("local-ci-wave-")
            .unwrap()
            .strip_suffix(".scope")
            .unwrap();
        assert!(
            body.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "unsanitized character in unit name: {unit}"
        );
    }
    assert_ne!(u1, u2, "retries of same job+step must never collide");
    assert_ne!(u1, u3, "different steps must get distinct scope units");
    assert!(u_bad.starts_with("local-ci-wave-job-42-retry-bad-2-"));

    let raw: Vec<String> = vec![
        "/usr/bin/bwrap".into(),
        "--clearenv".into(),
        "--".into(),
        "/usr/bin/true".into(),
    ];
    let wrapped = plane1_slice_argv(&raw, &u1, true);
    let expected_unit_arg = format!("--unit={u1}");
    assert_eq!(
        &wrapped[..9],
        &[
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--collect",
            "--quiet",
            "--slice=local-ci-land.slice",
            expected_unit_arg.as_str(),
            "--expand-environment=no",
            "--",
        ]
    );
    assert_eq!(&wrapped[9..], raw.as_slice());

    for arg in &wrapped[..9] {
        for forbidden in [
            "CPUQuota",
            "MemoryHigh",
            "MemoryMax",
            "IOWeight",
            "TasksMax",
            "CARGO_BUILD_JOBS",
            "-p",
            "--property",
        ] {
            assert!(
                !arg.contains(forbidden),
                "plane1_slice_argv must not inject static cap '{forbidden}': {wrapped:?}"
            );
        }
    }

    assert_eq!(plane1_slice_argv(&raw, &u1, false), raw);
    assert!(plane1_slice_argv(&[], &u1, true).is_empty());
}

// ---------------------------------------------------------------------------
// 9. Plane 1 live transient scope, race-free memory.peak & bwrap --clearenv (V-06)
// ---------------------------------------------------------------------------

#[test]
fn plane1_scope_exec_captures_memory_peak_and_preserves_bwrap_clearenv() {
    if !Path::new("/usr/bin/bwrap").is_file() || !Path::new("/usr/bin/systemd-run").is_file() {
        return;
    }
    let probe_ok = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            "--scope",
            "--quiet",
            "--slice=local-ci-land.slice",
            "--expand-environment=no",
            "--",
            "/usr/bin/true",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !probe_ok {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let peak_ok_path = dir.path().join("peak-ok.txt");
    let unit_ok = plane1_scope_unit_name("scope-test", 0);

    // Part A: Direct __scope-exec + live systemd-run --user --scope --slice=local-ci-land.slice
    // wrapping bwrap --clearenv. Verify non-zero memory.peak AND zero leakage of
    // XDG_RUNTIME_DIR / DBUS_SESSION_BUS_ADDRESS into the sandboxed command.
    let inner_argv: Vec<String> = vec![
        CI_BIN.to_owned(),
        "__scope-exec".into(),
        "--peak-out".into(),
        peak_ok_path.to_string_lossy().into_owned(),
        "--".into(),
        "/usr/bin/bwrap".into(),
        "--unshare-user".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-net".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/bin".into(),
        "/bin".into(),
        "--ro-bind".into(),
        "/lib".into(),
        "/lib".into(),
        "--ro-bind-try".into(),
        "/lib64".into(),
        "/lib64".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin:/bin".into(),
        "--setenv".into(),
        "SANDBOX_SENTINEL".into(),
        "clean-v06".into(),
        "--".into(),
        "/usr/bin/sh".into(),
        "-c".into(),
        r#"printf 'xdg=%s\ndbus=%s\nsentinel=%s\ncg=%s\n' "${XDG_RUNTIME_DIR:-UNSET}" "${DBUS_SESSION_BUS_ADDRESS:-UNSET}" "${SANDBOX_SENTINEL:-UNSET}" "$(cat /proc/self/cgroup)""#.into(),
    ];
    let wrapped = plane1_slice_argv(&inner_argv, &unit_ok, true);
    let mut cmd = Command::new(&wrapped[0]);
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    for key in [
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "USER",
        "HOME",
    ] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            cmd.env(key, val);
        }
    }
    cmd.args(&wrapped[1..]);
    let out = cmd.output().expect("running scoped bwrap command");
    assert_eq!(
        out.status.code(),
        Some(0),
        "scoped bwrap failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("xdg=UNSET\n"),
        "XDG_RUNTIME_DIR leaked into sandbox: {stdout}"
    );
    assert!(
        stdout.contains("dbus=UNSET\n"),
        "DBUS_SESSION_BUS_ADDRESS leaked into sandbox: {stdout}"
    );
    assert!(
        stdout.contains("sentinel=clean-v06\n"),
        "expected SANDBOX_SENTINEL in sandbox: {stdout}"
    );
    assert!(
        stdout.contains("local-ci-land.slice") && stdout.contains(&unit_ok),
        "expected sandboxed command inside local-ci-land.slice/{unit_ok}: {stdout}"
    );
    let peak_bytes: u64 = fs::read_to_string(&peak_ok_path)
        .expect("peak-out file should be written by __scope-exec")
        .trim()
        .parse()
        .expect("peak-out should contain u64 bytes");
    assert!(
        peak_bytes > 0,
        "expected non-zero memory.peak, got {peak_bytes}"
    );

    // Verify __scope-exec preserves exact non-zero exit code AND still captures memory.peak.
    let peak_fail_path = dir.path().join("peak-fail.txt");
    let unit_fail = plane1_scope_unit_name("scope-test", 1);
    let fail_argv: Vec<String> = vec![
        CI_BIN.to_owned(),
        "__scope-exec".into(),
        "--peak-out".into(),
        peak_fail_path.to_string_lossy().into_owned(),
        "--".into(),
        "/usr/bin/bwrap".into(),
        "--unshare-user".into(),
        "--unshare-pid".into(),
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/bin".into(),
        "/bin".into(),
        "--ro-bind".into(),
        "/lib".into(),
        "/lib".into(),
        "--ro-bind-try".into(),
        "/lib64".into(),
        "/lib64".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin:/bin".into(),
        "--".into(),
        "/usr/bin/sh".into(),
        "-c".into(),
        "exit 42".into(),
    ];
    let wrapped_fail = plane1_slice_argv(&fail_argv, &unit_fail, true);
    let mut fail_cmd = Command::new(&wrapped_fail[0]);
    fail_cmd.env_clear().env("PATH", "/usr/bin:/bin");
    for key in [
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "USER",
        "HOME",
    ] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            fail_cmd.env(key, val);
        }
    }
    fail_cmd.args(&wrapped_fail[1..]);
    let fail_out = fail_cmd.output().expect("running failing scoped command");
    assert_eq!(
        fail_out.status.code(),
        Some(42),
        "__scope-exec must propagate exact child exit code"
    );
    let fail_peak: u64 = fs::read_to_string(&peak_fail_path)
        .expect("peak-out file should still be written on non-zero exit")
        .trim()
        .parse()
        .expect("u64 peak bytes");
    assert!(fail_peak > 0, "expected non-zero memory.peak on exit 42");
    // Verify --collect sets CollectMode=inactive-or-failed on live Plane 2 scopes too
    // so OOM-killed or failed transient scopes unload cleanly after local-ci handles them.
    let p2_collect_argv = plane2_slice_argv(
        &[
            "/usr/bin/sh".into(),
            "-c".into(),
            r#"unit=$(awk -F/ '/\.scope$/ {print $NF; exit}' /proc/self/cgroup); /usr/bin/systemctl --user show "$unit" -p CollectMode --value"#.into(),
        ],
        true,
    );
    let p2_out = Command::new(&p2_collect_argv[0])
        .args(&p2_collect_argv[1..])
        .output()
        .expect("running plane2 collect-mode probe");
    assert_eq!(p2_out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&p2_out.stdout).trim(),
        "inactive-or-failed",
        "plane2 transient scope must run with CollectMode=inactive-or-failed"
    );

    // Verify --collect leaves zero failed transient scope behind after non-zero exit.
    let failed_check = Command::new("/usr/bin/systemctl")
        .args(["--user", "is-failed", &unit_fail])
        .output()
        .expect("checking failed state of collected scope");
    assert!(
        !failed_check.status.success(),
        "transient scope {unit_fail} must be garbage-collected on failure (CollectMode=inactive-or-failed)"
    );

    // Part B: End-to-end Plane 1 conveyor wave using real CI_BIN populates
    // delivery_stage_spans.peak_rss_bytes > 0 and keeps XDG/DBUS out of sandbox.
    let repo_dir = dir.path().join("acme-scope-wave");
    init_synthetic_repo(&repo_dir);
    let check_script = repo_dir.join("check.sh");
    fs::write(
        &check_script,
        concat!(
            "#!/usr/bin/sh\n",
            "set -eu\n",
            "test -z \"${XDG_RUNTIME_DIR:-}\"\n",
            "test -z \"${DBUS_SESSION_BUS_ADDRESS:-}\"\n",
            "test \"${LOCAL_CI_PLANE:-}\" = \"1\"\n",
            "grep -q 'local-ci-land.slice/local-ci-wave-' /proc/self/cgroup\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&check_script, fs::Permissions::from_mode(0o755)).unwrap();
    git(&repo_dir, &["add", "check.sh"]);
    git(&repo_dir, &["commit", "-m", "add scope check script"]);

    let mut reg = make_registry("acme-scope-wave", repo_dir.clone(), false);
    reg.repos.get_mut("acme-scope-wave").unwrap().check =
        vec!["/usr/bin/sh".into(), "check.sh".into()];

    let data_dir = dir.path().join("data");
    let etc_dir = dir.path().join("etc");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&etc_dir).unwrap();
    let engine = Engine::open_configured(
        &data_dir,
        etc_dir,
        PathBuf::from(CI_BIN),
        TrustMode::User,
        reg,
        Ed25519KeyPair::from_seed_unchecked(&[77u8; 32]).unwrap(),
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "c".repeat(64),
    )
    .unwrap();

    let wt = dir.path().join("wt-wave");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-scope",
            wt.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt.join("change.txt"), "hello scope\n").unwrap();
    git(&wt, &["add", "change.txt"]);
    git(&wt, &["commit", "-m", "wave change"]);

    engine
        .land_submit(&LandSubmitArgs {
            repo: wt.to_string_lossy().into_owned(),
            task: Some("task-scope".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let summary = engine.process_pending_submissions().unwrap();
    assert_eq!(
        summary["waves_landed"].as_array().unwrap().len(),
        1,
        "wave should land cleanly: {summary}"
    );

    let conn = Connection::open(engine.store.path()).unwrap();
    let peak_rss: Option<i64> = conn
        .query_row(
            "SELECT peak_rss_bytes FROM delivery_stage_spans WHERE repo = 'acme-scope-wave' AND stage = 'verifying' ORDER BY started_ms DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        peak_rss.is_some_and(|v| v > 0),
        "expected delivery_stage_spans.peak_rss_bytes > 0 from cgroup memory.peak, got {peak_rss:?}"
    );
    let view_peak_rss: Option<i64> = conn
        .query_row(
            "SELECT peak_rss_bytes FROM v1_delivery_stage_span WHERE repository = 'acme-scope-wave' AND stage_id = 'verifying' ORDER BY started_ms DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        view_peak_rss, peak_rss,
        "v1_delivery_stage_span must project delivery_stage_spans.peak_rss_bytes unchanged"
    );
}

// ---------------------------------------------------------------------------
// 10. Cache-boundary integrity (src/gc.rs hex-64 invariant)
// ---------------------------------------------------------------------------

#[test]
fn gc_cache_boundary_rejects_non_hex64_and_ignores_sibling_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo_dir = dir.path().join("acme-cache");
    init_synthetic_repo(&repo_dir);
    let reg = make_registry("acme-cache", repo_dir, false);

    let repo_root = gc::root(&data_dir, "acme-cache");
    let valid_old = repo_root.join("a".repeat(64));
    let valid_new = repo_root.join("b".repeat(64));

    // Seed two valid hex-64 target dirs with distinct mtimes and non-zero payload bytes.
    let lease_old = gc::acquire(&valid_old).unwrap();
    fs::write(valid_old.join("artifact-old.bin"), vec![1u8; 16_384]).unwrap();
    lease_old
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000))
        .unwrap();
    drop(lease_old);

    let lease_new = gc::acquire(&valid_new).unwrap();
    fs::write(valid_new.join("artifact-new.bin"), vec![2u8; 16_384]).unwrap();
    lease_new
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2_000))
        .unwrap();
    drop(lease_new);

    // Seed sibling scratch directories outside cache/targets/ (e.g. plane2-shadow/).
    let plane2_shadow = data_dir.join("cache/plane2-shadow/release-1");
    fs::create_dir_all(&plane2_shadow).unwrap();
    let shadow_artifact = plane2_shadow.join("bundle.bin");
    fs::write(&shadow_artifact, b"plane2-shadow-payload").unwrap();

    // Clean targets/<repo>/ passes recover, prune_with_keep, and prune_all while leaving siblings intact.
    gc::recover(&repo_root).unwrap();
    let pruned = gc::prune_with_keep(&repo_root, 0, 1, false).unwrap();
    assert_eq!(pruned.removed, vec![valid_old.clone()]);
    assert!(!valid_old.exists(), "oldest hex-64 target should be pruned");
    assert!(valid_new.exists(), "kept newest hex-64 target must remain");
    assert_eq!(
        fs::read(&shadow_artifact).unwrap(),
        b"plane2-shadow-payload",
        "sibling plane2-shadow/ outside targets/ must remain untouched"
    );

    let global_clean = gc::prune_all(&data_dir, &reg, Some(0), 1, false).unwrap();
    assert!(
        global_clean.removed.is_empty(),
        "keep_newest=1 must preserve the single remaining hex-64 entry"
    );
    assert_eq!(
        fs::read(&shadow_artifact).unwrap(),
        b"plane2-shadow-payload",
        "prune_all must ignore sibling directories outside cache/targets/"
    );

    // Non-hex-64 directory placed inside targets/<repo>/ must fail closed on recover and prune.
    let foreign_dir = repo_root.join("plane2-shadow");
    fs::create_dir_all(&foreign_dir).unwrap();
    fs::write(foreign_dir.join("scratch.txt"), b"foreign").unwrap();

    let recover_err = gc::recover(&repo_root).unwrap_err();
    assert!(
        recover_err.to_string().contains("unexpected target entry"),
        "expected unexpected target entry error, got: {recover_err}"
    );
    let prune_dry_err = gc::prune_with_keep(&repo_root, 0, 0, true).unwrap_err();
    assert!(
        prune_dry_err
            .to_string()
            .contains("unrecognized cache entry"),
        "expected unrecognized cache entry error, got: {prune_dry_err}"
    );
    let prune_live_err = gc::prune_with_keep(&repo_root, 0, 0, false).unwrap_err();
    assert!(
        prune_live_err
            .to_string()
            .contains("unrecognized cache entry"),
        "expected unrecognized cache entry error, got: {prune_live_err}"
    );
    assert!(
        gc::prune_all(&data_dir, &reg, None, 0, false).is_err(),
        "prune_all must fail closed when targets/<repo>/ holds a non-hex-64 directory"
    );
    assert!(
        valid_new.exists() && foreign_dir.exists(),
        "fail-closed prune must not delete entries on error"
    );
    fs::remove_dir_all(&foreign_dir).unwrap();

    // Non-hex-64 regular file and uppercase 64-char hex directory must also fail closed.
    let stray_file = repo_root.join("stray.txt");
    fs::write(&stray_file, b"stray").unwrap();
    assert!(gc::recover(&repo_root).is_err());
    assert!(gc::prune_with_keep(&repo_root, 0, 0, false).is_err());
    fs::remove_file(&stray_file).unwrap();

    let upper_hex_dir = repo_root.join("A".repeat(64));
    fs::create_dir_all(&upper_hex_dir).unwrap();
    assert!(gc::recover(&repo_root).is_err());
    assert!(gc::prune_with_keep(&repo_root, 0, 0, false).is_err());
    fs::remove_dir_all(&upper_hex_dir).unwrap();

    // Removing the offending entries restores normal recovery and pruning while keeping plane2-shadow/.
    gc::recover(&repo_root).unwrap();
    let final_prune = gc::prune_with_keep(&repo_root, 0, 0, false).unwrap();
    assert_eq!(final_prune.removed, vec![valid_new.clone()]);
    assert!(!valid_new.exists());
    assert_eq!(
        fs::read(&shadow_artifact).unwrap(),
        b"plane2-shadow-payload",
        "sibling plane2-shadow/ must survive full target pruning"
    );
}
