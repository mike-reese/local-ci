use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    repo: PathBuf,
    base: String,
    ours: String,
    theirs: String,
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .current_dir(repo)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim_end().into()
}

fn commit(repo: &Path, message: &str) -> String {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-qm", message]);
    git(repo, &["rev-parse", "HEAD"])
}

fn put(path: &Path, data: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn program(path: &Path, script: &str) {
    put(path, &format!("#!/bin/sh\nset -eu\n{script}\n"));
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

impl Fixture {
    fn new(mut prepare: impl FnMut(&Path, &str)) -> Self {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-qb", "base"]);
        prepare(&repo, "base");
        let base = commit(&repo, "base");
        let mut branch = |name| {
            git(&repo, &["switch", "-qc", name, "base"]);
            prepare(&repo, name);
            commit(&repo, name)
        };
        let ours = branch("ours");
        let theirs = branch("theirs");
        Self {
            root,
            repo,
            base,
            ours,
            theirs,
        }
    }

    fn conflict(name: &str) -> Self {
        Self::new(|repo, side| put(&repo.join(name), side))
    }

    fn policy(&self, ext: &str, script: &str, extra: &str) -> String {
        let exe = self.root.path().join("driver tool");
        program(&exe, script);
        let policy = self.root.path().join("local-ci.toml");
        put(
            &policy,
            &format!("[merge]\n{extra}\n[merge.driver.{ext}]\ncommand = {exe:?}\n"),
        );
        policy.to_str().unwrap().into()
    }

    fn run(&self, exit: i32, args: &[&str]) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_local-ci"))
            .current_dir(&self.repo)
            .env_clear()
            .env("HOME", self.root.path())
            .env("GIT_INDEX_FILE", self.root.path().join("unused"))
            .args([
                "merge-tree",
                "--json",
                "--repo",
                ".",
                "--base",
                &self.base,
                "--ours",
                &self.ours,
                "--theirs",
                &self.theirs,
            ])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(exit), "{out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(!self.root.path().join("unused").exists());
        if exit != 2 {
            assert_eq!(result["base"], self.base);
            assert_eq!(result["ours"], self.ours);
            assert_eq!(result["theirs"], self.theirs);
            assert_eq!(result["signed"], false);
        }
        if exit == 1 {
            assert_eq!(result["route"], "neutral");
            assert_eq!(result["tree"], Value::Null);
            assert!(result["reason"].is_string());
        }
        result
    }
}

#[test]
fn clean_disjoint_edits_skip_drivers_and_leave_the_checkout_untouched() {
    let f = Fixture::new(|repo, side| put(&repo.join(format!("{side}.rs")), side));
    let policy = f.policy("rs", "exit 2", "");
    put(&f.repo.join("theirs.rs"), "local changes");
    git(&f.repo, &["add", "theirs.rs"]);
    put(&f.repo.join("theirs.rs"), "worktree");
    let before = git(&f.repo, &["show-ref", "--head"]);
    let index = fs::read(f.repo.join(".git/index")).unwrap();
    let result = f.run(0, &["--drivers", &policy]);
    assert_eq!(result["route"], "text");
    assert_eq!(result["paths"], json!([]));
    assert_eq!(result["policy_sha256"], Value::Null);
    let tree = result["tree"].as_str().unwrap();
    assert_eq!(
        git(&f.repo, &["ls-tree", "--name-only", tree]),
        "base.rs\nours.rs\ntheirs.rs"
    );
    assert_eq!(git(&f.repo, &["show-ref", "--head"]), before);
    assert_eq!(fs::read(f.repo.join(".git/index")).unwrap(), index);
    assert_eq!(
        fs::read_to_string(f.repo.join("theirs.rs")).unwrap(),
        "worktree"
    );
}

#[test]
fn driver_replaces_only_three_stage_conflicts_even_in_a_bare_repository() {
    let a = "nested/one file.rs";
    let b = "other/tab\tline\n'$name.rs";
    let mut f = Fixture::new(|repo, side| {
        let body = match side {
            "ours" => "A\nb\n",
            "theirs" => "a\nB\n",
            _ => "a\nb\n",
        };
        for path in [a, b] {
            put(&repo.join(path), body);
        }
        put(&repo.join(format!("nested/{side}.txt")), side);
    });
    let bare = f.root.path().join("bare.git");
    git(
        &f.repo,
        &["clone", "-q", "--bare", ".", bare.to_str().unwrap()],
    );
    f.repo = bare;
    let policy = f.policy(
        "rs",
        r#"
test "$#" = 4 && test "$HOME" = "$PWD" || exit 2
test "$(head -1 "$2")" = "$(head -1 "$4")" || exit 1
test "$(tail -1 "$2")" = "$(tail -1 "$3")" || exit 1
head -1 "$3"
tail -1 "$4"
echo "driver diagnostic" >&2"#,
        "",
    );
    let before = git(&f.repo, &["show-ref", "--head"]);
    let result = f.run(0, &["--drivers", &policy]);
    assert_eq!(result["route"], "driver");
    assert_eq!(result["paths"], json!([a, b]));
    assert_eq!(result["policy_sha256"].as_str().unwrap().len(), 64);
    let tree = result["tree"].as_str().unwrap();
    for path in [a, b] {
        assert_eq!(git(&f.repo, &["show", &format!("{tree}:{path}")]), "A\nB");
    }
    for side in ["base", "ours", "theirs"] {
        assert_eq!(
            git(&f.repo, &["show", &format!("{tree}:nested/{side}.txt")]),
            side
        );
    }
    assert_eq!(git(&f.repo, &["show-ref", "--head"]), before);
    assert!(!f.repo.join("index").exists());
    assert_eq!(result, f.run(0, &["--drivers", &policy]));
}

#[test]
fn untrusted_configuration_attributes_and_programs_cannot_launch_a_driver() {
    let f = Fixture::new(|repo, side| {
        put(&repo.join("a.rs"), side);
        put(&repo.join(".gitattributes"), "*.rs merge=local\n");
    });
    let marker = f.root.path().join("executed");
    let script = format!("touch {marker:?}");
    git(&f.repo, &["config", "merge.local.driver", &script]);
    let program_path = f.repo.join("branch-driver");
    program(&program_path, &script);
    let config = format!("[merge.driver.rs]\ncommand = {program_path:?}\n");
    let untrusted = f.repo.join("local-ci.toml");
    put(&untrusted, &config);
    let trusted = f.root.path().join("local-ci.toml");
    put(&trusted, &config);
    f.run(1, &[]);
    f.run(1, &["--drivers", untrusted.to_str().unwrap()]);
    f.run(1, &["--drivers", trusted.to_str().unwrap()]);
    let link = f.root.path().join("link");
    symlink(&program_path, &link).unwrap();
    put(
        &trusted,
        &format!("[merge.driver.rs]\ncommand = {link:?}\n"),
    );
    f.run(1, &["--drivers", trusted.to_str().unwrap()]);
    let outside = f.root.path().join("outside");
    program(&outside, &script);
    let branch_link = f.repo.join("branch-link");
    symlink(&outside, &branch_link).unwrap();
    put(
        &trusted,
        &format!("[merge.driver.rs]\ncommand = {branch_link:?}\n"),
    );
    f.run(1, &["--drivers", trusted.to_str().unwrap()]);
    put(&f.repo.join(".gitattributes"), "*.rs merge=union\n");
    f.run(1, &["--drivers", "local-ci.toml"]);
    assert!(!marker.exists());
}

#[test]
fn a_directory_move_blocks_even_a_textually_clean_sibling_addition_under_the_old_name() {
    let mut f = Fixture::new(|repo, side| match side {
        "base" => put(&repo.join("old/a.rs"), "base"),
        "ours" => {
            fs::remove_file(repo.join("old/a.rs")).unwrap();
            put(&repo.join("new/a.rs"), "completely rewritten");
        }
        _ => put(&repo.join("old/add.rs"), "added by sibling"),
    });
    assert_eq!(f.run(0, &[])["route"], "text");
    let result = f.run(1, &["--ours-move", "old/", "new/"]);
    assert_eq!(result["paths"], json!(["old/add.rs"]));
    assert_eq!(
        result["structural_move"],
        json!([{"side":"ours","from":"old","to":"new"}])
    );
    let collision = f.run(
        1,
        &[
            "--ours-move",
            "else",
            "new",
            "--theirs-move",
            "elsewhere",
            "new/sub",
        ],
    );
    assert_eq!(collision["paths"], json!(["new", "new/sub"]));
    std::mem::swap(&mut f.ours, &mut f.theirs);
    assert_eq!(
        f.run(1, &["--theirs-move", "old", "new"])["paths"],
        json!(["old/add.rs"])
    );
    f.run(2, &["--ours-move", "../old", "new"]);
}

#[test]
fn stale_multiple_or_non_commit_bases_never_produce_a_tree() {
    let mut f = Fixture::new(|repo, side| put(&repo.join(side), "test"));
    f.base = "base".into();
    f.run(2, &[]);
    f.base = git(&f.repo, &["rev-parse", "base^{tree}"]);
    f.run(2, &[]);
    f.base = f.ours.clone();
    assert_eq!(f.run(1, &[])["reason"], "base is not the unique merge base");
    f.ours = git(
        &f.repo,
        &[
            "commit-tree",
            "ours^{tree}",
            "-p",
            "ours",
            "-p",
            "theirs",
            "-m",
            "first",
        ],
    );
    f.theirs = git(
        &f.repo,
        &[
            "commit-tree",
            "theirs^{tree}",
            "-p",
            "theirs",
            "-p",
            "ours",
            "-m",
            "second",
        ],
    );
    f.base = git(&f.repo, &["rev-parse", "ours"]);
    assert_eq!(f.run(1, &[])["reason"], "base is not the unique merge base");
}

#[test]
fn missing_stages_symlinks_mode_changes_and_binary_blobs_do_not_reach_the_driver() {
    for case in ["add", "delete", "symlink", "mode", "binary"] {
        let f = Fixture::new(|repo, side| {
            let path = repo.join("file.rs");
            match (case, side) {
                ("add", "base") => put(&repo.join("base.txt"), "base"),
                ("delete", "ours") => fs::remove_file(path).unwrap(),
                ("symlink", _) => {
                    if side != "base" {
                        fs::remove_file(&path).unwrap();
                    }
                    symlink(side, path).unwrap();
                }
                ("mode", "theirs") => program(&path, side),
                ("binary", _) => put(&path, &format!("data\0{side}")),
                _ => put(&path, side),
            }
        });
        let marker = f.root.path().join("invoked");
        let policy = f.policy("rs", &format!("touch {marker:?}"), "");
        let result = f.run(1, &["--drivers", &policy]);
        assert_eq!(result["paths"], json!(["file.rs"]), "{case}");
        assert!(!marker.exists(), "{case}");
    }
}

#[test]
fn excludes_and_unknown_types_block_the_whole_batch_before_running_any_program() {
    for (file, extension) in [
        ("schema/a.rs", "rs"),
        ("src/routes_old.rs", "rs"),
        ("routes.rs", "rs"),
        ("z.sql", "sql"),
        ("z.MD", "md"),
        ("z.tsv", "tsv"),
        ("z.unknown", "rs"),
    ] {
        let f = Fixture::new(|repo, side| {
            put(&repo.join("a.rs"), side);
            put(&repo.join(file), side);
        });
        let marker = f.root.path().join("invoked");
        let policy = f.policy(
            "rs",
            &format!("touch {marker:?}"),
            r#"exclude = ["schema/**", "**/routes*.rs"]"#,
        );
        if extension != "rs" {
            let text = fs::read_to_string(&policy).unwrap();
            let extra = text.split_once("[merge.driver.rs]").unwrap().1;
            put(
                Path::new(&policy),
                &format!("{text}\n[merge.driver.{extension}]{extra}"),
            );
        }
        f.run(1, &["--drivers", &policy]);
        assert!(!marker.exists(), "{file}");
    }
}

#[test]
fn partial_stdout_from_a_declining_or_broken_driver_never_becomes_a_tree() {
    let f = Fixture::conflict("foo.rs");
    for (code, reason) in [(1, "merge driver declined"), (2, "merge driver failed")] {
        let policy = f.policy("rs", &format!("echo partial; exit {code}"), "");
        assert_eq!(f.run(1, &["--drivers", &policy])["reason"], reason);
    }
}

#[test]
fn git_directory_rename_conflict_with_a_new_sibling_file_stays_neutral() {
    let f = Fixture::new(|repo, side| match side {
        "base" => put(&repo.join("old/first.rs"), "first"),
        "ours" => fs::rename(repo.join("old"), repo.join("new")).unwrap(),
        _ => put(&repo.join("old/second.rs"), "second"),
    });
    let result = f.run(1, &[]);
    assert_eq!(result["paths"], json!(["new/second.rs"]));
    assert_eq!(
        f.run(1, &["--ours-move", "old", "new"])["paths"],
        json!(["old/second.rs"])
    );
}

#[test]
fn a_renamed_stage_cannot_bypass_the_original_path_exclusion() {
    let f = Fixture::new(|repo, side| {
        if side == "ours" {
            fs::remove_file(repo.join("routes.rs")).unwrap();
        }
        let file = if side == "ours" {
            "new.rs"
        } else {
            "routes.rs"
        };
        put(
            &repo.join(file),
            &format!("shared first line\n{side}\nshared last line\n"),
        );
    });
    let marker = f.root.path().join("invoked");
    let policy = f.policy(
        "rs",
        &format!("touch {marker:?}"),
        r#"exclude = ["routes*.rs"]"#,
    );
    let result = f.run(1, &["--drivers", &policy]);
    assert_eq!(result["paths"], json!(["new.rs"]));
    assert_eq!(
        result["reason"],
        "conflict stages differ from input paths or modes"
    );
    assert!(!marker.exists());
}

#[test]
fn an_old_common_ancestor_cannot_override_a_newer_base() {
    let mut f = Fixture::new(|repo, side| put(&repo.join(side), side));
    f.ours = git(
        &f.repo,
        &["commit-tree", "ours^{tree}", "-p", "theirs", "-m", "child"],
    );
    assert_eq!(f.run(1, &[])["reason"], "base is not the unique merge base");
}

#[test]
fn auto_discovered_mergiraf_resolves_rust_and_typescript_conflicts_only() {
    // Adjacent additions to a Rust struct/enum/impl trigger a textual conflict in Tier 0a
    // (`git merge-tree --write-tree`), and auto-discovered `/usr/bin/mergiraf` resolves it in Tier 0b.
    assert!(
        Path::new("/usr/bin/mergiraf").is_file(),
        "expected /usr/bin/mergiraf on host"
    );
    let f = Fixture::new(|repo, side| {
        let rs = match side {
            "base" => "pub struct Config {\n    pub alpha: u32,\n}\n",
            "ours" => "pub struct Config {\n    pub alpha: u32,\n    pub beta: u32,\n}\n",
            _ => "pub struct Config {\n    pub alpha: u32,\n    pub gamma: u32,\n}\n",
        };
        let ts = match side {
            "base" => "export interface Item {\n  id: string;\n}\n",
            "ours" => "export interface Item {\n  id: string;\n  left: number;\n}\n",
            _ => "export interface Item {\n  id: string;\n  right: boolean;\n}\n",
        };
        put(&repo.join("src/lib.rs"), rs);
        put(&repo.join("web/item.ts"), ts);
        put(&repo.join(format!("clean/{side}.txt")), side);
    });

    // Zero --drivers passed: /usr/bin/mergiraf is auto-discovered for .rs and .ts.
    let result = f.run(0, &[]);
    assert_eq!(result["route"], "driver");
    assert_eq!(result["paths"], json!(["src/lib.rs", "web/item.ts"]));
    assert_eq!(result["conflicts"].as_array().unwrap().len(), 2);
    let tree = result["tree"].as_str().unwrap();
    let merged_rs = git(&f.repo, &["show", &format!("{tree}:src/lib.rs")]);
    assert!(merged_rs.contains("pub alpha: u32"), "{merged_rs}");
    assert!(merged_rs.contains("pub beta: u32"), "{merged_rs}");
    assert!(merged_rs.contains("pub gamma: u32"), "{merged_rs}");
    let merged_ts = git(&f.repo, &["show", &format!("{tree}:web/item.ts")]);
    assert!(merged_ts.contains("id: string"), "{merged_ts}");
    assert!(merged_ts.contains("left: number"), "{merged_ts}");
    assert!(merged_ts.contains("right: boolean"), "{merged_ts}");
    assert_eq!(
        git(&f.repo, &["show", &format!("{tree}:clean/ours.txt")]),
        "ours"
    );
    assert_eq!(
        git(&f.repo, &["show", &format!("{tree}:clean/theirs.txt")]),
        "theirs"
    );
}

#[test]
fn builtin_non_commutative_exclusions_fail_closed_without_policy() {
    for path in [
        "migrations/001.sql",
        "notes/README.md",
        "data/metrics.tsv",
        "adapters/schema/tables.rs",
        "data/schema/model.ts",
        "adapters/http/routes_api.blood",
    ] {
        let f = Fixture::new(|repo, side| {
            let body = match side {
                "base" => "pub struct S {\n    a: u32,\n}\n",
                "ours" => "pub struct S {\n    a: u32,\n    b: u32,\n}\n",
                _ => "pub struct S {\n    a: u32,\n    c: u32,\n}\n",
            };
            put(&repo.join(path), body);
        });
        let result = f.run(1, &[]);
        assert_eq!(result["route"], "neutral", "{path}");
        assert_eq!(result["paths"], json!([path]), "{path}");
        assert_eq!(result["conflicts"].as_array().unwrap().len(), 1, "{path}");
        assert!(
            result["reason"]
                .as_str()
                .unwrap()
                .contains("excluded conflict"),
            "{path}: {result}"
        );
    }
}

#[test]
fn custom_blood_merge_driver_argv_hook_invokes_and_reassembles_tree() {
    let f = Fixture::new(|repo, side| {
        let body = match side {
            "base" => "namespace demo\nfn base() -> i32 { 0 }\n",
            "ours" => "namespace demo\nfn base() -> i32 { 0 }\nfn ours() -> i32 { 1 }\n",
            _ => "namespace demo\nfn base() -> i32 { 0 }\nfn theirs() -> i32 { 2 }\n",
        };
        put(&repo.join("domains/demo/mod.blood"), body);
    });
    let tool = f.root.path().join("blood-merge");
    program(
        &tool,
        r#"
# Verify argv extra flag + repo-relative path + base/ours/theirs paths
test "$1" = "--mode=decl" || exit 2
test "$2" = "domains/demo/mod.blood" || exit 2
test "$#" = 5 || exit 2
cat "$4"
tail -n 1 "$5"
"#,
    );
    let policy = f.root.path().join("local-ci.toml");
    put(
        &policy,
        &format!("[merge.driver.blood]\nargv = [{tool:?}, \"--mode=decl\"]\n"),
    );
    let result = f.run(0, &["--drivers", policy.to_str().unwrap()]);
    assert_eq!(result["route"], "driver");
    assert_eq!(result["paths"], json!(["domains/demo/mod.blood"]));
    let tree = result["tree"].as_str().unwrap();
    let merged = git(
        &f.repo,
        &["show", &format!("{tree}:domains/demo/mod.blood")],
    );
    assert!(merged.contains("fn base() -> i32 { 0 }"), "{merged}");
    assert!(merged.contains("fn ours() -> i32 { 1 }"), "{merged}");
    assert!(merged.contains("fn theirs() -> i32 { 2 }"), "{merged}");
}
