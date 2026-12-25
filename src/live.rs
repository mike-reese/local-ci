use crate::config::atomic;
use crate::engine::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROGRESS_FILE: &str = "progress.json";
const MAX_ACTIVE_COMMANDS: usize = 6;
const MAX_COMMAND_CHARS: usize = 100;
const CPU_PROGRESS_THRESHOLD_MS: u64 = 50;
const MAX_CGROUP_WALK_DEPTH: usize = 12;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepProgress {
    pub job_id: u64,
    pub step_index: usize,
    pub step_total: usize,
    pub command: String,
    pub started_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

pub fn write_step_progress(out_dir: &Path, progress: &StepProgress) {
    let Ok(bytes) = serde_json::to_vec(progress) else {
        return;
    };
    let _ = atomic(&out_dir.join(PROGRESS_FILE), &bytes, 0o644);
}

pub fn read_step_progress(data_dir: &Path, job_id: u64) -> Option<StepProgress> {
    let path = data_dir
        .join("jobs")
        .join(job_id.to_string())
        .join("out")
        .join(PROGRESS_FILE);
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_peak_bytes: Option<u64>,
    pub tasks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_commands: Vec<String>,
}

pub fn parse_cpu_usage_ms(cpu_stat: &str) -> Option<u64> {
    for line in cpu_stat.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("usage_usec") {
            let usec = parts.next()?.parse::<u64>().ok()?;
            return Some(usec / 1000);
        }
    }
    None
}

pub fn parse_cgroup_u64(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

pub fn find_unit_cgroup(cgroup_root: &Path, unit: &str) -> Option<PathBuf> {
    if unit.is_empty() || !cgroup_root.is_dir() {
        return None;
    }
    let mut stack = vec![(cgroup_root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_CGROUP_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.file_name().to_str() == Some(unit) {
                return Some(path);
            }
            if depth < MAX_CGROUP_WALK_DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }
    None
}

fn collect_cgroup_pids(cgroup_dir: &Path) -> Vec<u32> {
    let mut pids = BTreeSet::new();
    let mut stack = vec![cgroup_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(text) = fs::read_to_string(dir.join("cgroup.procs")) {
            for line in text.lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    pids.insert(pid);
                }
            }
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
    pids.into_iter().collect()
}

fn read_proc_cmdline(pid: u32) -> Option<Vec<String>> {
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let args: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    if args.is_empty() {
        None
    } else {
        Some(args)
    }
}

fn read_proc_ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let mut fields = stat[rparen + 1..].split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

fn program_basename(arg0: &str) -> &str {
    Path::new(arg0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(arg0)
}

fn is_outer_wrapper(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return true;
    };
    let bin = program_basename(first);
    if bin == "bwrap" {
        return true;
    }
    if bin == "local-ci"
        && matches!(
            args.get(1).map(String::as_str),
            Some("worker" | "worker-steps")
        )
    {
        return true;
    }
    if matches!(
        args.get(1).map(String::as_str),
        Some("--meter-stage" | "--run-stage")
    ) {
        return true;
    }
    false
}

fn is_shell_or_launcher(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    matches!(
        program_basename(first),
        "sh" | "bash" | "dash" | "zsh" | "verify"
    )
}

fn extract_blood_subcommand(args: &[String]) -> Option<&str> {
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(
            arg,
            "--db"
                | "--slowest"
                | "-o"
                | "--output"
                | "--target-dir"
                | "--manifest-path"
                | "--store"
                | "--jobs"
                | "-j"
                | "--profile"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

pub fn infer_stage(cmdlines: &[Vec<String>]) -> Option<String> {
    let mut run_stages = BTreeSet::new();
    let mut meter_stages = BTreeSet::new();
    let mut fallback_stages = BTreeSet::new();

    for args in cmdlines {
        if args.is_empty() {
            continue;
        }
        for pair in args.windows(2) {
            match pair[0].as_str() {
                "--run-stage" => {
                    if let Ok(val) = serde_json::from_str::<Value>(&pair[1]) {
                        if let Some(stage) = val.get("stage").and_then(Value::as_str) {
                            let trimmed = stage.trim();
                            if !trimmed.is_empty() {
                                run_stages.insert(trimmed.to_owned());
                            }
                        }
                    }
                }
                "--meter-stage" => {
                    if let Some(stem) = Path::new(&pair[1]).file_stem().and_then(|s| s.to_str()) {
                        let trimmed = stem.trim();
                        if !trimmed.is_empty() {
                            meter_stages.insert(trimmed.to_owned());
                        }
                    }
                }
                "--stage" => {
                    let trimmed = pair[1].trim();
                    if !trimmed.is_empty() {
                        run_stages.insert(trimmed.to_owned());
                    }
                }
                _ => {}
            }
        }
        if is_outer_wrapper(args) {
            continue;
        }
        let bin = program_basename(&args[0]);
        match bin {
            "blood" => {
                if let Some(sub) = extract_blood_subcommand(args) {
                    if matches!(sub, "build" | "test" | "check" | "lint" | "smoke") {
                        fallback_stages.insert(sub.to_owned());
                    }
                }
            }
            "cargo" => {
                if let Some(sub) = args.get(1).map(String::as_str) {
                    match sub {
                        "build" | "test" | "check" => {
                            fallback_stages.insert(sub.to_owned());
                        }
                        "clippy" => {
                            fallback_stages.insert("lint".to_owned());
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let chosen = if !run_stages.is_empty() {
        run_stages
    } else if !meter_stages.is_empty() {
        meter_stages
    } else {
        fallback_stages
    };

    if chosen.is_empty() {
        None
    } else {
        Some(chosen.into_iter().collect::<Vec<_>>().join("+"))
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let prefix: String = text.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

fn normalize_command(args: &[String]) -> Option<String> {
    let first = args.first()?;
    let bin = program_basename(first);
    if bin.is_empty() {
        return None;
    }
    if bin == "blood" {
        let mut parts = vec!["blood".to_owned()];
        let mut subcommand_seen = false;
        let mut i = 1;
        while i < args.len() {
            let arg = args[i].as_str();
            if matches!(
                arg,
                "--db"
                    | "--slowest"
                    | "-o"
                    | "--output"
                    | "--target-dir"
                    | "--manifest-path"
                    | "--store"
                    | "--jobs"
                    | "-j"
            ) {
                i += 2;
                continue;
            }
            if matches!(arg, "--json" | "-q" | "--quiet" | "-v" | "--verbose") {
                i += 1;
                continue;
            }
            if !subcommand_seen && !arg.starts_with('-') {
                parts.push(arg.to_owned());
                subcommand_seen = true;
                i += 1;
                continue;
            }
            if matches!(
                arg,
                "--release" | "--debug" | "--all" | "--workspace" | "--no-run"
            ) {
                parts.push(arg.to_owned());
            }
            i += 1;
        }
        return Some(truncate_chars(&parts.join(" "), MAX_COMMAND_CHARS));
    }

    let mut parts = vec![bin.to_owned()];
    for arg in args.iter().skip(1) {
        let cleaned = arg.trim();
        if !cleaned.is_empty() {
            parts.push(cleaned.to_owned());
        }
    }
    Some(truncate_chars(&parts.join(" "), MAX_COMMAND_CHARS))
}

pub fn summarize_commands(cmdlines: &[Vec<String>]) -> Vec<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for args in cmdlines {
        if is_outer_wrapper(args) {
            continue;
        }
        if let Some(cmd) = normalize_command(args) {
            *counts.entry(cmd).or_insert(0) += 1;
        }
    }
    let mut entries: Vec<(String, usize)> = counts.into_iter().collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    entries
        .into_iter()
        .take(MAX_ACTIVE_COMMANDS)
        .map(|(cmd, count)| {
            if count > 1 {
                let prefix = format!("{count}x ");
                let budget = MAX_COMMAND_CHARS.saturating_sub(prefix.chars().count());
                format!("{prefix}{}", truncate_chars(&cmd, budget))
            } else {
                truncate_chars(&cmd, MAX_COMMAND_CHARS)
            }
        })
        .collect()
}

pub fn snapshot_from(
    cgroup_dir: Option<&Path>,
    progress: Option<StepProgress>,
    now_unix: u64,
) -> Option<LiveSnapshot> {
    if cgroup_dir.is_none() && progress.is_none() {
        return None;
    }

    let mut cpu_ms = None;
    let mut memory_bytes = None;
    let mut memory_peak_bytes = None;
    let mut tasks = 0usize;
    let mut all_cmdlines = Vec::new();
    let mut leaf_cmdlines = Vec::new();
    let mut cgroup_started_unix = None;

    if let Some(dir) = cgroup_dir {
        cpu_ms = fs::read_to_string(dir.join("cpu.stat"))
            .ok()
            .and_then(|s| parse_cpu_usage_ms(&s));
        memory_bytes = fs::read_to_string(dir.join("memory.current"))
            .ok()
            .and_then(|s| parse_cgroup_u64(&s));
        memory_peak_bytes = fs::read_to_string(dir.join("memory.peak"))
            .ok()
            .and_then(|s| parse_cgroup_u64(&s));
        cgroup_started_unix = dir
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());

        let pids = collect_cgroup_pids(dir);
        tasks = pids.len();

        let mut proc_cmdlines: HashMap<u32, Vec<String>> = HashMap::new();
        let mut parents_of_active: HashSet<u32> = HashSet::new();
        let pid_set: HashSet<u32> = pids.iter().copied().collect();

        for &pid in &pids {
            if let Some(args) = read_proc_cmdline(pid) {
                all_cmdlines.push(args.clone());
                proc_cmdlines.insert(pid, args);
            }
        }

        for &pid in &pids {
            if let Some(ppid) = read_proc_ppid(pid) {
                if pid_set.contains(&ppid) {
                    parents_of_active.insert(ppid);
                }
            }
        }

        for &pid in &pids {
            let Some(args) = proc_cmdlines.get(&pid) else {
                continue;
            };
            if is_outer_wrapper(args) {
                continue;
            }
            if is_shell_or_launcher(args) && parents_of_active.contains(&pid) {
                continue;
            }
            leaf_cmdlines.push(args.clone());
        }
    }

    let inferred_stage = infer_stage(&all_cmdlines);
    let active_commands = summarize_commands(&leaf_cmdlines);

    let (elapsed_secs, step_index, step_total, command, stage) = match progress {
        Some(p) => (
            Some(now_unix.saturating_sub(p.started_at_unix)),
            Some(p.step_index),
            Some(p.step_total),
            Some(p.command),
            p.stage.or(inferred_stage),
        ),
        None => (
            cgroup_started_unix.map(|ts| now_unix.saturating_sub(ts)),
            None,
            None,
            None,
            inferred_stage,
        ),
    };

    Some(LiveSnapshot {
        elapsed_secs,
        step_index,
        step_total,
        command,
        stage,
        cpu_ms,
        memory_bytes,
        memory_peak_bytes,
        tasks,
        active_commands,
    })
}

pub fn snapshot(data_dir: &Path, job_id: u64) -> Option<LiveSnapshot> {
    let progress = read_step_progress(data_dir, job_id);
    let unit = crate::runner::unit(job_id);
    let cgroup_dir = find_unit_cgroup(Path::new("/sys/fs/cgroup"), &unit);
    snapshot_from(cgroup_dir.as_deref(), progress, now_unix())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserveDelta {
    pub cpu_delta_ms: u64,
    pub stalled_secs: u64,
    pub state_changed: bool,
    pub stage_changed: bool,
}

#[derive(Debug, Clone)]
pub struct StallTracker {
    pub last_cpu_ms: Option<u64>,
    pub last_stage: Option<String>,
    pub last_commands: Vec<String>,
    pub last_progress_at: Instant,
    pub last_emit_at: Option<Instant>,
    pub last_state: Option<State>,
    progress_cpu_ms: Option<u64>,
}

impl StallTracker {
    pub fn new(now: Instant) -> Self {
        Self {
            last_cpu_ms: None,
            last_stage: None,
            last_commands: Vec::new(),
            last_progress_at: now,
            last_emit_at: None,
            last_state: None,
            progress_cpu_ms: None,
        }
    }

    pub fn observe(
        &mut self,
        now: Instant,
        state: Option<State>,
        snap: Option<&LiveSnapshot>,
    ) -> ObserveDelta {
        let state_changed = self.last_state != state;
        let stage = snap.and_then(|s| s.stage.clone());
        let stage_changed = self.last_stage != stage;
        let cpu_ms = snap.and_then(|s| s.cpu_ms);
        let cpu_delta_ms = match (self.last_cpu_ms, cpu_ms) {
            (Some(prev), Some(curr)) => curr.saturating_sub(prev),
            _ => 0,
        };
        let cumulative_cpu_delta_ms = match (self.progress_cpu_ms, cpu_ms) {
            (Some(base), Some(curr)) => curr.saturating_sub(base),
            _ => cpu_delta_ms,
        };
        let commands = snap.map(|s| s.active_commands.clone()).unwrap_or_default();
        let commands_changed = !commands.is_empty() && commands != self.last_commands;

        let made_progress = cpu_delta_ms >= CPU_PROGRESS_THRESHOLD_MS
            || cumulative_cpu_delta_ms >= CPU_PROGRESS_THRESHOLD_MS
            || state_changed
            || stage_changed
            || commands_changed;

        let stalled_secs = if made_progress {
            self.last_progress_at = now;
            if cpu_ms.is_some() || state_changed {
                self.progress_cpu_ms = cpu_ms;
            }
            0
        } else {
            now.saturating_duration_since(self.last_progress_at)
                .as_secs()
        };

        if cpu_ms.is_some() || state_changed {
            self.last_cpu_ms = cpu_ms;
            if self.progress_cpu_ms.is_none() {
                self.progress_cpu_ms = cpu_ms;
            }
        }
        self.last_state = state;
        self.last_stage = stage;
        if !commands.is_empty() || state_changed {
            self.last_commands = commands;
        }

        ObserveDelta {
            cpu_delta_ms,
            stalled_secs,
            state_changed,
            stage_changed,
        }
    }

    pub fn should_emit(&self, now: Instant, interval: Duration, delta: &ObserveDelta) -> bool {
        if interval.is_zero() {
            return false;
        }
        let Some(last) = self.last_emit_at else {
            return true;
        };
        delta.state_changed
            || delta.stage_changed
            || now.saturating_duration_since(last) >= interval
    }

    pub fn mark_emitted(&mut self, now: Instant) {
        self.last_emit_at = Some(now);
    }
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1}GiB", bytes as f64 / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1}MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{}KiB", bytes / 1024)
    } else {
        format!("{bytes}B")
    }
}

fn format_cpu_delta(delta_ms: u64) -> String {
    if delta_ms >= 1000 {
        format!("(+{}s)", delta_ms / 1000)
    } else if delta_ms > 0 {
        format!("(+{delta_ms}ms)")
    } else {
        "(+0s)".to_owned()
    }
}

pub fn format_watch_line(
    job_id: Option<u64>,
    state: &str,
    elapsed_secs: u64,
    snap: Option<&LiveSnapshot>,
    delta: &ObserveDelta,
    stall_warn_secs: u64,
) -> String {
    let stalled = stall_warn_secs > 0 && delta.stalled_secs >= stall_warn_secs;
    let mut parts = Vec::new();
    if stalled {
        parts.push("[local-ci watch] STALL_WARNING".to_owned());
    } else {
        parts.push("[local-ci watch]".to_owned());
    }
    if let Some(id) = job_id {
        parts.push(format!("job={id}"));
    }
    parts.push(format!("state={state}"));
    parts.push(format!("elapsed={elapsed_secs}s"));
    if stalled {
        parts.push(format!("stalled={}s", delta.stalled_secs));
    }
    if let Some(s) = snap {
        if let (Some(idx), Some(total)) = (s.step_index, s.step_total) {
            parts.push(format!("step={idx}/{total}"));
        }
        if let Some(stage) = &s.stage {
            parts.push(format!("stage={stage}"));
        }
        if let Some(cpu_ms) = s.cpu_ms {
            parts.push(format!(
                "cpu={}s {}",
                cpu_ms / 1000,
                format_cpu_delta(delta.cpu_delta_ms)
            ));
        }
        if let Some(mem) = s.memory_bytes {
            parts.push(format!("mem={}", format_bytes(mem)));
        }
        if s.tasks > 0 {
            parts.push(format!("tasks={}", s.tasks));
        }
        if !s.active_commands.is_empty() {
            parts.push(format!("active=[{}]", s.active_commands.join(", ")));
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn parse_cpu_stat_and_cgroup_u64() {
        let stat = "usage_usec 4605483249\nuser_usec 4509948053\nsystem_usec 95535196\n";
        assert_eq!(parse_cpu_usage_ms(stat), Some(4_605_483));
        assert_eq!(parse_cpu_usage_ms("user_usec 100\n"), None);
        assert_eq!(parse_cgroup_u64("19679563776\n"), Some(19_679_563_776));
        assert_eq!(parse_cgroup_u64("max\n"), None);
        assert_eq!(parse_cgroup_u64(""), None);
    }

    #[test]
    fn find_unit_cgroup_locates_nested_runner_unit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let nested = root
            .path()
            .join("user.slice/user-1000.slice/user@1000.service/local.slice/local-ci.slice/local-ci-land.slice/local-ci-runner@535.service");
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("cpu.stat"), "usage_usec 2816000000\n")?;
        fs::write(nested.join("memory.current"), "15891378995\n")?;
        fs::write(nested.join("memory.peak"), "21120409600\n")?;
        fs::write(nested.join("cgroup.procs"), "")?;

        let found = find_unit_cgroup(root.path(), "local-ci-runner@535.service");
        assert_eq!(found.as_deref(), Some(nested.as_path()));
        assert_eq!(
            find_unit_cgroup(root.path(), "local-ci-runner@999.service"),
            None
        );

        let progress = StepProgress {
            job_id: 535,
            step_index: 1,
            step_total: 1,
            command: "./checks/runner/verify".into(),
            started_at_unix: 1000,
            stage: Some("build+test".into()),
        };
        let snap = snapshot_from(Some(&nested), Some(progress), 1240).expect("snapshot");
        assert_eq!(snap.elapsed_secs, Some(240));
        assert_eq!(snap.step_index, Some(1));
        assert_eq!(snap.step_total, Some(1));
        assert_eq!(snap.stage.as_deref(), Some("build+test"));
        assert_eq!(snap.cpu_ms, Some(2_816_000));
        assert_eq!(snap.memory_bytes, Some(15_891_378_995));
        assert_eq!(snap.memory_peak_bytes, Some(21_120_409_600));
        assert_eq!(snap.tasks, 0);
        assert!(snapshot_from(None, None, 1240).is_none());
        Ok(())
    }

    #[test]
    fn step_progress_round_trip() -> Result<()> {
        let data = tempfile::tempdir()?;
        let out = data.path().join("jobs/42/out");
        fs::create_dir_all(&out)?;
        let expected = StepProgress {
            job_id: 42,
            step_index: 2,
            step_total: 3,
            command: "cargo test --release".into(),
            started_at_unix: 1_700_000_000,
            stage: Some("artifact_build".into()),
        };
        write_step_progress(&out, &expected);
        assert_eq!(read_step_progress(data.path(), 42), Some(expected));
        assert_eq!(read_step_progress(data.path(), 99), None);
        Ok(())
    }

    #[test]
    fn summarize_commands_and_infer_stage_on_real_blood_processes() {
        let mut cmdlines: Vec<Vec<String>> = vec![
            vec![
                "/home/mike/.local/bin/local-ci".into(),
                "worker".into(),
                "535".into(),
            ],
            vec![
                "/usr/bin/bwrap".into(),
                "--unshare-user".into(),
                "--".into(),
                "/tmp/ci/local-ci".into(),
                "worker-steps".into(),
            ],
            vec![
                "/tmp/ci/local-ci".into(),
                "worker-steps".into(),
                "535".into(),
                "16".into(),
                "abc".into(),
            ],
            vec![
                "/proc/self/exe".into(),
                "--run-stage".into(),
                r#"{"mode":"full","stage":"test","head":"d55a","binary":"/tmp/ci/lifeos"}"#.into(),
            ],
            vec![
                "/proc/self/exe".into(),
                "--run-stage".into(),
                r#"{"mode":"full","stage":"build","head":"d55a","binary":"/tmp/ci/lifeos"}"#.into(),
            ],
            vec![
                "/tmp/ci/target/blood/k2/attempt-1/tools/commands/../blood".into(),
                "--db".into(),
                "/tmp/ci/stores/release-native".into(),
                "--json".into(),
                "build".into(),
                "--release".into(),
                "lifeos.main".into(),
                "-o".into(),
                "/tmp/ci/src/out/lifeos".into(),
            ],
        ];
        for shard in 0..8 {
            cmdlines.push(vec![
                "/tmp/ci/target/blood/k2/attempt-1/tools/commands/../blood".into(),
                "--db".into(),
                "/tmp/ci/stores/release-native".into(),
                "--json".into(),
                "test".into(),
                "--release".into(),
                "--slowest".into(),
                (160 + shard * 10).to_string(),
                format!("checks/mod_{shard}_tests.blood"),
            ]);
        }

        assert_eq!(infer_stage(&cmdlines).as_deref(), Some("build+test"));
        let summary = summarize_commands(&cmdlines);
        assert_eq!(
            summary,
            vec![
                "8x blood test --release".to_owned(),
                "blood build --release".to_owned(),
            ]
        );

        let smoke_only = vec![vec![
            "/proc/self/exe".into(),
            "--run-stage".into(),
            r#"{"mode":"full","stage":"smoke"}"#.into(),
        ]];
        assert_eq!(infer_stage(&smoke_only).as_deref(), Some("smoke"));

        let clippy_only = vec![vec![
            "/usr/bin/cargo".into(),
            "clippy".into(),
            "--all-targets".into(),
        ]];
        assert_eq!(infer_stage(&clippy_only).as_deref(), Some("lint"));

        // Truncation and cap to 6 entries.
        let mut many: Vec<Vec<String>> = (0..10)
            .map(|i| vec![format!("/usr/bin/tool-{i}"), "x".repeat(150)])
            .collect();
        many.push(vec!["/usr/bin/bwrap".into(), "--ro-bind".into()]);
        let capped = summarize_commands(&many);
        assert_eq!(capped.len(), MAX_ACTIVE_COMMANDS);
        assert!(capped
            .iter()
            .all(|entry| entry.chars().count() <= MAX_COMMAND_CHARS));
    }

    #[test]
    fn stall_tracker_detects_hang_and_recovers_on_cpu_or_stage_change() {
        let t0 = Instant::now();
        let mut tracker = StallTracker::new(t0);

        let snap_active = LiveSnapshot {
            elapsed_secs: Some(10),
            step_index: Some(1),
            step_total: Some(1),
            stage: Some("build+test".into()),
            cpu_ms: Some(10_000),
            memory_bytes: Some(15_891_378_995),
            tasks: 23,
            active_commands: vec![
                "blood build --release".into(),
                "8x blood test --release".into(),
            ],
            ..Default::default()
        };

        // Initial observation -> active, not stalled.
        let d0 = tracker.observe(t0, Some(State::Running), Some(&snap_active));
        assert!(d0.state_changed);
        assert_eq!(d0.stalled_secs, 0);

        // Active CPU burn -> stalled_secs remains 0.
        let mut snap_burn = snap_active.clone();
        snap_burn.cpu_ms = Some(152_000);
        let d1 = tracker.observe(
            t0 + Duration::from_secs(15),
            Some(State::Running),
            Some(&snap_burn),
        );
        assert_eq!(d1.cpu_delta_ms, 142_000);
        assert_eq!(d1.stalled_secs, 0);
        let normal_line = format_watch_line(Some(535), "running", 240, Some(&snap_burn), &d1, 120);
        assert!(!normal_line.contains("STALL_WARNING"));
        assert!(normal_line.contains("[local-ci watch] job=535 state=running elapsed=240s"));
        assert!(normal_line.contains("step=1/1 stage=build+test cpu=152s (+142s) mem=14.8GiB"));
        assert!(normal_line
            .contains("tasks=23 active=[blood build --release, 8x blood test --release]"));

        // Zero CPU delta + unchanged commands -> climbs past stall threshold.
        let d2 = tracker.observe(
            t0 + Duration::from_secs(140),
            Some(State::Running),
            Some(&snap_burn),
        );
        assert_eq!(d2.cpu_delta_ms, 0);
        assert_eq!(d2.stalled_secs, 125);
        let warn_line = format_watch_line(Some(535), "running", 365, Some(&snap_burn), &d2, 120);
        assert!(warn_line.starts_with("[local-ci watch] STALL_WARNING"));
        assert!(warn_line.contains("stalled=125s"));

        // CPU resumes -> stalled_secs resets to 0.
        let mut snap_resumed = snap_burn.clone();
        snap_resumed.cpu_ms = Some(152_200);
        let d3 = tracker.observe(
            t0 + Duration::from_secs(145),
            Some(State::Running),
            Some(&snap_resumed),
        );
        assert_eq!(d3.cpu_delta_ms, 200);
        assert_eq!(d3.stalled_secs, 0);

        // Stall again, then stage changes -> stalled_secs resets to 0.
        let d4 = tracker.observe(
            t0 + Duration::from_secs(270),
            Some(State::Running),
            Some(&snap_resumed),
        );
        assert_eq!(d4.stalled_secs, 125);

        let mut snap_stage = snap_resumed.clone();
        snap_stage.stage = Some("smoke".into());
        let d5 = tracker.observe(
            t0 + Duration::from_secs(275),
            Some(State::Running),
            Some(&snap_stage),
        );
        assert!(d5.stage_changed);
        assert_eq!(d5.stalled_secs, 0);
    }
}
