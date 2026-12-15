mod workflow;

use anyhow::{ensure, Context, Result};
use clap::{Args, Parser};
use serde_json::json;
use std::ffi::OsString;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, ExitStatus};

pub(crate) const ABOUT: &str =
    "Run an explicit, unsigned check in a trusted directory without a daemon";

#[derive(Parser)]
#[command(version, about = ABOUT)]
struct Standalone {
    #[arg(
        long,
        help = "Write one JSON result to stdout and stream child output to stderr"
    )]
    json: bool,
    #[command(flatten)]
    check: Check,
}

#[derive(Args)]
pub(crate) struct Check {
    #[arg(
        long,
        default_value = ".",
        value_name = "PATH",
        help = "Working directory for the check"
    )]
    repo: PathBuf,
    #[arg(
        long,
        value_name = "TOML",
        help = "Run the named check workflow in order, relative to --repo"
    )]
    workflow: Option<PathBuf>,
    #[arg(
        last = true,
        value_name = "COMMAND",
        help = "Pass a program and its arguments after --. Runs as you without a shell or sandbox"
    )]
    command: Vec<OsString>,
}

pub fn check_main() -> ExitCode {
    let cli = Standalone::parse();
    cli.check.run(cli.json)
}

impl Check {
    fn launch(&mut self, json: bool, report: &mut serde_json::Value) -> Result<ExitStatus> {
        self.repo = self
            .repo
            .canonicalize()
            .with_context(|| format!("cannot resolve --repo {}", self.repo.display()))?;
        ensure!(
            self.repo.is_dir(),
            "expected a directory at {}",
            self.repo.display()
        );
        if let Some(file) = &self.workflow {
            ensure!(
                self.command.is_empty(),
                "use either --workflow or an explicit command"
            );
            return workflow::run(self, file, json, report);
        }
        self.execute(&self.command, json)
    }

    fn execute(&self, args: &[OsString], json: bool) -> Result<ExitStatus> {
        let (program, args) = args
            .split_first()
            .filter(|(program, _)| !program.is_empty())
            .context("specify a program after --")?;
        let mut child = Command::new(program);
        child
            .current_dir(&self.repo)
            .env("PWD", &self.repo)
            .args(args);
        if json {
            child.stdout(std::io::stderr());
        }
        child
            .status()
            .with_context(|| format!("cannot run {program:?} in {}", self.repo.display()))
    }

    pub(crate) fn run(mut self, json: bool) -> ExitCode {
        let mut report = json!({});
        let (code, signal, error) = match self.launch(json, &mut report) {
            Ok(status) => {
                let signal = status.signal();
                let code = status.code().unwrap_or(128 + signal.unwrap_or_default());
                (code, signal, None)
            }
            Err(error) => (2, None, Some(format!("{error:#}"))),
        };
        if json {
            let mut result = json!({
                "mode": "direct",
                "signed": false,
                "repo": self.repo.to_string_lossy(),
                "ok": code == 0,
                "exit_code": code,
                "signal": signal,
                "error": error,
            });
            if self.workflow.is_some() {
                result["workflow"] = report;
            }
            println!("{result}");
        } else if let Some(error) = error {
            eprintln!("direct check: {error}");
        } else if code != 0 {
            eprintln!(
                "direct check failed in {} (exit {code})",
                self.repo.display()
            );
        }
        ExitCode::from(code as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn launch_reads_current_bytes_each_time() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let mut check = Check {
            workflow: None,
            repo: repo.path().to_owned(),
            command: ["/usr/bin/test", "-s", "input"].map(OsString::from).into(),
        };
        for (bytes, expected) in [("value", 0), ("", 1), ("new value", 0)] {
            fs::write(repo.path().join("input"), bytes)?;
            assert_eq!(check.launch(false, &mut json!({}))?.code(), Some(expected));
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_directories_and_empty_programs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut check = Check {
            workflow: None,
            repo: dir.path().join("missing"),
            command: vec!["".into()],
        };
        assert!(check
            .launch(false, &mut json!({}))
            .unwrap_err()
            .to_string()
            .contains("cannot resolve"));
        fs::write(&check.repo, "")?;
        assert!(check
            .launch(false, &mut json!({}))
            .unwrap_err()
            .to_string()
            .contains("expected a directory"));
        check.repo = dir.path().to_owned();
        assert!(check
            .launch(false, &mut json!({}))
            .unwrap_err()
            .to_string()
            .contains("program after --"));
        Ok(())
    }
}
