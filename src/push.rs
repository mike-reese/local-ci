use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub struct Push {
    pub cwd: PathBuf,
    pub remote: String,
    pub source: String,
    pub destination: Option<String>,
}

fn split(line: &str) -> Vec<Vec<String>> {
    let mut quote = None;
    let mut escape = false;
    let mut segment = String::new();
    let mut result = Vec::new();
    for c in line.chars().chain(['\n']) {
        if escape {
            escape = false;
        } else if c == '\\' && quote != Some('\'') {
            escape = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            if c == '\'' || c == '"' {
                quote = Some(c);
            }
            if matches!(c, ';' | '&' | '|' | '\n' | '(' | ')') {
                if let Some(words) = shlex::split(&segment).filter(|s| !s.is_empty()) {
                    result.push(words);
                }
                segment.clear();
                if c == '(' || c == ')' {
                    result.push(vec![c.to_string()]);
                }
                continue;
            }
        }
        segment.push(c);
    }
    result
}

fn path(cwd: &Path, raw: &str) -> PathBuf {
    if let Some(tail) = raw.strip_prefix("~/") {
        if let Ok(home) = crate::config::home() {
            return home.join(tail);
        }
    }
    cwd.join(raw)
}

fn parse_git(mut args: &[String], mut cwd: PathBuf, actions: &mut Vec<Push>) {
    while let Some((token, rest)) = args.split_first() {
        args = rest;
        match token.as_str() {
            "push" => break,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
            | "--config-env" | "--exec-path" => {
                let Some((v, rest)) = args.split_first() else {
                    return;
                };
                if token == "-C" {
                    cwd = path(&cwd, v);
                }
                args = rest;
            }
            s if s.starts_with("-C") => cwd = path(&cwd, &s[2..]),
            s if s.starts_with('-') => continue,
            _ => return,
        }
        if args.is_empty() {
            return;
        }
    }
    let mut positions = Vec::new();
    let mut remote = None;
    let mut tokens = args.iter();
    while let Some(token) = tokens.next() {
        if token == "--" {
            positions.extend(tokens);
            break;
        }
        if matches!(token.as_str(), "--delete" | "--dry-run")
            || (token.starts_with('-') && !token.starts_with("--") && token.contains(['d', 'n']))
        {
            return;
        }
        if token == "--repo" {
            remote = tokens.next();
            continue;
        }
        if matches!(
            token.as_str(),
            "-o" | "--push-option" | "--receive-pack" | "--exec" | "--recurse-submodules"
        ) {
            tokens.next();
            continue;
        }
        if !token.starts_with('-') {
            positions.push(token);
        }
    }
    let mut positions = positions.into_iter();
    let remote = remote
        .or_else(|| positions.next())
        .cloned()
        .unwrap_or_else(|| "origin".into());
    let mut refs = positions.peekable();
    if refs.peek().is_none() {
        actions.push(Push {
            cwd,
            remote,
            source: "HEAD".into(),
            destination: None,
        });
    } else {
        for spec in refs {
            let spec = spec.trim_start_matches('+');
            let (src, dest) = spec.split_once(':').unwrap_or((spec, spec));
            if src.is_empty() || src.starts_with("refs/tags/") || dest.starts_with("refs/tags/") {
                continue;
            }
            actions.push(Push {
                cwd: cwd.clone(),
                remote: remote.clone(),
                source: src.into(),
                destination: (!dest.is_empty() && dest != "HEAD").then(|| dest.to_owned()),
            });
        }
    }
}

pub fn actions(command: &str, cwd: &Path) -> Vec<Push> {
    if !command.contains("push") && !command.contains("merge") {
        return Vec::new();
    }
    let mut cwd = cwd.to_owned();
    let mut stack = Vec::new();
    let mut actions = Vec::new();
    for tokens in split(command) {
        let mut args = &tokens[..];
        while let Some(arg) = args.first() {
            if arg == "env"
                || arg == "command"
                || arg.split_once('=').is_some_and(|(k, _)| {
                    !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
            {
                args = &args[1..];
            } else {
                break;
            }
        }
        let Some((raw, rest)) = args.split_first() else {
            continue;
        };
        let cmd = raw.rsplit('/').next().unwrap();
        match cmd {
            "(" => stack.push(cwd.clone()),
            ")" => {
                if let Some(prev) = stack.pop() {
                    cwd = prev;
                }
            }
            "cd" => {
                if let Some(dest) = rest.last() {
                    cwd = path(&cwd, dest);
                }
            }
            "git" if rest.iter().any(|v| v == "push") => parse_git(rest, cwd.clone(), &mut actions),
            "gh" if !rest.iter().any(|s| s == "--dry-run")
                && rest.starts_with(&["pr".into(), "merge".into()]) =>
            {
                actions.push(Push {
                    cwd: cwd.clone(),
                    remote: "origin".into(),
                    source: "refs/heads/main".into(),
                    destination: Some("main".into()),
                });
            }
            _ => {}
        }
    }
    actions
}
