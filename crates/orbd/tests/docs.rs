//! `orbd.example.yaml`, the `orbd.yaml` files in `examples/`, and the commands, agent settings and
//! links in the pages cannot go stale unnoticed. `container-e2e.sh` runs `examples/compose.yaml`.

use orbd::config::coordinator::CoordinatorConfig;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    let path = root().join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The example with its settings uncommented, but for those `leave_out` names. A setting is
/// `#key: ...`, or indented in a block, `#  key: ...`; prose has one space after the `#`.
fn uncommented(leave_out: &[&str]) -> String {
    let mut out = String::new();
    for line in read("orbd.example.yaml").lines() {
        let line = match line.strip_prefix('#') {
            Some(s) if s.starts_with("  ") || !s.starts_with(' ') => s,
            Some(_) => continue,
            None => line,
        };
        let key = line.trim_start().split(':').next().unwrap_or_default();
        if !leave_out.contains(&key) {
            out += &format!("{line}\n");
        }
    }
    out
}

fn load(yaml: &str) -> Result<CoordinatorConfig, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("orbd.yaml");
    std::fs::write(&path, yaml).unwrap();
    CoordinatorConfig::load(&path).map_err(|e| e.to_string())
}

#[test]
fn the_example_loads_as_it_is_and_uncommented() {
    load(&read("orbd.example.yaml")).unwrap();
    let all = load(&uncommented(&[])).unwrap();
    assert!(all.backup.is_some() && all.boat.is_some() && all.wake.is_some());
    assert_eq!(all.orb_types.len(), 2);
}

#[test]
fn the_defaults_in_the_example_are_those_of_the_code() {
    // Each stands there with its default: leaving it out changes nothing.
    for key in [
        "idle_orb_ttl_days",
        "running_orb_disk_headroom_gib",
        "region",
        "after_secs",
        "at_least_every_secs",
        "keep_copy_secs",
        "warn_gib",
        "auto_stop_secs",
        "api_url",
        "timeout_secs",
        "hook_timeout_secs",
        "listen",
        "state_dir",
        "heartbeat_interval_ms",
        "amp_url",
        "amp_cli",
        "amp_cli_update_interval_secs",
        "kvm",
        "arch",
        "ports",
    ] {
        let with = uncommented(&[]);
        let without = uncommented(&[key]);
        assert_ne!(with, without, "{key} is not in the example");
        let debug =
            |yaml: &str| format!("{:?}", load(yaml).unwrap_or_else(|e| panic!("{key}: {e}")));
        assert_eq!(debug(&with), debug(&without), "{key}");
    }
}

#[test]
fn the_example_has_every_setting() {
    let yaml = uncommented(&[]);
    for after in [
        "config_version: v2",
        "provider:\n  ",
        "    disk_gib: 40\n    ",
        "    egress:\n      ",
        "backup:\n  ",
        "boat:\n  ",
        "wake:\n  ",
    ] {
        // An unknown key's error lists the known ones.
        let (block, indent) = after.split_once('\n').unwrap_or((after, ""));
        let bad = yaml.replacen(
            &format!("{block}\n{indent}"),
            &format!("{block}\n{indent}zzz: 1\n{indent}"),
            1,
        );
        let e = load(&bad).expect_err(block);
        let (_, known) = e.split_once("unknown field `zzz`, expected ").expect(&e);
        let known = known
            .lines()
            .next()
            .unwrap()
            .replace('`', "")
            .replace(" or ", ", ");
        let known: Vec<&str> = known.trim_start_matches("one of ").split(", ").collect();
        for key in known {
            if key == "fake" {
                continue; // for tests
            }
            let has = |l: &str| {
                let l = l.trim_start().trim_start_matches("- ");
                l.strip_prefix(key).is_some_and(|l| l.starts_with(':'))
            };
            assert!(yaml.lines().any(has), "no {key} (of {block:?}): {e}");
        }
    }
}

/// The files in `dir`, as `dir/name`.
fn files(dir: &str) -> Vec<String> {
    let all = std::fs::read_dir(root().join(dir)).unwrap();
    all.map(|f| format!("{dir}/{}", f.unwrap().file_name().to_str().unwrap()))
        .collect()
}

#[test]
fn the_examples_load() {
    let mut loaded = 0;
    for f in files("examples") {
        if f.ends_with(".yaml") && f != "examples/compose.yaml" {
            load(&read(&f)).unwrap_or_else(|e| panic!("{f}: {e}"));
            loaded += 1;
        }
    }
    assert!(loaded > 0);
}

/// The Markdown pages that users read.
fn pages() -> Vec<String> {
    let mut pages = vec!["README.md".into(), "guest/README.md".into()];
    pages.push("examples/README.md".into());
    pages.extend(files("docs"));
    pages
}

#[test]
fn the_commands_and_agent_settings_in_the_pages_exist() {
    let orbd = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
            .args(args)
            .arg("--help")
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.success(), text(&out.stdout) + &text(&out.stderr))
    };
    let known = orbd(&["agent"]).1;
    let mut commands = 0;
    for page in pages() {
        let text = read(&page);
        // In a line of a code block, or between backticks: `orbd ...`, or `docker exec orbd orbd ...`.
        let mut code = false;
        for line in text.lines() {
            if line.trim_start().starts_with("```") {
                code = !code;
                continue;
            }
            let parts = if code {
                vec![line]
            } else {
                line.split('`').skip(1).step_by(2).collect()
            };
            for part in parts {
                let part = part.split(" #").next().unwrap().trim();
                let part = match part.split_once("docker exec ") {
                    Some((_, exec)) => {
                        let c = exec.split_once(" orbd ").map_or("", |(_, c)| c);
                        c.strip_prefix("orbd ").unwrap_or(c) // after `-it orbd`
                    }
                    None => part.strip_prefix("orbd ").unwrap_or(""),
                };
                let args: Vec<&str> = part
                    .split([')', '|', '&'])
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .filter(|a| *a != "…")
                    .collect();
                if !args.is_empty() {
                    let (ok, out) = orbd(&args);
                    assert!(ok, "{page}: orbd {part}: {out}");
                    commands += 1;
                }
            }
        }
    }
    assert!(commands > 20, "only {commands} commands found");
    for page in pages().into_iter().chain(files("examples")) {
        let text = read(&page);
        for name in text.split(|c: char| !(c.is_ascii_uppercase() || c == '_')) {
            let agents = name.starts_with("ORBD_") && name != "ORBD_CONFIG";
            let has = |end| known.contains(&format!("[env: {name}{end}"));
            assert!(!agents || has("]") || has("="), "{page}: {name}");
        }
        // What the pages download is there: `url=` in the README is that of examples/.
        for (url, dir) in [("$url/", "examples/"), ("/samcm/orbd/main/", "")] {
            for file in text.split(url).skip(1) {
                let file = file.split_whitespace().next().unwrap();
                assert!(root().join(dir).join(file).exists(), "{page}: {file}");
            }
        }
    }
}

/// The anchors GitHub gives a page's headings.
fn anchors(page: &str) -> Vec<String> {
    let mut code = false;
    let mut out = Vec::new();
    for line in page.lines() {
        if line.trim_start().starts_with("```") {
            code = !code;
        } else if let Some(h) = line.strip_prefix('#').filter(|_| !code) {
            let h = h.trim_start_matches('#').trim().to_lowercase();
            let kept = h
                .chars()
                .filter(|c| c.is_alphanumeric() || " -_".contains(*c));
            out.push(kept.collect::<String>().replace(' ', "-"));
        }
    }
    out
}

#[test]
fn links_between_the_pages_lead_somewhere() {
    for page in pages() {
        for link in read(&page).split("](").skip(1) {
            let link = link.split(')').next().unwrap();
            if link.starts_with("https://") {
                continue;
            }
            let (file, anchor) = link.split_once('#').unwrap_or((link, ""));
            let target = match file {
                "" => page.clone(),
                f => format!("{}/{f}", Path::new(&page).parent().unwrap().display()),
            };
            let target = target.trim_start_matches('/');
            let text = read(target);
            assert!(
                anchor.is_empty() || anchors(&text).iter().any(|a| a == anchor),
                "{page}: {link}"
            );
        }
    }
}
