//! `orbd.example.yaml` and the pages in `docs/` cannot go stale unnoticed.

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
        "wake_room_orbs",
        "running_orb_disk_headroom_gib",
        "region",
        "upload_mbit",
        "download_mbit",
        "after_secs",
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
        let known = known.lines().next().unwrap().replace(" or ", ", ");
        let known: Vec<&str> = known.trim_start_matches("one of ").split(", ").collect();
        for key in known {
            // Of the old form of the file, or refused.
            if ["offerings", "providers", "prefer"].contains(&key) {
                continue;
            }
            let has = |l: &str| {
                let l = l.trim_start().trim_start_matches("- ");
                l.strip_prefix(key).is_some_and(|l| l.starts_with(':'))
            };
            assert!(yaml.lines().any(has), "no {key} (of {block:?}): {e}");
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
    let mut pages = vec!["README.md".to_owned(), "guest/README.md".to_owned()];
    for f in std::fs::read_dir(root().join("docs")).unwrap() {
        pages.push(format!("docs/{}", f.unwrap().file_name().to_str().unwrap()));
    }
    for page in pages {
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
