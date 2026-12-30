//! `orbd agent drain`: asks the coordinator for one step after the other
//! (`coordinator::draining`), and starts the moves. It keeps nothing: run again, it goes on.

use super::status::close;
use super::{CliError, Exit, orbs_client, size};
use orbd_proto::control::v1 as pb;
use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(1);
/// How often it says what it is at, also if nothing changed.
const SAY: Duration = Duration::from_secs(60);
/// How long the agent may be away.
const AWAY: Duration = Duration::from_secs(30);

/// Whoever started it may be gone, and what is printed go nowhere: then it stops, too.
fn say(line: &str) -> Result<(), CliError> {
    writeln!(std::io::stdout(), "{line}")
        .map_err(|_| CliError::new(Exit::Stopped, "stopped: nobody reads what this prints"))
}

/// Moves one orb: why not, if so.
async fn start(socket: &Path, ask: pb::MoveOrbRequest) -> Result<(), String> {
    let mut c = orbs_client(socket).await.map_err(|e| e.message)?;
    let r = c.move_orb(ask).await;
    r.map(drop).map_err(|s| s.message().to_owned())
}

pub async fn drain(socket: &Path, id: &str, lose_processes: bool) -> Result<String, CliError> {
    static STOP: AtomicBool = AtomicBool::new(false);
    tokio::spawn(async {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("stops after the present move; Ctrl-C again: now, and the move goes on");
        STOP.store(true, SeqCst);
        let _ = tokio::signal::ctrl_c().await;
        std::process::exit(Exit::Stopped as i32);
    });
    say(close(socket, id).await?.1.trim_end())?;
    let again = format!("`orbd agent drain {id}` goes on");
    // Every orb that was there, and its size; those of them that stay, and why.
    let mut seen = BTreeMap::<String, u64>::new();
    let mut stays = BTreeMap::<String, String>::new();
    let mut before = BTreeSet::new();
    let mut last = (String::new(), Instant::now());
    let mut there = Instant::now();
    let mut moving: Option<(String, tokio::task::JoinHandle<Result<(), String>>)> = None;
    loop {
        let mut news = Vec::new();
        if let Some((amp, task)) = moving.take_if(|(_, task)| task.is_finished())
            && let Err(why) = task.await.unwrap_or_else(|e| Err(e.to_string()))
        {
            news.push((amp, why));
        }
        let ask = pb::DrainAgentRequest {
            agent_id: id.into(),
            lose_processes,
            stay: stays
                .keys()
                .chain(news.iter().map(|n| &n.0))
                .cloned()
                .collect(),
        };
        let r = orbs_client(socket).await.map_err(|e| e.hint(&again))?;
        let r = { r }.drain_agent(ask).await;
        let r = r.map_err(|s| CliError::from_status(&s, None).hint(&again))?;
        let r = r.into_inner();
        if !r.closed {
            let m = format!("{id} was opened meanwhile: it gets orbs again, and the drain ends");
            return Err(CliError::new(Exit::Failed, m));
        }
        for o in &r.orbs {
            let bytes = seen.entry(o.amp_orb_id.clone()).or_default();
            *bytes = o.bytes.max(*bytes);
        }
        let orb = |amp: &str| {
            let bytes = seen.get(amp).copied().filter(|b| *b > 0);
            bytes.map_or(amp.into(), |b| format!("{amp} ({})", size(Some(b))))
        };
        let refused = r.orbs.iter().filter(|o| !o.stays.is_empty());
        news.extend(refused.map(|o| (o.amp_orb_id.clone(), o.stays.clone())));
        for (amp, why) in news {
            if let Entry::Vacant(e) = stays.entry(amp) {
                say(&format!("{} stays: {why}", orb(e.key())))?;
                e.insert(why);
            }
        }
        let here: BTreeSet<_> = r.orbs.iter().map(|o| o.amp_orb_id.clone()).collect();
        let (all, mut off) = (seen.len(), seen.len() - here.len());
        for (n, amp) in before.difference(&here).enumerate() {
            let n = off + n + 1 - before.difference(&here).count();
            say(&format!("{n} of {all}: {} is off {id}", orb(amp)))?;
            last.0.clear();
        }
        before = here;
        off += 1;

        if r.connected {
            there = Instant::now();
        } else if there.elapsed() > crate::wait(AWAY) {
            let m = format!("{id} is not connected, so what is on it is not known to be off it");
            return Err(CliError::new(Exit::Unavailable, m).hint(again));
        }
        let stop = STOP.load(SeqCst);
        let next = r.orbs.iter().find(|o| !o.waits.is_empty());
        if moving.is_none() && (stop || next.is_none() && r.connected) {
            if r.connected && r.orbs.is_empty() {
                break;
            }
            if stop {
                let m = format!("stopped: {} of {all} orbs are still on {id}", r.orbs.len());
                return Err(CliError::new(Exit::Stopped, m).hint(again));
            }
            say(&format!("left on {id}, or in need of it:"))?;
            for o in &r.orbs {
                let why = stays.get(&o.amp_orb_id).map_or("", |why| why);
                say(&format!("  {}: {why}", orb(&o.amp_orb_id)))?;
            }
            let m = format!("{id} is not empty: do not switch it off for good");
            return Err(CliError::new(Exit::Failed, m));
        }
        if let (None, false, Some(ask)) =
            (&moving, stop, r.orbs.iter().find_map(|o| o.r#move.clone()))
        {
            let (amp, socket) = (ask.amp_orb_id.clone(), socket.to_owned());
            let task = tokio::spawn(async move { start(&socket, ask).await });
            moving = Some((amp, task));
        }
        if let Some(o) = next {
            let line = format!("{off} of {all}: {} {}", orb(&o.amp_orb_id), o.waits);
            if line != last.0 && o.r#move.is_none() || last.1.elapsed() > crate::wait(SAY) {
                say(&line)?;
                last = (line, Instant::now());
            }
        }
        tokio::time::sleep(TICK).await;
    }
    Ok(format!(
        "{id} is empty. Before you switch it off:\n  \
         if its agent's volume goes (a wipe, a reinstall): `orbd agent remove {id}` now\n  \
         if it stays (e.g. a new disk): nothing; `orbd agent open {id}` once the host is back\n"
    ))
}
