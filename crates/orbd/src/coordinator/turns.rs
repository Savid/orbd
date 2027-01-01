//! Who is to have an orb of the store that is to start: whom to ask, and in which order. The first
//! with room gets it. All that is decided about it is decided here; the rest of this process
//! ([`super::pull`]) collects the facts and asks.

use crate::model::Location;

/// What the orb needs of who gets it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Needs {
    /// It has to go on with its programs, or stay: nobody asked for it but orbd.
    pub resumes: bool,
    /// Only its memory is sure to have all of its files.
    pub unsynced: bool,
    /// Agents that were not heard of since the start of this process may still connect; true: any
    /// moment.
    pub coming: Option<bool>,
}

/// An agent that may have the orb, or has a copy.
#[derive(Clone, Debug)]
pub(super) struct Host {
    pub at: Location,
    pub is: Is,
    /// It is in the pool that the orb's own overflows into.
    pub guest: bool,
    /// The orb's programs go on there, or it has none.
    pub keeps: bool,
    /// It can fetch the orb.
    pub fetches: bool,
    pub copy: bool,
    /// It fetched that for this start.
    pub fetched: bool,
    /// An operator sent the orb there.
    pub named: bool,
    /// It would not start the orb a moment ago, for want of room.
    pub refused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Is {
    Open,
    /// It gets no orbs, but may start one that it has. Why.
    Closed(String),
    /// Away or stopping, and it would keep the programs: who, and whether that takes seconds.
    Soon(String, bool),
    /// It does nothing for the orb. Why.
    No(String),
}

#[derive(Debug)]
pub(super) enum Turn<'a> {
    /// To start what it has.
    Copy(&'a Host),
    /// One of these is to fetch it. They are of one pool, and all keep its programs or none does.
    Fetch(Vec<&'a Host>),
    /// Until who it is that is back; nobody after this one is asked before that.
    Wait(String),
}

impl Host {
    /// It keeps the programs once it has room, or is open or back.
    fn able(&self) -> bool {
        self.keeps
            && match self.is {
                Is::Open => self.fetches || self.copy,
                Is::Closed(_) => self.copy,
                Is::Soon(..) => true,
                Is::No(_) => false,
            }
    }
}

pub(super) fn turns(orb: Needs, hosts: &[Host]) -> Vec<Turn<'_>> {
    let copy = |f: &dyn Fn(&Host) -> bool| -> Vec<Turn<'_>> {
        let mut has: Vec<_> = hosts.iter().filter(|h| h.copy && f(h)).collect();
        has.sort_by_key(|h| h.guest);
        has.into_iter().map(Turn::Copy).collect()
    };
    let fetch = |f: &dyn Fn(&Host) -> bool| {
        let can: Vec<_> = hosts.iter().filter(|h| h.fetches && f(h)).collect();
        (!can.is_empty()).then_some(Turn::Fetch(can))
    };
    let open = |h: &Host| h.is == Is::Open;
    let closed = |h: &Host| matches!(h.is, Is::Closed(_));
    let only_with_memory = orb.resumes || orb.unsynced;
    let home_is_able = orb.coming.is_some() || hosts.iter().any(|h| !h.guest && h.able());

    // With its programs, in its own pool or where it is meant to be.
    let mut out = copy(&|h| h.named && open(h));
    out.extend(copy(&|h| open(h) && h.keeps && !h.guest && !h.refused));
    out.extend(copy(&|h| {
        open(h) && h.keeps && h.guest && !h.refused && (h.fetched || orb.resumes)
    }));
    out.extend(fetch(&|h| h.keeps && !h.guest && !h.refused));
    let soon = |f: &dyn Fn(&Host, bool) -> bool| {
        hosts.iter().find_map(|h| match &h.is {
            Is::Soon(who, at_once) if f(h, *at_once) => Some(Turn::Wait(who.clone())),
            _ => None,
        })
    };
    let coming = || Turn::Wait("agents that have yet to connect".into());
    out.extend(soon(&|h, at_once| at_once && !h.guest));
    out.extend((orb.coming == Some(true)).then(coming));
    // Its own pool also at the price of its programs, if none there could ever keep them.
    let mut home = copy(&|h| open(h) && !h.keeps && !h.guest);
    home.extend(fetch(&|h| !h.keeps && !h.guest));
    if !only_with_memory && !home_is_able {
        out.append(&mut home);
    }
    out.extend(copy(&|h| open(h) && h.keeps && h.guest && !h.refused));
    out.extend(fetch(&|h| h.keeps && h.guest && !h.refused));
    out.extend(copy(&|h| open(h) && h.keeps && h.refused));
    out.extend(fetch(&|h| h.keeps && h.refused));
    out.extend(soon(&|_, _| true));
    out.extend(orb.coming.map(|_| coming()));
    out.extend(copy(&|h| closed(h) && h.keeps));
    // Without them. Files that only its memory has are given up if none of these hosts can restore
    // it: one that stayed away for longer than the wait does not count, nor a closed one without
    // a copy.
    if orb.resumes || orb.unsynced && hosts.iter().any(Host::able) {
        return out;
    }
    // Its own pool first here too, but it is refused rather than started at that price if only its
    // own pool could take it.
    let overflows = |h: &Host| open(h) && h.guest && !h.keeps && (h.copy || h.fetches);
    if !home_is_able || hosts.iter().any(overflows) {
        out.append(&mut home);
    }
    out.extend(copy(&|h| open(h) && !h.keeps && h.guest));
    out.extend(copy(&|h| {
        closed(h) && !h.keeps && (h.guest || !home_is_able)
    }));
    out.extend(fetch(&|h| !h.keeps && h.guest && !orb.unsynced));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentId, BackendId};

    /// Who gets an orb, of hosts such as `x over copy lossy full`: in the other pool, with a copy,
    /// without its programs, with no room. `+` before who: that one fetches it. `-` after: without
    /// its programs. `..`: it waits; `no`: refused.
    fn gets(needs: Needs, hosts: &[&str]) -> String {
        let is = |h: &str, what: &str| h.split(' ').any(|w| w == what);
        let who = |h: &str| h.split(' ').next().unwrap().to_owned();
        let all = hosts.iter().map(|h| Host {
            at: Location::Fleet {
                backend_id: BackendId::new("fleet"),
                agent_id: AgentId::new(who(h)),
            },
            is: match () {
                _ if is(h, "closed") => Is::Closed(String::new()),
                _ if is(h, "away") => Is::No(String::new()),
                // It is not waited for if that brings nothing.
                _ if is(h, "back") && is(h, "lossy") => Is::No(String::new()),
                _ if is(h, "back") => Is::Soon(who(h), is(h, "now")),
                _ => Is::Open,
            },
            guest: is(h, "over"),
            keeps: !is(h, "lossy"),
            fetches: !["closed", "away", "back"].iter().any(|w| is(h, w)),
            copy: is(h, "copy"),
            fetched: is(h, "fetched"),
            named: is(h, "sent"),
            refused: is(h, "refused"),
        });
        let all: Vec<Host> = all.collect();
        let name = |h: &Host| super::super::hosts::name(&h.at);
        let room = |h: &&Host| !hosts.iter().any(|s| who(s) == name(h) && is(s, "full"));
        let got = turns(needs, &all).into_iter().find_map(|t| match t {
            Turn::Copy(h) => Some(("", h))
                .filter(|(_, h)| room(h))
                .map(|(p, h)| (p, Some(h))),
            Turn::Fetch(hosts) => hosts.into_iter().find(room).map(|h| ("+", Some(h))),
            Turn::Wait(_) => Some(("..", None)),
        });
        match got {
            Some((how, Some(h))) => {
                format!("{how}{}{}", name(h), if h.keeps { "" } else { "-" })
            }
            Some((how, None)) => how.into(),
            None => "no".into(),
        }
    }

    const SYNCED: Needs = Needs {
        resumes: false,
        unsynced: false,
        coming: None,
    };
    const UNSYNCED: Needs = Needs {
        unsynced: true,
        ..SYNCED
    };
    const RESUMES: Needs = Needs {
        resumes: true,
        ..SYNCED
    };

    /// x, in every state, beside h of the orb's own pool, which could only start it without its
    /// programs.
    #[test]
    fn every_state_of_a_host() {
        let states = ["room", "full", "closed", "back", "away"];
        let all = [
            // An orb whose disk has all of its files.
            (SYNCED, "copy", "x    no   x    ..   +h-"),
            (SYNCED, "copy lossy", "x-   +h-  +h-  +h-  +h-"),
            (SYNCED, "none", "+x   no   +h-  ..   +h-"),
            (SYNCED, "none lossy", "+x-  +h-  +h-  +h-  +h-"),
            // It prefers its own pool at that price.
            (SYNCED, "over copy", "+h-  +h-  +h-  +h-  +h-"),
            (SYNCED, "over copy lossy", "+h-  +h-  +h-  +h-  +h-"),
            (SYNCED, "over none", "+h-  +h-  +h-  +h-  +h-"),
            (SYNCED, "over none lossy", "+h-  +h-  +h-  +h-  +h-"),
            // One whose disk may lack some: only if none of the hosts here could restore them. One
            // that is away (longer than the wait), or closed without a copy, is not one of those.
            (UNSYNCED, "copy", "x    no   x    ..   +h-"),
            (UNSYNCED, "copy lossy", "x-   +h-  +h-  +h-  +h-"),
            (UNSYNCED, "none", "+x   no   +h-  ..   +h-"),
            (UNSYNCED, "none lossy", "+x-  +h-  +h-  +h-  +h-"),
            (UNSYNCED, "over copy", "x    no   x    ..   +h-"),
            (UNSYNCED, "over copy lossy", "+h-  +h-  +h-  +h-  +h-"),
            (UNSYNCED, "over none", "+x   no   +h-  ..   +h-"),
            (UNSYNCED, "over none lossy", "+h-  +h-  +h-  +h-  +h-"),
            // One that goes on by itself: never without its programs.
            (RESUMES, "copy", "x    no   x    ..   no"),
            (RESUMES, "copy lossy", "no   no   no   no   no"),
            (RESUMES, "none", "+x   no   no   ..   no"),
            (RESUMES, "none lossy", "no   no   no   no   no"),
            (RESUMES, "over copy", "x    no   x    ..   no"),
            (RESUMES, "over copy lossy", "no   no   no   no   no"),
            (RESUMES, "over none", "+x   no   no   ..   no"),
            (RESUMES, "over none lossy", "no   no   no   no   no"),
        ];
        for (needs, x, want) in all {
            let got = states.map(|s| gets(needs, &[&format!("x {x} {s}"), "h lossy"]));
            let want: Vec<_> = want.split_whitespace().collect();
            assert_eq!(got[..], want, "{x}, {needs:?}");
        }
    }

    #[test]
    fn who_goes_before_whom() {
        let all: &[(Needs, &[&str], &str)] = &[
            // Its own pool first, a copy before a fetch, one in each pool, and none twice.
            (SYNCED, &["a over copy", "b"], "+b"),
            (SYNCED, &["a over copy", "b full"], "a"),
            (SYNCED, &["a over copy fetched", "b"], "a"),
            // One that has just refused it only after others that keep its programs.
            (SYNCED, &["a copy refused", "b"], "+b"),
            (SYNCED, &["a copy refused", "b full"], "a"),
            (SYNCED, &["a refused", "b"], "+b"),
            (SYNCED, &["a refused", "b full"], "+a"),
            (SYNCED, &["a copy refused", "b lossy"], "a"),
            (SYNCED, &["a copy refused", "o over"], "+o"),
            (SYNCED, &["a over copy refused", "o over"], "+o"),
            (SYNCED, &["a over", "b copy", "c"], "b"),
            // With its programs elsewhere rather than wait, but not for seconds.
            (SYNCED, &["a copy back", "o over"], "+o"),
            (SYNCED, &["a copy back now", "o over"], ".."),
            (SYNCED, &["a copy back", "o over lossy"], ".."),
            (SYNCED, &["a copy closed", "o over"], "+o"),
            (SYNCED, &["a copy closed", "o over lossy"], "a"),
            // Its own pool is full: the other one also at that price, but not if files may lack.
            (SYNCED, &["a copy full", "o over lossy"], "+o-"),
            (SYNCED, &["a full", "o over copy fetched lossy"], "o-"),
            // In its own pool first, if neither keeps its programs.
            (SYNCED, &["a copy full", "h lossy", "o over lossy"], "+h-"),
            (SYNCED, &["a full", "h copy lossy", "o over lossy"], "h-"),
            (SYNCED, &["a full", "h lossy full", "o over lossy"], "+o-"),
            (SYNCED, &["a copy full", "h lossy", "o over"], "+o"),
            (UNSYNCED, &["a copy full", "h lossy", "o over lossy"], "no"),
            (UNSYNCED, &["a copy full", "o over lossy"], "no"),
            // The CPU of the agent that has it changed.
            (UNSYNCED, &["a copy lossy", "o over"], "+o"),
            (UNSYNCED, &["a copy lossy", "o over full"], "no"),
            (UNSYNCED, &["a copy lossy"], "a-"),
            (UNSYNCED, &["a over copy lossy"], "a-"),
            (UNSYNCED, &["o over lossy"], "no"),
            // Where an operator sent it, but no closed agent.
            (SYNCED, &["a over copy sent", "b copy"], "a"),
            (SYNCED, &["a over copy sent lossy", "b copy"], "a-"),
            (SYNCED, &["a over copy sent closed", "b copy"], "b"),
            // Back to where it was, wherever it could go.
            (RESUMES, &["a over copy", "b"], "a"),
            (RESUMES, &["a copy closed", "b"], "+b"),
        ];
        for (needs, hosts, want) in all {
            assert_eq!(gets(*needs, hosts), *want, "{hosts:?}, {needs:?}");
        }
        // Right after the start of this process.
        let coming = |now| Needs {
            coming: Some(now),
            ..SYNCED
        };
        assert_eq!(gets(coming(true), &["o over", "b lossy"]), "..");
        assert_eq!(gets(coming(false), &["o over", "b lossy"]), "+o");
        assert_eq!(gets(coming(false), &["a copy closed", "b lossy"]), "..");
    }
}
