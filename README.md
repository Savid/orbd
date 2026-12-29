<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="orbd logo">
</p>

<h1 align="center">orbd</h1>

A self-hosted backend for [Amp orbs](https://ampcode.com/docs/orbs/self-hosted).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/how-orbd-works-dark.svg">
    <img src="assets/how-orbd-works-light.svg" width="830" alt="orbd runs Amp orbs on your own machines. The coordinator puts a thread's orb on a host with room. A quiet orb sleeps in the optional object store, and a new message wakes it on any host with room. You can also move it to the host you choose.">
  </picture>
  <br>
  <sub>The object store is still being built: today an orb sleeps and wakes on the host it started on.</sub>
</p>

## Why

Amp lets you run orbs on your own hardware, but you have to supply the program that
creates and stops them. The obvious version, a container per orb, falls short:

- Pausing stops the container, so the agent's processes restart on every wake.
- There's no `/dev/kvm` inside, so you can't build or test VM software (Firecracker,
  QEMU) from an orb.
- Spreading orbs across several machines means writing placement, locking and retries
  yourself, because Amp can deliver the same job twice.

orbd runs each orb in a VM of its own. A sleeping orb gives its RAM back, after 20 minutes or
as soon as another orb needs it, and wakes in under a second with its processes intact. Orb
types can have `/dev/kvm`, on hosts that allow it. One coordinator serves many hosts, and
hosted [Boat](#boat) sandboxes.

## How it works

A coordinator runs `amp orb provider` for an Amp orb provider whose orb types say what
an orb gets (e.g. `4vcpu-8gb`, `kvm-4vcpu-8gb`) and places each orb on an agent or
Boat. Agents run on your own x86_64 hosts (or [Apple Silicon Macs](#macos-agents)),
dial the coordinator over mutual-TLS gRPC, and run orbs in Firecracker, or in QEMU if
their type has `kvm` and on Macs. Coordinator and agent are the same static `orbd` binary;
the coordinator also runs on aarch64.

> **Early.** Configuration and on-disk formats may still change.

```
                 Amp
                  ▲  pulls lifecycle jobs
┌─────────────────┴──────────────────┐
│ orbd coordinator                   │
│  amp orb provider (per provider)   │
│  placement, command journal        │
└─────────────────▲──────────────────┘
                  │  mTLS gRPC (agents dial in)
       ┌──────────┴──────────┐
┌──────┴───────┐      ┌──────┴───────┐
│ orbd agent   │      │ orbd agent   │   x86_64 hosts
│ orb  orb     │      │ orb          │
└──────────────┘      └──────────────┘
```

## Runtimes

Measured on a Ryzen 9 7940HS with a 2 vCPU / 4 GiB orb on Amp's orb image.

|                          | Firecracker (most orbs) | QEMU (`kvm` types, Macs) |
| ------------------------ | ----------------------- | ------------------------ |
| Wake                     | ~0.05 s                 | ~0.3 s                   |
| Processes kept on sleep  | ✅                      | ✅                       |
| Host RAM free on sleep   | after 20 min, or sooner if needed (`ORBD_SLEEP_HOLD_MINUTES`) | at once |
| `/dev/kvm` in the orb    | ❌                      | `kvm` types, on agents with `ORBD_NESTED_KVM=true` |

## Build

```sh
cargo build --release -p orbd
```

Static binaries for x86_64 and aarch64 are attached to each release.

## Setup

1. **Provider token.** In Amp's workspace settings, create an orb provider, e.g.
   `homelab`, and save its token as `tokens/provider`. Under the provider's
   [orb types](https://ampcode.com/docs/orbs/self-hosted#orb-types), add one per
   entry of `orb_types` below, named exactly as its `id`, and pick the default.
2. **Coordinator** (x86_64 or arm64), with `orbd.yaml`:

   ```yaml
   config_version: v2
   public_url: https://coordinator.example:7443   # agents dial this
   provider: { token_file: /etc/orbd/tokens/provider }
   orb_types:                                     # the first is the default
     - { id: 2vcpu-4gb, vcpus: 2, memory_mib: 4096, disk_gib: 40 }
     - { id: kvm-4vcpu-8gb, vcpus: 4, memory_mib: 8192, disk_gib: 40, kvm: true }
     - { id: 16vcpu-64gb, vcpus: 16, memory_mib: 65536, disk_gib: 200, arch: arm64 }
   ```

   An orb type says what an orb gets; orbd decides where it runs. On the agents an orb
   type with `kvm: true` runs in QEMU and has `/dev/kvm`, only on agents started with
   `ORBD_NESTED_KVM=true` (below); any other runs in Firecracker (vCPUs: 1 or an even
   number). A spawn of a new orb uses the orb type the thread
   picked, or the first one if it has none; an orb type not listed fails the spawn. An
   orb keeps its orb type and place for life, whatever later jobs name; to give a thread
   another, [swap its orb](#swapping-an-orb).
   `arch` says which CPU architectures a new orb may get: `amd64` (the default),
   `arm64`, or a list in order of preference, e.g. `[amd64, arm64]` to use arm64 agents
   when no amd64 one has room. An orb keeps the architecture it was placed with. arm64
   orbs run on [macOS agents](#macos-agents), without `kvm`.
   `pool` names the agents that take its orbs, if not all should: see [Pools](#pools).
   `retired_token_files` under `provider` lists tokens of providers you are moving
   away from: they are still served, so their threads keep their orbs, and new orbs from
   them get the default orb type.

   Files without `config_version` are v1: `offerings`, each with a `runtime` (`qemu`,
   `firecracker`, `docker`, `boat`) and `resources`, served by `providers` (`id`,
   `token_file`, `orb_types` naming offerings), and spilling by `spill_to`. A v2 file is
   turned into the same offerings when it is loaded.

   ```sh
   docker run -d --name orbd --restart unless-stopped -p 7443:7443 \
     -v orbd:/var/lib/orbd -v ./orbd.yaml:/etc/orbd/orbd.yaml:ro \
     -v ./tokens:/etc/orbd/tokens:ro ghcr.io/samcm/orbd coordinator
   docker exec orbd orbd join-token host-1   # single use, valid for an hour
   ```

   If the last command says that it cannot connect, the coordinator is still starting: run it
   again after a few seconds.

3. **Agents** (x86_64), one token each:

   ```sh
   docker run -d --name orbd-agent --restart unless-stopped --stop-timeout 300 \
     --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/kvm --device /dev/net/tun \
     --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
     -v orbd-agent:/var/lib/orbd -e ORBD_JOIN=<token> ghcr.io/samcm/orbd agent
   ```

   To run it on the coordinator's own host, put both on one Docker network (`docker network
   create orbd`, then `--network orbd` for each) and set `public_url: https://orbd:7443`. Other
   hosts can join later through `extra_urls` (below).

   Agents run only VM orbs and give no orb `/dev/kvm` unless told to: add
   `-e ORBD_NESTED_KVM=true` on the agents meant for `kvm` orb types. Set
   `ORBD_IMAGE_ALLOW` to the images your Amp projects use (e.g.
   `us-central1-docker.pkg.dev/amp-prod-0/amp-orb/*`), so a project cannot make your
   agents pull and unpack anything else (below).

   The agent needs no `--privileged`. On top of Docker's default capabilities it needs
   `CAP_SYS_ADMIN` (namespaces and mounts for VMM jails, image sandboxes and orb
   networks) and `CAP_NET_ADMIN` (taps, nftables); `/dev/kvm` and `/dev/net/tun`;
   AppArmor not confining it (its default profile denies mounts; ignored where AppArmor
   is off); and a writable `/proc/sys` (`systempaths=unconfined`) for forwarding in its
   own and each orb's network namespace. Docker's other defaults stay: its seccomp
   profile (orbd falls back from `pivot_root`, which it refuses), no other devices, and
   the capability set, of which orbd also uses `CAP_SETUID`, `CAP_SETGID`, `CAP_CHOWN`,
   `CAP_FOWNER`, `CAP_DAC_OVERRIDE` and `CAP_KILL`. Outside Docker, e.g. under systemd,
   run it as root with that capability set (`CapabilityBoundingSet=`), those devices
   (`DeviceAllow=`), `ReadWritePaths=/var/lib/orbd /run/netns` and `KillMode=process`
   (VMMs outlive a restart and are adopted), with `firecracker` on its `PATH` (below), and
   allow its orbs' traffic through the host's firewall ([Host
   firewalls](#host-firewalls)). Docker's user-namespace remapping is unsupported: jails
   and image sandboxes use host uids from 1300000000 up. The container image is the
   simplest way to run an agent: it brings the Firecracker, QEMU and guest kernel each
   release is tested with, and its own network namespace.

   The agent also seccomp-filters itself when it starts, and every process it starts
   (VMMs, image and disk tools, `nft`, `ip`) inherits the filter. These calls fail with
   `EPERM`: `bpf`, `perf_event_open`, `init_module`, `finit_module`, `delete_module`,
   `kexec_load`, `kexec_file_load`, `open_by_handle_at`, `fanotify_init`, `syslog`,
   `reboot`, `swapon`, `swapoff`, `acct`, `settimeofday`, `clock_settime`, and on x86
   `iopl` and `ioperm`; so does every call of another ABI (32-bit, x32). orbd uses none
   of them. An agent that cannot install the filter does not start. Without
   `CAP_SYS_ADMIN` the kernel takes the filter only with `no_new_privs`, which a root
   agent or one with any capability then sets; an agent with no capabilities at all (an
   unprivileged development agent) runs without it, and what it runs through `sudo` is
   not filtered. The filter narrows what the agent's children can do to the host kernel;
   the agent itself stays root-equivalent on the host (`CAP_SYS_ADMIN` with a writable
   `/proc/sys`).

4. **Check it:**

   ```sh
   docker logs orbd 2>&1 | grep -i reject    # nothing: Amp takes the provider token
   docker exec orbd orbd status              # each agent is `connected`
   docker exec orbd-agent orbd doctor        # on the agent's host: every line says ok
   docker logs orbd-agent 2>&1 | grep "image ready"
   ```

   An agent first downloads and unpacks Amp's image, several GB. Until its log says `image
   ready`, new orbs fail there with `image not ready`.

Threads you create on that provider in Amp then run on your hosts; `docker exec orbd orbd orb
list` shows their orbs. See also [When something is down](#when-something-is-down), [Updating
orbd](#updating-orbd) and [What to back up](#what-to-back-up).

Agents that cannot dial `public_url` (another network, or one reached over a VPN such as
Tailscale) can use another address of the same listener: list it in `extra_urls`
(`extra_urls: [https://coordinator.tailnet.ts.net:7443]`), whose hosts are added to the
coordinator's certificate, and pass it to `orbd join-token <id> --url <url>`. An enrolled
agent dials one instead while `ORBD_COORDINATOR_URL=<url>` is set (keep it set: the
enrolled URL is not changed), without enrolling again.

The coordinator creates its CA and keys in its volume on first start; keep that volume.
Agents detect their runtime and capacity (override with `ORBD_CAPACITY_VCPUS`,
`ORBD_CAPACITY_MEMORY_MIB`, `ORBD_CAPACITY_DISK_GIB`); orbs use DNS `1.1.1.1` and `9.9.9.9`
(`ORBD_DNS`). An agent keeps max(4 GiB, 10%) of its host's memory free
(`ORBD_MEMORY_RESERVE_GIB`), so a host with 8 GB has no room for a 4 GiB orb. Each VM orb
has its own private network, `10.0.2.0/24` (the orb is `.15`, its gateway `.2`); if workloads in orbs use that subnet, e.g. Docker Compose networks,
set another with `ORBD_GUEST_NETWORK` (e.g. `10.200.0.0/24`). It applies to orbs created
afterwards; existing orbs keep theirs.

Each agent with VM runtimes needs a network namespace of its own: orbd's nftables tables
are the namespace's, and an agent rebuilds them when it starts. Docker gives every
container one; with `--network host`, or two agents run as services on one host, a second
agent refuses to start (it finds the first one's lock, an abstract unix socket, and names
its pid and uid).

VM orbs on Linux reach the internet, not the host's LAN. Their traffic to private and
other non-global addresses (`10/8`, `172.16/12`, `192.168/16`, a tailnet's `100.64/10`,
loopback, documentation, multicast and reserved ranges) is dropped, and so are IPv6, cloud
metadata endpoints (link-local, Azure's `168.63.129.16`, Alibaba's `100.100.100.200`) and
the host's Tailscale resolver `100.100.100.100`, whatever is allowed. Allow what orbs need
with `ORBD_EGRESS_ALLOW`, comma-separated `<tcp|udp|any>:<address or CIDR>[:<port or
range>]` entries, e.g. `udp:192.168.2.201:41641` (direct Tailscale to a LAN host) or
`tcp:10.0.0.0/8:8000-8100`; the orbs' DNS servers are allowed on port 53. The agent's
own traffic is not affected, other firewalls on the host still apply ([Host
firewalls](#host-firewalls)), and the host's public addresses are internet addresses to
orbs (keep services there firewalled). An orb cannot pass as another: its traffic must
come from its own guest subnet and veth. On macOS, see below.

On Linux each VMM (QEMU, Firecracker) runs jailed: as its orb's own uid and gid
(`ORBD_VMM_JAIL_UID_BASE`, default 1300000000, plus a per-orb index, up to 2^24 of them;
nothing else on the host may use these uids, so two agents on one host, each in its own
network namespace (see above), need bases 2^24 apart, clear of `/etc/subuid` ranges),
with no capabilities and `no_new_privs`, unable to create namespaces (a seccomp filter
the jail installs under the VMM's own refuses `unshare`, `setns` and `clone` with
namespace flags, `clone3` and the new mount API, so no user namespace brings
capabilities back), in a
mount namespace holding only its orb's disk, logs, checkpoints and sockets, the VMM and
its libraries, the kernel, QEMU's backing image and `/dev/{kvm,net/tun,null,urandom}`:
no `/proc`, `/sys`, agent state or other orbs. A VMM escape is an unprivileged process
that sees one orb: the agent talks only to sockets its VMM's uid serves, kills whatever
else still runs as that uid before each start and at the delete, and never hands the uid
to another orb. Making a project snapshot reads the orb's disk in its jail too
(`qemu-img` through the orb's own base only, `e2fsck`, `resize2fs`). A Linux agent with
VM runtimes must run as root (it refuses to start otherwise) and launches no VMM its
jail cannot hold. `ORBD_VMM_JAIL=off` runs VMMs unjailed as the agent's user: unsafe,
for development only.

`ORBD_FLOW_LOG=true` logs every new connection an orb in its own network namespace
(every Linux VM orb) starts as one event
(target `orbd::flow`, a JSON line with `ORBD_LOG_JSON`): `orb`, `amp_orb_id` and
`thread_id`, `proto`, `dst` (address and port), `src_port`, and `verdict`, `accept` or
`drop` by the rules above (connections to the agent itself are dropped). The kernel
sends each connection's first packets to NFLOG group 4731 (the agent needs
`CAP_NET_ADMIN`, as for its nftables table, and the host kernel's `nfnetlink_log`), and
the agent reads them on a thread of its own, so orb traffic never waits for the log.
Retransmissions of a connection are one event. Past 50 events a second for an orb
(bursts of 200) or 500 for all orbs, connections are counted instead and reported every
10 s; past 200 new connections a second for an orb (bursts of 400) or 2000 for all orbs
the kernel only counts them, so one busy orb cannot crowd out the others' log, as it
does messages that did not fit the agent's buffer (metrics `orbd_flow_log_events_total`,
`orbd_flow_log_suppressed_total`, `orbd_flow_log_lost_total`). Without the setting the
agent's nftables table logs nothing. Each event's `egress` is `restricted` for an orb
whose type has `egress` (its verdict is its policy's, below), `default` otherwise.

No single orb can fill what its host's orbs share: a VM orb has at most 8192 open
connections and opens at most 500 a second (`ORBD_ORB_MAX_CONNECTIONS` sets the first, 0
turns both off; the host kernel needs nftables' connection limit, `nft_connlimit`), and
its console log is cut to its last MiB once it passes 16 MiB. More connections are
dropped, and the agent's log names the orb; the flow log still shows them as `accept`, the
egress decision. The count starts anew when the agent does. To keep a busy orb from slowing the others down, set
`ORBD_ORB_NETWORK_MIB_S` (each orb's traffic, each way) and `ORBD_ORB_DISK_MIB_S` (what it
reads from and writes to its disk, together); both are off by default. An orb has 15
seconds to write out its data before it sleeps, so under a low disk limit one with more to
write (over 750 MiB at 50 MiB/s) sleeps without, and loses it if it must cold-boot. Network limits apply to
every orb when the agent starts, a disk limit from an orb's next start or wake, on QEMU
and on Firecracker 1.19 or later. macOS agents have the console and disk limits only, and
Docker orbs none. orbd does not cap the CPU time or memory of a VMM process beyond its
VM's size (`cgroup_parent` only places it), nor does it stop running orbs when the disk
fills up. An agent on the host's own network leaves its limits in place when it stops:
before going back to orbd 0.5.1 or older there, run `nft delete table inet orbd_conns`
and `nft delete table inet orbd_rate`.

An orb type can also restrict its orbs to an allowlist of names and addresses: see
[Restricted egress](#restricted-egress).

Agents pull and prepare each orb's image (Amp's `ORB_IMAGE`) themselves, whatever image
an Amp project names. `ORBD_IMAGE_ALLOW` limits them to comma-separated patterns:
`<repository>` (any tag or digest), `<repository>:<tag>`, `<repository>@<digest>` or
`<registry>/<prefix>*`, e.g. `us-central1-docker.pkg.dev/amp-prod-0/amp-orb/*`, compared
in full (`debian` is `docker.io/library/debian:latest`). The agent checks it before
resolving or pulling anything, whatever the coordinator sends: a spawn of another image
fails with `image <ref> is not allowed on this agent (ORBD_IMAGE_ALLOW)`, and prewarmed
images it does not list are skipped. Disks that exist already are not checked: orbs
keep running, and a project snapshot on the agent built from an image the list no longer
allows is still used while its image lineage (Debian release) matches the spawn's.
Unset (the default) allows any image; the agent logs which applies when it starts. Set
it: an Amp project's image is otherwise whatever its owner names.

On Linux, umoci, `du` and `mkfs.ext4` handle the image's files in a sandbox
(`ORBD_IMAGE_SANDBOX=on`, the default): as root of a user namespace whose ids 0-65535
are the host's 1400000000-1400065535 (`ORBD_IMAGE_SANDBOX_UID_BASE`; nothing on the host
may use them), without network, unable to create further namespaces (the jails'
filter), and seeing only the tools and the build's own files.
Owners, modes, xattrs and file capabilities come out as before; an image with device
nodes, `trusted.*` xattrs or owners above 65535 fails to build instead (common images
have none: in a container `/dev` is the runtime's). The agent tries the sandbox when it
starts and refuses to start without one: it needs to run as root with `CAP_SYS_ADMIN`,
`CAP_SETUID`, `CAP_SETGID` and `CAP_CHOWN`, as the agent flags above give it.
`ORBD_IMAGE_SANDBOX=off` runs the tools as real root (through `sudo -n` for an agent not
running as root), as orbd did before: unsafe, since whoever can set an Amp project's
image then feeds root-run tar and ext4 tooling on every agent. An agent with
`images.builder` (macOS) builds in that container instead.

`orbd agent list` and `orbd agent remove <id>`
manage agents. Removing one is for good: it can never connect again. It is therefore refused
while orbs that are not deleted are recorded on the agent, it has the only copy of one that is
being moved, or agents say that it has one; also while it is not known what it has, because it
has not connected since the coordinator started or the database is from a backup. It lists
them, and which of them `orbd orb move <orb> --to <agent>` (below) can still move off it (both
agents must be connected for that). An agent that is dead for good is removed with `--force`:
its orbs stay recorded on it as `lost`, and no job for them works any more, a delete neither. Either way
it says what becomes of unfinished moves. `orbd agent list` shows
each agent's orbs, its reservations against its capacity, and its disk: free, allocated
by orbd, reserved and limit (also exported as `orbd_agent_disk_*_bytes` and
`orbd_reserved_disk_bytes`). `orbd agent close <id>` keeps new orbs off an agent for a while
(*Emptying a host*, below).

A new orb goes to the agent with the most room that fits it: the most of whichever of its
memory (capacity less running orbs) and its disk (free space less the reserve and running
orbs' headroom) is scarcer, each as a share of the agent's own. Memory alone would send
every new orb to the agent with the most free memory however full its disk, and orbs
move between agents only when told to (`orbd orb move`). An agent started with
`ORBD_OVERFLOW=true`, e.g. on a laptop or a workstation that is not always on, gets one only
when no other agent fits it, since an orb stays on its agent and cannot wake while that
host is off. `orbd agent list` marks such agents `(overflow)`. [Pools](#pools) limit an orb type
to some of the agents.

Orbs asleep or stopped on an agent can wake only there, so a new orb, which can go
anywhere, prefers an agent that still has room to wake the largest of the orbs that went
to sleep or stopped there in the last 24 hours (their vCPUs, memory and disk headroom,
each the most any of them needs; not archived, faulted or being deleted ones) once it
takes the new orb, ranked by the room it has beyond that; only when no agent does is it
placed without that room. This comes before the project snapshot (a new orb that misses
its snapshot boots slower; one that fills an agent leaves that agent's sleeping orbs
unable to wake).

**Room kept for wakes.** That is only a preference: once no always-on agent has such room,
new orbs fill it, e.g. a batch of them that never goes idle, and the orbs asleep there
cannot wake. `wake_room_orbs: 2` in the coordinator's configuration makes it a rule: each
always-on agent keeps room to wake the two largest of those orbs, for each resource apart,
and takes no new orb that would need it. Such an orb goes to an overflow agent, or where
its orb type spills (`arch`, `prefer`), as when the agents are full, and is refused if none
of those takes it (`orbd_new_orbs_kept_out_total`, `diverted` or `refused`). With 1, one
wake at a time is safe, and a second may find no room; with 0 (the default), it stays a
preference, as it always does on overflow agents and on Boat.

- Only orbs that never ran are kept out: new ones, and ones refused at their first spawn
  when they are spawned again. Wakes and moves are not.
- Room is kept for no more than the agent can run at once: the largest wakes first,
  passing over each that no longer fits beside those before it. So of sleepers of 5, 4 and
  4 GiB on an agent of 8 GiB, only the first has its room.
- What counts is the agent's configured capacity. Where that is more memory than the host
  has, several new orbs placed at the same moment can still use up what a wake needs.
- **Change Orb…** ([Swapping an orb](#swapping-an-orb)) deletes the old orb and starts a
  new one, so a swap can be refused where the old orb could have woken.
- `orbd status` shows what each agent keeps, and says when one takes no new orbs for it.
  What helps then is to delete orbs there or move sleeping ones away. Pausing a running one
  may not: room is then kept for that one too.
- An orbd older than this setting does not start with it: remove it before going back.

What it costs: the room is kept on every always-on agent, all day for any orb that slept
there in the last 24 hours, whether or not it wakes, and one very large sleeper can keep a
whole agent even with 1. More orbs go to overflow agents, where they stay unless moved, are
out of reach while that host is off, and have no room kept for their own wakes; with
`arch: [amd64, arm64]` they may become arm64 orbs. For example, a week on two always-on
agents of 55 GiB and two overflow ones, with 70 new orbs and about 160 wakes, replayed in a
simplified model: with 0, 16 wakes were refused and 11 new orbs went to an overflow agent;
with 2, no wake was refused, 23 new orbs went to one, and one was refused. Each always-on
agent kept 24 GiB and 12 vCPUs while a 16 GiB and an 8 GiB orb slept there.

An orb whose first spawn was refused before anything was created (its agent said
nothing of it exists there) is not tied to that agent. Its next spawn places it anew like
a new orb (`orbd_unstarted_orbs_replaced_total`), and the old agent is told to delete what
it recorded of it, when:

- its agent refused it for a reason the coordinator cannot see (its image not in that
  agent's `ORBD_IMAGE_ALLOW`), or for want of room three times in a row (once may pass:
  memory admitted moments ago frees up); or
- the coordinator finds that agent cannot take it now: no room, unable to run it, gone
  for more than 30 minutes (longer than a restart or upgrade), or removed with
  `orbd agent remove` (which also ends the commands it was sent and never answered); or
- that agent is closed (`orbd agent close`).

It goes to an agent of the same kind (always-on, or overflow) that has not refused it in
the last 24 hours; when only agents that refused it fit, it stays where it is, as it does
after four new placements in a day. Neither holds it on a closed agent: from there it goes to
any other that a new orb could go to. Not when its agent asked it to wait (its image being
prepared there), unless that is closed.

Running orbs reserve their vCPUs and memory; sleeping orbs reserve nothing. An orb type's
`disk_gib` is each orb's disk size, a sparse file that grows as the orb writes, so disk is
admitted by what the host actually has: a new or waking orb needs free space for its
headroom (up to `running_orb_disk_headroom_gib`, default 10, of growth plus its memory
checkpoint) after the headroom of the orbs already running and the agent's reserve
(`ORBD_DISK_RESERVE_GIB`, default max(10 GiB, 5% of the filesystem)) are set aside. A wake
is credited the checkpoint room its agent reports the wake frees, which the orb's next
checkpoint takes again: a sleep held in RAM frees what its agent committed for its
checkpoint (unless that checkpoint is being written), and a QEMU checkpoint is read into
memory and deleted at the wake. A
Firecracker checkpoint on disk frees nothing at the wake (the restored VM maps it until
its next checkpoint is written), so that wake needs room for both.
`ORBD_CAPACITY_DISK_GIB` optionally limits what orbd allocates on the host (default: the
whole filesystem). A refusal names each host's limiting resource with its numbers.

To see what needs attention, run on the coordinator (e.g. `docker exec orbd orbd status`):

- `orbd status`: every agent's booked memory and usable disk, then problems worst first,
  each with a command to look further: disconnected agents, agents whose disk or memory
  keeps orbs active lately from waking, orbs that fail to wake and why, faulted orbs,
  deletes that did not finish, commands stuck in flight, orbs running with no spawn or
  pause from Amp for a day (Amp never pauses the orb of a deleted thread) and orbs asleep
  for days. `orbd status --help` lists the kinds; `--check` exits 6 when one is an error.
- `orbd orb list`: each orb's state, agent, type and what it holds on disk (its memory
  checkpoint too), with a note when it fails or would not fit on its agent now; filter
  with `--agent`, `--state`, `--asleep-days`, `--archived` (below) and `--problems` (the
  orbs `status` warns about).
- `orbd orb show <orb>`: one orb (by Amp id, a unique prefix of one, or its thread id
  `T-<uuid>`): whether it would wake now, its failures since its last success, its latest
  commands and Amp requests, and next steps.

These, `orbd agent list` and `orbd orb pause|move|delete|locate|delete-copy` (which take an Amp id or thread id,
never a prefix) take `--json` for one JSON object on stdout, for scripts and coding
agents: fields are only added, and errors go to stderr as one JSON object. They exit 1
when a pause, move or delete ran and failed or its outcome is unknown, 2 for bad arguments, 3
for an unknown orb, 4 when refused (nothing was done) and 5 when the coordinator or the
orb's host is unreachable. `orbd orb list` without `--json` is a table now; scripts
should use `--json`.

Amp pauses an orb when its thread goes idle or is archived and deletes it when it is no
longer needed, e.g. when the thread is deleted; archiving sends no delete, so orbs of
archived threads would stay asleep on disk forever. The
coordinator deletes orbs that have been asleep for `idle_orb_ttl_days` (default 30; 0
never deletes) through the ordinary delete path. **A deleted orb is gone:** if its thread
is used again, its next spawn starts a fresh orb from the image (or project snapshot),
without its files, uncommitted work or processes, and Amp runs setup again. Set the TTL
longer than any thread you might come back to.

Until then, a sleeping QEMU or Firecracker orb keeps its memory checkpoint, a file the
size of its memory, on its agent's disk. An agent started with
`ORBD_CHECKPOINT_MAX_AGE_HOURS` (`--checkpoint-max-age-hours`; default 0: checkpoints are
kept for as long as orbs sleep), e.g. `-e ORBD_CHECKPOINT_MAX_AGE_HOURS=12`, deletes the
checkpoint of an orb asleep longer than that. It checks 10 minutes after it starts (so a
clock that is still wrong at boot deletes nothing), then hourly. The orb's next wake
cold-boots its disk: its files and uncommitted work are kept, its processes (shells, dev
servers, builds in progress) are lost as after a reboot, and Amp's executor restarts as
it does on every wake. `orbd orb list` then shows the orb `stopped` instead of `asleep`,
with no checkpoint. A checkpoint is never deleted while its orb is being woken, paused or
deleted, and is kept however old if the guest did not sync its disk before it was saved
(it did not answer in time when it went to sleep), or if its save time is more than an
hour in the future.

An agent deletes a prepared image a tag has moved on from (the tag now resolves to a
newer digest) once nothing has used it for 6 hours: a Firecracker orb's disk is a copy,
and new orbs of the tag get the newer image. Project snapshots are published as copied,
at their source orb's disk size: no host tool checks or shrinks the guest's filesystem
then (the guest replays its journal at its next mount). An orb whose type has a smaller
disk than the snapshot gets its copy shrunk in its own jail when its disk is made, or
keeps the larger size if its files do not fit.

Most sleeps end within minutes, and a checkpoint is the orb's whole memory, so on a busy
agent writing them is most of what it writes to its disk. A Firecracker agent therefore
holds a sleep in RAM first: the guest syncs its disk and the VM is paused in
place, still holding its memory, for `ORBD_SLEEP_HOLD_MINUTES` (`--sleep-hold-minutes`;
default 20, 0 writes every checkpoint at once). A wake within that resumes the same VM in
an instant (its network and egress policy reapplied first) and writes nothing. The
checkpoint is written, exactly as an unheld sleep writes it and dated at the pause, when
the hold runs out, when an orb being admitted needs the memory or capacity (oldest holds
first), when the host's free memory would no longer fit the largest orb it runs, and
first thing when the agent stops gracefully. A pause holds only if the guest synced its
disk, the host would still fit another orb of its size, all held memory stays within
16 GiB (what a graceful stop can write) and the held checkpoints fit on disk above the
reserve. Held memory counts against the agent's capacity, and held checkpoints count as
committed disk, not free, for admission and placement; held memory counts as available
in what the agent reports only while those checkpoints fit. A checkpoint that cannot be
written (disk full, or failing as the agent stops) drops the hold instead. A held VM lost
without a graceful stop (a container killed, a crash, the OOM killer, which prefers held
VMs) loses only its RAM: the orb is recorded stopped and cold-boots from its disk, which
the guest synced and the agent made durable before the pause. A pause that publishes a
project snapshot holds too: its disk is copied from the paused VM.

Amp allows a job 5 minutes, or 10 for a pause that saves a project snapshot. orbd stops
the work a minute earlier, at 4 and 9 minutes, to clean up and still answer. A job that
then waits for the orb (its thread's next message, or a delete) ends such a pause sooner,
though not before its 4 minutes, so that the job still has 2 minutes of its own. The orb
is normally asleep by then, and only the snapshot is lost.

The disk of a Firecracker orb stopped without a checkpoint (dropped for its age, a
failed save, or a sleep held in RAM that was lost or dropped) and unused for `ORBD_ARCHIVE_AFTER_HOURS` (`--archive-after-hours`; default
24, 0 never) is archived: compressed with `zstd` in place, about 3x for a typical orb, at
idle CPU and I/O priority, and checked before the disk is removed. An archive stops,
leaving the disk, if the filesystem would go below the agent's disk reserve or the
archive would not shrink the disk to 80% or less (that orb is tried again a day later).
On a filesystem with reflinks an orb is archived only once its base image or snapshot is
gone, since until then its disk shares their blocks. `orbd orb list` notes `disk
archived`. Its next spawn restores it before the cold boot, which takes seconds for a
typical disk; one too big to restore within the spawn's time fails with
`image_not_ready` while the restore goes on, and a later spawn finds it done. A restore
starts only if what it writes fits above the reserve after the restores already
running, and the agent keeps room for the largest archived orb's restore out of what it
reports free. A command for the orb cancels an archive in progress. Orbs stopped that
long rarely come back, and the archive and a restore together write about 1.3 times the
disk, so the setting is worth raising where they often do.

To find the orbs of archived threads sooner, give the coordinator a token for Amp's API:
create a [personal access token](https://ampcode.com/settings/access-tokens) with only
the scope `amp.api:threads.meta:read`, save it to a file and name that in `orbd.yaml`:

```yaml
amp_api_token_file: /etc/orbd/tokens/amp-api
```

The coordinator then asks Amp about the thread of each sleeping orb, at start and every
15 minutes. `orbd orb list` notes `thread archived` (`--archived` lists only those, and
`thread_archived` in `--json` is true, false, or null when not known), and `orbd status`
says how much disk they hold. orbd only reports them and deletes none sooner for it: an
archived thread can be reopened, and its orb may hold work that was never pushed. A
thread reopened since the last check still shows as archived until the next one, or until
its orb gets a job. A token reads the threads its owner sees, so orbs of other people's
private threads stay unknown. When a check fails, `orbd status` says so, and what was
known is dropped after an hour. Remove the setting before going back to orbd 0.5.1 or
older, which refuse to start with it.

Amp can also delete idle orbs itself, archived or not: turn on
[Idle Orb Cleanup](https://ampcode.com/docs/orbs/self-hosted) for the provider in Amp (3
to 30 days, off by default). Amp stores the repository's Git work first, though not files
Git ignores; `orbd orb delete` and the TTL store nothing.

`orbd orb delete <amp orb id>` deletes one the same way as the TTL. It refuses an orb unless
it was last seen asleep or stopped at least `--min-asleep-mins` ago (default 60), with
no job from Amp open or started since (finished jobs are kept for about an hour), so an
orb in use is never deleted.

An orb Amp no longer drives, e.g. one left running after its provider's token was
replaced without listing the old one in `retired_token_files`, is never paused by Amp.
`orbd orb pause <amp orb id>` pauses it as Amp would (its thread's next spawn wakes it),
and `orbd orb delete --force <amp orb id>` deletes it whatever it is doing, stopping it
first if it runs. Both queue behind any job Amp has for the orb; a forced delete loses
the orb's files and processes even if its thread is in use.

`orbd orb move <amp orb id> --to <agent>` moves an orb that is asleep or stopped to another
agent, e.g. off one that has no room to wake it, and returns once it is there:

- Only `firecracker` orbs, between agents of one architecture that both run an orbd that can
  move orbs. It is refused, with nothing changed, for a running orb (pause it first), one
  that is faulted, being deleted or has a job, and when the other agent is away, short of
  disk, too small for the orb, in another [pool](#pools) (without `--change-pool`), or does not
  allow its image or egress policy.
- The disk always moves (an archived one as it is, but the other agent must have room for all
  of the disk). The memory checkpoint moves only to an
  agent that can restore it: the same Firecracker, host kernel release, CPU model, stepping,
  microcode and flags, and the same state and run directories. To any other, the orb's processes would be lost: the move is
  refused, saying so, unless you pass `--lose-processes`. A sleep held in RAM is written to
  disk first.
- The orb's old agent keeps it until the other one has all of it, checked and on disk. A
  failure of either agent, the coordinator or the network before then leaves the orb where
  it was; after then the move is finished as soon as they are back.
- A job from Amp for the orb cancels a move that is still copying, and the orb wakes where
  it was. In the short moment after the copy, the job waits and the orb wakes on its new
  agent. Two waits are longer: a sleep held in RAM that is just being written to disk wakes
  when that is done, and after a restart of the coordinator during a copy the orb waits until
  its other agent has thrown away what it got. If that agent is gone for good, `--cancel
  --old-copy` (below) ends the wait.
- The data goes through the coordinator, compressed, over connections of its own, at idle
  CPU and I/O priority and at most `ORBD_MOVE_MIB_S` per agent (default 80, two thirds of a
  1 Gb/s link; 0: no limit): about a minute per 5 GB of data that does not compress. A copy
  slower than 256 KiB/s on average is given up. At most 4 orbs are copied at a time.
- The command says how far it is, and whether the orb could wake on its new agent now. It
  returns soon after the copy even if the new agent does not answer: `committed; waiting for
  <agent>`. `orbd orb show` has the phase, bytes, age, last error and next try of a move, and
  `orbd status` lists those that are stuck.
- `orbd orb move <amp orb id> --cancel` gives a move up. One that is committed goes back only
  after the new agent has confirmed that it threw its copy away, and no longer once the orb
  is there. The old agent must be there and still have its copy, or nothing is changed. While the
  new agent is away, or keeps failing, `--old-copy` as well goes back without
  asking it; should the orb have run there, that work is lost.
- An orb whose memory checkpoint may hold file writes that its disk lacks does not move
  without it, `--lose-processes` or not: let it wake and sleep again first.

The old agent deletes its copy once the new one has looked at its files and said that it has
the orb. If the new one is removed before that, the orb goes back to the old copy, unless it was
used since the move or the coordinator restarted: then the copy is kept, the orb gets no
commands, and `orbd orb move <amp orb id> --cancel --old-copy` goes back to it, without what
the orb did since. An orb goes back only once the old agent has looked and said that it still
has the copy; once it was told to delete it, never by itself.

**Trust.** A move trusts the old agent with what is in the orb, and the new one with the
orb's secrets. An agent checks everything it receives (names, sizes, the recipe, the egress
policy, and before a restored VM runs that its devices are those orbd gives it). But
Firecracker reads a memory checkpoint's state file before that last check, and the CPU state in
it could have virtualisation exposed to the orb. `ORBD_MOVE_MEMORY=refuse` on an agent closes
that: it takes no memory from others, and their orbs move there only with `--lose-processes`.
(`nested=0` for the host's KVM module closes the second part alone.) A hostile old agent can
keep its copy of an orb whatever it answers, and a hostile new one can destroy the orb. An
agent cannot get an orb that was not moved to it by saying that it has it.

**Restored backups.** What an orb did is only on its agent, so these are about orbd's own databases. If
the coordinator's or an agent's was put back from a backup, what they say of an orb may no
longer fit. orbd then does not guess: the orb gets no commands, nothing is deleted, and
`orbd status` says what its agent said.

After you put any backup back, connect all agents first, before you use orbs that may have moved
and before you remove an agent: each says what it has as it connects.

- `orbd orb locate <amp orb id> --on <agent>` settles it. It asks every agent, prints what each
  has of the orb, with the number of the last command it took and when it was last used, and
  makes that agent's the orb. It wants `--force` when another agent has a newer copy or cannot
  be asked (it is away, or its orbd is too old; agents that do not run such orbs do not count),
  and refuses while another agent runs the orb. Start all agents first.
- Other copies stay, unused; `orbd status` shows them. One may have work that the orb does not:
  see first what `locate` prints. `orbd orb delete-copy <amp orb id> --on
  <agent>` deletes one once the orb's own agent confirms that it has the orb, at least as
  recent. If there is no copy, it says so, and it leaves files that the agent's records do not
  explain. It wants `--force` unless the two agents or the coordinator know of the move by
  which the orb left there: that may be the only copy.
- An orb whose agent has nothing of it any more is not started on an empty disk. If no other
  agent has it, `orbd orb delete --force`, or Amp's own delete, lets its thread start over. So
  does `orbd orb delete --force` if its agent says that it moved the orb to another, once every
  other agent that is not removed has said that it does not have it, or that it deleted it.
  `--give-up` with it goes ahead though
  some of them cannot be asked, or the one it went to is not known in this database: if one of
  them has the orb, it may still run there.
- With [a store](#backups) that has a newer word of where an orb is than the database, the orb gets
  no commands either, and `orbd status` names both hosts. At its start the coordinator holds all
  jobs until it has read the store, but for 10 seconds at most. If the store is away for longer,
  orbs start without its word, so an old database can start an old copy; the log warns of it.
- `orbd status` says that the coordinator's database is from a backup, if agents know of a later
  start of the coordinator, until all of them have connected. It blocks nothing but
  `orbd agent remove`. A backup from the coordinator's last run has every start, so it is not
  noticed: that `orbd status` says nothing proves nothing.
- Agents refuse a coordinator that started before one they have seen, by a number (its epoch)
  that rises with the clock: this is what keeps them from obeying two coordinators with a copy
  of the same state directory. They also refuse one put back from a backup if its clock was
  ahead before. `orbd status` names them. If no other coordinator runs, `orbd agent take-over`,
  then a restart of the coordinator, has them accept it. orbd does not do so by itself, as two
  running coordinators would then take the agents from each other in turn. An epoch more than a
  year ahead is not a clock's: `take-over` leaves such an agent out. Its own record is wrong, or
  the clock of the coordinator's host is wrong. Check that clock first; if it was far behind,
  set it right and restart the coordinator. Only otherwise correct the agent's record: stop the
  agent and run `sqlite3 agent.sqlite "UPDATE meta SET value = '0' WHERE key =
  'controller_epoch'"` in its state directory.
- An agent must not be put back to before its orbs last ran: that loses their work. Orbs created
  after a backup of the coordinator are not known to it, and stay on their agents: a message to
  their thread fails and names the agent, and `orbd orb locate <orb> --on <agent>` takes one over.
- *Going back to an orbd that cannot move orbs*: first let every move finish (`orbd status`
  and `orbd orb list` show none) and delete copies. An older agent does not know which copies
  it set aside.

orbd never moves an orb by itself.

Amp never deletes project snapshots either: it reuses one for at most 72 hours, then
names a new one. Amp takes each new snapshot from an orb that may itself have started
from the previous one, so a VM agent records the image lineage a snapshot descends from:
the image's distribution release (from its os-release) and the generation of orbd's
guest integration. A new orb whose spawn image is of another lineage starts from that
image instead, and snapshots taken from it carry the new lineage. Amp's routine image
rebuilds keep the lineage; a new Debian release or a guest integration change that must
reach existing projects changes it, which costs each project one start without its
snapshot. A snapshot that records no lineage is passed over too, once the image's
lineage is known. An agent deletes a project snapshot or prepared image once no orb on
it is built on it and nothing has used it for 72 hours (the current image of a
prewarmed reference is kept), and image layers no build has used for as long. A
project snapshot goes sooner in two cases:
- **Dead**, after an hour unused: its lineage is none of those the agent's images
  resolve to, as recorded when each reference last resolved to a prepared image. Only
  when every reference resolved or used in the last 72 hours has a known lineage (an
  image without one keeps every snapshot) that has not changed in the last 12 hours: an
  image or orbd upgrade rolled back within that keeps the snapshots.
- **Superseded**, after 12 hours unused: Amp moved on to a newer snapshot published
  from an orb created from it. The newer one was published later, from an orb of the
  same size (Amp keeps one per size), was recorded, and has been named since, and
  nothing used the old one after that. On repositories where Amp keeps a snapshot per
  member, nothing here can tell whose is whose: a member's next orb may then start from
  its image.

Only QEMU orbs are built on their base, since their disks read through to it; a
Firecracker orb's disk is a standalone copy and keeps nothing. It checks at startup,
hourly and after each orb delete, counting deletions in
`orbd_project_snapshots_deleted_total{reason}` (`idle`, `superseded`, `dead_lineage`),
and tells the coordinator in its next heartbeat.

The coordinator places a new orb that names a project snapshot on an agent holding
it when one fits. `orbd_project_snapshot_placements_total{result}` counts these
placements: `hit`, `elsewhere` (the agents holding it could not take the orb: full, closed,
down, overflow, of another architecture or pool), `wake_room` (an agent holding it could, but
only with the room it keeps to wake its own orbs, see above), `absent` (no agent of the
backends tried holds it) and `unsupported` (placed where project snapshots are not kept,
e.g. on Boat); each `elsewhere`, `wake_room` and `absent` is logged. An agent counts orbs it creates from the
image although placed for a snapshot, once each, in
`orbd_project_snapshot_fallbacks_total{reason}`: `missing` (deleted before the
coordinator heard; a dead snapshot deleted early shows up here rather than under
`lineage`) or `lineage`.

`prefer` sets where new orbs go, in order: `[local, boat]` (the default) runs them on
the agents and sends them to Boat when no agent can take them (all full, down or
unreported); `[boat, local]` uses Boat until its `capacity` is held, then the agents.
Boat only takes orb types without `kvm` in one of its sizes. An orb lives where it was
placed, so an orb placed on Boat wakes there for the rest of its life. Resumes never
move. (In v1, an offering's `spill_to` lists like-for-like offerings to the same
effect.)

An agent's host can be off while no orb runs on it, e.g. an autoscaling group scaled
to zero, with the coordinator on a small always-on machine. `wake:` gives the commands
that start and stop it (argv, run one at a time):

```yaml
wake:
  command: [aws, autoscaling, set-desired-capacity, --auto-scaling-group-name, orbs, --desired-capacity, "1"]
  timeout_secs: 180              # default; at most 200
  sleep_command: [aws, autoscaling, set-desired-capacity, --auto-scaling-group-name, orbs, --desired-capacity, "0"]
  sleep_after_idle_secs: 7200
  hook_timeout_secs: 120         # default; either command is killed after this
```

A spawn on the agents that finds no agent available runs `command` and waits up to
`timeout_secs` for one to connect, then fails as before. Once no orb has run or had a
job on the agents for `sleep_after_idle_secs`, `sleep_command` runs; sleeping orbs do
not count, since they keep their disk and checkpoint. A spawn that arrives while
`sleep_command` runs, or after it while an agent is still connected, waits for every
agent to disconnect and then runs `command`, so `sleep_command` can return as soon as
it has asked the host to stop. If an agent stays connected for `timeout_secs` after
the sleep, orbd assumes the host stayed up and places the spawn on it. A held spawn
waits at most `timeout_secs` in total.

`wake:` is one target for all agents. It runs only when no agent can take a spawn, so
with several agents a sleeping host is not woken because another is full, and the
sleep runs only once every agent is idle. It suits a single host that scales to zero, and cannot
be combined with [pools](#pools).

The coordinator keeps the Amp CLI current with `amp update` (every
`amp_cli_update_interval_secs`, 6 h by default) and puts each new version on probation.
The first spawn it runs that succeeds makes it the known-good CLI, kept as a copy in
`<state>/bin/amp-good`. If jobs on two different orbs fail in a way that blames the CLI
first (orbd could not read the job, the coordinator found it invalid, or the guest got
no usable bootstrap environment), the providers go back to the known-good copy and that
version is never run again; the next release gets its own probation. A broken release
therefore costs a couple of failed spawns, which Amp retries, instead of an outage.

Agents use QEMU and Firecracker, and start only when they can run them
(`ORBD_VM_ONLY=true`, the default): on Linux `/dev/kvm` must work; on macOS QEMU must be
installed and on the agent's `PATH`. Docker orbs are containers sharing the host's
kernel: an agent runs them only with `ORBD_VM_ONLY=false`, and then uses Docker (mount
`/var/run/docker.sock`) when `/dev/kvm` does not work or its config has
`runtime.docker`. An agent keeps the runtime it started with, so one set up for Docker
orbs refuses to start without `ORBD_VM_ONLY=false`. Nested virtualization exposes more
of the host's KVM to orbs, so agents allow none by default: only one started with
`ORBD_NESTED_KVM=true` advertises it, so the coordinator places orb types with `kvm`
only there (a spawn finding none fails, saying so). An agent without it refuses to
start such an orb itself (one created there earlier, or one a coordinator sends anyway);
it still pauses and deletes them. Keep the host's kernel updated, and reboot into it: known
bugs can let a VM's guest take over its host, through its network packets (CVE-2026-99999)
or nested virtualization (CVE-2026-53359, CVE-2026-64561). Agents, when they start, and
`orbd doctor` warn on a kernel without all the fixes: older than 5.15.223, 6.1.190,
6.6.159, 6.12.113, 6.18.57, 7.2.11 or 7.3, by kernel.org's numbers. Where a distribution
numbers its own (Ubuntu, RHEL, Proxmox), only doctor says that it cannot tell. On x86, a QEMU orb whose type has no
`kvm`, or any on such an agent, sees no VMX or SVM from its next cold boot (a sleeping orb
wakes with the CPU it slept with). On `docker stop` an agent saves its running VM orbs and
restores them when it starts again,
so give it time (`--stop-timeout 300`; under systemd, `TimeoutStopSec=300` and
`KillMode=process`, so that an orb it could not save, or any orb if the agent crashes,
runs on and is adopted: `mixed` and the default kill it). When the host shuts down, systemd
stops `docker.service` itself, which by default it kills after 90 s, cutting saves short
whatever `--stop-timeout` says: raise it too, e.g. a drop-in
`/etc/systemd/system/docker.service.d/orbd.conf` with
`[Service]` and `TimeoutStopSec=360`. Orb disk sizes must be at least Amp's image
(~5 GiB).

The image ships QEMU 11.1 (Debian 13 backports), Firecracker 1.19 and orbd's Linux 7.3
guest kernel; an agent run outside it needs QEMU 9.0 or newer, `ip` and `nft`, `zstd`
(for archived disks), and Firecracker as `firecracker` on its `PATH` (`orbd doctor`
checks). Orb types without
`kvm` run only in Firecracker, so an agent without it takes none of them, and with nested
KVM off (the default) no orbs at all; it warns when it starts. VM orbs run in their own
network namespace behind NAT and cannot reach the agent itself, each other or private
networks (see above). A sleeping orb wakes with its processes only on the VMM build and CPU it
slept on, a QEMU orb also only with the same guest kernel. After an update that changes one of
them it boots once from its disk; the agent deletes such memory checkpoints when it
starts, as it deletes every checkpoint that was restored or superseded.

### Pools

A pool keeps orb types to some of the agents. Here new `spot-` orbs go only to agents that may go
away at any time, and all other new orbs to the rest:

```yaml
orb_types:
  - { id: 4vcpu-8gb, vcpus: 4, memory_mib: 8192, disk_gib: 40 }               # pool: default
  - { id: spot-4vcpu-8gb, vcpus: 4, memory_mib: 8192, disk_gib: 40, pool: spot }
```

The agents for them are started with `ORBD_POOL=spot` in their environment. A pool is only a name
(1-63 lowercase letters, digits, `-` and `.`): there can be any number, listed nowhere. An agent
or orb type that names none is in the pool `default`.

- A new orb goes only to agents of its type's pool, whichever have room; `ORBD_OVERFLOW` and
  `wake_room_orbs` count among those. If none can take it, it is refused with a message that names
  the pool. Orbs of a pool other than `default` never go to Boat.
- An orb that exists stays on its agent and wakes there, whatever pool that agent or its type is
  given later. One that never started follows its type: its next spawn starts it in that pool.
- `orbd orb move` to an agent of another pool needs `--change-pool`.
- `orbd agent list` and `orbd status` say each agent's pool once one is named.
  With or without pools, `orbd status` says which orb types no agent can take now, and why
  (`no_agent_for_type`); it is an error if a pool looks misspelt. It also names agents whose pool
  no type uses (`pool_unused`).
- A pool steers placement and is no security boundary: it is what the agent says of itself. An
  agent started again without its `ORBD_POOL` is in `default`, and gets that pool's orbs.
- Project snapshots stay on their agent: an orb does not leave its pool for one.
- The coordinator refuses a file that has both `wake:` and an orb type in a named pool, since the
  one wake command is for all agents. With `wake:`, give no agent an `ORBD_POOL` either.

To start using pools:

1. Set `ORBD_POOL` on some agents and restart them, leaving enough in the old pool. Do it while
   no orb is being started on them: one that is may still start there. They get no new orbs until
   the next step, and an overflow or ARM agent taken out of `default` is no longer there for its
   types when the others are full or cannot run them.
2. Add `pool:` to the configuration, best on a new orb type, and restart the coordinator.
3. Move the other agents.

A type that a single agent can run cannot change pool without a gap in which its new orbs are
refused.

To stop using them, take every `pool:` out of the configuration and restart the coordinator, then
start each agent without its `ORBD_POOL`: until then it gets no new orbs. Orbs stay where they are.

### Emptying a host

`orbd agent close <id>` keeps new orbs and moves off an agent until `orbd agent open <id>`, over
restarts of either side. Its orbs run, sleep and wake there as before, and moves that have begun go
on. It says what is still on the agent and how each orb gets off; run it again to see what is left.

If no other open agent of its [pool](#pools) can run an orb type, new orbs of that type are refused
meanwhile, whatever room other pools have: `close` says so, and `orbd status` has the error
`no_agent_for_type`. To avoid that, start another agent first, with the same `ORBD_POOL`. Without
one, its orbs can only move to another pool, with `--change-pool`, and then belong to that.

**State directory kept** (a reboot, a repair): close the agent, `orbd orb pause` what runs, do the
work, open it.

**State directory lost** (a reinstall, a new disk):

1. `orbd agent close agent-1`, and get off each orb it lists (`orbd orb move <orb> --to agent-2`).
2. `orbd agent remove agent-1`, without `--force`: it refuses while anything would be lost. Only
   then wipe the host.
3. Join it under a new name (`orbd join-token agent-1b`), with the same `ORBD_POOL`; the old name
   cannot be used again.

Only Firecracker orbs can be moved. The owner of another's thread can swap it for a new one, which
starts on an open agent, but only Git work goes along ([below](#swapping-an-orb)). Otherwise
`orbd orb delete <orb>` deletes it with all it has.

With `wake_room_orbs`, the agents that orbs were moved to keep room to wake those as well, and may
take no new orbs for it (`agent_keeps_room`) until the host is back. The closed one keeps none:
only its own orbs use its room.

With `wake:`, a new orb is refused at once while every agent that can run it is closed and none is
away. If another one is away, the wake command runs, and the orb is refused only after
`timeout_secs`; so it is if a closed one is away. `sleep_command` still runs for a closed idle host.

`orbd status` shows closed agents (metric: `orbd_fleet_closed_agents`). A coordinator database
restored from before the close has the agent open again: close it once more.

### Backups

orbd can keep a copy of every orb's disk in one S3-compatible object store, for the day a
host is lost. Tested with SeaweedFS and Garage. In the coordinator's config:

```yaml
backup:
  endpoint: http://10.0.0.5:8333 # as the coordinator and every agent's host reach it
  bucket: orbs                   # exists already; nothing else uses it
  region: us-east-1              # default
  access_key_id: ...             # may read, write and list; need not delete
  secret_access_key_file: /etc/orbd/s3-secret
  key_file: ...                  # default <state_dir>/backup.key
  ca_file: /etc/orbd/s3-ca.pem   # only for https with a CA of your own
  upload_mbit: 500               # default: no limit; of one backup
  download_mbit: 500             # default: no limit; of one restore
  after_secs: 120                # default: how long an orb is at rest first
```

The bucket is best on the hosts' own network. With no limits set, one backup or restore can fill
1 Gbit/s; the limit of moves (`ORBD_MOVE_MIB_S`) does not count here. Up to four orbs are backed
up at a time, one on each agent.

**http or https.** Both work. All that orbd stores is encrypted before it is sent. Over plain
`http`, others on the network can still see object names and sizes and the signed links, each
good for an hour, to read that one encrypted object or to store the same bytes again; the
store's secret key is never sent. Someone who can change the traffic could pretend that a backup
was stored. So use `http` only on a private network that you trust. For `https`, the store's
certificate must be from a CA that every host trusts, or from the one in `ca_file`, which agents
get from the coordinator.

Agents need no settings and never get the store's credentials: the coordinator signs each of
their requests, for one object. At the start it checks that the
store refuses an upload that is not what was signed for; if not, or if the store cannot be
used otherwise, there are no backups and `orbd status` says why.

**First use.** An empty bucket may be a mistyped name, so orbd begins with one only when told
to: `orbd orb backups --use-bucket`. The same goes for a bucket that has none of the backups
made so far. A new coordinator, which knows no orb yet, creates none before it has read the bucket.
If the bucket was never used, it then does; if it was, see [A lost coordinator](#a-lost-coordinator).

**Keep a copy of the key file somewhere else.** It is made at the first use, which prints where
it is. Everything in the bucket is encrypted with it, and without it nothing there can be read. By
default it is part of [the coordinator's state](#what-to-back-up), and so of each copy of that.

**One coordinator per bucket.** The one that opened it last has it, and leaves a mark there. An
older one stops writing within half a minute, and says so in `orbd status`; `--use-bucket` gives
the bucket back to it. What this cannot prevent: in the seconds until the older one looks, it may
still write a record, which never counts as newer than the new one's; two coordinators running on
copies of one database pass for the same one; and two coordinators can each run their own copy of
an orb. So make sure that the old one is off.

**What is covered.** The disk of an orb that is asleep or stopped, soon after it went to
rest. Each backup reads all of the disk that is in use, at idle priority. It sends all of it
the first time and after a move to another agent, which does not build on what another one stored;
else, also after a restore, only what changed. An orb that is used meanwhile wakes at once. Not
covered:

- running orbs, until they rest: what one did since its last backup is only on its host;
- memory: a restored orb boots from its disk, without its processes;
- QEMU orbs, and so all orbs on a Mac, and Docker orbs;
- an archived disk, until the orb was used again;
- project snapshots, and [the coordinator's state](#what-to-back-up).

`orbd status` says how many orbs are stored as they are, wait or fail, and why; with `--check` it
exits 6 if backups fail or the store does not answer. `orbd orb list` shows each orb's backup. Metrics:
`orbd_backup_orbs{state}`, `orbd_backup_oldest_wait_seconds`, `orbd_backup_store_up`. A failed
backup is tried again after 5 minutes, then more rarely, up to every 30; at once when the store or
the agent is back.

**Checking.** At its start and once a day the coordinator compares what the store lists with what
the backups need. `orbd orb check-backup <orb>`, or `--all`, also reads everything back and
checks it, on the orb's agent. It exits 6 if something is damaged, and 5 if nothing is but a
backup was not checked because the store or the agent cannot be reached. What is missing or
damaged is stored again by the orb's next backup, at once if the orb is at rest. If the newest
record of an orb cannot be read, a restore uses the one before, and says so.

**Size.** This version deletes nothing from the store: not what later backups replaced, not
deleted orbs. Each backup adds what changed on the disk, compressed, so a busy fleet can add
terabytes a month. Watch the bucket. Do not delete it, or anything in it: it may have the only
copy of an orb whose host is gone.

#### Restoring an orb

If its host is lost:

1. Make sure that the host is off for good. Two hosts must never run one orb.
2. `orbd agent remove <agent> --force`. Without `--force` it lists the agent's orbs and from
   when their backups are.
3. `orbd orb restore <orb> --to <another agent>`. If the orb was used after its backup, this is
   refused and says from when both are; `--lose-changes` restores it all the same. `--deleted`
   brings back an orb that was deleted. As with a move, an agent of another pool needs
   `--change-pool`, and a closed agent takes none.

A restore is refused while any agent still has the orb, while the orb's own agent is only
disconnected, not removed, and while an agent to which it went has not answered. `orbd status`
names the orbs that were on a removed agent.

#### A lost coordinator

If you have a copy of its state, [use that](#what-to-back-up). Without one, make a new coordinator.
The orbs on hosts that still run stay there. Without a store, skip steps 3, 6 and 7 and take over
each orb with `orbd orb locate` (step 5): a message to a thread whose host is not back yet makes a
new, empty orb.

1. Make sure that the old one is off.
2. Set up the new one with the same config, and put the key file in place before its first
   start. In a v2 config you may leave `provider:` out (in v1 `providers:`) until all is
   back: then it takes no jobs from Amp.
3. `orbd status`, until it no longer says that orbs are not backed up. `orbd orb backups` lists
   what the store has.
4. For each host that is left, `orbd join-token <agent>` with the name it had, and restart its agent
   with that as `ORBD_JOIN`. It enrolls with the new coordinator and keeps its orbs.
   Connect all of them: an orb without a backup is not known until its host is there. Until step
   6 the new coordinator therefore makes no new orbs, and `orbd status` says so.
5. The store says on which host each orb was last, and an orb that is there is taken over by
   itself, within seconds, unless it was used since and the host does not know of it. What
   happened while the store was away it does not say.
   `orbd status` lists the others that hosts have, and a message to such a thread fails and says
   which agent has the orb; `orbd orb locate <orb> --on <agent>` takes it over. It wants `--force`
   if that may be an old copy.
6. `orbd agent confirm-hosts`, once every host that has orbs is connected. New orbs are made from
   then on; a thread whose orb is on a host that you left out gets a new, empty one.
7. Restore the orbs of hosts that are gone: `orbd orb restore <orb> --to <agent>
   --old-host-off --lose-changes`. The first flag says that every host which could have the
   orb and is not connected is off. The second is always needed here: the store says when an
   orb was used after its backup, but if it says nothing, that may only not have got there.

A thread that has an orb on a connected agent or in the store never gets a new one by itself.
`orbd orb delete --force <orb>` lets it start over, after step 6.

### Swapping an orb

A thread's owner can move it to another orb type, or to another provider or Amp's own
orbs, with **Change Orb…** in the thread's Orb menu
([Amp's docs](https://ampcode.com/docs/orbs/sizes-and-costs#swapping-an-orb)). A swap
replaces the orb: Amp saves the thread's work, deletes the orb and restores the work into
a new one. orbd needs no setup for it beyond orb types named in Amp exactly as in
`orbd.yaml`. When a spawn follows a delete of the same orb, orbd starts a new orb of the
type the spawn names, with that type's size, architecture and egress and a fresh disk, on
whichever agent of that type's pool has room, which need not be the old one's. The old
orb's room is free by then, but with `wake_room_orbs` the new one counts as a new orb: it
can be refused for the room kept for others, where the old one could have woken.

**Only Git work moves.** By Amp's docs (the page above and
[Idle Orb Cleanup](https://ampcode.com/docs/orbs/self-hosted#idle-orb-cleanup)), Amp
restores no changes when they are over 50 MB in total, skips a changed file over 16 MB,
and brings unpushed commits back as uncommitted edits on the default branch. A thread with
No Project has no Git changes to restore. Amp never saves `.amp/in/orb-backup/` from a
self-hosted orb. That folder, files Git ignores, installed packages, anything outside the
repository and running processes are gone with the old orb.

The new orb starts only once the old one is deleted, and a spawn that arrives during the
delete waits for it. When a delete fails, what the thread's next message does depends on
who asked for that delete:

- **Amp, and the orb was not paused since:** the spawn deletes the old orb first, files and
  all, then starts the new one. It tries once; if that fails too, the spawn fails and the
  next message tries again.
- **Anything else** (it was paused since, so it may hold newer work; the delete came from
  `orbd orb delete` or the idle TTL; or an older orbd did not record who asked): orbd
  refuses the spawn and keeps the orb and its disk, until `orbd orb delete --force <id>`.

`orbd orb show <id>` says which of the two it is and why the delete failed. If the old
orb's agent is already down when the delete arrives, orbd refuses it and nothing is
deleted: once the agent is back, the next spawn wakes that orb as it was. If the agent
goes away after that, the delete has started, and the rules above apply.

### Host storage

Orb disks, project snapshots, prepared images and memory checkpoints all live in the
agent's state directory (`/var/lib/orbd`, the `orbd-agent` volume above). Every
orb disk starts as a copy of an image or a project snapshot, and every snapshot as a copy
of an orb's disk. On a filesystem with reflinks those copies are clones: instant, and
sharing the base's blocks until the orb changes them. On ext4 each is a full copy. The
agent logs at startup which it got.

- **A disk of its own for the state directory, formatted XFS** (`mkfs.xfs`, reflinks on
  by default): clones, mature with large VM images, no tuning. Mount it at the volume's
  path (or bind it in with `-v /srv/orbd:/var/lib/orbd`).
- **On a btrfs root**, give the state directory a subvolume of its own and set No_COW on
  it while it is empty (`chattr +C`), so everything created under it inherits it. btrfs
  clones only between files that agree on No_COW (the agent warns at startup if its
  directories disagree), otherwise silently copying in full. Copy-on-write VM disks
  fragment, and compression needs it, so leave compression off there (no
  `compress-force` on the filesystem); never defragment it (that unshares every clone)
  and never snapshot it.
- **Trim:** orbs return the space their guests free (they trim before every sleep, and
  their disks pass discards through, with Firecracker 1.17 or later), so let discards
  reach the drive: `fstrim.timer` on the host, and `allow-discards` (`discard` in
  crypttab) on LUKS.
- **Drives:** clones and trims save writes, but an agent still writes a lot (every sleep
  writes the orb's memory). Prefer drives rated for it (TLC with DRAM) over DRAM-less QLC; on
  those keep 15-20% free (`ORBD_DISK_RESERVE_GIB`), as they slow down sharply when full.

### Host firewalls

An agent forwards its VM orbs' traffic: each orb's tap sits in a network namespace of its
own, behind the agent's namespace, which NATs it onwards. In a container of its own
(above), that forwarding stays inside the container and the host sees ordinary container
traffic. An agent in the host's network namespace (under systemd, or a container with
`--network host`) forwards through the host's firewall instead, and a packet that any
firewall's forward chain drops is dropped, whatever orbd's table accepts. ufw (`deny
(routed)`, its default), Docker (it sets iptables' FORWARD policy to DROP when it turns
forwarding on) and firewalld (it rejects forwarding between interfaces it has not been
told about) all do that by default, cutting every orb off. Allow traffic from `orbd*` out,
and its replies back:

- ufw: `ufw route allow in on orbd+` (ufw already passes replies), or
  `-A ufw-before-forward -i orbd+ -j ACCEPT` after the `RELATED,ESTABLISHED` line of
  `ufw-before-forward` in `/etc/ufw/before.rules`, then `ufw reload`.
- Docker hosts: both `iptables -I DOCKER-USER -i orbd+ -j ACCEPT` and `iptables -I
  DOCKER-USER -o orbd+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` (Docker
  passes replies only to its own bridges). They survive a Docker restart, not a reboot:
  save them the way your host saves iptables rules.
- firewalld: `firewall-cmd --permanent --zone=trusted --add-interface=orbd+`, then
  `firewall-cmd --reload`.
- nftables: `iifname "orbd*" accept` and `oifname "orbd*" ct state established,related
  accept` in your forward chain, before what drops.

This does not widen what orbs reach: orbd's own table still drops their traffic to
private ranges, the host and metadata endpoints (above). Firecracker orbs have always
taken this path; since 0.3.0, Linux QEMU orbs (`kvm` types) do too, where 0.2's used
QEMU's user-mode network, whose traffic was QEMU's own. QEMU orbs created by 0.2.x are
refused and must be deleted, and upgrades from 0.2 go through 0.3.0.

An agent with VM runtimes checks this path shortly after it starts, without delaying
it: it asks one of the orbs' DNS servers (`ORBD_DNS`; not loopback, link-local or the
host's own) a question itself, and the same question from a namespace behind a veth
named like an orb's (`orbdprobe`, on `169.254.169.0/30`, which no orb gets). If only its
own question is answered, it warns that a firewall drops forwarded orb traffic, with
these fixes; if neither is, it says the check was inconclusive. `orbd doctor` runs the
same check where the agent runs (as root; `docker exec <agent> orbd doctor` for one in a
container).

### When something is down

Start with `docker exec orbd orbd status`: it lists what is wrong, worst first, each with a
command to look further. Then `docker logs orbd` and, on the host, `docker logs orbd-agent`.

**A host is down.** Its orbs can't wake, pause or be deleted until it is back; new orbs go to the
other hosts. Nothing else needs doing: bring it back, and the agent starts with Docker and
connects by itself. Orbs keep their files. Those that ran go on where they were if the agent had
time to save them (Docker's own stop time counts too, see `TimeoutStopSec` above). After a crash
or a power cut they boot from their disks, without their processes and without what was not yet
written to disk. A host may stay off for as long as you like: an agent whose certificate has expired
renews it when it starts. If a host or its disk leaves your hands, run `orbd agent remove`: its key
works until then.

**A host is gone for good.** If its disk still works, put it into another machine and start the
agent there with the same state directory. If not, and you keep [backups](#backups), [restore its
orbs](#restoring-an-orb) on another host. Without backups they are gone with the disk: `orbd agent
remove <id> --force` takes the agent off the list, and their threads can't go on; start new ones. A
new or reinstalled host needs a new name in `orbd join-token`.

**The coordinator is down.** Running orbs go on, and agents connect again by themselves once it is
back. Until then no orb starts, wakes or sleeps. If its host is lost, start it elsewhere from
your copy of its state ([below](#what-to-back-up)), at the same `public_url`. If there is no copy,
see [A lost coordinator](#a-lost-coordinator).

### Updating orbd

The state is in the volumes, so replace the containers: the coordinator first, then one agent
after the other.

```sh
docker pull ghcr.io/samcm/orbd
docker stop orbd && docker rm orbd              # then the coordinator's `docker run` again
docker stop orbd-agent && docker rm orbd-agent  # then the agent's, without ORBD_JOIN
```

- **Use `docker stop` for an agent**, not `docker rm -f` or `docker kill`: it saves its running
  orbs, and the new agent starts them again. Killed, they lose their processes. Never remove
  its volume: the orbs are in it.
- Copy the coordinator's state first ([below](#what-to-back-up)).
- `latest` is the newest release. To choose one yourself, use its tag, e.g.
  `ghcr.io/samcm/orbd:v0.6.0`. Its [release notes](https://github.com/samcm/orbd/releases) say
  what changed.
- If the new version has another Firecracker or QEMU, or for QEMU orbs another guest kernel,
  sleeping and running orbs boot once from their disks and lose their processes.

### What to back up

**The coordinator's state:** its volume holds the keys that agents trust and the record of which
orb is where. A new coordinator without it knows neither: every host has to join again ([A lost
coordinator](#a-lost-coordinator)). Copy it after adding an agent and before each update, and keep
`orbd.yaml` and the tokens with it. The coordinator stands still for the copy, for a few seconds:

```sh
docker stop orbd
docker run --rm --entrypoint sh -v orbd:/state:ro -v "$PWD:/backup" ghcr.io/samcm/orbd \
  -c 'umask 077; tar czf /backup/orbd-state.tgz -C /state .'
docker start orbd
```

The file holds secret keys. To use it, unpack it into an empty volume before the coordinator's
first start there:

```sh
docker run --rm --entrypoint tar -v orbd:/state -v "$PWD:/backup:ro" ghcr.io/samcm/orbd \
  xzf /backup/orbd-state.tgz -C /state
```

Never run two coordinators from one copy. An old copy does not know what happened since: read
"Restored backups" above, and connect all agents before you do anything else.

**The orbs:** each is only on its host, unless you set up [a store for backups](#backups) of their
disks. Push work that matters all the same: what an orb did since it last rested is in no backup.
Do not put an old copy of an agent's volume back, it loses what its orbs did since.

### Metrics

Both parts can serve Prometheus metrics at `/metrics`, without a password, off by default. For the
coordinator set `metrics_listen: 0.0.0.0:9464` in `orbd.yaml`, for an agent
`ORBD_METRICS_LISTEN=0.0.0.0:9465`, and publish the port only where your Prometheus can reach it,
e.g. `-p 127.0.0.1:9464:9464`.

### Upgrading to 0.4

Agents are VM-only and allow no nested KVM unless told otherwise:

- An agent running Docker orbs refuses to start until it has `ORBD_VM_ONLY=false`.
- Agents meant for orb types with `kvm` need `ORBD_NESTED_KVM=true`. Without it, new
  orbs of those types find no agent. Running ones are checkpointed when the agent stops,
  as always, but the new agent refuses to restore or wake them: they stay asleep with
  their checkpoint until it runs with `ORBD_NESTED_KVM=true` (unless the checkpoint is
  dropped meanwhile, by `ORBD_CHECKPOINT_MAX_AGE_HOURS` or a new QEMU or kernel). An
  agent holding such orbs says how many when it starts.

### Inside an orb

Amp's agent and every tool it starts run as `user`, who has passwordless sudo, next to
the orb's credentials (`~/.config/amp/headless-bootstrap.env` and the environment of
Amp's processes). For processes that cannot use sudo, e.g. tools in a sandbox, orbd's
guest kernel and the sysctls it adds to the image
([`60-orbd-hardening.conf`](guest/rootfs/etc/sysctl.d/60-orbd-hardening.conf)) set the
limits of a hardened distribution, on QEMU and Firecracker, x86_64 and arm64 alike:

- Landlock: any process can confine itself and its children to chosen paths and TCP
  ports without privileges (ABI 8 or newer).
- Yama (`kernel.yama.ptrace_scope=1`): ptrace, `/proc/<pid>/mem`, `process_vm_readv`
  and `pidfd_getfd` work only on descendants, so a tool cannot attach to the agent that
  started it. `gdb ./prog` and `strace cmd` work; `gdb -p` takes sudo, and inside a
  Docker container in the orb `--cap-add SYS_PTRACE` (sudo does not reach in there).
- `dmesg` and kernel addresses (`kptr_restrict`) take root, unprivileged eBPF is off
  until reboot, the BPF JIT hardens every program, setuid programs leave no core dumps,
  `TIOCSTI` cannot type into a shared terminal, and the lowest 64 KiB cannot be mapped.
- Unchanged: seccomp filters, unprivileged user namespaces (bwrap, `unshare -r`,
  rootless containers), Docker in the orb, nested KVM and everything run with sudo.

What they do not do:

- Stand in the way of sudo: a tool that can run it is root and can undo all of this.
  They bind processes that cannot, e.g. under `no_new_privs` (which bwrap, Landlock and
  seccomp sandboxes set).
- Keep processes of `user` apart. Yama limits attaching only: reading another process's
  `/proc/<pid>/environ`, or its open files through `/proc/<pid>/fd`, `cwd` and `root`,
  is read access, which any process of `user` keeps on the agent and every other
  dumpable process of `user`. `hidepid` (orbd does not set it) never hides a process
  from its own uid either. A Landlock sandbox denies these for processes outside it,
  and a PID namespace hides them; otherwise keep secrets from `user` (another uid, or a
  non-dumpable process).
- Protect files: any tool can read what `user` can, the credentials file included,
  unless a sandbox (Landlock, a mount namespace) hides it.

A new guest kernel: QEMU checkpoints record the kernel's path and digest and restore
only while that file is unchanged. Replacing it (a new orbd image does, as does a new
`Image` on a Mac) makes the agent discard the checkpoints of sleeping orbs, and those it
took of running ones when it stopped for the upgrade: these orbs cold-boot once, on
their next spawn, with their disks and without their processes. A Firecracker restore
does not read the kernel, so its orbs wake on the kernel they slept with and get the new
one at their next cold boot. The guest integration (`orbd-guest`, the sysctl file)
reaches only new disks made from the image: an existing orb keeps its disk as it was,
and a disk made from a project snapshot of the same lineage keeps the snapshot's, though
its kernel still boots with Yama, the `dmesg` restriction, unprivileged eBPF off and no
`TIOCSTI`.

### macOS agents

An Apple Silicon Mac runs arm64 orbs (orb types with `arch: arm64`) in QEMU with
Hypervisor.framework, from Amp's `amp-orb-arm64` image. They sleep and wake with their
memory as on Linux, even while the Mac is locked. On the Mac:

- `brew install qemu e2fsprogs`, with `$(brew --prefix e2fsprogs)/sbin` on the agent's
  `PATH`, and Docker (e.g. OrbStack).
- `docker build -t orbd-image-builder:umoci-0.6.0 guest/builder`: orb images are
  unpacked in this container.
- From a [release](https://github.com/samcm/orbd/releases): `orbd-*-aarch64-apple-darwin`
  (`orbd`), and `orbd-kernel-*-arm64.Image` and `orbd-guest-*-aarch64-unknown-linux-musl`
  at `/usr/local/share/orbd/{Image,orbd-guest}` (or set `runtime.qemu.kernel` and
  `images.guest_helper`). To build them: `cargo build --release -p orbd`, and
  `ARCH=arm64 guest/kernel/build.sh` and `orbd-guest` in a linux/arm64 container.
- Run `orbd agent` as your user, e.g. from a LaunchAgent; `orbd doctor` checks the setup.
- Fence orbs off your LAN with pf (below): without that QEMU orbs do not start.

QEMU runs in a Seatbelt sandbox (`sandbox-exec`, where Linux uses seccomp): it reads
only the system, its installation and its orb's kernel and disks, writes only its orb's
files, runs no other program, and sends no ICMP and nothing to `localhost`.

macOS has no network namespaces: orbs use QEMU's user-mode network and otherwise reach
whatever the Mac can, its LAN included. To fence them in, set
`runtime.qemu.network_group` (a group of its own, e.g. `_orbdvm` created with `dscl`),
install the release's `orbd-netgroup` setgid to that group on the agent's `PATH` (`sudo
install -o root -g <group> -m 2755 orbd-netgroup /usr/local/bin/`; the agent checks it on
every launch), and block the group with pf `group` rules, e.g. in an anchor that
`/etc/pf.conf` evaluates (`com.apple/orbd` is, through its `anchor "com.apple/*"`):

```
table <orbd_blocked> const { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, \
    169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }
block return out quick inet proto { tcp, udp } from any to <orbd_blocked> group _orbdvm
block drop in quick inet proto { tcp, udp } from <orbd_blocked> to any group _orbdvm
block return out quick inet6 proto { tcp, udp } from any to any group _orbdvm
```

QEMU maps the orb's gateway to the Mac's `127.0.0.1`, so pf must not skip `lo0`; on
tunnel interfaces (e.g. Tailscale's) pf sees only inbound replies, hence the `in` rule.
Reboots, network changes and other software can disable pf or flush rules: keep them
loaded with a root LaunchDaemon (e.g. every 30 s: `pfctl -a com.apple/orbd -f <file>` when
the anchor is empty, `pfctl -E` when pf is disabled).

QEMU orbs start only while this fence verifiably holds. The agent cannot read pf's state
(that needs root), so it tests it: it connects to a listener of its own on `127.0.0.1`,
then has `orbd-netgroup` run `orbd fence-probe`, the same connection with the group. A
QEMU orb starts only when pf blocks that one and not the agent's; a passing test counts
for 30 s, and the agent repeats it every 30 s, logging when the fence comes or goes
(metric `orbd_egress_fence_verified`). Otherwise, or without `network_group`, spawns and
wakes fail with the reason (orbs already running keep running). `orbd doctor -c <agent
config>` runs the same test. It proves that pf blocks the group from the Mac itself;
that your rules also cover the LAN and tailnet is yours to check, as is UDP (the test
connects over TCP; block both, as above):
`orbd-netgroup nc -z -G 3 <LAN host> <port>` connects as an orb would, and must fail.
`ORBD_ALLOW_UNFENCED_EGRESS=true` starts QEMU orbs without a fence.

## Restricted egress

For orbs that act on untrusted input (an agent steered by other people's issues, pull
requests or documents), give an orb type `egress`: its orbs reach only what it lists.

```yaml
orb_types:
  - id: untrusted-4vcpu-8gb
    vcpus: 4
    memory_mib: 8192
    disk_gib: 40
    egress:
      domains: [ampcode.com, "*.ampcode.com"]  # names, as the agent's DNS proxy resolves them
      ports: ["tcp:443"]                       # where those are reached (the default)
      allow: ["tcp:140.82.112.0/20:22"]        # addresses (GitHub's SSH), as in ORBD_EGRESS_ALLOW
```

- `domains`: `example.com` is that name only, `*.example.com` every name below it but
  not `example.com` itself (list both for both). Hostnames in ASCII (internationalized
  ones in punycode) of at least two labels; `*` only as the whole first label, and not
  over a suffix under which anyone can have names: a public suffix of the [Public Suffix
  List](https://publicsuffix.org) (private section included: `co.uk`, `github.io`,
  `workers.dev`, `s3.us-east-1.amazonaws.com`, `ts.net`, ...), a name whose children
  are (`compute.amazonaws.com`), or one of a few shared domains the list lacks
  (`amazonaws.com`, `storage.googleapis.com`, `app.github.dev`,
  `r2.cloudflarestorage.com`, ...). List the names under those instead. The coordinator
  checks this against the list compiled into its build when it loads `orbd.yaml`, not
  for orbs that exist already; the list changes between releases, so a new one can refuse
  a wildcard an older one took (the coordinator then does not start). At most 256.
- `ports`: `tcp:<port or range>` or `udp:<port or range>`, for every listed name alike;
  default `[tcp:443]` (add `tcp:80` for plain HTTP, e.g. Debian's mirrors). At most 16.
- `allow`: destinations by address, `<tcp|udp|any>:<address or CIDR>[:<port or
  range>]`. At most 64. Link-local (cloud metadata) never. Public addresses as listed;
  private ones (the LAN, a tailnet, documentation ranges, ...) only as far as the
  agent's own `ORBD_EGRESS_ALLOW` allows them too: the agent's setting wins, so a
  coordinator's config cannot open an agent's LAN.
- `egress: {}` reaches nothing.

Everything else is dropped for these orbs: the rest of the internet, the LAN and every
other private range, a tailnet, IPv6, the agent itself, and DNS servers other than the
agent's proxy (`ORBD_EGRESS_ALLOW` itself opens nothing for them). Tailscale inside such
an orb works only if its control plane and DERP relays are listed (e.g.
`controlplane.tailscale.com`, `login.tailscale.com` and the `derp<n>.tailscale.com`
names, with `udp:3478` for STUN; not verified), and then reaches peers through DERP
only.

How it works. The agent runs a DNS proxy, and the orb's DNS server (set through the
guest's network config) is its gateway, which the orb's network namespace sends on to the
proxy (`169.254.0.1:53` on the agent's loopback; only restricted orbs reach it, each
known by its veth address, at most 300 packets a second each; the agent does not answer
ARP for that address where the kernel has nftables' ARP family, and warns where not). A name the orb type does not list gets NXDOMAIN and is never sent
upstream. A listed one is resolved through the agent's `ORBD_DNS` servers (UDP, then TCP
for long answers, then the next server on SERVFAIL or REFUSED; a fresh port and id per
query, and the answer must match it); its CNAME chain is followed as returned (the
targets need not be listed: CDNs name their own hosts), and the addresses at its end
are opened, for this orb only, before the orb gets the answer. Every record of the
answer carries its lowest TTL, at most 2 minutes, so orbs look names up again soon; an
address stays open at least 10 minutes and 30 s, and connections opened meanwhile
continue after it. Other query types for listed names get empty answers (orbs have no
IPv6); UDP answers fit 512 bytes, or the orb's EDNS size up to 1232, with as many
records as fit and TC set when not all do. Addresses that are private, link-local, cloud
metadata or otherwise not global are never opened, whatever name resolves to them (DNS
rebinding): the proxy leaves them out of the answer and logs it, and the orb's nftables
chain drops them anyway; the agent's own addresses are never reachable. The proxy bounds
its work (256 queries in flight, 32 per orb; 64 TCP connections, 4 per orb, each at most
30 s and 10 s idle; 5 s per query; 1024 open addresses per orb) and runs on a thread of
its own. What orbs send it is read only by codecs, `orbd dns-codec`: child processes,
one per restricted orb's launch (started at its first query, stopped when the launch is
over or after 10 minutes without queries), jailed like VMMs (their own uid above every
orb's, no capabilities, an empty read-only root, a network namespace with nothing in
it), undumpable, at the lowest CPU priority, with 32 MiB of memory and a CPU minute
each, under a seccomp filter that lets them only
read and write their socket to the agent, signal themselves and exit. The agent receives
and sends every packet; it hands the orb's codec each query, gets back the question,
decides, and has the codec build the answer from its records, which it sends only to
that orb. It parses its upstream servers' answers itself. So a codec taken over by an
orb can at most answer that orb's own queries wrongly, or look up names on that orb's
own list: nothing the orb could not do to its own DNS anyway. It opens nothing and sees
no other orb's queries (a TCP connection serves only the orb launch it was accepted
from). A codec that sends anything malformed, takes over a second or
exits is killed and started again (after 0.1 s, doubling up to 10 s while it keeps
failing; `orbd_egress_dns_codec_restarts_total`), and its orb gets no DNS answers
meanwhile. Refused names and addresses are logged (target `orbd::egress`, a few a second
per orb), with metrics `orbd_egress_dns_queries_total{result}` and
`orbd_egress_dns_blocked_addresses_total`. The flow log shows these orbs' connections,
to the agent too, with `egress: restricted`.

Placement fails closed. Such an orb type runs only on agents that enforce it, Linux
agents with a VM runtime (Firecracker, or QEMU for `kvm`), never on Docker or macOS
agents or Boat (`prefer` skips Boat for it). An agent refuses to start
one it cannot enforce, whatever the coordinator sends, and the coordinator does not
wake one on a host that no longer enforces it. The orb's recipe on its agent records
that it is restricted, so it is for life: it never launches unrestricted, whatever a
coordinator later sends, and without a recorded policy it reaches nothing. The policy
is installed before the VMM starts, at every launch (create, cold boot and wake), with a
fresh conntrack mark: only connections of that launch count as established, so none of
an earlier orb on the same network index, or of this orb under a wider policy, slips
through. The mark takes the whole conntrack mark of those orbs' connections: conntrack
is per network namespace, so in Docker nothing else sees it, but an agent sharing the
host's namespace overwrites what other tools mark on those connections. The policy and mark are recorded in `<state>/orbs/<orb>/egress.json`. An
agent that restarts installs the rules of every restricted orb on its host before
anything else, keeping the addresses they had open, so a VMM that outlived it is never
unrestricted and keeps working; an unreadable record restricts its orb to nothing. A
wake under an unchanged policy keeps the orb's open addresses too.

Edits of an orb type's lists reach its existing orbs at their next launch (a wake from
sleep or a cold boot), not while they run: `orbd orb pause` one to apply them now. A
connection a woken orb still has open is decided again by the new policy. An orb is
restricted for life if its type had `egress` when it was created; adding `egress` to an
orb type affects only orbs created afterwards. If a type loses its `egress`, or is
renamed or removed, its existing orbs keep the policy they last launched with: delete
them to change that. The coordinator is trusted for the policy's contents: whoever
controls it decides what restricted orbs may reach (within what the agents' own
`ORBD_EGRESS_ALLOW` allows of private destinations); agents only refuse what they
cannot enforce.

Rolling an agent back to a version without restricted egress while restricted orbs run
on it leaves their VMMs unrestricted: such an agent replaces orbd's nftables table
without their rules. Drain the agent first (`docker stop` checkpoints them), or pause
or delete those orbs; that agent cannot read their recipes, so it never starts them.

Caveats. Enforcement is by address after DNS, not by name: an opened address is open on
the policy's ports whatever host the orb then asks it for (TLS SNI and HTTP Host are
not checked). Shared CDN and cloud front-end addresses (Cloudflare, Fastly, Google's
front ends; `storage.googleapis.com` serves every Cloud Storage bucket) open everything
else they serve while open, so prefer specific names and keep the list short. DNS over
HTTPS or TLS to an opened address (an allowlisted resolver, or one sharing a CDN
address) resolves other names but still reaches only opened addresses. A wildcard
sends lookups of any name below it upstream, so an orb can encode data in such names
for that domain's servers; names off the list are never sent. Nothing stops an orb from
sending data to what is allowed (a listed code host takes uploads too). The proxy's
sockets, limits and upstream lookups (whose answers it parses) are the agent's; only
what orbs send is left to the jailed codec.

An example for Amp orbs (**needs confirming** against your Amp version: derived from
what the amp-orb image's bootstrap units fetch and the hosts the Amp CLI names; a name
it lacks shows as refused in the agent's log):

```yaml
egress:
  domains:
    - ampcode.com                     # AMP_URL: the thread's connection and Amp's API
    - "*.ampcode.com"                 # static.ampcode.com: cli-version.txt, `amp update`, install.sh
    - storage.googleapis.com          # amp-public-assets-prod-0: tools the CLI fetches (ripgrep)
    - github.com                      # the repository, if Amp clones it from GitHub
    - api.github.com
    - codeload.github.com
    - objects.githubusercontent.com   # release downloads
    - raw.githubusercontent.com
  ports: ["tcp:443"]
```

Add what the projects' own setup fetches (e.g. `registry.npmjs.org`, `pypi.org` and
`files.pythonhosted.org`, `deb.debian.org` with `tcp:80`).

## Boat

The coordinator can also run orbs as [Boat](https://boat.dev) sandboxes, with no agent:
it drives Boat's API itself. Add a `boat:` section; orb types without `kvm` whose vCPUs
and memory are a Boat size (`small` 2/4096, `default` 4/8192, `large` 8/16384, `xlarge`
16/32768; the free trial has only the first two) then run on Boat as `prefer` says:

```yaml
idle_orb_ttl_days: 7                       # below 14, see below
boat:
  api_key_file: /etc/orbd/tokens/boat      # a boat_... API key
  capacity: { vcpus: 4, memory_mib: 8192 } # what running Boat orbs may hold together
  auto_stop_secs: 7200                     # the free trial's most; default 86400, 0: never
prefer: [boat, local]                      # Boat first, the agents once it is full
```

Boat sizes the disk itself; `disk_gib` does not apply there.

Orbs run on Boat's Ubuntu machine, not Amp's orb image; the first spawn installs the
Amp CLI. Sandboxes get none of the Boat account's secrets (`noEnv`). Project snapshots are
not supported.

A pause stops the sandbox: Boat keeps its disk, not its processes, and bills nothing for
it. The stop is an exact one (`exact: true`): it takes a few seconds more, but a plain one
can bring a database that was in use back corrupt. A spawn within about 10 minutes of the
pause can get the same machine back with its processes; `amp orb bootstrap` is restarted
there, never run twice. orbd creates and stops sandboxes only with Boat's word that it keeps
their disks (`requireDiskRetention`), so not with an account that has zero data retention on
or snapshots off.

Boat keeps the disk of a stopped sandbox for at least 14 days and may delete it after that,
so keep `idle_orb_ttl_days` below 14. An orb whose sandbox or disk is gone does not start as
an empty one: its spawn fails and says why. If its files are not to be had back,
`orbd orb delete --force <amp orb id>`, and its thread's next message starts a new orb.

`auto_stop_secs` counts from each start, whether or not the orb is busy: Boat then stops the
sandbox, and the next message wakes the orb from its disk. The free trial refuses
sandboxes without an auto-stop or with one above 7200, so set it there. The coordinator
looks every 30 seconds for sandboxes that Boat stopped by itself, and gives their
capacity back. Boat repairs some sandboxes in `error` by itself, so one that is in `error` or
missing counts as stopped only after 5 minutes, and as running again once it is back. A spawn
waits a minute for the repair before it resumes such a sandbox, which goes back to Boat's last
snapshot.

New orbs go to the agents, if their orb type can run there, while Boat's API is down or
refuses the key, and for a while after it refused a start (a full quota, an empty wallet, a
size that the plan lacks, an account that keeps no disks); the log says which. Orbs that are on Boat wait for it. Boat's API
keys expire after 30 days unless made otherwise (`--ttl never`); the coordinator reads a new
one when it starts.

The coordinator keeps its Boat bookkeeping in `boat.sqlite` in its state directory. Keep
`boat:` in its configuration while orbs live there: without it they can neither wake, pause
nor be deleted, and `orbd status` and the log at the start say so. They also say why if Boat
could not be started (`backend_not_started`: no key, or a `boat.sqlite` of another version); the
coordinator then runs without it.

## License

[MIT](LICENSE)
