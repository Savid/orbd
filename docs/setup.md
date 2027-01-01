# Setup

What comes after the [quick start](../README.md#quick-start).

## Change `orbd.yaml`

Edit it, then restart the coordinator. Running orbs go on.

```sh
docker restart orbd
docker exec orbd orbd status    # if it cannot connect after some seconds, see `docker logs orbd`
```

## Check a host

```sh
docker exec orbd-agent orbd doctor
```

- An agent needs x86_64 Linux with `/dev/kvm`, or an [Apple Silicon Mac](macos.md). The coordinator
  also runs on arm64 Linux.
- An agent keeps 4 GiB of the host's memory free, or 10% if that is more. So an 8 GB host has no room
  for a 4 GiB orb.

## Add an orb type

Add a line to `orb_types` in [`orbd.yaml`](#change-orbdyaml), and the same name in Amp.
All fields are in [`orbd.example.yaml`](../orbd.example.yaml).

An orb keeps its type. To change it, [swap the orb](operations.md#change-an-orbs-size-or-type).

## Add a host

Give the coordinator an address that the other host can reach, in [`orbd.yaml`](#change-orbdyaml):

```yaml
extra_urls: [https://192.0.2.10:7443]    # the first host's address
```

Then make a token for the new host, with that address:

```sh
docker exec orbd orbd join-token host-2 --url https://192.0.2.10:7443
```

On the new host, start only the agent. Its [settings](#change-an-agents-settings), such as `ORBD_POOL`, go
into `.env` before the last line:

```sh
mkdir -p orbd && cd orbd
curl -fsSLO https://raw.githubusercontent.com/samcm/orbd/main/examples/compose.yaml
echo 'ORBD_JOIN=<this token>' >> .env
docker compose up -d agent
```

Then `docker exec orbd orbd agent list` shows both. If not, see `docker logs orbd-agent` on the new host.
If it dials an address that it cannot reach, add `ORBD_COORDINATOR_URL=https://192.0.2.10:7443` to `.env`,
and run the last line again.

Give each host a name of its own. After you remove a host, its name cannot be used again.

## Change an agent's settings

They are environment variables, listed by `docker exec orbd-agent orbd agent --help`. Add them to `.env`
next to `compose.yaml` on its host, one `NAME=value` per line, and run `docker compose up -d agent` there.
Running orbs are saved and go on.

## Allow `/dev/kvm`

Set `kvm: true` on an orb type. Set `ORBD_NESTED_KVM=true` on the agents that may run it.

This [opens more of the host's kernel](security.md#keep-host-kernels-current) to orbs. These orbs stay
on their host: they do not go to the [store](store.md) and cannot be moved.

## Steer orbs with pools

New orbs go to the host with the most room, but not to one that is much busier than another. The same
goes for orbs that wake from the [store](store.md) on another host. `orbd status` shows how busy each is.

New orbs start much faster from their project's snapshot. With a [store](store.md), any Linux
host can fetch it, so the snapshot only decides between hosts that are about equally busy. Without
one, they go to the host that has it, unless that is full, closed, or much busier than another and
overloaded, or needs the room to wake orbs that sleep there.

- **Pool:** an orb type with `pool: spot` goes only to hosts with `ORBD_POOL=spot`. The name is yours
  to choose. Hosts and types without one are in the pool `default`.
- **Overflow:** with `pools: { default: { overflow: desktop } }` in `orbd.yaml`, orbs of pool `default` go
  to hosts of pool `desktop` when none of their own can take them. Those that wake from the store do too,
  from their files if their programs cannot be restored there. After the next sleep they prefer their own
  pool again, also at that price.
  - A host takes them only while it keeps room to wake the largest orb of its own pool.
  - An orb that ran there, or is not stored yet, waits until that host is back.

First [set the pool on the agents](#change-an-agents-settings), then change `orb_types`. Orbs that exist
stay where they are.

## Fit more orbs

Orbs seldom use all of their memory. Update the coordinator first, then set `ORBD_MEMORY_OVERBOOK=1.25` on an
[agent](#change-an-agents-settings) whose host has swap: orbs may then book a quarter more memory. A host with
60 GiB of RAM offers 67 instead of 54. It never offers more than RAM and the swap that was free when its agent
started, less its memory reserve. If all orbs use all of their memory at once, the host swaps and gets slow.

A host that is short of memory for a minute gets no new orbs until that is over. Orbs still wake there if
their memory fits, those from the store only if no other host of the pool can take them. `orbd status` shows it,
and so does the metric `orbd_agent_memory_short`. [Move an orb](operations.md#move-an-orb) to relieve it.

More memory also takes longer to save when the agent stops: [give it time](#give-a-slow-disk-time-to-save).

## Put orb disks on XFS

New orbs then share space with the image and start faster. On ext4, each is a full copy. Do this for a new
agent. One that has orbs loses them, so [empty it](operations.md#empty-a-host) first.

- Mount an XFS disk, and write `/srv/orbd:/var/lib/orbd` in `compose.yaml` instead of
  `orbd-agent:/var/lib/orbd`.
- On btrfs, use a subvolume. Run `chattr +C` on it while it is empty. Never defragment or snapshot it.
- Turn on `fstrim.timer`, and `allow-discards` on LUKS. Otherwise freed space does not reach the drive.

## Survive a reboot

When the host shuts down, Docker gives containers 90 seconds. Orbs that are not saved by then lose their
programs. Allow more:

```ini
# /etc/systemd/system/docker.service.d/orbd.conf
[Service]
TimeoutStopSec=360
```

Then run `systemctl daemon-reload`.

## Give a slow disk time to save

An agent that stops saves the memory of its running orbs, and of those that fell asleep in the last 15
minutes, one after the other. Orbs not saved in time lose their programs, but keep their files. The quick
start allows 5 minutes. An SSD that writes 80 MB/s needs about 13 seconds per GiB.

To allow more, [set](#change-an-agents-settings) `ORBD_STOP_SECS=900`, for example. Keep Docker's
`TimeoutStopSec` above it.

## Metrics and alerts

Set `metrics_listen: 0.0.0.0:9464` in `orbd.yaml`, and `ORBD_METRICS_LISTEN=0.0.0.0:9465` for an agent.
Both serve Prometheus metrics at `/metrics`, **without a password**. So publish the port only where your
Prometheus reaches it, in `compose.yaml`: `ports: ["7443:7443", "127.0.0.1:9464:9464"]` for the
coordinator, and `ports: ["127.0.0.1:9465:9465"]` for the agent. Then run `docker compose up -d`,
on hosts without the coordinator `docker compose up -d agent`.

For alerts, run `docker exec orbd orbd status --check`. If something is wrong, it does not exit with 0.

## Stop idle hosts

If your hosts cost money while they run, let the coordinator start and stop them. Put it on a small
machine that is always on, and set `wake:` in [`orbd.example.yaml`](../orbd.example.yaml).

## Run without Docker

Run the [release's binary](https://github.com/samcm/orbd/releases) as root. Copy `/usr/share/orbd` from
the container image: it has the orbs' kernel. `orbd doctor` says what else is missing. Give the systemd
unit:

```ini
[Service]
ExecStart=/usr/local/bin/orbd agent
KillMode=process
TimeoutStopSec=300
Environment=ORBD_STOP_SECS=300
Restart=on-failure
DeviceAllow=/dev/kvm rw
DeviceAllow=/dev/net/tun rw
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL
```

Without `KillMode=process`, a crash of the agent ends its orbs. With it, orbs that a stopping agent could
not save stand still until the agent runs again.

The host's firewall now sees the orbs' traffic. If orbs have no internet, `orbd doctor` prints the rule
to add. The same goes for a container with `--network host`.
