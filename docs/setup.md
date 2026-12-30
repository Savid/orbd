# Setup

What comes after the [quick start](../README.md#quick-start).

## Check a host

```sh
docker exec orbd-agent orbd doctor
```

- An agent needs x86_64 Linux with `/dev/kvm`, or an [Apple Silicon Mac](macos.md). The coordinator
  also runs on arm64 Linux.
- An agent keeps 4 GiB of the host's memory free, or 10% if that is more. So an 8 GB host has no room
  for a 4 GiB orb.

## Add an orb type

Add a line to `orb_types` in `orbd.yaml`, and the same name in Amp. Then run `docker restart orbd`.
All fields are in [`orbd.example.yaml`](../orbd.example.yaml).

An orb keeps its type. To change it, [swap the orb](operations.md#change-an-orbs-size-or-type).

## Add a host

Give the coordinator an address that the other host can reach, in `orbd.yaml`:

```yaml
extra_urls: [https://192.0.2.10:7443]    # the first host's address
```

Restart it, and make a token for the new host:

```sh
docker restart orbd
docker exec orbd orbd join-token host-2 --url https://192.0.2.10:7443
```

On the new host, run step 4 of the quick start with `token='<this token>' &&` as its first line, and
without `--network orbd`.
Then `docker exec orbd orbd agent list` shows both.

Give each host a name of its own. After you remove a host, its name cannot be used again.

## Change an agent's settings

They are environment variables, listed by `orbd agent --help`. Run
`docker stop orbd-agent && docker rm orbd-agent`, then its `docker run` with the new `-e`, but without
`ORBD_JOIN`.

## Allow `/dev/kvm`

Set `kvm: true` on an orb type. Start the agents that may run it with `-e ORBD_NESTED_KVM=true`.

This [opens more of the host's kernel](security.md#keep-host-kernels-current) to orbs. These orbs stay
on their host: they do not go to the [store](store.md) and cannot be moved.

## Steer orbs with pools

New orbs go to the host with the most room, but not to one that is much busier than another. The same
goes for orbs that wake from the [store](store.md) on another host. `orbd status` shows how busy each is.

- **Pool:** an orb type with `pool: spot` goes only to hosts with `-e ORBD_POOL=spot`. The name is yours
  to choose. Hosts and types without one are in the pool `default`.
- **Overflow:** with `pools: { default: { overflow: desktop } }` in `orbd.yaml`, orbs of pool `default` go
  to hosts of pool `desktop` when none of their own can take them. Those that wake from the store do too,
  from their files if their programs cannot be restored there. After the next sleep they prefer their own
  pool again, also at that price.
  - A host takes them only while it keeps room to wake the largest orb of its own pool.
  - An orb that ran there, or is not stored yet, waits until that host is back.

First [set the pool on the agents](#change-an-agents-settings), then change `orb_types`. Orbs that exist
stay where they are.

## Put orb disks on XFS

New orbs then share space with the image and start faster. On ext4, each is a full copy. Do this for a new
agent. One that has orbs loses them, so [empty it](operations.md#empty-a-host) first.

- Mount an XFS disk, and start the agent with `-v /srv/orbd:/var/lib/orbd` instead of the volume.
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

An agent that stops saves the memory of its running orbs, one after the other. Orbs not saved in time
lose their programs, but keep their files. The quick start allows 5 minutes. An SSD that writes 80 MB/s
needs about 13 seconds per GiB.

To allow more, raise `--stop-timeout` and `ORBD_STOP_SECS` to the same number of seconds. Keep Docker's
`TimeoutStopSec` above it.

## Metrics and alerts

Set `metrics_listen: 0.0.0.0:9464` in `orbd.yaml`, and `-e ORBD_METRICS_LISTEN=0.0.0.0:9465` for an agent.
Both serve Prometheus metrics at `/metrics`, **without a password**. So publish the port only where your
Prometheus reaches it: run the containers again with, for example, `-p 127.0.0.1:9464:9464`.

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
