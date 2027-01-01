# Operations

Run `orbd` on the coordinator: `docker exec orbd orbd …`. `<orb>` is Amp's orb id (`amp-…`) or the
thread id (`T-…`).

## Find out what is wrong

```sh
orbd status              # what is wrong, worst first, each with the next command
orbd orb show <orb>      # one orb: why it does not wake, and what to do
docker logs orbd         # the coordinator
docker logs orbd-agent   # the agent, on its host
```

If Amp says that an orb runs, but its agent does not answer, look at these:

```sh
docker exec orbd-agent tail -n 100 /var/lib/orbd/orbs/<id>/logs/console.log   # on its host
cat ~/.cache/amp/logs/headless-bootstrap.log   # in the orb: why Amp's program started or ended
cat ~/.cache/amp/logs/headless.log             # in the orb: what Amp's agent does
```

`orbd orb show` names the `<id>`, as the orb's directory on the agent. The console also says so if Amp's
program in the orb ended just after a wake.

If an orb does not wake, its host usually lacks memory: run `orbd orb pause <orb>` on one that you do not
need. With a [store](store.md), a sleeping orb goes to another host by itself. Without one, a host that
lacks disk needs you to delete sleeping orbs.

## What survives what

| What happens | Files | Running programs |
|---|---|---|
| Sleep, or `docker stop` of the agent | kept | kept |
| Update with another Firecracker, QEMU or guest kernel | kept | lost once |
| Crash or power cut | kept, except the last writes | lost |
| Host lost, orb in the [store](store.md) | kept | kept on a [like host](store.md#keep-programs-across-hosts) |
| Host lost, orb used since it was stored | as it was stored | same, if it woke less than a day ago |
| Host lost, orb [not stored yet](store.md#when-an-orb-is-stored) | lost | lost |
| Coordinator lost without a copy, orb in the store | kept | lost |
| Orb deleted, was in the store | for a day, by `orbd orb restore --deleted` | same |
| Orb deleted, not in the store | lost | lost |
| Store lost | lost, but for orbs that a host still has | same |

Work that you pushed with Git is safe in every case.

## Bring a host back

Start it. The agent connects by itself. Until then, orbs that only it has wait. All others go to other
hosts.

Before a host leaves your hands, [empty it](#empty-a-host). If it is already gone, run
`orbd agent remove <host> --force`: its key works until then.

## Replace a lost host

If its disk still works, start the agent on that disk in another machine. If not:

1. **Make sure that the host stays off.** An orb must never run twice.
2. Run `orbd agent remove <host> --force`.
3. Orbs that slept in the [store](store.md) wake elsewhere by themselves. For each orb that `orbd status`
   still names, run `orbd orb restore <orb>`. If it was used since it was stored, this is refused.
   `--lose-changes` accepts that loss.
4. If the store does not have it, run `orbd orb delete --force <orb>`. Its thread then starts over with an
   empty orb.
5. [Add the new host](setup.md#add-a-host) under a new name.

## Replace a lost coordinator

Running orbs go on without it. None starts, wakes or sleeps until it is back.

**With a [copy of its state](#back-up-the-coordinator):**

1. Make sure that the old coordinator stays off.
2. Unpack the copy on another machine. Start the coordinator there at the same `public_url`, but without
   `provider:`.
3. If its address changed, start the agents with `ORBD_COORDINATOR_URL=<url>`, and list it in
   `extra_urls`.
4. Once all agents are connected, follow `orbd status`. With a store, wait until it no longer says that
   orbs are not backed up. Then put `provider:` back and restart. **Not earlier:** a message to an orb
   that is newer than the copy starts an empty one, or an old state of it.

**Without a copy:**

1. Make sure that the old coordinator stays off.
2. Start a new one with the same `orbd.yaml`, but without `provider:`. With a store, first put
   `backup.key` into the new `orbd` volume.
3. For each host, run `orbd join-token <host>` with its old name. Start its agent again with that token.
   It keeps its orbs.
4. For each orb that `orbd status` calls unknown, run `orbd orb locate <orb> --on <host>`.
   With `--all` instead of `<orb>`, it takes all that the host has.
5. With a store, run `orbd agent confirm-hosts` once all hosts are connected. Then run
   `orbd orb restore <orb>` for each orb that `orbd orb backups` lists and no host has. A refusal names
   the option that accepts what would be lost.
6. Put `provider:` back and restart the coordinator, for the same reason not earlier.

Orbs at Boat are lost: delete their sandboxes there.

## Move an orb

```sh
orbd orb pause <orb>                # only if it runs
orbd orb move <orb> --to host-2
orbd orb move <orb> --cancel        # it stays where it is
```

This needs a [store](store.md). If its programs would be lost on the other host, the move is refused.
`--lose-processes` accepts that. Orbs with `/dev/kvm` and orbs on Macs cannot be moved.

## Reboot a host

Run `docker stop orbd-agent`, reboot, then `docker start orbd-agent`. Orbs and their programs
are kept. Meanwhile orbs that are [not in the store yet](store.md#when-an-orb-is-stored) cannot start: a
message waits up to five minutes while the agent stops, then up to two and a half minutes until it is back,
and is then refused. `orbd agent drain` before moves them all.

## Empty a host

Before it leaves for good, gets a new disk or is reinstalled:

```sh
docker exec -it orbd orbd agent drain host-1
```

- The host gets no new orbs. Orbs that run move to other hosts, one after the other, with their programs.
  Sleeping orbs go to the [store](store.md), and wake elsewhere. Then their copies on the host are
  deleted: nothing can wake there any more. If the other hosts are full, a wake is refused until one has
  room.
- Nothing is lost for it. An orb that cannot leave stays, and the output says why.
  `--lose-processes` also moves orbs whose programs cannot go on elsewhere.
- Ctrl-C stops it after the present move. It needs the `-t` of `docker exec -it`. Run it again to go on.
  `orbd agent open host-1` ends it. The sleeping orbs that were waiting for the store are still stored, one
  after the other. A message for an orb of this host goes before them.
- Without a store, and for orbs with `/dev/kvm`: push their work, then run
  `orbd orb delete --force <orb>`.

It exits with 0 only if the host is empty. Then:

- **The agent's volume stays**, e.g. you only add a disk: switch the host off. When its agent is back, run
  `orbd agent open host-1`.
- **The volume goes**, e.g. you wipe the disk or reinstall: run `orbd agent remove host-1` before you switch
  the host off, without `--force`. It refuses while an orb would be lost. Afterwards
  [add the host](setup.md#add-a-host) under a new name, with the same `ORBD_POOL` and other settings.

Programs are restored only on a host with the same kind of CPU, microcode and kernel. A new system may
have others: then it runs orbs from the other hosts only from their files.

`orbd agent close host-1` only keeps new orbs away.

## Update orbd

[Back up the coordinator](#back-up-the-coordinator) and read the
[release notes](https://github.com/samcm/orbd/releases). Update the coordinator first, then one host
after the other:

```sh
docker compose pull
docker compose up -d coordinator    # only on its machine
docker compose up -d agent          # then the next host, once `orbd status` shows this one connected
```

- Orbs of a host that is down [and not in the store yet](store.md#when-an-orb-is-stored) start once it is back.
  A message waits for that up to five minutes while the agent stops, and then up to two and a half minutes.
- **Never `docker rm -f`, `docker kill` or `docker compose kill` an agent.** Its running orbs lose their
  programs.
- **Never delete the volumes,** e.g. with `docker compose down -v`.

## Back up the coordinator

Its volume holds the keys that agents trust, the record of where each orb is, and the key to your store.
Copy it after you add a host and before each update. Keep `orbd.yaml` and the tokens with it.

```sh
docker stop orbd
docker run --rm --entrypoint sh -v orbd:/state:ro -v "$PWD:/backup" ghcr.io/samcm/orbd \
  -c 'umask 077; tar czf /backup/orbd-state.tgz -C /state .'
docker start orbd
```

The file holds secrets. To use it, unpack it into an empty volume before the coordinator's first start:

```sh
docker run --rm --entrypoint tar -v orbd:/state -v "$PWD:/backup:ro" ghcr.io/samcm/orbd \
  xzf /backup/orbd-state.tgz -C /state
```

- Never put back an old copy of an agent's volume: its orbs lose what they did since.

## Delete old orbs

**orbd deletes orbs that slept for 30 days, with all work that was not pushed.** A message to the thread
keeps its orb. To keep all, set `idle_orb_ttl_days: 0` and restart the coordinator.

```sh
orbd orb list --asleep-days 25   # those that go next
orbd orb delete <orb>            # one now; refused if it was in use in the last hour
```

If you turn on *Idle Orb Cleanup* for the provider in Amp, Amp saves the Git work first.
orbd saves none, so keep `idle_orb_ttl_days` well above the days you set in Amp.

## Change an orb's size or type

In the thread's Orb menu, choose
[Change Orb…](https://ampcode.com/docs/orbs/sizes-and-costs#swapping-an-orb). The thread gets a new orb,
and **only Git work moves**. Files that Git ignores, large changes and anything outside the repository
are lost.
