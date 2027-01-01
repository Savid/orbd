# Object store

With an S3-compatible store of your own, sleeping orbs leave their hosts. The next message wakes an orb
on any host with room, its programs still running. Tested with SeaweedFS and Garage.

**The store then has the only copy of an orb.** orbd cannot bring back what the store loses. Give it
redundancy: RAID, or replicas on several machines.

## Set it up

1. Create an empty bucket that nothing else uses, without versioning. Make a key that may read, write,
   list and delete in it. All hosts must reach the store at the same address.

2. Save the key's secret as `tokens/s3`, and add to `orbd.yaml`:

   ```yaml
   backup:
     endpoint: http://192.0.2.20:8333
     bucket: orbs
     access_key_id: orbd
     secret_access_key_file: /etc/orbd/tokens/s3
   ```

3. Restart the coordinator, and tell it that the bucket is meant to be empty:

   ```sh
   docker restart orbd
   docker exec orbd orbd orb backups --use-bucket
   ```

4. Check with `docker exec orbd orbd status`. Once an orb has slept for an hour, `docker exec orbd orbd orb
   backups` lists it. With a second host, `orbd orb move` stores one at once.

## Save the key

**Without the key file, nothing in the store can be read.** Copy it to a safe place now, but not into the
store:

```sh
docker cp orbd:/var/lib/orbd/backup.key .
```

## Keep programs across hosts

Programs go on only on a host like the one where the orb slept. These must be the same: CPU model,
microcode, host kernel, Firecracker, and the agent's state directory. If there is no such host, or
it stays away, the orb starts from its disk. If there is one and it is full, an orb whose
[pool overflows](setup.md#steer-orbs-with-pools) goes on in the other pool, or else starts from its disk,
in its own pool first. Without such a pool the wake is refused, and the refusal says what you can do.

Hosts trust the memory that other hosts stored. An agent with `ORBD_FOREIGN_MEMORY=refuse` does not:
there, orbs of other hosts start from their disks.

## When an orb is stored

Two settings under `backup:` decide that:

- `after_secs` (an hour): an orb is stored once it has slept for so long. Most are woken before that.
  `0` stores each as soon as it sleeps.
- `at_least_every_secs` (a day): an orb that always wakes earlier would never be stored. So if its last
  backup is older than this, two minutes of sleep are enough. `0` is no limit: such an orb is then not
  stored at all, unless something needs it. A day or more is always accepted, and less than that only if
  it is not shorter than `after_secs`.

**Every backup reads all that the orb has on its disk, however little has changed.** So lower values of
either mean many more reads on the host's drive, and more load on it. An example, from 10 hours of real use:
when orbs were stored within minutes of falling asleep, 50 backups read 1.4 TB to store 40 GB. Waiting an hour
would have left 3 backups and about 50 GB. That second figure is worked out from the same log, not measured,
and backups for the daily limit, or because something needs an orb, come on top.

**If a host is lost, so is what its orbs did since they were last stored.** With the defaults that is usually
about a day at most, for an orb that is used all day, but it can be more:

- An orb that runs on, or never sleeps for two minutes, is not stored. Nor is one that always wakes before
  its backup is done.
- The daily backup waits while an orb [still sleeps in memory](#what-stays-on-its-host). After two days (twice
  `at_least_every_secs`) it no longer does.

`orbd status` warns of orbs that were used and not stored since for twice `at_least_every_secs`, also while
they run. In the first hour after the coordinator started it does not.

While a host is away, orbs that are not stored yet cannot start elsewhere. A message waits up to five
minutes while the host's agent stops, and then up to two and a half minutes until it is back. After that it is
refused: send it again once the host is back.

Some orbs do not wait for the hour. At once, and before all others, an orb is stored that

- is moved, or whose agent is drained
- is to start, but its host has no room for it and another one does. It then wakes there. It goes before
  orbs that are moved or drained. If the backup takes longer than Amp waits, it goes on, and a message a few
  minutes later finds the orb stored. If the store fails or stops answering, the message is refused, and says
  why: usually within half a minute, but it can take up to about two and a half minutes. The same goes for an
  orb that still sleeps in memory, if its host's disk has no room for that. It stays there, with its programs,
  for as long as [it would anyway](#what-stays-on-its-host).

Orbs at rest on a host that had to refuse an orb for want of disk are stored at once too, so that they can go.
Two minutes are enough on a host whose disk has no room for two more orbs, for an orb that stopped instead of
falling asleep, for one of which the store lost something, and for all once no orb runs, if you use
`wake.sleep_command`.

Until an orb is stored, `orbd status` counts it as not stored yet, which is no problem, and
`orbd orb list --json` says when it will be.

## What stays on its host

- Orbs that run, and those that are [not stored yet](#when-an-orb-is-stored)
- Orbs with `/dev/kvm`, orbs on Macs, and orbs on Boat
- Orbs that started on an agent with `ORBD_STORE=off`: they are not backed up

These are lost with their host, and wake only there. But if the host is full, an orb that is only not stored
yet [is stored for another one](#when-an-orb-is-stored). An orb that is stored and runs again loses what it did
since.

A sleeping orb stays in memory for up to 15 minutes (Firecracker only). If the host crashes in that time, or its
disk has no room for the memory after it, the programs of the orb are lost, but not its files.
`ORBD_SLEEP_HOLD_MINUTES` changes it.

## Project snapshots on every host

A snapshot that Amp makes of a project goes to the store too, and any Linux host can start new orbs from
it, also those with `/dev/kvm`. A host that lacks it fetches it first. One made from another takes only the
space of what is new.

The host's copy is a cache. It goes after four hours in which no orb started from it, after ten minutes if
there is a newer one, and at once if the host needs the room.
`ORBD_SNAPSHOT_CACHE_HOURS=24` keeps it longer, unless there is a newer one.

The store's goes after a day in which nobody used it, or an hour if there is a newer one. So a project that
was left alone for longer runs its setup once more, and then has a snapshot again.

If the store is away, or the fetch would take too long for Amp, the orb starts from its image, and the
project's setup runs again. `orbd status` says how many snapshots the store has, and if one could not be
stored.

Hosts trust the snapshots of all others. `ORBD_STORE=off` keeps a host out of it, but then its orbs are
not backed up either.

## Hosts on a slow network

`ORBD_STORE_UPLOAD_MBIT=260` and `ORBD_STORE_DOWNLOAD_MBIT=170` limit what an agent sends and
fetches, all its orbs together. Waking an orb there can then take longer than Amp waits. The fetch goes
on, and the next message finds it further along or done.

## Choose http or https

orbd encrypts everything before it sends it. Still, use `http` only on a network that you trust. Someone
who can change the traffic could pretend that an orb was stored.

## If the store is away

Orbs on a host go on, sleep and wake there. Those that only the store has wait until it is back.

## Watch the size

orbd deletes what no orb needs any more, about a day later. The memory of an earlier sleep goes sooner,
usually within two hours after the orb is stored again.

The day goes on after a restart of the coordinator, but its last three hours have to pass without one. A
coordinator that restarts more often than hourly clears nothing that has to wait, not even the memory of
earlier sleeps. Memory whose upload was cut short waits a day. The day begins anew after another
coordinator, or an older orbd, used the store, and if the coordinator's database and the store do not fit
together, as after an old copy of only one of them is put back.

While anything about an orb is in doubt, all of it stays. For a warning at a size, set `warn_gib`.

**Never delete anything there by hand.**

## Check what is stored

`docker exec orbd orbd status` says which orbs are not stored and why. Once a day, orbd compares what is
there with what it needs. To read everything back, run `docker exec orbd orbd orb check-backup --all`.

Use one coordinator per bucket. If a second one opens it, the first stops storing.

To bring orbs back, see [Replace a lost host](operations.md#replace-a-lost-host).
