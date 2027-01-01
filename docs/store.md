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
   backups` lists it. `orbd orb move` stores one at once.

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

Once it has slept for an hour (`backup.after_secs`). Most orbs are woken before that, and storing one reads
its whole disk. Until then `orbd status` counts it as not stored yet, which is no problem.

It is stored at once if it is moved or its agent is drained, if it is to start and its host has no room for it
but another one does, if its host would not start it, and if the disk of its host is nearly full. An orb that
stopped instead of falling asleep, one of which the store lost something, and all orbs once
`wake.sleep_command` is about to run are stored after two minutes.

**If a host is lost, so is what its orbs did since they were last stored.** With an hour that is up to an hour
of sleep more than if they were stored at once. An orb that is woken more often than that is not stored at all
in between, however long it has been in use. And while a host is away, orbs that are not stored yet cannot
start elsewhere. `after_secs: 0` stores each orb as soon as it sleeps.

## What stays on its host

- Orbs that run, and those that fell asleep in the last hour
- Orbs with `/dev/kvm`, orbs on Macs, and orbs on Boat
- Orbs that started on an agent with `ORBD_STORE=off`: they are not backed up

These are lost with their host. Until they are stored, they wake only there, and not while it is full. An
orb that is stored and runs again loses what it did since.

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
