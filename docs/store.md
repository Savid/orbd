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

4. Check with `docker exec orbd orbd status`. After an orb fell asleep, `docker exec orbd orbd orb backups`
   lists it.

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

Hosts trust the memory that other hosts stored. An agent with `-e ORBD_FOREIGN_MEMORY=refuse` does not:
there, orbs of other hosts start from their disks.

## What stays on its host

- Orbs that run, and those that fell asleep in the last minutes
- Orbs with `/dev/kvm`, orbs on Macs, and orbs on Boat
- Orbs that started on an agent with `-e ORBD_STORE=off`

These are lost with their host. Until they are stored, they wake only there, and not while it is full. An
orb that is stored and runs again loses what it did since.

## Hosts on a slow network

`-e ORBD_STORE_UPLOAD_MBIT=260` and `-e ORBD_STORE_DOWNLOAD_MBIT=170` limit what an agent sends and
fetches, all its orbs together. Waking an orb there can then take longer than Amp waits. The fetch goes
on, and the next message finds it further along or done.

## Choose http or https

orbd encrypts everything before it sends it. Still, use `http` only on a network that you trust. Someone
who can change the traffic could pretend that an orb was stored.

## If the store is away

Orbs on a host go on, sleep and wake there. Those that only the store has wait until it is back.

## Watch the size

orbd deletes what no orb needs any more, about a day later. That day starts anew when the coordinator
restarts. While anything about an orb is in doubt, all of it stays. For a warning at a size, set
`warn_gib`.

**Never delete anything there by hand.**

## Check what is stored

`docker exec orbd orbd status` says which orbs are not stored and why. Once a day, orbd compares what is
there with what it needs. To read everything back, run `docker exec orbd orbd orb check-backup --all`.

Use one coordinator per bucket. If a second one opens it, the first stops storing.

To bring orbs back, see [Replace a lost host](operations.md#replace-a-lost-host).
