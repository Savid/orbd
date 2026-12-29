# Object store

With an S3-compatible store of your own, orbd backs up sleeping orbs. If a host is lost, you can bring its
orbs back on another. Tested with SeaweedFS and Garage.

## What is stored

The disk of each orb, soon after it fell asleep. Not stored:

- what an orb did since it last slept
- running programs: a restored orb starts from its disk
- orbs with `/dev/kvm`, orbs on Macs, and orbs on Boat
- the [coordinator's own state](operations.md#back-up-the-coordinator)

A sleeping orb still wakes on its own host only.

## Set it up

1. Create an empty bucket that nothing else uses. Make a key that may read, write and list in it. All
   hosts must reach the store at the same address.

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

## Choose http or https

orbd encrypts everything before it sends it. Still, use `http` only on a network that you trust. Someone
who can change the traffic could pretend that a backup was stored.

## Watch the size

**orbd deletes nothing from the store**, not even deleted orbs. A busy fleet can add terabytes a month.
Never delete anything there by hand: it may be the only copy of an orb whose host is gone.

## Check the backups

`docker exec orbd orbd status` says which backups fail and why. Once a day, orbd compares what is
there with what it needs. To read everything back, run `docker exec orbd orbd orb check-backup --all`.

Use one coordinator per bucket. If a second one opens it, the first stops storing.

To bring orbs back, see [Replace a lost host](operations.md#replace-a-lost-host).
