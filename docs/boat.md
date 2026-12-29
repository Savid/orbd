# Boat

The coordinator can also run orbs as hosted sandboxes at [Boat](https://boat.dev), which cost money.

## Set it up

Save a Boat API key as `tokens/boat`, add this to `orbd.yaml`, and restart the coordinator:

```yaml
idle_orb_ttl_days: 7                       # must be below 14
boat:
  api_key_file: /etc/orbd/tokens/boat
  capacity: { vcpus: 4, memory_mib: 8192 } # what may run at once: your spending limit
  auto_stop_secs: 7200                     # the free trial's most
```

- Boat is the last place of one [pool](setup.md#steer-orbs-with-pools), `default` unless you set `pool`
  under `boat:`. New orbs of that pool go there when no host has room, even before `wake:` starts one.
- To run an orb type only at Boat, give it and `boat:` a pool without hosts. To keep one off, give it
  another pool.
- An orb type must have one of Boat's sizes, in vCPUs and MiB: 2/4096, 4/8192, 8/16384 or 16/32768. The
  free trial has only the first two.
- Boat must keep the disks of stopped sandboxes: snapshots on, zero data retention off.
- Keys expire after 30 days, unless you make them with `--ttl never`. After you change the key, restart
  the coordinator. The key needs `account.read` and must stay with one account, or deletes can fail.
- Boat stops a sandbox `auto_stop_secs` after each start, even a busy one. The next message wakes it.

## What it cannot do

- Sleep keeps files, not running programs. **Boat may delete an orb that slept for 14 days.**
- Orbs stay at Boat: they do not go to the [store](store.md) and cannot be moved.
- No `/dev/kvm`, `arm64`, `egress` or project snapshots, and `disk_gib` does not count.

If a sandbox is gone, its orb does not wake. `orbd orb delete --force <orb>` lets the thread start over.

## Stop using it

1. Set `pool` under `boat:` to one that no orb type has, e.g. `retired`. Restart the coordinator.
2. Push their work, then delete the orbs that `orbd orb list` shows at `boat`. A running one needs a
   pause first, or `--force`. Go on when `orbd status` shows none there and no `orb_given_up`.
3. Remove `boat:`. **Not earlier:** without it, orbs there can neither wake nor be deleted.

If a delete fails, `orbd orb delete --force --give-up <orb>` frees the thread at once, without its files.
orbd goes on deleting the sandbox, and `orbd status` lists it until Boat confirms. If you deleted it
yourself or closed the account, `orbd orb delete --drop-given-up <orb>` ends that.
