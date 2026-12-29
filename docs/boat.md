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

- New orbs go to Boat when no host has room. To use Boat first, set `prefer: [boat, local]`.
- An orb type must have one of Boat's sizes, in vCPUs and MiB: 2/4096, 4/8192, 8/16384 or 16/32768.
- Keys expire after 30 days, unless you make them with `--ttl never`. After you change the key, restart
  the coordinator.
- Boat stops a sandbox `auto_stop_secs` after each start, even a busy one. The next message wakes it.

## What it cannot do

- Sleep keeps files, but not running programs.
- **Boat may delete an orb that slept for 14 days.**
- Orbs stay at Boat: they cannot be moved or backed up.
- Orbs with `/dev/kvm`, `arm64`, `egress` or a `pool` never go there.
- `disk_gib` does not count, and project snapshots do not work.

If a sandbox is gone, its orb does not wake. `orbd orb delete --force <orb>` lets the thread start over.

## Stop using it

1. Set `prefer: [local]`, so that no new orbs go there. Restart the coordinator.
2. Push their work, then delete the orbs that `orbd orb list` shows at `boat`. Go on when none is left.
3. Remove `boat:`. **Not earlier:** without it, orbs there can neither wake nor be deleted, and may go on
   costing money.
