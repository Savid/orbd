# Security

Each orb is a VM of its own. The VM's program runs in a jail, as a user of its own, and sees only that
orb's files. This page is about Linux hosts. For Macs, see [macOS](macos.md).

## What an orb can reach

An orb reaches the internet. It cannot reach private networks, a tailnet, IPv6, other orbs, the agent or
cloud metadata. To open something private, give the agent [a list](setup.md#change-an-agents-settings):

```sh
ORBD_EGRESS_ALLOW=tcp:192.0.2.20:5432,udp:10.0.0.0/8:8000-8100
```

**The host's public address counts as internet.** Put a firewall before services that listen there.

## Restrict an orb type to a list

Do this for orbs that read input you do not trust, such as other people's issues. They reach only what
their type lists:

```yaml
orb_types:
  - id: untrusted-4vcpu-8gb
    vcpus: 4
    memory_mib: 8192
    disk_gib: 40
    egress:
      domains:
        - ampcode.com
        - "*.ampcode.com"
        - storage.googleapis.com          # the Amp CLI's tools; opens every Google bucket
        - github.com                      # your repository, if it is there
        - api.github.com
        - codeload.github.com
        - objects.githubusercontent.com
        - raw.githubusercontent.com
      ports: ["tcp:443"]                  # for all names; the default
      allow: ["tcp:140.82.112.0/20:22"]   # by address: Git over SSH
```

Amp has not confirmed this list. If something is missing, the agent's log says what was refused. Add what
your projects install from, such as `registry.npmjs.org`.

- `*.example.com` does not include `example.com` itself.
- A private address in `allow` also needs the agent's `ORBD_EGRESS_ALLOW`.
- `egress: {}` reaches nothing.

**Know the limits:**

- The list opens addresses, not names. If one site on a CDN is open, others on it may be too.
- An orb can send data to whatever is allowed, with `*` also in DNS lookups.

**After you change a list,** restart the coordinator. An orb gets the list when it next wakes. To apply it
now, pause the orb.

**An orb that was created without `egress` stays unrestricted for life.** To end that, delete it.

These types run only on Linux hosts, never on Macs or Boat.

## Limit the images

Each project in Amp names the image of its orbs, and your hosts download and unpack it. The
[Compose file](../examples/compose.yaml) allows only Amp's own. To allow others, set `ORBD_IMAGE_ALLOW` to
the whole list, Amp's included. An agent started without it, as on a Mac, runs any image.

## Keep host kernels current

Known kernel bugs let a VM take over its host. Update the host's kernel and reboot. If a fix is missing,
`orbd doctor` warns.

`/dev/kvm` in orbs opens more of the kernel. Use hosts of their own for such orb types, in a
[pool](setup.md#steer-orbs-with-pools).

## Inside an orb

Every tool in an orb can use `sudo`, and read all that is in it. That includes Amp's credentials for the
thread. Give an orb only secrets that all its tools may see.

## Whom you trust

- **The coordinator:** whoever controls it controls all orbs. Each host still enforces its own
  `ORBD_IMAGE_ALLOW` and `ORBD_EGRESS_ALLOW`.
- **The agent:** it needs no `--privileged`, but it is as powerful as root on its host. Docker's
  `userns-remap` does not work with it.
- **Hosts:** each sees everything in the orbs that it runs. If an orb wakes on another host, that one
  gets its secrets. A pool is no security boundary, as each agent names its own.
- **Hosts, about each other:** with a [store](store.md), new orbs start from project snapshots that other
  hosts made. Whoever controls one of your hosts can put anything into the snapshots that it makes, and
  so into later orbs of those projects on all hosts.
- **The store:** it sees names and sizes, but no contents. It can lose data.
