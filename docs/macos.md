# macOS

An Apple Silicon Mac can run arm64 orbs, in QEMU. Run the coordinator on a machine that is always on.

## Install

1. Install Docker, e.g. OrbStack, and run `brew install qemu e2fsprogs`. Put
   `$(brew --prefix e2fsprogs)/sbin` on the agent's `PATH`.

2. From a [release](https://github.com/samcm/orbd/releases), install:

   | File | As |
   |---|---|
   | `orbd-v…-aarch64-apple-darwin` | `/usr/local/bin/orbd` |
   | `orbd-kernel-v…-arm64.Image` | `/usr/local/share/orbd/Image` |
   | `orbd-guest-v…-aarch64-unknown-linux-musl` | `/usr/local/share/orbd/orbd-guest` |
   | `orbd-netgroup-v…-aarch64-apple-darwin` | see below |

3. In a checkout of orbd, run `docker build -t orbd-image-builder:umoci-0.6.0 guest/builder`. orbd unpacks
   images in this container.

4. [Block your network](#block-your-network-with-pf). Without that, no orb starts.

5. Run `orbd agent` as your own user, e.g. from a LaunchAgent. Set `ORBD_JOIN` to a
   [token for a new host](setup.md#add-a-host), `ORBD_STATE_DIR` to a directory of yours,
   `ORBD_AGENT_CONFIG` to the file below, and [`ORBD_IMAGE_ALLOW`](security.md#limit-the-images). Set
   the plist's `ExitTimeOut` to 60.

6. Add an orb type with `arch: arm64` to `orbd.yaml`.

## Block your network with pf

macOS cannot give an orb a network of its own. So orbs run with a group of their own, and the firewall
`pf` blocks that group.

1. Create a group `_orbdvm` with `dscl`.

2. Run `sudo install -o root -g _orbdvm -m 2755 orbd-netgroup /usr/local/bin/`.

3. Write the agent's config file:

   ```yaml
   runtime: { qemu: { network_group: _orbdvm } }
   ```

4. Save these rules as `/etc/pf.anchors/orbd`:

   ```
   table <orbd_blocked> const { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, \
       169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }
   block return out quick inet proto { tcp, udp } from any to <orbd_blocked> group _orbdvm
   block drop in quick inet proto { tcp, udp } from <orbd_blocked> to any group _orbdvm
   block return out quick inet6 proto { tcp, udp } from any to any group _orbdvm
   ```

5. Load them, and turn `pf` on. It must not skip `lo0`.

   ```sh
   sudo pfctl -a com.apple/orbd -f /etc/pf.anchors/orbd
   sudo pfctl -E
   ```

6. Keep them loaded. Reboots, network changes and other software can drop them, and running orbs then
   reach your network. Let a root LaunchDaemon look every 30 seconds. If the rules are gone, it loads
   them. If `pf` is off, it runs `pfctl -E`.

## Check it

`orbd doctor -c <config-file>` checks the tools and that `pf` blocks the group. The agent checks that too,
and starts orbs only while it holds.

It cannot check that your rules cover your whole network. This must fail:

```sh
orbd-netgroup nc -z -G 3 <a machine on your network> <port>
```

## Differences

- Orbs cannot have `/dev/kvm` or restricted egress.
- They stay on their Mac: they do not go to the [store](store.md) and cannot be moved.
- launchd gives the agent at most 60 seconds to stop, whatever the plist says. Orbs not saved by then
  stand still until the agent runs again. If the Mac restarts before that, they lose their programs.
- `ORBD_EGRESS_ALLOW` does nothing here. The `pf` rules decide.
