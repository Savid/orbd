# Guest assets for the VM runtimes (QEMU, Firecracker)

- `kernel/`: `build.sh` builds the pinned Linux 7.3 guest kernel (`bzImage`, final
  `config`, `bzImage.sha256`, `manifest.txt`) from `orbd.config`. Everything is built in:
  no modules, no initrd. Its security modules are Landlock and Yama ("Inside an orb",
  below). `ARCH=arm64` builds an `Image` for macOS agents.
- `builder/`: the container macOS agents build orb images in.
- `rootfs/`: files the image pipeline (`crates/orbd/src/image/`) adds to Amp's image as
  one extra layer (units, and the hardening sysctls in `etc/sysctl.d`), next to the
  static `orbd-guest` binary (`/usr/local/sbin/orbd-guest`), an empty `/etc/machine-id`,
  a mask for `serial-getty@ttyS0.service` (without udev it would hold boot for 90 s) and
  linger for `user` (`/var/lib/systemd/linger/user`), so its systemd user manager runs
  and `systemd-run --user` works.

## Host contract

Kernel command line: `console=ttyS0 root=/dev/vda rw` (`ttyAMA0` on arm64; the image has
no udev and no fstab entry for `/`, so the kernel mounts the root read-write). Optionally
`systemd.machine_id=<32 hex>` derived from the orb id, which gives project-snapshot
clones their own machine id from the first boot.

Firecracker boots the same kernel with `console=ttyS0 reboot=k panic=1 root=/dev/vda rw
systemd.machine_id=<id> orbd.vsock=1024` and a CPU template that hides VMX/SVM (no
`/dev/kvm` in its orbs).

Guest channel: a virtio-serial port named `org.orbd.control` (QEMU) or, with
`orbd.vsock=<port>` on the command line, an AF_VSOCK listener on that port (Firecracker;
see `proto/orbd/guest/v1/guest.proto`). The guest finds the port through sysfs, so it
does not depend on udev's `/dev/virtio-ports` links. The host connects, sends `Hello`, then any of
`Wake`, `PrepareSleep`, `Shutdown`; replies carry the request id. A reply to a connection
that has gone is dropped: reconnect, send `Hello` and read `last_generation`.

At boot `orbd-guest init` grows `/` to the disk size, makes `/dev/kvm` root:kvm
0666 like Amp-hosted orbs (Amp's agent runs without the kvm group; `user` is still a
member), adds `/etc/hosts` entries, removes the distribution's stock `~/.bash_logout` of
`user` (its `clear_console` fails without a Linux console or a usable `TERM`, and with it
Amp's setup commands; one with other content stays), and regenerates SSH host keys when
the disk boots as a new orb (first boot, or a new MAC). The image ships an empty `/etc/machine-id` (systemd
generates one on first boot) with `/var/lib/dbus/machine-id` linked to it.
`Wake` also names the guest after its orb (`hostname`: /etc/hostname, the live name and
`/etc/hosts`), which renames project-snapshot clones on their first boot.
`amp-headless.service` and `amp-headless-bootstrap.service` have a drop-in that keeps
them down until `Wake` has delivered credentials (`/run/orbd-guest/credentials-ready`).

## Inside an orb

Amp's agent and its tools all run as `user`, who has passwordless sudo. The kernel and
`etc/sysctl.d/60-orbd-hardening.conf` (which says what each setting does) bind only processes
that cannot use sudo, e.g. in a sandbox that sets `no_new_privs`.

They do not keep processes of `user` apart. Yama limits attaching only: reading another
process's `/proc/<pid>/environ`, `fd`, `cwd` or `root` is read access, which any process of
`user` has. `hidepid` never hides a process from its own uid either. A Landlock sandbox or a
PID namespace does; else keep a secret under another uid.

## A new guest kernel

A QEMU checkpoint names the kernel file by path and digest, and restores only while that file
is unchanged. So a new kernel costs every QEMU orb its checkpoint, also those the agent saved
when it stopped for the update: they boot once from their disks, without their programs. A
Firecracker restore does not read the kernel: its orbs wake on the one they slept with, and
get the new one at their next boot from disk.

`orbd-guest` and the sysctl file reach only new disks made from the image. An orb keeps its
disk as it was, and a disk made from a project snapshot has the snapshot's.
