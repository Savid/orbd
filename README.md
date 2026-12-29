<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="orbd logo">
</p>

<h1 align="center">orbd</h1>

Run [Amp orbs](https://ampcode.com/docs/orbs/self-hosted) on your own machines.

Amp is a coding agent, and an orb is the computer that one of its threads works on. orbd's
**coordinator** takes jobs from Amp. Its **agent**, one per host, runs each orb in a small VM.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/how-orbd-works-dark.svg">
    <img src="assets/how-orbd-works-light.svg" width="830" alt="orbd runs Amp orbs on your own machines. The coordinator puts a thread's orb on a host with room. A quiet orb sleeps in the optional object store, and a new message wakes it on any host with room. You can also move it to the host you choose.">
  </picture>
  <br>
  <sub>Still being built: today an orb wakes only on the host it started on. The object store holds backups.</sub>
</p>

- **Quiet orbs sleep** and free their memory. The next message wakes them, programs still running.
- **Orbs are kept apart** from each other and from your home network. They do reach the internet.
- **Several hosts act as one:** orbd picks one with room.

> **Early.** Settings and on-disk formats may still change.

## Quick start

You need an x86_64 Linux machine with Docker, `/dev/kvm`, 16 GB of memory and 50 GB of free disk.

**1. In Amp,** open **Settings → Orbs** and add an orb provider. Copy its token, shown only once.
Add the orb type `2vcpu-4gb` to the provider and make it the default.

**2. Save the token:** paste it into the file that this opens.

```sh
mkdir -p orbd/tokens && cd orbd && install -m 600 /dev/null tokens/provider && nano tokens/provider
```

**3. Start the coordinator:**

```sh
cat > orbd.yaml <<'EOF'
config_version: v2
public_url: https://orbd:7443
provider: { token_file: /etc/orbd/tokens/provider }
orb_types:                               # the same names as in Amp
  - { id: 2vcpu-4gb, vcpus: 2, memory_mib: 4096, disk_gib: 40 }
EOF
docker network create orbd
docker run -d --name orbd --network orbd --restart unless-stopped -p 7443:7443 \
  -v orbd:/var/lib/orbd -v "$PWD/orbd.yaml:/etc/orbd/orbd.yaml:ro" \
  -v "$PWD/tokens:/etc/orbd/tokens:ro" ghcr.io/samcm/orbd coordinator
```

**4. Start the agent:**

```sh
token=$(docker exec orbd orbd join-token host-1) &&
docker run -d --name orbd-agent --network orbd --restart unless-stopped --stop-timeout 300 \
  --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/kvm --device /dev/net/tun \
  --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
  -v orbd-agent:/var/lib/orbd -e ORBD_JOIN="$token" \
  -e ORBD_IMAGE_ALLOW='us-central1-docker.pkg.dev/amp-prod-0/amp-orb/*' ghcr.io/samcm/orbd agent
```

**5. Wait for Amp's image,** several GB. The log is silent meanwhile. Then check:

```sh
docker logs -f orbd-agent       # until "image ready", then Ctrl-C
docker exec orbd orbd status    # host-1 is connected, no problems
```

**6. In Amp,** start a thread with **Orb → Self-Hosted** and your provider.

**Push work that matters, and never delete the two volumes:** `orbd-agent` holds your orbs, `orbd`
the keys and records.

## Documentation

- [Setup](docs/setup.md): more hosts, orb types, `/dev/kvm`, disks, reboots
- [Operations](docs/operations.md): repair, move, update, back up
- [Security](docs/security.md): what an orb can reach
- Optional: [object store](docs/store.md), [macOS hosts](docs/macos.md), [Boat](docs/boat.md)
- Settings: [`orbd.example.yaml`](orbd.example.yaml), and `orbd agent --help` for agents

[MIT license](LICENSE)
