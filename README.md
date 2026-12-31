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
</p>

- **Quiet orbs sleep** and free their memory. The next message wakes them, programs still running.
- **Orbs are kept apart** from each other and from your home network. They do reach the internet.
- **Several hosts act as one:** orbd picks one with room. With an object store, sleeping orbs also wake on
  any of them.

> **Early.** Settings and on-disk formats may still change.

## Quick start

You need an x86_64 Linux machine with Docker Compose 2.24 or later, `/dev/kvm`, 16 GB of memory and 50 GB
of free disk.

**1. In Amp,** open **Settings → Orbs** and add an orb provider. Copy its token, shown only once.
Add the orb type `2vcpu-4gb` to the provider and make it the default.

**2. Get the files,** and paste the token into the last one, which this opens:

```sh
mkdir -p orbd/tokens && cd orbd
url=https://raw.githubusercontent.com/samcm/orbd/main/examples
curl -fsSL $url/compose.yaml -o compose.yaml $url/one-host.yaml -o orbd.yaml
touch tokens/provider && chmod 600 tokens/provider && nano tokens/provider
```

**3. Start the coordinator,** and with a token from it the agent:

```sh
docker compose up -d coordinator
token=$(docker exec orbd orbd join-token host-1) && echo "ORBD_JOIN=$token" >> .env
docker compose up -d
```

**4. Wait for Amp's image,** several GB. The log is silent meanwhile. Then check:

```sh
docker logs -f orbd-agent       # until "image ready", then Ctrl-C
docker exec orbd orbd status    # host-1 is connected, no problems
```

If not, see [Find out what is wrong](docs/operations.md#find-out-what-is-wrong).

**5. In Amp,** start a thread with **Orb → Self-Hosted** and your provider.

**Push work that matters, and never delete the two volumes:** `orbd-agent` holds your orbs, `orbd`
the keys and records.

## Documentation

- [Examples](examples/README.md): a complete `orbd.yaml` for each common setup, and what a coding agent
  needs to know
- [Setup](docs/setup.md): more hosts, orb types, `/dev/kvm`, disks, reboots
- [Operations](docs/operations.md): repair, move, update, back up
- [Security](docs/security.md): what an orb can reach
- Optional: [object store](docs/store.md), [macOS hosts](docs/macos.md), [Boat](docs/boat.md)
- Settings: [`orbd.example.yaml`](orbd.example.yaml), and `orbd agent --help` for agents

[MIT license](LICENSE)
