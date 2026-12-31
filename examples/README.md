# Examples

Each is a complete `orbd.yaml`. All Linux machines use the same [`compose.yaml`](compose.yaml).

| You want | `orbd.yaml` | After the [quick start](../README.md#quick-start) |
|---|---|---|
| One machine | [`one-host.yaml`](one-host.yaml) | |
| Several, and an orb wakes on any | [`several-hosts.yaml`](several-hosts.yaml) | [Add a host](../docs/setup.md#add-a-host), [store](../docs/store.md#set-it-up) |
| Several, without an object store | the same, without `backup:` | [Add a host](../docs/setup.md#add-a-host) |
| One that helps when the others are full | [`pools.yaml`](pools.yaml) | [Add a host](../docs/setup.md#add-a-host), [pools](../docs/setup.md#steer-orbs-with-pools) |
| A Mac too | any, with a type for `arch: arm64` | [macOS](../docs/macos.md) |
| Hosted sandboxes when all is full | any, with `boat:` | [Boat](../docs/boat.md) |

Every other setting is in [`orbd.example.yaml`](../orbd.example.yaml).

## If you are a coding agent

Follow the quick start, with the file of your row instead of `one-host.yaml`, then the pages in its last
column.

**Ask first:**

- Which machines, and which one is always on? That one runs the coordinator. If there are several: its
  address on their network.
- The sizes of orbs. An agent keeps 4 GiB or 10% of its machine's memory free, whichever is more.
- Is there an object store? orbd does not set one up. If so: endpoint, region, bucket and access key ID.

**Leave to them:** the provider and its orb types in Amp, pasting secrets into the files in `tokens/`, and
[a safe copy of the store's key](../docs/store.md#save-the-key). Do not read or print secrets. A join token
is one too, until it is used.

**It works when** all of this holds:

```sh
docker exec orbd orbd status        # every machine is connected, in the right pool, and no problems
docker logs orbd-agent              # on each machine: "image ready", after several GB of download
```

Then have them start a thread. With a store, once its orb sleeps, also run
`docker exec orbd orbd orb move <orb> --to host-2`, and have them send the thread a message: it wakes
there. A move is refused if the hosts' CPUs or kernels differ. That is no fault of the setup.

**Never** run a second coordinator with the same bucket.
