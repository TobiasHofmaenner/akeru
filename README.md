# Akeru

Akeru is a small network key service for the disk encryption of [Talos Linux](https://www.talos.dev/). Talos can have
the passphrase of an encrypted volume sealed and released by a service on the network (key type `kms`). Akeru is such a
service, for clusters that need both of the following:

- A node that reboots unlocks its volumes without an operator.
- The ability to unlock disappears when all nodes lose power, or when an operator or an external system withdraws it.

> **Status: experimental.** There has been no external audit. Keep a backup of everything that you put on a volume that
> depends on Akeru.
>
> Tested automatically, with every change: every part alone, several instances with real TLS connections together with
> `akeructl` on one machine, and the client and name resolution that Talos uses.
> Tested by hand, with version 0.1.0-alpha.1 on four nodes with Talos 1.14.7 in virtual machines, one of them a worker:
> installation, reboots, a power cut of one and of all nodes without DNS and time server, a lock while a node was off, an
> update, the loss of all instances, a copied disk in another machine, and a wrong UUID.
> **Not tested yet:** physical hardware, and the replacement of the master key.

## How it works

One instance runs on every node and holds the master key in memory, never on a disk. The nodes that are running answer
for the node that boots.

```
      node that boots                                nodes that are running
  +----------------------+                        +------------------------+
  | encrypted volume     |  1. sealed passphrase  | akeru serve            |
  | waits for its        +----------------------->|  master key in memory  |
  | passphrase           |<-----------------------+                        |
  |                      |  2. passphrase         +-----------+------------+
  |                      |                                    ^
  | akeru serve starts   |  3. copy of the master key         |
  | without a key        |<-----------------------------------+
  +----------------------+                                    | unlock, lock
             ^                                                |
             |  rescue: answers the nodes              +------+-------+
             +-----------------------------------------+ akeructl     |
                while no instance is available         | (outside)    |
                                                       +--------------+
```

- An instance without the key closes its KMS port. A node then tries the next address.
- `akeructl` runs outside the cluster. It delivers the master key, withdraws it, and can answer the nodes itself after
  a loss of all instances. It needs no DNS, no Kubernetes and no Talos API for this.
- Every node gets a key of its own, derived from the master key and the UUID of the node.

[docs/design.md](docs/design.md) is the complete specification, including the state machine, the protocols and the
alternatives that were considered.

## What it protects against, and what not

| Situation | Result |
|---|---|
| A disk is stolen | The volume stays closed |
| A complete node is stolen and started on another network | The volume stays closed |
| All nodes are stolen, powered off | The volumes stay closed |
| Somebody is on the network without a certificate | Does not obtain the master key |
| **A complete node is stolen and started on the original network** | **It unlocks**, if it boots an accepted image and nobody has withdrawn the key or removed the node |
| **All nodes are moved without an interruption of power** | **Not detected.** Open volumes stay open |
| **Root access to a running node, or access to a peer certificate, to the key of the certificate authority, or to the secrets or pods in the namespace of Akeru** | **The attacker can obtain the master key.** It has to be replaced |
| **A rescue certificate is stolen with its key** | Its holder can pretend to be an instance towards a node, and receives the passphrases of new volumes. The certificate authority has to be replaced |
| All instances are stopped, by an attack or a mistake | Running nodes continue. Nodes that reboot wait for an operator |

These results depend on conditions that Akeru cannot check. The most important ones: every volume uses
`lockToState: true`, the `STATE` volume is encrypted and bound to the TPM, and Secure Boot is enabled. Section 3 of the
design contains the complete threat model with all assumptions.

You also take on a duty: without a copy of the master key, a loss of power on all nodes means the loss of all encrypted
volumes. Keep copies of the master key, of the directory that `akeructl init` creates, and of the current `cluster.json`,
outside the cluster.

## Requirements

- Talos Linux 1.12 or newer, on at least two nodes, better three.
- A TPM 2.0 and Secure Boot on every node, for the encryption of `STATE`.
- An unused address in the network of the nodes for a rescue.
- A machine outside the cluster with Linux or macOS for `akeructl`.

## Installation

The server is the image `ghcr.io/tobiashofmaenner/akeru` and is deployed with the files in [deploy/](deploy/). For the
operator machine, download `akeructl` for your system from the
[releases](https://github.com/TobiasHofmaenner/akeru/releases), together with `checksums.txt` and its signature,
[verify them](docs/operations.md#verifying-a-release), and make the file executable:

```console
$ sudo install -m 0755 akeructl_linux_amd64 /usr/local/bin/akeructl
```

Or build it with Go 1.27, in the version that you also use in the cluster, for example `v0.2.0`. The first line of
`akeructl --help` then shows `dev` and not the version.

```console
$ go install github.com/TobiasHofmaenner/akeru/cmd/akeructl@v0.2.0
```

## Quick start

This is the short version, [docs/operations.md](docs/operations.md) explains every step.

```console
# Create the master key and store it encrypted. age is only an example. The key ID is shown on the terminal.
$ akeructl key generate | age --encrypt --passphrase --output master-key.age

# Create the certificate authority, the certificates and cluster.json. Then enter the nodes and the rescue address.
$ akeructl init --dir akeru --key-id 0123456789abcdef --server-name keys.example.onion
$ editor akeru/cluster.json

# Create the Talos documents and add them to the machine configuration of all nodes, before their installation. Also add the
# encryption of STATE, which is not in the output, see docs/talos.md.
$ akeructl talos config --dir akeru > talos-akeru.yaml

# Answer the nodes from this machine until the instances in the cluster hold the key.
$ age --decrypt master-key.age | akeructl rescue --dir akeru
```

While `rescue` runs, install the nodes, bootstrap the cluster and deploy Akeru with the files in
[deploy/](deploy/). Later, the daily commands are:

```console
$ akeructl status --dir akeru                                      # state of every instance
$ akeructl check --dir akeru                                       # would a rescue work now?
$ akeructl lock --dir akeru --wait 5m                              # withdraw the key from all instances
$ age --decrypt master-key.age | akeructl unlock --dir akeru       # give it back
```

## Compatibility

- Volumes that were sealed by an earlier release can be opened by every later one.
- The instances of two consecutive releases work together, also with the `akeructl` of either, so that an update can replace
  one instance after the other.
- Before version 1.0, `cluster.json` and the commands can change. The release notes name every such change. Programs refuse
  a `cluster.json` with fields that they do not know, so update all copies of `akeructl` together with the cluster.
- The Talos configuration is checked against the source and the schema of Talos 1.14. The minimum is Talos 1.12.

## Documents

| Document | Content |
|---|---|
| [docs/operations.md](docs/operations.md) | Installation, rescue, lock, changes of nodes, certificates and keys, upgrades |
| [docs/talos.md](docs/talos.md) | The Talos configuration, with a complete example |
| [docs/design.md](docs/design.md) | Specification and threat model |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to build, test and release |

## Licence

[Apache-2.0](LICENSE). The binaries and the image contain other software, whose licences are in
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES). Akeru is an independent project and not part of Talos Linux.
