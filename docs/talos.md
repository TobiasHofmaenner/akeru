# Talos configuration

`akeructl talos config` prints the documents that belong to a `cluster.json`. This page explains them and names what the
command cannot know. The minimum version is Talos 1.12. The examples are checked against the schema of Talos 1.14.

All documents have to be in the machine configuration of a node **before its volumes are encrypted for the first time**,
which normally means before its installation. During an outage nothing can be added: the Talos API of a worker does not
answer until a control plane node is unlocked.

## Complete example

For the `cluster.json` in section 8.1 of the [design](design.md), with three nodes and one rescue address.

```yaml
# Not in this output: STATE needs a VolumeConfig of its own, with a TPM key. Without it, whoever has a node can read the
# contents of STATE, and so everything that protects the other volumes. docs/talos.md contains an example.

# The encrypted volume. The other system volumes, except STATE, take the same section "encryption", and so do
# UserVolumeConfig and RawVolumeConfig.
apiVersion: v1alpha1
kind: VolumeConfig
name: EPHEMERAL
encryption:
  provider: luks2
  keys:
    - slot: 0
      kms:
        # With https:// and with a dot at the end of the name, see docs/talos.md.
        endpoint: https://keys.example.onion.:4050
      lockToState: true
---
# The addresses of the service: every instance and every rescue address, one document per address.
apiVersion: v1alpha1
kind: StaticHostConfig
name: 192.0.2.11
hostnames:
  - keys.example.onion
---
apiVersion: v1alpha1
kind: StaticHostConfig
name: 192.0.2.12
hostnames:
  - keys.example.onion
---
apiVersion: v1alpha1
kind: StaticHostConfig
name: 192.0.2.13
hostnames:
  - keys.example.onion
---
apiVersion: v1alpha1
kind: StaticHostConfig
name: 192.0.2.50
hostnames:
  - keys.example.onion
---
# The content of ca.crt.
apiVersion: v1alpha1
kind: TrustedRootsConfig
name: akeru
certificates: |-
  -----BEGIN CERTIFICATE-----
  ...
  -----END CERTIFICATE-----
```

You have to add the encryption of `STATE` yourself. Without it, a stolen disk or node gives away everything that `STATE`
contains: the random value of `lockToState` and the machine configuration with the credentials of the node. The encrypted
volume then rests on Akeru alone. It stays closed on another network and after a lock. But on the original network, any
machine that uses the address and the UUID of the node gets the passphrase and can open the volume. Neither the TPM nor Secure
Boot prevents that. See also [Conditions](#conditions-that-akeru-cannot-check).

```yaml
apiVersion: v1alpha1
kind: VolumeConfig
name: STATE
encryption:
  provider: luks2
  keys:
    - slot: 0
      tpm:
        checkSecurebootStatusOnEnroll: true
```

Do not use a `kms` key for `STATE`. It contains the addresses and the certificate authority that a node needs in order to
reach Akeru.

## The parts

**`lockToState: true`** adds a random value from the `STATE` volume to the passphrase. The passphrase that Akeru releases
is then useless without `STATE` of the same node. Without this setting, everyone who can use the address of a node and has
a copy of the header of the volume can open it.

**No second key in the same volume.** Every key in the list opens the volume alone. With a `tpm`, `nodeID` or `static`
key next to the `kms` key, a stolen node opens its volume without Akeru. The only reason for a second key is the
replacement of the master key, and then it is also of type `kms`, see [operations.md](operations.md).

**The endpoint begins with `https://`.** Without a scheme, Talos connects without TLS.

**The name ends in `.onion`, and in the endpoint a dot follows.** The resolver used by Talos never asks a DNS server for
such a name (RFC 7686), but still finds it in the hosts file. With another name, the gRPC client of Talos also asks for a
TXT record of the name and waits for the answer. If the DNS servers do not answer, for example because they run in the
cluster that is just starting, no volume can be unlocked. The final dot prevents that search domains are added to the
name. `cluster.json`, the certificate and `StaticHostConfig` use the name without the final dot. The name has nothing to
do with the Tor network.

**`StaticHostConfig` contains every address.** A node tries them one after the other until an instance accepts the
connection. The rescue addresses are normally unused and can only be tried if they are in this list. If nodes are added or
removed, the list has to change on all nodes.

**`TrustedRootsConfig`** is valid for all TLS connections of host services on a node, not only for Akeru. The authority
that `akeructl init` creates is therefore restricted to the server name.

## Proxy

If the machine configuration sets a proxy, it must not be used for Akeru. `no_proxy` needs three things: the name, the
name **with the final dot**, and all addresses. An entry without the dot does not match the endpoint, and an entry with a
name does not match an address. Which of them Talos compares depends on its version.

```yaml
apiVersion: v1alpha1
kind: EnvironmentConfig
variables:
  https_proxy: http://proxy.example:3128
  no_proxy: keys.example.onion,keys.example.onion.,192.0.2.11,192.0.2.12,192.0.2.13,192.0.2.50
```

Talos 1.12 has no `EnvironmentConfig`. There, the same variables belong under `machine.env`.

## Firewall

If the nodes use the ingress firewall of Talos, the nodes have to reach each other on the KMS and the control port, and
the operator machine and external systems with an alarm certificate have to reach the control port. The metrics port is
needed by the monitoring only.

```yaml
apiVersion: v1alpha1
kind: NetworkRuleConfig
name: akeru
portSelector:
  ports:
    - 4050-4051
  protocol: tcp
ingress:
  - subnet: 192.0.2.0/24
```

## Conditions that Akeru cannot check

- **Secure Boot is enabled, and `STATE` is encrypted with a TPM key.** Otherwise the contents of `STATE` can be read from a
  stolen node.
- **The UUID of every node is unique.** Compare what the nodes report. In maintenance mode this works with `--insecure`:

  ```console
  $ talosctl --nodes 192.0.2.11 get systeminformation --output yaml --insecure
  ```

  If a board reports an empty or a duplicate UUID, the node needs another one from `META`, key 15 (`0xf`). Talos uses it when
  it encrypts a volume, which normally happens during the installation, so the value has to be there before. In maintenance
  mode, `talosctl meta write` does not work. Put the value into the boot medium instead, which is then only for this node:

  - with the imager of Talos: the option `--meta 0xf=8f1c6d6e-0000-4000-8000-000000000001`
  - or with a kernel argument: `talos.environment=INSTALLER_META_BASE64=<value>`. This command prints the value:

    ```console
    $ printf '0xf=8f1c6d6e-0000-4000-8000-000000000001' | base64
    ```

  This was read in the source of Talos 1.14.7 and not tried on a machine. So start the node with this medium, and compare the
  output of the command above **before** you install it, and again after the installation.

  On a node that is already installed, `talosctl meta write 15 <uuid>` sets the value. Volumes that were encrypted before
  cannot be opened with the new UUID. They have to be wiped, see [Checking a node](#checking-a-node).

- **The clock of a node is correct when it unlocks.** Otherwise it refuses the certificate of the server. Configure a time
  server that does not depend on the cluster and that also answers during an outage.
- **Nodes start without a time server.** As delivered, Talos waits for the first answer of a time server without a limit
  before it starts `etcd` and the kubelet. The volumes open, but no instance appears, and `rescue` does not end. After a loss
  of power, the connection to the time server is often missing too. Set a limit on all nodes. The clock of the machine is
  used then, and Talos corrects it as soon as a server answers.

  ```yaml
  apiVersion: v1alpha1
  kind: TimeSyncConfig
  bootTimeout: 30s
  ```

- **Nodes reach the instances and the rescue addresses directly.** Address translation changes the source address, and
  Akeru then closes the connection.

## Loss of power shortly after an image was pulled

Before Talos 1.15, a node does not write the files of a new image to the disk at once. If the power fails within about half
a minute after the pull, files of the image can be empty afterwards. Every container of this image then fails on this node with
`exec format error`, also after a new pull. This concerns all images. For Akeru it means that the instance of this node does
not come back. Talos 1.15 [changes that](https://github.com/siderolabs/talos/pull/14849). For older versions, this patch has
the same effect after a reboot:

```yaml
machine:
  files:
    - path: /etc/cri/conf.d/20-customization.part
      op: create
      content: |
        [plugins."io.containerd.cri.v1.images"]
          image_pull_with_sync_fs = true
```

If the node already has a file with this path, add the lines to it.

## A warning in the log of the instances

With the manifests in `deploy/`, every instance logs at its start that its memory is not locked. This is expected: a pod
without additional rights may lock only a small amount. The key stays off the disk because the nodes have no swap: Talos
uses swap only if you add a `SwapVolumeConfig`. Do not add one on nodes that run Akeru. A swap volume that Akeru opens would
contain the master key and could be opened again after a reboot, which breaks an assumption of the [design](design.md)
(section 3.3).

## Checking a node

```console
$ talosctl --nodes 192.0.2.11 get volumestatus EPHEMERAL --output yaml
```

| Field in `spec` | Expected |
|---|---|
| `phase` | `ready` |
| `encryptionProvider` | `luks2` |
| `configuredEncryptionKeys` | only `kms` |
| `encryptionLockedToState` | `true`. The field is missing if the volume is not locked to `STATE` |
| `encryptionFailedSyncs` | missing |

A volume with `phase: ready` has been opened with a passphrase that Akeru released, because Talos also reads a new volume
back in this way. Check `STATE` with the same command. There, `configuredEncryptionKeys` contains only `tpm`.

A volume that already exists without encryption is not converted. Talos reports an error until the volume is wiped, for
example with `talosctl reset --system-labels-to-wipe EPHEMERAL --reboot`. **This deletes the contents of the volume.**
