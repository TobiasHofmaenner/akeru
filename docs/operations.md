# Operation

Commands for every situation, step by step. The reasons are in [design.md](design.md).

| Situation | Section |
|---|---|
| Nodes wait during boot, and no instance answers | [Rescue](#rescue) |
| Instances run, but they are empty or locked | [Unlock](#unlock) |
| The key has to disappear now | [Lock](#lock) |
| A node was stolen | [Stolen node](#stolen-node) |
| The operator machine was stolen | [Stolen operator machine](#stolen-operator-machine) |

In the examples, `akeru` is the directory that `akeructl init` creates, and the master key is in a file that is encrypted
with `age`. Every other tool that writes the key to its standard output works too. Without a pipe, `akeructl` asks for the
key. Never write it to a file without encryption, and never put it into an argument or an environment variable.

Exit codes of all commands: 0 done, 1 error or failed check, 2 wrong usage, 3 not all instances confirmed or hold the key.

Every command that reads the master key or creates a private key tries to keep its memory out of swap and core dumps. It
prints a warning if the system does not permit that, which is normal without root rights and on macOS. Use a machine
without swap, or with encrypted swap.

## What you have to keep

A rescue needs all of these. Keep at least two copies outside the cluster, in places that are not lost together with it:

- the master key, encrypted or on paper
- `cluster.json`, in the current version
- `ca.crt`, `rescue.crt`, `rescue.key`, `client.crt` and `client.key`
- `ca.key`. Whoever has it can obtain the master key, so keep it offline and as safe as the master key

Run a check after every change, and regularly, from the machine that you would use for a rescue, with a rescue address
assigned to it:

```console
$ age --decrypt master-key.age | akeructl check --dir akeru --key
```

## First installation

Talos encrypts a volume during the installation, before an instance can exist. For this reason, `akeructl rescue` answers
the first requests.

1. Create the master key. The key ID appears on the terminal, note it.

   ```console
   $ akeructl key generate | age --encrypt --passphrase --output master-key.age
   ```

2. Create the certificate authority, the certificates and a skeleton of `cluster.json`. Section 8.6 of the design explains
   the choice of the name.

   ```console
   $ akeructl init --dir akeru --key-id 0123456789abcdef --server-name keys.example.onion
   ```

3. Complete `akeru/cluster.json`: name, UUID and all addresses of every node, and at least one rescue address. The rescue
   address is an unused address in the network of the nodes, reserved for this purpose. The instance of a node listens only
   on the first address of the node, so this has to be the address that Kubernetes shows as the internal address of the node.
   Otherwise the health checks fail. Every node that runs a pod of the DaemonSet has to be in the list. The nodes report
   their UUID:

   ```console
   $ talosctl --nodes 192.0.2.11 get systeminformation --output yaml --insecure
   ```

4. Create the Talos documents, and add them and the encryption of `STATE` to the configuration of **all** nodes.
   [talos.md](talos.md) explains them.

   ```console
   $ akeructl talos config --dir akeru > talos-akeru.yaml
   ```

   For new files, pass the documents to `talosctl gen config` together with your other options. Existing files can be
   patched. `talos-state.yaml` is the document for `STATE` from [talos.md](talos.md#complete-example).

   ```console
   $ talosctl gen config my-cluster https://192.0.2.10:6443 \
       --config-patch @talos-akeru.yaml --config-patch @talos-state.yaml
   $ talosctl machineconfig patch controlplane.yaml --patch @talos-akeru.yaml --patch @talos-state.yaml \
       --output controlplane.yaml
   $ talosctl machineconfig patch worker.yaml --patch @talos-akeru.yaml --patch @talos-state.yaml --output worker.yaml
   ```

5. Assign the rescue address to this machine, permit incoming connections to TCP port 4050, check, and start `rescue`.
   The check fails for the instances, because there are none yet. Everything else has to be in order, also the comparison of
   the key ID: it shows that the stored copy of the master key is good.

   ```console
   $ sudo ip address add 192.0.2.50/24 dev eth0
   $ age --decrypt master-key.age | akeructl check --dir akeru --key
   $ age --decrypt master-key.age | akeructl rescue --dir akeru
   ```

   You can interrupt `rescue` and start it again. Nodes repeat their request.

6. In another terminal, install the nodes and bootstrap the cluster. Then deploy Akeru. Copy the example and the base that it
   refers to, and replace `cluster.json`.

   ```console
   $ mkdir overlays
   $ cp -R deploy/base overlays/base
   $ cp -R deploy/example overlays/akeru
   $ cp akeru/cluster.json overlays/akeru/cluster.json
   ```

   In `overlays/akeru/kustomization.yaml`, replace the tag of the image by the digest of a release. The release notes contain
   it, and the [end of this page](#verifying-a-release) shows how to verify it.

   ```yaml
   images:
     - name: ghcr.io/tobiashofmaenner/akeru
       digest: sha256:<64 hex digits>
   ```

   ```console
   $ kubectl create namespace akeru
   $ kubectl --namespace akeru create secret generic akeru-peer \
       --from-file=akeru/ca.crt --from-file=akeru/tls.crt --from-file=akeru/tls.key
   $ kubectl apply --kustomize overlays/akeru
   ```

   Whoever can read this secret, or start pods in this namespace, can obtain the master key. This includes everyone with a
   snapshot of etcd in which secrets can be read. `ca.key`, `client.key` and `rescue.key` never belong in the cluster.

7. `rescue` delivers the key to every instance that appears, and ends when all of them hold it. Remove the rescue address
   from this machine.

   ```console
   $ akeructl status --dir akeru
   $ sudo ip address del 192.0.2.50/24 dev eth0
   ```

   The last decision is `none` after an installation or a rescue, because `rescue` is not a decision. It changes with the
   first `lock` or `unlock`.

8. Check the volumes of every node as described in [talos.md](talos.md#checking-a-node).
9. Before the cluster gets real data, reboot one node, then practise a complete power loss with a rescue. Store the copies
   of the section above.
10. Collect the log of the instances and the metrics outside the nodes. The log shows who asked for a key, who sent a lock
    and who was refused, and a node that is attacked can lose it. [deploy/alerts](../deploy/alerts/akeru.yaml) contains
    example rules for Prometheus.

## Rescue

For this situation: nodes wait during boot, and no instance holds the key. Typical is a loss of power on all nodes.

1. Connect the operator machine to the network of the nodes and assign one of the rescue addresses to it. Only the
   addresses that are already in the Talos configuration work.

   ```console
   $ sudo ip address add 192.0.2.50/24 dev eth0
   ```

2. Start the rescue. It shows a line whenever something changes for a node, and it delivers the key to the instances as soon
   as they appear.

   ```console
   $ age --decrypt master-key.age | akeructl rescue --dir akeru
   ```

3. Leave it running until it ends. Then every instance holds the key. If a node is broken and its instance cannot appear,
   interrupt the command as soon as `akeructl status` shows the other instances in state Holding.
4. Remove the rescue address from the machine.

`rescue` never removes a lock. If the key was withdrawn before the loss of power, and one instance still knows that, the
rescue stops as soon as it reaches this instance, and all others withdraw the key again too. If all instances were restarted,
nobody knows the lock any more. Only you can decide then whether the nodes may open their volumes.

If a node keeps waiting, or its instance does not get the key:

| Observation | Reason |
|---|---|
| No request of the node arrives | Address, cable or firewall. The address of this machine is not in the Talos configuration of the node |
| The connection of the node is refused | Its address is not in `cluster.json` |
| The request is refused | The UUID does not belong to the address, or the volume was sealed with another master key |
| The node reports an invalid certificate | The clock of the node is wrong and no time server answers, or the rescue certificate has expired |
| `rescue` ends because of a lock | Somebody withdrew the key. Find out why first, then use `unlock` |
| The node is shown as `released`, but nothing follows for its instance | The instance has not started, or this machine cannot reach TCP port 4051 of the node, for example because of a firewall |
| The node is shown as `released`, and `talosctl services` shows that `etcd` and `kubelet` wait for the time | No time server answers, and the node waits without a limit. Connect one, or set the limit from [talos.md](talos.md#conditions-that-akeru-cannot-check) |
| The pod fails with `exec format error` | The power failed shortly after the image was pulled, see [talos.md](talos.md#loss-of-power-shortly-after-an-image-was-pulled). The other instances are enough to go on. Afterwards, wiping `EPHEMERAL` on this node repairs it, deleting the pod does not |
| `instance:` with an error of the certificate, for example expired | The peer certificate in the secret `akeru-peer` or `ca.crt` on one side is wrong. Kubernetes runs again by now, so [renew it](#renewing-certificates) while `rescue` continues |
| `instance:` with the question about the client certificate | The instances do not know the client certificate of this machine. Add its entry to `cluster.json` |
| `rescue` ends because `client.crt` has expired | See below |

**The admin certificate has expired.** The nodes do not need it, so a new one is enough to start the rescue, and it can be
created without `ca.key`:

```console
$ mkdir akeru/old && mv akeru/client.crt akeru/client.key akeru/old/
$ akeructl cert issue admin --name operator-2 --dir akeru
$ age --decrypt master-key.age | akeructl rescue --dir akeru
```

The nodes open their volumes, but the instances do not know the new certificate yet: they refuse the key, and `rescue` cannot
see whether one of them is locked. Keep it running. As soon as Kubernetes works, add the entry that the second command has
printed to `clients` in `cluster.json`, and apply it as in [Changing the configuration](#changing-the-configuration). In
this case it is no problem that the instances are empty. They accept the certificate after their restart, get the key, and
`rescue` ends.

## Unlock

For this situation: instances run, but they are empty or locked. `unlock` is the only command that removes a lock. Find out
the reason for a lock first.

```console
$ akeructl status --dir akeru
$ age --decrypt master-key.age | akeructl unlock --dir akeru --wait 5m
$ akeructl status --dir akeru
```

If `unlock` ends because an instance knows a newer decision, somebody sent a `lock` at the same time. Look at the status
and decide again.

## Lock

Withdraws the key from all instances. Running nodes continue, open volumes stay open. Nodes that reboot wait until an
operator unlocks.

```console
$ akeructl lock --dir akeru --wait 30m
```

Exit code 0 means that every instance confirmed: it does not answer any more, and its key is overwritten. Copies can remain in
the memory of a node that keeps running, in buffers that Akeru cannot reach. A lock therefore protects against nodes that
start again, and against everyone on the network. It does not protect against somebody who can read the memory of a running
node. In that case, [replace the master key](#replacing-the-master-key).

With exit code 3, at least one instance did not answer. Then:

- Repeat the command until all confirmed. An instance that is only separated from the operator machine learns the lock from
  the others, but one that is separated from all of them keeps the key.
- **Do not restart instances and do not reboot nodes before that.** The lock exists in memory only. If all instances that
  know it restart, it is forgotten, and an instance that still holds the key spreads it again.
- Do not use `unlock` while a `lock --wait` is still running somewhere. It repeats the lock for all instances and would
  withdraw the key again.

An external system, for example an intrusion detection, uses the same command with an alarm certificate. Such a
certificate can lock, but not unlock, and it cannot read the key. Create it in a directory of its own:

```console
$ akeructl cert issue alarm --name intrusion-detection --dir alarm
```

The command prints the entry for the list `clients`. Add it to `cluster.json` as described in
[Changing the configuration](#changing-the-configuration). The external system needs this directory with `ca.crt` and the
new `cluster.json`, and nothing else.

```console
$ cp akeru/ca.crt akeru/cluster.json alarm/
```

Use only certificates from `cert issue` in `clients`. They are self-signed and worth nothing without their entry. One that the
Akeru authority has signed for clients would work too, and instances refuse it when its entry is removed. But every signature
of this authority on a certificate that is also valid for servers and has the server name makes its holder an instance, which
can read the master key.

## Changing the configuration

`cluster.json` is read once at the start of an instance, so a change needs a restart of all instances, one after the other.
With the overlay, `kubectl apply` does this: a new content gives the ConfigMap a new name, and the DaemonSet replaces an
instance only when the previous one is ready again.

1. Check that every instance has the state Holding, or that every one is Locked. Do not start while a lock is not yet
   confirmed by all. A node that is broken for longer has to be removed from Kubernetes first, because the DaemonSet waits
   for its instance.

   **All nodes and all pods of the DaemonSet have to be ready too.** Kubernetes replaces all pods that are not ready at the
   same time. If some nodes have only lost their connection to the Kubernetes API, their instances still hold the key, and
   an update would stop them together. If a tool applies changes automatically, pause it until this check is done.

   ```console
   $ akeructl status --dir akeru
   $ kubectl get nodes
   $ kubectl --namespace akeru get pods --output wide
   ```

2. Change `akeru/cluster.json`, copy it to the overlay, and apply it.

   ```console
   $ cp akeru/cluster.json overlays/akeru/cluster.json
   $ kubectl apply --kustomize overlays/akeru
   $ kubectl --namespace akeru rollout status daemonset/akeru
   ```

3. Check that all instances report the same configuration hash as the local file, and renew your copies of the file.

   ```console
   $ akeructl check --dir akeru
   ```

## Adding a node

1. Read the UUID of the new node, and add the node to `cluster.json` as described in
   [Changing the configuration](#changing-the-configuration). Complete this first: instances close connections from an
   address that they do not know. In `check`, the new instance is not reachable until step 4.
2. Create the Talos documents again. They contain one more `StaticHostConfig`.

   ```console
   $ akeructl talos config --dir akeru > talos-akeru.yaml
   ```

3. Install the new node with the documents and the encryption of `STATE`. The running instances seal its volume.
4. When the DaemonSet has started the new instance, it copies the key. Check the instances and the volume.

   ```console
   $ akeructl status --dir akeru
   $ talosctl --nodes 192.0.2.14 get volumestatus EPHEMERAL --output yaml
   ```

5. Add the new `StaticHostConfig` to the configuration of all other nodes. Without it they work, but do not try the new
   instance.

## Removing a node

1. Remove the node from the Kubernetes cluster and wipe it, as described in the documentation of Talos.
2. Remove it from `cluster.json` as described in [Changing the configuration](#changing-the-configuration). From then on
   the instances do not answer it any more.
3. Create the Talos documents again, and remove its `StaticHostConfig` from the configuration of all nodes.

A node that was removed because it was stolen needs more, see [Stolen node](#stolen-node).

## Restarts and upgrades

The rule for everything that restarts instances or nodes: **one after the other, and the next one only when the instance on
the previous one is ready.** That the node itself is ready is not enough. With the command below, no instance may be Empty.
With two nodes this check is essential, because the other instance is the only one that holds the key.

```console
$ akeructl status --dir akeru
```

**Upgrade of Akeru:**

1. Read the release notes, and verify the release as described at the [end of this page](#verifying-a-release).
2. Replace `akeructl` on the operator machine and run `akeructl check --dir akeru`.
3. Check that all instances, nodes and pods are ready, as in step 1 of
   [Changing the configuration](#changing-the-configuration).
4. Change the digest of the image in the overlay, apply it, and wait. The DaemonSet keeps the order.

   ```console
   $ kubectl apply --kustomize overlays/akeru
   $ kubectl --namespace akeru rollout status daemonset/akeru
   $ akeructl status --dir akeru
   ```

5. Put the new `akeructl` and the new image next to your other copies for a rescue.

**Upgrade of Talos or reboot of all nodes:** node by node, with the command above after each one. Before the first one,
check that the master key is at hand and that `akeructl check` succeeds.

**Shutdown of the whole cluster:** a planned loss of all instances. Check first that a rescue would work. After switching
on, continue with [Rescue](#rescue).

## Renewing certificates

`akeructl check` shows the validity of every certificate, and `akeru_certificate_expiry_timestamp_seconds` exports the ones
in the cluster. `akeructl` never overwrites a file, so move the old ones away first.

**Peer certificate.** Needs `ca.key`. The instances read the new files without a restart and keep the key.

```console
$ mkdir akeru/old && mv akeru/tls.crt akeru/tls.key akeru/old/
$ akeructl cert issue peer --dir akeru
$ kubectl --namespace akeru create secret generic akeru-peer \
    --from-file=akeru/ca.crt --from-file=akeru/tls.crt --from-file=akeru/tls.key \
    --dry-run=client --output yaml | kubectl apply --filename -
```

Kubernetes needs a minute or two until the files arrive in the pods. Then check the validity with `akeructl check`, and
delete the old files. If the certificate has already expired, the steps are the same.

**Rescue certificate.** The same with `rescue.crt`, `rescue.key` and `akeructl cert issue rescue --dir akeru`. The cluster is
not involved.

**Admin or alarm certificate.** They do not need `ca.key`.

1. Create the new one in a new directory: `akeructl cert issue admin --name operator-2 --dir new`.
2. Add the entry that the command prints to `clients` in `cluster.json`, and keep the old one. Then follow
   [Changing the configuration](#changing-the-configuration), still with the old certificate.
3. Replace `client.crt` and `client.key`, and check that `akeructl status --dir akeru` works.
4. Remove the old entry in the same way. This revokes the old certificate.

**Certificate authority.** `ca.crt` may contain several certificates, so the old and the new one can overlap.

1. Create a new authority: `akeructl init --dir new` with the same key ID and server name as before. Of its files, only
   `ca.crt`, `ca.key` and the ones for `tls` and `rescue` are used.
2. Join both certificates: `cat akeru/ca.crt new/ca.crt > both.crt`. Put this file in the place of `ca.crt` in the
   `TrustedRootsConfig` of all nodes, in the secret `akeru-peer`, and in every directory that `akeructl` uses, also the one
   of an alarm.
3. When all of them have it, replace `tls.crt` and `tls.key` in the secret, and `rescue.crt` and `rescue.key` on the operator
   machine, with the ones from `new`. Wait until `akeructl check` shows the new validity.
4. Put only the new `ca.crt` in all places of step 2, and destroy the old `ca.key`.

Admin and alarm certificates are independent of the authority and stay. If the old `ca.key` may be known to somebody, do not
pause between the steps, and replace the master key afterwards.

## Replacing the master key

Needed if somebody may know the old one: after access to a running node, after the loss of a peer certificate, of `ca.key`
or of a readable copy of the key, and after the theft of nodes that were running. Close that way first, for example with a
new certificate authority. Otherwise the new key is lost in the same way.

Every key slot in Talos has its own endpoint, so a second deployment with the new key runs next to the old one for some
time.

1. Create a new master key and note its key ID.

   ```console
   $ akeructl key generate | age --encrypt --passphrase --output master-key-new.age
   ```

2. Copy the directory to `akeru-new`. In its `cluster.json`, enter the new key ID and three other ports, for example 5050,
   5051 and 5052. Everything else stays.

3. Copy the overlay to `overlays/akeru-new`. In its `kustomization.yaml`, set `namespace: akeru-new` and adapt the ports,
   because the probes use them. Create the namespace and the secret as in the first installation, then apply it.

   ```yaml
   patches:
     - target:
         kind: DaemonSet
         name: akeru
       patch: |
         - { op: replace, path: /spec/template/spec/containers/0/ports/0/containerPort, value: 5050 }
         - { op: replace, path: /spec/template/spec/containers/0/ports/1/containerPort, value: 5051 }
         - { op: replace, path: /spec/template/spec/containers/0/ports/2/containerPort, value: 5052 }
   ```

4. Deliver the new key. All instances have to hold it.

   ```console
   $ age --decrypt master-key-new.age | akeructl unlock --dir akeru-new --wait 5m
   ```

5. Add a second key to the encrypted volume in the configuration of all nodes. The first one stays.

   ```yaml
   apiVersion: v1alpha1
   kind: VolumeConfig
   name: EPHEMERAL
   encryption:
     provider: luks2
     keys:
       - slot: 0
         kms:
           endpoint: https://keys.example.onion.:4050
         lockToState: true
       - slot: 1
         kms:
           endpoint: https://keys.example.onion.:5050
         lockToState: true
   ```

6. Reboot node by node, and wait for both deployments after each one. Talos opens the volume with the old key and adds the new
   one. Continue only if the volume status contains no `encryptionFailedSyncs`.

   ```console
   $ talosctl --nodes 192.0.2.11 get volumestatus EPHEMERAL --output yaml
   $ akeructl status --dir akeru
   $ akeructl status --dir akeru-new
   ```

7. Remove slot 0 from the configuration of all nodes, and reboot node by node again. Talos opens the volume with slot 1 and
   deletes slot 0. The volume status must show `encryptionSlot: 1` and no `encryptionFailedSyncs` on every node.
8. Remove the old deployment with `kubectl delete namespace akeru`, renew your copies, and only then destroy the old master
   key. The new directory and the new ports stay in use.

Until step 8 there are two deployments: a `lock` has to be sent to both, and a rescue after a power loss needs the old key as
long as one node has not completed step 6.

This replaces the passphrase, not the key with which the volume is encrypted. If somebody may have a copy of the header of the
volume, the old master key **and** the contents of `STATE`, wipe the volume and let Talos create it again, node by node.

## Stolen node

1. Withdraw the key immediately. A node that is started on the original network could otherwise still unlock.

   ```console
   $ akeructl lock --dir akeru --wait 1m
   ```

   The instance on the stolen node cannot confirm, so the exit code is 3. All others must have confirmed.

2. Remove the node from the Kubernetes cluster, otherwise the next step stops, because the DaemonSet waits for its instance.
   Then remove it from `cluster.json` as described in [Changing the configuration](#changing-the-configuration). The lock
   stays, because every restarted instance learns it from the others.

   ```console
   $ kubectl delete node node-2
   ```

3. When all instances report the same new configuration hash, give the key back.

   ```console
   $ akeructl check --dir akeru
   $ age --decrypt master-key.age | akeructl unlock --dir akeru
   ```

4. Remove its `StaticHostConfig` from the configuration of the other nodes, and replace the credentials that were stored on
   it.
5. If the node was running when it was taken, or if it may have been started on the original network before step 1, its memory
   and its peer certificate may be known. Replace the [certificate authority](#renewing-certificates) and then the
   [master key](#replacing-the-master-key).

## Stolen operator machine

1. Prepare another machine with your copies.
2. Create a new admin certificate there, and enter it in the place of the old one in `clients`. The holder of the old
   certificate can lock until all instances use the new configuration. It cannot obtain the key, and to unlock it needs the
   master key.

   ```console
   $ mkdir akeru/old && mv akeru/client.crt akeru/client.key akeru/old/
   $ akeructl cert issue admin --name operator-2 --dir akeru
   ```

   Then follow [Changing the configuration](#changing-the-configuration). `akeructl` works again when the instances use the
   new file. Until then `kubectl --namespace akeru get pods` shows whether they are ready.

3. If the rescue certificate was on the machine: its holder can pretend to be an instance towards nodes, and receives the
   passphrases that they send to be sealed. It cannot be revoked alone. Replace the
   [certificate authority](#renewing-certificates).
4. If `ca.key` or a peer certificate was on the machine, somebody may have copied the master key. Replace the
   [certificate authority](#renewing-certificates), then the [master key](#replacing-the-master-key).
5. If the master key was on the machine without encryption, [replace it](#replacing-the-master-key).

## The last copy of the master key is lost

As long as an instance holds the key, nothing is lost. **Do not restart instances and do not reboot nodes.** An instance hands
out the key only to the holder of the peer certificate, and only to an address in the inventory. Start a pod for a few minutes
that has both. Use an image with `curl` that you trust, pinned to its digest, and the name and the address of a node whose
instance holds the key.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: key-copy
  namespace: akeru
spec:
  nodeName: node-1
  hostNetwork: true
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    fsGroup: 65532
  containers:
    - name: curl
      image: <image>@sha256:<64 hex digits>
      command: ["sleep", "900"]
      volumeMounts:
        - { name: peer, mountPath: /peer, readOnly: true }
  volumes:
    - name: peer
      secret: { secretName: akeru-peer, defaultMode: 0440 }
```

Encrypt the key on your machine as soon as it arrives. Do not use the option `--tty`, it would change the bytes.

```console
$ kubectl apply --filename key-copy.yaml
$ kubectl --namespace akeru wait --for=condition=Ready pod/key-copy
$ kubectl --namespace akeru exec key-copy -- curl --fail --silent --show-error \
    --cacert /peer/ca.crt --cert /peer/tls.crt --key /peer/tls.key \
    --connect-to keys.example.onion:4051:192.0.2.11:4051 https://keys.example.onion:4051/v1/key \
    | age --encrypt --passphrase --output master-key-raw.age
$ kubectl --namespace akeru delete pod key-copy
```

The file contains the 32 raw bytes and not the text form. `akeructl` accepts both. Check at once that the copy is good, and
store it like the original:

```console
$ age --decrypt master-key-raw.age | akeructl check --dir akeru --key
```

This form has no checksum and is not suitable for paper. If you need that, you can later
[replace the master key](#replacing-the-master-key).

## Verifying a release

`checksums.txt` is signed by the workflow `release` of this repository, without a key that could be stolen. The commands need
[cosign](https://github.com/sigstore/cosign) 3 and the GitHub command line tool.

```console
$ version=v0.2.0
$ identity=https://github.com/TobiasHofmaenner/akeru/.github/workflows/release.yml@refs/tags/$version
$ issuer=https://token.actions.githubusercontent.com

$ cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
$ sha256sum --check --ignore-missing checksums.txt

$ cosign verify "ghcr.io/tobiashofmaenner/akeru:$version" \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
```

The provenance shows from which commit and in which workflow a file was built:

```console
$ gh attestation verify akeructl_linux_amd64 --repo TobiasHofmaenner/akeru
$ gh attestation verify "oci://ghcr.io/tobiashofmaenner/akeru:$version" --repo TobiasHofmaenner/akeru
```

The builds are reproducible. With the same Go release, which `go version akeructl_linux_amd64` shows, the same tag gives the
same checksums:

```console
$ git checkout "$version"
$ GOTOOLCHAIN=go1.27.5 scripts/build.sh "$version" dist
```
