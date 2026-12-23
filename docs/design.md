# Akeru design

Status: draft, version 2. This document is the reference for the implementation. Where code and design
disagree, one of them has a bug.

The keywords MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose

Talos Linux can encrypt node volumes with a key that is sealed and released by a network service (key type
`kms`). Akeru is such a service. It is designed for clusters that need both of the following:

- a node that reboots unlocks its volumes without an operator, and
- the ability to unlock disappears when all instances lose power, or when an operator or an external system
  withdraws it.

Akeru holds the master key in memory only and runs one instance per node, so that the remaining nodes answer for
the one that reboots. A separate client, `akeructl`, runs outside the cluster. It delivers the master key, and it
can answer key requests itself while no instance is available.

### 1.1 Goals

| ID | Goal |
|---|---|
| G1 | Neither `akeru` nor `akeructl` writes the master key to persistent storage |
| G2 | The reboot or failure of a single node needs no operator action |
| G3 | After the loss of all instances, one operator command restores service, without DNS or any other service of the cluster |
| G4 | The key can be withdrawn from all instances, and stays withdrawn until an operator restores it (limit: 5.3) |
| G5 | No modification of Talos, no Talos API privileges, no Kubernetes API privileges |
| G6 | Small enough to be reviewed completely by one person |

### 1.2 Non-goals

- Authenticating the software or the hardware of a requesting node. That belongs to the boot chain (Secure Boot, TPM).
- Closing volumes that are already open.
- Backup of the master key. Durable copies of the master key, of the certificate authority with its key, and of
  `cluster.json` are the responsibility of the operator. All three are needed for a rescue.
- A general purpose KMS, or keys for anything but Talos volumes.
- Protecting the `STATE` volume. It holds the configuration that a node needs in order to reach Akeru.

## 2. Terms

| Term | Meaning |
|---|---|
| Instance | One running `akeru serve` process |
| Master key | 32 random bytes, the same for all instances |
| Key ID | Public identifier derived from the master key |
| Node key | Key derived from the master key for one node UUID |
| Volume passphrase | 32 random bytes that Talos generates per key slot and sends to be sealed |
| Sealed blob | The encrypted volume passphrase, stored by Talos in the LUKS2 header |
| Inventory | Configured list of nodes: name, UUID, addresses |
| Pair | (epoch, locked): the last decision an instance knows, see 5.1 |
| Epoch | Time of that decision in milliseconds since 1970 |
| Admin | Holder of an admin certificate. Together with the master key: the operator |
| Alarm | Holder of an alarm certificate, can only withdraw the key |

## 3. Threat model

### 3.1 Assets

1. The master key.
2. Volume passphrases in transit.
3. The availability of unlocking.

### 3.2 Adversaries and expected result

| # | Adversary | Expected result |
|---|---|---|
| T1 | Obtains a disk | The volume stays closed |
| T2 | Obtains a complete node and starts it on another network | The volume stays closed, no instance is reachable |
| T3 | Obtains all nodes, powered off | The volumes stay closed, no instance holds the key |
| T4 | Is on the network without a certificate | Cannot obtain the master key. With the sealed blob and the address of a listed node it can obtain a volume passphrase, which does not open the volume without `STATE` (6.3). Can read the state on the metrics port. Can try to exhaust the instances: if all fail at the same time the key is lost and an operator has to run `rescue`. One address cannot do that, because its connections are limited (6.2). A machine that uses very many addresses can. There is no limit for all addresses together on purpose, because it would let one machine keep out everyone else, also a `lock` |
| T5 | Obtains a complete node and starts it on the original network | The node unlocks if it boots an accepted image. Reduced by withdrawing the key, by removing the node from the inventory, and by the boot chain. **Residual risk** |
| T6 | Holds an alarm certificate, or an admin certificate without the master key | Can deny unlocking until its certificate is removed from the configuration and an operator unlocks again. Cannot obtain a key |
| T7 | Is root on a node, reads the memory of an instance, or can read or issue a peer certificate. This includes everyone who can read the secrets or start pods in the namespace of Akeru, and everyone with a readable copy of the secrets in etcd, for example from a snapshot | Obtains the master key and can undo a lock. **Not prevented.** The master key has to be replaced (8.4) |
| T8 | Impersonates an instance towards a node, without a certificate of the Akeru CA and its key | Fails, the node verifies the server certificate (6.5) |
| T9 | Moves all nodes without interrupting power | Not detected. The key can be withdrawn while the instances are reachable, open volumes stay open. **Residual risk** |
| T10 | Holds a rescue certificate and its key | Can impersonate an instance towards a node that connects to it. It then receives the passphrases that this node wants to have sealed, and can answer with data that no instance can open. Cannot obtain the master key. The certificate cannot be revoked alone, the CA has to be replaced (6.5) |

### 3.3 Assumptions

If one of these is not true, the results above do not hold.

- The encrypted volume uses `lockToState: true`. Without it, a released passphrase alone opens the volume, and a
  foreign configuration in a new `STATE` volume can be enough to have it opened. Akeru cannot check this setting.
- `STATE` is encrypted and bound to the TPM, and Secure Boot is enabled.
- Node UUIDs are unique and do not change. If a board has an empty or duplicate UUID, the UUID override in the Talos
  `META` partition is set before the volume is encrypted.
- The machine that runs `akeructl` is trusted while it handles the master key.
- Swap on nodes is disabled, or encrypted with a key that does not survive a reboot.
- Nodes reach instances and rescue addresses without address translation.

## 4. Architecture

```
          Talos node (booting)                         other nodes
   +-------------------------------+        +------------------------------+
   | STATE opened by TPM           |        | akeru serve                  |
   |  - addresses of all instances | gRPC   |  :4050 KMS      (key held)   |
   |  - trusted CA                 +------->|  :4051 control  (mTLS)       |
   | encrypted volume waits        |  TLS   |  :4052 metrics, health       |
   +---------------+---------------+        +------+----------------+------+
                   |                               | mTLS, peer     ^
                   |                        +------v-------+        |
                   |                        | akeru serve  |        | mTLS, admin
                   |                        | (others)     |        | or alarm
                   |                        +--------------+        |
                   |   gRPC, while no instance is available  +------+-------+
                   +---------------------------------------->| akeructl     |
                                                             | (outside)    |
                                                             +--------------+
```

### 4.1 Two programs

| Program | Runs | Commands |
|---|---|---|
| `akeru` | In the cluster, as a container image | `serve`, `version` |
| `akeructl` | On an operator machine or an external system, as a single binary | Everything that creates, delivers or withdraws a key |

The server image contains no operator functions, and the client can be installed and updated on its own. Both
share the same internal packages and the same configuration file.

### 4.2 `akeructl`

| Command | Purpose |
|---|---|
| `init` | Create the certificate authority, the first certificates and a configuration skeleton |
| `key generate` | Create a master key. The only command that prints one |
| `cert issue` | Issue a certificate: `peer`, `rescue`, `admin` or `alarm` |
| `check` | Preflight: would a rescue from this machine work now? Shows the validity of every certificate |
| `status` | State, pair, version and configuration hash of every instance |
| `unlock` | Deliver the master key to running instances. The only command that removes a lock |
| `rescue` | Answer key requests of nodes directly, and deliver the key to every instance that appears |
| `lock` | Withdraw the key from all instances |
| `talos config` | Print the Talos configuration documents that belong to this configuration |

**Which one?** Nodes wait during boot and no instance answers: `rescue`. Instances run but are empty or locked:
`unlock`.

**`rescue`** needs an address that the nodes already try. The rescue addresses MUST be part of the Talos
configuration of every node before the first volume is encrypted (8.6). They are reserved and normally unused.
Whoever performs a rescue assigns one of them to the machine that runs `akeructl`. An address cannot be added during
the outage: after the loss of all nodes, the Talos API of a worker does not answer until a control plane node is
unlocked.

- It answers `Seal` and `Unseal` with the same checks as an instance (6.3).
- In every round it reads the status of all instances and delivers the key to those that are empty. A round begins 5
  seconds after the end of the previous one.
- It continues the last `unlock` and is no decision of its own (5.1 no. 3). If an instance reports a lock that came
  after that `unlock`, `rescue` closes its KMS port, overwrites the key and ends with an error, at the start as well
  as later. It never removes a lock. A lock that it cannot see does not stop it, but that lock still wins as soon as
  its instance can be reached, by `rescue` or by the other instances.
- It shows one line per node when something changes: waiting, sealed, released, instance holds the key, or the reason
  why the instance cannot take the key.
- It ends when every instance holds the key, or on interrupt.
- An expired admin certificate stops it with an explanation. The nodes do not need that certificate, and a new one can
  be created without the CA key. The instances accept it only when it is listed. Until then `rescue` answers the
  nodes, but can neither deliver the key to the instances nor see a lock.

**`check`** verifies that all needed certificates are present, valid and not close to expiry, that a rescue address is
assigned to this machine and the KMS port is free, and that every instance is reachable and reports the same key ID
and configuration hash. A state other than Holding is shown but is not a failure, and neither is a server name that
does not end in `.onion` (8.6). With `--key` it also reads a master key and compares its key ID.

**Input of the master key.** From standard input, so that it can be piped from a decryption tool. On a terminal,
`akeructl` asks for it without echo. It is never accepted as an argument or from an environment variable. Two forms
are accepted: the text form (6.1), and exactly 32 raw bytes, as an instance hands them out. Raw bytes have no
checksum. The comparison of the key ID finds a wrong key in both cases.

**Output of the master key.** Only `key generate` prints it, to standard output, so that it can be piped into an
encryption tool. The key ID goes to standard error. Private keys of certificates are written with mode 0600, and
existing files are never overwritten.

**Exit codes** of all commands: 0 done as requested, 1 error or failed check, 2 usage, 3 not all instances confirmed
or hold the key. `status` returns 3 if at least one instance does not hold the key, whatever the reason is. `lock` and
`unlock` take `--wait DURATION` and repeat until all instances confirmed, 5 seconds after the end of the previous
round.

### 4.3 Ports

| Port | Protocol | Authentication | Open |
|---|---|---|---|
| 4050 | Talos KMS over gRPC, TLS 1.3 | Server certificate. Requester: see 6.3 | Only in state Holding |
| 4051 | Control API over HTTPS, TLS 1.3 | Mutual, by role | Always |
| 4052 | HTTP: `/metrics`, `/livez`, `/readyz` | None, contains no secrets | Always |

An instance listens only on the first address of its node in the inventory. The KMS port is closed while no key is
held. A node that knows several addresses then gets a refused connection and tries the next address. Holding the key
and being reachable are one signal.

### 4.4 Independence from the cluster

A node asks for its key before Kubernetes, the CNI and any load balancer exist on it. Instances MUST run in the host
network and be reachable on node addresses, without Kubernetes services, cluster DNS or load balancer addresses.

Talos resolves the service name through its hosts file, but its gRPC client also asks the DNS servers of the node for a
TXT record of that name, and waits for the result within the 10 s limit of the request. If the DNS servers do not
answer, every attempt fails before a connection is made. Unlocking MUST NOT depend on that answer. The name is chosen
accordingly, see 8.6.

## 5. State machine

| State | KMS port | Copies the key from peers | Hands the key to peers |
|---|---|---|---|
| Empty | closed | yes | no |
| Holding | open | no | yes |
| Locked | closed | **no** | no |

| From | Event | To |
|---|---|---|
| Empty | Key copied from a peer, or accepted `unlock` | Holding |
| Empty, Holding | `lock`, or a peer reports a locked pair that wins | Locked |
| Holding | A peer reports a newer pair that is unlocked | Holding, adopts the pair and keeps the key |
| Locked | Accepted `unlock` | Holding |
| Locked | A peer reports a newer pair that is unlocked | Empty |

### 5.1 The pair (epoch, locked)

1. Between two pairs the higher epoch wins. At equal epochs `locked` wins.
2. `unlock` uses the epoch max(clock of `akeructl`, highest epoch of all reachable instances + 1). `akeructl` chooses it
   **once per run** and uses it for all instances and repetitions.
3. `rescue` never chooses a new epoch. It uses the highest epoch of all pairs that are not locked and that it has seen
   so far, 0 if there is none. It therefore repeats the last `unlock`, and every lock that came after it wins, also if
   it is found only later. The clock of `akeructl` has no influence. After the loss of all instances the pairs are lost,
   so the pair after a rescue is (0, not locked), and `status` shows no last decision.
4. An instance accepts an `unlock` if its epoch is higher than its own, or equal while its own pair is not locked.
   Otherwise it answers 409 with its own pair, and `akeructl` stops and shows it.
5. `lock` sets the pair to (max(own epoch, own clock), locked). The request carries no time.
6. An instance polls all peers in parallel, immediately after its start and then every 5 seconds. A request ends after
   2 seconds. It adopts the pair that wins.
7. A restarted instance begins with (0, not locked) in state Empty. Before an Empty instance copies a key, it has
   finished a poll of **all** peers, and has adopted the winning pair. It copies only if that pair is not locked, and
   only from a holder with the same pair. A received key is used only if the instance is still Empty with the same
   pair. Otherwise it is overwritten.
8. The highest epoch is 7258118400000, the beginning of the year 2200. Instances refuse an `unlock` above it, and
   peers and `akeructl` treat an answer with a higher epoch as an error, so that no mistake can create a pair that
   nothing wins over. The value is fixed and not derived from the own clock, because a node can start with a wrong
   one. For the same reason a `lock` ignores a clock at or above this value and uses the own epoch. A pair with
   exactly this epoch can only be removed by restarting all instances. `unlock` says so.

An instance that missed a lock drops its key at most 7 seconds after it can reach an instance that knows it. An alarm
cannot block a later `unlock`, because `unlock` always goes above the highest epoch it can read.

**Wrong clocks.** The order of two commands is that of their epochs. As long as every command reaches an instance that
knows the previous one, the clocks do not matter. If two commands reach different instances, and the clocks behind
them are wrong, the older command can win when these instances meet:

- An older lock wins over a newer `unlock`. The key disappears, and the operator unlocks again.
- An older `unlock` wins over a newer lock. The key comes back to the instances that had confirmed the lock. This is
  possible only if the lock did not reach every instance: `akeructl lock` then ends with exit code 3, and it has to be
  repeated until all confirmed.

### 5.2 Requests in progress

A handler obtains the key of the node as its last step, after all checks, and only in state Holding. When an instance
leaves Holding it closes the KMS listener and all open KMS connections. It confirms a `lock` only when the key is
overwritten and no handler uses it any more.

### 5.3 Known limit

Pairs are kept in memory only. If all instances that know a lock restart before another instance has adopted it, while
a separated instance still holds the key, the lock is forgotten and the key spreads again when the separation ends.
`akeructl lock` therefore contacts every instance itself, reports each one that did not confirm, and repeats with
`--wait`. Instances SHOULD NOT be restarted before all have confirmed.

## 6. Protocols

### 6.1 Cryptography

Only the Go standard library is used.

```
master key   K       = 32 bytes from the system random source
key ID       ID      = first 8 bytes of HMAC-SHA256(key = K, message = "akeru/v1/key-id")
node key     K_node  = HKDF-SHA256(secret = K, salt = empty, info = "akeru/v1/node/" || uuid, 32 bytes)
sealed blob          = version (1 byte, 0x01) || ID (8) || nonce (12, random) || AES-256-GCM(K_node, passphrase) (32 + 16)
associated data      = version || ID || uuid
```

- The received UUID is parsed and converted to the lower case canonical text form before it is used. A value that is
  not a UUID is refused.
- `Seal` accepts exactly 32 bytes, `Unseal` exactly 69 bytes.
- An unknown version and a foreign key ID are refused before decryption, each with its own message.

**Text form of the master key**, for an encrypted file or for paper: `AKERU-KEY-1-` followed by the base32
encoding (RFC 4648, no padding) of the 32 key bytes and a 4 byte checksum, in groups of four characters separated by
dashes. The checksum is the first 4 bytes of SHA-256 over the ASCII bytes `AKERU-KEY-1-` and the 32 key bytes. Input
ignores case, white space and dashes. A mistyped key is reported as mistyped.

**Expected key ID.** The configuration names the accepted key ID. Any other master key is refused, by instances and by
`akeructl`. This prevents that volumes are sealed with a key of which no copy exists. An instance holds exactly one
key. It derives the node keys of the inventory once, when it receives the master key. Requests of nodes use only
these.

### 6.2 KMS service

Implements `sidero.kms.KMSService` (`Seal`, `Unseal`) as defined by Talos.

- Talos does not try another instance after it received an answer, and it always starts with the same address. A
  connection from an address that is not in the inventory, or above a limit, is therefore closed **before** the TLS
  handshake, so that the node tries the next instance.
- A gRPC error is returned only for reasons that lie in the request itself: the UUID does not belong to the address,
  wrong size, unknown version, foreign key ID, failed decryption. A failure MUST NOT be answered with data.
- Limits: 8 connections per source address, 4 streams per connection, messages of 4 KiB, 5 s for the handshake,
  10 s for a request, idle connections are closed.
- The other two ports also accept 8 connections per source address and close further ones before anything is read from
  them. They have time limits for headers, body and idle connections, and the control port refuses client certificates
  of more than 16 KiB. On the metrics port the addresses of the node itself have no limit, because an instance whose
  health check fails is restarted and loses its key.

### 6.3 Requester verification

The UUID must be listed, and the source address of the connection must belong to that node.

This does not authenticate the node: any process that can use its address passes. The protection of the volume does not
rest on it. With `lockToState: true` a released passphrase is useless without the salt in the `STATE` volume of the
same node. The check keeps unlisted machines out, makes the removal of a node effective, and gives every request a name
in the audit log.

### 6.4 Control API

HTTPS under `/v1/`. Client certificates are required.

| Method and path | Roles | Purpose |
|---|---|---|
| `GET /v1/status` | peer, admin, alarm | JSON: state, key ID, epoch, locked, version, configuration hash |
| `GET /v1/key` | peer | The master key as a raw body of 32 bytes, epoch in a header. Only in state Holding, only to an address in the inventory |
| `POST /v1/unlock` | admin | The master key as a raw body of 32 bytes, epoch in a header |
| `POST /v1/lock` | admin, alarm | Withdraw the key. No body |

Status codes: 400 malformed request (missing or impossible epoch, or not exactly 32 bytes), 403 role or address, 409
pair not accepted (with the pair as JSON) or not Holding, 422 wrong key ID. Every accepted `unlock` and `lock`, and
every refusal with 409 or 422, is answered with the resulting status.

### 6.5 Certificates and roles

| Certificate | Issued by | Usage | Where |
|---|---|---|---|
| Peer | Akeru CA | Server and client | All instances share one |
| Rescue | Akeru CA | Server only, so the control API refuses it | Operator machine |
| Admin, alarm | Self-signed, listed in the configuration by SHA-256 fingerprint | Client only | Operator machine, external system |

- **Admin and alarm** are accepted only if the fingerprint of the certificate is listed with that role and the
  certificate is within its validity. Removing the entry revokes it.
- **Peer** is every other certificate that verifies against the Akeru CA, is valid for server **and** client
  authentication, and carries the server name. All three are required on both sides of a connection. So no certificate
  that somebody has signed with the CA for a client only ever becomes a peer, neither when its entry is removed nor
  when its holder changes the signature so that the fingerprint is another one.
- Clients of the control API accept only a server with a peer certificate. A master key is therefore never sent to the
  holder of a rescue certificate. Clients connect to addresses, but always verify the name.
- These checks run on every connection, including resumed ones.
- An instance and `akeructl` also apply them to their own certificate, with the exception of its end of validity. They
  refuse one that the others would not accept: at the start with an error, later by keeping the previous one.

**The CA key is worth as much as the master key.** Everyone who can issue a peer certificate can copy the master key.
It is created by `akeructl init` and stays outside the cluster. An issuer inside the cluster is possible, but then
everyone who can use that issuer can obtain the master key.

**Name constraints.** Talos trusts this CA for all TLS connections of host services on a node. `init` therefore creates
it with critical name constraints: only the server name is permitted, all IP addresses are excluded.

**Rotation.** An instance reads its certificate files again every 30 seconds, without a restart and without losing the
key. `ca.crt` may contain several certificates, so that the authority can be replaced with an overlap. The end of
validity is exported as a metric.

## 7. Secrets in memory

This applies to both programs, as far as the operating system supports it.

- Core dumps are disabled, and the process is marked as not dumpable.
- Memory is locked if the limits of the process allow it. Otherwise a warning is logged at start.
- The master key has its own type. Its text, JSON and log representations are redacted.
- Requests of nodes do not touch the master key, only the key of their node. All of them are overwritten together, by
  a `lock` and when the process ends.
- Buffers with key material are overwritten after use, but the network and TLS code of the runtime keeps copies in
  buffers of its own. An instance returns unused memory to the operating system 10 seconds after it has received or
  withdrawn a key, which removes most of them.
- This is best effort. Copies of the key, or of values from which it can be calculated, can remain in memory for as
  long as the process runs, also after a confirmed `lock`. If powered machines are lost, the master key has to be
  replaced, even if it was locked before.

## 8. Operation

### 8.1 Configuration

`cluster.json` contains only public data and is identical for both programs. It is decoded strictly: an unknown field is
an error. It is read once at start, a change takes effect by restarting the instances one after the other.

```json
{
  "keyID": "0123456789abcdef",
  "serverName": "keys.example.onion",
  "ports": { "kms": 4050, "control": 4051, "metrics": 4052 },
  "nodes": [
    { "name": "node-1", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": ["192.0.2.11"] },
    { "name": "node-2", "uuid": "8f1c6d6e-0000-4000-8000-000000000002", "addresses": ["192.0.2.12"] },
    { "name": "node-3", "uuid": "8f1c6d6e-0000-4000-8000-000000000003", "addresses": ["192.0.2.13"] }
  ],
  "rescueAddresses": ["192.0.2.50"],
  "clients": [
    { "name": "operator", "role": "admin", "sha256": "<64 hex digits>" },
    { "name": "intrusion-detection", "role": "alarm", "sha256": "<64 hex digits>" }
  ]
}
```

- `addresses` lists every address from which the node may connect. The first one is used to reach its instance, and is
  the only one on which the instance listens.
- Validation rejects duplicate names, UUIDs, addresses and fingerprints, the all-zero and the all-F UUID, an empty node
  list, and an empty list of rescue addresses.
- The configuration hash is the SHA-256 of the file. `status` and `check` report every instance that differs.

Certificates and keys have fixed names in the directory given with `--dir`:

| File | `akeru` | `akeructl` |
|---|---|---|
| `ca.crt` | yes | yes |
| `tls.crt`, `tls.key` (peer) | yes | |
| `client.crt`, `client.key` (admin or alarm) | | yes |
| `rescue.crt`, `rescue.key` | | for `rescue` and `check` |
| `ca.key` | never | for `cert issue`. SHOULD be kept offline like the master key |

A command requires only the files it uses. Admin, alarm and rescue keys are never stored in the cluster.

### 8.2 Health, updates and reboots

- `/livez`: the process works. `/readyz`: state Holding or Locked. Ready means that the instance has reached the state of
  its peers, also during a lock.
- The DaemonSet uses a rolling update with `maxUnavailable: 1`, so an update waits until the new instance is ready
  before it replaces the next one. **This holds only if all nodes and all pods are ready when the update begins.**
  Kubernetes replaces all pods that are not ready at the same time. This includes pods of nodes that have only lost
  the connection to the Kubernetes API, whose instances still hold the key. The operator checks it before every
  update.
- The same holds for reboots of nodes one after the other: the next node may reboot when the instance on the previous
  one is ready, not only when the node is. With three or more instances the poll at start normally ensures this. With two
  instances the operator or the upgrade tool has to check it.

### 8.3 First installation

Talos encrypts a new volume during installation, before any instance can exist.

1. `akeructl key generate`, store the key safely.
2. `akeructl init` with the key ID and the server name.
3. Enter the nodes with the UUIDs that Talos reports, and the rescue addresses.
4. Add the output of `akeructl talos config` to the configuration of all nodes.
5. Start `akeructl rescue`. It may be interrupted and restarted, nodes repeat their request.
6. Install and bootstrap the cluster, then deploy Akeru. `rescue` ends when every instance holds the key.
7. On every node, check that the volume has a key slot with a token and that `lockToState` is set.

### 8.4 Replacing the master key

Needs no function in Akeru, because every key slot in Talos has its own endpoint.

1. Run a second deployment with the new key and other ports.
2. Add a second `kms` slot, also with `lockToState: true`, that points to it. Reboot node by node. Talos opens the volume
   with the old slot and seals the new one. Check that the volume status shows no failed synchronisation.
3. Remove the old slot from the configuration. Reboot node by node. Talos deletes the old slot.
4. Remove the old deployment. Until then a `lock` has to be sent to both.

This replaces the passphrase, not the volume key of LUKS. If an adversary may have a copy of the LUKS header, the old
master key and the contents of `STATE`, the volume has to be provisioned again.

### 8.5 Failure analysis

| Failure | Effect | Recovery |
|---|---|---|
| One node reboots | Unlocks through the other instances | none needed |
| One instance crashes | Copies the key again | none needed |
| All instances lost, nodes running | Rebooting nodes wait | `akeructl unlock` |
| All nodes lost power | All nodes wait | `akeructl rescue` |
| Service removed or broken | Running nodes continue, rebooting nodes wait | `akeructl rescue` |
| Peer certificate expired | Nodes refuse the server, the key cannot be copied | Issue a new one, files are read again. `rescue` has its own certificate |
| Clock of a node wrong, no time server reachable | The node refuses the server certificate and waits, also with `rescue` | Make a time server reachable that does not depend on the cluster |
| No time server reachable, clock of the node correct | The volume opens. Without `bootTimeout`, Talos does not start the kubelet, so no instance appears | `bootTimeout` in the configuration of Talos, or a time server |
| Node address changed | Connections closed | Correct the inventory, restart the instances one by one |
| Network split | Each side continues with the key it holds. A lock reaches only its own side | Converges after the split, see 5 |
| Node stolen | See T2, T5 | `lock`, remove the node from the inventory, restart the instances, `unlock` when all report the same configuration hash |
| Operator machine stolen | Admin certificate and possibly the CA key are known | Remove the fingerprint. If the CA key was on it, replace the CA. If the master key was on it, replace it (8.4) |
| Interrupted first encryption of a volume | LUKS header without a usable key slot | Provision the volume again |
| Admin certificate expired | `status`, `unlock` and `lock` do not work. An alarm certificate can still lock | Create a new one, no CA key is needed, and list it in the configuration. `rescue` answers the nodes before that (4.2) |
| Last copy of the master key lost while instances hold it | No effect until all instances are lost | Do not restart the instances. From a listed node, read `GET /v1/key` once with the peer certificate and store the raw key. `akeructl` accepts it (4.2) |

### 8.6 Talos configuration

The minimum version is Talos 1.12. Older versions have no `StaticHostConfig`, and versions before 1.11 no
`lockToState`. `akeructl talos config` prints the documents, `docs/talos.md` explains them:

- `VolumeConfig` with a `kms` key and `lockToState: true`. The endpoint always starts with `https://`. Without a scheme
  Talos connects without TLS.
- `StaticHostConfig` that maps the service name to all instances and rescue addresses, one document per address.
- `TrustedRootsConfig` with the Akeru CA.
- If the machine configuration sets a proxy, `no_proxy` contains the service name, the service name with the final
  dot, and all addresses. The endpoint has the final dot, and an entry without it does not match.

**The service name ends in `.onion`** and is written with a final dot in the endpoint, for example
`https://keys.example.onion.:4050`. The resolver used by Talos never sends such names to a DNS server (RFC 7686), but
still reads them from the hosts file. This removes the dependency described in 4.4. The certificate and
`StaticHostConfig` use the name without the final dot. The name has no relation to the Tor network. Another name is
possible if the first DNS server of every node always answers quickly with NXDOMAIN, even while the cluster and the
uplink are down. `init` and `check` point this out.

### 8.7 Metrics

| Metric | Type | Labels |
|---|---|---|
| `akeru_state` | gauge | `state` |
| `akeru_epoch_seconds` | gauge | |
| `akeru_peers` | gauge | `state` (including `unreachable`) |
| `akeru_requests_total` | counter | `node`, `operation`, `result` |
| `akeru_rejected_connections_total` | counter | `reason` |
| `akeru_last_unseal_timestamp_seconds` | gauge | `node` |
| `akeru_key_transfers_total` | counter | `direction`, `result` |
| `akeru_certificate_expiry_timestamp_seconds` | gauge | `name` |
| `akeru_build_info` | gauge | `version`, `config` |
| `akeru_log_lines_dropped_total` | counter | |

The result `refused` of a key transfer means that something was wrong with the other side or with the key. A copy that
was overtaken by a lock or another decision is `failed`.

The repository contains example alert rules: too few holders, a lock, refused requests, refused key transfers,
rejected connections, an unseal, an incomplete log, different configuration hashes, certificates close to expiry.

### 8.8 Audit log

Structured JSON on standard output. Each seal, unseal, refusal, key transfer, unlock and lock is one event with time,
node, source address, certificate fingerprint, pair and result.

Everyone on the network can cause refusals, so their lines are limited, and the metrics count all of them:

- A refusal or a failure is written once per operation, result, reason, node and source address. Repetitions are only
  counted. Once a minute, and at the end of the process, one line per kind contains the number as `omitted`, and the
  next one is written completely again.
- Between two such reports, at most 128 addresses that are not in the inventory have lines of their own. All further
  ones share one line per operation, result and reason.
- The text of an error is cut after 300 bytes, because it can contain what the other side has sent.

Lines are written in the background. If nobody reads the output, up to 1000 lines wait, and further ones are lost and
counted in `akeru_log_lines_dropped_total`. An instance never waits for its log and never ends because of it, because
it would lose the key.

## 9. Code structure

| Package | Responsibility |
|---|---|
| `internal/masterkey` | Master key type, text form, key ID, node keys, the slot that lends them, reading from a stream or terminal, memory protection |
| `internal/seal` | Sealed blob |
| `internal/config` | `cluster.json`, validation, inventory, hash |
| `internal/state` | State machine and pairs. Pure logic with an injected clock |
| `internal/pki` | Creating certificates, roles, reloading files, TLS configurations |
| `internal/limit` | Limit of connections per source address, for all ports |
| `internal/kmsserver` | gRPC service, listener that follows the state, limits |
| `internal/control` | Control API, server and client |
| `internal/replicate` | Polling and copying the key |
| `internal/observe` | Metrics, audit events, health |
| `cmd/akeru`, `cmd/akeructl` | Commands and wiring |

Direct dependencies are limited to `google.golang.org/grpc`, `google.golang.org/protobuf`,
`github.com/siderolabs/kms-client` and `golang.org/x/{sys,term}`. A new one needs a reason in the pull request.

### 9.1 Interface decisions

1. The own entry of an instance is the node with an address on a local interface. Exactly one must match.
2. `kmsserver` depends on an interface that lends the key of one node for the duration of a function, and signals
   whether a key is held. `masterkey.Slot` implements it: nobody else keeps a key, and overwriting it waits until
   nobody uses it. `state` puts its rules around a slot, `rescue` uses one directly.
3. Times and limits in this document are constants, not configuration.
4. All instances share one peer certificate with the server name. Clients verify authority, name and usage, never the
   address.

## 10. Tests

| Level | Content |
|---|---|
| Unit | Every package. `masterkey`, `seal`, `state`, `config` and `pki` with at least 90 % line coverage |
| Known answers | Fixed vectors for key ID, node key, blob and text form, so that a format change cannot pass unnoticed |
| Fuzzing | Blob, key text, configuration, requests of the control API |
| Model | Random sequences of unlock, repeated unlock, rescue, lock, restart, separation, reconnection and requests in flight. Invariant: if the last command is a `lock` and at least one running instance still knows it, no instance holds the key after all are connected and have polled. After that all pairs and states are equal. Condition: the clocks agree on the order of the commands (5.1) |
| Integration | Several instances with real TLS on loopback: copy, spreading of a lock, a lock during a running `unlock` and `rescue`, rolling restart, wrong usage, wrong authority, intermediate certificate, expired and unlisted certificates, rescue from an empty cluster, a lock that a rescue finds only later, a wrong clock, limits of connections, a log that nobody reads |
| Protocol | The KMS client that Talos uses and its name resolution: first instance closed, silent or with an outdated inventory, second healthy. DNS server that never answers |
| Files for the operator | The example in `docs/talos.md` is the output of `talos config`. The manifests can be rendered. Every alert rule fires, and uses only metrics that exist |

There is no automated test with a real Talos node yet, see 12.

All tests run with the race detector. A failing test fails the build.

## 11. Repository, CI and releases

| Topic | Rule |
|---|---|
| Changes | Pull requests only, required checks, linear history |
| Lint | `gofmt`, `go vet`, `golangci-lint`, workflow linter |
| Licences | `THIRD_PARTY_LICENSES` contains the licences of everything in the binaries and the image, and accompanies both. A check compares it with the dependencies |
| Security checks | `govulncheck`, static analysis, secret scanning, dependency review, image scan. On pull requests and weekly |
| Dependencies | Automated pull requests, grouped, with a waiting time for new releases |
| Workflows | Actions pinned by commit hash, minimal token permissions, no secrets in pull request runs |
| Image | `akeru` only. From `scratch`, non-root, read-only root file system, amd64 and arm64 |
| Binaries | `akeructl` for Linux and macOS, amd64 and arm64, with checksums |
| Release | From a tag. Reproducible build, SBOM, keyless signature and provenance |
| Versioning | Semantic versioning. Blob, key text and control API carry their own version |
| Documents | `README`, `SECURITY` with a private reporting channel, `CONTRIBUTING`, `docs/talos.md`, `docs/operations.md`, this design |

## 12. Later

**End to end tests.** Talos in virtual machines with Secure Boot and a software TPM, in the oldest and the newest
supported version: install, reboot, power cut, power cut of all nodes and rescue, lock, other network, key
replacement. Runs locally or on a schedule.

**Location binding.** An external beacon confirms the public source address of an instance, and an instance without a
recent confirmation drops its key (T9). Not part of the first release. All instances behind one uplink lose the
confirmation at the same time, so an outage longer than the tolerated age withdraws the key from the whole location, and
a restarted instance cannot hold the key during any outage. That contradicts G2 and needs a design of its own.

## 13. Alternatives considered

| Alternative | Reason against it |
|---|---|
| TPM only | A complete stolen node opens its own volumes |
| Upstream example server | Meant as a reference: key in a file, no roles, no inventory |
| Vault or OpenBao with an adapter | Good audit and policy, but has to be unsealed itself and is far larger than the problem |
| Tang with an adapter | Small and proven, but its key is on disk, and there is no identity per node |
| Verifying the Talos certificate of the requester | A process that holds the address can relay the check to a real node, and whoever has the contents of `STATE` can obtain such a certificate. A worker has none until a control plane node is unlocked, so it would add an order to every recovery |
| Talos API with a reader role | Would show which image runs, but gives a pod access to logs and processes of all nodes |
| Secret sharing between nodes | Whoever takes all nodes takes all shares |
| Two keys per instance for rotation | More state in the core. A second deployment does the same without code |
| Counter instead of time as epoch | After restarts an older unlock can have a higher counter than a newer lock |
| Lock stored on disk | Closes the limit in 5.3, but needs a volume and a rule for its loss |
