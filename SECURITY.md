# Security

## Reporting a vulnerability

Please report it privately with
[Report a vulnerability](https://github.com/TobiasHofmaenner/akeru/security/advisories/new) on GitHub, not in a public
issue. Useful are the version, the configuration without private data, and the steps that show the problem. Never send a
real master key or private key.

One person maintains this project, so an answer can take some days. A fix is published together with an advisory that
names you, if you want that.

## Supported versions

Only the newest release receives fixes. The project is experimental and has not been audited externally.

## What counts as a vulnerability

Everything that breaks a result that section 3 of [docs/design.md](docs/design.md) promises, while the assumptions of
section 3.3 are true. For example:

- The master key reaches somebody who should not get it, for example the holder of an alarm or rescue certificate, or
  somebody without a certificate. The same for the passphrase of a volume, outside the limit in T4.
- Akeru writes the master key to a disk. The master key or a private key appears in a log, a metric or an error message, or
  a private key is written with permissions wider than 0600.
- An instance hands out the key after it has confirmed a lock. Or it holds the key again after a lock and without an
  `unlock`, outside the limit in section 5.3.
- A certificate that is expired, removed from the configuration, of the wrong kind or from another authority is accepted.
- A node that was removed from the inventory is still answered after the restart of the instances.
- One request, or a connection without a certificate, makes an instance crash or hang.
- A release that does not match the source of its tag.

These are known and described in the design. They are not vulnerabilities, but ideas to improve them are welcome as a
public issue:

- A complete node that is started on its original network unlocks its volume (T5).
- Nodes that are moved without an interruption of power keep their volumes open (T9).
- Root on a node, or whoever holds a peer certificate or the key of the certificate authority, can obtain the master key
  (T7). The same for everyone who can read secrets or start pods in the namespace of Akeru, or read the secrets in etcd.
- The holder of a rescue certificate can pretend to be an instance towards a node (T10).
- With the sealed blob and the address of a listed node, the passphrase of that node can be requested (T4). With
  `lockToState: true` it does not open the volume.
- The holder of an alarm or admin certificate can stop all unlocking (T6).
- A flood of connections from very many addresses can exhaust the instances (T4). One address cannot do that: every port
  accepts only 8 connections from it.
- Copies of key material can remain in the memory of the process after it was overwritten, also after a lock (section 7).

## Verifying a release

The end of [docs/operations.md](docs/operations.md) shows how to verify the signatures and the provenance of the binaries
and of the image, and how to build the binaries again.
