# Contributing

Thank you for your interest. For anything larger than a small fix, please open an issue first. Akeru has to stay small
enough to be reviewed completely by one person, so a useful function can still be refused. Please report vulnerabilities
privately, see [SECURITY.md](SECURITY.md).

## Rules

- [docs/design.md](docs/design.md) is the reference. A change of behaviour changes the design in the same pull request.
- Direct dependencies are limited to the ones that section 9 of the design lists, and `.golangci.yml` enforces this. A new
  one needs a reason in the pull request. All cryptography comes from the standard library.
- Errors, logs and metrics never contain key material.
- Tests cover the failures too, and they do not depend on time or on fixed ports. A failing test is never skipped.
- Examples use the addresses 192.0.2.0/24 and 2001:db8::/32, and names under `.example` or as in the design.
- After a change of the dependencies, run `scripts/licenses.sh > THIRD_PARTY_LICENSES`. Dependabot does not do that, so its
  pull requests for Go modules can need this commit.
- Contributions are under the licence of the project, [Apache-2.0](LICENSE). A sign-off is not needed.

## Building and testing

You need Go 1.27.

```console
$ go build ./cmd/akeructl
$ go test -race ./...
$ scripts/check.sh              # everything that CI checks
$ scripts/check.sh tests lint   # only these steps
```

The complete script also needs a C compiler, [shellcheck](https://www.shellcheck.net/) and Docker. It starts the other
tools with `go tool`, in the versions that the modules in `scripts/tools` pin, and installs nothing. `FUZZTIME=5m
scripts/check.sh fuzz` runs the fuzz tests for longer.

## For the maintainer

### Release

1. Check that the last run of the workflows `ci` and `security` on `main` succeeded.
2. Create a tag on `main` and push it, for example `git tag -s v0.2.0 -m v0.2.0` and `git push origin v0.2.0`. A version
   with a suffix such as `v0.2.0-rc.1` becomes a pre-release.
3. The workflow `release` tests the tag, builds the binaries and the image, signs them and creates the release.

After the first release, the package `akeru` has to be made public once, in the settings of the package.

### Settings of the repository

A workflow cannot make these settings. They belong to the protection of the project as much as the workflows do.

| Setting | Value |
|---|---|
| Ruleset for `main` | Pull request required, linear history, no force push, no deletion, no bypass |
| Required checks | `lint`, `tests`, `fuzz`, `build`, `image`, `manifests`, `govulncheck`, `codeql (go)`, `codeql (actions)`, `dependencies`, `image-scan` |
| Ruleset for tags `v*` | Only the maintainer can create them, no update, no deletion |
| Environment `release` | Only for tags `v*` |
| Actions | Only actions pinned by commit hash. Token read-only by default. Workflows of outside contributors need approval |
| Releases | Immutable |
| Security | Private vulnerability reporting, secret scanning with push protection, dependency graph, Dependabot alerts and security updates. Code scanning: advanced setup, not the default one |

With one maintainer, the ruleset for `main` cannot require an approval, because nobody can approve their own pull request.
Require one as soon as there is a second maintainer. GitHub stops scheduled workflows of a repository that had no
activity for 60 days and sends a mail about it. The weekly security checks then have to be enabled again.
