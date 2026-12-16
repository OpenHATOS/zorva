# Contributing to Zorva

Thank you for your interest in Zorva. This guide tells you how to make a
change that the project can accept. It applies to people and to AI agents.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). To report a
security problem, do not open an issue. Follow [SECURITY.md](SECURITY.md).

## Before you start

1. Read [docs/MISSION.md](docs/MISSION.md). It gives the purpose of Zorva
   and the principles that each design decision must follow.
2. Read [AGENTS.md](AGENTS.md). It gives the rules that are easy to break
   by accident, the repository layout, and the documentation rules. These
   rules apply to human contributors too.
3. For a large change, write a proposal first (see
   [Design documents](#design-documents)).

If a task conflicts with the mission or the rules, stop and ask in an
issue.

## The rules that matter most

These are short versions. The full text is in [AGENTS.md](AGENTS.md).

1. **The client works without the server.** A client feature must not
   need enrolment, a network connection or a running server when it can
   work locally.
2. **License boundary.** Client code is MIT OR Apache-2.0. Server code is
   AGPL-3.0-only. Client code never depends on server code. Shared code
   goes in `client/`.
3. **No hosted-only features.** The self-hosted server is the real product.
4. **Transparent to the device user.** No hidden monitoring.
5. **Small administrators first.** Good defaults over expert options.

## Repository layout

| Folder | Contents | License |
|--------|----------|---------|
| `client/` | Rust Cargo workspace: agent, local tools, shared crates | MIT OR Apache-2.0 |
| `server/` | Rust Cargo workspace: management server | AGPL-3.0-only |
| `web/` | Documentation website (Astro Starlight) | Content CC BY 4.0, code MIT |
| `docs/` | Mission and design document templates | Same as the repository |

When you add a dependency, make sure that its license is compatible with
the zone it goes into.

## Set up and test

### Documentation website

You need Node.js 24.

```bash
cd web
npm ci
npm run dev      # local server at http://localhost:4321/zorva/
npm run build    # this must pass before you commit
```

### Local CI

Install [just](https://github.com/casey/just), actionlint and zizmor.
Run `just ci` from the repository root. It checks the workflows and
builds the documentation. You can run these checks separately with
`just workflows` and `just docs`.

### External analysis

The [External analysis workflow](https://github.com/OpenHATOS/zorva/actions/workflows/external-analysis.yml)
runs SonarQube Cloud and Snyk from `main`. Set repository secrets before
adding the variables that enable each scan.

- For SonarQube Cloud, set the `SONAR_TOKEN` secret and the
  `SONAR_ORGANIZATION` and `SONAR_PROJECT_KEY` variables for the Zorva
  project.
- For Snyk, set the `SNYK_TOKEN` secret and the `SNYK_ORG` variable. Use
  an organization with Snyk Code and Cargo SBOM scanning enabled.

A push to `main` starts each scan when its project or organization
variable is set. Start the workflow manually on `main` to check both
service configurations. The Snyk job checks application code, npm
lockfiles, Cargo SBOMs and the rendered Helm chart.

### Rust workspaces

To validate synthetic fleet events against the public OCSF 1.4 validator, run:

```sh
cd server
cargo test -p zorva-server --lib synthetic_fleet_events_pass_official_ocsf_validation -- --ignored
```

The test sends only synthetic events to `schema.ocsf.io`. It requires network
access and is excluded from the normal offline test suite.

On a system with RPM installed, compare the advisory version ordering with RPM:

```sh
cd client
cargo test -p zorva-core --lib evr_order_agrees_with_system_rpm -- --ignored
```

Use Linux and install Rust through rustup. The root
`rust-toolchain.toml` pins the development toolchain. Install
`cargo-nextest`, `cargo-deny`, `cargo-audit` and `cargo-vet`.

```bash
just rust client
just rust-msrv client
just rust-security client
just license-boundary
```

Use `server` in the first three commands for the server workspace. The
minimum-version check installs and tests with the highest declared
minimum Rust version among the workspace members. Each workspace has a
lockfile, `deny.toml` and `supply-chain/config.toml`. The dependency check
rejects server crates in the client dependency graph.

The PostgreSQL integration suite needs `psql` and a disposable database whose
user can create and drop schemas. From the repository root, run:

```bash
ZORVA_TEST_DATABASE_URL=postgres://USER:PASSWORD@127.0.0.1:5432/TEST_DATABASE scripts/test-server-postgres.sh
```

The runner executes tests sequentially in separate temporary schemas and
removes each schema after its test. Do not use a production database.

Use Node.js 24 to build the server console:

```bash
npm --prefix server/console ci
npm --prefix server/console run generate
```

### SELinux policy package

The optional policy RPM needs `selinux-policy-devel`, which many hosts do not
install. Build it in a disposable Fedora 45 container from a staged copy of the
spec, the policy sources, and both license files:

```bash
set -euo pipefail
stage="$(mktemp -d)"
mkdir -p "$stage/client/deploy/rpm"
cp client/deploy/rpm/zorva-agent-selinux.spec "$stage/client/deploy/rpm/"
cp -r client/deploy/selinux "$stage/client/deploy/"
cp client/LICENSE-MIT client/LICENSE-APACHE "$stage/client/"
mkdir -p "$stage/out"
podman run --rm -v "$stage:/src:ro,z" -v "$stage/out:/out:z" fedora:45 bash -lc '
  dnf -y -q install make rpm-build selinux-policy-devel gzip tar diffutils
  rpmbuild -bb /src/client/deploy/rpm/zorva-agent-selinux.spec \
    --define "_topdir /tmp/top" --define "_rpmdir /out" \
    --define "debug_package %{nil}" --define "zorva_version 0.2.0" \
    --define "zorva_workspace /src/client" \
    --define "zorva_binaries /nonexistent"'
rpm -qpl "$stage/out/noarch/"*.rpm
rm -rf "$stage"
```

The package must list `mdm_serviced.pp` and both licenses.

### Device management VM test

Run `just vm-mdm` on Linux with QEMU/KVM, OpenSSH, curl, jq, and either
xorriso or genisoimage. Install OpenSSL for the HTTPS test certificates.
The harness builds the binaries from the two
workspaces and uses disposable Fedora Cloud VM overlays. Set
`FEDORA_BASE_IMAGE` to use a local Fedora 45 Cloud Base QCOW2 image.

Set `E2E_SSH_ATTEMPTS` to increase the boot wait on a busy VM host. The
default is 90 attempts with a two-second pause between attempts. Set
`E2E_API_READY_ATTEMPTS` to give initial PostgreSQL migrations more time.
The default is 30 attempts, one second apart. Set `KEEP_E2E_ARTIFACTS=1` to retain the logs. On failure, look for
`client-failure.log` in the artifact directory for the agent service state,
socket status, and journal. A failed post-restore sync or protection
status request also records its first failure in `first-ipc-failure.log`.
The `server-failure.log` file records server service state, the HTTPS
listener, and recent journal entries.

Run `just vm-eep` for the inherited protection suite. It uses a separate
Fedora guest and requires KVM and genisoimage. Set `FEDORA_IMAGE_PATH` to
reuse the same Fedora image file.

Run `just vm-selinux-audit` to collect SELinux denials for the agent. This
mode loads the inherited agent policy in the disposable Fedora client and
checks that the agent enters `mdm_serviced_t`. The guest stays enforcing
with the agent domain in permissive mode. The harness keeps the audit
events in `selinux-avc.log` in its printed artifact directory.

## Dependency updates

Renovate (see `renovate.json`) opens pull requests for npm, Cargo and
GitHub Actions updates. It does not update the frozen source trees under
`import/`. The CI workflow must pass before a merge.

- Minor and patch updates of npm packages, Cargo crates and GitHub Actions
  merge automatically once the CI checks pass. A broken action update fails
  the CI checks, so it does not merge.
- Major updates wait for a maintainer review.
- New releases wait three days before Renovate proposes them.

## Rust releases

[Release-plz](https://release-plz.dev/docs/github/quickstart) can prepare
release PRs for the client and server workspaces. That job is removed while
the temporary direct-to-`main` workflow in `AGENTS.md` is in effect. Do not
open release branches or PRs during this period. Package tags have the form
`<package>-v<version>`.

The release PR job requires a GitHub App with write access to contents and
pull requests, the Actions variable `RELEASE_APP_CLIENT_ID`, and the Actions
secret `RELEASE_APP_PRIVATE_KEY`. Restore that job only after the temporary git workflow is removed.

The first version of each crate needs an initial manual publish on
crates.io. After that publish, add `OpenHATOS/zorva` as the trusted
publisher and set its workflow to `release-plz.yml`.

For the first publish, use a checkout of the tested source. Set
`publish = ["crates-io"]` in each unified crate manifest in that checkout,
replacing `publish.workspace = true`. Publish in dependency order.

1. Publish `zorva-core`.
2. Publish `zorva-ipc`, `zorva-server`, and `zorva-relay`.
3. Publish `zorva-protect`, `zorva-cli`, and `zorva`.
4. Publish `zorva-mesh`.
5. Publish `zorva-agent`.

The EEP compatibility crates stay private. Publication is enabled for the
nine unified crates individually. The workspace defaults keep the
compatibility crates private.
When changing a unified crate's version, update the minimum version of every
local unified-crate dependency on it. Run
`python3 scripts/check-release-dependencies.py` to check both workspaces.
The check prevents a package from allowing an older published dependency when
the source may use APIs added in the new version. It does not replace package
verification or a trusted-publishing test.
Before publishing a new crate version, add a `CHANGELOG.md` in that crate's
directory with a section for the new version and its changes. Release-plz
uses the crate's changelog for its GitHub release body; the repository root
changelog is not used for this. The current crate directories do not yet have
these changelogs, so the dry run reports that their release bodies would be
empty. Review the release notes and dry-run output before pushing a version
change to `main`.
Publication is enabled on `main`. A push to `main` can publish eligible
packages and create releases after CI passes for that
commit. The workflow stops if `main` moves, CI fails, or CI has not passed
within 30 minutes. A manual workflow run is still a dry run. The workflow
processes the client workspace before the server workspace so that shared
client crates can be published first. Release runs are serialized to avoid
concurrent publication attempts.

Use **Run workflow** on `main` in the [Release-plz workflow](https://github.com/OpenHATOS/zorva/actions/workflows/release-plz.yml)
for a dry run. This checks eligible packages without creating a PR, tag, or
release. The dry run also requests a temporary trusted-publishing token, then
the authentication action revokes it. A successful token exchange does not
prove that every crate has the correct publisher settings. A workspace with no
publishable packages is skipped. Review the log for skipped workspaces or
packages.

## Keep the documentation current

For each code change, find out if the documentation must change too.

- **Website (`web/`):** if users or administrators see or do something
  different, update the pages in `web/src/content/docs/` in the same
  change.
- **Wiki:** if a PRD, RFC, ADR or research page must change, list the
  changes in a `## Wiki changes` section of the pull request body. Apply
  them right after the merge. If no wiki change is necessary, write "None".

## Design documents

PRDs, RFCs, ADRs and research reports live in the
[project wiki](https://github.com/OpenHATOS/zorva/wiki), not in this
repository.

1. Copy the template from [docs/templates/](docs/templates/README.md).
2. Use the next free number for that document type.
3. Add the document to its index page in the wiki.

The writing rules are in [AGENTS.md](AGENTS.md):

- BCP 14 keywords (RFC 2119 and RFC 8174)
- EARS syntax for requirements, with SHALL for mandatory requirements
- ASD-STE100 Simplified Technical English for all other text

## Commits and pull requests

- During early development, maintainers commit directly to `main`. When
  the project moves to pull requests, this section will change.
- Write commit messages in the imperative mood, for example "Add the
  policy schema crate".
- Keep each change small and about one topic.
- Say which mission principle a design trade-off favours.

## Get help

Open an [issue](https://github.com/OpenHATOS/zorva/issues) with your
question or idea.
