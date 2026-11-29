# ClamAV scanning for Bilibi

This Bilibi Extension checks every file people upload to Bilibi for viruses and other malware, using ClamAV®, and Bilibi then keeps any infected file away from everyone.

ClamAV is an open-source antivirus engine made by Cisco Systems, Inc. and licensed under the GNU General Public License, version 2 (GPL-2.0). See [clamav.net](https://www.clamav.net) and the [ClamAV licence](https://github.com/Cisco-Talos/clamav/blob/main/COPYING.txt). **ClamAV is not included in this Extension, not linked into it and not changed by it.** You install ClamAV yourself from your Linux distribution, and this Extension talks to the ClamAV daemon (clamd) over its socket, the way any ClamAV client program does. The virus signatures come from the official ClamAV databases, which the ClamAV `freshclam` tool downloads under the terms Cisco publishes for them. See [`NOTICE`](NOTICE).

## What happens to an uploaded file

Say someone attaches `invoice.pdf` to an order. Bilibi stores the file as **pending**, and nobody can open it yet. A background job then sends the bytes to clamd and records the answer:

| clamd answers | The file becomes | Who can open it |
| --- | --- | --- |
| `OK` | clean | everyone allowed to see the order |
| `<signature name> FOUND`, such as `Eicar-Test-Signature` | infected (quarantined) | nobody; the uploader and the quarantine managers get a notice |
| an error, no answer in time, or clamd is not running | still pending, and the job tries again | nobody |

Notice what this Extension does **not** do: it does not decide who may open a file, keep the quarantine list or send the notices. Bilibi's Media module does all of that, the same way for every scanner (see "Malware scanning and quarantine" in `apps/base/media/README.md` of the Platform). This Extension only answers one question for each file: clean, infected, or "ask again later".

When clamd stays unreachable, Bilibi tries a file eight times over about eight minutes and then marks it **failed**. A quarantine manager can scan it again from **Administration › System › Quarantined Files** once clamd is back.

## Install it

1. Install ClamAV and turn it on: [the install guide](docs/install.md) shows the commands, how to check it with the EICAR test file, and how much memory ClamAV needs (about 1 to 1.5 GB).
2. Add this Extension to your Bilibi application. In a Bilibi Platform checkout, mount it at `apps/extensions/clamav`:

   ```sh
   git clone https://github.com/BelimbingProject/bilibi-ext-clamav apps/extensions/clamav
   python3 scripts/discover-modules.py
   ```

3. Tell Bilibi where clamd listens, in the server environment, then restart Bilibi:

   ```sh
   BILIBI_CLAMAV_ADDRESS=unix:/run/clamav/clamd.ctl
   ```

**Scanning starts only when `BILIBI_CLAMAV_ADDRESS` is set.** Mounting the Extension alone changes nothing, so you can build and test an application without ClamAV. At start, Bilibi writes one plain line to its log saying either that scanning is off, that clamd answered (with its version), or that clamd is not reachable yet.

## Settings

Set these in the environment of the Bilibi server process, such as the instance `env` file. They are read once, when Bilibi starts.

| Variable | What it does | Default |
| --- | --- | --- |
| `BILIBI_CLAMAV_ADDRESS` | Where clamd listens: `unix:<socket file>` or `tcp:<host>:<port>`. Example: `unix:/run/clamav/clamd.ctl` (Debian, Ubuntu and Arch) or `tcp:127.0.0.1:3310`. Unset means no scanning. | unset |
| `BILIBI_CLAMAV_MAX_BYTES` | The largest file sent to clamd, in bytes. Keep it at or below clamd's own `StreamMaxLength`, or every larger file fails. | `26214400` (25 MiB, the `StreamMaxLength` the Debian and Ubuntu packages set) |
| `BILIBI_CLAMAV_TIMEOUT_SECONDS` | How long one scan may take before Bilibi tries the file again later, in seconds (1 to 600). Keep it a little below the Media setting `media.scan.timeout_seconds` (60 by default). | `55` |

A value that is set but wrong, such as `BILIBI_CLAMAV_ADDRESS=/run/clamav/clamd.ctl` without `unix:`, stops Bilibi from starting with a message that says what to fix, so a typo never quietly turns scanning off.

A file larger than `BILIBI_CLAMAV_MAX_BYTES` is never sent to clamd. Under the Media setting `media.scan.policy`, it is stored unscanned with `when_available` (the default) and refused as failed with `required`. Bilibi itself accepts uploads up to `media.max_bytes` (10 MiB by default), so with the defaults every upload is scanned.

## Using a clamd on another machine

clamd listens on a local socket by default, which only programs on the same machine can reach. To share one clamd between servers, turn on its `TCPSocket` and `TCPAddr` settings and set `BILIBI_CLAMAV_ADDRESS=tcp:<host>:3310`. clamd has no password or encryption, so keep its TCP port on a private network that only your Bilibi servers can reach.

## Licence

The code in this repository is MIT licensed ([`LICENSE`](LICENSE)). ClamAV itself stays under GPL-2.0 and is installed separately; see [`NOTICE`](NOTICE).

## Working on this Extension

The repository builds only when mounted in a Bilibi Platform checkout at `apps/extensions/clamav`. It has one module:

- [`scanner/`](scanner/README.md): the scanner (module `clamav/scanner`) and how it speaks to clamd.
- [`fixtures/walkthrough/`](fixtures/walkthrough/README.md): the two walkthroughs that prove it, one against a stand-in clamd and one against a real clamd.

CI (`.github/workflows/ci.yml`) mounts this repository in the Bilibi revision named in `.github/bilibi-revision`, runs the Platform gates (`scripts/domain-ci.sh`), then runs the stand-in clamd walkthrough.

## Where to go next

- [Install ClamAV for Bilibi](docs/install.md)
- [How the scanner talks to clamd](scanner/README.md)
- [ClamAV documentation](https://docs.clamav.net)
