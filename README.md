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
| `BILIBI_CLAMAV_ADDRESS` | Where clamd listens on this machine: `unix:<socket file>`, or `tcp:<loopback address>:<port>` for a clamd in a local container. Example: `unix:/run/clamav/clamd.ctl` (Debian, Ubuntu and Arch), `tcp:127.0.0.1:3310` or `tcp:[::1]:3310`. Unset means no scanning. | unset |
| `BILIBI_CLAMAV_MAX_BYTES` | The largest file sent to clamd, in bytes. Keep it at or below all three of clamd's own limits: `StreamMaxLength`, `MaxFileSize` and `MaxScanSize` (see below). | `26214400` (25 MiB, the `StreamMaxLength` and `MaxFileSize` the Debian and Ubuntu packages set) |

A value that is set but wrong, such as `BILIBI_CLAMAV_ADDRESS=/run/clamav/clamd.ctl` without `unix:`, stops Bilibi from starting with a message that says what to fix, so a typo never quietly turns scanning off.

**The address must be on the same machine.** A `tcp:` address is accepted only when it is a loopback address written as numbers (`127.0.0.1`, or `[::1]`). Any other address, and any host name such as `localhost` or `clamd.internal`, stops Bilibi from starting, because clamd has no password and no encryption, so the file bytes would cross the network unprotected. A clamd on another machine would need an encrypted connection through Bilibi's Integration module (`base/integration`); that is a possible later option.

**Keep `BILIBI_CLAMAV_MAX_BYTES` at or below clamd's three size limits**, because each one fails differently when a file is larger than it:

- Above `StreamMaxLength`, clamd refuses the file, so the scan fails every time.
- Above `MaxFileSize` or `MaxScanSize`, clamd skips the file and still answers `OK` (unless its `AlertExceedsMax` setting is on), so a file that was never scanned would be recorded as clean.

A file larger than `BILIBI_CLAMAV_MAX_BYTES` is never sent to clamd. Under the Media setting `media.scan.policy`, it is stored unscanned with `when_available` (the default) and refused as failed with `required`. An ordinary upload is at most `media.max_bytes` (10 MiB by default), so with the defaults it is always scanned. A resumable upload can be larger: its limit is `media.max_bytes` too, but never below 64 MiB and at most 512 MiB. So with the defaults, a resumable upload between 25 MiB and 64 MiB is stored unscanned, or refused as failed with `required`. To scan those files too, raise clamd's three limits and `BILIBI_CLAMAV_MAX_BYTES` to the resumable limit.

There is no timeout setting here, because Media already has one: `media.scan.timeout_seconds` (60 by default) says how long one scan may take. After that, Bilibi stops the scan and tries the file again later. Raise it if clamd needs longer for your largest files.

## Licence

The code in this repository is MIT licensed ([`LICENSE`](LICENSE)). ClamAV itself stays under GPL-2.0 and is installed separately; see [`NOTICE`](NOTICE).

## Working on this Extension

The repository builds only when mounted in a Bilibi Platform checkout at `apps/extensions/clamav`. It has one module, and the walkthroughs that prove it:

- [`scanner/`](scanner/README.md): the scanner (module `clamav/scanner`) and how it speaks to clamd.
- [`fixtures/walkthrough/`](fixtures/walkthrough/README.md): the two walkthroughs, one against a stand-in clamd and one against a real clamd.

CI (`.github/workflows/ci.yml`) mounts this repository in the Bilibi revision named in `.github/bilibi-revision`, runs the Platform gates (`scripts/domain-ci.sh`), then runs the stand-in clamd walkthrough.

## Where to go next

- [Install ClamAV for Bilibi](docs/install.md)
- [How the scanner talks to clamd](scanner/README.md)
- [ClamAV documentation](https://docs.clamav.net)

## Rerunning failed PR jobs

The author of an open pull request can comment `/rerun-failed RUN_ID`, replacing
`RUN_ID` with the number in the failed workflow run's URL. The run must be a
pull-request workflow for the PR's current head; GitHub limits reruns to 30 days.
The command reruns the failed jobs and their dependent jobs.
