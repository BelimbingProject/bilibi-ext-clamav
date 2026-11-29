# Scanner (`clamav/scanner`)

This module is the ClamAV scanner for Bilibi Media: it sends each stored file to clamd and turns the answer into a verdict that Media records. It fills the scanner slot described in "The scanner seam" of `apps/base/media/README.md` in the Platform.

## How it plugs in

The module declares one dependency, `base/media`, and one service, `clamav/scanner.binding`. When Bilibi starts, the service factory reads the environment ([settings in the README](../README.md#settings)):

- `BILIBI_CLAMAV_ADDRESS` unset: nothing is bound, the service value is `Binding::Off`, and the log says scanning is off.
- set and valid: the factory builds a `Clamd` scanner and calls `Media::bind_scanner` once. The service value is `Binding::Bound(address)`. A thread of its own then asks clamd for its version, so a slow or missing clamd never holds up the start, and the log says whether clamd answered.
- set but wrong: the factory refuses, and Bilibi does not start, with a message naming the variable and the expected form.

We use environment variables rather than Platform settings because the factory runs once at start without a database connection, and whether a scanner is bound is decided right then: Media starts every new file as pending only while one is bound.

## What it sends to clamd

For each file, the scanner opens two short connections to the configured address, which is always on the same machine: a Unix socket file, or a loopback TCP port such as `127.0.0.1:3310`. `Address::parse` refuses every other TCP address and every host name, because clamd has no encryption and the file bytes would cross the network unprotected.

1. `zVERSION`, to learn the engine and signature version, such as `ClamAV 1.5.5/28191/Sun Nov 22 06:27:13 2026`. Media keeps it with the verdict, so each verdict names the signatures that made it. Media keeps at most 64 characters. A reply that does not start with `ClamAV ` is not clamd's, so the scanner stops there and sends no file.
2. `zINSTREAM`, then the file in chunks of up to 64 KiB, each one prefixed with its length as 4 big-endian bytes, then a zero length to end the stream.

Then it maps the reply from clamd. Only these exact forms count as an answer:

| clamd reply | Verdict |
| --- | --- |
| exactly `stream: OK` | `Clean` |
| `stream: <signature> FOUND` | `Infected { signature }` |
| `INSTREAM size limit exceeded. ERROR` | `Unavailable`, and a warning (once) to lower `BILIBI_CLAMAV_MAX_BYTES` |
| any other `… ERROR` | `Unavailable` |
| any other text, such as a bare `OK` or `x: OK`, or a closed connection | `Unavailable` |
| cannot connect | `Unavailable` |

`Unavailable` makes Media try the file again later, so a clamd outage never makes a file readable.

## Timeouts

The scanner has no scan timeout of its own. Media cuts `scan` off after its setting `media.scan.timeout_seconds` (60 by default) and tries the file again later, exactly as for `Unavailable`. So a clamd that accepts the file and then never answers is handled by Media, and the scanner logs that clamd stopped answering (see Logging).

Two short, fixed limits remain, and neither is a setting:

- Opening the socket may take 5 seconds. After that the scan is `Unavailable`.
- The version check at start may take 10 seconds, so its thread always ends.

## Sizes

The scanner reports `max_bytes` from `BILIBI_CLAMAV_MAX_BYTES`, so Media never sends a larger file; if one arrives anyway, the scanner answers `Unavailable` without sending it. Keep that value at or below clamd's `StreamMaxLength`, `MaxFileSize` and `MaxScanSize`: clamd skips a file larger than the last two and still answers `stream: OK` ([README](../README.md#settings)).

The scanner gets only the bytes, their detected type and their size from Media, never the file name, the uploader or the record, and it sends clamd only the bytes.

## Logging

Media retries every pending file, so the scanner logs an outage once and not once per retry:

| Line | When | How often |
| --- | --- | --- |
| `ClamAV scanner bound …` (clamd answers, or is not reachable yet), or `ClamAV scanning is off …` | Bilibi starts | once |
| `clamd … stopped answering (…)` | clamd cannot be reached, closes without a reply, answers `VERSION` with text that is not clamd's, or gives no answer before Media cuts the scan off | once, when the outage starts |
| `clamd … answers again.` | the next scan that gets a reply | once, when the outage ends |
| `clamd … refused a …-byte file as larger than its StreamMaxLength` | clamd answers `INSTREAM size limit exceeded. ERROR` | once, until Bilibi restarts |
| `clamd … answered a scan with an error: …` | any other `… ERROR` reply, or a reply that is not in clamd's form | every time, because it can be about one file |

Warnings go through the Platform `server_log!`, so they also appear wherever the server collects its warnings.

## No ClamAV code here

`src/clamd.rs` is written from the public [clamd protocol documentation](https://docs.clamav.net/manual/Usage/Scanning.html#clamd). It does not link libclamav and holds no ClamAV source, so this module stays MIT licensed while ClamAV stays GPL-2.0 ([`NOTICE`](../NOTICE)).

## Proof

[`fixtures/walkthrough`](../fixtures/walkthrough/README.md): `protocol` checks every row of the reply table above against a stand-in clamd, and that the size-limit and stopped-answering lines are logged once, and `media` runs the whole path from upload to quarantine against a real clamd.
