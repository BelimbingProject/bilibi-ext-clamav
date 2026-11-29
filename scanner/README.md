# Scanner (`clamav/scanner`)

This module is the ClamAV scanner for Bilibi Media: it sends each stored file to clamd and turns the answer into a verdict that Media records. It fills the scanner slot described in "The scanner seam" of `apps/base/media/README.md` in the Platform.

## How it plugs in

The module declares one dependency, `base/media`, and one service, `clamav/scanner.binding`. When Bilibi starts, the service factory reads the environment ([settings in the README](../README.md#settings)):

- `BILIBI_CLAMAV_ADDRESS` unset: nothing is bound, the service value is `Binding::Off`, and the log says scanning is off.
- set and valid: the factory builds a `Clamd` scanner and calls `Media::bind_scanner` once. The service value is `Binding::Bound(address)`. A thread of its own then asks clamd for its version, so a slow or missing clamd never holds up the start, and the log says whether clamd answered.
- set but wrong: the factory refuses, and Bilibi does not start, with a message naming the variable and the expected form.

We use environment variables rather than Platform settings because the factory runs once at start without a database connection, and whether a scanner is bound is decided right then: Media starts every new file as pending only while one is bound.

## What it sends to clamd

For each file, the scanner opens two short connections to the configured address, a Unix socket or TCP:

1. `zVERSION`, to learn the engine and signature version, such as `ClamAV 1.5.5/28191/Sun Nov 22 06:27:13 2026`. Media keeps it with the verdict, so each verdict names the signatures that made it. Media keeps at most 64 characters.
2. `zINSTREAM`, then the file in chunks of up to 64 KiB, each one prefixed with its length as 4 big-endian bytes, then a zero length to end the stream.

Then it maps the reply from clamd:

| clamd reply | Verdict |
| --- | --- |
| `stream: OK` | `Clean` |
| `stream: <signature> FOUND` | `Infected { signature }` |
| `INSTREAM size limit exceeded. ERROR` | `Unavailable`, and a warning (once) to lower `BILIBI_CLAMAV_MAX_BYTES` |
| any other `… ERROR`, a reply that is not clamd's, no reply | `Unavailable` |
| cannot connect, or no answer within `BILIBI_CLAMAV_TIMEOUT_SECONDS` | `Unavailable` |

`Unavailable` makes Media try the file again later, so a clamd outage never makes a file readable. The scanner reports `max_bytes` from `BILIBI_CLAMAV_MAX_BYTES`, so Media never sends a larger file; if one arrives anyway, the scanner answers `Unavailable` without sending it.

The scanner gets only the bytes, their detected type and their size from Media, never the file name, the uploader or the record, and it sends clamd only the bytes.

## Logging

The log gets one plain line when the scanner is bound, when clamd stops answering, and when it answers again, rather than one line per retry, because Media retries every pending file. Warnings go through the Platform `server_log!`, so they also appear wherever the server collects its warnings.

## No ClamAV code here

`src/clamd.rs` is written from the public [clamd protocol documentation](https://docs.clamav.net/manual/Usage/Scanning.html#clamd). It does not link libclamav and holds no ClamAV source, so this module stays MIT licensed while ClamAV stays GPL-2.0 ([`NOTICE`](../NOTICE)).

## Proof

[`fixtures/walkthrough`](../fixtures/walkthrough/README.md): `protocol` checks every row of the table above against a stand-in clamd, and `media` runs the whole path from upload to quarantine against a real clamd.
