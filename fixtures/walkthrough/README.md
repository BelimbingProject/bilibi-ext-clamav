# ClamAV walkthroughs

These two programs prove the scanner works: one against a stand-in clamd, one against a real clamd inside Bilibi. Each check prints `PASS` or `FAIL`, and the program exits with an error when any check fails. Run them from the Platform checkout where this repository is mounted at `apps/extensions/clamav`.

Bilibi has no unit tests (see the Platform `AGENTS.md`), so these walkthroughs are where the scanner is tested.

## `protocol`: a stand-in clamd

This one needs no database and no ClamAV, so CI runs it on every pull request:

```sh
cargo run -p bilibi-clamav-walkthrough -- protocol
```

It starts a small server that speaks the clamd protocol, on a Unix socket and on a loopback TCP port, and checks that:

- a clean file is `Clean`, and the EICAR test file is `Infected` with the signature name clamd gave;
- a 300 KiB file arrives whole, in several size-prefixed chunks;
- the version is the `VERSION` answer, and "unknown" before clamd answered;
- an `ERROR` reply and a clamd that is not running are both `Unavailable`;
- a file past clamd's size limit is `Unavailable`, and the server log says once that clamd refused it, also after a second such file;
- a reply that is not in clamd's exact form is `Unavailable` too: another server's text, a bare `OK`, `x: OK`, `1: stream: OK`, and a `FOUND` with no signature name;
- a server whose `VERSION` answer is not clamd's is `Unavailable`, and the file is never sent to it;
- a clamd that never answers gives no verdict, so the scan is cut off from outside, the way Media does after `media.scan.timeout_seconds`, and the server log says once that clamd stopped answering, also after a second cut-off scan;
- a file larger than `max_bytes` is never sent;
- `unix:` and loopback `tcp:` addresses are accepted, and wrong ones are refused, including another machine (`tcp:10.0.0.5:3310`) and host names (`tcp:localhost:3310`);
- the default size limit is 25 MiB.

## `media`: a real clamd inside Bilibi

This one runs the whole path: Bilibi starts and binds the scanner from `BILIBI_CLAMAV_ADDRESS`, a clean note and the EICAR test file are stored and both start pending and unreadable, Queue runs the Media scan job, the note becomes clean and its link serves it, and the EICAR file becomes infected, is refused, and is listed in quarantine with the `clamav` scanner, the clamd version and the signature name.

You need a running clamd ([install guide](../../docs/install.md)) and an empty PostgreSQL 18 database that you can throw away:

```sh
BILIBI_CLAMAV_WALKTHROUGH=disposable \
BILIBI_CLAMAV_WALKTHROUGH_ROOT=/absolute/scratch/folder \
BILIBI_CLAMAV_ADDRESS=unix:/run/clamav/clamd.ctl \
BILIBI_MEDIA_SIGNING_KEY=$(openssl rand -hex 32) \
DATABASE_URL=postgres://user@localhost/an_empty_database \
cargo run -p bilibi-clamav-walkthrough -- media
```

`BILIBI_CLAMAV_WALKTHROUGH_ROOT` is a folder for the stored files. **It migrates the database and installs Bilibi's walkthrough fixture accounts**, so never point it at a real installation.

> [!TIP]
> Without ClamAV on your machine, the official ClamAV container image works too. It downloads the signatures when it starts, which takes a few minutes, and needs about 1.5 GB of memory:
>
> ```sh
> docker run -d --name clamd -p 127.0.0.1:3310:3310 clamav/clamav:stable
> ```
>
> Then use `BILIBI_CLAMAV_ADDRESS=tcp:127.0.0.1:3310`, and remove the container afterwards with `docker rm -f clamd`.
