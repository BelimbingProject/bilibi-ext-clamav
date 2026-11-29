# Install ClamAV for Bilibi

This guide sets up ClamAV on the machine that runs Bilibi, so the ClamAV Extension can check every uploaded file. It takes about ten minutes, most of it waiting for the first signature download.

You install two things from your Linux package manager:

- **clamd** (the ClamAV daemon, package `clamav-daemon` on Debian and Ubuntu): it keeps the virus signatures in memory and scans what Bilibi sends it.
- **freshclam**: it downloads the official ClamAV signatures and keeps them up to date, several times a day.

ClamAV is made by Cisco Systems, Inc. and is licensed under GPL-2.0; it is not part of this Extension (see [`NOTICE`](../NOTICE)).

## Before you start: memory

**clamd needs about 1 to 1.5 GB of RAM** for the signatures, on top of what Bilibi uses, because it loads all of them into memory. While it loads new signatures, it can briefly need about twice as much, because it keeps the old set working until the new one is ready. On a small server, check `free -h` first; if memory is tight, add swap or memory, because clamd must run on the same machine as Bilibi (the [README](../README.md#settings) says why).

## 1. Install the packages

On Debian or Ubuntu:

```sh
sudo apt update
sudo apt install clamav-daemon clamav-freshclam
```

On Arch Linux:

```sh
sudo pacman -S clamav
```

For other distributions, see [Installing ClamAV](https://docs.clamav.net/manual/Installing.html) in the ClamAV documentation, and note the path of the clamd socket file it sets up.

## 2. Download the signatures and start both services

freshclam must finish its first download before clamd can start, because clamd refuses to run without signatures.

On Debian or Ubuntu, the packages already turned both services on. Wait for the first download, then make sure clamd is running:

```sh
sudo systemctl enable --now clamav-freshclam
sudo journalctl -u clamav-freshclam -f      # wait for "daily.cvd updated" or "up-to-date", then Ctrl+C
sudo systemctl enable --now clamav-daemon
```

On Arch Linux, run the first download by hand, then turn on both services:

```sh
sudo freshclam
sudo systemctl enable --now clamav-freshclam clamav-daemon
```

clamd takes up to a minute to load the signatures. It is ready when the service shows `active (running)` and its socket file exists:

```sh
sudo systemctl status clamav-daemon --no-pager
ls -l /run/clamav/clamd.ctl
```

## 3. Check ClamAV with the EICAR test file

The EICAR test file is a harmless text file that every antivirus engine reports as a virus, so you can test scanning safely. It is built from two halves here, so this guide itself is not flagged:

```sh
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/eicar.txt
clamdscan --stream ~/eicar.txt
```

clamd should answer with a line ending in `Eicar-Test-Signature FOUND` (newer signature sets may use a name such as `Win.Test.EICAR_HDB-1`). `--stream` sends the bytes over the socket, the same way Bilibi does. Delete the file afterwards with `rm ~/eicar.txt`.

## 4. Point Bilibi at clamd

Add this line to the environment of the Bilibi server, then restart Bilibi. On a server set up with Bilibi's install script, the environment is the `env` file in the instance folder (`/opt/bilibi/<instance>/env`), and the service is `bilibi@<instance>`:

```sh
BILIBI_CLAMAV_ADDRESS=unix:/run/clamav/clamd.ctl
```

```sh
sudo systemctl restart bilibi@<instance>
sudo journalctl -u bilibi@<instance> | grep -i clam
```

You should see `ClamAV scanner bound: clamd at unix:/run/clamav/clamd.ctl answers (ClamAV …)`. If the line says clamd is not reachable instead, see "If something is wrong" below.

**Check the size limits.** The Extension sends files up to 25 MiB, which matches the `StreamMaxLength` and `MaxFileSize` the Debian and Ubuntu packages set. clamd has three limits that matter here, so check all of yours:

```sh
grep -iE 'StreamMaxLength|MaxFileSize|MaxScanSize' /etc/clamav/clamd.conf      # /etc/clamav/clamd.conf on Arch too
```

A limit with no line, or whose line starts with `#`, has the built-in value that `man clamd.conf` gives for your ClamAV version.

`BILIBI_CLAMAV_MAX_BYTES` must be at or below **all three**. If any of them is lower than 25M, set `BILIBI_CLAMAV_MAX_BYTES` to the smallest one in bytes (for example `10485760` for 10M), or raise the limits and restart clamd. This matters because clamd refuses a file larger than `StreamMaxLength`, but it only skips a file larger than `MaxFileSize` or `MaxScanSize` and still answers `OK` (unless `AlertExceedsMax` is on), so Bilibi would record a file that was never scanned as clean. The [README](../README.md#settings) lists every setting.

## 5. Check it in Bilibi

1. Sign in and attach any small text file to a record. It shows as being checked for a moment, then opens normally.
2. Build the EICAR file again (step 3) and attach it. It stays closed, and it appears under **Administration › System › Quarantined Files** with the signature name clamd reported and the ClamAV version.
3. Purge the EICAR file from Quarantined Files when you are done.

## If something is wrong

| What you see | What to do |
| --- | --- |
| `clamd … is not reachable (No such file or directory (os error 2))` | clamd is not running, or the socket file is elsewhere. Run `systemctl status clamav-daemon` and check the `LocalSocket` line in clamd.conf. |
| `clamd … is not reachable (Permission denied (os error 13))` | The Bilibi service account may not open the socket. Check that `LocalSocketMode` in clamd.conf is `666`, or add the Bilibi service account to the `clamav` group and restart Bilibi. |
| `clamd … refused a …-byte file as larger than its StreamMaxLength` | Lower `BILIBI_CLAMAV_MAX_BYTES` to the smallest of clamd's `StreamMaxLength`, `MaxFileSize` and `MaxScanSize`, or raise those limits and restart clamd (see "Check the size limits" in step 4). |
| Bilibi does not start, and the message says `a tcp: address names a loopback address` | `BILIBI_CLAMAV_ADDRESS` names another machine or a host name. Use the socket file (`unix:/run/clamav/clamd.ctl`) or a loopback address such as `tcp:127.0.0.1:3310`. |
| Files stay "checking" and then show as failed | clamd was down for more than about eight minutes. Start it, then scan the files again from Quarantined Files. |
| clamd stops by itself after a while | It probably ran out of memory. Check `journalctl -k \| grep -i oom` and see "Before you start: memory". |

## Where to go next

- [Settings and how scanning works](../README.md)
- [ClamAV documentation](https://docs.clamav.net): clamd.conf, freshclam.conf and signature updates
