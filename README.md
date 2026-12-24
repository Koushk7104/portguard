# portguard

List the programs listening for connections on this computer, and alert when a new one appears.

[![tests](https://github.com/Koushk7104/portguard/actions/workflows/tests.yml/badge.svg)](https://github.com/Koushk7104/portguard/actions/workflows/tests.yml)

```text
$ portguard watch
Watching 46 listeners. Press Ctrl+C to stop.
2026-12-24T20:27:27  OPENED  0.0.0.0:8765                network python.exe (pid 13748)
2026-12-24T20:27:31  CLOSED  0.0.0.0:8765                python.exe
```

`network` means other machines may be able to reach it. `local` means only this computer can.

## Install

Needs Python 3.10 or newer and nothing else. Works on Windows and Linux.

```sh
pip install git+https://github.com/Koushk7104/portguard
```

Or download `portguard.py` and run `python portguard.py`. If Windows blocks the `portguard` command, `python -m portguard` does the same.

## Use

```sh
portguard list --exposed      # what can the network see?
portguard baseline            # save what is normal
portguard check               # exits with 1 if something new is listening
portguard watch               # alert live
```

On Linux, run it with `sudo` to see the names of programs owned by other users.

## How it works

On Windows it reads `netstat` and `tasklist`. On Linux it reads `/proc/net/tcp` directly and matches each socket to its process. A listener is identified by address, port and program name, so a restart with a new process ID is not reported as a change.

## Limits

- TCP only. UDP is not covered.
- It checks on a timer (every 3 seconds by default), so a port open for less time than that can be missed.
- It does not know your firewall rules, so `network` means "not limited to this computer", not "definitely reachable".
- A rootkit that hides from the operating system also hides from this tool.

## Tests

```sh
python -m unittest discover -s tests
```

## License

[MIT](LICENSE)
