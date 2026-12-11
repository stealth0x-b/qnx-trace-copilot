# Security model

QNX Trace Copilot gives an AI assistant hands on a QNX machine, so it is built
to be safe to run on a personal PC.

| Risk | What the tool does |
|---|---|
| Someone on the network connects to the tool | No listener at all: MCP over stdin/stdout only. The code imports no network module (`socket`, `http`, `urllib`, `ssl`...) and a test fails the build if one appears. |
| The tool reaches other machines | The only connection is ssh to **127.0.0.1** (the QEMU VM's forwarded port). The host is a constant, not a parameter. |
| Command injection (`; rm -rf`, `$(...)`, backticks, pipes, newlines) | No shell on the PC (`shell=False`, argument lists). Names and arguments must match a strict pattern; remote tokens are additionally quoted with `shlex.quote`. |
| Arbitrary commands on the target | Only fixed templates run: `uname`, `mkdir`, `chmod`, `pidin`, `slay`, `tracelogger`, `traceprinter`, and the program the user built. |
| Reading or writing files outside the project | Every path goes through one workspace folder; absolute paths, `..`, drive letters, NUL bytes and symbolic links are refused. |
| Prompt injection from target output | Everything coming back from QNX or from files is stripped of control and hidden Unicode characters (bidi overrides, zero-width), size-capped and wrapped in `<<<TARGET_OUTPUT>>>` markers that the target cannot forge. |
| Personal data leaking to the AI or to logs | E-mails, home paths, the PC user name, public IP addresses, tokens and private keys are masked in every reply and in the audit log. |
| Secrets leaking into child processes | Child processes get a minimal environment (PATH, TEMP, QNX variables); tokens such as `GITHUB_TOKEN` are dropped. |
| Tracebacks revealing local paths | Unexpected errors return only the error type. |
| Resource abuse | Trace length 0.2-10 s, 60 s process timeout, 512 KB source limit, 60 000-character output cap, 1 MB request cap. |
| Weak ssh settings | Key-only (`BatchMode`), strict host-key checking against a dedicated `known_hosts`, no agent/X11/port forwarding. |

## Attack simulation

`tests/test_attacks.py` plays the attacker (25 tests): injection strings, path traversal,
symlink escape, oversized input, output bombs, forged delimiters, hidden Unicode,
secret and personal-data leaks, malformed and hostile JSON-RPC, hostile trace files,
and a full session with sockets disabled.

    python -m unittest discover -s tests -v

## Before publishing anything

    python scripts/check_before_publish.py

It refuses to pass if any file contains an e-mail, a home path, a non-VM IP, a key,
a token, a phone number, or any word listed in the private `.private_words` file.

## Running the QNX VM safely

Forward the VM's ssh port to loopback only, e.g. QEMU
`-netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22` (never `tcp::2222`, which listens on every interface).
