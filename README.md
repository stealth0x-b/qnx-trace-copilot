# QNX Trace Copilot

An MCP server that lets an AI assistant **build, run and kernel-trace** programs on
QNX 8.0, then explain in plain words where CPU time is going.

Ask: *"Run my sensor app on QNX for 3 seconds and tell me where it wastes CPU."*
The assistant writes or edits the C code, compiles it with `qcc`, starts it on a
QNX 8.0 VM, records the microkernel with `tracelogger`, decodes it with
`traceprinter`, and gets back a short report:

```
Findings:
  - CPU hog: pid 401002 tid 1 (./rogue) used 100% of one CPU for the whole trace.
  - Chatty IPC: pid 401001 tid 1 (./sensor) made 7,500 MSG_SENDV calls/s - consider batching data into fewer messages.
```

It then rewrites the code (see `examples/chatty_sensor.c` -> `examples/batched_sensor.c`)
and traces again to prove the fix.

## Tools exposed to the AI

`qnx_target_info`, `qnx_write_source`, `qnx_read_source`, `qnx_build`, `qnx_start`,
`qnx_stop`, `qnx_processes`, `qnx_trace`.

## Run

Python 3.10+ and nothing else (standard library only).

    # try it without QNX (built-in simulator)
    python -m qtc --workspace workspace --sim

    # real QNX 8.0 VM reached on 127.0.0.1 (copy config.example.json to config.json)
    python -m qtc --workspace workspace --config config.json

Example MCP client entry:

```json
{ "mcpServers": { "qnx": { "command": "python", "args": ["-m", "qtc", "--workspace", "workspace", "--sim"] } } }
```

## Security

Built to run on a personal PC: no network listener, no shell, loopback-only ssh,
workspace sandbox, prompt-injection fencing and personal-data masking.
See [SECURITY.md](SECURITY.md) and run the attack tests:

    python -m unittest discover -s tests -v

## Status

Analyzer and security layer tested against the simulator. The traceprinter parser
accepts both the classic (`t:0x...` cycles) and QNX 8.0 (`t:s.mmm.uuu us`) timestamp
styles; the analyzer accepts the host traceprinter output. The host needs `QNX_HOST` set to the QNX SDK and its `usr/bin/traceprinter` installed.

## Verified on real QNX 8.0

QNX SDP 8.0, QEMU x86_64 VM:

- All target C programs compile with `qcc -Vgcc_ntox86_64 -Wall -Wextra` with no warnings.
- `tracelogger` captured a real 2 s kernel trace (77 KB .kev), decoded on the host by `traceprinter` (after Task 1).

### End-to-end demo on QNX 8.0 (13 Dec 2026)

`docs/demo-transcript.txt` (SHA-256 in `docs/SHA256SUMS`): the MCP tools are called the way an
AI client calls them. `chatty_sensor` is written, built with qcc, started and traced on the VM;
then the batched version.

| program | top thread CPU | findings |
|---|---|---|
| chatty_sensor (one MsgSend per sample) | 63% of one CPU | CPU hog, chatty IPC (15,809 MSG_SENDV calls/s), 2 context-switch storms |
| batched_sensor | 7% of one CPU | none above thresholds |

(`procnto` tid 1 and 2 in the thread table are the per-CPU idle threads.)

Measurement note: the QNX 8.0 VM ran in QEMU with CPU emulation (no KVM acceleration), so absolute timings differ from real hardware; verdicts and pass/fail results are what is verified.
