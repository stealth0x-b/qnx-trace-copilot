# qnx_trace_copilot

Author: Stealth0x

## Inspiration

Developers need a clear view of where QNX programs spend CPU time.

## What it does

An MCP server builds and runs programs, records kernel traces, and analyzes CPU use and message passing.

## How we built it

A Python standard-library server uses qcc, tracelogger, host traceprinter and a trace analyzer.

## Challenges

Target output needs fencing and masking, and SSH is restricted to the local VM.

## Accomplishments

On QNX 8.0 QEMU, tracelogger captured a 2 s kernel trace (77 KB .kev), decoded by host traceprinter.

## What we learned

The host SDK supplies traceprinter while the target captures the trace.

## What's next

Trace again after changing a program to assess the fix.

## Built with

QNX SDP 8.0, QEMU x86_64, Python standard library, qcc, MCP, tracelogger, traceprinter.
