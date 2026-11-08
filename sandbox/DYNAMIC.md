# Offline dynamic execution

`SANDBOX_DYNAMIC=1` enables a second disposable container after static analysis.
Compose defaults to enabled; standalone orchestrators default to disabled. Static
findings survive dynamic errors. Only native x86_64/aarch64 executable ELF is run;
PE, scripts, shared libraries without entry points and foreign architectures skip.

Build (context must be `sandbox`, because rules and worker are siblings):

```sh
docker build -t garuda-sandbox-worker:latest -f sandbox/worker/Dockerfile sandbox
docker run --rm -i --network none --read-only \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=64m --cap-drop ALL \
  --security-opt no-new-privileges --memory 256m --cpus 0.5 \
  --pids-limit 64 --user 10001:10001 --env GARUDA_DYNAMIC_CONTAINER=1 \
  --entrypoint python3 garuda-sandbox-worker:latest -m garuda_dynamic.main < /bin/echo
PYTHONPATH=sandbox/worker python3 -m unittest garuda_dynamic.test_dynamic
```

Samples exist only in executable tmpfs. The unchanged static container still uses
noexec tmpfs. Dynamic execution always uses `timeout -k 1 10 strace -f`; no shell,
no root, no added capabilities, no host mounts, no outbound network. Orchestrator
deadline is 22s and cleanup force-removes the container even on failure. Kernel
policy denying ptrace produces an error, never untraced fallback. Never weaken
seccomp to make tracing work. No DNS responder or fake successful network exists:
connect/send attempts, including port 53, are reported honestly as attempts.

`stages.dynamic` contains status, reason, syscalls (name/count mapping),
files_opened, files_written (write-capable open ATTEMPTS, not confirmed writes),
network_attempts and dns_attempts (`addr`, `port`, `proto`, `syscall`, `result`),
execve (argument strings), persistence_paths (attempts), processes (`pid`,
`parent_pid`), parsed_syscalls, truncated, exit_code and elapsed_ms.
Disabled/non-ELF orchestration skips contain only status and reason.
Caps: 5000 parsed calls, 512 unique paths per list, 256 network attempts, 64
processes, 2MiB trace/file growth, 64MiB tmpfs. A capped trace is marked truncated.

## Boundaries / next phase

This is real execution telemetry, NOT a full VM or proof of harmlessness. It uses
Docker's default seccomp rather than a purpose-built kernel syscall allowlist.
The kernel is shared with the host; run this service on dedicated disposable
analysis infrastructure, never beside production secrets. The orchestrator's
Docker socket remains a privileged control surface. Worker and sample share a
UID, so a hostile sample may tamper with trace evidence or terminate the tracer.
Strace parsing is best effort: relative paths, fd inheritance/duplication, DNS
names, mmap writes and asynchronous network calls are not fully reconstructed.
Execution failures (missing interpreter/libs) can have syscall evidence without
meaning the program's main function ran. Signals/exit status must be inspected.

Missing: hardened per-sample syscall policy, isolated tracer identity, VM kernel
boundary, memory forensics, PCAP, protocol simulation, anti-VM/debugger evasion,
Windows execution and long-duration behavior. No qemu is installed. To add foreign
ELF support: create a separate pinned qemu-user image, select emulator from ELF
machine/class/endianness, supply audited matching loader/sysroot, implement guest
syscall tracing rather than mislabel host-emulator calls, preserve all isolation
flags, and regression-test guest timeout/fork/network limits before enabling it.
