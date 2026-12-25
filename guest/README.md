# Guest

Current owner: M1 (`guest` module, after ADR-0017 / D-01A; formerly M3). **The only place a fixture, candidate or
model-generated code may execute.**

## Isolation

- Disposable Linux x86-64 VM or container snapshot.
- No network, no credentials, no provider key, no host home directory.
- Original binary read-only; reset the snapshot between the original and the
  candidate run.
- Timeout per case (default 5 s); capture stdout, stderr, exit code and signal.
- Record the guest image, kernel, libc and tool versions in the observation.

## Runner

`run_cases.py`:

```text
input:  binary path, case set path, output path
output: ObservationV1 JSON, one row per case
exit:   0 if every case was collected; the verdict is computed elsewhere
```

- Use `execve` with an argv array; never a shell string.
- Bytes are base64 in the observation so the evidence is exact.
- A timeout is `timed_out: true`, never a pass.
- A signal is recorded by name and raw return code.

## Rules

- The host never executes the binary. CI never executes the binary.
- The guest never receives the provider key, the source directory or client data.
- The original and the candidate run on the same corpus and the same environment.
- The observation is raw data; the verifier interprets it against the contract.

## Production disposable backend (#281)

- `lima_backend.py`: production `GuestBackend` adapter over a dedicated,
  pinned, no-host-mount Lima/VZ template (`bdre-s1-template`) cloned fresh
  per side (original/candidate), plus `resolve_guest_backend()` factory and
  `python -m guest.lima_backend --health | --preflight | --cleanup-stale`
  diagnostics. Unconfigured (`BDRE_GUEST_BACKEND` unset) resolves to `None`
  so verification remains `not_run`; missing substrate/config fails closed as
  `backend_unavailable`.
- `attestation.py`: orchestrator-created `GuestAttestationV1` (`config_record`
  level, HMAC-SHA256 authenticated, explicit trust-root/scope caveats; never
  hardware remote attestation or a full security proof) with fail-closed
  validation and record binding checks.
- `guest_probe.py`, `guest_profile.py`, `lima/template.yaml`: pinned guest
  profile, trusted root environment/cleanup probe and reproducible template
  definition.
- See [docs/guest/production-guest-backend.md](../docs/guest/production-guest-backend.md)
  and the real-guest evidence in
  [docs/guest/evidence/2026-12-16-production-guest-backend.md](../docs/guest/evidence/2026-12-16-production-guest-backend.md).
- `FakeBackend`/fake-`limactl` tests are unit/orchestration tests only, not
  isolation evidence.
