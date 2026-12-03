# G3 isolation replay — candidate executed with no network

- **Replay of:** the G3 guest run (`docs/plan/evidence/G3-RECORD.md`), whose open
  limitation was "no enforced no-network policy".
- **Date:** 2026-12-03 (Asia/Shanghai)
- **Guest:** Ubuntu 24.04.5 LTS, kernel `6.8.0-149-generic`, Python `3.12.3`,
  user `lab`.
- **Isolation mechanism:** a privileged network namespace, `sudo unshare -n`.
  The shell session and the SSH channel stay outside it, so the run itself has
  no network.

## 1. Network state during the run

Inside the namespace:

```text
$ ip -brief addr
lo               DOWN
$ ip route
(empty)

$ python3 -c 'socket.create_connection(("1.1.1.1", 443), 2)'
NETWORK_BLOCKED OSError [Errno 101] Network is unreachable
```

Only the loopback interface exists and it is down; there are no routes; an
outbound TCP connection fails. The candidate ran with no network.

## 2. Command and inputs

```bash
sudo unshare -n -- python3 run_cases.py \
  --fixture fixture-candidate \
  --out observations-candidate-nonet.json
```

- Binary: candidate `c010c006b573b29a683540d128296bc94343e0d0c8bf73fc2c308b95aaa25b28`
  (the G3/G4 candidate; the frozen fixture was not modified).
- Cases: the frozen 9-case corpus; 9/9 recorded.

## 3. Result

| Item | Value |
|---|---|
| Observation | `observations-candidate-nonet.json`, 3127 bytes |
| Observation SHA-256 | `12feb614cc97b5758f3929a48cc5f7719daebcdde933141018d0e8e7fc64be8e` |
| Verdict | `verified_against_stated_criteria` |
| Verdict canonical SHA-256 | `51f29be55aea38070029429b1102eb7a0ee1557dbf99b15cdce64440e5bec45c` |
| Verdict file SHA-256 | `07c7529cd792e70a505a65dca5621b9956de2578554ad7064d00e690c1527b78` (byte-identical to the committed G3 verdict) |

The deterministic verifier reproduced the G3 verdict exactly on the
no-network observation.

## 4. What this closes and what it does not

- **Closes** the "no enforced no-network policy" part of the isolation
  limitation for this replay: the candidate ran with no network and the verdict
  is unchanged.
- **Does not claim** a dedicated disposable image. The guest was a shared lab VM;
  strict disposable-image isolation remains an open limitation, recorded rather
  than passed.
- The host still never executes an ELF; the run happened in the guest.
