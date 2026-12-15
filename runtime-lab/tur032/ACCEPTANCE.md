# TUR032 acceptance review — v0.9.8

Decision: HARD NO-GO; production read/write and risky worker gates remain closed. One new test only: fixed native lab reader derived from TUR027 reads a synthetic pending record, flushes a partial frame and waits. Derived TUR031 supervisor must terminate its own Job, verify retained-process exit 36, zero active count, EOF on both pipes and exact partial milestone. Harness verifies unchanged fixture bytes. No Bluetooth/device calls, external processes, production paths or generalized fault harness. A pass qualifies only this intentional native delay, not a real driver hang or power loss.

| Gate | Required evidence | Status before test |
|---|---|---|
| R1 native read lifecycle | TUR031 seven cases, TUR032 deliberate partial native timeout | TUR031 historical PASS; TUR032 pending |
| R2 handle scope | independent audit of inherited handles and legitimate IPC peer, production boundary | NOT_RUN / BLOCKED |
| R3 executable trust | independently anchored deployment identity and verified launch/image association | UNVERIFIED; CI hash not trust anchor |
| R4 journal access | production all-ancestor ACL/path identity, explicit legacy dispatch, read-only integration | BLOCKED; no re-enable Inspect |
| R5 durable authority | shared durable ownership, trusted chain anchor, crash/power-loss semantics and causal rollback | BLOCKED; valid prefix ambiguity |
| R6 production process | integrate supervisor safely, exact HEAD full regression and deployment checks | BLOCKED; prior regression historical |
| R7 physical | live SDP, secure pairing, playback/microphone and reconnect on real X5 | NOT_RUN; MITM UNVERIFIED |

Absence vs empty and 52/104-byte formats retained. Independent extra-handle audit, authenticated IPC, loaded image identity, ARM64 execution, actual production handle transfer remain unverified/not run. No production source change. No main merge, tag, release or version bump. Prior failed CI records preserved. Next productive step: bounded production readiness design or real device evidence, not repetitions of already passing isolated cases.
