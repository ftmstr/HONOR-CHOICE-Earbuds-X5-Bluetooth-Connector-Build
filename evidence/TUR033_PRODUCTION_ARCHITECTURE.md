# TUR033 production integration architecture (v0.9.8)
Decision: HARD NO-GO. No release or production gate re-enable. Preserve prior CI failures.

## Change now
Closed-world Worker.RequireQualifiedOperation admission, shared by existing parent and worker call sites. Six existing diagnostic verbs remain admitted by this policy; admission is not a claim that the diagnostic is physically validated or the supervisor trusted. Nine existing blocked verbs remain denied. Null, empty, future and noncanonical names are denied. No new worker launches in tests. Journal.Inspect and journal write gates unchanged. One new grouped offline test; run existing live qualification workflow because production source changed.

## Remaining production contracts
R1 PASS_FIXTURE_ONLY: TUR031/032, not actual OS cancellation.
R2 BLOCKED: authenticated channel and independently verified handle scope, only explicit least-privilege channels. No general containment claim.
R3 UNVERIFIED: independently anchored deployment identity, signed and verified package, trusted launch/image association. A CI digest alone is not sufficient. No credentials or signing key assumed.
R4 BLOCKED: hold stable verified journal reference through read; classify legacy and binary separately; distinguish absence and empty; no path-based fallback or writes.
R5 BLOCKED: durable authoritative transaction identity and shared ownership, crash/recovery semantics, trusted completeness anchor; 52/104-byte valid-prefix ambiguity remains. Observation is not authority; no automatic rollback.
R6 BLOCKED: existing production parent/worker dispatch is still distinct from lab supervisor. Closed-world admission is a prerequisite only. Integrate verified supervisor behind existing gates and require exact-HEAD offline regression, deployment and failure acceptance before enabling.
R7 NOT_RUN: physical secure pairing, live SDP, playback/capture, reconnect; MITM UNVERIFIED, ARM64 execution NOT_RUN.

Order: R3/R2 deployment trust and boundary evidence before R6/R4 wiring; R5 before any mutation or recovery; R7 before product acceptance. No production credentials, device or external process access in this turn. User is not assigned technical tasks. Stop redundant isolated test variants.
