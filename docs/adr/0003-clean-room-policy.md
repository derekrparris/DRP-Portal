# ADR-0003: Clean-room policy

- Status: Accepted
- Date: 2026-12-26

## Context

Prior art exists for Apple High Performance Screen Sharing clients on iOS,
but it is GPL-3.0 (OpenScreens), AGPL-3.0 (iShareScreen), or PolyForm
Noncommercial (iVNC). DRP Portal is Apache-2.0.

## Decision

DRP Portal is a clean-room implementation. We consult public protocol
documentation and record every reference in `docs/provenance.md`. No code,
comments, or prose from those projects enters the repository. Protocol facts
are paraphrased and cited by link.

## Consequences

- Slower in places (we re-derive message layouts and test them against a
  real Mac and against neatvnc).
- The repository stays unambiguously Apache-2.0.
