# ADR-0010: Control-Plane API Style — REST/JSON + SSE + WebSocket, OpenAPI-First

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`AGENTS.md` §14 & Appendix A](../../AGENTS.md)

## Context

Strata serves both local CLI automation (`strata`) and the Hearth control-plane platform over Unix domain sockets (peer-cred authenticated) or mTLS TCP, supporting CRUD lifecycle operations, asynchronous long-running jobs (image build, checkpoint, restore/hydrate), real-time event streaming, Home file operations, interactive PTY shells, and TCP port forwarding.

## Decision

Standardize the Strata v1 HTTP control-plane API on **OpenAPI-first REST/JSON**, using:
- **REST/JSON** for declarative resource operations, async jobs (`202 Accepted` + job ID), Home file operations (`ETag`/`If-Match`), and usage/stats queries.
- **Server-Sent Events (`SSE`)** with `Last-Event-ID` resumption (`10,000`-event persisted ring, `S016`) for lifecycle/job/home event streams.
- **WebSockets (`WS`)** for bidirectional interactive PTY terminals (`S040`) and TCP-over-WebSocket sandbox port tunnels (`S043`).
- Keep OpenAPI schema (`api/openapi.yaml`) linted in CI (`S003`), frozen at `v0.1.0` (`S080`), with generated Go (`pkg/client`) and TypeScript (`@strata/client`) SDKs and strict normative conformance to Appendix A.

## Consequences

- Zero spike evidence contradicted §14/Appendix A; Phase S1 (`S015`–`S017`) proceeds directly with the REST/JSON + SSE + WS architecture.
- Every endpoint returning streaming/exec/PTY/Home data enforces size caps, timeouts, structured error envelopes, and auth checks (`S015`, `S081`).
