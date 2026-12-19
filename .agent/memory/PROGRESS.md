# Strata Commit Plan Progress

Legend: `[ ]` todo · `[~]` doing · `[x]` done (+ git SHA + date) · `[!]` blocked · `[-]` skipped (+ reason)

## Phase S0 — Discovery & spike (`phase/00-spike`)
- [x] **S001** `chore(memory): bootstrap agent memory system` (2026-11-27, `9f372af`)
- [x] **S002** `chore(repo): initialize Go module, layout, tooling and README skeleton` (2026-11-27, `90103ce`)
- [x] **S003** `chore(ci): add GitHub Actions for lint, unit, build and security scans` (2026-11-27, `00a1367`)
- [x] **S004** `chore(dev): add dev VM definition with cgroup v2, XFS prjquota disk and runtimes` (2026-11-27, `0e0a69b`)
- [x] **S005** `docs(spike): add host capability probe and record baseline` (2026-11-27, `57dee3b`)
- [x] **S006** `spike(overlay): measure shared-lower overlay density` (2026-11-27, `58af60c`)
- [x] **S007** `spike(runtime): prototype runc/crun with user namespaces and overlay rootfs` (2026-11-27, `cb95025`)
- [x] **S008** `spike(runtime): prototype runsc over host overlay rootfs` (2026-11-27, `f794aa2`)
- [x] **S009** `spike(quota): evaluate disk quota modes` (2026-11-27, `5ec0687`)
- [x] **S010** `spike(checkpoint): prototype manifest, CDC and encryption round-trip` (2026-11-27, `edca93b`)
- [x] **S011** `docs(adr): record spike report and ADR-0001..0010` (2026-11-27, `ca43167`)

## Phase S1 — Foundation (`phase/01-foundation`)
- [x] **S012** `feat(config): add config loader with validation and defaults` (2026-11-27, `5415444`)
- [x] **S013** `feat(store): add SQLite store with migrations` (2026-11-27, `d3f90ad`)
- [x] **S014** `feat(log): add structured logging with request ids and redaction` (2026-11-27, `da01951`)
- [x] **S015** `feat(api): add HTTP server skeleton with auth, errors and health endpoints` (2026-11-27, `7da0ebf`)
- [x] **S016** `feat(events): add event bus, SSE endpoint and persisted ring` (2026-11-27, `889b9ca`)
- [x] **S017** `feat(cli): add strata CLI skeleton and Go client package` (2026-11-27, `cbc385c`)
- [x] **S018** `feat(host): add host capability checker and strata doctor` (2026-11-27, `55d064f`)
- [x] **S019** `feat(jobs): add persistent job runner with progress and cancel` (2026-11-27, `49e7b23`)
- [x] **S020** `test(harness): add gated integration harness and leak detector` (2026-11-27, `6bc3fd7`)

## Phase S2 — Images & layers (`phase/02-images`)
- [x] **S021** `feat(layers): add content-addressed immutable layer store` (2026-11-29, `e41637e`)
- [x] **S022** `feat(images): add image manifests and registry` (2026-11-29, `ba204b4`)
- [x] **S023** `feat(imagebuild): add recipe format and base builder` (2026-11-30, `447f18c`)
- [x] **S024** `feat(imagebuild): add image build, ls, inspect and verify commands with SBOM` (2026-11-30, `3f94a8e`)
- [x] **S025** `feat(images): add ubuntu-24.04 base recipe` (2026-11-30, `f529043`)
- [x] **S026** `feat(toolchains): add composable toolchain layer recipes` (2026-11-30, `03b7f91`)
- [x] **S027** `feat(images): verify layer digests before mount` (2026-11-30, `ac8b551`)
- [x] **S028** `docs(images): document images, layers and toolchains` (2026-11-30, `865e65c`)

## Phase S3 — Sandbox runtime (`phase/03-runtime`, merged `714f9d6`, tag `phase-03-done`)
- [x] **S029** `feat(overlay): add overlay mount manager` (2026-11-30, `0096e2e`)
- [x] **S030** `feat(sandbox): add sandbox model, validation and create/delete API` (2026-11-30, `40c3361`)
- [x] **S031** `feat(userns): add subid pool allocator and namespace setup` (2026-11-30, `5dfeba9`)
- [x] **S032** `feat(oci): add OCI bundle generator with hardened defaults` (2026-11-30, `0db0766`)
- [x] **S033** `feat(runtime): add runtime driver interface with crun/runc implementation` (2026-11-30, `4b0b83e`)
- [x] **S034** `feat(init): add strata-init PID1 with user setup and zombie reaping` (2026-11-30, `ceb6679`)
- [x] **S035** `feat(cgroup): add cgroup v2 manager with OOM watcher` (2026-11-30, `a8dbd02`)
- [x] **S036** `feat(lifecycle): add lifecycle state machine with reconcile on start` (2026-12-04, `28bbc61`)
- [x] **S037** `feat(net): add bridge, veth, IPAM and DNS` (2026-12-04, `49f0a99`)
- [x] **S038** `feat(net): add nftables policy, bandwidth shaping and conntrack limits` (2026-12-04, `673cbe6`)
- [x] **S039** `feat(exec): add streamed non-interactive exec API` (2026-12-04, `3b9929b`)
- [x] **S040** `feat(pty): add WebSocket terminal with resize, signals and session grace` (2026-12-04, `120b89b`)
- [x] **S041** `feat(home): add home directory lifecycle and daemon-mediated Home API` (2026-12-04, `4109ea9`)
- [x] **S042** `feat(disk): add disk quota enforcement and usage measurement` (2026-12-05, `418b481`; plus `ADR-0012` `bf9178a`)
- [x] **S043** `feat(ports): add listening-port discovery and TCP-over-WebSocket tunnel` (2026-12-05, `90b63a2`)
- [x] **S044** `feat(cli): add sandbox management commands` (2026-12-05, `c970eb4`)
- [x] **S045** `feat(logs): add console log capture and exec audit trail` (2026-12-05, `5818416`)
- [x] **S046** `test(runtime): add lifecycle, persistence, isolation and limits integration suite` (2026-12-05, `1f1d1e8`; re-verified 2026-12-13)
- [x] **S047** `test(security): add container escape and isolation test suite` (2026-12-05, `b061798`; re-verified 2026-12-13)
- [x] **S048** `docs(runtime): document runtime, isolation model and initial security notes` (2026-12-05, `e018086`; re-verified 2026-12-13)

## Phase S4 — Checkpoints & encryption (`phase/04-checkpoints`)
- [x] **S049** `feat(keys): add KeyProvider interface, local provider and HKDF derivation` (2026-12-13, `fb21261`)
- [x] **S050** `feat(crypto): add chunk cipher with AAD binding, versioned format and test vectors` (2026-12-13, `c584e1b`)
- [x] **S051** `feat(blobstore): add BlobStore interface, localfs and http implementations with conformance suite` (2026-12-13, `a55af9f`; retry fix `cd3e217`)
- [x] **S052** `feat(chunker): add content-defined chunking and zstd policy` (2026-12-13, `a5fca9c`)
- [x] **S053** `feat(manifest): add encrypted file manifest format with whiteouts, xattrs and hardlinks` (2026-12-13, `295976c`)
- [x] **S054** `feat(snapshot): add scanner with local file index and consistency modes` (2026-12-13, `6336076`)
- [x] **S055** `feat(checkpoint): add resumable checkpoint job for system diff and home` (2026-12-13, `8e115e8`)
- [x] **S056** `feat(restore): add restore and hydrate job with verification and atomic swap` (2026-12-13, `f546e1b`)
- [x] **S057** `feat(checkpoint): add retention policy and checkpoint deletion` (2026-12-13, `5bf56cb`)
- [x] **S058** `feat(gc): add mark-and-sweep chunk GC with grace period and per-owner usage` (2026-12-13, `bab478a`)
- [x] **S059** `feat(evict): add warm-to-cold eviction and cold-to-warm hydrate on start` (2026-12-13, `4ee1fd0`)
- [x] **S060** `feat(hooks): add signed pre_start and post_stop hooks with timeouts and SSRF guards` (2026-12-13, `d279f34`)
- [x] **S061** `feat(clone): add clone from checkpoint` (2026-12-13, `a36f271`)
- [x] **S062** `feat(diff): add diff API against base, checkpoint and current state` (2026-12-16, `df8a72d`)
- [x] **S063** `feat(rebase): record package manifest at checkpoint and add experimental rebase` (2026-12-17, `7ccdea7`)
- [x] **S064** `test(checkpoint): add round-trip fuzz, crash-point and tamper tests` (2026-12-17, `75ba7af`)
- [x] **S065** `test(crypto): add nonce uniqueness, AAD mismatch, rollback and cross-owner isolation tests` (2026-12-17, `093dc08`)
- [x] **S066** `docs(checkpoint): document checkpoint format and encryption threat model` (2026-12-19)

## Phase S5 — Resources, idle, scheduling, observability (`phase/05-ops`)
- [x] **S067** `feat(stats): add per-sandbox stats collector` (2026-12-19)
- [x] **S068** `feat(metrics): add Prometheus endpoint, stats API and SSE stream` (2026-12-19)
- [x] **S069** `feat(usage): add per-sandbox and per-owner usage breakdown API` (2026-12-19)
- [x] **S070** `feat(idle): add idle detector with final-checkpoint auto-stop` (2026-12-19)
- [x] **S071** `feat(sched): add admission control and capacity API` (2026-12-19)
- [x] **S072** `feat(oom): add OOM policy, events and diagnostics` (2026-12-19)
- [x] **S073** `feat(abuse): add abuse detectors, events and optional auto-throttle` (2026-12-19)
- [x] **S074** `feat(pause): add freeze-on-idle and auto-thaw` (2026-12-19)
- [x] **S075** `feat(cache): add local chunk cache with LRU eviction` (2026-12-19)
- [x] **S076** `feat(limits): add live limit updates` (2026-12-19)
- [x] **S077** `feat(host): add daemon protection, systemd unit hardening and resource reservation` (2026-12-19)
- [ ] **S078** `test(ops): add idle, admission, live-limit, abuse and 50-sandbox churn soak tests`
- [ ] **S079** `docs(ops): add operations guide and runbooks`

## Phase S6 — Hardening, SDKs, release (`phase/06-release`)
- [ ] **S080** `feat(api): finalize OpenAPI v1 and generate Go and TypeScript clients`
- [ ] **S081** `feat(api): add rate limits, size caps, API versioning tests and API audit log`
- [ ] **S082** `chore(security): run threat-model checklist and fix findings`
- [ ] **S083** `feat(deploy): add systemd units, install script and upgrade procedure`
- [ ] **S084** `feat(ops): add backup and restore of daemon state and disaster-recovery guide`
- [ ] **S085** `perf: add benchmarks for start latency, checkpoint throughput and density`
- [ ] **S086** `docs: finalize README, architecture, CLI/API references and troubleshooting`
- [ ] **S087** `test(e2e): validate clean-VM install by following the README literally`
- [ ] **S088** `docs(contract): finalize hearth-contract as the normative integration contract`
- [ ] **S089** `chore(release): prepare v0.1.0`
