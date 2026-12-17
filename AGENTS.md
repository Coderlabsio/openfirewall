# AGENTS.md

Guidelines for anyone (human or AI agent) writing code in this Rust workspace.

## 1. What we are building

OpenFirewall is an allowlist application firewall that runs as a reverse proxy. Requests that match a declaration (OpenAPI spec or YAML rules) are forwarded to any HTTP backend; everything else is denied with a configurable response.

It ships as a single static binary and as a Docker image, with the same CLI and config.

Build in phases. Do not add features from a later phase "while you are there":

| Phase | Scope |
|---|---|
| 0 | Config model + `check`, TLS and plain-HTTP listeners, client IP, host router, upstreams, JSON logs, hot reload |
| 1 | OpenAPI route allowlist, `static`/`spa`/`rules` site types, normalization, anti-smuggling, monitor/enforce, deny responses |
| 2 | Parameter and body validation, streaming multipart, per-operation limits, rate limiting, framework presets |
| 3 | SSE, mTLS, PROXY protocol, `web`/`cms`/`passthrough` types, metrics |
| 4 | OpenAPI 3.2, JWT, learn mode, HTTP/3 |

## 2. Workspace layout

```
.
├── Cargo.toml                 # [workspace], shared deps, lints, profiles
├── rust-toolchain.toml
├── deny.toml                  # cargo-deny policy
├── crates/
│   ├── core/                  # openfirewall-core: shared domain types (Decision, Reason, ReasonClass, Mode, SiteId…)
│   ├── config/                # openfirewall-config: YAML model, loading, ${ENV}/${FILE}, validation, JSON Schema
│   ├── http/                  # openfirewall-http: request checks, anti-smuggling, path normalization, header rewrite
│   ├── openapi/               # openfirewall-openapi: spec loading, $ref, route tree, parameter/body validators
│   ├── policy/                # openfirewall-policy: compiles config + specs into a Snapshot; evaluates requests
│   ├── responses/             # openfirewall-responses: deny/error pages and templates
│   ├── proxy/                 # openfirewall-proxy: listeners, TLS/SNI, client IP, upstreams, streaming, reload
│   ├── telemetry/             # openfirewall-telemetry: JSON logs, metrics, tracing
│   └── cli/                   # openfirewall (binary): run | check | routes | test | reload | learn | init
├── tests/                     # cross-crate integration tests and fixtures
└── fuzz/                      # cargo-fuzz targets
```

Create a crate only when the current phase needs it. No empty crates "for later".

### Dependency direction (strict)

```
core ◄── http
  ▲        ▲
config ◄── openapi ◄── policy ◄── proxy ◄── cli
                         ▲          ▲
                     responses   telemetry
```

- No cycles. A lower crate never imports a higher one.
- `core`, `config`, `http`, `openapi`, `policy` and `responses` are **pure**: no `tokio`, no `hyper`, no sockets, no clock, no filesystem access except through an explicit loader function. They stay fast to test and easy to fuzz.
- Only `proxy` and `cli` do async I/O.
- Only `cli` may use `anyhow`. Library crates expose typed errors.

## 3. Principles

**KISS.** Pick the simplest design that works for the current phase. Prefer plain structs, enums and functions over trait hierarchies, generics or macros. Add a trait only when there are two real implementations or a test needs a seam.

**DRY, with the rule of three.** Extract shared code the third time it appears, not the second. Duplicated *knowledge* (a limit, a reason code, a header list) lives in exactly one place from day one; duplicated *shape* is fine until it repeats.

**YAGNI.** No options, flags or extension points that nobody asked for.

**Single responsibility.** A module does one thing you can describe in one sentence without "and". If you cannot name it, split it.

**Parse, don't validate.** Turn raw input (YAML, headers, paths) into types that cannot hold invalid states (`NormalizedPath`, `HostPattern`, `ByteSize`). Past that boundary, code trusts its types.

**Compile once, evaluate many.** Config, specs, regexes and templates are compiled into an immutable `Snapshot` at load/reload. The request path only reads the snapshot: no parsing, no compiling, minimal allocation.

**Fail closed.** If in doubt, deny. Unknown fields, ambiguous routes and unparsable specs are errors, not warnings.

## 4. Size and shape limits

Limits, not targets. Smaller is better.

| Item | Limit |
|---|---|
| File (`.rs`, excluding tests) | ~300 lines; split into a module directory above that |
| Function | ~40 lines, ≤ 4 nesting levels, ≤ 5 parameters (group the rest in a struct) |
| `impl` block | one concept; split large impls by concern across files |
| Struct | ≤ ~10 fields; nested config structs mirror the YAML |
| Public API | as small as possible; default to `pub(crate)` |

- One main type per file, named after the file (`route_tree.rs` → `RouteTree`).
- `lib.rs` / `mod.rs` only declare modules and re-export. No logic.
- No `utils.rs`, `helpers.rs` or `common.rs`. Name modules after what they do.

## 5. Rust conventions

- **Edition** 2024, stable toolchain pinned in `rust-toolchain.toml`.
- **Formatting:** `cargo fmt` with `max_width = 110`.
- **Lints** (workspace `[lints]`):
  - `unsafe_code = "forbid"`
  - `clippy::all` and `clippy::pedantic` = warn (allow a pedantic lint only with a comment saying why)
  - `clippy::unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro` = deny outside tests
  - `missing_docs` = warn on public items of library crates
- **Errors:** one `thiserror` enum per crate (`ConfigError`, `SpecError`…). Each variant carries context (file, line, field, path). Never `String` as an error type.
- **No panics on input.** Panics only for broken internal invariants, with a message naming the invariant. Use `checked_*`/`saturating_*` on sizes from the network.
- **Ownership:** borrow on the hot path (`&str`, `&[u8]`, `Bytes`). Clone only `Arc`s. Never clone a snapshot.
- **Shared state:** the snapshot sits behind `arc_swap::ArcSwap`. No `Mutex` on the request path; rate limiters are lock-free or sharded.
- **Async:** never block in async code (no `std::fs`, no `thread::sleep`, heavy CPU goes to `spawn_blocking`). Every I/O has a timeout. Every spawned task has an owner and a shutdown path.
- **Naming:** use the domain vocabulary consistently: `Site`, `Upstream`, `Operation`, `Reason`, `ReasonClass`, `Mode`, `Snapshot`. No synonyms.
- **Config types:** `#[serde(deny_unknown_fields)]` everywhere; the public JSON Schema is derived with `schemars` from the same types, never written by hand.
- **Regex:** only the `regex` crate (linear time).
- **Comments:** explain *why*, not *what*. Cite the RFC section when a rule comes from a spec (`// RFC 9112 §6.3`).

## 6. Security rules (non-negotiable)

- Every input has a limit (size, count, depth, time). A missing limit is a bug.
- The path that is validated is byte-for-byte the path that is forwarded.
- Never log bodies, `Authorization`, cookies, secrets, or any header in `redact_headers`.
- Compare secrets in constant time (`subtle`).
- Never reveal the deny reason in a response unless `expose_reason: true` is configured.
- No remote `$ref` and no network access while loading config.
- No dynamic code: no scripting, templates have no logic.
- Every new dependency needs a reason in the PR. Prefer well-maintained crates; `cargo deny` and `cargo audit` must pass.

## 7. Testing

- **Unit tests** next to the code (`#[cfg(test)] mod tests`). Cover branches, especially the deny branches.
- **Table-driven tests** for matchers, normalizers and validators: one row per case, negative cases included.
- **Property tests** (`proptest`) for normalization and parameter (de)serialization.
- **Integration tests** in `tests/` start a real listener and a stub backend on random ports; each test is independent.
- **Fuzz targets** for every parser: request checks, path normalizer, multipart, OpenAPI loader, templates.
- **Every bug fix starts with a failing test.**
- Fixtures in `tests/fixtures/`: small, readable, no real specs or secrets.
- No network beyond localhost, no dependence on test order or wall-clock time (inject a clock).

## 8. Before you finish a change

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check            # when dependencies changed
```

- [ ] The change belongs to the current phase.
- [ ] No file or function exceeds the limits in §4.
- [ ] New config fields have serde types, defaults, schema coverage and a test.
- [ ] New deny reasons are added to `core::Reason` and mapped to a `ReasonClass`.
- [ ] No new `unwrap`, `expect`, `panic!` or `todo!` outside tests.
- [ ] Logs and errors contain no secrets.

## 9. Commits and pull requests

- Small, focused commits. Imperative subject ≤ 72 chars with a crate scope (`config: reject unknown listener fields`).
- One concern per PR; refactors and behaviour changes in separate PRs.
- The PR description says what it does, why, and how it was tested.

## 10. Language

Everything in this workspace is in English: code, identifiers, comments, commit messages, error messages and logs.
