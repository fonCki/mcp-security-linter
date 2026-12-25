# Changelog

All notable changes to MCP-SecLint are recorded here.

The IWSPA '26 paper artifact is **v1.4.2**. Releases after that may include
post-paper maintenance fixes; pin to `npx mcp-security-linter@1.4.2` when
reproducing the paper's ecosystem scan.

## [1.7.1] - 2026-12-25

Release-process change only; the linter itself is identical to 1.7.0.

- The npm publish workflow now uses npm trusted publishing: it
  authenticates with the workflow's GitHub OIDC identity, so no npm token
  is stored in the repository. Packages published this way carry a
  provenance statement.

## [1.7.0] - 2026-12-25

Accuracy and robustness release. Each analyzer reports fewer false
positives and catches more of the patterns it documents, the scanner no
longer aborts or silently skips files on unusual input, and the CLI and
GitHub Action report their own errors clearly. The command-line options,
the configuration format and the Action inputs and outputs are unchanged;
see "Compatibility" for the behavior that differs from 1.6.1.

Measured on ten published MCP server packages (scanned including their
`dist/` output), findings went from 94 to 34. Every finding that
disappeared was reviewed: regular-expression `exec()` calls, HTTP client
calls reported as routes, feature-flag and cache lookups, public
`/.well-known/*` and `/ping` endpoints, and a duplicate environment
finding. No route registration or command sink that 1.6.1 reported
correctly was lost.

### Added

- `--version` / `-v`, and the exit codes in `--help`.
- `global.maxFileSize` (default 2 MiB, `0` disables it). Larger files are
  skipped instead of being loaded into memory.
- `analyzers.unauthenticated-endpoints.customAuthPatterns` is documented
  and works from a JSON configuration (see "Fixed").
- `.mcp-lint.json` is also looked up in the directory being scanned when
  there is none in the current directory.
- Files that were found but could not be analyzed (syntax error, too
  large, unreadable) are listed in a warning on stderr (CLI) or as a
  workflow warning (Action), and exposed as `linter.skippedFiles`.
- SARIF rules carry `fullDescription` and `helpUri`.
- `command-exec`: the `$` tag and call imported from `execa`.
- CI: the test suite runs on Node 20 and 22, and a self-test runs the
  composite action the way a consumer does and checks its outputs.
- A floating `v1` tag for the GitHub Action (`uses: fonCki/mcp-security-linter@v1`).

### Fixed

Scanner and parser:

- A directory whose name ends in a scanned extension (for example
  `weird.js/`) or an unreadable file aborted the whole scan with a stack
  trace. Such entries are now skipped.
- A target path containing glob characters (`app/[id]`, `(group)`)
  matched no files. The pattern is now evaluated relative to the target
  directory.
- `global.fileExtensions` with a single entry (`[".js"]`) matched no
  files, because a brace group with one alternative is not expanded.
- Test file patterns were matched against the full path. A checkout below
  a directory called `test` (for example `/home/runner/work/test/...`)
  was skipped entirely without a message, while a top-level `tests/`
  directory was not recognized by the `/tests/` pattern when scanning
  `.`. Patterns are now matched against the path relative to the scanned
  directory.
- JavaScript files that Acorn rejected were skipped silently. Top-level
  `return` (CommonJS), sloppy-mode scripts, import attributes, a byte
  order mark and JSX inside `.js` files are now parsed; Acorn stays the
  parser for plain JavaScript and `typescript-estree` is only the last
  fallback.
- Each file is parsed once instead of once per analyzer.

`command-exec`:

- `RegExp.prototype.exec` was reported as command execution
  (`/re/.exec(args.text)`, `pattern.exec(input)`).
- `$(selector)` from cheerio or jQuery was reported as a shell sink. `$`
  is a sink only when imported from `zx` or `execa`.
- `{ env: process.env }` in an options object produced a second
  `command-exec` finding ("tainted input flows into this command") next
  to the intended `command-exec-env` one, and forwarding single
  variables (`env: { PATH: process.env.PATH }`) was reported as command
  injection.
- Taint was lost through string methods on a tainted value
  (`args.cmd.trim()`), `String()`, `path.join()`, `concat()`, array
  `join()`, spread and `await`, so those flows into `exec`/`spawn` were
  missed.
- Taint was not followed into arrow functions assigned to a variable
  (`const run = (cmd) => exec(cmd)`), into class methods called through
  `this`, or into parameters with a default value.

`token-passthrough`:

- Names that only contain a sensitive word were reported: `author`,
  `maxTokens`, `tokenCount`, `tokenizer`, `hasToken`, `isAuthenticated`,
  `authUrl`, `tokenType`.
- Every environment variable written to a log was reported as a secret.
  Well-known settings (`PORT`, `NODE_ENV`, `LOG_LEVEL`, `*_HOST`,
  `*_BASE_URL`, ...) are no longer reported; unknown names and
  connection strings such as `DATABASE_URL` still are.
- Sensitive properties (`config.apiKey`, `req.headers.authorization`),
  destructured declarations and parameters (`const { apiKey } = config`),
  fallback expressions (`token || ''`), `JSON.stringify(...)` and
  `console.log(process.env)` were missed.
- Logging through `this.logger.*`, `ctx.log.*`, `log.*`,
  `console.trace/dir/table` and `process.stdout/stderr.write` was missed.

`unauthenticated-endpoint`:

- HTTP client calls were reported as routes: `axios.get(url, config)`,
  `await client.post('/x', body)`, `http.get(url, callback)`, as were
  key-value lookups such as `cache.get('key', fallback)` and
  `config.get('server.port', 3000)`.
- `app.use('/admin', requireAuth)` marked every later route of the app as
  protected. Path-scoped middleware now only covers routes and mounted
  routers below that path.
- `customAuthPatterns` given as strings (the only form JSON allows) made
  the analyzer fail on every file, so it reported nothing. Strings are
  now matched as case-insensitive substrings.
- Chained registrations (`app.get(...).post(...)`) are attributed to
  their router, and template-literal paths are shown
  (`/files/{...}/raw`) instead of `dynamic-path`.
- `/healthz`, `/livez`, `/readyz`, `/ping`, `/favicon.ico`, `/robots.txt`
  and `/.well-known/*` join `/`, `/health`, `/login` and `/register` as
  public endpoints.

CLI and Action:

- An unknown `--format` silently fell back to console output, and a
  missing `--config` file was silently ignored.
- A missing path, an invalid configuration file and an unwritable
  `--output` file printed a stack trace.
- Long reports written to a pipe could be cut off because the process
  exited before the output was flushed.
- SARIF artifact locations are relative, percent-encoded URI references
  (`./src/my file.ts` becomes `src/my%20file.ts`).

### Security

The linter reads repositories it does not control, so its own handling
of that input was reviewed.

- Console output escapes control characters in file names and messages.
  A route string or file name containing a line break could start an
  output line with a workflow command (`::error::...`) when the CLI ran
  inside GitHub Actions, or send escape sequences to a terminal.
- The Action prints failures as an escaped `::error::` command; the
  message could quote the scanned configuration file verbatim. Values
  written to `GITHUB_OUTPUT` cannot contain a line break.
- Symbolic links that point outside the scanned directory are not
  followed.
- Extensions from the configuration are validated before they are used
  in a glob pattern (an entry such as `.js,../../x` could match files
  outside the target), prototype keys in the configuration are ignored,
  and a configuration that is not a JSON object is rejected.
- `glob` 13 -> 15 for GHSA-qxr8-q827-836c (exclude patterns were not
  covered by the brace expansion limit). `npm audit`: 0 vulnerabilities.
- The composite action no longer passes the GitHub token to the linter
  (it was never used), installs its dependencies with `--ignore-scripts`
  and pins `actions/setup-node` to a commit.
- Repository workflows: read-only default token, no persisted checkout
  credentials, actions pinned to commits, release tag checked against
  `package.json` before publishing, npm provenance enabled.

The configuration file is plain JSON and cannot load modules or run
code; this was already the case in 1.6.1.

### Compatibility

- Exit status `2` (was `1`) when the linter cannot run: missing path,
  unknown format, missing or invalid configuration file, unwritable
  output file. `0` (no findings) and `1` (findings) are unchanged.
- An unknown `--format` and a missing file named with `--config` are now
  errors.
- Findings change as described under "Fixed". Projects that relied on a
  finding listed there as a false positive will see fewer findings;
  projects with flows listed as missed will see new ones.
- Files larger than 2 MiB are skipped unless `global.maxFileSize` is
  raised.
- The `github-token` input of the Action is accepted but ignored.
- The header-based pattern in `token-passthrough` (a credential placed
  in the `headers` of an outgoing request) is still reported as a
  warning, as described in the paper.

## [1.6.1] - 2026-05-03

Documentation-only release. No code or behavior changes.

### Changed

- Added Nicola Dragoni (advisor, DTU Compute) to the project team
  across `LICENSE`, `README.md`, `TEAM.md`, `CONTRIBUTING.md`, and
  `package.json` `author` / `contributors` fields.
- Corrected Zachary Kang's identity everywhere from the legacy
  `zkjh@u.nus.edu` / `s251598` to the canonical `e1122217@u.nus.edu` /
  `e1122217` matching the IWSPA '26 paper. The `s251598` student ID
  in older docs was a DTU-format ID, but Zachary is at the National
  University of Singapore — `e1122217` is the correct NUS student
  number and the email used in the paper.
- Bumped `LICENSE` copyright year range to 2025-2026.
- Added a `Maintainers` section to `CONTRIBUTING.md` with current
  contact info for all four people.
- Added a Publication block to `TEAM.md` referencing IWSPA '26 and
  DOI 10.1145/3806007.3810961, plus the npm registry link.

## [1.6.0] - 2026-05-03

This release stabilizes JS/TS analysis, removes vulnerable runtime
dependencies, fixes a long-standing CLI exit-code bug and a broken
GitHub Action input wiring, and closes implementation gaps in the
v1.4.2 sink and handler coverage that the IWSPA '26 paper describes.

It is the first post-publication release. The v1.4.2 npm artifact
remains the paper-pinned version for ecosystem-scan reproducibility.

### Added

- TypeScript and JSX/TSX parsing via `@typescript-eslint/typescript-estree`.
  This addresses the limitation noted in §7.3 of the paper, where complex
  TypeScript type annotations caused `acorn` to fail and silently miss
  findings (e.g. `hdresearch-mcp-shell`). Acorn is preserved for the JS
  path (see "Changed" below) so the paper's architectural description in
  §4.3 and Figure 2 still accurately describes how `master` parses
  JavaScript.
- TypeScript-specific node handling in taint propagation: `TSAsExpression`,
  `TSTypeAssertion`, `TSNonNullExpression`, and `ChainExpression` no longer
  break taint flow.
- MCP handler coverage extended to the high-level SDK shapes documented in
  paper §4.1: `tool`, `registerTool`, `resource(s)`, `registerResource`,
  `readResource`, `prompt(s)`, `registerPrompt`. Handler params from these
  entry points are now tainted as MCP-controlled input.
- Dynamic-code-evaluation sink `new Function(...)` is now detected.
  Listed in paper §5.1 but not implemented in v1.4.2.
- The `$` tagged template from `zx` is now detected as a shell-execution
  sink. Detection is gated on the import source (`zx` or `zx/globals`),
  including aliased imports such as `import { $ as shell } from 'zx'` and
  destructured `require('zx')`. Arbitrary `$` template tags from non-zx
  libraries are not flagged.
- `child_process` namespace and destructured aliases are tracked:
  `import * as cp from 'child_process'` then `cp.exec(...)`, and
  `const { exec: run } = require('child_process')` then `run(...)`.
- `command-exec-env` and `command-exec` checks now follow the same alias
  set, so options-bag detection (e.g. `{ env: process.env, shell: true }`)
  fires on aliased exec calls too.
- `unauthenticated-endpoint` analyzer handles inline middleware arrays
  on route definitions and array variables containing middleware.
- Action output `results-file` reports the path of the requested
  non-SARIF artifact.
- Regression tests for: TS parsing, TS-node taint flow, taint clearing
  on safe-literal reassignment, command-exec aliases, MCP handler
  patterns (`server.tool`, `registerTool` with destructured / identifier
  params), `new Function`, zx `$` (direct + aliased + non-zx negative),
  endpoint middleware arrays, CLI exit codes for all output formats,
  Action entrypoint, and formatter output.

### Changed

- Auth-middleware pattern set in `unauthenticated-endpoint` no longer
  includes `/check/i`. The previous pattern produced false negatives by
  treating `checkInput`, `checkPayload`, and similar input-validation
  middleware as authentication. This **diverges from paper §5.3**, which
  documents v1.4.2 behavior; the change improves precision.
- `unauthenticated-endpoint` analyzer now recognizes member-expression
  middleware inside `app.use(...)`. Previously the `app.use` handler only
  inspected `Identifier` callees, so common patterns like
  `app.use(passport.authenticate('jwt'))` were missed and downstream
  routes were falsely flagged as unauthenticated. The handler now reuses
  the existing `collectMiddlewareNames()` helper that already covers
  member-expression callees in route definitions. Locked in by two
  regression tests (positive: passport; negative: `bodyParser.json()`).
- `action.yml` composite-action outputs (`findings-count`, `sarif-file`,
  `results-file`) now propagate to consumers via explicit
  `value: ${{ steps.linter.outputs.* }}` mappings. Prior to this fix the
  internal `setOutput` calls wrote to `GITHUB_OUTPUT` correctly, but the
  composite wrapper did not forward them, so downstream workflows always
  saw empty strings. Bug existed in v1.4.2 too but was never noticed
  because no documented consumer referenced these outputs.
- CLI exits with status `1` whenever findings are present, regardless of
  output format. Previously `--format json` and `--format sarif` exited
  `0` even when error-level findings were emitted, which silently passed
  CI pipelines. Locked in by `tests/cli.test.js`.
- GitHub Action input env-var mapping renamed `INPUT_FAIL-ON-WARNINGS`
  → `INPUT_FAIL_ON_WARNINGS` (and analogous for other inputs). Hyphens
  are not valid in POSIX env-var names, so the previous mapping was
  silently using defaults.
- `actions/setup-node@v3` → `@v4`, and the action now runs on Node 20.
- Default file extensions narrowed to the JS/TS family:
  `.js`, `.cjs`, `.mjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.jsx`. The
  prior list of `.py`, `.java`, `.go`, `.rb`, `.sh`, `.yml`, `.env`, etc.
  was never actually parsed (analyzers are JS-AST only) and produced no
  findings; the narrower default reflects what the tool actually does.
- README "Paper Reproducibility" section pins reproduction to
  `mcp-security-linter@1.4.2` and notes that current `master` may include
  post-paper fixes.
- **Parser pipeline is now hybrid.** Acorn (paper Ref [20]) remains the
  parser for `.js`, `.cjs`, and `.mjs` files, preserving the architecture
  documented in paper §4.3 and Figure 2. `@typescript-eslint/typescript-estree`
  is used only for `.ts`, `.tsx`, `.mts`, `.cts`, and `.jsx`, where Acorn
  cannot parse the file. Both parsers emit ESTree-shaped ASTs that flow
  through the same custom walker. The TypeScript compiler is still pulled
  in transitively as a peer dependency of typescript-estree (~24 MB in
  node_modules); the hybrid is justified by paper-architecture fidelity,
  not by install footprint.

### Removed

- `@actions/core` and `@actions/github` runtime dependencies (replaced
  by a small hand-rolled GitHub Actions protocol implementation in
  `src/action.js`). Resolves outstanding npm-audit advisories.
- `acorn-walk` and `js-yaml` runtime dependencies. The custom walker in
  `src/analyzers/base-analyzer.js` traverses ESTree generically and
  handles both Acorn output and TypeScript-estree extension nodes
  (`TSAsExpression`, `TSNonNullExpression`, `ChainExpression`, etc.).
- Special-file globbing for `Dockerfile`, `.env*`, and similar files in
  `src/index.js`. These were collected but never analyzed.

### Security

- `npm audit`: 0 vulnerabilities (was 13 high/critical advisories on
  v1.4.2 due to the `@actions/*` runtime).
- Public `with:` interface of the GitHub Action is unchanged; the env-var
  mapping fix is internal only.

### Compatibility

- Minimum Node version is now `>=20.19.0` (was `>=14.0.0`). The floor is
  set by `eslint-visitor-keys@^5`, which is pulled in transitively by
  `@typescript-eslint/typescript-estree`. Node 14, 16, and 18 are all
  past end-of-life. Anyone running on a supported LTS (20.x or 22.x) is
  unaffected.
- Public action inputs (`path`, `config`, `fail-on-warnings`,
  `output-format`, `github-token`) are unchanged.

### Known limitations carried forward

- The `unauthenticated-endpoint` analyzer matches any
  `<obj>.<method>(stringPath, ...)` call and may report outbound HTTP
  client calls (e.g. `axios.post('https://api.example.com/...', ...)`)
  as endpoints. This pre-existed in v1.4.2 and is the source of the
  unauth-endpoint findings on `dbx-mcp-server` reported in the paper.
  A scoped fix that gates route detection on `express()` / `Router()`
  bindings is planned for v1.6.1.
- The CLI does not validate the `--format` argument; an unknown value
  silently falls back to console output. The GitHub Action wrapper does
  validate. Planned tightening for v1.6.1.
- The programmatic API (`require('mcp-security-linter')`) is not yet
  documented in the README. The exported method is
  `new Linter(config).analyze(path)` and returns `Promise<Finding[]>`.
- Cross-file and cross-module taint tracking is still out of scope, as
  noted in paper §7.3.

### Validation

- 68/68 unit tests pass (was 60 on v1.5.0).
- `npm audit`: 0 vulnerabilities.
- The 5 paper-positive ecosystem repositories at the SHAs listed in
  `docs/ecosystem-analysis-results.csv` produce identical per-rule
  finding counts to the paper Table 3:
  CommandExecution=1, dbx-mcp-server=12, image-worker-mcp=4,
  influxdb-mcp-server=3, mcp-abap-adt=13.
- One paper-clean repository (`microsoft/azure-devops-mcp` @ d8b9642,
  paper Table 3 = 0) now produces 15 token-passthrough WARNINGs after
  the §7.3 TS-parsing fix. All 15 are legitimate `Bearer ${accessToken}`
  Authorization-header usage and surface as warnings per the design
  intent of paper §5.2 ("can be legitimate but still requires review").
  This is the §7.3 limitation lifting, not a regression.
- End-to-end real-user simulation: built `npm pack` tarball, installed
  into a fresh consumer, exercised CLI flags, formats, exit codes,
  programmatic API, config file discovery, and the GitHub Action
  composite consumer. All 14 simulated user journeys succeeded.

## [1.5.0] - 2026

Rebrand to MCP-SecLint. Behavior unchanged from v1.4.2 plus
documentation cleanup.

## [1.4.2] - 2025-11-29

**Paper artifact.** This is the version evaluated in the IWSPA '26 paper.
Use `npx mcp-security-linter@1.4.2` to reproduce the ecosystem scan
described in §6 of the paper. See `docs/ecosystem-analysis-results.md`
and `docs/ecosystem-analysis-results.csv` for the full per-repository
breakdown.
