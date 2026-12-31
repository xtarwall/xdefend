# XDefend check by Xtarwall: what the GitHub Action reads, and its limits

This page holds the detail that stood on the front page of the README until 1 January 2027, word for word.
How to use the action, its inputs and its outputs: [README](../README.md#use-it-in-ci-github-action).

It reads these languages today:

- **JavaScript and TypeScript:** installed, wired, mode, decoys, console.
- **Python, Go, Java and Kotlin:** installed (a manifest names the package: `pyproject.toml`, `requirements*.txt`, `Pipfile`
  or `setup.cfg` for `xdefend`; `go.mod` for `github.com/xtarwall/xdefend/go`; `pom.xml` or `build.gradle(.kts)` for
  `com.xtarwall:xdefend`; dev, test, optional and extra lists, Maven `dependencyManagement` and plugin dependencies do
  not count as a production install), wired (`guard.asgi(...)` / `guard.wsgi(...)` on the same `create_guard(...)`
  name in the same or an inner scope, or `xdefend.django.XDefendMiddleware` in the file's one top-level
  `MIDDLEWARE = [...]`; `g.Middleware` or `g.Check` on an `xdefend.New(...)` guard in the same function, or a
  package-level one; an `XDefendFilter` that the same file registers: `FilterRegistrationBean`, `addFilter`, a Spring
  `@Bean` that returns it, `@WebFilter` on a subclass or a `web.xml` `<filter>` with a `<filter-mapping>`) and the
  mode, read from a literal option only (Django: the top-level keys of one `XDEFEND = {...}`). Wiring is read one file
  at a time: a guard made in one file and mounted in another, a name assigned twice, a filter that is only
  constructed, or `MIDDLEWARE +=` / `.append` / under `if` is reported as `unclear`, never as `yes`. A `yes` is a
  static match in the source, not proof that the code runs.
- **Every language counts.** In a repo with more than one language, `wired` is `yes` only when every language found
  (a guard, any install line, dev, optional and conditional ones included, or a copied-in `guard.js`) is wired; a wired JavaScript service never stands in for
  an unwired Python service or a manifest-only Rust crate. The summary then adds a per-language table.
- **PHP, Ruby, .NET and Rust:** the install line only (`xtarwall/xdefend` in `composer.json`, gem `xdefend` in a
  `Gemfile` or `.gemspec`, `Xtarwall.XDefend` in a `.csproj`, crate `xdefend` in `Cargo.toml`). The wiring is **not
  checked yet** for these: `wired` is `unclear` (never `yes`, never `no`) and `require: wired` or `block` does not pass.
  Use `require: installed` for them.

For the languages other than JavaScript, decoys are read only as "a decoys option is passed" (or not), and
`vendor/`, `.venv/`, `venv/`, `target/`, `bin/`, `obj/` and `testdata/` are never read (JavaScript there is read as
before).

What it reads, and its limits:

- **Installed:** `@xtarwall/xdefend` in any `package.json` outside `node_modules` (every dependency field, npm aliases
  too), a `deno.json` import, or a copied-in `guard.js`.
- **Wired in:** `createLiveGuard` / `createDecoyGuard` (renamed or namespaced imports too) whose guard is mounted with
  `guard.express()` (in `app.use` or a `node:http` handler) or `guard.worker(handler)` (a Worker's `fetch`), in the file
  that makes the guard or in a file that imports it from there by a relative path. A decoy guard passed to a mounted
  live guard counts as mounted. `guard.decide()` is not counted as a mount: a text reader cannot tell whether it runs
  on every request, so a guard used only through it comes out as `unclear`.
- **Mode:** read only from a literal options object, or from a `const` holding one that is declared once, not exported
  and used nowhere else in the file. No `mode` is observe (the default); `allowBlock: false` is observe in effect. A
  mode or `allowBlock` from an environment variable, a variable, a spread, a computed key or a getter is reported as
  **could not read**, never guessed, and never meets `require: block`. Every live guard found counts, mounted or not
  (one may be mounted in a way this check cannot follow). With a `reporter`, the local mode is only the starting mode:
  a verified console answer can switch it.
- **Not read:** `node_modules`, `.git`, build output, symlinks and tests, fixtures and examples (folders named `test`,
  `tests`, `__tests__`, `__mocks__`, `fixtures`, `__fixtures__`, `spec`, `e2e`, `examples` or `example` below `path`,
  and `*.test.*` / `*.spec.*` files): a guard there is not your server's.
- **Limits, for speed on any pull request:** source files over 1 MB are not parsed (one that mentions the guard makes
  the mode **could not read**; split it or add it to `ignore`), and the scan stops at 20,000 files, 500,000 folder
  entries, 256 MB read or 60 seconds. A scan stopped by a limit is **partial**: the summary says so and it never meets
  a `require` level. For a very large monorepo, point `path` at the package that runs the server.
- It is a text reader, not a JavaScript engine: it catches mistakes, not code written to fool it (a guard behind dead
  code, for example). What it cannot follow comes out as `unclear` or **could not read**, never as `yes`.
- The action's code is in `action/`. It is not part of the npm or JSR package.
