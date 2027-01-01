# Contributing to XDefend

Thank you for helping. You do not need to know all eight languages or the whole code: many useful changes are one line in one rule and one request in one test.

**Good places to start:** issues labelled [good first issue](https://github.com/xtarwall/xdefend/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22), or any [open issue](https://github.com/xtarwall/xdefend/issues). Say in the issue that you are on it, so two people do not write the same fix. A small fix needs no issue first. For a new rule, a new option or a change in all languages, open an issue before you write it.

## From clone to a green test

You need git and Node.js 20 or later. There is nothing to install and nothing to build: the package has no dependencies.

```sh
git clone https://github.com/xtarwall/xdefend.git
cd xdefend
node --test test/defend-rules.test.js
npm test
```

The third command runs one test file and takes a second. The last one runs the tests of the JavaScript guard and takes about half a minute. To send a pull request later, fork the repository on GitHub and clone your fork instead.

| System | State |
|---|---|
| macOS | tried from a fresh clone |
| Linux | tried from a fresh clone (Debian 13, Node 22); our checks on GitHub run on Ubuntu |
| Windows | not tried by us yet. The commands are the same. If something fails there, please open an issue |

A few tests measure time, to prove that a hostile request or file cannot make XDefend hang. On a busy computer some of them can fail in the full run. Run that file alone before you look for a fault.

One test by name: `node --test --test-name-pattern="ordinary traffic" test/defend-rules.test.js`

### The other languages

Work in the folder of the language. Each one replays the same recorded answers from `conformance/`.

| Language | Folder | Command | Tried on macOS |
|---|---|---|---|
| Python | `python/` | `python3 -m venv ../.venv && ../.venv/bin/pip install pytest && ../.venv/bin/python -m pytest -q tests/test_conformance.py` | yes |
| Go | `go/` | `go vet ./... && go test ./...`, then `gofmt -l .` must print nothing | yes |
| PHP | `php/` | `php -n tests/run.php` | yes |
| Ruby | `ruby/` | `ruby -Ilib test/test_conformance.rb` | yes |
| Rust | `rust/` | `cargo test --test conformance` | yes |
| Java, Kotlin | `jvm/` | `mvn test -Dtest=ConformanceTest` | yes |
| .NET | `dotnet/` | `dotnet test Xtarwall.XDefend.sln` | not tried by hand, runs in our checks on GitHub |

Python, Ruby, Rust and Java have more test files next to the conformance test: run the one of the part you change. The long Python file `tests/test_console.py` did not finish on our Mac, while our checks on GitHub run it on Ubuntu.

You do not have to install them all. Change the language you know and say in the pull request which ones you ran. Our checks on GitHub run every language.

## How a rule is made: one example

`sqli.time-delay` catches a database delay function in a URL. JavaScript is the one source of truth and every other language follows it. The rule is these pieces:

1. **The rule**, in the list `RULES` in [`rules.js`](rules.js): id, family, one plain sentence and the check.
   ```js
   {
     id: "sqli.time-delay", family: "injection",
     title: "a database delay function in the URL (sleep, pg_sleep, waitfor delay)",
     test: (c) => P.sqliTimeDelay.test(pq(c)),
   },
   ```
2. **The pattern** `sqliTimeDelay`, further down in the same file.
3. **Requests that must match and requests that must not**, in [`test/defend-fixtures.js`](test/defend-fixtures.js): `/item?id=1+AND+SLEEP(5)` under `fire`, `/search?q=sleep+tracker` under `safe`. The safe ones are the closest thing an ordinary user would send.
4. **The other languages.** They read the pattern from `rules.json`, which a script writes. So a changed pattern needs no code in them. A new rule does: its check is written once in each language (`python/xdefend/rules.py`, `go/rules.go` and so on) and described in `scripts/export-rules.mjs`. If you know only JavaScript, send that part and say so in the pull request.

See it work: break the word `sleep` in the pattern, run the third command from above and it turns red with `sqli.time-delay must fire on {"url":"/item?id=1+AND+SLEEP(5)"}`. Then `git checkout rules.js` and it is green again.

**To change a rule**, step by step:

1. `git switch -c fix/<issue>-<two words>`
2. Add the request to `fire` or to `safe` in `test/defend-fixtures.js` and run `node --test test/defend-rules.test.js`. For a request that is matched wrongly it is red. (An attack that gets through is reported privately first, see the end of this page.)
3. Change `rules.js` until it is green.
4. `npm run rules:export` writes `rules.json` for every language. `npm run conformance:gen` records the new answers. The recorded file changes in many lines because the cases are numbered: that is normal.
5. `npm test`. If `conformance:gen` stops because a request that was let through is now refused or reported, that is a guard against blocking real users. Read what it says and ask in the issue before you go on.
6. Commit everything, push to your fork and open the pull request.

Where each part lives, and which files not to edit by hand: [docs/CODE_MAP.md](docs/CODE_MAP.md).

## Style

There is no formatter for the JavaScript. Write like the lines around yours and do not reformat lines you do not change.

1. Plain JavaScript modules that run as they are on Node 20: no TypeScript and no build step. Types are in `index.d.ts`.
2. Two spaces, double quotes, semicolons.
3. No dependency and no network code in the library. A test fails if either gets in.
4. A rule keys on something an ordinary user never sends. When in doubt, it does not match.
5. The guard never breaks the app: on an error the request goes through (.NET and PHP refuse it in block mode; `onInternalError` sets it in every language).
6. Every request is hostile input: every pattern, loop and table has a limit.
7. New behaviour is off, or only reports, until the user switches it on.
8. Go is formatted with `gofmt`. Rust passes `cargo clippy --all-features --all-targets -- -D warnings`. Comments say why, in plain English.

## Branch, commit and pull request

- **Branch:** `fix/<issue>-<two words>`, `rule/<name>` or `docs/<what>`.
- **Commit:** one sentence that says what is different now, for example `Python: read a repeated header the way the JavaScript guard does`.
- **A good pull request** does one thing, has a test that fails without the change and says what was wrong and how you checked it. It changes generated files only through their script.
- If a user would notice the change, add one line under `## Unreleased` in `CHANGELOG.md`.
- **Checks:** on your first pull request the checks wait until one of us starts them. That is a GitHub safety setting and says nothing about your change.
- **Answer:** we look at new pull requests within a few days, and every issue gets an answer or a fix within 15 days.

Found a way around a rule, or a way to make the guard block an innocent visitor? Tell us privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## Licence of your contribution

XDefend is under the Apache License 2.0, and so is what you contribute. Section 5 of the [licence](LICENSE) says it: what you intentionally submit for inclusion in the project is under the same licence, unless you clearly state otherwise. You keep the copyright in your work. There is no separate agreement to sign. Please send only work you have the right to give.
