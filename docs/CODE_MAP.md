# Map of the code

XDefend is a guard you import into your own server. The JavaScript guard is the source of truth. The same guard exists in seven more languages and in front of any server. All of them must give the same answers.

## I want to ...

| I want to | Start here | Test |
|---|---|---|
| fix a rule that matches an ordinary request | `rules.js` | `test/defend-rules.test.js`, requests in `test/defend-fixtures.js` |
| fix one language that answers differently from JavaScript | the folder of that language | its conformance test, see [CONTRIBUTING.md](../CONTRIBUTING.md#the-other-languages) |
| fix the GitHub Action "XDefend check" | `action/` (`scan.js` for JavaScript, `langs.js` for the others) | `test/action-check.test.js` |
| fix the front door (proxy or auth check) | `front/proxy/`, `front/auth/` | `npm run test:front` |
| fix or add a setup example | `examples/` | say in the pull request what you ran |
| fix an event format for another security tool | `feeds.js` | `test/defend-feeds.test.js` |
| make a sentence or a type clearer | `README.md`, `index.d.ts` | `npm test` |

## Folders and files

| Where | What it does | First change? |
|---|---|---|
| `rules.js` | The rules: which requests match | yes |
| `guard.js` | Decides what happens with a match: observe, block, count, hold | ask first |
| `client.js` | Decoy routes and canary keys | ask first |
| `feeds.js` | Turns an event into the formats of other tools | yes |
| `identity.js`, `identity-list.js`, `avad.js` | The optional deny-list and the open agent-defence format | ask first |
| `index.js`, `index.d.ts` | What the package exports, and its types | yes, for types |
| `python/`, `go/`, `jvm/`, `php/`, `ruby/`, `dotnet/`, `rust/` | The same guard in that language | yes, in the language you know |
| `console/`, and `console/` inside a language folder | The optional plug-in that reports to a console | ask first |
| `front/` | The guard as a proxy or an auth check in front of any server | yes |
| `action/`, `action.yml` | The GitHub Action | yes, `action/` |
| `rules/` | The rules as data, for the other languages | generated, see below |
| `conformance/` | Recorded requests and answers every language replays | mostly generated, see below |
| `examples/` | Small apps and proxy settings | yes, the easiest one |
| `bench/latency/` | How long a check takes | ask first |
| `verify/` | Checks a signed record without trusting us: `npm run test:verify` | ask first |
| `scripts/` | The scripts that write the generated files | ask first |
| `test/` | Tests of the JavaScript guard and the Action | yes |

"Ask first" means: open an issue before you write the change, so your work is not lost.

## Do not edit by hand

Change the source and run the script. The `.mjs` scripts also take `--check`: it writes nothing and only says if a file is out of date.

| File | Why | What makes it |
|---|---|---|
| `rules/rules.json` and its copies in `python/`, `go/`, `jvm/`, `php/`, `ruby/`, `rust/`, `dotnet/` | Written from `rules.js` and `guard.js`. A test fails when one differs | `npm run rules:export` |
| `conformance/cases.json`, `conformance/http-cases.json` | The JavaScript guard's own answers | `npm run conformance:gen` |
| `conformance/slam-cases.json`, `tripwire-cases.json` | The same | `node conformance/test/gen-slam-cases.mjs`, `node conformance/test/gen-tripwire-cases.mjs` |
| `conformance/avad-cases.json`, `avad-l2-l3-cases.json`, `decoy-path-cases.json`, `canary-location-cases.json`, `decoy-presented-cases.json` | The same | `node scripts/gen-avad-cases.mjs`, `gen-avad-l2-l3-cases.mjs`, `gen-decoy-path-cases.mjs`, `gen-canary-location-cases.mjs` (writes the last two) |
| `conformance/released.json` | What the last release answered. It protects users from a rule that suddenly blocks more | written by us at a release |
| `feeds_golden.json` in `python/`, `php/` and `ruby/` | The recorded event formats | `node scripts/gen-feeds-golden.mjs` |
| `go/idna_table.go`, `rust/src/idna_table.rs`, `idna.txt` in `jvm/`, `php/` and `dotnet/` | Tables of Unicode host names. They must be the same in every language, and the result depends on the Unicode version of the Python that writes them, so a run on your computer can change them by accident | done by us with `scripts/gen-go-idna.py`, then `gen-jvm-idna.py` and `gen-rust-idna.py` |
| Versions in `package.json`, `jsr.json`, `pyproject.toml`, `pom.xml`, `Cargo.toml`, `*.csproj`, `version.rb`, `composer.json`, released parts of `CHANGELOG.md` | They change together, at a release ([docs/RELEASE-RUNBOOK.md](RELEASE-RUNBOOK.md)) | done by us |
| `.github/workflows/`, `action.yml`, `front/proxy/Dockerfile` | They build and publish, or run with rights on the repository. Every action is pinned to an exact commit | open an issue |
| `bench/latency/results-*.json`, the numbers in `docs/LATENCY.md` | Each number comes from one recorded run | open an issue if one looks wrong |
| `verify/test/fixtures/` | Signed sample records. One changed byte breaks the signature | open an issue |
| `LICENSE`, `NOTICE` | Legal texts | open an issue |

Written by hand, and fine to change with a reason in the pull request: `conformance/ordinary.json` (ordinary requests that must pass) and `conformance/new-reports.json` (requests that are newly reported, each with why).
