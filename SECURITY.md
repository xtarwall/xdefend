# Security Policy

## Reporting a vulnerability in @xtarwall/xdefend
Found a security issue in the guard itself (a bypass of a rule, a way to make the guard block an innocent source, a
way to break the request it sits in, or anything that leaves your app that should not)? Please report it privately, in one
of two ways:
- Write to **security@xtarwall.com**. Say which version and language, and how to see it. Please send no real user data and
  no working secret.
- Open a GitHub security advisory on this repository (Security, then "Report a vulnerability").

Please do not open a public issue for an unpatched vulnerability. We aim to acknowledge a report within a few
days and to agree a fix and disclosure timeline with you.

## Official sources
Install XDefend from these addresses and nowhere else. A package or image with a similar name anywhere else is not ours.

| Where | Official address |
|---|---|
| npm | [`@xtarwall/xdefend`](https://www.npmjs.com/package/@xtarwall/xdefend), console plug-in [`@xtarwall/xdefend-console`](https://www.npmjs.com/package/@xtarwall/xdefend-console) |
| JSR | [`@xtarwall/xdefend`](https://jsr.io/@xtarwall/xdefend) |
| PyPI | [`xdefend`](https://pypi.org/project/xdefend/), console plug-in [`xdefend-console`](https://pypi.org/project/xdefend-console/) |
| RubyGems | [`xdefend`](https://rubygems.org/gems/xdefend), console plug-in [`xdefend-console`](https://rubygems.org/gems/xdefend-console) |
| Packagist | [`xtarwall/xdefend`](https://packagist.org/packages/xtarwall/xdefend) |
| Maven Central | [`com.xtarwall:xdefend`](https://central.sonatype.com/artifact/com.xtarwall/xdefend), console plug-in [`com.xtarwall:xdefend-console`](https://central.sonatype.com/artifact/com.xtarwall/xdefend-console) |
| NuGet | [`Xtarwall.XDefend`](https://www.nuget.org/packages/Xtarwall.XDefend), console plug-in [`Xtarwall.XDefend.Console`](https://www.nuget.org/packages/Xtarwall.XDefend.Console) |
| crates.io | [`xdefend`](https://crates.io/crates/xdefend), console plug-in [`xdefend-console`](https://crates.io/crates/xdefend-console) |
| Go modules | [`github.com/xtarwall/xdefend/go`](https://pkg.go.dev/github.com/xtarwall/xdefend/go), front door [`github.com/xtarwall/xdefend/front/go`](https://pkg.go.dev/github.com/xtarwall/xdefend/front/go) |
| Container image | [`ghcr.io/xtarwall/xdefend-front`](https://github.com/xtarwall/xdefend/pkgs/container/xdefend-front) |
| GitHub | [`github.com/xtarwall/xdefend`](https://github.com/xtarwall/xdefend) |

## Verify a download
What exists today, checked on 30 December 2026 against the published versions:

- **npm:** the registry signs every version. Run `npm audit signatures` in a project that has XDefend installed.
- **Maven Central:** every file has a PGP signature (`.asc`) next to it, made with the key
  `FB69 F5D3 EB87 4BAF 12D4 60E9 F89B 19F4 D8EB E0F1` ("Xtarwall Releases", on keyserver.ubuntu.com). Download the
  file and its `.asc`, then run `gpg --verify <file>.asc <file>` and compare the key.
- **Container image:** each version from 0.1.11 carries a GitHub build provenance attestation:
  `gh attestation verify oci://ghcr.io/xtarwall/xdefend-front:<version> --repo xtarwall/xdefend`.
- **Go:** the `go` command checks each module against the public checksum database (sum.golang.org) unless you turned
  that off.
- **PyPI, RubyGems and crates.io:** the registry publishes a SHA-256 checksum for every file. Pin it in your lock file.
- **NuGet:** packages carry the signature nuget.org adds to every package, not an author signature of ours.
- **Packagist:** Composer downloads a commit of [`xtarwall/xdefend-php`](https://github.com/xtarwall/xdefend-php), a
  copy of `php/` in this repository. `composer.lock` records that commit; there is no checksum or signature.

A checksum or a registry signature shows that the file is the one the registry holds. It does not show how the file was
built. Only the container image has build provenance today: the packages on npm, JSR, PyPI, RubyGems, Packagist, Maven
Central, NuGet and crates.io have none.
