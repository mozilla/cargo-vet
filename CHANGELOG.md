# Unreleased

* `cargo vet suggest --locked` no longer panics while fetching registry audits. (#706)
* `trusted` entries are sorted by `aggregated-from` before `start`/`end`, so entries from one
  aggregated source stay together when their dates change. (#716)

# Version 0.10.5 (2026-12-09)

* Debug log are further sanitized of sensitive git credentials (namely, the output of `git
  credential fill`). These could be accidentally leaked into logs if the logging verbosity is
  increased (`--verbose debug` or `--verbose trace`) and `--use-git-credentials` is passed. (#717)
* Normalize git revision hashes to lowercase. (#714)
* MSRV has been updated to 1.86.

# Version 0.10.4 (2026-11-17)

* Debug logs are sanitized of sensitive git credentials. These could be accidentally leaked into
  logs if the logging verbosity is increased (`--verbose debug` or `--verbose trace`) and
  `--use-git-credentials` is passed. (#708)

# Version 0.10.3 (2026-10-22)

* `cargo vet check --frozen` (a disabled network) will infer the existence of crates using versions
  in audits when checking audit-as-crates-io policies (#661)
* The `--mode` argument to `cargo vet diff` and `cargo vet inspect` has changed in the following
  ways (#701):
  - `sourcegraph` is no longer supported
  - A `custom_url` option has been added, which allows providing a url template.
  - The previous mode is independently cached for the two commands (previously, they shared a single
    cached value).
  - `crates.io` is now supported (only for `inspect`).
* Authorization can now be done via git-credential helpers (#640).
* reqwest and other dependencies have been updated and audited to eliminate RUSTSEC vulnerabilities
  (#700, #704).
* MSRV has been updated to 1.85.

# Version 0.10.2 (2026-01-12)

* Added support for declaring wildcard audits and trusted entries for crates published using ["Trusted Publishing"](https://crates.io/docs/trusted-publishing) (#671)

# Version 0.10.1 (2025-02-10)

* `cargo vet` will no longer prompt to renew expiring wildcard audits for inactive crates (#648)
* `cargo vet renew --expiring` will no longer renew expiring wildcard audits for inactive crates (#649)

# Version 0.10.0 (2024-10-03)

* Various improvements to the diff and inspect subcommands:
  * Added support for using [diff.rs](https://diff.rs) with the diff and inspect subcommands (#625, #633, #635)
  * The diff and inspect subcommands will remember the most recently used mode, and automatically use it next time (#633)
  * The default mode for diff and inspect was changed to diff.rs (#611, #633)

* Crates.io metadata caching was changed to avoid issues where incorrect crates.io state was being cached locally, leading to confusing results (#631)

* Unnecessary imports and publisher entries will be removed when adding importing another audit or publisher entry for the same crate (#621)
  * This is intended to reduce churn and unnecessary entries in `imports.lock` without running prune explicitly

* Network requests made by cargo vet will now respect the cargo `http.cainfo` config option (#615)

* Suggest output will now also mention criteria which implies the minimum required criteria (#614)

* Audit files being aggregated with the aggregate subcommand will now be validated before being aggregated, to avoid generating invalid aggregate audits files (#586)

* Local wildcard audits are now preferred over imported wildcard audits when determining audit paths (#588)

* Binary releases are now built in CI and [published to github](https://github.com/mozilla/cargo-vet/releases) using [`cargo dist`](https://github.com/axodotdev/cargo-dist) (#600)

