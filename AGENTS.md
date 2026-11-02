When adding dependencies to the project don't edit files - use package managers to always get the latest version.
Commit your changes. Use conventional commits. Split logical changes to individual commits.
Before committing run fmt, clippy (with and without `--features insecure-dev`), tests and `cargo deny check`.
Database tests need `CREDGATE_TEST_PG=host:port:user:password:dbname`, they are skipped without it.
For test assertions use pretty_assertions.
Do not use ndash or mdash utf8 chars in docs and in comments - use usual minus (-) like humans.
Nothing that weakens the launch checks (src/launch.rs) or the config ownership check may be reachable without the `insecure-dev` feature.
