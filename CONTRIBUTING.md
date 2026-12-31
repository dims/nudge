# Contributing to nudge

Bug reports, ideas and pull requests are welcome. Open an issue at https://github.com/dims/nudge/issues for a bug or a proposal. When a row of the list looks wrong, name the repository, the pull request and the user, because nudge works them out from what GitHub returns for that pull request.

Please report a security problem in private, as [SECURITY.md](SECURITY.md) describes.

## Building and testing

The build needs Rust 1.82 or newer and a C compiler.

```
cargo build
cargo test
cargo clippy --all-targets
cargo fmt --check
```

The tests do not reach GitHub. The integration tests in `tests/web.rs` start the nudge binary and a stand-in for GitHub on a loopback port, and they run one after the other.

To work on the page, start nudge with `cargo run -- --ui-dir ui`. nudge then serves the files in `ui` from the disk, so a change shows after a reload.

## What a pull request needs

- One change, with a test when the change affects a row, the login or a limit.
- No warning from `cargo clippy --all-targets`, and no difference from `cargo fmt --check`.
- A reason in the description for a new dependency. nudge is one binary, and the list of dependencies is short on purpose.
- A page that stays plain. The page is a dense table in the system font, written in JavaScript without a framework and without a build step.
- Log lines and error texts without a token, a login code, a cookie or the text of a query.

## Where things are

| File | What it holds |
|---|---|
| `src/main.rs` | The flags and the start of the server. |
| `src/server.rs` | The web server, the search endpoint with its caches, and the GitHub login. |
| `src/github.rs` | The calls to GitHub's GraphQL and REST APIs. |
| `src/classify.rs` | The values of a row: how the user was asked, whose move it is, the state and the score. |
| `src/owners.rs` | OWNERS, OWNERS_ALIASES and CODEOWNERS, and the role of a user for a file. |
| `src/admit.rs` | Who may log in. |
| `src/teams.rs` | The teams of a user from the public team files of an organization. |
| `src/limits.rs` | The limits on GitHub requests, token requests and searches. |
| `src/cache.rs` | The cache of pull request details. |
| `src/state.rs` | The signed cookie that carries a login under way. |
| `ui/` | The page. `cargo build` compiles the files into the binary. |
| `tests/web.rs` | The integration tests and the stand-in for GitHub. |

## License

nudge is licensed under the Apache License 2.0. A contribution that you send is under the same license.
