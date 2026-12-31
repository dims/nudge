# nudge

nudge shows the pull requests of one repository that are waiting on a GitHub user, and ranks them so that the user can pick what to review next. The user is your own GitHub id at the start, and the page can switch to any other id. nudge is one binary that you start from the command line, and the page is built into the binary.

For every pull request, nudge works out how the user was asked, whether the next move is the user's, what the pull request still needs, and how much there is to read. It reads OWNERS, OWNERS_ALIASES and CODEOWNERS to find the user's role for the changed files.

![The nudge page with the review queue of one user in kubernetes/kubernetes](docs/screenshot.png)

## Install and run

```
cargo install --locked --git https://github.com/dims/nudge
nudge
```

Open http://127.0.0.1:6090/ after the second command. The build needs Rust 1.82 or newer and a C compiler. In a clone of the repository, `cargo install --path .` builds the same binary.

Without flags, nudge shows `kubernetes/kubernetes` for the GitHub login of your token. You can start it for another repository and another user.

```
nudge --repo kubernetes-sigs/kind --user your-login
```

The repository and the user are also fields on the page, so one running nudge can show any repository and any user. To see the queue of another GitHub id, type the id in the user field and press Enter. The browser remembers the ids you used and offers them under the field, and picking one from the list switches at once. The top right shows whose queue is on the page, and a "back to" link there returns to the login of the token.

## The query

The query box takes GitHub search syntax, and nudge passes it to GitHub unchanged. The default query for the user `dims` is the following.

```
is:open (review-requested:@dims OR assignee:@dims OR mentions:@dims) -author:@dims
```

The page shows the id of the user field in place of `@me`, so for the user `dims` the box reads `review-requested:@dims`. GitHub reads `@dims` the same as `dims`. When you change the user field, every `@id` of the old user in the query becomes the new user. An id without the `@`, such as `author:octocat`, names a fixed person and stays. You can still type `@me`, and the page replaces it with the id of the user field.

nudge wraps the query as `repo:<repository> is:pr (<your query>)` before it sends the query, so the query can't leave the repository in the repository field. For the same reason, nudge refuses a query that contains `repo:`, `org:`, `user:` or `owner:`.

## The list

Each row is one pull request. You can sort by any column, and you can hover over a row to see the facts behind each value.

- **Score** is a sum of points, and the hover lists every part of the sum. The list is sorted by score at the start.
- **Ping** says how the user was asked. The value `direct` means that a person wrote `@` and the user's id, or wrote `/cc` or `/assign` with the id, or that the user is requested without owning any changed file. The value `owners` means that the user is requested or assigned and owns changed files, and that no person was seen asking for the user. The value `team` means that a team of the user was requested. The second line shows the user's role for the changed files.
- **Whose move** says whether the pull request changed after the user's last review or comment. A comment that holds only bot commands such as `/retest` does not count as a look.
- **State** says what the pull request still needs, for example an approval that the user can give, an lgtm or a review. The second line lists what holds the pull request up.
- **Size** counts changed lines without vendored files, generated files, lock files, testdata and license files. The second line shows the raw numbers from GitHub.
- **Waiting** is how long the pull request has waited on the user.

"Ping" and "Whose move" are estimates, because GitHub does not record why a review was requested. In `kubernetes/kubernetes`, for example, the bot requests every review, including the ones a person asked for with `/cc`. A `~` beside a value means that the thread was longer than the part nudge read, so an older request may be missing.

The links above the list are filters that are already set up, such as "ready for approval" and "changed since last look". The column on the left filters by any value. A click shows only the rows with the value, and Alt-click leaves the rows with the value out. A picked value is highlighted with a check mark, and a value that is left out has a dash. Another click on the value clears it, and each group has a "clear" link.

The keys are `/` for the query box, `u` for the user field, `j` and `k` to move, `o` or Enter to open the pull request, and Esc to close the detail.

## Sharing a view

The address of the page holds the whole view, which is the repository, the user, the query, the sort order and the filters. You can copy the address, or use "copy link", and anyone who opens it on a nudge sees the same view. The view is live, so the list shows the pull requests as they are when the link is opened.

## GitHub access

nudge reads GitHub in one of two ways.

**With your token.** nudge uses `GITHUB_TOKEN` or `GH_TOKEN`, or else the token that `gh auth token` prints. Every visitor then reads GitHub as you. When nudge listens on an address that is not loopback, or when `--url` names a host that is not loopback, visitors can search only the repositories given with `--repo`, so that your private repositories stay private. With `--public-repos`, visitors can also search every public repository.

The token from `gh` usually has the `repo` scope, so it can read your private repositories. nudge needs less. A classic personal access token with only the `read:org` scope can read public repositories and your teams, and it can't read a private repository. Create one at https://github.com/settings/tokens/new?scopes=read:org&description=nudge and start nudge with `GITHUB_TOKEN` set to it. A fine-grained token can read public repositories too, but GitHub limits it to one resource owner, so it may not see the teams of an organization. When nudge starts, it prints where the token came from and the scopes that GitHub lists for it.

**With a GitHub login.** Every visitor logs in with GitHub and reads it as themselves, so each visitor's own GitHub rate limit pays for their searches. To set up the login, register an OAuth app at https://github.com/settings/developers with the callback URL `<--url>/auth/callback`, and start nudge with the client ID and the client secret of the app.

```
NUDGE_OAUTH_CLIENT_ID=... NUDGE_OAUTH_CLIENT_SECRET=... nudge --addr 0.0.0.0:6090 --url https://nudge.example.org
```

The client secret and the tokens stay on the server. The browser gets only a session cookie that page scripts can't read. nudge uses PKCE for the login, and it refreshes a token that expires.

The login asks GitHub for no scope unless you pass `--scope`. A token without a scope reads public data only. GitHub hides the name of a requested team from such a token, so review requests through a team are not matched, and the page says how many requests it could not read. With `--team-files`, nudge matches them from public data instead, as the next section describes. With `--scope read:org`, nudge reads the visitor's teams. An organization that restricts OAuth apps has to approve the app before `read:org` shows anything about it. Add `repo` to the scope if visitors should see private repositories. nudge refuses a token that has a scope the login did not ask for, and deletes it.

nudge serves plain http. Over plain http, anyone on the network path can read the session cookie, so put nudge behind an HTTPS proxy and pass `--url https://...` unless you trust the network.

## A public nudge

A nudge that anyone on the internet can reach needs more care than one on a private network. Start it with `--require-login`, and nudge then refuses to start unless all of the following hold.

- Both OAuth settings are present. nudge never falls back to a token of yours, and it does not read `GITHUB_TOKEN`, `GH_TOKEN` or `gh`.
- `--url` is an https address. Plain http is accepted only for a loopback address.
- `--org` or `--invite-file` says who may log in.
- The scope is empty or `read:org`.

```
nudge --require-login --addr unix:/run/nudge/nudge.sock --url https://nudge.example.org \
  --org kubernetes --member-file kubernetes/org:config/kubernetes/org.yaml \
  --team-files kubernetes/org:config/kubernetes \
  --invite-file /etc/nudge/invite --deny-file /etc/nudge/deny
```

With `--addr unix:/PATH`, nudge listens on a unix socket with mode 0660 and has no network port, so only the proxy can reach it. nudge answers only requests for the host name in `--url`, and visitors can search only the repositories given with `--repo`.

**Who may log in.** nudge decides in the following order, and the first rule that applies wins.

1. An account in the deny file is refused.
2. An account in the invite file is admitted.
3. With `read:org`, nudge asks GitHub whether the account is an active member of the organization. An answer admits the account for the time given with `--recheck`, which is one hour by default.
4. Without `read:org`, or when the organization has not approved the app, nudge asks GitHub whether the account shows its membership in public.
5. An account that hides its membership is admitted when the file given with `--member-file` lists it.

The invite file and the deny file hold one numeric account id per line, and the text after a `#` is a comment. nudge reads a changed file again within a second. A file with a line that is not a number is not used, and nudge keeps the last good copy and prints a warning. A changed deny file ends the sessions of the accounts in it at their next request.

**Review requests to a team.** A login without `read:org` gets no team from GitHub's GraphQL API. With `--team-files REPO:DIR`, nudge takes the teams of the searched user from the organization's public team files, which are the YAML files in `DIR` and in the directories right below it. A user is in a team that lists the user under `members` or `maintainers`. nudge reads the files with one request, keeps the copy for all visitors and reads it again after an hour. When a read fails, nudge uses the copy for up to a day. For each pull request with a reviewer that GraphQL does not show, nudge asks GitHub's REST API for the requested reviewers, which costs one REST request, and keeps the answer with the pull request for 10 minutes. The files apply to the organization given with `--org`. The date of a request to a team is not known this way, so such a pull request counts as waiting since it was opened or marked ready.

**Sessions and tokens.** A session ends after 7 days, after one day without use (`--session-idle`), at "Log out", and when a sixth login of the same account replaces the oldest of five. Every time a session ends, nudge deletes its token at GitHub. When GitHub does not confirm a deletion, nudge tries again for up to 8 hours, which is the lifetime of a token. On SIGTERM or SIGINT, nudge deletes the tokens of all sessions, waits for a login that is under way, and exits within 60 seconds. If some tokens are still alive then, the log says how many.

**Limits.** All visitors share a small number of GitHub requests in flight (`--max-in-flight`), and each account gets at most `--per-account` of them. An account runs one search at a time. Two more searches of the account wait for a turn, and an identical search joins the one that runs. nudge answers 429 to any further search of the account. At most `--max-waiting` searches of all accounts wait for a turn, and the page shows the place in the queue. A search stops after `--search-deadline` seconds. nudge sends GitHub at most `--token-requests` login and refresh requests an hour and keeps a third of them for people who are logged in, so a flood of made-up logins cannot log anyone out.

**The log.** nudge writes one line to stderr for each login, refusal, search, token refresh and session end. A line names an account by its numeric id, and it holds no login name, token, code, cookie or query text.

```
nudge: login route=/auth/callback id=1001 rule=public-membership ms=412
nudge: search route=/api/search id=1001 repo=kubernetes/kubernetes status=200 prs=40 requests=14 points=11 ms=2210 teams=3 hidden=4 resolved=4
nudge: session-end id=1001 why=logout token-deleted=204
```

## Flags

```
--addr HOST:PORT    address to listen on; repeat for more (default 127.0.0.1:6090)
                    unix:/PATH listens on a unix socket and needs --url
--repo OWNER/NAME   repository shown at start; repeat to allow more (default kubernetes/kubernetes)
--user LOGIN        whose queue is shown at start (default: the login of the token)
--public-repos      when locked to the --repo list, also allow every public repository
--url URL           how browsers reach nudge: scheme, host and port, without a path
                    (default http://<first --addr>)
--cache-dir DIR     where OWNERS files are kept (default ~/.cache/nudge)
--open              open the page in a browser
--version
```

Flags for the GitHub login.

```
--scope SCOPES      what the login asks for (default: no scope)
--org NAME          only members of the organization may log in
--member-file REPO:PATH
                    with --org: also admit the accounts that the organization's public member file lists
--team-files REPO:DIR
                    with --org: without read:org, match review requests to a team from the
                    organization's public team files
--invite-file FILE  admit the accounts in FILE
--deny-file FILE    refuse the accounts in FILE, whatever else admits them
--recheck SECS      how long an answer of GitHub admits an account (default 3600)
--session-idle SECS a login ends after this long without use (default 86400)
--refresh-ahead SECS
                    a token is replaced this long before it expires (default 300)
--token-requests N  token requests sent to GitHub in an hour (default 600)
--require-login     for a public nudge; see above
--max-in-flight N   GitHub requests in flight at once, for all visitors (default 4)
--per-account N     GitHub requests in flight at once for one account (default 4)
--max-waiting N     searches that may wait for a turn, for all visitors (default 20)
--search-deadline SECS
                    a search stops after this long (default 120)
```

## Limits

- GitHub search returns at most 1000 results, and the page says so when a query matches more.
- nudge reads at most 500 changed files of a pull request. Lines in the files after the first 500 count as lines to read.
- nudge reads the last 30 comments and the last 60 request, assignment and push events of a pull request. A second search tells nudge whether the user is mentioned anywhere in the thread.
- nudge reads the first 100 checks and the first 60 review threads of a pull request, and the hover says when there are more. When all of the first 100 checks pass and there are more, the tests show as "not all read".
- nudge reads Prow's approval comment only from `k8s-ci-robot` and from the `kubernetes-prow` App, which are the accounts of the Kubernetes Prow. For a repository whose Prow uses another account, nudge shows no approval details.
- nudge reads OWNERS files from the base branch of each pull request, for the 6 most common base branches of a search.
- nudge keeps the details of a pull request for 10 minutes, and only while GitHub reports the same update time. "refresh" lowers the 10 minutes to 60 seconds.
- GitHub gives each user 5,000 points an hour for its GraphQL API, and the status line shows how many are left. A first search of about 150 pull requests uses about 60 points, and a repeated search uses 3. Most of the 60 points pay for the file lists of pull requests with more than 100 files. nudge keeps such a list until the head commit changes, the base branch moves, or the totals of the pull request change, so a reload after the 10 minutes uses about 20 points.
- GitHub gives no time for an ordinary push, so nudge goes by the dates of commits. A commit that was made before the user's last comment and pushed after it can be missed as a change.
- The first search of a repository takes longer because nudge downloads the OWNERS files. For `kubernetes/kubernetes` the first search takes about 25 seconds, and later searches take about 2 seconds.

## Development

```
cargo test
cargo run -- --ui-dir ui
```

With `--ui-dir`, nudge serves the page from the `ui` directory, so a change to the page shows after a reload. The page is plain JavaScript without a build step. The files in `ui` are compiled into the binary by `cargo build`.

[CONTRIBUTING.md](CONTRIBUTING.md) says what a pull request needs and where things are in the source.

## Security

Please report a security problem in private, as [SECURITY.md](SECURITY.md) describes.

## License

nudge is licensed under the Apache License 2.0. The text is in [LICENSE](LICENSE).

nudge is a personal project. It is not a project of Kubernetes, the Cloud Native Computing Foundation or GitHub.
