# Contributing

Memory Gate is a reference implementation maintained by one person on a best-effort basis. Small, focused changes
with tests are the ones most likely to be merged. For anything larger, open an issue first.

Security problems do not go in issues or pull requests: see [SECURITY.md](SECURITY.md).

## Running the tests

You need [uv](https://docs.astral.sh/uv/), Python 3.12 or later, and for the full suite a disposable PostgreSQL 16+
server and Docker.

```sh
uv sync
uv run pytest -q
```

Without a database the tests in `tests/db/` are skipped, and without Docker the backup tests are. To run
everything, start a throwaway server and point the tests at it:

```sh
docker run -d --name mg-pg-test -e POSTGRES_PASSWORD='<password>' -p 127.0.0.1:55434:5432 postgres:17
export MG_TEST_ADMIN_DSN="postgresql://postgres:<password>@127.0.0.1:55434/postgres"
MG_TEST_REQUIRE_DB=1 MG_TEST_REQUIRE_DOCKER=1 uv run pytest -q
docker rm -f mg-pg-test
```

| Variable | Effect |
|---|---|
| `MG_TEST_ADMIN_DSN` | a superuser DSN of the disposable server. Each test creates and drops its own database |
| `MG_TEST_REQUIRE_DB` | a missing database is a failure instead of a skip (CI sets it) |
| `MG_TEST_REQUIRE_DOCKER` | a missing Docker is a failure instead of a skip (CI sets it) |
| `MG_HYPOTHESIS_PROFILE` | `dev` (default), `ci` (the same examples on every run; also chosen when `CI` is set) or `deep` (a longer local search) |
| `MG_TEST_BACKUP_NETWORK`, `MG_TEST_BACKUP_PGHOST`, `MG_TEST_BACKUP_PGPORT` | only when the backup tests' client container cannot reach the test database by itself: the Docker network to join (for example `container:mg-pg-test`) and the host and port as seen from there |

Roles are cluster-wide, so never point `MG_TEST_ADMIN_DSN` at a server that holds real data.

What is where:

- `tests/` holds unit tests; `tests/db/` needs the database.
- `tests/security/` and `tests/db/security/` run every tool over the hostile corpus in `tests/hostile.py` and use
  Hypothesis for generated inputs.
- `tests/kit/` covers the governance kit. `test_backup_restore.py` runs real containers (about twenty seconds).
- `tests/test_docs.py` checks the documentation against the code: links, anchors, environment variables,
  commands, error codes, test references.

CI also runs these, and so should you before a pull request:

```sh
uv run python scripts/check_personal_data.py
uv run python scripts/sync_guard_shared.py --check
shellcheck -s sh kit/backup/mg_backup.sh kit/backup/mg_restore_test.sh demo/setup.sh
```

The two guards in `kit/hooks/` share their shell parser as an identical block in both files: edit it in
`guard_secrets.py`, then run `python scripts/sync_guard_shared.py`.

## Rules for a change

- **A security-relevant change comes with a test and a row in
  [`docs/threat-tests.md`](docs/threat-tests.md).** If it closes a gap, the row says which threat it covers. If
  it opens or documents one, the limitation goes in [`docs/threat-model.md`](docs/threat-model.md).
- **A change to the grants in `schema/` changes `EXPECTED_PRIVILEGES` in `memory_gate/verify.py` and the table in
  `schema/README.md` too.** The verifier's tests fail until all three agree.
- **Documentation is tested.** A new environment variable, command, error code or failure reason has to be
  documented, or `tests/test_docs.py` fails.
- **No personal data.** No real names, email addresses, host names, paths under a home folder or account
  identifiers, in code, tests, examples or commit messages. Use `alice`, `bob`, `example.com` and addresses under
  `.invalid`. `scripts/check_personal_data.py` checks the generic patterns.
- **No secrets, not even fake ones that look real.** The CI runs a secret scanner.
- **Plain words in the documentation.** Say what a thing does, what it does not do, and what is not covered. No
  claim without a test behind it.

## What will likely be declined

Memory Gate stays a small reference implementation of one idea. These are reasonable things to want, and they
belong in a fork or another project:

| Request | Why not here |
|---|---|
| An OAuth authorization server | a large surface to get right and to keep right, for a project with one maintainer |
| A hosted service, or multi-tenant features | the project is something you run yourself |
| A web interface for review | the terminal tool is the smallest place in which to make hostile text visible; a web page is a new attack surface |
| Vector or semantic search | it needs a model, keys and an index outside the wall, or a much larger design |
| Back ends other than Postgres | the wall is made of Postgres roles and views; another back end would be another project |
| Several vaults in one deployment, Windows support | out of scope for now |

Fixes to the invariants, to the tools and to the documentation are always in scope.

## Licence of contributions

The project is licensed under Apache-2.0. By submitting a contribution you agree that it is licensed under the
same terms (inbound = outbound, section 5 of the licence). There is no separate contributor agreement.
