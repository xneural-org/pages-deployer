# pages-deployer

pages-deployer publishes static sites uploaded by GitHub Actions workflows. A workflow sends a
gzipped tar of its built site to `POST /_deploy`, authenticated with its
[GitHub Actions OIDC token](https://docs.github.com/en/actions/concepts/security/openid-connect).
The deployer publishes it to `<root>/<owner>/<repo>`. Repositories need no deploy secrets.

The repository comes from the token's `repository` claim, never from the request. A workflow can
only replace the site of its own repository.

The deployer only writes files. A separate web server serves the content directory, and handles
TLS, authentication and authorization.

## Checks

An upload is accepted only if

- the token is an RS256 JWT signed by GitHub Actions (`https://token.actions.githubusercontent.com`),
  valid at the time of the request, and issued for the configured audience,
- the numeric ID of the repository owner (`repository_owner_id`) is in the allowlist. IDs are used
  instead of names, because someone else can register a name after its owner is renamed or deleted,
- the workflow was triggered by an allowed event (`event_name`, default `push`,
  `workflow_dispatch` and `schedule`). Events such as `pull_request_target`, `workflow_run` and
  `issue_comment` can handle content from pull requests or issues, possibly from forks, and could
  otherwise publish it,
- if `-allowed-ref` is set, the workflow ran for a ref that matches one of its patterns (`ref`,
  such as `refs/heads/main`). By default any ref may publish,
- the token is valid for at most 10 minutes (GitHub issues them for 5),
- the token has not been used before. A token deploys once, whether the deploy succeeds or not, so
  a token that leaks from a workflow cannot be replayed. Used tokens are remembered in memory
  until they expire. A restart forgets them, so the deployer accepts only tokens issued after it
  started (plus one minute of allowed clock skew). A deploy that runs into a restart fails and
  succeeds when the workflow is rerun.

## Publishing

The archive is extracted into a new release directory, then the release is activated by atomically
replacing a symlink. A request sees either the old or the new site, never a partially written one.
Older releases of the repository are removed afterwards.

By default any branch or tag of an allowed repository may publish, and the most recent deploy
replaces the site. A deploy from a branch is only as reviewed as that branch: anyone who can push a
branch with a workflow can publish from it. Set `-allowed-ref refs/heads/main` when sites should
only be published from reviewed code.

```text
<root>/<owner>/<repo>                      symlink to ../.releases/<owner>/<repo>/<id>
<root>/.releases/<owner>/<repo>/<id>/...   the extracted site
```

The web server must not serve `.releases`.

The archive must be a gzipped tar of regular files and directories. Symlinks, hard links, devices,
absolute paths and paths that leave the archive root are rejected. All writes go through an
`os.Root`, which confines them to the release directory.

`-max-files` counts files and directories, including directories that only appear in the path of
a file, so it bounds the inodes a site takes. The archive's root entry (`./`) is not counted. Entry
names are limited to 4096 bytes, and each part of a name to 255 bytes.

Deploys of the same repository run one after another, in the order they arrive. Different
repositories deploy in parallel.

## Limits of the design

All sites share one origin. A script in one site can read every other site the visitor may see.
If the web server restricts sites per repository, serve each site from its own host name or send
a `Content-Security-Policy: sandbox` header, or accept that every allowed repository can read all
sites.

The web server must serve the files as they are. A server that interprets uploaded files, such as
`.htaccess` or scripts, hands its configuration to every allowed repository.

The deployer never removes a site. The site of a renamed, transferred or deleted repository stays
published until `<root>/<owner>/<repo>` and `<root>/.releases/<owner>/<repo>` are removed by hand.

## Responses

| Status | Meaning |
|---|---|
| `200` | Published. The JSON body contains `repository`, `release` and, with `-public-url`, `url`. |
| `400` | The archive is invalid. |
| `401` | The bearer token is missing, invalid, expired or was already used. |
| `403` | The token is valid, but the owner, event or ref may not publish. |
| `405` | The method is not `POST`. |
| `413` | The upload exceeds `-max-upload-size`. |
| `500` | Server error. The details are in the log. |

Error bodies are JSON: `{"error": "..."}`.

`GET /healthz` answers `200` while the deployer is running.

## Configuration

| Flag | Default | Description |
|---|---|---|
| `-root` | required | Directory the sites are published to |
| `-audience` | required | `aud` claim the OIDC tokens must carry, e.g. the public URL. Use a value no other service accepts: that service could deploy with the tokens it receives. |
| `-allowed-owner-id` | required | Numeric ID of a GitHub user or organization that may publish. Repeatable or comma-separated. |
| `-allowed-event` | `push`, `workflow_dispatch`, `schedule` | Workflow event that may publish, as named in the token's `event_name` claim. Repeatable or comma-separated. An unknown event is rejected at startup. |
| `-allowed-ref` | any ref | Pattern of the Git refs that may publish, matched against the token's `ref` claim. A full ref such as `refs/heads/main`, in which `*` stands for any characters within one part of the ref and `**` for any characters: `refs/heads/release/*`, `refs/tags/v*`, `refs/heads/**`. Repeatable or comma-separated, a ref must match one of the patterns. Set `refs/heads/main` to publish only from reviewed code. A pattern that does not start with `refs/`, or that holds characters no ref can contain, is rejected at startup. |
| `-public-url` | | Base URL of the sites, reported back to the workflow |
| `-listen` | `:8080` | Address to listen on |
| `-max-upload-size` | `64MiB` | Largest accepted upload |
| `-max-extracted-size` | `1GiB` | Largest accepted unpacked site |
| `-max-files` | 100000 | Most files and directories accepted in one site |

Sizes are whole numbers with a unit: `KiB`, `MiB`, `GiB` and `TiB` are powers of 1024, `kB`, `MB`,
`GB` and `TB` powers of 1000. A number without a unit is a number of bytes.

`-root` must exist and be writable when the deployer starts.

Look up the ID of an organization with `gh api orgs/<org> --jq .id`, or of a user with
`gh api users/<user> --jq .id`.

## Running

The image is published as `ghcr.io/xneural-org/pages-deployer` for `linux/amd64` and
`linux/arm64`. Releases are tagged `1.2.3`, `1.2` and `1`. Builds of `main` are tagged `main` and
`sha-<commit>`. Images of `main` are removed 7 days after they are built, except the one currently
tagged `main`. Pin a version, or the digest of a version, in production.

The image runs as the unprivileged user `65532` by default. Run the container as the user that
owns the content directory, with a read-only file system:

```yaml
services:
  pages-deployer:
    image: ghcr.io/xneural-org/pages-deployer:0.1.0
    user: "999:1000"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # On SIGTERM the deployer accepts no new uploads and gives running deploys 30 seconds to
    # finish. Docker kills the container after 10 seconds by default, so allow it longer.
    stop_grace_period: 40s
    command:
      - -root=/srv/pages
      - -audience=https://pages.example.com
      - -public-url=https://pages.example.com
      - -allowed-owner-id=12345678
    volumes:
      # A bind mount. Docker copies the image's directory with its owner and mode into an empty
      # named volume, which can lock the deployer out.
      - /opt/pages/static:/srv/pages
```

Route `/_deploy` on the public host to the container, without the authentication the sites use.
The deployer verifies the token itself. Nothing else needs to be routed to it.

## Deploying from a workflow

The action in this repository uploads a built site:

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    # Deploys are published in the order they arrive. Without this, an older commit whose build
    # takes longer would replace a newer one.
    concurrency:
      group: pages
      cancel-in-progress: true
    permissions:
      contents: read
      # Required to request the OIDC token
      id-token: write
    steps:
      # Build the site into _site/

      - name: Deploy
        id: deploy
        uses: xneural-org/pages-deployer@v0.1.0
        with:
          url: https://pages.example.com
          directory: _site
          exclude: |
            *.map
            drafts

      - name: Show the URL
        env:
          SITE_URL: ${{ steps.deploy.outputs.url }}
        run: echo "Published at ${SITE_URL}"
```

Pin the action to the commit SHA of a release, like other third-party actions.

| Input | Default | Description |
|---|---|---|
| `url` | required | Base URL of the deployer. The site is uploaded to `<url>/_deploy`. Must be `https`, except for a deployer on the runner itself (`127.0.0.1`, `localhost`, `[::1]`). |
| `directory` | required | Directory that holds the built site. Its contents become the root of the site. |
| `exclude` | | Paths to leave out, one per line, as GNU tar `--exclude` patterns: `*.map` leaves out every source map, `drafts` every file or directory named `drafts`. `.git` is always left out. |
| `audience` | `url` | Audience of the OIDC token, the deployer's `-audience` |
| `connect-timeout-seconds` | `10` | Seconds to wait for a connection to GitHub's token endpoint and to the deployer |
| `upload-timeout-seconds` | `600` | Seconds the upload may take, including the time the deployer needs to publish the site. The deployer gives up on an upload after 15 minutes. |

| Output | Description |
|---|---|
| `url` | URL of the published site, empty if the deployer has no `-public-url` |
| `release` | ID of the published release |
| `repository` | Repository the site was published for, as `<owner>/<repo>` |

The action needs a Linux runner with GNU tar, curl and jq, as GitHub's Ubuntu runners have. It
stores hard links as regular files, and fails before uploading if the site contains symlinks:
they could point outside the directory, and the deployer rejects them. Each run requests a new
token, because a token deploys once, so rerunning a failed job retries the deploy.

## Development

```sh
go test -race ./...
golangci-lint run
shellcheck action.sh
```

The module has no dependencies outside the Go standard library.
