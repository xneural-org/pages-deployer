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
- the workflow runs on an allowed ref (`ref`, default `refs/heads/main`),
- the workflow was not triggered by `pull_request_target`, which runs with the base branch's ref
  and could otherwise publish pull request code.

## Publishing

The archive is extracted into a new release directory, then the release is activated by atomically
replacing a symlink. A request sees either the old or the new site, never a partially written one.
Older releases of the repository are removed afterwards.

```text
<root>/<owner>/<repo>                      symlink to ../.releases/<owner>/<repo>/<id>
<root>/.releases/<owner>/<repo>/<id>/...   the extracted site
```

The web server must not serve `.releases`.

The archive must be a gzipped tar of regular files and directories. Symlinks, hard links, devices,
absolute paths and paths that leave the archive root are rejected. All writes go through an
`os.Root`, which confines them to the release directory.

Deploys of the same repository run one after another. Different repositories deploy in parallel.

## Responses

| Status | Meaning |
|---|---|
| `200` | Published. The JSON body contains `repository`, `release` and, with `-public-url`, `url`. |
| `400` | The archive is invalid. |
| `401` | The bearer token is missing or invalid. |
| `403` | The token is valid, but the owner, ref or event may not publish. |
| `405` | The method is not `POST`. |
| `413` | The upload exceeds `-max-upload-bytes`. |
| `500` | Server error. The details are in the log. |

Error bodies are JSON: `{"error": "..."}`.

## Configuration

| Flag | Default | Description |
|---|---|---|
| `-root` | required | Directory the sites are published to |
| `-audience` | required | `aud` claim the OIDC tokens must carry, e.g. the public URL |
| `-allowed-owner-id` | required | Numeric ID of a GitHub user or organization that may publish. Repeatable or comma-separated. |
| `-allowed-ref` | `refs/heads/main` | Git ref that may publish. Repeatable or comma-separated. |
| `-public-url` | | Base URL of the sites, reported back to the workflow |
| `-listen` | `:8080` | Address to listen on |
| `-max-upload-bytes` | 512 MiB | Largest accepted upload |
| `-max-extracted-bytes` | 2 GiB | Largest accepted unpacked site |
| `-max-files` | 100000 | Most files accepted in one site |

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
    image: ghcr.io/xneural-org/pages-deployer:1
    user: "999:1000"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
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
The deployer verifies the token itself.

## Deploying from a workflow

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      # Required to request the OIDC token
      id-token: write
    env:
      PAGES_URL: https://pages.example.com
    steps:
      # Build the site into _site/

      - name: Deploy
        run: |
          token="$(curl -sSf -G -H "Authorization: Bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
            --data-urlencode "audience=${PAGES_URL}" "${ACTIONS_ID_TOKEN_REQUEST_URL}" | jq -r .value)"
          echo "::add-mask::${token}"
          tar -C _site -czf "${RUNNER_TEMP}/site.tar.gz" .
          curl -sS --fail-with-body \
            -H "Authorization: Bearer ${token}" \
            -H "Content-Type: application/gzip" \
            --data-binary "@${RUNNER_TEMP}/site.tar.gz" \
            "${PAGES_URL}/_deploy"
```

## Development

```sh
go test -race ./...
golangci-lint run
```

The module has no dependencies outside the Go standard library.
