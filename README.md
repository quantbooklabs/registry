# Quantbook Registry

A small, self-contained package registry. It stores immutable, versioned packages — **services**, **logics**
and **node** releases — checks every upload against a manifest schema, and serves them over a plain HTTP API
that `curl` can drive. One binary, no external services: package files are content-addressed files on disk and
the metadata lives in an embedded BadgerDB.

- **Immutable versions.** A published `(name, version, file)` never changes. Uploading identical bytes again is
  a no-op; different bytes are a conflict.
- **Review or not.** With `review: required` a new version is invisible until a reviewer approves it; with
  `review: none` (private registries, development) it is published at once. Approved versions can be yanked.
- **Streaming.** Uploads are hashed and written to disk as they arrive; downloads are served from files with
  `Range`, `ETag` and a `Digest` header. Memory use does not depend on package size.
- **Update resolution.** `GET /v1/updates` answers "what is newer for the modules I have" for a given wire-protocol
  version.
- **Backup and copy.** Consistent snapshots to a file or an HTTP `PUT` target, and incremental copy into another
  registry.
- **Open by default.** With no admin key every endpoint works without a credential. Set one to require
  credentials for changes (and, optionally, for reads).

## Run it

```bash
go build -o registry ./cmd/registry
cp registry.example.yml registry.yml
./registry serve -config registry.yml
```

Or with Docker:

```bash
docker build -t registry .
docker run -d --name registry -p 8090:8090 -v registry-data:/data -e REGISTRY_ADMIN_KEY=change-me registry
```

For a server, `contrib/registry.service` is a hardened systemd unit. Put TLS in front with a reverse proxy, or set
`tls_cert` and `tls_key` in the configuration.

```bash
curl http://127.0.0.1:8090/healthz        # {"status": "ok"}
curl http://127.0.0.1:8090/v1/            # version, review mode, limits
```

## Configure

`registry.example.yml` lists every key with its default. The ones that matter first:

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8090` | address to serve on |
| `data_dir` | `./data` | holds `blobs/` (the files) and `meta/` (the database) |
| `review` | `required` | `required`: new versions start pending; `none`: published immediately |
| `public_read` | `true` | anonymous reads of approved packages (only when an admin key is set) |
| `admin_key` | *(unset)* | the root credential; prefer the `REGISTRY_ADMIN_KEY` environment variable |
| `limits.max_upload_mb` | `512` | one upload (tokens can lower it, not raise it) |
| `limits.min_free_mb` | `256` | refuse uploads below this much free disk |
| `backup`, `copy` | *(off)* | scheduled snapshots and scheduled copy to another registry |

**Authentication.** `REGISTRY_ADMIN_KEY` is the root credential. With it set, mutating requests need
`Authorization: Bearer <key>` or a token minted with it. Tokens carry scopes — `read`, `publish`, `review`,
`admin` — and may be restricted to a package-name prefix, to package kinds, to a maximum upload size, and to an
expiry; they are stored hashed and can be revoked. A token marked `delegate` may state the real user behind a
request with `X-Registry-Actor`, which is recorded as the publisher or reviewer.

```bash
export REGISTRY_URL=http://127.0.0.1:8090 REGISTRY_ADMIN_KEY=change-me
registry token create -name ci -scopes publish -prefix acme-    # prints the secret once
registry token list
registry token revoke <id>
```

## Package a module

A module is a directory with a `manifest.json` (validated against `pkgfmt/manifest.schema.json`):

```json
{
  "name": "Grid Maker",
  "itemType": "logic",
  "category": "market_making",
  "version": "1.2.0",
  "protocol": "1.1",
  "summary": "Symmetric quote grid.",
  "description": "Places a grid of quotes around the mid price."
}
```

```bash
registry pack -o dist ./grid-maker                    # a logic: its entry file plus README.md and config.yml
registry pack -o dist ./my-service                    # a service: compiles linux-amd64 and linux-arm64
registry pack -platforms=host ./my-service            # this machine only
registry pack -bin linux-arm64=./build/svc ./my-service   # a prebuilt binary (any language)
```

`pack` builds the zip, validates it with the rules the registry applies on upload, and prints its `sha256`.
The same inputs always produce the same zip.

## Publish

```bash
export REGISTRY_URL=https://registry.example.org REGISTRY_TOKEN=...
registry push ./grid-maker ./my-service               # packs directories, uploads zips as they are
registry push -channel beta dist/grid-maker-1.2.0.zip
```

or with plain `curl`:

```bash
curl -H "Authorization: Bearer $REGISTRY_TOKEN" --data-binary @dist/grid-maker-1.2.0.zip $REGISTRY_URL/v1/packages
```

`push` exits `0` when the content is published or was already there, `3` when the registry holds *different*
content for that version, `4` for a credential problem, `5` when the content is refused, `1` for anything else
(`-json` prints one object per upload — convenient in CI).

A node release is a manifest (`"itemType": "node"`) plus one binary per target:

```bash
registry release -manifest manifest.json -channel beta \
    linux-amd64=./node-amd64 linux-arm64=./node-arm64 linux-arm64@commercial=./node-arm64-c
```

Add `-key release.key` to sign every uploaded file (`registry keygen -o release.key` makes the key;
`registry sign` signs one file or works offline). The registry stores the detached signature and never sees
the private key; consumers verify it against the public key they trust — see `API.md` for the format.

## Review

```bash
curl -X POST -H "Authorization: Bearer $T" $R/v1/packages/grid-maker/1.2.0/approve
curl -X POST -H "Authorization: Bearer $T" -d '{"note":"needs a README"}' $R/v1/packages/grid-maker/1.2.0/reject
curl -X POST -H "Authorization: Bearer $T" -d '{"reason":"leaks a key"}' $R/v1/packages/grid-maker/1.2.0/yank
```

To publish and approve in one step, a credential with the `review` scope can add `?approve=1` to the upload
(`registry push -approve`, `registry release -approve`). Without that scope the registry answers `403`.

A pending version is visible and downloadable only to credentials with the `review` scope. A yanked version stays
in listings (marked yanked) but answers `410 Gone`, with its reason, to every download and is never offered as an
update.

## Read and download

```bash
curl "$R/v1/packages?kind=logic&sort=downloads"       # list, filter, search (q=), sort
curl $R/v1/packages/grid-maker                        # versions, files, download counts
curl -OJ $R/v1/packages/grid-maker/latest/download    # newest approved version
curl "$R/v1/updates?protocol=1.1&module=grid-maker@1.0.0"   # what is newer for the modules I have
```

Download counts are kept per file and summed per version and per package.

## Back up, copy, check

```bash
registry backup ./snapshot.tar                        # download a snapshot to this machine
registry backup 'file:///var/backups/registry-{ts}.tar'        # the registry writes it itself
registry backup 'https://bucket.example.org/r.tar?sig=...'     # or PUTs it (presigned URL, WebDAV, ...)
registry restore -data-dir ./data snapshot.tar        # into an empty directory, with the registry stopped

REGISTRY_COPY_TOKEN=... registry copy https://mirror.example.org   # incremental push to another registry
registry verify -registry $REGISTRY_URL               # re-hash every stored file; exit 1 on any problem
registry gc -registry $REGISTRY_URL -dry-run          # then without -dry-run: remove unreferenced files
```

A snapshot is one tar holding a consistent copy of the metadata and every stored file. `copy` remembers its
position per destination, never re-sends a file the destination already holds, and carries state changes
(approvals, yanks), signatures and deletions. `backup:` and `copy:` jobs can also run on a schedule from the
configuration.

## API

`API.md` documents every endpoint with a `curl` example, the error format and status codes, and the token model.

## Layout

```
cmd/registry/   the single binary: serve | pack | push | release | token | backup | restore | copy | verify | gc
pkgfmt/         manifest schema, versions, safe-zip rules (a public Go package)
client/         Go client for the HTTP API
internal/       server, store, blob, auth, pack, backup
e2e/            an in-process server driven over real HTTP
contrib/        systemd unit
```

## Develop

```bash
go vet ./... && go test ./...        # includes end-to-end tests over real HTTP
go test -race ./...
```

The module has no dependency on any other repository. Its manifest schema is embedded
(`pkgfmt/manifest.schema.json`) and is the contract with everything that produces packages — the
`pkgfmt/testdata/manifest/` fixtures list manifests that must be accepted and rejected, for anyone implementing
the format elsewhere.

## License

ISC License — see `LICENSE`.
