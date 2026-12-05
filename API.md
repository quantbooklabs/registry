# Registry HTTP API (v1)

Plain HTTP and JSON: request bodies are raw bytes (a zip, a binary, a JSON document), credentials are
a bearer token, and every endpoint can be driven with `curl`. Examples assume:

```bash
R=https://registry.example.org      # the registry's base URL
T=...                               # a token (or the admin key) when the registry requires one
```

## Conventions

- **Authentication.** `Authorization: Bearer $T`. A registry started **without** an admin key is *open*:
  every endpoint works without any credential. With an admin key set, mutations need a credential
  and anonymous reads follow the registry's `public_read` setting.
- **Scopes.** `read` (list, show, download), `publish` (upload), `review` (approve, reject, yank, see
  pending versions, change feed), `admin` (delete, tokens, audit log). `admin` implies every scope;
  `publish` and `review` imply `read`.
- **Errors.** Every error is JSON with a conventional status:

  ```json
  {"error": {"code": "conflict", "message": "feed 0.2.0 file \"any\" is already published with different content"}}
  ```

  | Status | `code` | Meaning |
  |---|---|---|
  | 400 | `bad_request` | malformed input |
  | 401 | `unauthorized` | credential missing or invalid (`WWW-Authenticate` is sent) |
  | 403 | `forbidden` | the credential lacks the scope, name prefix or kind |
  | 404 | `not_found` | no such package, version or file (or it is not visible to you) |
  | 409 | `conflict` | immutability violated, or an illegal state change |
  | 410 | `gone` | the version was yanked; `error.reason` carries the yank reason |
  | 413 | `too_large` | the upload exceeds the size limit |
  | 422 | `invalid_package`, `invalid_manifest`, `checksum_mismatch` | the content was refused |
  | 429 | `rate_limited` | too many anonymous requests (`Retry-After` is sent) |
  | 507 | `insufficient_storage` | the registry is low on disk space |

- **Immutability.** A published version's files never change. Uploading identical bytes again is a
  no-op (`200`); different bytes for the same version and target are `409`.
- **Review.** With `review: required` a new version starts `pending`: invisible and undownloadable
  except to credentials with the `review` scope, until approved. With `review: none` it is
  approved at once. A credential with the `review` scope (the admin key has it) can skip the wait by
  publishing with `?approve=1` (or `X-Registry-Approve: true`): the version starts `approved`. Any other
  credential sending the flag gets `403`, never a silently pending version. For a node release send it
  on the manifest and on every file upload. States: `pending → approved | rejected`, `approved → yanked`, `yanked → approved`.
- **Checksums.** Uploads accept `X-Checksum-Sha256: <hex>` and fail with `422` before anything is stored
  if the bytes differ. Downloads send `ETag`, `Digest` and `X-Checksum-Sha256`, and honour `Range`
  and `If-None-Match`.
- **Channels.** A version is published on `stable` (default) or `beta` (`?channel=beta`). `latest` on
  `stable` considers stable versions; on `beta` it considers stable and beta.

## Package kinds

| Kind | Files | Metadata comes from |
|---|---|---|
| `service`, `logic` | one zip, target `any` | the `manifest.json` inside the zip |
| `node` | one raw binary per target, e.g. `linux-arm64` (optional `?variant=`) | a `manifest.json` (`itemType: "node"`) uploaded once per version, before its binaries |

The manifest format is the published `manifest.schema.json`. The package name is derived from the
manifest's `name`: lower-cased, runs of characters outside `a-z 0-9` become `-`.

## Service

### `GET /healthz`

```bash
curl $R/healthz
# {"status": "ok"}
```

### `GET /v1/`

Version, review mode, authentication mode and limits.

```bash
curl $R/v1/
```

## Publishing

### `POST /v1/packages` — publish a service or logic

The body is the zip. Name, version and kind come from its `manifest.json`. Scope: `publish`.

```bash
curl -H "Authorization: Bearer $T" --data-binary @feed-0.2.0.zip $R/v1/packages
curl -H "Authorization: Bearer $T" -H "X-Checksum-Sha256: $(sha256sum feed-0.2.0.zip | cut -d' ' -f1)" \
     --data-binary @feed-0.2.0.zip "$R/v1/packages?channel=beta"
```

`201` when created, `200` when the identical package was already published:

```json
{"name": "feed", "version": "0.2.0", "kind": "service", "state": "pending", "channel": "stable",
 "target": "any", "sha256": "…", "size": 5391234, "created": true,
 "download_path": "/v1/packages/feed/0.2.0/download"}
```

The zip is checked before anything is stored: entry count, safe paths, an extension allow-list (the
manifest's executables are exempt), a decompressed-size limit, a valid manifest, and that every entry the
manifest names exists. A zip that fails is `422 invalid_package` and leaves nothing behind.

### `PUT /v1/packages/{name}/{version}/manifest` — start a node release

```bash
curl -H "Authorization: Bearer $T" -T manifest.json \
     "$R/v1/packages/quantbook-node/0.16.0/manifest?channel=beta"
```

The manifest's `name` and `version` must match the URL and its `itemType` must be `node`.

### `PUT /v1/packages/{name}/{version}/files/{target}` — upload one binary

```bash
curl -H "Authorization: Bearer $T" -T quantbook-0.16.0-linux-arm64 \
     $R/v1/packages/quantbook-node/0.16.0/files/linux-arm64
curl -H "Authorization: Bearer $T" -T quantbook-0.16.0-commercial-linux-arm64 \
     "$R/v1/packages/quantbook-node/0.16.0/files/linux-arm64?variant=commercial"
```

The version's manifest must be uploaded first (`404` otherwise). While a version is under review, or
approved by a registry with `review: required`, its set of files is fixed: adding a new target is `409`.

### `PUT /v1/packages/{name}/{version}/files/{target}/signature` — attach a signature

Stores a detached signature over the file's *release descriptor* (see below). The registry never holds
a private key and does not verify the signature. A signature is set once; repeating the same value is a
no-op, a different one is `409`.

```bash
curl -H "Authorization: Bearer $T" -T file.sig \
     $R/v1/packages/quantbook-node/0.16.0/files/linux-arm64/signature
curl $R/v1/packages/quantbook-node/0.16.0/files/linux-arm64/descriptor     # the exact bytes to sign
```

The descriptor is deterministic JSON: name, version, kind, target, variant, channel, `sha256`, size, protocol and —
when the manifest declares one — `data_format` (omitted otherwise, so a module's descriptor never changes). The
**signed bytes are that document with surrounding whitespace removed** (the endpoint adds a trailing newline).

The registry treats a signature as an opaque string, but the tooling here (`registry keygen`, `registry sign`,
`registry release -key`) and the Quantbook node use one convention:

```
ed25519:<key id>:<standard base64 of the 64-byte signature>
```

The key id is the first 16 hex digits of the SHA-256 of the raw 32-byte public key, so a verifier holding several
keys (a rotation) picks the right one. A private key file is one line of base64. `schema/testdata/signature/vector.json`
is a shared test vector for implementations of this format.

```bash
registry keygen -o release.key                                   # prints the public key to pin in nodes
registry release -registry $R -manifest m.json -key release.key linux-amd64=./node   # upload + sign every file
registry sign -key release.key -registry $R -version 0.16.0 -target linux-arm64      # sign one file
registry sign -key release.key -descriptor descriptor.json       # offline: print the signature
```

## Reading

### `GET /v1/packages` — list

Query: `kind=service|logic|node`, `q=<text>` (name, summary, description, category), `sort=name|updated|downloads`,
`limit` (1–500, default 100), `offset`, and `all=1` (a `review` credential: include pending and rejected).

```bash
curl "$R/v1/packages?kind=service&sort=downloads&limit=20"
curl "$R/v1/packages?q=coinbase"
```

```json
{"packages": [{"name": "feed", "kind": "service", "summary": "…", "category": "connectors",
               "latest": "0.2.0", "versions": 3, "downloads": 128, "updated_at": "…"}], "total": 1}
```

### `GET /v1/packages/{name}` — a package and its versions

```bash
curl $R/v1/packages/feed
```

Versions are newest first (SemVer order). Each lists its state, channel, protocol, publisher, yank
reason, per-file `sha256`, `size`, `downloads`, and `download_path`. `downloads` is counted per file and
summed per version and per package. Yanked versions are shown as yanked.

### `GET /v1/packages/{name}/{version}` — one version, with its manifest

`{version}` may be `latest` (with `?channel=`).

```bash
curl $R/v1/packages/feed/0.2.0
curl "$R/v1/packages/quantbook-node/latest?channel=stable"
```

For `latest` on a node package the response lists every file's target, `sha256`, size and download path.

### `GET /v1/packages/{name}/{version}/download` — download

```bash
curl -OJ $R/v1/packages/feed/latest/download
curl -OJ $R/v1/packages/feed/0.2.0/download
curl -r 0-1023 $R/v1/packages/feed/0.2.0/download -o first-kb       # Range
```

A version with several files needs a target:

```bash
curl -o quantbook "$R/v1/packages/quantbook-node/0.16.0/files/linux-arm64"
curl -o quantbook "$R/v1/packages/quantbook-node/latest/files/linux-arm64?channel=stable"
curl "$R/v1/packages/quantbook-node/0.16.0/download?target=linux-arm64"
```

A **yanked** version returns `410 Gone` with the reason, even when requested by exact version. A
download is counted when a full `200` response completes; ranged and conditional requests, `HEAD` and
aborted transfers are not counted.

### `GET /v1/packages/{name}/{version}/contents[/{path}]` — look inside a module zip

```bash
curl $R/v1/packages/feed/0.2.0/contents                  # entries and sizes
curl $R/v1/packages/feed/0.2.0/contents/README.md        # one text file (json, md, lua, js, mjs, toml, yaml, yml, txt)
```

### `GET /v1/updates` — what is newer for the modules I have

```bash
curl "$R/v1/updates?protocol=1.1&module=feed@0.1.0&module=grid-maker@1.4.2"
curl "$R/v1/updates?protocol=1.1&channel=beta&module=feed@0.1.0"
```

For each known module: `update` is the newest approved version that is newer than the installed one and
compatible with the node's wire protocol (equal major, the package's minor not newer); `blocked` is the
newest approved newer version that is *not* compatible (`needs_newer_quantbook: true`), when it is newer
than `update`. `update.notes` lists the notes of every compatible version up to the one offered. Pending,
rejected and yanked versions are never offered. Unknown modules are omitted; malformed entries are
reported in `errors`. At most 100 modules per request.

```json
{"protocol": "1.1", "errors": [],
 "updates": [{"name": "feed", "title": "Feed", "item_type": "service", "installed": "0.1.0",
              "update": {"version": "0.2.0", "date": "2026-11-15", "note": "…", "protocol": "1.1",
                         "sha256": "…", "size_bytes": 5391234,
                         "download_path": "/v1/packages/feed/0.2.0/download",
                         "notes": [{"version": "0.2.0", "note": "…"}]},
              "blocked": null}]}
```

## Review and removal

Scope `review` for the first four, `admin` for the last two. All accept an optional JSON body
`{"note": "…"}` (for `yank`, `{"reason": "…"}` — it is returned to anyone who tries to download).

```bash
curl -X POST -H "Authorization: Bearer $T" $R/v1/packages/feed/0.2.0/approve
curl -X POST -H "Authorization: Bearer $T" -d '{"note":"needs a README"}' $R/v1/packages/feed/0.2.0/reject
curl -X POST -H "Authorization: Bearer $T" -d '{"reason":"leaks a key"}' $R/v1/packages/feed/0.2.0/yank
curl -X POST -H "Authorization: Bearer $T" $R/v1/packages/feed/0.2.0/unyank
curl -X DELETE -H "Authorization: Bearer $T" $R/v1/packages/feed/0.2.0     # hard delete one version
curl -X DELETE -H "Authorization: Bearer $T" $R/v1/packages/feed           # every version
```

An illegal change (for example approving an approved version) is `409`. Approving needs at least one
file. A hard delete removes the records; the stored bytes are reclaimed by `gc` (see Backup, copy and maintenance).

## Change feed and audit log

```bash
curl -H "Authorization: Bearer $T" "$R/v1/changes?since=0&limit=100"     # scope: review
curl -H "Authorization: Bearer $T" "$R/v1/audit?limit=50"                 # scope: admin
```

The change feed is a numbered, ordered list of package mutations (`version`, `file`, `signature`, `approve`,
`reject`, `yank`, `unyank`, `delete`, `import`); poll it with the last `seq` you saw. The audit log records who did what,
including token management.

## Backup, copy and maintenance

All of these need the `admin` scope.

```bash
curl -H "Authorization: Bearer $T" $R/v1/admin/backup -o snapshot.tar          # stream a snapshot
curl -X POST -H "Authorization: Bearer $T" -d '{"url":"file:///var/backups/reg-{ts}.tar"}' $R/v1/admin/backup
curl -X POST -H "Authorization: Bearer $T" -d '{"url":"https://bucket.example.org/reg.tar?sig=…"}' $R/v1/admin/backup
```

A snapshot is one tar: the metadata (a consistent point-in-time stream) and every stored file. The
`POST` form makes the registry deliver it itself: `file:///absolute/path` is written atomically, an
`https://` URL (or `http://` to a loopback address) receives a single `PUT` with a `Content-Length`,
which is what presigned object-store URLs require. `{ts}` in the URL becomes the UTC time. The
response reports the target (without its query string), the size and the SHA-256. Restore with
`registry restore -data-dir <empty dir> snapshot.tar` while the registry is stopped.

```bash
curl -X POST -H "Authorization: Bearer $T" $R/v1/admin/verify            # re-hash every stored file
curl -X POST -H "Authorization: Bearer $T" "$R/v1/admin/gc?dry_run=1"    # what garbage collection would remove
curl -X POST -H "Authorization: Bearer $T" "$R/v1/admin/gc?min_age=1h"   # remove unreferenced files
```

`verify` checks every stored file against its recorded digest and size, and that every file a version
names is present; the report lists each problem with the versions affected. `gc` removes stored files
that no version references (left by hard deletes or refused uploads). It never removes a referenced
file, and keeps unreferenced files uploaded within `min_age` (default `1h`) because a publish may be
about to claim them.

```bash
curl -X POST -H "Authorization: Bearer $T" -d '{"url":"https://mirror.example.org","token":"<its admin key>"}' $R/v1/admin/copy
```

`copy` pushes everything that changed since the last copy to that destination: new versions, state
changes (approve, yank, …), signatures, download counts and deletions. Its position is remembered per
destination, advanced after every change, so an interrupted copy resumes where it stopped. Files the
destination already holds are found by digest and not sent again. A version the destination holds with
*different* content is a conflict and stops the copy.

The destination side is three admin endpoints, usable on their own for migrations:

```bash
curl -I -H "Authorization: Bearer $T" $R/v1/admin/blobs/<sha256>                     # 200 if stored, 404 if not
curl -X PUT -H "Authorization: Bearer $T" -T file $R/v1/admin/blobs/<sha256>          # refused unless the bytes hash to <sha256>
curl -X PUT -H "Authorization: Bearer $T" -d @version.json $R/v1/admin/import          # a complete version record
```

An imported version keeps its state, review and yank details, timestamps, publisher, signatures and
download counts, and every file it names must already be stored (`409` otherwise). Importing is
idempotent and respects immutability: the same version with different content is `409`.

## Tokens

Scope `admin`. A token's secret is returned **once**, when it is created, and stored only as a hash.

```bash
curl -X POST -H "Authorization: Bearer $T" -d '{
  "name": "acme-ci",
  "scopes": ["publish"],
  "prefix": "acme-",
  "kinds": ["service", "logic"],
  "max_upload_bytes": 104857600,
  "expires_in": 2592000
}' $R/v1/tokens
curl -H "Authorization: Bearer $T" $R/v1/tokens
curl -X DELETE -H "Authorization: Bearer $T" $R/v1/tokens/<id>            # revoke
```

| Field | Meaning |
|---|---|
| `scopes` | one or more of `read`, `publish`, `review`, `admin` |
| `prefix` | the token may only touch packages whose name starts with this |
| `kinds` | the token may only touch these package kinds |
| `max_upload_bytes` | a per-upload cap, lower than the server's |
| `delegate` | the token may state the real user with `X-Registry-Actor: <user>`; that name is recorded as publisher or reviewer |
| `expires_in` / `expires_at` | lifetime in seconds / absolute RFC 3339 time |

Command-line equivalents: `registry token create|list|revoke` (the admin key in `REGISTRY_ADMIN_KEY`).
