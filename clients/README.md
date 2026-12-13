# Clockchain v1 public clients

## Try it with curl

The public origin is `https://clockchain.timepointai.com`. No key is needed.

```sh
curl -s https://clockchain.timepointai.com/public/v1/health
curl -s https://clockchain.timepointai.com/public/v1/snapshot
curl -s "https://clockchain.timepointai.com/public/v1/subjects/95f7fe1657244266479c74a54779f953972d92f2b6d5712383a9ad87a75185b6?as_of=7fffffffffffffffffffffffffffffffffffffffc5928dc00000000000000000"
```

The third line reads one subject as of one time. Both values come from the
snapshot:

- **Subject id.** `subjects[0].subject` in the snapshot is an array of 32 byte
  values. Write each byte as two lowercase hex digits to get the 64-character
  id.
- **`as_of`.** `revisions[0].asserted_time.coordinate` is a time coordinate in
  the same array form; convert it the same way. The one above is 1968-12-09.
  Leave `?as_of=...` off to get the current reading.

This prints the first subject id of the snapshot as hex:

```sh
curl -s https://clockchain.timepointai.com/public/v1/snapshot \
  | python3 -c 'import json,sys; print(bytes(json.load(sys.stdin)["subjects"][0]["subject"]).hex())'
```

`as_of` is never a date string: `?as_of=1968-12-09` answers
`400 {"error":"invalid_as_of"}`. To turn a date into a coordinate, use
`coordinate_from_date` (Python) or `coordinateFromDate` (TypeScript); see
[Formats](#formats). Every refusal code is listed under "Error codes" in
[docs/PUBLIC-ACCESS.md](../docs/PUBLIC-ACCESS.md#error-codes). The limit is 60
requests a minute for each client address.

## Clients

Typed clients for the G5 public read API, `/public/v1`
([STAGE-G.md](../docs/design/STAGE-G.md), G5). That API is unauthenticated,
GET-only, and its JSON equals the node's v1 read routes minus `instance`.

| Route | Python | TypeScript |
|---|---|---|
| `GET /public/v1/health` | `health()` | `health()` |
| `GET /public/v1/snapshot` | `snapshot(fold_version, fold_manifest)` | `snapshot(foldVersion, foldManifest)` |
| `GET /public/v1/subjects/{id}?as_of=` | `subject(id, as_of)` | `subject(id, asOf)` |
| `GET /public/v1/revisions/{rev}/prose` | `prose(rev)` | `prose(rev)` |
| `GET /public/v1/support?from=&to=&as_of=` | `support(from_, to, as_of)` | `support(from, to, asOf)` |
| `GET /public/v1/receipts/{event}` | `receipt(event)` | `receipt(event)` |

`receipt(event)` returns the node's receipts for one admitted event, typed as
`{event, receipts}`. Each receipt is a G4 `NodeReceiptV1`: the signed bytes as
hex (`receipt`), their SHA-256 (`receipt_digest`, checked by the client), the
node key, the event, `received_at` (Unix microseconds when the node saw the
event, not a historical time) and the decoded admission result. The clients
do not verify the node's signature; the bytes are what a verifier checks. An
event the node holds no receipt for answers `404 no_receipt`. That includes
every event on a node without a receipt key (`CC_V1_NODE_SEED`).

## Guarantees

Both clients do the following:

- **They send no credential.** Requests carry only `Accept: application/json`.
  No option exists to add a token, and cookies are omitted.
- **They refuse redirects.** A 3xx response is an error, so every answer
  comes from the URL that was asked.
- **They use no proxy from the environment.** The Python transport ignores
  `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and the rest. Node's `fetch` reads
  them only when `NODE_USE_ENV_PROXY` is set; leave it unset.
- **They check arguments before sending.** Ids, hashes and `as_of` must be
  exactly 64 lowercase hex characters. The two fold parameters go together or
  not at all.
- **They fail closed.** A response is refused with `ProtocolError` if it:
  - is not a JSON object;
  - lacks a required field or has a field of the wrong type;
  - carries a malformed hash;
  - answers for a different subject, revision, `as_of`, endpoint pair or
    pinned fold than the one requested;
  - has a status and visibility that disagree, or prose and availability that
    disagree;
  - serves a revision for a subject that is not visible;
  - has a support verdict other than `Supported` or `Unsupported`;
  - (for `/health` only) carries an `instance` or a `ledger` other than `v1`.
- **They return typed refusals.** A refusal such as `{"error":"invalid_query"}`
  becomes `PublicApiError(status, error)`, never an empty result.
- **They pass on `Retry-After`.** The gateway limits each client address
  (60 requests a minute by default). Over the limit it answers
  `429 {"error":"rate_limited"}` with a `Retry-After` header in seconds.
  The error carries it as `retry_after` (Python) or `retryAfter`
  (TypeScript), an integer, or null when the header is absent. Wait at least
  that long before the next request. Both clients also read the HTTP-date
  form.
- **An unknown subject is a read, not an error.** The 404 for an unknown
  subject carries a complete read, which is returned with `known` false.

What they do not do:

- **They do not verify anything.** A `corpus_digest` or `commitment` read
  through these clients is what the server answered, not a recomputation.
  Independent verification is G6's `cc-wasm-verify`.

## Formats

Direct hashes are lowercase hex. Projection objects in a snapshot keep the
node's canonical form, where a hash is a list of 32 byte values. The clients
convert the parts they type to hex: revisions, support paths and reasons, and
the subject summaries. The rest of a snapshot is returned as served.

`summarize_subjects` / `summarizeSubjects` lists each subject of a snapshot
with the subject key its Genesis signed (kind, namespace, value) and, for a
resolved subject, its current revision. There is no search route, so
consumers filter this list.

Coordinates (`as_of`, asserted times) are `cc_core::Tick::to_canon_bytes`:

- whole seconds since J2000.0, shifted left 64 bits;
- 256-bit two's complement, big-endian;
- top bit flipped.

The helpers convert to and from them: `coordinate_from_seconds` (the legacy
node's decimal `as_of`), `coordinate_from_date` (the same encoding as
`cc-publisher v1 genesis --asserted-time`), and their inverses. The tests pin
them to the publisher's own anchors in `crates/cc-publisher/tests/v1_offline.rs`.

## Python (`clients/python`)

The Python client uses only the standard library and needs Python 3.10 or
later. `PublicClient` blocks. `AsyncPublicClient` takes your async transport
`(url, headers) -> (status, response_headers, body)`. It must send a GET with
exactly those headers, must not follow redirects, and should not take a proxy
from the environment. `response_headers` maps lowercase names to values; only
`retry-after` is read. Both share the sans-IO calls
(`subject_call`, `parse`, and the rest).

This example reads the first subject of the snapshot as of 2000-01-01 and
prints its claim. Run it from `clients/python`; nothing needs installing.

```python
from clockchain_public import (
    PublicApiError, PublicClient, coordinate_from_date, summarize_subjects,
)

c = PublicClient("https://clockchain.timepointai.com")
try:
    first = summarize_subjects(c.snapshot())[0]
    read = c.subject(first.subject, as_of=coordinate_from_date(2000, 1, 1))
    print(first.key.value, read.state, read.visibility)
    if read.revision:
        print(c.prose(read.revision.id).prose)
except PublicApiError as e:
    print(e.status, e.error, e.retry_after)
```

`PublicApiError` is a refusal the API sent, such as `429 rate_limited`;
`retry_after` is the seconds to wait, or `None`. A response that does not
match the contract raises `ProtocolError`. Both are `ClientError`.

The tests:

```sh
python3 -m unittest discover -s clients/python/tests -t clients/python
```

## TypeScript (`clients/typescript`)

The TypeScript client is ES modules with no runtime dependencies. It needs Node
22.18 or later, which runs `.ts` by type stripping, or any bundler. It also
runs in a browser, where `fetch` uses `redirect: "manual"` and
`credentials: "omit"`. Its methods are async. Ids and hashes are always
strings, never numbers.

The same example. Save it as a `.ts` file in `clients/typescript` and run it
with `node <file>.ts`; nothing needs installing.

```ts
import {
  PublicApiError, PublicClient, coordinateFromDate, summarizeSubjects,
} from "./src/index.ts";

const c = new PublicClient("https://clockchain.timepointai.com");
try {
  const [first] = summarizeSubjects(await c.snapshot());
  const read = await c.subject(first.subject, coordinateFromDate(2000, 1, 1));
  console.log(first.key.value, read.state, read.visibility);
  if (read.revision) console.log((await c.prose(read.revision.id)).prose);
} catch (e) {
  if (e instanceof PublicApiError) console.log(e.status, e.error, e.retryAfter);
  else throw e;
}
```

`PublicApiError` carries `status`, `error` and `retryAfter` (seconds, or
null). `ProtocolError` is a response that does not match the contract. Both
extend `ClientError`.

The tests:

```sh
cd clients/typescript && npm ci && npm run typecheck && npm test
```

## Fixtures

`fixtures/v1/*.json` hold what the merged G5 gateway answered in front of a
real v1 node:

- `cc-node` runs over a throwaway local PostgreSQL database holding two
  synthetic Genesis entries admitted with `cc-publisher v1`.
- `cc-gateway` sits in front of it and holds the node's read key.
- Each fixture is the request, status, kept headers (`retry-after`) and body.
- `rate_limited.json` is a real 429 from a second gateway allowed one
  request a minute.
- `receipt_no_receipt.json` is the `404 no_receipt` from the main node,
  which runs without `CC_V1_NODE_SEED`.
- `receipt.json` is a real 200 from a second node, given a synthetic
  receipt seed, that admits the same entry A.
- `fixtures/v1/_meta.json` lists the synthetic entries and the fixture index.
- `/health`'s `build` is the label the recording binaries were built with.

`fixtures/legacy-probes.json` records what the same node answers on the legacy
routes that consumers still call (see [INTEGRATIONS.md](../docs/INTEGRATIONS.md)).

```sh
CC_BUILD_REV=g7-synthetic-fixture cargo build -p cc-node --bin cc-node
cargo build -p cc-publisher --bin cc-publisher -p cc-gateway --bin cc-gateway
python3 clients/fixtures/record.py               # re-record through cc-gateway
python3 clients/fixtures/record.py --check       # CI: fail on any drift
python3 clients/fixtures/record.py --node-only   # node minus instance, no gateway
```

`--check` ignores four things that vary between runs:

- `/health`'s `build`;
- `_meta.json`'s `source`;
- the exact `retry-after` seconds, which must still be a positive whole number;
- a receipt's `received_at`, signed bytes and digest. The digest must still
  be the SHA-256 of the bytes, and the time a positive whole number.

Everything in the fixtures is synthetic:

- The curator seed, the node receipt seed and the instance are SHA-256 hashes
  of public labels in `record.py`.
- The node credentials are random for each run and never written.
- The local node and gateway listen on loopback and are stopped when
  recording ends.
