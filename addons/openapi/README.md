# openapi-okena

Requests held to an OpenAPI 3.0 or 3.1 document (JSON or YAML), as an addon:
what the API does not describe never reaches it. Only Go's standard library,
YAML's parser and okena's SDK.

```sh
cd addons/openapi && go build -o /usr/local/bin/openapi-okena .
```

```nginx
addon openapi {
    run /usr/local/bin/openapi-okena -spec /etc/okena/api.yaml
    phases request_headers request_body
    body 1MiB                     # bodies up to this are checked
}
route /api/* { addon openapi; to pool api }
```

* The path is matched against the document's paths under its first
  server's path (`-base` to say another), literal segments before
  templates (`/users/me` before `/users/{id}`). A path it does not have is
  404 (`-allow-unknown` lets it go on), a method it does not list 405 with
  `Allow`.
* Path, query, header and cookie parameters are checked against their
  schemas, their text read as the schema's type (integers, numbers,
  booleans; arrays repeated or comma-separated); required ones must be
  there.
* A body must be one of the media types the operation lists (else 415); a
  JSON one (`application/json`, `*+json`) is checked against its schema,
  `readOnly` properties not asked for. A body larger than the addon's
  `body` is refused (it could not be checked).
* A refusal is `application/problem+json` with each fault: where (`in`,
  `name`, a JSON pointer in `path`) and why, ten at most (`-max-errors`).
* `-report-only` lets bad requests go on, with what was wrong in
  `x-openapi-violation` (`-report-header`) for the backend's logs: a first
  look at a running API before enforcing.

Schemas: `type` (and 3.0's `nullable`), `enum`, `const`, `properties`,
`required`, `additionalProperties`, `items`, `prefixItems`, `minItems`,
`maxItems`, `uniqueItems`, `minProperties`, `maxProperties`, `minimum`,
`maximum`, `exclusiveMinimum`, `exclusiveMaximum` (3.0's booleans and 3.1's
numbers), `multipleOf`, `minLength`, `maxLength`, `pattern` (RE2), `format`
(date-time, date, time, email, uuid, ipv4, ipv6, uri, hostname, byte),
`allOf`, `anyOf`, `oneOf`, `not`, and `$ref` within the document.

`tests/gateway/openapi.py` runs it.
