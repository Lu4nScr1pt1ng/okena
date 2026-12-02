# HttpArena entry (MDA2AV/HttpArena, frameworks/okena)

The files of okena's HttpArena entry, kept here so they live with the code
they are built from. The entry upstream is updated by a pull request to
MDA2AV/HttpArena (only `frameworks/okena/`; result files are the bot's).

Pending in this copy compared to the entry upstream:

- `httparena.inc`: `handler ws_echo` (WebSocket echo, http/ws.inc)
- `okena.conf`: `route /ws`, `route /echo` on 8080, `compress gzip br` (json-comp: gzip
  scores higher than brotli on rps x size ratio squared since 61af0a0; route order picks
  gzip when the client takes both). Not `memo=on`: the profile's rules ask for every
  body compressed per request (no pre-compressed answers)
- `meta.json`: echo-ws, echo-ws-pipeline, echo-ws-limited; spec `ws`
- `Dockerfile`: OKENA_COMMIT at the okena commit this was copied at

Build locally: `make MODULES=contrib/httparena/httparena.inc`.
Validate in an HttpArena clone: copy these files to `frameworks/okena/`,
then `./scripts/validate.sh okena` and `./scripts/spec.sh okena`
(HOME set to an empty directory: a ~/.curlrc changes curl's output).
