# llm-okena

An LLM gateway in front of OpenAI, Anthropic, Gemini and the servers that
speak their APIs (vLLM, Ollama, LiteLLM, OpenRouter...), as an addon: token
budgets per key, model allow lists and routing, max_tokens kept in bounds,
usage metrics. Streams go to the client as they come: the usage is read
afterwards from the answer's ends, which okena hands over with `log_body`.
Only Go's standard library and okena's SDK.

```sh
cd addons/llm && go build -o /usr/local/bin/llm-okena .
```

```nginx
pool openai    { server api.openai.com:443;    tls { trust system; sni api.openai.com };       host api.openai.com }
pool anthropic { server api.anthropic.com:443; tls { trust system; sni api.anthropic.com };    host api.anthropic.com }

addon llm {
    run /usr/local/bin/llm-okena -key-header x-user-id -budget 2000000/1d \
        -models 'gpt-4o*,claude-*' -route 'claude-*=anthropic' -max-tokens 4096 \
        -stats 127.0.0.1:9470 -state /var/lib/okena/llm.json
    phases request_headers request_body response_headers log
    body 1MiB                      # prompts up to this are read
    log_body 64KiB                 # the answers' first and last 32 KiB
    timeout 1s
}

http :443 {
    tls { auto }
    route /v1/* {
        auth jwt { jwks https://auth.example.com/.well-known/jwks.json; claims sub -> x-user-id }
        header drop authorization
        header set authorization "Bearer ${header.x-provider-key}"   # or the provider's key, set here
        addon llm
        to pool openai
    }
}
```

* **Who.** `-key-header` names the field that says who asks: a field
  okena's `auth` writes (`x-user-id` from a JWT claim, an API key's name),
  or `authorization` / `x-api-key` themselves (then the key is their
  SHA-256, never the secret). Without it: 401, unless `-allow-anonymous`.
* **Budgets.** `-budget N/WINDOW` (`2000000/1d`, `50000/1h`) for every
  key, `-budgets FILE` (`KEY N/WINDOW` lines) for keys of their own. A
  request holds its likely cost while it runs (its prompt's bytes / 4,
  and its max_tokens, else `-reserve`, at most `-max-tokens`), so many at
  once cannot spend past a budget; when it ends, what the provider
  reported is counted instead. Past the budget: 429, OpenAI's error shape,
  `Retry-After` until the window turns. Answers carry
  `x-ratelimit-limit-tokens`, `x-ratelimit-remaining-tokens` and
  `x-ratelimit-reset-tokens`.
* **Usage.** Read from OpenAI's answers (`usage`, and in streams the last
  chunk: streams are asked for it with `stream_options.include_usage`,
  `-force-usage=false` to leave them), its Responses API
  (`response.completed`), Anthropic's (`message_start`'s input, cache
  tokens included, and `message_delta`'s output) and Gemini's
  (`usageMetadata`). An answer with none counts its hold; an error counts
  what the provider says it spent, usually nothing.
* **Models.** `-models` (globs) refuses others with 403; `-route
  'claude-*=anthropic,gemini-*=google'` sends a model to an okena pool.
  `-max-tokens` keeps `max_tokens`, `max_completion_tokens`,
  `max_output_tokens` and Gemini's `maxOutputTokens` to its bound.
* **Seeing it.** `-stats ADDR` serves Prometheus metrics:
  `okena_llm_tokens_total{key,model,kind}`,
  `okena_llm_requests_total{key,model,result}`,
  `okena_llm_budget_remaining_tokens{key}`. The backend gets the key in
  `x-llm-key` for its own logs.
* **Keeping it.** `-state FILE` writes the windows' counts every 5 s and
  when okena stops (it waits for its addons), and reads them at start.
  The counts are the instance's: several okenas each keep their own.

`tests/gateway/llm.py` runs it against providers of its own.
