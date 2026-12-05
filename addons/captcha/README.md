# captcha-okena

A CAPTCHA in front of okena's routes, as an addon: Cloudflare Turnstile,
hCaptcha or Google reCAPTCHA (v2), checked server side with the provider's
siteverify. Sign-up and login pages, forms that bots fill. Only Go's
standard library and okena's SDK.

```sh
cd addons/captcha && go build -o /usr/local/bin/captcha-okena .
openssl rand -hex 32 > /etc/okena/captcha-key     # signs the passes
```

```nginx
addon captcha {
    run /usr/local/bin/captcha-okena -provider turnstile -site-key 0x4AAAAAAA... \
        -secret-file /etc/okena/turnstile-secret -key-file /etc/okena/captcha-key
    timeout 5s                     # a token's check is a call to the provider
}
route /signup { addon captcha; to pool app }
```

A page load without a pass gets a page with the provider's widget (403, not
kept by caches). Once solved, the page asks `/.okena/captcha?token=...&return=...`,
the addon asks siteverify (the secret, the token, the client's address), and
on yes sets a pass cookie and sends the browser back (to a path of this site
only). The pass is an expiry and an HMAC-SHA256 of it and the client's
address (after `trusted_proxies`): nothing is kept here, a pass works on
every instance that has the same key, and it is worth nothing from another
address. A request that is not a page load (not GET/HEAD, or not asking for
HTML) without a pass gets 403: API clients cannot solve CAPTCHAs; okena's
own `challenge` (a proof of work) needs no person, for those.

| Flag | Default | |
|---|---|---|
| `-provider` | `turnstile` | `turnstile`, `hcaptcha` or `recaptcha` |
| `-site-key` | | the widget's site key |
| `-secret-file` | | the provider's secret key |
| `-key-file` | a key made at start | 64 hex digits that sign the passes (the same on every instance) |
| `-pass` | `12h` | how long a pass lasts |
| `-path` | `/.okena/captcha` | the path the solved page asks |
| `-cookie` | `okena_captcha` | the pass cookie's name |
| `-title` | `One moment` | the page's title and text |
| `-verify-url` | the provider's | another siteverify (a test, a proxy) |
| `-insecure-cookie` | | a pass without `Secure` (plain HTTP, for testing) |

`tests/gateway/captcha.py` runs it against a siteverify of its own.
