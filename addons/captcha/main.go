// captcha-okena: a CAPTCHA in front of okena's routes, as an addon: Cloudflare
// Turnstile, hCaptcha or Google reCAPTCHA (v2), checked server side.
//
// A page load without a valid pass gets a page with the provider's widget;
// once it is solved, the page asks PATH?token=..&return=.. of this addon,
// which asks the provider's siteverify, and on yes sets a pass cookie (an
// expiry and an HMAC-SHA256 of it and the client's address, nothing kept on
// this side) and sends the browser back where it was. A request with a valid
// pass goes on. A request that is not a page load (not GET/HEAD, or not
// asking for HTML) without one gets 403: an API client cannot solve a
// CAPTCHA (okena's `challenge`, a proof of work, needs no person).
//
//	addon captcha {
//	    run /usr/local/bin/captcha-okena -provider turnstile -site-key 0x4AAA... \
//	        -secret-file /etc/okena/turnstile-secret -key-file /etc/okena/captcha-key
//	    timeout 5s                 # a token's check is a call to the provider
//	}
//	route /signup { addon captcha; to pool app }
//
// Only the standard library and okena's SDK.
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	addon "github.com/Lu4nScr1pt1ng/okena/sdk/go"
)

type provider struct {
	script, class, field, verify string
}

var providers = map[string]provider{
	"turnstile": {"https://challenges.cloudflare.com/turnstile/v0/api.js", "cf-turnstile", "cf-turnstile-response",
		"https://challenges.cloudflare.com/turnstile/v0/siteverify"},
	"hcaptcha": {"https://js.hcaptcha.com/1/api.js", "h-captcha", "h-captcha-response",
		"https://api.hcaptcha.com/siteverify"},
	"recaptcha": {"https://www.google.com/recaptcha/api.js", "g-recaptcha", "g-recaptcha-response",
		"https://www.google.com/recaptcha/api/siteverify"},
}

var (
	prov             provider
	siteKey, secret  string
	verifyURL, path  string
	cookie, title    string
	ttl              time.Duration
	key              []byte
	secure           bool
	client           = &http.Client{Timeout: 4 * time.Second}
)

func main() {
	var name, secretFile, keyFile string
	flag.StringVar(&name, "provider", "turnstile", "turnstile, hcaptcha or recaptcha")
	flag.StringVar(&siteKey, "site-key", "", "the site key the widget shows")
	flag.StringVar(&secretFile, "secret-file", "", "a file holding the secret key siteverify is asked with")
	flag.StringVar(&keyFile, "key-file", "", "a file holding 32 bytes (64 hex digits) that sign the passes; without it a key made at start (passes end with the process)")
	flag.StringVar(&verifyURL, "verify-url", "", "the provider's siteverify URL (default: the provider's own)")
	flag.StringVar(&path, "path", "/.okena/captcha", "the path the solved page asks")
	flag.StringVar(&cookie, "cookie", "okena_captcha", "the pass cookie's name")
	flag.StringVar(&title, "title", "One moment", "the page's title")
	flag.DurationVar(&ttl, "pass", 12*time.Hour, "how long a pass lasts")
	insecure := flag.Bool("insecure-cookie", false, "a pass cookie without Secure (plain HTTP, for testing)")
	flag.Parse()
	p, ok := providers[name]
	if !ok {
		log.Fatal("captcha-okena: -provider is turnstile, hcaptcha or recaptcha")
	}
	prov = p
	if verifyURL == "" {
		verifyURL = prov.verify
	}
	if siteKey == "" || secretFile == "" {
		log.Fatal("captcha-okena: -site-key and -secret-file are needed")
	}
	s, err := os.ReadFile(secretFile)
	if err != nil {
		log.Fatal(err)
	}
	secret = strings.TrimSpace(string(s))
	key = make([]byte, 32)
	if keyFile != "" {
		k, err := os.ReadFile(keyFile)
		if err != nil {
			log.Fatal(err)
		}
		if key, err = hex.DecodeString(strings.TrimSpace(string(k))); err != nil || len(key) != 32 {
			log.Fatal("captcha-okena: the pass key is 64 hex digits")
		}
	} else if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	secure = !*insecure
	log.Fatal(addon.Run(handle, addon.Options{Workers: 16}))
}

func handle(r *addon.Request, a *addon.Answer) {
	if r.IsResponse() {
		return
	}
	ip := r.ClientIP().String()
	if r.Path() == path {
		solved(r, a, ip)
		return
	}
	if passOK(r, ip) {
		return
	}
	if !pageLoad(r) {
		a.Respond(403)
		a.Add("content-type", "text/plain")
		a.Add("cache-control", "no-store")
		a.Body([]byte("a CAPTCHA stands before this: load it as a page first\n"))
		return
	}
	a.Respond(403)
	a.Add("content-type", "text/html; charset=utf-8")
	a.Add("cache-control", "no-store")
	a.Body(page(r.Target))
}

// GET PATH?token=..&return=..: the token checked with the provider
func solved(r *addon.Request, a *addon.Answer, ip string) {
	q, _ := url.ParseQuery(strings.TrimPrefix(r.Target[len(r.Path()):], "?"))
	back := q.Get("return")
	if back == "" || back[0] != '/' || strings.HasPrefix(back, "//") || strings.ContainsAny(back, "\r\n\\") {
		back = "/" // (never another site)
	}
	tok := q.Get("token")
	ok := tok != "" && check(tok, ip)
	a.Add("cache-control", "no-store")
	if !ok {
		a.Respond(403)
		a.Add("content-type", "text/html; charset=utf-8")
		a.Body(page(back))
		return
	}
	a.Respond(303)
	a.Add("location", back)
	c := fmt.Sprintf("%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax", cookie, pass(ip, time.Now().Add(ttl)), int(ttl.Seconds()))
	if secure {
		c += "; Secure"
	}
	a.Add("set-cookie", c)
}

func check(tok, ip string) bool {
	resp, err := client.PostForm(verifyURL, url.Values{"secret": {secret}, "response": {tok}, "remoteip": {ip}})
	if err != nil {
		log.Print("captcha-okena: siteverify: ", err)
		return false
	}
	defer resp.Body.Close()
	var v struct {
		Success bool     `json:"success"`
		Errors  []string `json:"error-codes"`
	}
	if json.NewDecoder(resp.Body).Decode(&v) != nil {
		return false
	}
	return v.Success
}

// a pass: base64url(expiry seconds, 8 bytes | HMAC-SHA256(key, expiry | ip)[:16])
func pass(ip string, until time.Time) string {
	b := make([]byte, 8, 24)
	binary.BigEndian.PutUint64(b, uint64(until.Unix()))
	m := hmac.New(sha256.New, key)
	m.Write(b)
	m.Write([]byte(ip))
	return base64.RawURLEncoding.EncodeToString(m.Sum(b)[:24])
}

func passOK(r *addon.Request, ip string) bool {
	c, _ := r.Header("cookie")
	for _, part := range strings.Split(c, ";") {
		n, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if n != cookie {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) != 24 {
			continue
		}
		until := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
		if time.Now().After(until) {
			continue
		}
		want, _ := base64.RawURLEncoding.DecodeString(pass(ip, until))
		if subtle.ConstantTimeCompare(b, want) == 1 {
			return true
		}
	}
	return false
}

func pageLoad(r *addon.Request) bool {
	if r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	acc, _ := r.Header("accept")
	return strings.Contains(acc, "text/html")
}

func page(back string) []byte {
	return []byte(fmt.Sprintf(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>%s</title><script src="%s" async defer></script>
<style>body{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0}</style></head>
<body><main><p>%s</p><div class="%s" data-sitekey="%s" data-callback="okenaSolved"></div></main>
<script>function okenaSolved(t){location.href=%s+"?token="+encodeURIComponent(t)+"&return="+encodeURIComponent(%s)}</script>
</body></html>
`, html.EscapeString(title), prov.script, html.EscapeString(title), prov.class, html.EscapeString(siteKey), jsString(path), jsString(back)))
}

// a JavaScript string literal that is safe in a <script> (JSON's, with <, >
// and & as \u escapes: a target cannot end the script)
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
