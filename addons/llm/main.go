// llm-okena: an LLM gateway in front of OpenAI, Anthropic, Gemini and the
// servers that speak their APIs (vLLM, Ollama, LiteLLM...), as an addon.
//
//	addon llm {
//	    run /usr/local/bin/llm-okena -key-header x-user-id -budget 2000000/1d \
//	        -route 'claude-*=anthropic,gpt-*=openai' -stats 127.0.0.1:9470
//	    phases request_headers request_body response_headers log
//	    body 1MiB                  # prompts up to this are read (model, stream, max_tokens)
//	    log_body 64KiB             # the answers' ends: where the usage is
//	}
//	route /v1/* { auth jwt { ... claims sub -> x-user-id }; addon llm; to pool openai }
//
// Before the provider is asked: who it is (-key-header), the model allowed
// (-models), its max_tokens kept to -max-tokens, the tokens it may still
// spend this window (-budget, -budgets FILE for some keys), a stream asked
// to report its usage (OpenAI's stream_options.include_usage), and the pool
// its model goes to (-route). A request's likely cost (its prompt's bytes /
// 4, and its max_tokens or -reserve) is held while it runs, so many at once
// cannot spend past the budget; when it is over, the usage the provider
// reported (read from the answer's ends okena hands over with log_body,
// streamed or not) is what counts. Its answer says what is left, in
// OpenAI's x-ratelimit-*-tokens fields. A key over its budget gets 429 with
// Retry-After until its window turns.
//
// -stats serves Prometheus metrics (tokens by key, model and kind, requests
// by result, budgets left); -state FILE keeps the windows' counts across
// restarts. One process serves all of okena's workers, so the counts are
// the instance's.
//
// Only the standard library and okena's SDK.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	addon "github.com/Lu4nScr1pt1ng/okena/sdk/go"
)

var (
	keyHeader  = flag.String("key-header", "authorization", "the field that says who asks (authorization: its SHA-256 is the key)")
	anonymous  = flag.Bool("allow-anonymous", false, "let requests without that field through (their key: anonymous)")
	budgetFlag = flag.String("budget", "", "tokens a key may spend a window: N/1h, N/1d... (none: no limit)")
	budgetFile = flag.String("budgets", "", "a file of `KEY N/WINDOW` lines, for keys of their own")
	modelsFlag = flag.String("models", "", "models allowed, comma-separated globs (gpt-4o*,claude-*); none: any")
	routeFlag  = flag.String("route", "", "models to pools: 'claude-*=anthropic,gpt-*=openai'")
	maxTokens  = flag.Int("max-tokens", 0, "max_tokens (and max_completion_tokens, max_output_tokens) kept to this")
	reserve    = flag.Int("reserve", 1024, "the output tokens held for a request that does not say its max_tokens")
	forceUsage = flag.Bool("force-usage", true, "ask OpenAI-style streams to report their usage")
	statsAddr  = flag.String("stats", "", "an address for Prometheus metrics (127.0.0.1:9470)")
	stateFile  = flag.String("state", "", "a file the windows' counts are kept in")
	workers    = flag.Int("workers", 4, "goroutines serving calls")
)

type budget struct {
	limit  int64
	window int64 // seconds
}

type keyState struct {
	Bucket   int64 `json:"bucket"`
	Used     int64 `json:"used"`
	reserved int64
}

type pending struct {
	key, model string
	held       int64
	at         time.Time
}

type counter struct{ in, out int64 }

type gateway struct {
	mu       sync.Mutex
	def      budget
	perKey   map[string]budget
	keys     map[string]*keyState
	pend     map[addon.StreamID]*pending
	models   []string
	routes   [][2]string
	tokens   map[[2]string]*counter // key, model
	requests map[[3]string]int64    // key, model, result
	dirty    bool
}

func main() {
	flag.Parse()
	g := &gateway{perKey: map[string]budget{}, keys: map[string]*keyState{}, pend: map[addon.StreamID]*pending{},
		tokens: map[[2]string]*counter{}, requests: map[[3]string]int64{}}
	var err error
	if *budgetFlag != "" {
		if g.def, err = parseBudget(*budgetFlag); err != nil {
			log.Fatalf("llm-okena: -budget: %v", err)
		}
	}
	if *budgetFile != "" {
		if err = g.loadBudgets(*budgetFile); err != nil {
			log.Fatalf("llm-okena: -budgets: %v", err)
		}
	}
	for _, m := range strings.Split(*modelsFlag, ",") {
		if m = strings.TrimSpace(m); m != "" {
			g.models = append(g.models, m)
		}
	}
	for _, r := range strings.Split(*routeFlag, ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		m, p, ok := strings.Cut(r, "=")
		if !ok || m == "" || p == "" {
			log.Fatalf("llm-okena: -route: %q is not MODEL=POOL", r)
		}
		g.routes = append(g.routes, [2]string{strings.TrimSpace(m), strings.TrimSpace(p)})
	}
	if *stateFile != "" {
		g.loadState()
		go g.saveLoop()
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			s := <-sig
			log.Printf("llm-okena: %v: saving %s", s, *stateFile)
			g.saveState()
			os.Exit(0)
		}()
	}
	if *statsAddr != "" {
		go func() {
			log.Print(http.ListenAndServe(*statsAddr, http.HandlerFunc(g.metrics)))
		}()
	}
	go g.sweep()
	if err := addon.Run(g.serve, addon.Options{Workers: *workers}); err != nil {
		log.Fatal("llm-okena: ", err)
	}
}

func parseBudget(s string) (budget, error) {
	n, w, ok := strings.Cut(s, "/")
	if !ok {
		return budget{}, errors.New("N/WINDOW (2000000/1d)")
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
	if err != nil || limit < 0 {
		return budget{}, errors.New("N is a count of tokens")
	}
	w = strings.TrimSpace(w)
	var secs int64
	if strings.HasSuffix(w, "d") {
		d, err := strconv.ParseInt(strings.TrimSuffix(w, "d"), 10, 64)
		if err != nil || d <= 0 {
			return budget{}, errors.New("WINDOW is like 30m, 1h, 1d")
		}
		secs = d * 86400
	} else {
		d, err := time.ParseDuration(w)
		if err != nil || d < time.Second {
			return budget{}, errors.New("WINDOW is like 30m, 1h, 1d")
		}
		secs = int64(d / time.Second)
	}
	return budget{limit, secs}, nil
}

func (g *gateway) loadBudgets(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return fmt.Errorf("line %d: KEY N/WINDOW", n)
		}
		b, err := parseBudget(parts[1])
		if err != nil {
			return fmt.Errorf("line %d: %v", n, err)
		}
		g.perKey[parts[0]] = b
	}
	return sc.Err()
}

func (g *gateway) budgetOf(key string) budget {
	if b, ok := g.perKey[key]; ok {
		return b
	}
	return g.def
}

// state: the key's this window (a new window starts it at 0). g.mu held.
func (g *gateway) state(key string, b budget, now int64) *keyState {
	st, ok := g.keys[key]
	if !ok {
		st = &keyState{}
		g.keys[key] = st
	}
	if b.window > 0 {
		if bucket := now / b.window; bucket != st.Bucket {
			st.Bucket, st.Used = bucket, 0
		}
	}
	return st
}

// ------------------------------------------------------------------ calls

func (g *gateway) serve(r *addon.Request, a *addon.Answer) {
	switch {
	case r.Phase == addon.PhaseLog:
		g.done(r)
	case r.IsResponse():
		g.answerFields(r, a)
	default:
		g.request(r, a)
	}
}

func keyOf(r *addon.Request) (string, bool) {
	v, ok := r.Header(*keyHeader)
	if !ok || strings.TrimSpace(v) == "" {
		return "anonymous", false
	}
	if strings.EqualFold(*keyHeader, "authorization") || strings.EqualFold(*keyHeader, "x-api-key") {
		sum := sha256.Sum256([]byte(strings.TrimSpace(v)))
		return "sha256:" + hex.EncodeToString(sum[:8]), true
	}
	return strings.TrimSpace(v), true
}

func (g *gateway) request(r *addon.Request, a *addon.Answer) {
	key, ok := keyOf(r)
	if !ok && !*anonymous {
		g.refuse(a, 401, "authentication_error", "missing_key", "a key is needed ("+*keyHeader+")", 0)
		g.count(key, "", "unauthenticated")
		return
	}
	// what it asks: model, stream, max_tokens, its prompt's size
	var body map[string]any
	model := ""
	rewritten := false
	promptBytes := int64(len(r.Body))
	if r.BodyTruncated {
		if cl, ok := r.Header("content-length"); ok {
			promptBytes, _ = strconv.ParseInt(cl, 10, 64)
		}
	} else if len(r.Body) > 0 && json.Unmarshal(r.Body, &body) == nil {
		model, _ = body["model"].(string)
	}
	if model == "" {
		model = modelInPath(r.Target) // Gemini: /v1beta/models/NAME:generateContent
	}
	if len(g.models) > 0 && !glob(g.models, model) {
		g.refuse(a, 403, "invalid_request_error", "model_not_allowed", fmt.Sprintf("the model %q is not allowed here", model), 0)
		g.count(key, model, "model_refused")
		return
	}
	out := int64(*reserve)
	if *maxTokens > 0 && out > int64(*maxTokens) {
		out = int64(*maxTokens) // (no answer spends past it)
	}
	if body != nil {
		for _, f := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
			if n, ok := body[f].(float64); ok {
				if *maxTokens > 0 && int(n) > *maxTokens {
					body[f] = float64(*maxTokens)
					n = float64(*maxTokens)
					rewritten = true
				}
				out = int64(n)
			}
		}
		if gc, ok := body["generationConfig"].(map[string]any); ok { // Gemini
			if n, ok := gc["maxOutputTokens"].(float64); ok {
				if *maxTokens > 0 && int(n) > *maxTokens {
					gc["maxOutputTokens"] = float64(*maxTokens)
					n = float64(*maxTokens)
					rewritten = true
				}
				out = int64(n)
			}
		}
		if *forceUsage && body["stream"] == true && openAIStyle(r.Target) {
			so, _ := body["stream_options"].(map[string]any)
			if so == nil {
				so = map[string]any{}
			}
			if so["include_usage"] != true {
				so["include_usage"] = true
				body["stream_options"] = so
				rewritten = true
			}
		}
	}
	held := promptBytes/4 + out
	now := time.Now()
	g.mu.Lock()
	b := g.budgetOf(key)
	st := g.state(key, b, now.Unix())
	if b.limit > 0 && st.Used+st.reserved+held > b.limit {
		reset := (st.Bucket+1)*b.window - now.Unix()
		g.mu.Unlock()
		g.refuse(a, 429, "rate_limit_exceeded", "tokens", fmt.Sprintf("the token budget of %d a window is spent; it turns in %ds", b.limit, reset), reset)
		g.count(key, model, "budget_refused")
		return
	}
	st.reserved += held
	g.pend[r.Stream] = &pending{key: key, model: model, held: held, at: now}
	g.mu.Unlock()
	if rewritten {
		nb, err := json.Marshal(body)
		if err == nil {
			a.Body(nb)
		}
	}
	for _, rt := range g.routes {
		if glob([]string{rt[0]}, model) {
			a.Pool(rt[1])
			break
		}
	}
	a.Set("x-llm-key", clean(key)) // (for the backend's logs; a client's own is replaced)
}

// the answer's head: what the key has left
func (g *gateway) answerFields(r *addon.Request, a *addon.Answer) {
	g.mu.Lock()
	p := g.pend[r.Stream]
	if p == nil {
		g.mu.Unlock()
		return
	}
	b := g.budgetOf(p.key)
	now := time.Now().Unix()
	st := g.state(p.key, b, now)
	left := b.limit - st.Used - st.reserved + p.held
	g.mu.Unlock()
	if b.limit <= 0 {
		return
	}
	if left < 0 {
		left = 0
	}
	a.Set("x-ratelimit-limit-tokens", strconv.FormatInt(b.limit, 10))
	a.Set("x-ratelimit-remaining-tokens", strconv.FormatInt(left, 10))
	a.Set("x-ratelimit-reset-tokens", strconv.FormatInt((st.Bucket+1)*b.window-now, 10)+"s")
}

// the exchange is over: its usage counted, its hold let go
func (g *gateway) done(r *addon.Request) {
	g.mu.Lock()
	p := g.pend[r.Stream]
	delete(g.pend, r.Stream)
	g.mu.Unlock()
	if p == nil {
		return
	}
	status, _ := strconv.Atoi(headerOf(r, "okena-status"))
	u := usageOf(r.Body)
	model := p.model
	if u.model != "" {
		model = u.model
	}
	result := "ok"
	in, outT := u.in, u.out
	switch {
	case status >= 400 || status == 0:
		result = "error"
		in, outT = u.in, u.out // (what the provider says it spent, usually nothing)
	case !u.found:
		result = "no_usage"
		in, outT = p.held, 0 // (its hold, the best guess)
		if in < 0 {
			in = 0
		}
	}
	g.mu.Lock()
	b := g.budgetOf(p.key)
	st := g.state(p.key, b, time.Now().Unix())
	st.reserved -= p.held
	if st.reserved < 0 {
		st.reserved = 0
	}
	st.Used += in + outT
	g.dirty = true
	c := g.tokens[[2]string{p.key, model}]
	if c == nil {
		c = &counter{}
		g.tokens[[2]string{p.key, model}] = c
	}
	c.in += in
	c.out += outT
	g.requests[[3]string{p.key, model, result}]++
	g.mu.Unlock()
}

// holds of streams whose log never came (a crash, a reload) let go after a while
func (g *gateway) sweep() {
	for range time.Tick(time.Minute) {
		g.mu.Lock()
		for id, p := range g.pend {
			if time.Since(p.at) > 2*time.Hour {
				if st := g.keys[p.key]; st != nil {
					st.reserved -= p.held
					if st.reserved < 0 {
						st.reserved = 0
					}
				}
				delete(g.pend, id)
			}
		}
		g.mu.Unlock()
	}
}

func (g *gateway) count(key, model, result string) {
	g.mu.Lock()
	g.requests[[3]string{key, model, result}]++
	g.mu.Unlock()
}

func (g *gateway) refuse(a *addon.Answer, status int, typ, code, msg string, retry int64) {
	a.Respond(status)
	a.Set("content-type", "application/json")
	if retry > 0 {
		a.Set("retry-after", strconv.FormatInt(retry, 10))
	}
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code}})
	a.Body(append(b, '\n'))
}

func headerOf(r *addon.Request, name string) string {
	v, _ := r.Header(name)
	return v
}

func openAIStyle(target string) bool {
	p, _, _ := strings.Cut(target, "?")
	return strings.HasSuffix(p, "/chat/completions") || strings.HasSuffix(p, "/completions")
}

func modelInPath(target string) string {
	p, _, _ := strings.Cut(target, "?")
	if i := strings.Index(p, "/models/"); i >= 0 {
		m := p[i+8:]
		if j := strings.IndexAny(m, ":/"); j >= 0 {
			m = m[:j]
		}
		return m
	}
	return ""
}

func glob(pats []string, s string) bool {
	for _, p := range pats {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

func clean(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x21 || c > 0x7e {
			b[i] = '_'
		}
	}
	return string(b)
}

// ------------------------------------------------------------------ usage

type usage struct {
	in, out int64
	model   string
	found   bool
}

// usageOf: what an answer says it spent, from its body's ends (log_body):
// a JSON answer (OpenAI, Anthropic, Gemini) or a stream of server-sent
// events (OpenAI's last chunk with include_usage, its Responses API's
// response.completed, Anthropic's message_start and message_delta,
// Gemini's chunks). Lines cut by the gap between the two ends are left out.
func usageOf(body []byte) usage {
	var u usage
	t := bytes.TrimSpace(body)
	if len(t) == 0 {
		return u
	}
	if t[0] == '{' {
		var v map[string]any
		if json.Unmarshal(t, &v) == nil {
			u.take(v)
			return u
		}
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		d := bytes.TrimSpace(line[5:])
		if len(d) == 0 || d[0] != '{' {
			continue
		}
		var v map[string]any
		if json.Unmarshal(d, &v) == nil {
			u.take(v)
		}
	}
	return u
}

func (u *usage) take(v map[string]any) {
	if m, ok := v["model"].(string); ok && m != "" {
		u.model = m
	}
	if msg, ok := v["message"].(map[string]any); ok { // Anthropic's message_start
		if m, ok := msg["model"].(string); ok && m != "" {
			u.model = m
		}
		u.from(msg["usage"])
	}
	if resp, ok := v["response"].(map[string]any); ok { // OpenAI Responses' events
		if m, ok := resp["model"].(string); ok && m != "" {
			u.model = m
		}
		u.from(resp["usage"])
	}
	u.from(v["usage"])
	if um, ok := v["usageMetadata"].(map[string]any); ok { // Gemini
		in, a := num(um["promptTokenCount"])
		out, b := num(um["candidatesTokenCount"])
		th, _ := num(um["thoughtsTokenCount"])
		if a || b {
			u.found = true
			u.in = max(u.in, in)
			u.out = max(u.out, out+th)
		}
		if m, ok := v["modelVersion"].(string); ok && m != "" {
			u.model = m
		}
	}
}

func (u *usage) from(x any) {
	m, ok := x.(map[string]any)
	if !ok {
		return
	}
	// OpenAI: prompt_tokens / completion_tokens; Anthropic and Responses:
	// input_tokens / output_tokens (and Anthropic's cache tokens, input too)
	in, a := num(m["prompt_tokens"])
	out, b := num(m["completion_tokens"])
	if !a && !b {
		in, a = num(m["input_tokens"])
		out, b = num(m["output_tokens"])
		c1, _ := num(m["cache_creation_input_tokens"])
		c2, _ := num(m["cache_read_input_tokens"])
		in += c1 + c2
		if !a && (c1 > 0 || c2 > 0) {
			a = true
		}
	}
	if a || b {
		u.found = true
		u.in = max(u.in, in) // (a stream says them more than once: the largest)
		u.out = max(u.out, out)
	}
}

func num(x any) (int64, bool) {
	f, ok := x.(float64)
	return int64(f), ok
}

// ------------------------------------------------------------------ state

func (g *gateway) loadState() {
	b, err := os.ReadFile(*stateFile)
	if err != nil {
		return
	}
	var m map[string]*keyState
	if json.Unmarshal(b, &m) == nil {
		g.mu.Lock()
		for k, v := range m {
			g.keys[k] = v
		}
		g.mu.Unlock()
	}
}

func (g *gateway) saveState() {
	g.mu.Lock()
	if !g.dirty {
		g.mu.Unlock()
		return
	}
	b, _ := json.Marshal(g.keys)
	g.dirty = false
	g.mu.Unlock()
	tmp := *stateFile + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, *stateFile)
	}
}

func (g *gateway) saveLoop() {
	for range time.Tick(5 * time.Second) {
		g.saveState()
	}
}

// ---------------------------------------------------------------- metrics

func (g *gateway) metrics(w http.ResponseWriter, _ *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var sb strings.Builder
	sb.WriteString("# HELP okena_llm_tokens_total Tokens the providers reported, by key, model and kind.\n# TYPE okena_llm_tokens_total counter\n")
	var tk [][2]string
	for k := range g.tokens {
		tk = append(tk, k)
	}
	sort.Slice(tk, func(i, j int) bool { return tk[i][0]+tk[i][1] < tk[j][0]+tk[j][1] })
	for _, k := range tk {
		c := g.tokens[k]
		fmt.Fprintf(&sb, "okena_llm_tokens_total{key=%q,model=%q,kind=\"input\"} %d\n", k[0], k[1], c.in)
		fmt.Fprintf(&sb, "okena_llm_tokens_total{key=%q,model=%q,kind=\"output\"} %d\n", k[0], k[1], c.out)
	}
	sb.WriteString("# HELP okena_llm_requests_total Requests, by key, model and result.\n# TYPE okena_llm_requests_total counter\n")
	var rk [][3]string
	for k := range g.requests {
		rk = append(rk, k)
	}
	sort.Slice(rk, func(i, j int) bool { return strings.Join(rk[i][:], "|") < strings.Join(rk[j][:], "|") })
	for _, k := range rk {
		fmt.Fprintf(&sb, "okena_llm_requests_total{key=%q,model=%q,result=%q} %d\n", k[0], k[1], k[2], g.requests[k])
	}
	sb.WriteString("# HELP okena_llm_budget_remaining_tokens What a key may still spend this window.\n# TYPE okena_llm_budget_remaining_tokens gauge\n")
	var keys []string
	for k := range g.keys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	now := time.Now().Unix()
	for _, k := range keys {
		b := g.budgetOf(k)
		if b.limit <= 0 {
			continue
		}
		st := g.state(k, b, now)
		left := b.limit - st.Used - st.reserved
		if left < 0 {
			left = 0
		}
		fmt.Fprintf(&sb, "okena_llm_budget_remaining_tokens{key=%q} %d\n", k, left)
	}
	w.Header().Set("content-type", "text/plain; version=0.0.4")
	w.Write([]byte(sb.String()))
}
