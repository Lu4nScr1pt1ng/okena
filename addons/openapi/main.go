// openapi-okena: requests held to an OpenAPI 3.0 or 3.1 document, as an
// addon. A request whose path and method the document does not have, whose
// path, query or header parameters do not fit their schemas, or whose body
// is not one of the media types it lists or does not fit its schema, is
// answered 404, 405, 415 or 400 (application/problem+json, saying where and
// why), before the backend is asked. -report-only lets it go on with what
// was wrong in a field, for a first look at a running API.
//
//	addon openapi {
//	    run /usr/local/bin/openapi-okena -spec /etc/okena/api.yaml
//	    phases request_headers request_body
//	    body 1MiB
//	}
//	route /api/* { addon openapi; to pool api }
//
// Schemas are JSON Schema as OpenAPI uses it: type (and 3.0's nullable),
// enum, const, properties, required, additionalProperties, items,
// prefixItems, min/maxItems, uniqueItems, min/maxProperties, minimum,
// maximum, exclusive ones (3.0's booleans and 3.1's numbers), multipleOf,
// min/maxLength, pattern, format (date-time, date, time, email, uuid, ipv4,
// ipv6, uri, hostname, byte), allOf, anyOf, oneOf, not, and $ref within the
// document. readOnly properties are not asked of requests.
//
// Only the standard library, YAML's parser and okena's SDK.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	addon "github.com/Lu4nScr1pt1ng/okena/sdk/go"
	"gopkg.in/yaml.v3"
)

var (
	specFile   = flag.String("spec", "", "the OpenAPI document (JSON or YAML)")
	base       = flag.String("base", "", "the path the API's paths are under (default: its first server's path)")
	reportOnly = flag.Bool("report-only", false, "let requests go on, saying what was wrong in -report-header")
	reportHdr  = flag.String("report-header", "x-openapi-violation", "the field -report-only writes")
	allowUnk   = flag.Bool("allow-unknown", false, "let paths the document does not have go on")
	maxErrors  = flag.Int("max-errors", 10, "the most errors an answer lists")
	workers    = flag.Int("workers", 4, "goroutines serving calls")
)

type doc struct {
	root   map[string]any
	ops    []*route
	base   string
	reMu   sync.Mutex
	reMemo map[string]*regexp.Regexp
}

type route struct {
	tmpl    string
	segs    []string // "{name}" for a parameter
	literal int
	methods map[string]map[string]any // method -> operation
	params  []any                     // the path item's own parameters
}

type verr struct {
	In      string `json:"in"`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

func main() {
	flag.Parse()
	if *specFile == "" {
		log.Fatal("openapi-okena: -spec FILE is needed")
	}
	d, err := load(*specFile)
	if err != nil {
		log.Fatalf("openapi-okena: %s: %v", *specFile, err)
	}
	err = addon.Run(func(r *addon.Request, a *addon.Answer) { d.serve(r, a) }, addon.Options{Workers: *workers})
	if err != nil {
		log.Fatal("openapi-okena: ", err)
	}
}

// ------------------------------------------------------------- the document

func load(path string) (*doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil { // (JSON is YAML too)
		return nil, err
	}
	root, ok := normal(v).(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	ver, _ := root["openapi"].(string)
	if !strings.HasPrefix(ver, "3.") {
		return nil, errors.New("not an OpenAPI 3 document (openapi: 3.x)")
	}
	d := &doc{root: root, reMemo: map[string]*regexp.Regexp{}}
	d.base = *base
	if d.base == "" {
		if srv, ok := root["servers"].([]any); ok && len(srv) > 0 {
			if s, ok := srv[0].(map[string]any); ok {
				if u, ok := s["url"].(string); ok {
					if pu, err := url.Parse(u); err == nil {
						d.base = pu.Path
					}
				}
			}
		}
	}
	d.base = strings.TrimSuffix(d.base, "/")
	paths, _ := root["paths"].(map[string]any)
	for tmpl, it := range paths {
		item, ok := d.deref(it).(map[string]any)
		if !ok {
			continue
		}
		rt := &route{tmpl: tmpl, methods: map[string]map[string]any{}}
		for _, s := range strings.Split(strings.Trim(tmpl, "/"), "/") {
			rt.segs = append(rt.segs, s)
			if !(strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) {
				rt.literal++
			}
		}
		if tmpl == "/" {
			rt.segs = nil
		}
		rt.params, _ = item["parameters"].([]any)
		for _, m := range []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"} {
			if op, ok := item[m].(map[string]any); ok {
				rt.methods[strings.ToUpper(m)] = op
			}
		}
		d.ops = append(d.ops, rt)
	}
	// literal segments first: /users/me before /users/{id}
	sort.Slice(d.ops, func(i, j int) bool {
		if d.ops[i].literal != d.ops[j].literal {
			return d.ops[i].literal > d.ops[j].literal
		}
		return d.ops[i].tmpl < d.ops[j].tmpl
	})
	return d, nil
}

// normal makes YAML's values JSON's: map[string]any, []any, float64, string,
// bool, nil.
func normal(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = normal(e)
		}
		return x
	case map[any]any:
		m := map[string]any{}
		for k, e := range x {
			m[fmt.Sprint(k)] = normal(e)
		}
		return m
	case []any:
		for i, e := range x {
			x[i] = normal(e)
		}
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case float32:
		return float64(x)
	}
	return v
}

// deref follows a $ref within the document ("#/components/schemas/X").
func (d *doc) deref(v any) any {
	for i := 0; i < 32; i++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, ok := m["$ref"].(string)
		if !ok || !strings.HasPrefix(ref, "#/") {
			return v
		}
		var cur any = d.root
		for _, p := range strings.Split(ref[2:], "/") {
			p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
			cm, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = cm[p]
		}
		// (3.1: a $ref beside other keywords: those apply too)
		if len(m) > 1 {
			if cm, ok := cur.(map[string]any); ok {
				merged := map[string]any{}
				for k, e := range cm {
					merged[k] = e
				}
				for k, e := range m {
					if k != "$ref" {
						merged[k] = e
					}
				}
				cur = merged
			}
		}
		v = cur
	}
	return v
}

func (d *doc) find(path string) (*route, map[string]string) {
	if d.base != "" {
		if path != d.base && !strings.HasPrefix(path, d.base+"/") {
			return nil, nil
		}
		path = path[len(d.base):]
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if strings.Trim(path, "/") == "" {
		segs = nil
	}
next:
	for _, rt := range d.ops {
		if len(rt.segs) != len(segs) {
			continue
		}
		vals := map[string]string{}
		for i, s := range rt.segs {
			if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
				if segs[i] == "" {
					continue next
				}
				v, err := url.PathUnescape(segs[i])
				if err != nil {
					continue next
				}
				vals[s[1:len(s)-1]] = v
			} else if s != segs[i] {
				continue next
			}
		}
		return rt, vals
	}
	return nil, nil
}

// ---------------------------------------------------------------- a request

func (d *doc) serve(r *addon.Request, a *addon.Answer) {
	if r.IsResponse() || r.Phase == addon.PhaseLog {
		return
	}
	target := r.Target
	path, rawq := target, ""
	if i := strings.IndexByte(target, '?'); i >= 0 {
		path, rawq = target[:i], target[i+1:]
	}
	rt, pvals := d.find(path)
	if rt == nil {
		if *allowUnk {
			return
		}
		d.refuse(a, 404, "Not Found", "the API has no such path", nil)
		return
	}
	op, ok := rt.methods[r.Method]
	if !ok && r.Method == "HEAD" {
		op, ok = rt.methods["GET"]
	}
	if !ok {
		var allow []string
		for m := range rt.methods {
			allow = append(allow, m)
		}
		sort.Strings(allow)
		a.Set("allow", strings.Join(allow, ", "))
		d.refuse(a, 405, "Method Not Allowed", "the path does not take "+r.Method, nil)
		return
	}
	var errs []verr
	add := func(e verr) bool {
		if len(errs) < *maxErrors {
			errs = append(errs, e)
		}
		return len(errs) < *maxErrors
	}
	q, _ := url.ParseQuery(rawq)
	for _, p := range d.params(rt, op) {
		name, _ := p["name"].(string)
		in, _ := p["in"].(string)
		req, _ := p["required"].(bool)
		schema := d.deref(p["schema"])
		var vals []string
		switch in {
		case "path":
			if v, ok := pvals[name]; ok {
				vals = []string{v}
			}
			req = true
		case "query":
			vals = q[name]
			if len(vals) == 0 {
				vals = q[name+"[]"]
			}
		case "header":
			for _, f := range r.Headers {
				if strings.EqualFold(f.Name, name) {
					vals = append(vals, f.Value)
				}
			}
		case "cookie":
			if c, ok := r.Header("cookie"); ok {
				for _, part := range strings.Split(c, ";") {
					k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
					if k == name {
						vals = append(vals, v)
					}
				}
			}
		default:
			continue
		}
		if len(vals) == 0 {
			if req {
				if !add(verr{In: in, Name: name, Message: "required"}) {
					break
				}
			}
			continue
		}
		if schema == nil {
			continue
		}
		v := d.coerce(schema, vals)
		for _, m := range d.validate(schema, v, "", false) {
			if !add(verr{In: in, Name: name, Path: m.path, Message: m.msg}) {
				break
			}
		}
	}
	d.body(r, op, add)
	if len(errs) == 0 {
		return
	}
	if *reportOnly {
		var parts []string
		for _, e := range errs {
			s := e.In
			if e.Name != "" {
				s += " " + e.Name
			}
			if e.Path != "" {
				s += " " + e.Path
			}
			parts = append(parts, s+": "+e.Message)
		}
		a.Set(*reportHdr, clean(strings.Join(parts, "; ")))
		return
	}
	status, title := 400, "Bad Request"
	for _, e := range errs {
		if e.In == "body" && e.Name == "content-type" {
			status, title = 415, "Unsupported Media Type"
		}
	}
	d.refuse(a, status, title, "the request does not match the API", errs)
}

// the operation's parameters, the path item's under them
func (d *doc) params(rt *route, op map[string]any) []map[string]any {
	var out []map[string]any
	seen := map[string]bool{}
	own, _ := op["parameters"].([]any)
	for _, list := range [][]any{own, rt.params} {
		for _, p := range list {
			pm, ok := d.deref(p).(map[string]any)
			if !ok {
				continue
			}
			k := fmt.Sprint(pm["in"], "\x00", pm["name"])
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, pm)
		}
	}
	return out
}

func (d *doc) body(r *addon.Request, op map[string]any, add func(verr) bool) {
	rb, ok := d.deref(op["requestBody"]).(map[string]any)
	if !ok {
		return
	}
	req, _ := rb["required"].(bool)
	content, _ := rb["content"].(map[string]any)
	if r.BodyUnread {
		return // (100 Continue: not read, nothing to look at)
	}
	if len(r.Body) == 0 {
		if req {
			add(verr{In: "body", Message: "required"})
		}
		return
	}
	ct, _ := r.Header("content-type")
	media := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	var mt map[string]any
	var best int
	for k, v := range content {
		k = strings.ToLower(k)
		score := 0
		switch {
		case k == media:
			score = 3
		case strings.HasSuffix(k, "/*") && strings.HasPrefix(media, strings.TrimSuffix(k, "*")):
			score = 2
		case k == "*/*":
			score = 1
		}
		if score > best {
			best = score
			mt, _ = d.deref(v).(map[string]any)
		}
	}
	if best == 0 {
		var listed []string
		for k := range content {
			listed = append(listed, k)
		}
		sort.Strings(listed)
		add(verr{In: "body", Name: "content-type", Message: "not one of " + strings.Join(listed, ", ")})
		return
	}
	if !(media == "application/json" || strings.HasSuffix(media, "+json")) {
		return // (other media types: their schema is not about JSON)
	}
	schema := d.deref(mt["schema"])
	if schema == nil {
		return
	}
	if r.BodyTruncated {
		add(verr{In: "body", Message: "larger than the addon's `body`: not checked"})
		return
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(string(r.Body)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil || dec.More() {
		add(verr{In: "body", Message: "not JSON"})
		return
	}
	for _, m := range d.validate(schema, numbers(v), "", true) {
		if !add(verr{In: "body", Path: m.path, Message: m.msg}) {
			return
		}
	}
}

func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = numbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbers(e)
		}
	}
	return v
}

// coerce makes a parameter's text the value its schema says: a number, a
// boolean, an array of them (repeated, or comma-separated).
func (d *doc) coerce(schema any, vals []string) any {
	s, _ := schema.(map[string]any)
	t := types(s)
	if t["array"] {
		items := d.deref(s["items"])
		if len(vals) == 1 && strings.Contains(vals[0], ",") {
			vals = strings.Split(vals[0], ",")
		}
		out := make([]any, len(vals))
		for i, v := range vals {
			out[i] = d.scalar(items, v)
		}
		return out
	}
	return d.scalar(schema, vals[0])
}

func (d *doc) scalar(schema any, v string) any {
	s, _ := schema.(map[string]any)
	t := types(s)
	if t["integer"] || t["number"] {
		if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return f
		}
	}
	if t["boolean"] {
		if v == "true" {
			return true
		}
		if v == "false" {
			return false
		}
	}
	return v
}

func types(s map[string]any) map[string]bool {
	t := map[string]bool{}
	switch x := s["type"].(type) {
	case string:
		t[x] = true
	case []any:
		for _, e := range x {
			if str, ok := e.(string); ok {
				t[str] = true
			}
		}
	}
	return t
}

func (d *doc) refuse(a *addon.Answer, status int, title, detail string, errs []verr) {
	a.Respond(status)
	a.Set("content-type", "application/problem+json")
	b, _ := json.Marshal(map[string]any{"type": "about:blank", "title": title, "status": status, "detail": detail, "errors": errs})
	if errs == nil {
		b, _ = json.Marshal(map[string]any{"type": "about:blank", "title": title, "status": status, "detail": detail})
	}
	a.Body(append(b, '\n'))
}

// clean keeps a field value to printable ASCII
func clean(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	if len(b) > 1000 {
		b = b[:1000]
	}
	return string(b)
}

// ----------------------------------------------------------- JSON Schema

type fail struct{ path, msg string }

// validate: v against schema s, at path p; req says a request's value (its
// readOnly properties are not asked for).
func (d *doc) validate(sch any, v any, p string, req bool) []fail {
	var out []fail
	d.check(sch, v, p, req, &out, 0)
	return out
}

func (d *doc) check(sch any, v any, p string, req bool, out *[]fail, depth int) {
	if depth > 64 || len(*out) > 50 {
		return
	}
	sch = d.deref(sch)
	if b, ok := sch.(bool); ok {
		if !b {
			*out = append(*out, fail{p, "not allowed"})
		}
		return
	}
	s, ok := sch.(map[string]any)
	if !ok {
		return
	}
	bad := func(msg string) { *out = append(*out, fail{p, msg}) }
	t := types(s)
	if v == nil && len(t) > 0 && !t["null"] && s["nullable"] != true {
		bad("null is not allowed")
		return
	}
	if len(t) > 0 && v != nil {
		ok := false
		for k := range t {
			if isType(k, v) {
				ok = true
				break
			}
		}
		if !ok {
			var ts []string
			for k := range t {
				ts = append(ts, k)
			}
			sort.Strings(ts)
			bad("not " + strings.Join(ts, " or "))
			return
		}
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if equal(x, v) {
				found = true
				break
			}
		}
		if !found {
			bad("not one of the values allowed")
		}
	}
	if c, ok := s["const"]; ok && !equal(c, v) {
		bad("not the value required")
	}
	switch x := v.(type) {
	case string:
		n := len([]rune(x))
		if m, ok := num(s["minLength"]); ok && float64(n) < m {
			bad(fmt.Sprintf("shorter than %v", m))
		}
		if m, ok := num(s["maxLength"]); ok && float64(n) > m {
			bad(fmt.Sprintf("longer than %v", m))
		}
		if pat, ok := s["pattern"].(string); ok {
			if re := d.re(pat); re != nil && !re.MatchString(x) {
				bad("does not match " + pat)
			}
		}
		if f, ok := s["format"].(string); ok && !format(f, x) {
			bad("not a " + f)
		}
	case float64:
		if t["integer"] && !t["number"] && x != math.Trunc(x) {
			bad("not an integer")
		}
		if m, ok := num(s["minimum"]); ok {
			if s["exclusiveMinimum"] == true && x <= m {
				bad(fmt.Sprintf("not above %v", m))
			} else if x < m {
				bad(fmt.Sprintf("below %v", m))
			}
		}
		if m, ok := num(s["maximum"]); ok {
			if s["exclusiveMaximum"] == true && x >= m {
				bad(fmt.Sprintf("not below %v", m))
			} else if x > m {
				bad(fmt.Sprintf("above %v", m))
			}
		}
		if m, ok := num(s["exclusiveMinimum"]); ok && x <= m {
			bad(fmt.Sprintf("not above %v", m))
		}
		if m, ok := num(s["exclusiveMaximum"]); ok && x >= m {
			bad(fmt.Sprintf("not below %v", m))
		}
		if m, ok := num(s["multipleOf"]); ok && m > 0 {
			q := x / m
			if math.Abs(q-math.Round(q)) > 1e-9 {
				bad(fmt.Sprintf("not a multiple of %v", m))
			}
		}
	case []any:
		if m, ok := num(s["minItems"]); ok && float64(len(x)) < m {
			bad(fmt.Sprintf("fewer than %v items", m))
		}
		if m, ok := num(s["maxItems"]); ok && float64(len(x)) > m {
			bad(fmt.Sprintf("more than %v items", m))
		}
		if s["uniqueItems"] == true {
			for i := range x {
				for j := i + 1; j < len(x); j++ {
					if equal(x[i], x[j]) {
						bad("items are not unique")
						i = len(x)
						break
					}
				}
			}
		}
		pre, _ := s["prefixItems"].([]any)
		for i, e := range x {
			if i < len(pre) {
				d.check(pre[i], e, p+"/"+strconv.Itoa(i), req, out, depth+1)
			} else if it, ok := s["items"]; ok {
				d.check(it, e, p+"/"+strconv.Itoa(i), req, out, depth+1)
			}
		}
	case map[string]any:
		if m, ok := num(s["minProperties"]); ok && float64(len(x)) < m {
			bad(fmt.Sprintf("fewer than %v properties", m))
		}
		if m, ok := num(s["maxProperties"]); ok && float64(len(x)) > m {
			bad(fmt.Sprintf("more than %v properties", m))
		}
		props, _ := s["properties"].(map[string]any)
		if rq, ok := s["required"].([]any); ok {
			for _, n := range rq {
				name, _ := n.(string)
				if _, there := x[name]; there {
					continue
				}
				if req {
					if ps, ok := d.deref(props[name]).(map[string]any); ok && ps["readOnly"] == true {
						continue
					}
				}
				*out = append(*out, fail{p + "/" + esc(name), "required"})
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ps, ok := props[k]; ok {
				d.check(ps, x[k], p+"/"+esc(k), req, out, depth+1)
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				if !ap {
					*out = append(*out, fail{p + "/" + esc(k), "not a property the API has"})
				}
			case map[string]any:
				d.check(ap, x[k], p+"/"+esc(k), req, out, depth+1)
			}
		}
	}
	if all, ok := s["allOf"].([]any); ok {
		for _, sub := range all {
			d.check(sub, v, p, req, out, depth+1)
		}
	}
	if anyOf, ok := s["anyOf"].([]any); ok {
		ok := false
		for _, sub := range anyOf {
			if len(d.validate(sub, v, p, req)) == 0 {
				ok = true
				break
			}
		}
		if !ok {
			bad("matches none of anyOf")
		}
	}
	if oneOf, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, sub := range oneOf {
			if len(d.validate(sub, v, p, req)) == 0 {
				n++
			}
		}
		if n != 1 {
			bad(fmt.Sprintf("matches %d of oneOf, not one", n))
		}
	}
	if not, ok := s["not"]; ok && len(d.validate(not, v, p, req)) == 0 {
		bad("matches what `not` forbids")
	}
}

func (d *doc) re(pat string) *regexp.Regexp {
	d.reMu.Lock()
	defer d.reMu.Unlock()
	if re, ok := d.reMemo[pat]; ok {
		return re
	}
	re, _ := regexp.Compile(pat)
	d.reMemo[pat] = re
	return re
}

func isType(t string, v any) bool {
	switch t {
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "null":
		return v == nil
	}
	return false
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func equal(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func esc(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

var (
	reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHost = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	reTime = regexp.MustCompile(`^\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
)

func format(f, s string) bool {
	switch f {
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, s)
		return err == nil
	case "date":
		_, err := time.Parse("2006-01-02", s)
		return err == nil
	case "time":
		return reTime.MatchString(s)
	case "email":
		a, err := mail.ParseAddress(s)
		return err == nil && a.Address == s
	case "uuid":
		return reUUID.MatchString(s)
	case "ipv4":
		ip := net.ParseIP(s)
		return ip != nil && ip.To4() != nil && strings.Count(s, ".") == 3
	case "ipv6":
		ip := net.ParseIP(s)
		return ip != nil && strings.Contains(s, ":")
	case "uri":
		u, err := url.Parse(s)
		return err == nil && u.Scheme != ""
	case "hostname":
		return len(s) <= 253 && reHost.MatchString(s)
	case "byte":
		_, err := base64.StdEncoding.DecodeString(s)
		return err == nil
	}
	return true // (formats not known here: not checked, as JSON Schema says)
}
