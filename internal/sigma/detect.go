package sigma

import (
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/psewar/vordr/internal/detection"
)

type evalCtx struct {
	fields   map[string]string
	channel  string
	provider string
	id       int
	idText   string
	alias    map[string]string
	folded   map[string]string
}

// get returns the value of a field the rule names, and the key its folded form is cached under.
func (c *evalCtx) get(name string) (cacheKey, value string, ok bool) {
	switch name {
	case fieldEventID:
		if c.idText == "" {
			c.idText = strconv.Itoa(c.id)
		}
		return "\x00id", c.idText, true
	case fieldChannel:
		return "\x00channel", c.channel, true
	case fieldProvider:
		return "\x00provider", c.provider, c.provider != ""
	}
	if c.alias != nil {
		n, ok := c.alias[name]
		if !ok {
			return "", "", false
		}
		name = n
	}
	v, ok := c.fields[name]
	return name, v, ok
}

// unnamed returns the names of the values a rule means with Data, where the event has such values.
func (c *evalCtx) unnamed(name string) []string {
	if c.alias != nil {
		return nil // the table is closed
	}
	return unnamedOf(name, c.fields)
}

// fold lowers a value once per event, however many rules compare it.
func (c *evalCtx) fold(cacheKey, value string) string {
	if v, ok := c.folded[cacheKey]; ok {
		return v
	}
	if c.folded == nil {
		c.folded = map[string]string{}
	}
	v := strings.ToLower(value)
	c.folded[cacheKey] = v
	return v
}

type node interface{ eval(c *evalCtx) bool }

type andNode []node

func (n andNode) eval(c *evalCtx) bool {
	for _, x := range n {
		if !x.eval(c) {
			return false
		}
	}
	return true
}

type orNode []node

func (n orNode) eval(c *evalCtx) bool {
	for _, x := range n {
		if x.eval(c) {
			return true
		}
	}
	return false
}

type notNode struct{ n node }

func (n notNode) eval(c *evalCtx) bool { return !n.n.eval(c) }

// mapSel is a selection map: all its fields must match.
type mapSel []*fieldMatch

func (n mapSel) eval(c *evalCtx) bool {
	for _, f := range n {
		if !f.eval(c) {
			return false
		}
	}
	return true
}

// keywordSel is a list of keywords: one of them must occur in the value of any field.
type keywordSel []pattern

func (n keywordSel) eval(c *evalCtx) bool {
	seen := 0
	for k, v := range c.fields {
		if seen == detection.MaxFields {
			return false
		}
		seen++
		for i := range n {
			p := &n[i]
			s := v
			if p.folds() {
				s = c.fold(k, v)
			}
			if p.match(s) {
				return true
			}
		}
	}
	return false
}

type existence uint8

const (
	existsAny existence = iota
	existsYes
	existsNo
)

type fieldMatch struct {
	name   string
	all    bool
	exists existence
	values []value
	// ids: the event ids a plain EventID field selects, nil otherwise.
	ids map[int]bool
}

func (f *fieldMatch) eval(c *evalCtx) bool {
	k, raw, ok := c.get(f.name)
	unnamed := c.unnamed(f.name)
	if f.exists != existsAny {
		return (ok || len(unnamed) > 0) == (f.exists == existsYes)
	}
	for i := range f.values {
		v := &f.values[i]
		m := v.match(c, k, raw, ok)
		if len(unnamed) > 0 {
			m = v.matchUnnamed(c, unnamed)
		}
		if m != f.all {
			return m
		}
	}
	return f.all
}

// value is one value of a field; alts are its encodings (base64offset), any of which may match.
type value struct {
	null bool
	alts []pattern
}

func (v *value) match(c *evalCtx, k, raw string, ok bool) bool {
	if v.null {
		return !ok || raw == ""
	}
	if !ok {
		return false
	}
	for i := range v.alts {
		p := &v.alts[i]
		s := raw
		if p.folds() {
			s = c.fold(k, raw)
		}
		if p.match(s) {
			return true
		}
	}
	return false
}

// matchUnnamed says whether one of the event's values without a name matches v. Null means that none of them has text:
// one empty value among others says nothing about the event.
func (v *value) matchUnnamed(c *evalCtx, names []string) bool {
	for _, n := range names {
		if v.match(c, n, c.fields[n], true) != v.null {
			return !v.null
		}
	}
	return v.null
}

type kind uint8

const (
	kExact kind = iota
	kPrefix
	kSuffix
	kContains
	kGlob
	kRegex
	kCIDR
	kGT
	kGTE
	kLT
	kLTE
)

type pattern struct {
	kind   kind
	cased  bool
	lit    string
	toks   []tok
	re     *regexp.Regexp
	prefix netip.Prefix
	num    float64
}

func (p *pattern) folds() bool { return p.kind <= kGlob && !p.cased }

func (p *pattern) match(s string) bool {
	switch p.kind {
	case kExact:
		return s == p.lit
	case kPrefix:
		return strings.HasPrefix(s, p.lit)
	case kSuffix:
		return strings.HasSuffix(s, p.lit)
	case kContains:
		return strings.Contains(s, p.lit)
	case kGlob:
		return glob(p.toks, s)
	case kRegex:
		return p.re.MatchString(s)
	case kCIDR:
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		return err == nil && p.prefix.Contains(a.WithZone("").Unmap())
	}
	n, ok := number(s)
	if !ok {
		return false
	}
	switch p.kind {
	case kGT:
		return n > p.num
	case kGTE:
		return n >= p.num
	case kLT:
		return n < p.num
	}
	return n <= p.num
}

// number reads a decimal or, as Windows writes ids such as NewProcessId, a 0x hexadecimal value.
func number(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		u, err := strconv.ParseUint(s[2:], 16, 64)
		return float64(u), err == nil
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

type tokKind uint8

const (
	tLit tokKind = iota
	tStar
	tOne
	tDash
)

type tok struct {
	kind tokKind
	lit  string
}

// glob matches with backtracking to the last star only, which suffices for patterns without character classes.
func glob(toks []tok, s string) bool {
	ti, si := 0, 0
	star, mark := -1, 0
	for {
		if ti < len(toks) {
			t := toks[ti]
			switch t.kind {
			case tStar:
				star, mark = ti, si
				ti++
				continue
			case tLit:
				if strings.HasPrefix(s[si:], t.lit) {
					si += len(t.lit)
					ti++
					continue
				}
			case tOne:
				if si < len(s) {
					_, n := utf8.DecodeRuneInString(s[si:])
					si += n
					ti++
					continue
				}
			case tDash:
				if r, n := utf8.DecodeRuneInString(s[si:]); n > 0 && isDash(r) {
					si += n
					ti++
					continue
				}
			}
		} else if si == len(s) {
			return true
		}
		if star < 0 || mark >= len(s) {
			return false
		}
		_, n := utf8.DecodeRuneInString(s[mark:])
		mark += n
		ti, si = star+1, mark
	}
}

func isDash(r rune) bool {
	switch r {
	case '-', '/', '\u2013', '\u2014', '\u2015':
		return true
	}
	return false
}

// globTokens reads a Sigma string: * and ? are wildcards, a backslash escapes them and itself, and stays a backslash
// before any other character.
func globTokens(s string) []tok {
	var toks []tok
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			toks = append(toks, tok{kind: tLit, lit: b.String()})
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			b.WriteByte(s[i+1])
			i++
		case ch == '*':
			flush()
			toks = append(toks, tok{kind: tStar})
		case ch == '?':
			flush()
			toks = append(toks, tok{kind: tOne})
		default:
			b.WriteByte(ch)
		}
	}
	flush()
	return toks
}

func literal(toks []tok) (string, bool) {
	var b strings.Builder
	for _, t := range toks {
		if t.kind != tLit {
			return "", false
		}
		b.WriteString(t.lit)
	}
	return b.String(), true
}

func isWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// windash turns each - or / that starts a word (pySigma's \B[-/]\b) into a token for any dash Windows takes.
func windash(toks []tok) []tok {
	var out []tok
	for _, t := range toks {
		if t.kind != tLit {
			out = append(out, t)
			continue
		}
		start := 0
		for i := 0; i < len(t.lit); i++ {
			ch := t.lit[i]
			if (ch == '-' || ch == '/') && (i == 0 || !isWord(t.lit[i-1])) && i+1 < len(t.lit) && isWord(t.lit[i+1]) {
				if i > start {
					out = append(out, tok{kind: tLit, lit: t.lit[start:i]})
				}
				out = append(out, tok{kind: tDash})
				start = i + 1
			}
		}
		if start < len(t.lit) {
			out = append(out, tok{kind: tLit, lit: t.lit[start:]})
		}
	}
	return out
}

// compilePattern wraps toks for the match operator and picks the cheapest way to compare.
func compilePattern(toks []tok, op string, cased bool) pattern {
	switch op {
	case "contains":
		toks = append(append([]tok{{kind: tStar}}, toks...), tok{kind: tStar})
	case "startswith":
		toks = append(toks, tok{kind: tStar})
	case "endswith":
		toks = append([]tok{{kind: tStar}}, toks...)
	}
	var norm []tok
	for _, t := range toks {
		switch {
		case t.kind == tLit && t.lit == "":
			continue
		case t.kind == tLit && !cased:
			t.lit = strings.ToLower(t.lit)
		}
		if last := len(norm) - 1; last >= 0 {
			if t.kind == tStar && norm[last].kind == tStar {
				continue
			}
			if t.kind == tLit && norm[last].kind == tLit {
				norm[last].lit += t.lit
				continue
			}
		}
		norm = append(norm, t)
	}
	p := pattern{kind: kGlob, cased: cased, toks: norm}
	is := func(i int, k tokKind) bool { return norm[i].kind == k }
	switch {
	case len(norm) == 0:
		p.kind = kExact
	case len(norm) == 1 && is(0, tLit):
		p.kind, p.lit = kExact, norm[0].lit
	case len(norm) == 2 && is(0, tLit) && is(1, tStar):
		p.kind, p.lit = kPrefix, norm[0].lit
	case len(norm) == 2 && is(0, tStar) && is(1, tLit):
		p.kind, p.lit = kSuffix, norm[1].lit
	case len(norm) == 3 && is(0, tStar) && is(1, tLit) && is(2, tStar):
		p.kind, p.lit = kContains, norm[1].lit
	}
	if p.kind != kGlob {
		p.toks = nil
	}
	return p
}

type mods struct {
	op      string
	all     bool
	cased   bool
	windash bool
	enc     string
	b64     string
	reFlags string
}

func parseMods(list []string) (mods, bool) {
	var m mods
	seen := map[string]bool{}
	for _, x := range list {
		if seen[x] {
			return m, false
		}
		seen[x] = true
		switch x {
		case "contains", "startswith", "endswith", "re", "cidr", "exists", "gt", "gte", "lt", "lte":
			if m.op != "" {
				return m, false
			}
			m.op = x
		case "all":
			m.all = true
		case "cased":
			m.cased = true
		case "windash":
			m.windash = true
		case "wide", "utf16le", "utf16be", "utf16":
			if m.enc != "" || m.b64 != "" {
				return m, false
			}
			m.enc = x
		case "base64", "base64offset":
			if m.b64 != "" {
				return m, false
			}
			m.b64 = x
		case "i", "m", "s":
			if m.op != "re" {
				return m, false
			}
			m.reFlags += x
		default:
			return m, false
		}
	}
	transforms := m.windash || m.enc != "" || m.b64 != ""
	switch {
	case m.enc != "" && m.b64 == "",
		m.windash && m.b64 != "",
		m.b64 == "base64offset" && m.op != "contains":
		return m, false
	case m.op == "re", m.op == "cidr", m.op == "gt", m.op == "gte", m.op == "lt", m.op == "lte":
		return m, !transforms && !m.cased
	case m.op == "exists":
		return m, !transforms && !m.cased && !m.all
	}
	return m, true
}

func (m mods) plain() bool { return m == mods{} }

type compiler struct {
	fields   map[string]bool
	keywords bool
}

func (c *compiler) detection(det *yaml.Node) (node, string) {
	if det.Kind != yaml.MappingNode || len(det.Content) == 0 {
		return nil, ReasonDetection
	}
	sels := map[string]node{}
	var names, conds []string
	for i := 0; i+1 < len(det.Content); i += 2 {
		k, v := det.Content[i], det.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return nil, ReasonDetection
		}
		switch k.Value {
		case "condition":
			switch v.Kind {
			case yaml.ScalarNode:
				conds = append(conds, v.Value)
			case yaml.SequenceNode:
				for _, s := range v.Content {
					if s.Kind != yaml.ScalarNode {
						return nil, ReasonCondition
					}
					conds = append(conds, s.Value)
				}
			default:
				return nil, ReasonCondition
			}
			continue
		case "timeframe":
			return nil, ReasonAggregation
		}
		if _, dup := sels[k.Value]; dup {
			return nil, ReasonDetection
		}
		sel, reason := c.selection(v)
		if reason != "" {
			return nil, reason
		}
		sels[k.Value] = sel
		names = append(names, k.Value)
	}
	if len(conds) == 0 {
		return nil, ReasonCondition
	}
	var whole []string
	for _, s := range conds {
		if strings.Contains(s, "|") {
			return nil, ReasonAggregation
		}
		whole = append(whole, "("+s+")")
	}
	return parseCondition(strings.Join(whole, " or "), names, sels)
}

func (c *compiler) selection(n *yaml.Node) (node, string) {
	switch n.Kind {
	case yaml.MappingNode:
		return c.mapSel(n)
	case yaml.ScalarNode:
		return c.keywordSel([]*yaml.Node{n})
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return nil, ReasonDetection
		}
		if n.Content[0].Kind == yaml.ScalarNode {
			return c.keywordSel(n.Content)
		}
		var or orNode
		for _, m := range n.Content {
			if m.Kind != yaml.MappingNode {
				return nil, ReasonDetection
			}
			s, reason := c.mapSel(m)
			if reason != "" {
				return nil, reason
			}
			or = append(or, s)
		}
		return or, ""
	}
	return nil, ReasonDetection
}

func (c *compiler) keywordSel(list []*yaml.Node) (node, string) {
	var sel keywordSel
	for _, v := range list {
		if v.Kind != yaml.ScalarNode || v.Tag == "!!null" {
			return nil, ReasonDetection
		}
		sel = append(sel, compilePattern(globTokens(v.Value), "contains", false))
	}
	c.keywords = true
	return sel, ""
}

func (c *compiler) mapSel(n *yaml.Node) (node, string) {
	if len(n.Content) == 0 {
		return nil, ReasonDetection
	}
	var sel mapSel
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return nil, ReasonDetection
		}
		parts := strings.Split(k.Value, "|")
		if parts[0] == "" {
			return nil, ReasonModifier
		}
		f, reason := c.field(parts[0], parts[1:], v)
		if reason != "" {
			return nil, reason
		}
		sel = append(sel, f)
	}
	return sel, ""
}

func (c *compiler) field(name string, modList []string, v *yaml.Node) (*fieldMatch, string) {
	m, ok := parseMods(modList)
	if !ok {
		return nil, ReasonModifier
	}
	var vals []*yaml.Node
	switch v.Kind {
	case yaml.ScalarNode:
		vals = []*yaml.Node{v}
	case yaml.SequenceNode:
		vals = v.Content
	default:
		return nil, ReasonDetection
	}
	if len(vals) == 0 {
		return nil, ReasonDetection
	}
	for _, x := range vals {
		if x.Kind != yaml.ScalarNode {
			return nil, ReasonDetection
		}
	}
	c.fields[name] = true
	f := &fieldMatch{name: name, all: m.all}
	if m.op == "exists" {
		if len(vals) != 1 || vals[0].Tag != "!!bool" {
			return nil, ReasonModifier
		}
		want, _ := strconv.ParseBool(vals[0].Value)
		f.exists = existsNo
		if want {
			f.exists = existsYes
		}
		return f, ""
	}
	for _, x := range vals {
		val, reason := compileValue(x, m)
		if reason != "" {
			return nil, reason
		}
		f.values = append(f.values, val)
	}
	if name == fieldEventID && m.plain() {
		f.ids = map[int]bool{}
		for _, x := range vals {
			id, err := strconv.Atoi(x.Value)
			if x.Tag != "!!int" || err != nil {
				f.ids = nil
				break
			}
			f.ids[id] = true
		}
	}
	return f, ""
}

func compileValue(x *yaml.Node, m mods) (value, string) {
	if x.Tag == "!!null" {
		if !m.plain() && m != (mods{all: true}) {
			return value{}, ReasonModifier
		}
		return value{null: true}, ""
	}
	s := x.Value
	switch m.op {
	case "re":
		flags := ""
		if m.reFlags != "" {
			flags = "(?" + m.reFlags + ")"
		}
		re, err := regexp.Compile(flags + s)
		if err != nil {
			return value{}, ReasonRegex
		}
		return value{alts: []pattern{{kind: kRegex, re: re}}}, ""
	case "cidr":
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return value{}, ReasonModifier
		}
		return value{alts: []pattern{{kind: kCIDR, prefix: p.Masked()}}}, ""
	case "gt", "gte", "lt", "lte":
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return value{}, ReasonModifier
		}
		k := map[string]kind{"gt": kGT, "gte": kGTE, "lt": kLT, "lte": kLTE}[m.op]
		return value{alts: []pattern{{kind: k, num: n}}}, ""
	}
	toks := globTokens(s)
	if m.b64 == "" {
		if m.windash {
			toks = windash(toks)
		}
		return value{alts: []pattern{compilePattern(toks, m.op, m.cased)}}, ""
	}
	lit, ok := literal(toks)
	if !ok {
		return value{}, ReasonModifier
	}
	raw := encode(lit, m.enc)
	var encs []string
	if m.b64 == "base64" {
		encs = []string{base64.StdEncoding.EncodeToString(raw)}
	} else {
		encs = base64Offsets(raw)
	}
	var v value
	for _, e := range encs {
		// Base64 text is case-sensitive: folding it would match other bytes.
		v.alts = append(v.alts, compilePattern([]tok{{kind: tLit, lit: e}}, m.op, true))
	}
	if len(v.alts) == 0 {
		return value{}, ReasonModifier
	}
	return v, ""
}

func encode(s, enc string) []byte {
	if enc == "" {
		return []byte(s)
	}
	units := utf16.Encode([]rune(s))
	var out []byte
	if enc == "utf16" {
		out = append(out, 0xff, 0xfe)
	}
	for _, u := range units {
		if enc == "utf16be" {
			out = binary.BigEndian.AppendUint16(out, u)
		} else {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
	}
	return out
}

// base64Offsets are the three encodings of b at each byte offset modulo 3, cut to the characters that do not depend
// on the bytes around it (pySigma's base64offset). An empty one, for very short values, would match everything.
func base64Offsets(b []byte) []string {
	start := [3]int{0, 2, 3}
	endCut := [3]int{0, 3, 2}
	var out []string
	for i := range 3 {
		padded := append(make([]byte, i), b...)
		for j := range i {
			padded[j] = ' '
		}
		e := base64.StdEncoding.EncodeToString(padded)
		end := len(e) - endCut[(len(b)+i)%3]
		if end > start[i] {
			out = append(out, e[start[i]:end])
		}
	}
	return out
}
