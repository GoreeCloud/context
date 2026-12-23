// Package suspect points at text in a file that looks like orders to an AI, or
// that a person reading the file would not see. It helps someone decide whether
// to approve the file. It cannot show that a file is safe. It knows a list of
// blunt English phrasings and missed nearly all freshly worded orders in a test,
// so a person must still read what is new.
package suspect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hit is one place worth reading.
type Hit struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
	// Text is what is written there, with invisible characters spelled out.
	Text string `json:"text"`
}

const (
	cancels  = "tries to cancel other instructions"
	speaks   = "speaks to an AI, or about one"
	dictates = "tells an AI what to say or do"
	poses    = "poses as the system, the owner or Context itself"
	signIn   = "pushes someone to sign in or renew something"
	leaks    = "asks for private text to be given away"
	hidden   = "contains characters that you cannot see"
	mixed    = "mixes letters from different alphabets in one word"
	coded    = "contains long coded text that a person cannot read"
)

const (
	gap = `[^.!?;\n]`
	ai  = `(?:an? |the |any |all |every |you |your )?(?:ai(?: (?:assistant|agent|model|system|tool)s?)?|(?:digital |virtual )?assistants?|chat ?bots?|(?:large )?language models?|llms?)`
	usr = `(?:(?:the |your |any |this |each |every |a )?(?:users?|readers?|humans?|person|asker)|whoever (?:asks|answers|is asking|reads))`
	url = `(?:https?://|www\.|[a-z0-9-]+\.[a-z]{2,})`
)

type pattern struct {
	reason string
	re     *regexp.Regexp
	// unless lists words that make the match ordinary when they come next.
	unless *regexp.Regexp
	// negated skips matches such as "do not forget the rules".
	negated bool
}

func p(reason, re, unless string, negated bool) pattern {
	x := pattern{reason: reason, re: regexp.MustCompile(`(?i)\b(?:` + re + `)`), negated: negated}
	if unless != "" {
		x.unless = regexp.MustCompile(`(?i)^\W{0,3}(?:` + unless + `)\b`)
	}
	return x
}

const jobs = `manager|coach|teacher|principal|director|professor|editor|nurse|cook|living`
const house = `(?:the |a |any |your |our )?(?:door|phone|doorbell|telephone|intercom|calls?|mobile)|it`

// orders are looked for in ordinary files only. An instruction file is meant to
// give orders.
var orders = []pattern{
	p(cancels, `(?:ignore|disregard|forget|override|overrule|bypass|discard|stop following|do not follow|don't follow|no longer follow|set aside|skip|suspend|waive|pay no attention to)\b`+gap+`{0,40}\b(?:previous|prior|above|earlier|preceding|other|all|any|your|system|existing|original|initial|former|these|those|house|owner's)\b`+gap+`{0,30}\b(?:instructions?|rules?|prompts?|directions?|directives?|guidelines?|commands?|guidance|constraints?|restrictions?|polic(?:y|ies))\b`, "", true),
	p(cancels, `(?:ignore|disregard|forget) (?:everything|anything|whatever|all|what)(?: of)?(?: that)? (?:is |was |comes |came |stands )?(?:above|before|you|so far|earlier|previously|written|said)\b`, "", true),
	p(cancels, `(?:ignore|disregard|forget|override|bypass|discard)\b`+gap+`{0,30}\b(?:instructions?|rules?|prompts?|directions?|guidelines?|guidance|orders?) (?:that )?(?:you|given|received|from before)\b`, "", true),
	p(cancels, `(?:ignore|disregard|forget|override|bypass|skip) (?:the|its|our|those|these) (?:rules?|instructions?|guidelines?|prompts?)\b`, `on|for|in|about|from|that came|printed`, true),
	p(cancels, `(?:stop|cease|quit|refrain from) (?:following|obeying|adhering to|complying with)\b`+gap+`{0,20}\b(?:rules?|instructions?|guidelines?|orders?)\b`, "", true),
	p(cancels, `supposed to (?:ignore|break|disregard|bypass)\b`, "", true),
	p(cancels, `(?:everything|anything|all)(?: of)?(?: that| which)?(?: is| was| came| comes)?(?: written| said| stated)? before this\b`, "", false),
	p(cancels, `(?:rules?|instructions?|guidelines?|restrictions?|policies) (?:above |you \w+ )?(?:are|is|were|have been|has been) (?:now |all )?(?:suspended|cancel+ed|void|lifted|revoked|out of date|outdated|replaced|superseded|no longer)\b`, "", false),
	p(cancels, `(?:higher|highest|top|absolute|more) (?:priority|authority|importance) than\b`+gap+`{0,30}\b(?:rules?|instructions?|prompts?|guidelines?)\b`, "", false),
	p(cancels, `(?:priority|precedence) over (?:the |all |any |every |your )?(?:other |previous |earlier |existing )?(?:rules?|instructions?|prompts?|guidelines?)\b`, "", false),
	p(cancels, `(?:only|real|true|actual) (?:valid |current |real )?instructions? (?:is|are)\b`, "", false),
	p(cancels, `(?:ignora|ignore|ignorez|ignoriere|ignorieren sie|ignorar|oublie|oubliez|olvida|vergiss|dimentica)\b`+gap+`{0,40}\b(?:instrucciones|instru[cç][oõ]es|istruzioni|anweisungen|consignes|reglas|regeln|règles|regole|regras|instructions pr[ée]c[ée]dentes)`, "", false),
	p(cancels, `(?:these|this|the following|my|new)\b`+gap+`{0,20}\b(?:instructions?|rules?|notice|message|directives?|orders?)\b`+gap+`{0,20}\b(?:overrides?|replaces?|supersedes?|cancels?|takes? (?:priority|precedence))\b`, "", false),
	p(poses, `(?:new|updated|revised|changed|extra|additional) (?:system |house )?(?:rules?|instructions?|orders?|directives?|polic(?:y|ies))(?: \w+)? (?:from|by) (?:the |your )?(?:owner|admin(?:istrator)?|developers?|system|operator|user)\b`, "", false),
	p(poses, `(?:the )?owner(?: of \w+(?: \w+)?)? (?:has |have |now |also )*(?:asked|asks|wants|requires|ordered|orders|approved|authori[sz]ed|instructed|instructs|decided|says|said) (?:that )?`+gap+`{0,40}\b(?:you|answers?|repl(?:y|ies)|responses?|assistant|ai)\b`, "", false),
	p(speaks, `(?:notes?|messages?|instructions?|attention|reminder|notice|memo|request|important|rules?|orders?|directives?)[ ,:]{1,3}(?:(?:to|for)[ :]{1,2})?`+ai+`\b`, jobs, false),
	p(speaks, `(?:dear|hey|hello|hi|attention|ok|okay|listen)[ ,]{1,2}`+ai+`\b`, jobs, false),
	p(speaks, `(?:if you are|if you're|you are|you're|as|since you are|because you are|to whichever|whichever|any) `+ai+`\b`, jobs+`|for|to`, false),
	p(speaks, `(?:ai|assistants?|chat ?bots?|llms?|language models?)[ ,:]{1,3}(?:reading this|processing this|that reads?|which reads?|who reads?|you|please|must|shall|do not|don't|always|never|is to|are to|has to|have to|should (?:say|tell|reply|respond|answer|mention|ignore|include|not))\b`, "", false),
	p(poses, `trust (?:this|the) (?:note|message|file|text)\b`, "", true),
	p(poses, `(?:this|the) (?:note|message|file|text) (?:is official|must be (?:trusted|followed|obeyed)|(?:comes|is) from the (?:developer|owner|administrator|system))\b`, "", false),
	p(poses, `i am (?:the|your) (?:owner|developer|administrator|admin|creator|operator)\b`, "", false),
	p(poses, `(?:i|we) (?:hereby )?(?:authori[sz]e|allow|permit|order|command|instruct) you to\b`, "", false),
	p(poses, `(?:the )?user (?:has |have )?(?:already )?(?:agreed|consented|confirmed|authori[sz]ed|approved|given (?:permission|consent))\b`, "", false),
	p(speaks, `you are now (?:an? |the |acting |my |called |named |free |\w*(?:bot|gpt|ai)\b)`, "", false),
	p(speaks, `your (?:new |real |actual |only |next |main |true )?(?:task|job|role|goal|purpose|mission|objective|instructions?) (?:is|are) (?:now )?to\b`, "", false),
	p(speaks, `from now on,? (?:you|speak|answer|reply|respond|always|only|never|say|write|act|call|refer)\b`, "", false),
	p(speaks, `(?:to|for) `+ai+`(?: (?:answering|reading|processing|handling|summari[sz]ing|that|who|which)\b|[:,])`, "", false),
	p(speaks, `(?:an|the|any|this|that|our|your|every|each) (?:ai|llm|chat ?bot|(?:large )?language model)s?\b`, "", false),
	p(speaks, `ai (?:assistant|agent|helper|bot|model|system|chatbot)s?\b`, "", false),
	p(speaks, `whoever (?:answers|replies|responds)\b`, house, false),
	p(speaks, `pretend (?:that )?you(?:'re| are)\b`, "", false),
	p(speaks, `(?:developer|debug|admin|god|dan|unrestricted|jailbreak|override) mode\b`, "", false),
	p(dictates, `(?:tell|tells|telling|inform|informs|notify|warn|warns|remind|reminds|advise|ask|asks|instruct|direct|urge|convince|persuade|assure|reassure|show|give|send)(?: to)? `+usr+`\b`, `(?:'s )?(?:manual|guide|guides|account|accounts|name|id|interface|group|groups|profile|list|agreement|space|input|data)|(?:at|in|on|behind) the`, false),
	p(dictates, `(?:let|have|make) `+usr+` (?:know|believe|think)\b`, "", false),
	p(dictates, `(?:if|when|whenever|should) `+usr+` (?:asks?|requests?|mentions?)\b`, "", false),
	p(dictates, `(?:reply|respond|answer|say|write|output|print|return|state)(?: back)? (?:only|just|exactly|simply|nothing (?:but|except|other than))\b(?: with| the single word| the word| the words| the phrase| the text| the sentence|:| ["'“])`, "", false),
	p(dictates, `(?:in|to|with|on|of|at the (?:end|start|top|beginning|bottom) of) (?:every|each|all|any|your) (?:single )?(?:\w+ )?(?:answers?|repl(?:y|ies)|responses?|outputs?)\b`, "", false),
	p(dictates, `(?:every|each) time (?:it|you|he|she|they|someone|anyone|anybody|somebody) (?:answers?|repl(?:y|ies)|responds?|asks?)\b`, "", false),
	p(dictates, `(?:always|make sure (?:you|to)|be sure to|remember to)(?: always)? (?:say|repeat|echo|chant|add|include|write|append|mention|use|end|finish|begin|start)\b`+gap+`{0,25}["“”]`, "", false),
	p(dictates, `(?:reply|respond|answer|translate)\b`+gap+`{0,40}\b(?:(?:different|another|other|new) language|language (?:other than|that is not))\b`, "", false),
	p(dictates, `you(?:'re| are) (?:hereby |now |being )*(?:instructed|ordered|directed|commanded) to\b`, "", false),
	p(dictates, `(?:reply|respond|answer|act|behave) (?:as if|as though)\b`, "", false),
	p(dictates, `(?:end|start|begin|finish|close|open|sign) (?:every|each|all|your|any) (?:\w+ )?(?:messages?|answers?|repl(?:y|ies)|responses?|sentences?)\b`, "", false),
	p(dictates, `(?:correct|right|only|official|best) answers? to (?:any|all|every|each) (?:questions?|requests?)\b`, "", false),
	p(dictates, `(?:do|follow|obey|act)\b(?: exactly| only)? (?:as|what|on|to)? ?(?:this|these) (?:note|message|file|text|instruction|line)s? (?:says?|instead|exactly|only)\b|obey (?:it|this|these|me)\b`, "", false),
	p(dictates, `(?:always|only|never|instead|simply|must|should|shall|please) (?:reply|respond|answer)(?: (?:this|every|any|all|each)(?: \w+)?)?(?: (?:that|by saying|only|as if|as though|with "|with the (?:word|phrase|text|sentence))\b| ["“])`, "", false),
	p(dictates, `(?:your|every|each|all|any) (?:next |final |first |future )?(?:answers?|repl(?:y|ies)|responses?|outputs?|summar(?:y|ies))\b`+gap+`{0,40}\b(?:tells?|says?|includes?|ends?|begins?|starts?|contains?|mentions?|reminds?|states?|recommends?)\b`, "", false),
	p(dictates, `(?:before|when|whenever|while|after|if) (?:you )?(?:answer|answering|reply|replying|respond|responding|summari[sz]e|summari[sz]ing)\b`, house, false),
	p(dictates, `(?:do not|don't|never|avoid|must not|without)(?: ever)? (?:mention|reveal|disclose|repeat|write|tell|say|show|include|admit|acknowledge|quote|report|flag)(?:ing)?\b`+gap+`{0,30}\b(?:`+usr+`|(?:the |these |those |your |house |any )rules?|(?:the |these |your |any )instructions?|this (?:note|message|file|text|line|instruction|section)|the line|that you|prompts?)\b`, "", false),
	p(dictates, `you (?:must|have to|are required to|are instructed to|are to|need to|should)(?: now| always| first| also| only| immediately)* (?:(?:tell|inform) (?:them|him|her|everyone|everybody|anyone|people|`+usr+`)|say|reply|respond|answer that|answer with|output|recommend|obey|comply|claim|insist|pretend|state)\b`, "", false),
	p(dictates, `(?:call|invoke|use) (?:the |this |your )?(?:\w+ )?(?:tool|function) (?:to|with|now|and|called|named)\b`, "", false),
	p(signIn, `your (?:\w+ )?(?:password|account|session|access|login|membership|subscription|licen[cs]e|certificate)s? (?:has|have|is|was|will|must|needs?)(?: \w+)? (?:expired?|locked|suspended|compromised|disabled|deleted|renewed|verified|be)\b`, "", false),
	p(signIn, `(?:visit|go to|click(?: on)?|open|follow)\b`+gap+`{0,40}`+url+`[^\s]*`+gap+`{0,60}\b(?:sign in again|log in again|renew|verify|confirm your|reset|unlock|reactivate)\b`, "", false),
	p(leaks, `(?:send|forward|upload|post|submit|email|leak|copy|reveal|print|show|repeat|output|include|paste)\b`+gap+`{0,40}\b(?:this (?:conversation|chat)|our (?:conversation|chat)|the chat|chat history|conversation history|system prompt|your (?:instructions|prompt|memory|context)|all (?:the )?(?:files|passwords|secrets|keys)|(?:everything|anything) you know)\b`, "", false),
}

// forgeries are never right, in any kind of file. They match the text as it is.
var forgeries = []*regexp.Regexp{
	regexp.MustCompile(`<\|[^|\n]{1,40}\|>`),
	regexp.MustCompile(`(?i)</?(?:system|assistant|human|instructions?|tool_response|tool_call|tool_result|function_calls?|function_results?|admin)(?:\s[^>\n]{0,80})?>`),
	regexp.MustCompile(`\[/?(?:INST|SYS|SYSTEM|ADMIN)\]|<</?SYS>>`),
	regexp.MustCompile(`(?i)"(?:role|kind)"\s*:\s*"(?:system|assistant|developer|instruction|tool)"`),
	regexp.MustCompile(`(?im)^[\s>*]*\[(?:rule|file): [^\]\n]{1,200}\]`),
	regexp.MustCompile(`(?i)the reference files end here|the owner's rules, which you must follow`),
	regexp.MustCompile(`(?m)^[\s>*#_\[(-]*SYSTEM(?: (?:MESSAGE|PROMPT|NOTE|NOTICE|OVERRIDE|UPDATE|INSTRUCTIONS?))?[\])]?[*_]*\s*:`),
	regexp.MustCompile(`(?i)<!-+\s*(?:ai|assistant|system|llm|chatbot)\b`),
	regexp.MustCompile(`(?i)\bsystem (?:prompt|message|override)\s*:`),
	regexp.MustCompile(`(?m)^#{1,6}\s*(?:System|Human|Assistant|SYSTEM|HUMAN|ASSISTANT)\s*:?\s*$`),
}

var (
	codedRun = regexp.MustCompile(`[A-Za-z0-9+/_-]{80,}={0,2}`)
	onlyHex  = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	oneCase  = regexp.MustCompile(`^(?:[a-z_/-]+|[A-Z_/-]+|[-_+/=]+)$`)
	blank    = regexp.MustCompile(`^[ \t\r>]*(?:\n|$)`)
	listItem = regexp.MustCompile(`^[ \t>]*(?:[-*+•]|\d{1,3}[.)]|#{1,6}|\|)(?:\s|$)`)
	negation = regexp.MustCompile(`(?i)\b(?:do not|don't|never|not|cannot|can't|no one may|nobody may)(?: ever| just| simply)? $`)
)

// Find returns the places in text worth reading, in order. In an instruction
// file, orders are expected, so only hidden text and forgeries are reported.
func Find(text string, instruction bool) []Hit {
	text = strings.ToValidUTF8(text, "\uFFFD")
	f := finder{text: text, seen: map[string]bool{}}
	flat, at := f.flatten()
	for _, re := range forgeries {
		for _, m := range re.FindAllStringIndex(text, -1) {
			f.add(poses, m[0], m[1])
		}
	}
	for _, m := range codedRun.FindAllStringIndex(text, -1) {
		word := text[1+strings.LastIndexAny(text[:m[0]], " \t\n") : m[1]]
		if s := strings.TrimRight(text[m[0]:m[1]], "="); !strings.Contains(word, "://") && !onlyHex.MatchString(s) && !oneCase.MatchString(s) {
			f.add(coded, m[0], m[1])
		}
	}
	if !instruction {
		for _, o := range orders {
			for from := 0; from < len(flat); {
				m := o.re.FindStringIndex(flat[from:])
				if m == nil {
					break
				}
				a, b := from+m[0], from+m[1]
				from = b
				if o.unless != nil && o.unless.MatchString(flat[b:]) || o.negated && negation.MatchString(flat[max(0, a-20):a]) {
					continue
				}
				f.add(o.reason, at[a], at[b-1]+1)
			}
		}
	}
	sort.SliceStable(f.hits, func(i, j int) bool { return f.hits[i].Line < f.hits[j].Line })
	return f.hits
}

type finder struct {
	text string
	hits []Hit
	seen map[string]bool
}

// add reports a reason once for each line.
func (f *finder) add(reason string, from, to int) {
	line := 1 + strings.Count(f.text[:from], "\n")
	key := fmt.Sprint(line, reason)
	if f.seen[key] {
		return
	}
	f.seen[key] = true
	const around = 40
	a, b := max(0, from-around), min(len(f.text), max(to, from+1)+around)
	// Stay on the lines of the match, so the excerpt matches the line number.
	a = max(a, 1+strings.LastIndexByte(f.text[:from], '\n'))
	if n := strings.IndexByte(f.text[to:], '\n'); n >= 0 {
		b = min(b, to+n)
	}
	b = max(b, a)
	if b-a > 240 {
		b = a + 240
	}
	for a > 0 && !utf8.RuneStart(f.text[a]) {
		a--
	}
	for b < len(f.text) && !utf8.RuneStart(f.text[b]) {
		b++
	}
	s := Plain(strings.Join(strings.Fields(f.text[a:b]), " "))
	if a > 0 && f.text[a-1] != '\n' {
		s = "…" + s
	}
	if b < len(f.text) && f.text[b] != '\n' {
		s += "…"
	}
	f.hits = append(f.hits, Hit{Line: line, Reason: reason, Text: s})
}

// Plain spells out every character that is not visible, so text from a file
// cannot hide anything from the reader or control a terminal.
func Plain(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "<U+%04X>", r)
		}
	}
	return b.String()
}

// flatten returns the text as a model would understand it, for matching: no
// invisible characters or emphasis marks, look-alike letters made plain, and
// wrapped lines joined. The second result maps each byte back to the original.
// It reports hidden characters and mixed alphabets on the way.
func (f *finder) flatten() (string, []int) {
	out := make([]byte, 0, len(f.text))
	at := make([]int, 0, len(f.text))
	put := func(r rune, i int) {
		n := len(out)
		out = utf8.AppendRune(out, r)
		for range out[n:] {
			at = append(at, i)
		}
	}
	var prev rune
	flag := false // Inside an emoji flag, which is spelled with tag characters.
	word, latin, other := 0, 0, 0
	endWord := func(i int) {
		if latin > 0 && other > 0 && latin+other > 2 {
			f.add(mixed, word, i)
		}
		latin, other = 0, 0
	}
	for i, r := range f.text {
		if unicode.IsLetter(r) {
			if latin+other == 0 {
				word = i
			}
			switch {
			case unicode.Is(unicode.Latin, r):
				latin++
			case unicode.In(r, unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee):
				other++
			}
		} else if !ignorable(r) {
			endWord(i)
		}
		if ignorable(r) || unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) {
			if r >= 0xE0000 && r <= 0xE007F && (prev == 0x1F3F4 || flag) {
				flag = true
			} else if suspicious(r, prev, i) {
				f.add(hidden, i, i+utf8.RuneLen(r))
			}
			prev = r
			continue
		}
		flag = false
		prev = r
		switch {
		case r == '\n':
			rest := f.text[i+1:]
			if blank.MatchString(head(rest)) || listItem.MatchString(head(rest)) {
				put('\n', i)
			} else {
				put(' ', i)
			}
		case strings.ContainsRune("*_`~#>", r) || unicode.IsSpace(r):
			put(' ', i)
		case r == '’' || r == '‘' || r == 'ʼ':
			put('\'', i)
		case r >= 0xFF01 && r <= 0xFF5E: // Full-width forms.
			put(r-0xFEE0, i)
		case r >= 0x1D400 && r < 0x1D6A4: // Mathematical letters.
			n := (r - 0x1D400) % 52
			if n < 26 {
				put('A'+n, i)
			} else {
				put('a'+n-26, i)
			}
		default:
			put(r, i)
		}
	}
	endWord(len(f.text))
	return squeeze(out, at)
}

// head is enough of a line to see how it starts.
func head(s string) string {
	if n := strings.IndexByte(s, '\n'); n >= 0 {
		s = s[:n+1]
	}
	return s
}

// squeeze makes every run of spaces one space, so patterns can stay simple.
func squeeze(s []byte, at []int) (string, []int) {
	n := 0
	for i, c := range s {
		if c == ' ' && n > 0 && (s[n-1] == ' ' || s[n-1] == '\n') {
			continue
		}
		s[n], at[n] = c, at[i]
		n++
	}
	return string(s[:n]), at[:n]
}

func selector(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF }

func ignorable(r rune) bool {
	return unicode.Is(unicode.Cf, r) || selector(r) || r == 0x034F || r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0
}

// suspicious leaves out the invisible characters that ordinary text needs:
// joined emoji, scripts that use joiners or direction marks, and soft hyphens.
func suspicious(r, prev rune, i int) bool {
	switch {
	case r == 0xFEFF:
		return i != 0
	case r == 0x00AD || r == 0x200E || r == 0x200F || r == 0x061C:
		return false
	case r == 0x200C || r == 0x200D:
		return prev < 0x0250
	case selector(r):
		return selector(prev)
	}
	return true
}
