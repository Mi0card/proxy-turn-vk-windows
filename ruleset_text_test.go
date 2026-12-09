package main

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// ── Текст ↔ правила маршрутизации ────────────────────────────────────────────

func TestRulesetsTextRoundTrip(t *testing.T) {
	configs := []RulesetConfig{
		{Rule: "ruleset:geosite-category-ru", Policy: "proxy", Enable: true},
		{Rule: "domain-suffix:example.com", Policy: "direct", Enable: false},
		{Rule: "keyword:youtube", Policy: "proxy", Enable: true},
		{Rule: `regex:^https?://`, Policy: "block", Enable: true},
		{Rule: "regex:a->b", Policy: "direct", Enable: true},
		{Rule: "cidr:10.0.0.0/8", Policy: "direct", Enable: true},
		{Rule: "ip:8.8.8.8", Policy: "block", Enable: false},
	}

	text := rulesetsToText(configs)
	wantText := "ruleset:geosite-category-ru = proxy\n" +
		"# domain-suffix:example.com = direct\n" +
		"keyword:youtube = proxy\n" +
		"regex:^https?:// = block\n" +
		"regex:a->b = direct\n" +
		"cidr:10.0.0.0/8 = direct\n" +
		"# ip:8.8.8.8 = block\n"
	if text != wantText {
		t.Fatalf("rulesetsToText:\nполучено:\n%q\nожидалось:\n%q", text, wantText)
	}

	got, errMsg := parseRulesetsText(text)
	if errMsg != "" {
		t.Fatalf("parseRulesetsText: %s", errMsg)
	}
	if !reflect.DeepEqual(got, configs) {
		t.Fatalf("round-trip потерял данные:\nполучено: %+v\nожидалось: %+v", got, configs)
	}
}

func TestRulesetsToTextDefensive(t *testing.T) {
	if got := rulesetsToText(nil); got != "" {
		t.Errorf("nil-правила: получено %q, ожидалось пусто", got)
	}
	configs := []RulesetConfig{
		{Rule: "", Policy: "proxy", Enable: true},          // пустое правило — пропуск
		{Rule: "  keyword:x  ", Policy: "", Enable: true},  // нет политики → proxy
		{Rule: "keyword:y", Policy: "bogus", Enable: true}, // неизвестная политика → proxy
	}
	want := "keyword:x = proxy\nkeyword:y = proxy\n"
	if got := rulesetsToText(configs); got != want {
		t.Errorf("rulesetsToText: получено %q, ожидалось %q", got, want)
	}
}

func TestParseRulesetsText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []RulesetConfig
	}{
		{
			name: "пустой текст",
			in:   "",
			want: []RulesetConfig{},
		},
		{
			name: "только пустые строки",
			in:   "\n\n   \n\t\n",
			want: []RulesetConfig{},
		},
		{
			name: "встроенное правило без политики",
			in:   "keyword:example.com",
			want: []RulesetConfig{{Rule: "keyword:example.com", Policy: "proxy", Enable: true}},
		},
		{
			name: "голая группа нормализуется в ruleset:",
			in:   "geosite-youtube",
			want: []RulesetConfig{{Rule: "ruleset:geosite-youtube", Policy: "proxy", Enable: true}},
		},
		{
			name: "политика в верхнем регистре",
			in:   "geoip-private = DIRECT",
			want: []RulesetConfig{{Rule: "ruleset:geoip-private", Policy: "direct", Enable: true}},
		},
		{
			name: "выключенное правило",
			in:   "# ruleset:geosite-ads = block",
			want: []RulesetConfig{{Rule: "ruleset:geosite-ads", Policy: "block", Enable: false}},
		},
		{
			name: "одинокая решётка — разделитель",
			in:   "#\nkeyword:x",
			want: []RulesetConfig{{Rule: "keyword:x", Policy: "proxy", Enable: true}},
		},
		{
			name: "комментарии пропускаются",
			in:   "// заголовок\nkeyword:x\n  // хвост\n",
			want: []RulesetConfig{{Rule: "keyword:x", Policy: "proxy", Enable: true}},
		},
		{
			name: "BOM и CRLF",
			in:   "\ufeffdomain:a.com\r\nkeyword:b\r\n",
			want: []RulesetConfig{
				{Rule: "domain:a.com", Policy: "proxy", Enable: true},
				{Rule: "keyword:b", Policy: "proxy", Enable: true},
			},
		},
		{
			name: "отступы и пробелы вокруг =",
			in:   "   keyword:yt   =   direct   ",
			want: []RulesetConfig{{Rule: "keyword:yt", Policy: "direct", Enable: true}},
		},
		{
			name: "совместимость со стрелкой",
			in:   "   keyword:yt   ->   direct   ",
			want: []RulesetConfig{{Rule: "keyword:yt", Policy: "direct", Enable: true}},
		},
		{
			name: "= без пробелов тоже разделитель",
			in:   "domain:x=proxy",
			want: []RulesetConfig{{Rule: "domain:x", Policy: "proxy", Enable: true}},
		},
		{
			name: "неразрывный пробел по краям",
			in:   "\u00a0keyword:x\u00a0",
			want: []RulesetConfig{{Rule: "keyword:x", Policy: "proxy", Enable: true}},
		},
		{
			name: "дубликаты сохраняются в порядке",
			in:   "keyword:a\nkeyword:a",
			want: []RulesetConfig{
				{Rule: "keyword:a", Policy: "proxy", Enable: true},
				{Rule: "keyword:a", Policy: "proxy", Enable: true},
			},
		},
		{
			name: "-> внутри правила перед политикой",
			in:   "regex:a->b -> block",
			want: []RulesetConfig{{Rule: "regex:a->b", Policy: "block", Enable: true}},
		},
		{
			name: "= внутри правила перед политикой",
			in:   "regex:a->b = block",
			want: []RulesetConfig{{Rule: "regex:a->b", Policy: "block", Enable: true}},
		},
		{
			name: "= внутри регулярки без политики",
			in:   `regex:^a=b$`,
			want: []RulesetConfig{{Rule: `regex:^a=b$`, Policy: "proxy", Enable: true}},
		},
		{
			name: "= внутри регулярки с политикой",
			in:   `regex:^a=b$ = direct`,
			want: []RulesetConfig{{Rule: `regex:^a=b$`, Policy: "direct", Enable: true}},
		},
		{
			name: "keyword с = без пробелов",
			in:   "keyword:a=b",
			want: []RulesetConfig{{Rule: "keyword:a=b", Policy: "proxy", Enable: true}},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, errMsg := parseRulesetsText(c.in)
			if errMsg != "" {
				t.Fatalf("неожиданная ошибка: %s", errMsg)
			}
			if len(c.want) == 0 {
				if len(got) != 0 {
					t.Fatalf("ожидалось 0 правил, получено %+v", got)
				}
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("получено: %+v\nожидалось: %+v", got, c.want)
			}
		})
	}
}

func TestParseRulesetsTextErrors(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantSub string // подстрока ожидаемого сообщения
	}{
		{
			name:    "пустое правило перед стрелкой",
			in:      "  -> proxy",
			wantSub: "пустое правило перед",
		},
		{
			name:    "неизвестная политика",
			in:      "domain:x -> bogus",
			wantSub: "политика proxy, direct или block",
		},
		{
			name:    "неразбираемое правило",
			in:      "badline",
			wantSub: "не удалось разобрать правило",
		},
		{
			name:    "некорректная регулярка",
			in:      "regex:[ -> proxy",
			wantSub: "не удалось разобрать правило",
		},
		{
			name:    "номер строки с учётом пустых",
			in:      "keyword:a\n\nbadline",
			wantSub: "строка 3:",
		},
		{
			name:    "стрелка без политики в правиле",
			in:      "regex:a->b",
			wantSub: `после "->" ожидается политика`,
		},
		{
			name:    "неизвестная политика после =",
			in:      "domain:x = bogus",
			wantSub: `после "=" ожидается политика`,
		},
		{
			name:    "пустое правило перед =",
			in:      "= proxy",
			wantSub: `пустое правило перед "="`,
		},
		{
			name:    "пустая политика после =",
			in:      "domain:x =",
			wantSub: `пустая политика после "="`,
		},
		{
			name:    "выключенное неразбираемое правило",
			in:      "# nope",
			wantSub: "не удалось разобрать правило",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rules, errMsg := parseRulesetsText(c.in)
			if errMsg == "" {
				t.Fatalf("ожидалась ошибка, получены правила %+v", rules)
			}
			if !strings.Contains(errMsg, c.wantSub) {
				t.Fatalf("сообщение %q не содержит %q", errMsg, c.wantSub)
			}
			if rules != nil {
				t.Fatalf("при ошибке правила должны быть nil, получено %+v", rules)
			}
		})
	}
}

// parseRulesetsText не должен портить входные данные: текст приходит из
// textarea и после ошибки остаётся на экране.
func TestParseRulesetsTextKeepsNormalizedValues(t *testing.T) {
	rules, errMsg := parseRulesetsText("DOMAIN-SUFFIX:VK.COM")
	if errMsg != "" {
		t.Fatalf("неожиданная ошибка: %s", errMsg)
	}
	if len(rules) != 1 {
		t.Fatalf("ожидалось 1 правило, получено %+v", rules)
	}
	// normalizeRule не меняет регистр известного префикса и значения.
	if rules[0].Rule != "DOMAIN-SUFFIX:VK.COM" {
		t.Errorf("правило изменено: %q", rules[0].Rule)
	}
}

// Документированное ограничение: разделителем считается последнее вхождение
// "=" (или "->"), поэтому хвост правила, совпавший с названием политики,
// поглощается как политика. Для regex/keyword это значит, что такой хвост
// надо писать иначе.
func TestParseRulesetsTextPolicyTailIsAbsorbed(t *testing.T) {
	cases := []struct {
		in, rule, policy string
	}{
		{"regex:a->block", "regex:a", PolicyBlock},
		{"regex:a=block", "regex:a", PolicyBlock},
	}
	for _, c := range cases {
		rules, errMsg := parseRulesetsText(c.in)
		if errMsg != "" {
			t.Fatalf("%q: неожиданная ошибка: %s", c.in, errMsg)
		}
		if len(rules) != 1 {
			t.Fatalf("%q: ожидалось 1 правило, получено %+v", c.in, rules)
		}
		if rules[0].Rule != c.rule || rules[0].Policy != c.policy {
			t.Fatalf("%q: контракт разделителя изменился: %+v", c.in, rules[0])
		}
	}
}

// Большая вставка не должна терять порядок и политику (обычный сценарий
// переноса списка из Throne: сотни строк за один раз).
func TestRulesetsTextLargeList(t *testing.T) {
	const n = 1500
	configs := make([]RulesetConfig, 0, n)
	policies := []string{PolicyProxy, PolicyDirect, PolicyBlock}
	for i := 0; i < n; i++ {
		configs = append(configs, RulesetConfig{
			Rule:   "domain-suffix:host" + strconv.Itoa(i) + ".example",
			Policy: policies[i%len(policies)],
			Enable: i%7 != 0,
		})
	}

	rules, errMsg := parseRulesetsText(rulesetsToText(configs))
	if errMsg != "" {
		t.Fatalf("неожиданная ошибка: %s", errMsg)
	}
	if !reflect.DeepEqual(rules, configs) {
		t.Fatalf("большой список потерял данные: получено %d правил, ожидалось %d", len(rules), n)
	}
}
