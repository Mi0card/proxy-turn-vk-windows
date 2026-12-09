package main

import (
	"fmt"
	"strings"
)

// ── Текстовый вид правил маршрутизации ──────────────────────────────────
//
// Одна строка — одно правило:
//
//	ruleset:geosite-youtube -> proxy
//	keyword:example.com
//	# ruleset:geosite-category-ads-all -> block   (правило выключено)
//	// комментарий                                (в правила не попадает)
//
// Политика после "->" необязательна (по умолчанию proxy). Порядок строк —
// порядок правил: первое совпадение выигрывает, поэтому текст обязан
// сохранять порядок, политику и признак «выключено» без потерь.
//
// Разбор переиспользует normalizeRule/validateRule/validPolicy, чтобы
// грамматика правил не разъезжалась с SetRulesets.

// rulesetsToText форматирует правила в текст. Пустые правила пропускаются,
// неизвестная политика записывается как proxy (защита от старого драфта).
func rulesetsToText(configs []RulesetConfig) string {
	var b strings.Builder
	for _, rc := range configs {
		rule := strings.TrimSpace(rc.Rule)
		if rule == "" {
			continue
		}
		policy := rc.Policy
		if !validPolicy(policy) {
			policy = PolicyProxy
		}
		if !rc.Enable {
			b.WriteString("# ")
		}
		b.WriteString(rule)
		b.WriteString(" -> ")
		b.WriteString(policy)
		b.WriteString("\n")
	}
	return b.String()
}

// parseRulesetsText разбирает текст правил. Возвращает правила и
// пользовательское сообщение об ошибке ("" при успехе) с номером строки.
func parseRulesetsText(text string) ([]RulesetConfig, string) {
	text = strings.TrimPrefix(text, "\ufeff")
	out := make([]RulesetConfig, 0, 8)
	for i, raw := range strings.Split(text, "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		enabled := true
		if strings.HasPrefix(line, "#") {
			// Ведущая решётка — правило выключено; одинокая "#" — разделитель.
			enabled = false
			line = strings.TrimSpace(line[len("#"):])
			if line == "" {
				continue
			}
		}

		rule := line
		policy := PolicyProxy
		// Последнее "->" — разделитель политики: правило вида regex:a->b
		// остаётся целым, если после него указана политика.
		if idx := strings.LastIndex(line, "->"); idx >= 0 {
			rawPolicy := strings.TrimSpace(line[idx+2:])
			normalized := strings.ToLower(rawPolicy)
			if !validPolicy(normalized) {
				return nil, fmt.Sprintf(
					"строка %d: после \"->\" ожидается политика proxy, direct или block, получено %q",
					lineNo, rawPolicy)
			}
			rule = strings.TrimSpace(line[:idx])
			if rule == "" {
				return nil, fmt.Sprintf("строка %d: пустое правило перед \"->\"", lineNo)
			}
			policy = normalized
		}

		rule = normalizeRule(rule)
		if !validateRule(rule) {
			return nil, fmt.Sprintf(
				"строка %d: не удалось разобрать правило %q — ожидается ruleset:geosite-…, ruleset:geoip-…, "+
					"domain:…, domain-suffix:…, keyword:…, regex:…, cidr:… или ip:…",
				lineNo, rule)
		}
		out = append(out, RulesetConfig{Rule: rule, Policy: policy, Enable: enabled})
	}
	return out, ""
}
