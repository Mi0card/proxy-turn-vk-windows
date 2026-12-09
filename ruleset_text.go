package main

import (
	"fmt"
	"strings"
)

// ── Текстовый вид правил маршрутизации ──────────────────────────────────
//
// Одна строка — одно правило:
//
//	ruleset:geosite-youtube = proxy
//	keyword:example.com
//	# ruleset:geosite-category-ads-all = block   (правило выключено)
//	// комментарий                               (в правила не попадает)
//
// Политика после "=" необязательна (по умолчанию proxy); "->" тоже
// понимается — для вставленных из старых заметок списков. Порядок строк —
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
		b.WriteString(" = ")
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

		rule, policy, lineErr := splitRulePolicy(line)
		if lineErr != "" {
			return nil, fmt.Sprintf("строка %d: %s", lineNo, lineErr)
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

// splitRulePolicy отделяет правило от политики. Канонический разделитель —
// "=", совместимости ради понимается и "->".
//
// Разделителем считается последнее вхождение, после которого до конца строки
// стоит ровно политика. Поэтому "=" внутри регулярки ((?=…), [,=]) остаётся
// частью правила, а "=" с пробелами и нераспознанной политикой — ошибка.
func splitRulePolicy(line string) (rule, policy, errMsg string) {
	arrow := strings.LastIndex(line, "->")
	eq := strings.LastIndex(line, "=")
	arrowPolicy := ""
	if arrow >= 0 {
		arrowPolicy = strings.ToLower(strings.TrimSpace(line[arrow+2:]))
	}

	// "=" стоит позже "->" — он и решает, если после него политика.
	if eq > arrow {
		eqPolicy := strings.ToLower(strings.TrimSpace(line[eq+1:]))
		if eqPolicy == "" {
			return "", "", "пустая политика после \"=\""
		}
		if validPolicy(eqPolicy) {
			rule = strings.TrimSpace(line[:eq])
			if rule == "" {
				return "", "", "пустое правило перед \"=\""
			}
			return rule, eqPolicy, ""
		}
		// Канонический формат пишется с пробелами: " = " — если политика
		// не распознана, это ошибка, а не часть правила.
		if strings.Contains(line, " = ") {
			return "", "", fmt.Sprintf(
				"после \"=\" ожидается политика proxy, direct или block, получено %q",
				strings.TrimSpace(line[eq+1:]))
		}
	}

	if arrow >= 0 {
		if !validPolicy(arrowPolicy) {
			return "", "", fmt.Sprintf(
				"после \"->\" ожидается политика proxy, direct или block, получено %q",
				strings.TrimSpace(line[arrow+2:]))
		}
		rule = strings.TrimSpace(line[:arrow])
		if rule == "" {
			return "", "", "пустое правило перед \"->\""
		}
		return rule, arrowPolicy, ""
	}

	return line, PolicyProxy, ""
}
