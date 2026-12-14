package main

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Санитайзер экспортируемого лога. Живёт только на пути сохранения лога
// (SaveFileDialog): конфиг WireGuard и экспорт настроек пишутся как есть.
//
// Задача — оставить диагностику (время, уровень, версия, режим, воркеры,
// порты, коды ошибок), убрав секреты и идентифицирующие адреса.

// endpointRole разделяет роли адресов: одинаковый хост в одной роли получает
// один и тот же placeholder, а разные хосты остаются различимыми.
type endpointRole string

const (
	roleVPS   endpointRole = "vps"
	roleRelay endpointRole = "relay"
	roleDest  endpointRole = "dest"
)

const (
	redactedValue  = "***"
	redactedLink   = "<link>"
	redactedPath   = "<path>"
	redactedDevice = "<device-id>"
	redactedHash   = "<hash>"
)

// logSanitizer хранит соответствие «роль+хост → placeholder» в пределах
// одного экспорта. Новый экземпляр на каждый файл — нумерация начинается с 1.
type logSanitizer struct {
	placeholders map[string]string
	counts       map[endpointRole]int
}

// sanitizeLogExport — единственная точка входа санитайзера.
func sanitizeLogExport(text string) string {
	s := &logSanitizer{
		placeholders: map[string]string{},
		counts:       map[endpointRole]int{},
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = s.sanitizeLine(line)
	}
	return strings.Join(lines, "\n")
}

func (s *logSanitizer) sanitizeLine(line string) string {
	// Ссылки целиком: их путь и есть токен приглашения.
	line = reLogLink.ReplaceAllString(line, redactedLink)
	line = reLogBareInvite.ReplaceAllString(line, redactedLink)

	// Значения чувствительных флагов и полей; имена остаются для поиска.
	line = reLogSecretArg.ReplaceAllString(line, "${1}"+redactedValue)
	line = reLogSecretField.ReplaceAllString(line, "${1}${2}"+redactedValue)
	line = reLogBearer.ReplaceAllString(line, "${1}"+redactedValue)

	line = reLogDeviceField.ReplaceAllString(line, "${1}${2}"+redactedDevice)
	line = reLogUUID.ReplaceAllString(line, redactedDevice)

	line = reLogQuotedPath.ReplaceAllString(line, `"`+redactedPath+`"`)
	line = reLogWindowsPath.ReplaceAllString(line, "${1}"+redactedPath)
	line = reLogUNCPath.ReplaceAllString(line, "${1}"+redactedPath)
	line = reLogUnixPath.ReplaceAllString(line, "${1}"+redactedPath)

	// Отдельно стоящий ключ WireGuard (base64 43+1) без имени поля.
	line = reLogWireGuardKey.ReplaceAllString(line, "${1}"+redactedValue+"${3}")

	line = reLogHashPrefix.ReplaceAllString(line, "${1}"+redactedHash+"${3}")

	return s.redactEndpoints(line)
}

// ── Регулярные выражения ──────────────────────────────────────────────────────

var (
	reLogLink       = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|tg|vk)://[^\s"'<>]+`)
	reLogBareInvite = regexp.MustCompile(`(?i)\b(?:vk\.me/join|vk\.com/call|t\.me/joinchat)[^\s"'<>]*`)

	// -password value / --token=value. Имя флага и разделитель сохраняются.
	reLogSecretArg = regexp.MustCompile(`(?i)((?:^|\s)-{1,2}(?:password|passwd|pwd|token|bot-token|secret|api-key|private-key|preshared-key|psk|vk)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s"']+)`)
	// PrivateKey = value / password: value / token=value (в т.ч. внутри рамки).
	reLogSecretField = regexp.MustCompile(`(?i)\b(private[ _-]?key|preshared[ _-]?key|pre[ _-]?shared[ _-]?key|psk|password|passwd|pwd|secret|token|api[ _-]?key|access[ _-]?key|bot[ _-]?token)(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"']+)`)
	reLogBearer      = regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+`)

	reLogDeviceField = regexp.MustCompile(`(?i)\b(device[ _-]?id)(\s*[:=]\s*|\s+)(?:"[^"]*"|'[^']*'|[^\s"';,]+)`)
	reLogUUID        = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

	reLogQuotedPath  = regexp.MustCompile(`"(?:[A-Za-z]:\\|/)[^"\r\n]*"`)
	reLogWindowsPath = regexp.MustCompile(`(?i)(^|[\s"'=(])([A-Za-z]:\\[^\s"'<>|]+)`)
	reLogUNCPath     = regexp.MustCompile(`(^|[\s"'=(])(\\\\[^\s"'<>|]+)`)
	reLogUnixPath    = regexp.MustCompile(`(^|[\s"'=(])(/(?:home|Users|root|var/folders|private/var)/[^\s"'<>|]+)`)

	// Ключ WireGuard — 43 base64-символа и «=». Границы не дают выхватить
	// кусок более длинной строки.
	reLogWireGuardKey = regexp.MustCompile(`(^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{43}=)($|[^A-Za-z0-9+/=])`)

	// Движок печатает «(хеш abcd1234…)» — префикс invite-хеша.
	reLogHashPrefix = regexp.MustCompile(`(?i)(\((?:хеш|hash)\s+)([0-9a-f]{6,})(…)`)

	reLogTurnURI  = regexp.MustCompile(`(?i)\b(turns?):([^\s"'<>?]+)(\?[^\s"'<>]*)?`)
	reLogTurnList = regexp.MustCompile(`(?i)(TURN-адреса\s*:\s*)([^\r\n]+)`)
)

// endpointRule — контекстный шаблон: группа 1 — префикс (сохраняется),
// группа 2 — endpoint (заменяется с сохранением порта).
type endpointRule struct {
	re   *regexp.Regexp
	role endpointRole
}

var endpointRules = []endpointRule{
	{regexp.MustCompile(`(?i)(-peer[ \t]+)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(\bEndpoint[ \t]*=[ \t]*)([^\s║,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(SSH-деплой[ \t]+)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)((?:^|[\s(])Подключаюсь[ \t]+[^@\s]+@)([^\s,;()]+)`), roleVPS},
	// Ошибки SSH-деплоя печатают «dial tcp <VPS>:22» без явного «VPS».
	{regexp.MustCompile(`(?i)(SSH:.*\bdial tcp[ \t]+)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(\bdial tcp[ \t]+)([^\s,;()]+)`), roleDest},
	{regexp.MustCompile(`(?i)(\bdial udp[ \t]+)([^\s,;()]+)`), roleRelay},
	{regexp.MustCompile(`(?i)((?:^|[\s(])сервер[ \t]*[:=]?[ \t]*)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(\bserver[ \t]*[:=]?[ \t]*)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(\bVPS[ \t]*[:=]?[ \t]*)([^\s,;()]+)`), roleVPS},
	{regexp.MustCompile(`(?i)(\bTURN[ \t]+)([^\s,;()]+)`), roleRelay},
	{regexp.MustCompile(`(?i)(\brelay[ \t]+)([^\s,;()]+)`), roleRelay},
	{regexp.MustCompile(`(→[ \t]*)([^\s,;()]+)`), roleDest},
}

func (s *logSanitizer) redactEndpoints(line string) string {
	line = s.redactTurnURIs(line)
	line = s.redactTurnList(line)
	for _, rule := range endpointRules {
		line = s.applyEndpointRule(line, rule.re, rule.role)
	}
	return line
}

// applyEndpointRule заменяет только вторую группу совпадения, сохраняя
// префикс и весь остальной текст строки.
func (s *logSanitizer) applyEndpointRule(line string, re *regexp.Regexp, role endpointRole) string {
	matches := re.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return line
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		if len(m) < 6 || m[4] < 0 || m[5] < 0 {
			continue
		}
		b.WriteString(line[last:m[4]])
		b.WriteString(s.redactEndpoint(line[m[4]:m[5]], role))
		last = m[5]
	}
	b.WriteString(line[last:])
	return b.String()
}

// redactTurnURIs сохраняет схему turn:/turns: и query, пряча хост:порт.
func (s *logSanitizer) redactTurnURIs(line string) string {
	return reLogTurnURI.ReplaceAllStringFunc(line, func(m string) string {
		sub := reLogTurnURI.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		return sub[1] + ":" + s.redactEndpoint(sub[2], roleRelay) + sub[3]
	})
}

// redactTurnList прячет каждый адрес в списке «TURN-адреса: a, b».
func (s *logSanitizer) redactTurnList(line string) string {
	return reLogTurnList.ReplaceAllStringFunc(line, func(m string) string {
		sub := reLogTurnList.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		parts := strings.Split(sub[2], ",")
		for i, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			parts[i] = strings.Replace(part, trimmed, s.redactEndpoint(trimmed, roleRelay), 1)
		}
		return sub[1] + strings.Join(parts, ",")
	})
}

// redactEndpoint возвращает placeholder с сохранённым портом. Локальные
// адреса не трогаем: они не идентифицируют пользователя, а порт полезен.
func (s *logSanitizer) redactEndpoint(token string, role endpointRole) string {
	host, port, suffix, ok := splitEndpointToken(token)
	if !ok {
		return token
	}
	key := string(role) + "|" + strings.ToLower(host)
	placeholder, seen := s.placeholders[key]
	if !seen {
		s.counts[role]++
		placeholder = fmt.Sprintf("<%s-%d>", role, s.counts[role])
		s.placeholders[key] = placeholder
	}
	if port != "" {
		placeholder += ":" + port
	}
	return placeholder + suffix
}

// splitEndpointToken разбирает IPv4, [IPv6]:port, голый IPv6 и host:port.
// suffix — хвостовая пунктуация, которую нужно вернуть на место.
func splitEndpointToken(token string) (host, port, suffix string, ok bool) {
	token = strings.TrimSpace(token)
	// Go-ошибки печатают адрес как "host:port: текст": двоеточие-разделитель
	// не относится к адресу. Отделяем его, только если остаток — endpoint.
	if strings.HasSuffix(token, ":") {
		if h, p, s, innerOK := splitEndpointToken(strings.TrimSuffix(token, ":")); innerOK {
			return h, p, ":" + s, true
		}
	}
	for len(token) > 0 {
		last := token[len(token)-1]
		if !strings.ContainsRune(".,;)]}»", rune(last)) {
			break
		}
		// Закрывающая скобка IPv6 — часть адреса, не пунктуация.
		if last == ']' && strings.HasPrefix(token, "[") && strings.IndexByte(token, ']') == len(token)-1 {
			break
		}
		suffix = string(last) + suffix
		token = token[:len(token)-1]
	}
	if token == "" {
		return "", "", suffix, false
	}

	switch {
	case strings.HasPrefix(token, "["):
		end := strings.IndexByte(token, ']')
		if end < 0 {
			return "", "", suffix, false
		}
		host = token[1:end]
		rest := token[end+1:]
		if rest == "" {
			port = ""
		} else if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		} else {
			return "", "", suffix, false
		}
	case strings.Count(token, ":") == 1:
		i := strings.IndexByte(token, ':')
		host, port = token[:i], token[i+1:]
	default:
		if h, p, err := net.SplitHostPort(token); err == nil {
			host, port = h, p
		} else if addr, err := netip.ParseAddr(token); err == nil {
			host = addr.String()
		} else {
			host = token
		}
	}

	if port != "" {
		if _, valid := validPort(port); !valid {
			return "", "", suffix, false
		}
	}
	if !validEndpointHost(host, port) {
		return "", "", suffix, false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	}
	return host, port, suffix, true
}

func validEndpointHost(host, port string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return !addr.IsLoopback() && !addr.IsUnspecified()
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	// Имя без порта должно выглядеть как FQDN, иначе это слово из текста.
	if port == "" && !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}
