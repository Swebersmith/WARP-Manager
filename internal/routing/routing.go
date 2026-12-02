package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Swebersmith/WARP-Manager/internal/config"
)

var domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// PresetGroup describes an optional predefined rule group.
type PresetGroup struct {
	ID          string               `json:"id"`
	NameZH      string               `json:"name_zh"`
	NameEN      string               `json:"name_en"`
	DescZH      string               `json:"desc_zh"`
	DescEN      string               `json:"desc_en"`
	WarningZH   string               `json:"warning_zh,omitempty"`
	WarningEN   string               `json:"warning_en,omitempty"`
	Recommended bool                 `json:"recommended"`
	Rules       []config.RoutingRule `json:"rules"`
}

// Conflict describes a detected overlap or contradiction between two rules.
type Conflict struct {
	RuleID      string `json:"rule_id"`
	OtherRuleID string `json:"other_rule_id"`
	Kind        string `json:"kind"` // "duplicate", "shadowed", "overlap"
	Message     string `json:"message"`
}

// Presets returns all optional preset rule groups.
// Only `my.telegram.org` (telegram_api) is recommended by default.
func Presets() []PresetGroup {
	return []PresetGroup{
		{
			ID:          "telegram_api",
			NameZH:      "Telegram API（默认推荐）",
			NameEN:      "Telegram API (Recommended)",
			DescZH:      "仅分流 my.telegram.org，适合管理或申请 Telegram API 页面；注意不保证一定通过风控。",
			DescEN:      "Routes only my.telegram.org via WARP. Note: WARP is not a residential IP and does not guarantee API approval.",
			Recommended: true,
			Rules: []config.RoutingRule{
				{ID: "preset-tg-api-my", Group: "telegram_api", Type: config.RuleTypeDomain, Value: "my.telegram.org", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 10, Comment: "Telegram API portal"},
			},
		},
		{
			ID:        "telegram",
			NameZH:    "Telegram（含官方 IP 段）",
			NameEN:    "Telegram (Domains + Official CIDRs)",
			DescZH:    "包含 Telegram 网页域名及官方 DC IP 段（IPv4/IPv6）。",
			DescEN:    "Includes Telegram web domains and official Telegram DC IP CIDRs.",
			WarningZH: "Telegram 客户端常直接连接 IP 地址，仅配置域名无法实现完整 Telegram 分流；启用 IP 段规则会覆盖客户端直连流量。",
			WarningEN: "Telegram apps often connect directly by IP. Domain rules alone do not cover full Telegram traffic; CIDR rules are included for IP routing.",
			Rules: []config.RoutingRule{
				{ID: "preset-tg-dom1", Group: "telegram", Type: config.RuleTypeDomainSuffix, Value: "telegram.org", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 20, Comment: "Telegram web domains"},
				{ID: "preset-tg-dom2", Group: "telegram", Type: config.RuleTypeDomainSuffix, Value: "t.me", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 21, Comment: "Telegram short links"},
				{ID: "preset-tg-cidr1", Group: "telegram", Type: config.RuleTypeCIDR, Value: "91.108.4.0/22", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 22, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr2", Group: "telegram", Type: config.RuleTypeCIDR, Value: "91.108.8.0/22", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 23, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr3", Group: "telegram", Type: config.RuleTypeCIDR, Value: "91.108.12.0/22", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 24, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr4", Group: "telegram", Type: config.RuleTypeCIDR, Value: "91.108.16.0/22", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 25, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr5", Group: "telegram", Type: config.RuleTypeCIDR, Value: "91.108.56.0/22", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 26, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr6", Group: "telegram", Type: config.RuleTypeCIDR, Value: "149.154.160.0/20", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 27, Comment: "Telegram DC CIDR"},
				{ID: "preset-tg-cidr7", Group: "telegram", Type: config.RuleTypeCIDR, Value: "2001:b28:f23d::/48", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 28, Comment: "Telegram IPv6 CIDR"},
				{ID: "preset-tg-cidr8", Group: "telegram", Type: config.RuleTypeCIDR, Value: "2001:67c:4e8::/48", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 29, Comment: "Telegram IPv6 CIDR"},
			},
		},
		{
			ID:     "chatgpt",
			NameZH: "ChatGPT / OpenAI",
			NameEN: "ChatGPT / OpenAI",
			DescZH: "OpenAI 与 ChatGPT 相关域名。",
			DescEN: "OpenAI and ChatGPT domains.",
			Rules: []config.RoutingRule{
				{ID: "preset-oai-1", Group: "chatgpt", Type: config.RuleTypeDomainSuffix, Value: "openai.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 30},
				{ID: "preset-oai-2", Group: "chatgpt", Type: config.RuleTypeDomainSuffix, Value: "chatgpt.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 31},
				{ID: "preset-oai-3", Group: "chatgpt", Type: config.RuleTypeDomainSuffix, Value: "oaistatic.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 32},
				{ID: "preset-oai-4", Group: "chatgpt", Type: config.RuleTypeDomainSuffix, Value: "oaiusercontent.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 33},
			},
		},
		{
			ID:     "claude",
			NameZH: "Claude / Anthropic",
			NameEN: "Claude / Anthropic",
			DescZH: "Anthropic 与 Claude 相关域名。",
			DescEN: "Anthropic and Claude domains.",
			Rules: []config.RoutingRule{
				{ID: "preset-claude-1", Group: "claude", Type: config.RuleTypeDomainSuffix, Value: "claude.ai", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 40},
				{ID: "preset-claude-2", Group: "claude", Type: config.RuleTypeDomainSuffix, Value: "anthropic.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 41},
			},
		},
		{
			ID:     "gemini",
			NameZH: "Gemini / Google AI",
			NameEN: "Gemini / Google AI",
			DescZH: "Google Gemini 及 AI Studio 相关域名。",
			DescEN: "Google Gemini and AI Studio domains.",
			Rules: []config.RoutingRule{
				{ID: "preset-gemini-1", Group: "gemini", Type: config.RuleTypeDomain, Value: "gemini.google.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 50},
				{ID: "preset-gemini-2", Group: "gemini", Type: config.RuleTypeDomain, Value: "aistudio.google.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 51},
				{ID: "preset-gemini-3", Group: "gemini", Type: config.RuleTypeDomain, Value: "generativelanguage.googleapis.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 52},
			},
		},
		{
			ID:     "google",
			NameZH: "Google",
			NameEN: "Google",
			DescZH: "Google 搜索与常用服务域名。",
			DescEN: "Google Search and core services.",
			Rules: []config.RoutingRule{
				{ID: "preset-google-1", Group: "google", Type: config.RuleTypeDomainSuffix, Value: "google.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 60},
				{ID: "preset-google-2", Group: "google", Type: config.RuleTypeDomainSuffix, Value: "googleapis.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 61},
				{ID: "preset-google-3", Group: "google", Type: config.RuleTypeDomainSuffix, Value: "gstatic.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 62},
			},
		},
		{
			ID:     "youtube",
			NameZH: "YouTube",
			NameEN: "YouTube",
			DescZH: "YouTube 视频与静态资源域名。",
			DescEN: "YouTube streaming and media domains.",
			Rules: []config.RoutingRule{
				{ID: "preset-yt-1", Group: "youtube", Type: config.RuleTypeDomainSuffix, Value: "youtube.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 70},
				{ID: "preset-yt-2", Group: "youtube", Type: config.RuleTypeDomainSuffix, Value: "youtu.be", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 71},
				{ID: "preset-yt-3", Group: "youtube", Type: config.RuleTypeDomainSuffix, Value: "googlevideo.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 72},
				{ID: "preset-yt-4", Group: "youtube", Type: config.RuleTypeDomainSuffix, Value: "ytimg.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 73},
			},
		},
		{
			ID:     "github",
			NameZH: "GitHub",
			NameEN: "GitHub",
			DescZH: "GitHub 主站与静态文件域名。",
			DescEN: "GitHub and raw content domains.",
			Rules: []config.RoutingRule{
				{ID: "preset-gh-1", Group: "github", Type: config.RuleTypeDomainSuffix, Value: "github.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 80},
				{ID: "preset-gh-2", Group: "github", Type: config.RuleTypeDomainSuffix, Value: "githubusercontent.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 81},
			},
		},
		{
			ID:     "netflix",
			NameZH: "Netflix",
			NameEN: "Netflix",
			DescZH: "Netflix 流媒体域名（不保证 WARP 节点可解锁全部剧集）。",
			DescEN: "Netflix domains (WARP does not guarantee full catalog unlocking).",
			Rules: []config.RoutingRule{
				{ID: "preset-nf-1", Group: "netflix", Type: config.RuleTypeDomainSuffix, Value: "netflix.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 90},
				{ID: "preset-nf-2", Group: "netflix", Type: config.RuleTypeDomainSuffix, Value: "nflxvideo.net", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 91},
				{ID: "preset-nf-3", Group: "netflix", Type: config.RuleTypeDomainSuffix, Value: "nflxso.net", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 92},
			},
		},
		{
			ID:     "custom",
			NameZH: "自定义规则",
			NameEN: "Custom Rules",
			DescZH: "用户手动添加的自定义域名、IP 或 CIDR 分流规则。",
			DescEN: "User-defined custom domain, IP, or CIDR rules.",
			Rules:  []config.RoutingRule{},
		},
	}
}

// NormalizeAndValidate normalizes fields and validates a routing rule.
func NormalizeAndValidate(r *config.RoutingRule) error {
	r.Value = strings.TrimSpace(strings.ToLower(r.Value))
	r.Group = strings.TrimSpace(r.Group)
	if r.Group == "" {
		r.Group = "custom"
	}
	if r.Proto == "" {
		r.Proto = config.ProtoAll
	}
	switch r.Proto {
	case config.ProtoAll, config.ProtoTCP, config.ProtoUDP:
	default:
		return fmt.Errorf("invalid protocol: %q", r.Proto)
	}
	switch r.Action {
	case config.ActionDirect, config.ActionWARP, config.ActionReject:
	default:
		return fmt.Errorf("invalid action: %q", r.Action)
	}
	if r.Value == "" {
		return errors.New("rule value cannot be empty")
	}
	if strings.ContainsAny(r.Value, " \t\n\r(),;\"'") {
		return fmt.Errorf("rule value contains disallowed characters: %q", r.Value)
	}

	switch r.Type {
	case config.RuleTypeDomain, config.RuleTypeDomainSuffix:
		v := strings.TrimPrefix(r.Value, ".")
		v = strings.TrimPrefix(v, "*.")
		if !domainRe.MatchString(v) {
			return fmt.Errorf("invalid domain: %q", r.Value)
		}
		r.Value = v
	case config.RuleTypeIP:
		addr, err := netip.ParseAddr(r.Value)
		if err != nil {
			return fmt.Errorf("invalid IP address %q: %w", r.Value, err)
		}
		r.Value = addr.String()
	case config.RuleTypeCIDR:
		pfx, err := netip.ParsePrefix(r.Value)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", r.Value, err)
		}
		r.Value = pfx.Masked().String()
	default:
		return fmt.Errorf("invalid rule type: %q", r.Type)
	}
	return nil
}

// SortRules returns a sorted copy ordered by Priority ascending, then ID.
func SortRules(rules []config.RoutingRule) []config.RoutingRule {
	out := append([]config.RoutingRule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// DetectConflicts analyzes enabled rules for duplicates, shadowing, and CIDR/domain overlaps.
func DetectConflicts(rules []config.RoutingRule) []Conflict {
	sorted := SortRules(rules)
	var conflicts []Conflict

	for i := 0; i < len(sorted); i++ {
		a := sorted[i]
		if !a.Enabled {
			continue
		}
		for j := i + 1; j < len(sorted); j++ {
			b := sorted[j]
			if !b.Enabled {
				continue
			}
			if !protosOverlap(a.Proto, b.Proto) {
				continue
			}

			if a.Type == b.Type && a.Value == b.Value {
				kind := "duplicate"
				msg := fmt.Sprintf("Rule %q (%s) duplicates %q (%s)", b.Value, b.Action, a.Value, a.Action)
				if a.Action != b.Action {
					kind = "shadowed"
					msg = fmt.Sprintf("Higher-priority rule %q (%s) shadows %q (%s)", a.Value, a.Action, b.Value, b.Action)
				}
				conflicts = append(conflicts, Conflict{RuleID: b.ID, OtherRuleID: a.ID, Kind: kind, Message: msg})
				continue
			}

			if coversTarget(a, b) && (a.Proto == config.ProtoAll || a.Proto == b.Proto) {
				kind := "overlap"
				if a.Action != b.Action {
					kind = "shadowed"
				}
				conflicts = append(conflicts, Conflict{
					RuleID:      b.ID,
					OtherRuleID: a.ID,
					Kind:        kind,
					Message:     fmt.Sprintf("Higher-priority rule %s:%s (%s) covers %s:%s (%s)", a.Type, a.Value, a.Action, b.Type, b.Value, b.Action),
				})
			}
		}
	}
	return conflicts
}

func protosOverlap(a, b config.RuleProto) bool {
	return a == config.ProtoAll || b == config.ProtoAll || a == b
}

func coversTarget(higher, lower config.RoutingRule) bool {
	if higher.Type == config.RuleTypeDomainSuffix && (lower.Type == config.RuleTypeDomain || lower.Type == config.RuleTypeDomainSuffix) {
		return lower.Value == higher.Value || strings.HasSuffix(lower.Value, "."+higher.Value)
	}
	if higher.Type == config.RuleTypeCIDR {
		hp, err := netip.ParsePrefix(higher.Value)
		if err != nil {
			return false
		}
		if lower.Type == config.RuleTypeIP {
			la, err := netip.ParseAddr(lower.Value)
			return err == nil && hp.Contains(la)
		}
		if lower.Type == config.RuleTypeCIDR {
			lp, err := netip.ParsePrefix(lower.Value)
			return err == nil && hp.Bits() <= lp.Bits() && hp.Contains(lp.Addr())
		}
	}
	return false
}

// CompileOptions specifies how routing rules compile to Hysteria2 acl.inline entries.
type CompileOptions struct {
	Mode            config.RoutingMode
	OutboundName    string
	WarpSupportsUDP bool
	GlobalUDP       config.UDPPolicy
	FailoverBlock   bool
}

// CompileHY2Inline compiles rules and routing mode into official Hysteria2 acl.inline syntax.
// Official syntax: <outbound>(<target>[, <proto/port>])
func CompileHY2Inline(rules []config.RoutingRule, opts CompileOptions) ([]string, error) {
	outbound := opts.OutboundName
	if outbound == "" {
		outbound = "warp_manager_warp"
	}

	switch opts.Mode {
	case config.ModeDirect:
		// Native direct: no managed WARP rules injected.
		return nil, nil

	case config.ModeGlobal:
		sorted := SortRules(rules)
		var out []string
		// Allow explicit DIRECT or REJECT exceptions above global WARP.
		for _, r := range sorted {
			if !r.Enabled || r.Action == config.ActionWARP {
				continue
			}
			line, err := formatRule(r, outbound, opts.FailoverBlock)
			if err != nil {
				return nil, err
			}
			out = append(out, line)
		}
		if opts.FailoverBlock {
			out = append(out, "reject(all)")
			return out, nil
		}
		if opts.WarpSupportsUDP {
			out = append(out, fmt.Sprintf("%s(all)", outbound))
		} else {
			// Explicitly handle UDP without silent leaks.
			out = append(out, fmt.Sprintf("%s(all, tcp)", outbound))
			if opts.GlobalUDP == config.UDPPolicyReject {
				out = append(out, "reject(all, udp)")
			} else {
				out = append(out, "direct(all, udp)")
			}
		}
		return out, nil

	case config.ModeSmart:
		sorted := SortRules(rules)
		var out []string
		for _, r := range sorted {
			if !r.Enabled {
				continue
			}
			if r.Action == config.ActionWARP && !opts.WarpSupportsUDP && r.Proto == config.ProtoUDP {
				// Avoid sending UDP to a TCP-only WARP implementation silently.
				if opts.GlobalUDP == config.UDPPolicyReject || opts.FailoverBlock {
					out = append(out, formatRaw("reject", r.Type, r.Value, config.ProtoUDP))
				} else {
					out = append(out, formatRaw("direct", r.Type, r.Value, config.ProtoUDP))
				}
				continue
			}
			if r.Action == config.ActionWARP && !opts.WarpSupportsUDP && r.Proto == config.ProtoAll {
				if opts.FailoverBlock {
					out = append(out, formatRaw("reject", r.Type, r.Value, config.ProtoAll))
				} else {
					out = append(out, formatRaw(outbound, r.Type, r.Value, config.ProtoTCP))
					if opts.GlobalUDP == config.UDPPolicyReject {
						out = append(out, formatRaw("reject", r.Type, r.Value, config.ProtoUDP))
					}
				}
				continue
			}
			line, err := formatRule(r, outbound, opts.FailoverBlock)
			if err != nil {
				return nil, err
			}
			out = append(out, line)
		}
		out = append(out, "direct(all)")
		return out, nil

	default:
		return nil, fmt.Errorf("unknown routing mode: %q", opts.Mode)
	}
}

func formatRule(r config.RoutingRule, warpOutbound string, failoverBlock bool) (string, error) {
	act := ""
	switch r.Action {
	case config.ActionDirect:
		act = "direct"
	case config.ActionReject:
		act = "reject"
	case config.ActionWARP:
		if failoverBlock {
			act = "reject"
		} else {
			act = warpOutbound
		}
	default:
		return "", fmt.Errorf("unknown action: %q", r.Action)
	}
	return formatRaw(act, r.Type, r.Value, r.Proto), nil
}

func formatRaw(action string, rt config.RuleType, val string, proto config.RuleProto) string {
	target := val
	if rt == config.RuleTypeDomainSuffix {
		target = "suffix:" + val
	}
	if proto == config.ProtoTCP {
		return fmt.Sprintf("%s(%s, tcp)", action, target)
	}
	if proto == config.ProtoUDP {
		return fmt.Sprintf("%s(%s, udp)", action, target)
	}
	return fmt.Sprintf("%s(%s)", action, target)
}

// MatchResult describes which rule and outbound would handle a target domain or IP.
type MatchResult struct {
	Target       string             `json:"target"`
	Proto        config.RuleProto   `json:"proto"`
	Mode         config.RoutingMode `json:"mode"`
	Outcome      string             `json:"outcome"` // "WARP", "DIRECT", "REJECT"
	MatchedRule  string             `json:"matched_rule"`
	CompiledLine string             `json:"compiled_line"`
	Reason       string             `json:"reason"`
}

// MatchTarget evaluates a domain or IP against current rules and routing mode using the same logic as CompileHY2Inline.
func MatchTarget(rules []config.RoutingRule, opts CompileOptions, rawTarget string, proto config.RuleProto) (MatchResult, error) {
	target := strings.TrimSpace(strings.ToLower(rawTarget))
	// Allow users to paste a URL like https://my.telegram.org/auth
	if idx := strings.Index(target, "://"); idx >= 0 {
		target = target[idx+3:]
	}
	if idx := strings.IndexAny(target, "/?#"); idx >= 0 {
		target = target[:idx]
	}
	target = strings.TrimSuffix(target, ".")
	if target == "" {
		return MatchResult{}, errors.New("target domain or IP cannot be empty")
	}
	if proto == "" || proto == config.ProtoAll {
		proto = config.ProtoTCP
	}
	if proto != config.ProtoTCP && proto != config.ProtoUDP {
		return MatchResult{}, fmt.Errorf("invalid protocol: %q", proto)
	}

	outbound := opts.OutboundName
	if outbound == "" {
		outbound = "warp_manager_warp"
	}

	res := MatchResult{
		Target: target,
		Proto:  proto,
		Mode:   opts.Mode,
	}

	if opts.Mode == config.ModeDirect {
		res.Outcome = "DIRECT"
		res.MatchedRule = "mode:direct"
		res.CompiledLine = "direct(all)"
		res.Reason = "Native Direct mode routes all traffic directly."
		return res, nil
	}

	parsedIP, ipErr := netip.ParseAddr(target)
	isIP := ipErr == nil
	if !isIP && !domainRe.MatchString(target) {
		return MatchResult{}, fmt.Errorf("invalid domain or IP address: %q", target)
	}

	sorted := SortRules(rules)

	if opts.Mode == config.ModeGlobal {
		for _, r := range sorted {
			if !r.Enabled || r.Action == config.ActionWARP {
				continue
			}
			if ruleMatchesTarget(r, target, isIP, parsedIP, proto) {
				line, _ := formatRule(r, outbound, opts.FailoverBlock)
				res.Outcome = string(r.Action)
				res.MatchedRule = fmt.Sprintf("%s:%s (priority %d)", r.Type, r.Value, r.Priority)
				res.CompiledLine = line
				res.Reason = "Matched explicit override rule above Global WARP."
				return res, nil
			}
		}
		if opts.FailoverBlock {
			res.Outcome = "REJECT"
			res.MatchedRule = "failover:block"
			res.CompiledLine = "reject(all)"
			res.Reason = "Failover block policy is active to prevent native IP leak."
			return res, nil
		}
		if opts.WarpSupportsUDP || proto == config.ProtoTCP {
			res.Outcome = "WARP"
			res.MatchedRule = "mode:global"
			if opts.WarpSupportsUDP {
				res.CompiledLine = fmt.Sprintf("%s(all)", outbound)
			} else {
				res.CompiledLine = fmt.Sprintf("%s(all, tcp)", outbound)
			}
			res.Reason = "Routed through WARP by Global WARP mode."
			return res, nil
		}
		if opts.GlobalUDP == config.UDPPolicyReject {
			res.Outcome = "REJECT"
			res.MatchedRule = "global:udp-reject"
			res.CompiledLine = "reject(all, udp)"
			res.Reason = "Active WARP implementation is TCP-only and UDP policy is Reject."
			return res, nil
		}
		res.Outcome = "DIRECT"
		res.MatchedRule = "global:udp-direct"
		res.CompiledLine = "direct(all, udp)"
		res.Reason = "Active WARP implementation is TCP-only and UDP policy is Direct."
		return res, nil
	}

	// Smart mode: evaluate enabled rules in priority order.
	for _, r := range sorted {
		if !r.Enabled {
			continue
		}
		if !ruleMatchesTarget(r, target, isIP, parsedIP, proto) {
			continue
		}
		res.MatchedRule = fmt.Sprintf("%s:%s (group=%s, priority=%d)", r.Type, r.Value, r.Group, r.Priority)
		if r.Action == config.ActionWARP {
			if opts.FailoverBlock {
				res.Outcome = "REJECT"
				res.CompiledLine = formatRaw("reject", r.Type, r.Value, proto)
				res.Reason = "Matched WARP rule, currently blocked by Failover Block policy."
				return res, nil
			}
			if !opts.WarpSupportsUDP && proto == config.ProtoUDP {
				if opts.GlobalUDP == config.UDPPolicyReject {
					res.Outcome = "REJECT"
					res.CompiledLine = formatRaw("reject", r.Type, r.Value, config.ProtoUDP)
					res.Reason = "Matched WARP rule, but active WARP backend is TCP-only and UDP policy is Reject."
					return res, nil
				}
				res.Outcome = "DIRECT"
				res.CompiledLine = formatRaw("direct", r.Type, r.Value, config.ProtoUDP)
				res.Reason = "Matched WARP rule, but active WARP backend is TCP-only so UDP falls back to Direct."
				return res, nil
			}
			res.Outcome = "WARP"
			line, _ := formatRule(r, outbound, false)
			res.CompiledLine = line
			res.Reason = "Matched enabled WARP routing rule."
			return res, nil
		}
		res.Outcome = string(r.Action)
		line, _ := formatRule(r, outbound, false)
		res.CompiledLine = line
		res.Reason = "Matched explicit routing rule."
		return res, nil
	}

	res.Outcome = "DIRECT"
	res.MatchedRule = "fallback:direct"
	res.CompiledLine = "direct(all)"
	res.Reason = "No WARP rule matched; routed via VPS native direct egress."
	return res, nil
}

func ruleMatchesTarget(r config.RoutingRule, target string, isIP bool, ip netip.Addr, proto config.RuleProto) bool {
	if r.Proto != config.ProtoAll && r.Proto != proto {
		return false
	}
	switch r.Type {
	case config.RuleTypeDomain:
		return !isIP && target == r.Value
	case config.RuleTypeDomainSuffix:
		return !isIP && (target == r.Value || strings.HasSuffix(target, "."+r.Value))
	case config.RuleTypeIP:
		if !isIP {
			return false
		}
		ra, err := netip.ParseAddr(r.Value)
		return err == nil && ra == ip
	case config.RuleTypeCIDR:
		if !isIP {
			return false
		}
		pfx, err := netip.ParsePrefix(r.Value)
		return err == nil && pfx.Contains(ip)
	default:
		return false
	}
}

// ExportRulesJSON serializes rules for backup or sharing.
func ExportRulesJSON(rules []config.RoutingRule) ([]byte, error) {
	return json.MarshalIndent(SortRules(rules), "", "  ")
}

// ImportRulesJSON parses and validates a JSON array of routing rules.
func ImportRulesJSON(data []byte) ([]config.RoutingRule, error) {
	var rules []config.RoutingRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, fmt.Errorf("parse rules JSON: %w", err)
	}
	if len(rules) > 1000 {
		return nil, errors.New("maximum 1000 rules allowed per import")
	}
	for i := range rules {
		if err := NormalizeAndValidate(&rules[i]); err != nil {
			return nil, fmt.Errorf("rule #%d (%s): %w", i+1, rules[i].Value, err)
		}
		if rules[i].ID == "" {
			rules[i].ID = fmt.Sprintf("import-%d-%s", i+1, sanitizeID(rules[i].Value))
		}
	}
	return rules, nil
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := b.String()
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}
