package connector

import (
	"fmt"
	"strings"
)

// IsAutomatedNoReplyEmail reports whether a canonical actor key (e.g., "gmail|ticket-nobounce@example.com")
// or email address (e.g., "System <no-reply@example.com>" or "noreply@example.com") represents an
// automated/no-reply/no-bounce mailbox that cannot meaningfully receive human email replies.
// Non-email strings (no '@') always return false.
func IsAutomatedNoReplyEmail(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	// Strip canonical "<connector>|" prefix and optional "|repo:..." suffix from GuardrailActorKey.
	if parts := strings.Split(s, "|"); len(parts) >= 2 {
		s = strings.TrimSpace(parts[1])
	}
	if parsed, err := ParseRFC5322Emails(s); err == nil && len(parsed) > 0 {
		s = strings.ToLower(strings.TrimSpace(parsed[0]))
	}
	local, _, hasAt := strings.Cut(s, "@")
	if !hasAt || local == "" {
		return false
	}
	switch local {
	case "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply",
		"nobounce", "no-bounce", "no_bounce",
		"mailer-daemon", "postmaster", "bounce", "bounces", "notifications", "notification",
		"automated", "auto-reply", "autoreply":
		return true
	}
	for _, frag := range []string{
		"noreply", "no-reply", "no_reply",
		"donotreply", "do-not-reply", "do_not_reply",
		"nobounce", "no-bounce", "no_bounce",
		"[bot]",
	} {
		if strings.Contains(local, frag) {
			return true
		}
	}
	for _, pref := range []string{
		"notifications+", "notification+", "mailer-daemon+",
		"bounce+", "bounces+", "nobounce+", "no-bounce+",
	} {
		if strings.HasPrefix(local, pref) {
			return true
		}
	}
	return false
}

// SanitizeReplySubject derives a safe "Re: <subject>" value compatible with connector CLI subject
// validation (`reRelaxedQueryText`), returning "" if raw yields no usable subject.
func SanitizeReplySubject(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "re:") {
			s = strings.TrimSpace(s[3:])
			continue
		}
		break
	}
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteString("Re: ")
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == '\x00' {
			b.WriteByte(' ')
			continue
		}
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("._:@/+=, ()'\"?!#&[]-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) > 255 {
		out = strings.TrimSpace(out[:255])
	}
	if out == "" || validateParamValue("subject", out) != nil {
		return ""
	}
	return out
}

// ValidateOfferVerbParams verifies at stage time that `rc`'s resolved CLI verb for `offer:<action>`
// has every required `{{param}}` placeholder populated and valid before any proposal is staged.
func ValidateOfferVerbParams(rc ResolvedConnector, action, verb string, params map[string]string) error {
	cli := rc.Manifest.Transport.CLI
	if cli == nil || len(cli.Verbs) == 0 {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(rc.Manifest.Transport.Kind))
	if kind != "" && kind != "cli" {
		return nil
	}
	routedVerb, resolvedParams, prefixedKeys, err := resolveCLIVerbAndParams(cli, "offer:"+action, verb, params)
	if err != nil {
		return err
	}
	tmpl, ok := cli.Verbs[routedVerb]
	if !ok {
		return fmt.Errorf("connector %q CLI transport does not declare verb %q", rc.ID, routedVerb)
	}
	if _, err := ExpandVerbArgvWithPrefixed(tmpl, resolvedParams, nil, "/dev/fd/3", prefixedKeys); err != nil {
		return err
	}
	return nil
}

// OfferRequiresEmailTo reports whether connector `connID`'s offer `action` declares an email `to`
// recipient parameter (or is an email-channel connector whose reply action targets `--to`).
func OfferRequiresEmailTo(conns []ResolvedConnector, connID, action string) bool {
	target := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(connID), "core/"))
	act := strings.TrimSpace(action)
	if target == "" {
		return false
	}
	for _, rc := range conns {
		rcID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rc.ID), "core/"))
		rcFQ := strings.ToLower(strings.TrimSpace(rc.FQID))
		if rcID != target && rcFQ != target {
			continue
		}
		if oa, ok := rc.Manifest.Capabilities.Offers[act]; ok {
			if strings.EqualFold(strings.TrimSpace(oa.RecipientParams["to"]), "email") {
				return true
			}
		}
		return strings.EqualFold(strings.TrimSpace(rc.Manifest.ChannelKind), "email")
	}
	return target == "gmail"
}
