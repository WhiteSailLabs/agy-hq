package connector

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// MaxGmailStreamBytes is the wire-byte ceiling for streaming Gmail CLI / REST thread responses.
	MaxGmailStreamBytes = 64 * 1024 * 1024 // 64 MiB
	// MaxGmailListRESTBytes is the wire-byte ceiling for Gmail messages.list ID stub pages.
	MaxGmailListRESTBytes = 8 * 1024 * 1024 // 8 MiB
	// MaxGmailMessageRESTBytes is the wire-byte ceiling for single Gmail messages.get REST responses.
	MaxGmailMessageRESTBytes = 16 * 1024 * 1024 // 16 MiB
	// MaxOAuthRefreshRespBytes is the wire-byte ceiling for OAuth token refresh HTTP responses.
	MaxOAuthRefreshRespBytes = 1 * 1024 * 1024 // 1 MiB
	// MaxGChatRESTBytes is the wire-byte ceiling for direct GChat OAuth REST list responses.
	MaxGChatRESTBytes = 16 * 1024 * 1024 // 16 MiB
	// MaxGChatWriteRespBytes is the wire-byte ceiling for direct GChat write/webhook HTTP responses.
	MaxGChatWriteRespBytes = 1 * 1024 * 1024 // 1 MiB

	// GmailThreadTotalBodyBudgetBytes caps total retained message body bytes across a streamed thread.
	GmailThreadTotalBodyBudgetBytes = 2 * 1024 * 1024 // 2 MiB rolling budget
	// GmailListTotalBodyBudgetBytes caps total retained message body bytes across a streamed list page.
	GmailListTotalBodyBudgetBytes = 4 * 1024 * 1024 // 4 MiB rolling budget
	// GmailThreadPerMsgBodyMaxBytes caps retained body bytes per message in thread reads.
	GmailThreadPerMsgBodyMaxBytes = 256 * 1024 // 256 KiB
	// GmailListPerMsgBodyMaxBytes caps retained body bytes per message in list/poll reads.
	GmailListPerMsgBodyMaxBytes = 64 * 1024 // 64 KiB

	maxMailFromHeaderBytes    = 4 * 1024   // 4 KiB
	maxMailRecipHeaderBytes   = 128 * 1024 // 128 KiB
	maxMailAuthResultsBytes   = 16 * 1024  // 16 KiB
	maxMailSubjectHeaderBytes = 4 * 1024   // 4 KiB
	maxMailDateHeaderBytes    = 256
	maxMailBulkHeaderBytes    = 1024
	maxMailSnippetBytes       = 4 * 1024
	maxMailLabelIDs           = 128
	maxMailBulkHeaders        = 16
	maxMIMEDepth              = 64
	maxJSONSkipDepth          = 256
	minMailStreamBodyBytes    = 128
	mailStreamTruncMarker     = "\n[truncated by mail_stream]"
)

func trimUTF8Bytes(s string, maxBytes int, marker string) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	keep := maxBytes - len(marker)
	if keep < 0 {
		keep = 0
		if len(marker) > maxBytes {
			marker = marker[:maxBytes]
		}
	}
	for keep > 0 && keep < len(s) && !utf8.RuneStart(s[keep]) {
		keep--
	}
	return s[:keep] + marker, true
}

func trimTrailingIncompleteUTF8(b []byte) []byte {
	end := len(b)
	for back := 1; back <= 4 && end-back >= 0; back++ {
		idx := end - back
		if utf8.RuneStart(b[idx]) {
			if !utf8.FullRune(b[idx:end]) {
				return b[:idx]
			}
			break
		}
	}
	return b
}

func maxBase64CharsForDecoded(maxDecodedBytes int) int {
	if maxDecodedBytes <= 0 {
		return 0
	}
	// +4 chars guarantees we can distinguish exact-limit from overflow after base64url decode.
	return ((maxDecodedBytes+2)/3)*4 + 4
}

func clipBase64URLString(raw string, maxDecodedBytes int) (clipped string, wasClipped bool) {
	if maxDecodedBytes <= 0 {
		return raw, false
	}
	maxChars := maxBase64CharsForDecoded(maxDecodedBytes)
	if len(raw) <= maxChars {
		return raw, false
	}
	buf := make([]byte, 0, maxChars)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if len(buf) < maxChars {
			buf = append(buf, c)
		} else {
			wasClipped = true
			break
		}
	}
	if wasClipped {
		n := (len(buf) / 4) * 4
		buf = buf[:n]
	}
	return string(buf), wasClipped
}

func decodeBase64URLPrefix(raw string, maxDecodedBytes int, alreadyClipped bool) (string, bool) {
	clipped, moreClipped := clipBase64URLString(raw, maxDecodedBytes)
	wasClipped := alreadyClipped || moreClipped
	s := strings.TrimSpace(clipped)
	if s == "" {
		return "", false
	}
	var decoded []byte
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		decoded = b
	} else if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		decoded = b
	} else {
		return "", false
	}
	if wasClipped {
		decoded = trimTrailingIncompleteUTF8(decoded)
	}
	text := string(decoded)
	if maxDecodedBytes > 0 && len(text) > maxDecodedBytes {
		return trimUTF8Bytes(text, maxDecodedBytes, mailStreamTruncMarker)
	}
	if wasClipped {
		if maxDecodedBytes > 0 && len(text)+len(mailStreamTruncMarker) > maxDecodedBytes {
			return trimUTF8Bytes(text, maxDecodedBytes, mailStreamTruncMarker)
		}
		return text + mailStreamTruncMarker, true
	}
	return text, false
}

// capRFC5322AddressHeader bounds an RFC 5322 address header while preserving complete valid addresses.
// When singleOnly is true (From header) and parsing fails on an oversized value, it fails closed by
// returning "" rather than salvaging fragments, preventing malformed-header sender spoofing.
func capRFC5322AddressHeader(raw string, maxBytes int, singleOnly bool) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	joinBounded := func(addrs []string) string {
		if singleOnly {
			if len(addrs) == 0 || len(addrs[0]) > maxBytes {
				return ""
			}
			return addrs[0]
		}
		var b strings.Builder
		seen := make(map[string]bool, len(addrs))
		for _, addr := range addrs {
			addr = strings.ToLower(strings.TrimSpace(addr))
			if addr == "" || seen[addr] {
				continue
			}
			seen[addr] = true
			addLen := len(addr)
			if b.Len() > 0 {
				addLen += 2
			}
			if b.Len()+addLen > maxBytes {
				break
			}
			if b.Len() > 0 {
				b.WriteString(", ")
			}
			b.WriteString(addr)
		}
		return b.String()
	}

	if addrs, err := ParseRFC5322Emails(raw); err == nil && len(addrs) > 0 {
		return joinBounded(addrs)
	}
	if singleOnly {
		return ""
	}
	var salvaged []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if addrs, err := ParseRFC5322Emails(part); err == nil && len(addrs) > 0 {
			salvaged = append(salvaged, addrs...)
		}
	}
	return joinBounded(salvaged)
}

// capAuthResultsHeader trims an oversized Authentication-Results header strictly on RFC 8601
// semicolon clause boundaries, prioritizing clauses containing dkim=pass or spf=pass.
func capAuthResultsHeader(raw string, maxBytes int) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	var priority, rest []string
	for _, part := range strings.Split(raw, ";") {
		clause := strings.TrimSpace(part)
		if clause == "" {
			continue
		}
		low := strings.ToLower(clause)
		if strings.Contains(low, "dkim=pass") || strings.Contains(low, "spf=pass") {
			priority = append(priority, clause)
		} else {
			rest = append(rest, clause)
		}
	}
	var b strings.Builder
	appendClause := func(clause string) {
		addLen := len(clause)
		if b.Len() > 0 {
			addLen += 2
		}
		if b.Len()+addLen > maxBytes {
			return
		}
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(clause)
	}
	for _, c := range priority {
		appendClause(c)
	}
	for _, c := range rest {
		appendClause(c)
	}
	return b.String()
}

func skipJSONCompositeRest(dec *json.Decoder, openDelim json.Delim) error {
	depth := 1
	_ = openDelim
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxJSONSkipDepth {
					return fmt.Errorf("JSON nesting exceeded %d levels", maxJSONSkipDepth)
				}
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); ok {
		if d == '{' || d == '[' {
			return skipJSONCompositeRest(dec, d)
		}
		return fmt.Errorf("unexpected JSON delimiter %q", d)
	}
	return nil
}

func readJSONStringValue(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	switch v := tok.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case json.Number:
		return v.String(), nil
	case float64:
		return StringifyJSONValue(v), nil
	case bool:
		return StringifyJSONValue(v), nil
	case json.Delim:
		if v == '{' || v == '[' {
			if sErr := skipJSONCompositeRest(dec, v); sErr != nil {
				return "", sErr
			}
			return "", nil
		}
		return "", fmt.Errorf("unexpected JSON delimiter %q", v)
	default:
		return "", nil
	}
}

func readJSONStringSlice(dec *json.Decoder, maxItems int) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil, nil
	}
	if d == '{' {
		return nil, skipJSONCompositeRest(dec, d)
	}
	if d != '[' {
		return nil, fmt.Errorf("unexpected JSON delimiter %q for string array", d)
	}
	var out []string
	for dec.More() {
		s, rErr := readJSONStringValue(dec)
		if rErr != nil {
			return nil, rErr
		}
		if maxItems <= 0 || len(out) < maxItems {
			out = append(out, s)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

type mimePartAcc struct {
	plain      string
	hasPlain   bool
	plainTrunc bool
	html       string
	hasHTML    bool
	htmlTrunc  bool
	headers    []RawMIMEHeader
}

func capRetainedMailHeader(lowerName, rawVal string) (string, bool) {
	switch lowerName {
	case "from":
		return capRFC5322AddressHeader(rawVal, maxMailFromHeaderBytes, true), true
	case "to", "cc":
		return capRFC5322AddressHeader(rawVal, maxMailRecipHeaderBytes, false), true
	case "authentication-results":
		return capAuthResultsHeader(rawVal, maxMailAuthResultsBytes), true
	case "subject":
		v, _ := trimUTF8Bytes(rawVal, maxMailSubjectHeaderBytes, "")
		return v, true
	case "date":
		v, _ := trimUTF8Bytes(rawVal, maxMailDateHeaderBytes, "")
		return v, true
	case "precedence", "list-id", "list-unsubscribe":
		v, _ := trimUTF8Bytes(rawVal, maxMailBulkHeaderBytes, "")
		return v, true
	default:
		return "", false
	}
}

func decodeRootMIMEHeaders(dec *json.Decoder) ([]RawMIMEHeader, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil, nil
	}
	if d == '{' {
		return nil, skipJSONCompositeRest(dec, d)
	}
	if d != '[' {
		return nil, fmt.Errorf("unexpected JSON delimiter %q for headers", d)
	}
	var out []RawMIMEHeader
	seenCore := make(map[string]bool, 6)
	bulkCount := 0
	for dec.More() {
		etok, eErr := dec.Token()
		if eErr != nil {
			return nil, eErr
		}
		if etok == nil {
			continue
		}
		ed, isDelim := etok.(json.Delim)
		if !isDelim || ed != '{' {
			if isDelim && ed == '[' {
				if sErr := skipJSONCompositeRest(dec, ed); sErr != nil {
					return nil, sErr
				}
			}
			continue
		}
		var hName, hVal string
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return nil, kErr
			}
			key, _ := kTok.(string)
			switch strings.ToLower(key) {
			case "name":
				hName, err = readJSONStringValue(dec)
			case "value":
				hVal, err = readJSONStringValue(dec)
			default:
				err = skipJSONValue(dec)
			}
			if err != nil {
				return nil, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		lowerName := strings.ToLower(strings.TrimSpace(hName))
		cappedVal, keep := capRetainedMailHeader(lowerName, hVal)
		if !keep {
			continue
		}
		switch lowerName {
		case "from", "to", "cc", "subject", "date", "authentication-results":
			if seenCore[lowerName] {
				continue
			}
			if cappedVal != "" {
				seenCore[lowerName] = true
				out = append(out, RawMIMEHeader{Name: hName, Value: cappedVal})
			}
		default:
			if bulkCount < maxMailBulkHeaders && cappedVal != "" {
				bulkCount++
				out = append(out, RawMIMEHeader{Name: hName, Value: cappedVal})
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeMIMEBodyData(dec *json.Decoder, maxDecodedBytes int, needBody bool) (string, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	if tok == nil {
		return "", false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return "", false, nil
	}
	if d == '[' {
		return "", false, skipJSONCompositeRest(dec, d)
	}
	if d != '{' {
		return "", false, fmt.Errorf("unexpected JSON delimiter %q for MIME body", d)
	}
	var data string
	var clipped bool
	for dec.More() {
		kTok, kErr := dec.Token()
		if kErr != nil {
			return "", false, kErr
		}
		key, _ := kTok.(string)
		if strings.EqualFold(key, "data") && needBody {
			raw, rErr := readJSONStringValue(dec)
			if rErr != nil {
				return "", false, rErr
			}
			data, clipped = clipBase64URLString(raw, maxDecodedBytes)
		} else {
			if sErr := skipJSONValue(dec); sErr != nil {
				return "", false, sErr
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return "", false, err
	}
	return data, clipped, nil
}

func decodeMIMEPartStream(dec *json.Decoder, isRoot bool, depth int, acc *mimePartAcc, perMsgCap int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d == '[' {
		return skipJSONCompositeRest(dec, d)
	}
	if d != '{' {
		return fmt.Errorf("unexpected JSON delimiter %q for MIME part", d)
	}
	if depth > maxMIMEDepth {
		return skipJSONCompositeRest(dec, d)
	}

	var (
		mimeType        string
		bodyData        string
		bodyDataClipped bool
		childAcc        mimePartAcc
	)
	for dec.More() {
		kTok, kErr := dec.Token()
		if kErr != nil {
			return kErr
		}
		key, _ := kTok.(string)
		switch strings.ToLower(key) {
		case "mimetype":
			mimeType, err = readJSONStringValue(dec)
		case "headers":
			if isRoot {
				acc.headers, err = decodeRootMIMEHeaders(dec)
			} else {
				err = skipJSONValue(dec)
			}
		case "body":
			needBody := !acc.hasPlain
			bodyData, bodyDataClipped, err = decodeMIMEBodyData(dec, perMsgCap, needBody)
		case "parts":
			ptok, pErr := dec.Token()
			if pErr != nil {
				return pErr
			}
			if ptok == nil {
				continue
			}
			pd, isDelim := ptok.(json.Delim)
			if !isDelim {
				continue
			}
			if pd == '{' {
				err = skipJSONCompositeRest(dec, pd)
				break
			}
			if pd != '[' {
				return fmt.Errorf("unexpected JSON delimiter %q for MIME parts", pd)
			}
			for dec.More() {
				if cErr := decodeMIMEPartStream(dec, false, depth+1, &childAcc, perMsgCap); cErr != nil {
					return cErr
				}
			}
			_, err = dec.Token()
		default:
			err = skipJSONValue(dec)
		}
		if err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}

	// Merge in strict pre-order (parent first, then children) regardless of JSON key order.
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	if mt == "text/plain" && bodyData != "" && !acc.hasPlain {
		plain, trunc := decodeBase64URLPrefix(bodyData, perMsgCap, bodyDataClipped)
		if plain != "" {
			acc.plain = plain
			acc.hasPlain = true
			acc.plainTrunc = trunc
		}
	} else if mt == "text/html" && bodyData != "" && !acc.hasHTML && !acc.hasPlain {
		htmlBody, trunc := decodeBase64URLPrefix(bodyData, perMsgCap, bodyDataClipped)
		if htmlBody != "" {
			acc.html = htmlBody
			acc.hasHTML = true
			acc.htmlTrunc = trunc
		}
	}

	if !acc.hasPlain && childAcc.hasPlain {
		acc.plain = childAcc.plain
		acc.hasPlain = true
		acc.plainTrunc = childAcc.plainTrunc
	}
	if !acc.hasPlain && !acc.hasHTML && childAcc.hasHTML {
		acc.html = childAcc.html
		acc.hasHTML = true
		acc.htmlTrunc = childAcc.htmlTrunc
	}
	if acc.hasPlain {
		acc.html = ""
		acc.hasHTML = false
		acc.htmlTrunc = false
	}
	return nil
}

func decodeGmailMessageObj(dec *json.Decoder, perMsgCap int) (RawMailMessage, error) {
	tok, err := dec.Token()
	if err != nil {
		return RawMailMessage{}, err
	}
	if tok == nil {
		return RawMailMessage{}, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return RawMailMessage{}, fmt.Errorf("expected Gmail message JSON object")
	}

	var (
		rm       RawMailMessage
		topPlain string
		topHTML  string
		mimeAcc  mimePartAcc
	)
	for dec.More() {
		kTok, kErr := dec.Token()
		if kErr != nil {
			return RawMailMessage{}, kErr
		}
		key, _ := kTok.(string)
		switch strings.ToLower(key) {
		case "id":
			rm.ID, err = readJSONStringValue(dec)
		case "threadid":
			rm.ThreadID, err = readJSONStringValue(dec)
		case "snippet":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.Snippet, _ = trimUTF8Bytes(s, maxMailSnippetBytes, "")
			}
		case "internaldate":
			rm.InternalDate, err = readJSONStringValue(dec)
		case "from":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.From = capRFC5322AddressHeader(s, maxMailFromHeaderBytes, true)
			}
		case "to":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.To = capRFC5322AddressHeader(s, maxMailRecipHeaderBytes, false)
			}
		case "cc":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.Cc = capRFC5322AddressHeader(s, maxMailRecipHeaderBytes, false)
			}
		case "subject":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.Subject, _ = trimUTF8Bytes(s, maxMailSubjectHeaderBytes, "")
			}
		case "date":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.Date, _ = trimUTF8Bytes(s, maxMailDateHeaderBytes, "")
			}
		case "plainbody":
			topPlain, err = readJSONStringValue(dec)
		case "htmlbody":
			topHTML, err = readJSONStringValue(dec)
		case "authresults":
			var s string
			s, err = readJSONStringValue(dec)
			if err == nil {
				rm.AuthResults = capAuthResultsHeader(s, maxMailAuthResultsBytes)
			}
		case "labelids":
			rm.LabelIDs, err = readJSONStringSlice(dec, maxMailLabelIDs)
		case "payload":
			err = decodeMIMEPartStream(dec, true, 0, &mimeAcc, perMsgCap)
		default:
			err = skipJSONValue(dec)
		}
		if err != nil {
			return RawMailMessage{}, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return RawMailMessage{}, err
	}

	rm.Payload = RawMIMEPart{Headers: mimeAcc.headers}

	// Preserve exact ParseRawMail precedence: top-level plainBody/htmlBody overrides payload MIME bodies.
	switch {
	case topPlain != "":
		rm.PlainBody, rm.BodyTruncated = trimUTF8Bytes(topPlain, perMsgCap, mailStreamTruncMarker)
	case mimeAcc.hasPlain && mimeAcc.plain != "":
		rm.PlainBody = mimeAcc.plain
		rm.BodyTruncated = mimeAcc.plainTrunc
	case topHTML != "":
		rm.HTMLBody, rm.BodyTruncated = trimUTF8Bytes(topHTML, perMsgCap, mailStreamTruncMarker)
	case mimeAcc.hasHTML && mimeAcc.html != "":
		rm.HTMLBody = mimeAcc.html
		rm.BodyTruncated = mimeAcc.htmlTrunc
	}
	return rm, nil
}

func halveMailStreamBody(body string) (string, int, bool) {
	base := strings.TrimSuffix(body, mailStreamTruncMarker)
	if len(base) <= minMailStreamBodyBytes {
		return body, 0, false
	}
	half := len(base) / 2
	if half < minMailStreamBodyBytes {
		half = minMailStreamBodyBytes
	}
	for half > 0 && half < len(base) && !utf8.RuneStart(base[half]) {
		half--
	}
	next := base[:half] + mailStreamTruncMarker
	if len(next) >= len(body) {
		return body, 0, false
	}
	return next, len(body) - len(next), true
}

func enforceRollingBodyBudget(msgs []RawMailMessage, totalBodyBytes *int, totalBudget int) {
	if totalBudget <= 0 {
		return
	}
	for *totalBodyBytes > totalBudget {
		shrunk := false
		// Trim oldest messages first so the newest messages retain full fidelity.
		for i := 0; i < len(msgs)-1; i++ {
			if msgs[i].PlainBody != "" {
				if next, freed, ok := halveMailStreamBody(msgs[i].PlainBody); ok {
					msgs[i].PlainBody = next
					msgs[i].BodyTruncated = true
					*totalBodyBytes -= freed
					shrunk = true
					break
				}
			} else if msgs[i].HTMLBody != "" {
				if next, freed, ok := halveMailStreamBody(msgs[i].HTMLBody); ok {
					msgs[i].HTMLBody = next
					msgs[i].BodyTruncated = true
					*totalBodyBytes -= freed
					shrunk = true
					break
				}
			}
		}
		if shrunk {
			continue
		}
		if len(msgs) > 0 {
			last := len(msgs) - 1
			if msgs[last].PlainBody != "" {
				if next, freed, ok := halveMailStreamBody(msgs[last].PlainBody); ok {
					msgs[last].PlainBody = next
					msgs[last].BodyTruncated = true
					*totalBodyBytes -= freed
					continue
				}
			} else if msgs[last].HTMLBody != "" {
				if next, freed, ok := halveMailStreamBody(msgs[last].HTMLBody); ok {
					msgs[last].HTMLBody = next
					msgs[last].BodyTruncated = true
					*totalBodyBytes -= freed
					continue
				}
			}
		}
		break
	}
}

// DecodeGmailMessagesStream streams a Gmail CLI or REST JSON response (`[...]`, `{"messages":[...],"nextPageToken":...}`,
// or `null`/empty) with key-order independence, retaining only the 9 required headers (with fail-closed From capping)
// and bounding retained bodies to perMsgMaxBytes per message and totalBodyBudget across the stream.
func DecodeGmailMessagesStream(r io.Reader, perMsgMaxBytes, totalBodyBudget int) ([]RawMailMessage, string, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("decode Gmail JSON: %w", err)
	}
	if tok == nil {
		return nil, "", nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil, "", fmt.Errorf("decode Gmail JSON: unexpected root token %T", tok)
	}

	var (
		msgs           []RawMailMessage
		nextPageToken  string
		totalBodyBytes int
	)
	appendMsg := func(rm RawMailMessage) {
		totalBodyBytes += len(rm.PlainBody) + len(rm.HTMLBody)
		msgs = append(msgs, rm)
		enforceRollingBodyBudget(msgs, &totalBodyBytes, totalBodyBudget)
	}

	switch d {
	case '[':
		for dec.More() {
			rm, mErr := decodeGmailMessageObj(dec, perMsgMaxBytes)
			if mErr != nil {
				return nil, "", fmt.Errorf("decode Gmail JSON message: %w", mErr)
			}
			appendMsg(rm)
		}
		if _, err := dec.Token(); err != nil {
			return nil, "", fmt.Errorf("decode Gmail JSON array close: %w", err)
		}
	case '{':
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return nil, "", fmt.Errorf("decode Gmail JSON key: %w", kErr)
			}
			key, _ := kTok.(string)
			switch strings.ToLower(key) {
			case "messages":
				mtok, mErr := dec.Token()
				if mErr != nil {
					return nil, "", fmt.Errorf("decode Gmail JSON messages: %w", mErr)
				}
				if mtok == nil {
					continue
				}
				md, isDelim := mtok.(json.Delim)
				if !isDelim || md != '[' {
					if isDelim && md == '{' {
						if sErr := skipJSONCompositeRest(dec, md); sErr != nil {
							return nil, "", sErr
						}
						continue
					}
					return nil, "", fmt.Errorf("decode Gmail JSON: expected array for messages")
				}
				for dec.More() {
					rm, objErr := decodeGmailMessageObj(dec, perMsgMaxBytes)
					if objErr != nil {
						return nil, "", fmt.Errorf("decode Gmail JSON message: %w", objErr)
					}
					appendMsg(rm)
				}
				if _, err := dec.Token(); err != nil {
					return nil, "", fmt.Errorf("decode Gmail JSON messages close: %w", err)
				}
			case "nextpagetoken":
				nextPageToken, err = readJSONStringValue(dec)
				if err != nil {
					return nil, "", fmt.Errorf("decode Gmail JSON nextPageToken: %w", err)
				}
			default:
				if err := skipJSONValue(dec); err != nil {
					return nil, "", fmt.Errorf("decode Gmail JSON skip %q: %w", key, err)
				}
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, "", fmt.Errorf("decode Gmail JSON object close: %w", err)
		}
	default:
		return nil, "", fmt.Errorf("decode Gmail JSON: unexpected root delimiter %q", d)
	}
	return msgs, nextPageToken, nil
}

// DecodeSingleGmailMessageStream streams a single Gmail message JSON object (e.g. REST messages.get),
// retaining only the 9 required headers and bounding retained body bytes to perMsgMaxBytes.
func DecodeSingleGmailMessageStream(r io.Reader, perMsgMaxBytes int) (RawMailMessage, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return decodeGmailMessageObj(dec, perMsgMaxBytes)
}
