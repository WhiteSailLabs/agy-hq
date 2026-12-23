package connector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	ProtocolVersionV1 = "v1"

	// MaxJSONMapStreamBytes is the wire-byte ceiling for streaming jsonmap list/NDJSON responses.
	MaxJSONMapStreamBytes = 32 * 1024 * 1024 // 32 MiB
	// MaxJSONMapSingleObjectBytes is the buffered ceiling for single-object ChildItems responses (e.g. PR/issue reads).
	MaxJSONMapSingleObjectBytes = 16 * 1024 * 1024 // 16 MiB
	// JSONMapThreadPerItemBodyMax caps retained body bytes per mapped item in thread/read operations.
	JSONMapThreadPerItemBodyMax = 256 * 1024 // 256 KiB
	// JSONMapListPerItemBodyMax caps retained body bytes per mapped item in list/poll operations.
	JSONMapListPerItemBodyMax = 64 * 1024 // 64 KiB

	jsonMapTruncMarker = "\n[truncated by jsonmap]"
)

// ProtocolRequest is the JSON stdin envelope for `hq-connector-protocol/v1`.
type ProtocolRequest struct {
	ProtocolVersion string            `json:"protocol_version"`
	Op              string            `json:"op"` // "poll" | "inspect_thread" | "read_quarantined" | "query" | "brief"
	Connector       string            `json:"connector"`
	Account         string            `json:"account"`
	Cursor          string            `json:"cursor,omitempty"`
	PageToken       string            `json:"page_token,omitempty"`
	MaxItems        int               `json:"max_items,omitempty"`
	Params          map[string]string `json:"params,omitempty"`
}

// ProtocolError classifies connector failures into actionable lifecycle transitions.
type ProtocolError struct {
	Code    string `json:"code"` // "rate_limited" | "auth_expired" | "payload_too_large" | "transient" | "permanent"
	Message string `json:"message"`
	Cause   error  `json:"-"`
}

func (e *ProtocolError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *ProtocolError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// NormalizedItem represents a single normalized message, ticket, review, or event from any connector.
type NormalizedItem struct {
	ItemID                    string            `json:"item_id"`
	ThreadKey                 string            `json:"thread_key"`
	Timestamp                 string            `json:"timestamp,omitempty"`
	Sender                    string            `json:"sender,omitempty"`
	AuthenticatedParticipants []string          `json:"authenticated_participants,omitempty"`
	Mentions                  []string          `json:"mentions,omitempty"`
	IsMention                 bool              `json:"is_mention,omitempty"`
	SubjectOrRoom             string            `json:"subject_or_room,omitempty"`
	Permalink                 string            `json:"permalink,omitempty"`
	Body                      string            `json:"body,omitempty"`
	BodyTruncated             bool              `json:"body_truncated,omitempty"`
	IsDirect                  bool              `json:"is_direct,omitempty"`
	IsAutomated               bool              `json:"is_automated,omitempty"`
	HasSecurityOverride       bool              `json:"has_security_override,omitempty"`
	HasSchedule               bool              `json:"has_schedule,omitempty"`
	ViewName                  string            `json:"view_name,omitempty"`
	Meta                      map[string]string `json:"meta,omitempty"`
}

// ThreadInspection summarizes current thread head state for `WaitingOn` auto-resolution and `hq offer` preconditions.
type ThreadInspection struct {
	ThreadKey                 string           `json:"thread_key"`
	HeadItemID                string           `json:"head_item_id"`
	NewerItems                []NormalizedItem `json:"newer_items,omitempty"`
	AuthenticatedParticipants []string         `json:"authenticated_participants,omitempty"`
	CounterpartyReplied       bool             `json:"counterparty_replied,omitempty"`
	LatestCounterpartySender  string           `json:"latest_counterparty_sender,omitempty"`
}

// QuarantinedMessage holds a single message inside a QuarantinedThread.
type QuarantinedMessage struct {
	ItemID           string `json:"item_id"`
	Sender           string `json:"sender"`
	To               string `json:"to,omitempty"`
	Cc               string `json:"cc,omitempty"`
	Timestamp        string `json:"timestamp,omitempty"`
	Body             string `json:"body"`
	BodyTruncated    bool   `json:"body_truncated,omitempty"`
	DKIMOrSPFAligned bool   `json:"dkim_or_spf_aligned,omitempty"`
}

// QuarantinedThread holds a normalized thread ready for nonce-fenced rendering in `hq watch read`.
type QuarantinedThread struct {
	Connector                 string               `json:"connector"`
	Account                   string               `json:"account"`
	ThreadKey                 string               `json:"thread_key"`
	HeadItemID                string               `json:"head_item_id"`
	SubjectOrRoom             string               `json:"subject_or_room,omitempty"`
	AuthenticatedParticipants []string             `json:"authenticated_participants,omitempty"`
	Messages                  []QuarantinedMessage `json:"messages"`
}

// TruncatedMessageCount returns the number of messages in qt whose bodies were truncated upstream or in staging.
func (qt QuarantinedThread) TruncatedMessageCount() int {
	n := 0
	for _, m := range qt.Messages {
		if m.BodyTruncated {
			n++
		}
	}
	return n
}

// ProtocolResponse is the JSON stdout envelope for `hq-connector-protocol/v1`.
type ProtocolResponse struct {
	ProtocolVersion string                 `json:"protocol_version"`
	OK              bool                   `json:"ok"`
	NextCursor      string                 `json:"next_cursor,omitempty"`
	NextPageToken   string                 `json:"next_page_token,omitempty"`
	Items           []NormalizedItem       `json:"items,omitempty"`
	Inspection      *ThreadInspection      `json:"inspection,omitempty"`
	Thread          *QuarantinedThread     `json:"thread,omitempty"`
	QueryData       map[string]interface{} `json:"query_data,omitempty"`
	PartialFailure  bool                   `json:"partial_failure,omitempty"`
	StderrWarning   string                 `json:"stderr_warning,omitempty"`
	DegradedScopes  map[string]string      `json:"degraded_scopes,omitempty"`
	Error           *ProtocolError         `json:"error,omitempty"`
}

// EvalJSONPointer evaluates an RFC 6901 JSON-Pointer (`""`, `"/a/b/0"`, unescaping `~1` -> `/` and `~0` -> `~`),
// plus `const:<literal>` and `template:...{/opt}...{!/req}...` (returning `"", false` if any required `{!/ptr}` is empty).
func EvalJSONPointer(doc interface{}, ptr string) (interface{}, bool) {
	if ptr == "" {
		return doc, doc != nil
	}
	if strings.HasPrefix(ptr, "const:") {
		return strings.TrimPrefix(ptr, "const:"), true
	}
	if strings.HasPrefix(ptr, "template:") {
		return evalPointerTemplate(doc, strings.TrimPrefix(ptr, "template:"))
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	parts := strings.Split(ptr[1:], "/")
	cur := doc
	for _, rawSeg := range parts {
		seg := strings.ReplaceAll(rawSeg, "~1", "/")
		seg = strings.ReplaceAll(seg, "~0", "~")
		switch node := cur.(type) {
		case map[string]interface{}:
			next, ok := node[seg]
			if !ok {
				return nil, false
			}
			cur = next
		case []interface{}:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, cur != nil
}

func evalPointerTemplate(doc interface{}, tmpl string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '{' {
			end := strings.IndexByte(tmpl[i+1:], '}')
			if end >= 0 {
				inner := tmpl[i+1 : i+1+end]
				required := false
				if strings.HasPrefix(inner, "!") {
					required = true
					inner = inner[1:]
				}
				if strings.HasPrefix(inner, "/") {
					val, ok := EvalJSONPointer(doc, inner)
					s := ""
					if ok {
						s = strings.TrimSpace(StringifyJSONValue(val))
					}
					if required && s == "" {
						return "", false
					}
					b.WriteString(s)
					i += end + 2
					continue
				}
			}
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String(), true
}

func StringifyJSONValue(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	case []interface{}:
		parts := make([]string, 0, len(x))
		for _, elem := range x {
			if s := StringifyJSONValue(elem); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func stringSliceFromJSONVal(v interface{}) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case []interface{}:
		var out []string
		for _, elem := range x {
			switch sub := elem.(type) {
			case string:
				if s := strings.TrimSpace(sub); s != "" {
					out = append(out, s)
				}
			case map[string]interface{}:
				for _, k := range []string{"email", "address", "id", "name", "login"} {
					if s := strings.TrimSpace(StringifyJSONValue(sub[k])); s != "" {
						out = append(out, s)
						break
					}
				}
			}
		}
		return out
	case string:
		var out []string
		for _, p := range strings.Split(x, ",") {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func boolFromJSONVal(v interface{}) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		return s == "true" || s == "1" || s == "yes"
	case float64:
		return x != 0
	default:
		return false
	}
}

func applyTransforms(val string, transforms []string) string {
	cur := val
	for _, t := range transforms {
		t = strings.TrimSpace(t)
		switch {
		case t == "trim":
			cur = strings.TrimSpace(cur)
		case t == "lower":
			cur = strings.ToLower(cur)
		case t == "upper":
			cur = strings.ToUpper(cur)
		case t == "rfc3339":
			if sec, err := strconv.ParseInt(strings.TrimSpace(cur), 10, 64); err == nil {
				if sec > 1e12 {
					cur = time.UnixMilli(sec).UTC().Format(time.RFC3339)
				} else {
					cur = time.Unix(sec, 0).UTC().Format(time.RFC3339)
				}
			} else if parsed, pErr := time.Parse(time.RFC1123Z, cur); pErr == nil {
				cur = parsed.UTC().Format(time.RFC3339)
			} else if parsed2, pErr2 := time.Parse(time.RFC3339Nano, cur); pErr2 == nil {
				cur = parsed2.UTC().Format(time.RFC3339)
			}
		case strings.HasPrefix(t, "const:"):
			cur = strings.TrimPrefix(t, "const:")
		case strings.HasPrefix(t, "prefix:"):
			if cur != "" {
				cur = strings.TrimPrefix(t, "prefix:") + cur
			}
		case strings.HasPrefix(t, "trim_prefix:"):
			cur = strings.TrimPrefix(cur, strings.TrimPrefix(t, "trim_prefix:"))
		case strings.HasPrefix(t, "trim_suffix:"):
			cur = strings.TrimSuffix(cur, strings.TrimPrefix(t, "trim_suffix:"))
		case strings.HasPrefix(t, "bounded_id:"):
			maxLen, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(t, "bounded_id:")))
			if err != nil || maxLen <= 0 || maxLen > 128 {
				maxLen = 128
			}
			cur = BoundIdentifier(cur, maxLen)
		}
	}
	return cur
}

// BoundIdentifier strips characters outside `[A-Za-z0-9._:@/-]`, ensures a leading ASCII
// alphanumeric character, and hash-truncates values longer than maxLen (default/cap 128)
// to `<prefix>:<sha256[:16]>`.
func BoundIdentifier(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if maxLen <= 0 || maxLen > 128 {
		maxLen = 128
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlnum || c == '.' || c == '_' || c == ':' || c == '@' || c == '/' || c == '-' {
			b.WriteByte(c)
		}
	}
	cleaned := b.String()
	if cleaned == "" {
		return ""
	}
	c0 := cleaned[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) {
		cleaned = "id:" + cleaned
	}
	if len(cleaned) <= maxLen {
		return cleaned
	}
	sum := sha256.Sum256([]byte(trimmed))
	h := hex.EncodeToString(sum[:8]) // 16 hex chars
	if maxLen <= 17 {
		if maxLen <= len(h) {
			return "i" + h[:maxLen-1]
		}
		return h[:maxLen]
	}
	return cleaned[:maxLen-17] + ":" + h
}

func matchesPredicates(itemObj interface{}, preds []PredicateSpec) bool {
	for _, p := range preds {
		val, ok := EvalJSONPointer(itemObj, p.Pointer)
		s := strings.TrimSpace(StringifyJSONValue(val))
		switch strings.ToLower(strings.TrimSpace(p.Op)) {
		case "eq", "":
			if !ok || s != p.Value {
				return false
			}
		case "neq":
			if ok && s == p.Value {
				return false
			}
		case "contains":
			if !ok || !strings.Contains(strings.ToLower(s), strings.ToLower(p.Value)) {
				return false
			}
		case "nonempty":
			if !ok || s == "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func mapSingleRawItem(elem interface{}, spec JSONMapSpec, maxBodyBytes int) []NormalizedItem {
	if !matchesPredicates(elem, spec.Predicates) {
		return nil
	}
	readStr := func(obj interface{}, fieldKey, ptr string) string {
		if ptr == "" {
			return ""
		}
		v, ok := EvalJSONPointer(obj, ptr)
		if !ok {
			return ""
		}
		s := StringifyJSONValue(v)
		if tfs := spec.Transforms[fieldKey]; len(tfs) > 0 {
			s = applyTransforms(s, tfs)
		}
		return strings.TrimSpace(s)
	}

	itemID := readStr(elem, "item_id", spec.ItemID)
	if itemID == "" && spec.ChildItems != nil && spec.ChildItems.FallbackItemID != "" {
		itemID = readStr(elem, "item_id", spec.ChildItems.FallbackItemID)
	}
	if itemID == "" {
		return nil
	}
	threadKey := readStr(elem, "thread_key", spec.ThreadKey)
	if threadKey == "" {
		threadKey = itemID
	}
	body, bodyTrunc := trimUTF8Bytes(readStr(elem, "body", spec.Body), maxBodyBytes, jsonMapTruncMarker)
	item := NormalizedItem{
		ItemID:        itemID,
		ThreadKey:     threadKey,
		Timestamp:     readStr(elem, "timestamp", spec.Timestamp),
		Sender:        readStr(elem, "sender", spec.Sender),
		SubjectOrRoom: readStr(elem, "subject_or_room", spec.SubjectOrRoom),
		Permalink:     readStr(elem, "permalink", spec.Permalink),
		Body:          body,
		BodyTruncated: bodyTrunc,
	}
	if spec.Participants != "" {
		if v, ok := EvalJSONPointer(elem, spec.Participants); ok {
			item.AuthenticatedParticipants = stringSliceFromJSONVal(v)
		}
	}
	if spec.Mentions != "" {
		if v, ok := EvalJSONPointer(elem, spec.Mentions); ok {
			item.Mentions = stringSliceFromJSONVal(v)
			item.IsMention = len(item.Mentions) > 0
		}
	}
	if spec.IsDirect != "" {
		if v, ok := EvalJSONPointer(elem, spec.IsDirect); ok {
			item.IsDirect = boolFromJSONVal(v)
		}
	}
	if spec.IsAutomated != "" {
		if v, ok := EvalJSONPointer(elem, spec.IsAutomated); ok {
			item.IsAutomated = boolFromJSONVal(v)
		}
	}
	if spec.HasSchedule != "" {
		if v, ok := EvalJSONPointer(elem, spec.HasSchedule); ok {
			item.HasSchedule = boolFromJSONVal(v)
		}
	}
	if len(spec.MetaPointers) > 0 {
		for mk, mPtr := range spec.MetaPointers {
			mk = strings.TrimSpace(mk)
			if mk == "" {
				continue
			}
			if v, ok := EvalJSONPointer(elem, mPtr); ok {
				ms := strings.TrimSpace(StringifyJSONValue(v))
				if tfs := spec.Transforms["meta."+mk]; len(tfs) > 0 {
					ms = applyTransforms(ms, tfs)
				}
				if ms != "" {
					if item.Meta == nil {
						item.Meta = make(map[string]string, len(spec.MetaPointers))
					}
					item.Meta[mk] = ms
				}
			}
		}
	}
	out := []NormalizedItem{item}
	if spec.ChildItems != nil && spec.ChildItems.Pointer != "" {
		if cv, ok := EvalJSONPointer(elem, spec.ChildItems.Pointer); ok {
			if arr, isArr := cv.([]interface{}); isArr {
				cidPtr := spec.ChildItems.ItemID
				if cidPtr == "" {
					cidPtr = "/id"
				}
				for _, ch := range arr {
					cidRaw := ""
					if v, ok := EvalJSONPointer(ch, cidPtr); ok {
						cidRaw = strings.TrimSpace(StringifyJSONValue(v))
					}
					cid := BoundIdentifier(cidRaw, 128)
					if cid == "" {
						continue
					}
					child := NormalizedItem{
						ItemID:                    cid,
						ThreadKey:                 item.ThreadKey,
						SubjectOrRoom:             item.SubjectOrRoom,
						Permalink:                 item.Permalink,
						AuthenticatedParticipants: append([]string(nil), item.AuthenticatedParticipants...),
					}
					if spec.ChildItems.Timestamp != "" {
						if v, ok := EvalJSONPointer(ch, spec.ChildItems.Timestamp); ok {
							child.Timestamp = applyTransforms(strings.TrimSpace(StringifyJSONValue(v)), spec.Transforms["timestamp"])
						}
					}
					if spec.ChildItems.Sender != "" {
						if v, ok := EvalJSONPointer(ch, spec.ChildItems.Sender); ok {
							child.Sender = strings.TrimSpace(StringifyJSONValue(v))
						}
					}
					if spec.ChildItems.Body != "" {
						if v, ok := EvalJSONPointer(ch, spec.ChildItems.Body); ok {
							cBody, cTrunc := trimUTF8Bytes(strings.TrimSpace(StringifyJSONValue(v)), maxBodyBytes, jsonMapTruncMarker)
							child.Body = cBody
							child.BodyTruncated = cTrunc
						}
					}
					out = append(out, child)
				}
			}
		}
	}
	return out
}

func parsePlainJSONPointer(ptr string) ([]string, bool) {
	if !strings.HasPrefix(ptr, "/") || strings.HasPrefix(ptr, "const:") || strings.HasPrefix(ptr, "template:") {
		return nil, false
	}
	parts := strings.Split(ptr[1:], "/")
	out := make([]string, 0, len(parts))
	for _, rawSeg := range parts {
		seg := strings.ReplaceAll(rawSeg, "~1", "/")
		seg = strings.ReplaceAll(seg, "~0", "~")
		if seg == "" {
			return nil, false
		}
		if _, err := strconv.Atoi(seg); err == nil {
			return nil, false
		}
		out = append(out, seg)
	}
	return out, len(out) > 0
}

func jsonPathsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func jsonPathIsStrictPrefix(prefix, target []string) bool {
	if len(prefix) == 0 || len(prefix) >= len(target) {
		return false
	}
	for i := range prefix {
		if prefix[i] != target[i] {
			return false
		}
	}
	return true
}

func canStreamJSONMap(spec JSONMapSpec) bool {
	if spec.ChildItems != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(spec.Format), "ndjson") {
		return true
	}
	if spec.ItemsPointer == "" {
		return spec.NextCursorPointer == "" && spec.NextPagePointer == ""
	}
	itemPath, ok := parsePlainJSONPointer(spec.ItemsPointer)
	if !ok {
		return false
	}
	if spec.NextCursorPointer != "" {
		cursorPath, cOK := parsePlainJSONPointer(spec.NextCursorPointer)
		if !cOK || jsonPathsEqual(itemPath, cursorPath) || jsonPathIsStrictPrefix(itemPath, cursorPath) || jsonPathIsStrictPrefix(cursorPath, itemPath) {
			return false
		}
	}
	if spec.NextPagePointer != "" {
		pagePath, pOK := parsePlainJSONPointer(spec.NextPagePointer)
		if !pOK || jsonPathsEqual(itemPath, pagePath) || jsonPathIsStrictPrefix(itemPath, pagePath) || jsonPathIsStrictPrefix(pagePath, itemPath) {
			return false
		}
	}
	return true
}

func decodeRestOfJSONObject(dec *json.Decoder) (map[string]interface{}, error) {
	obj := make(map[string]interface{})
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected JSON object key string")
		}
		var val interface{}
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		obj[key] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return obj, nil
}

func streamJSONObjectFields(
	dec *json.Decoder,
	curPath, itemPath, cursorPath, pagePath []string,
	onItem func(interface{}),
	onCursor func(string),
	onPage func(string),
) error {
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("expected JSON object key string")
		}
		nextPath := make([]string, len(curPath)+1)
		copy(nextPath, curPath)
		nextPath[len(curPath)] = key

		switch {
		case jsonPathsEqual(nextPath, itemPath):
			tok, tErr := dec.Token()
			if tErr != nil {
				return tErr
			}
			if tok == nil {
				continue
			}
			d, isDelim := tok.(json.Delim)
			if !isDelim {
				continue
			}
			switch d {
			case '[':
				for dec.More() {
					var elem interface{}
					if dErr := dec.Decode(&elem); dErr != nil {
						return dErr
					}
					onItem(elem)
				}
				if _, cErr := dec.Token(); cErr != nil {
					return cErr
				}
			case '{':
				m, mErr := decodeRestOfJSONObject(dec)
				if mErr != nil {
					return mErr
				}
				onItem(m)
			default:
				return fmt.Errorf("unexpected JSON delimiter %q at items pointer", d)
			}
		case len(cursorPath) > 0 && jsonPathsEqual(nextPath, cursorPath):
			var v interface{}
			if dErr := dec.Decode(&v); dErr != nil {
				return dErr
			}
			if v != nil {
				onCursor(strings.TrimSpace(StringifyJSONValue(v)))
			}
		case len(pagePath) > 0 && jsonPathsEqual(nextPath, pagePath):
			var v interface{}
			if dErr := dec.Decode(&v); dErr != nil {
				return dErr
			}
			if v != nil {
				onPage(strings.TrimSpace(StringifyJSONValue(v)))
			}
		case jsonPathIsStrictPrefix(nextPath, itemPath) ||
			jsonPathIsStrictPrefix(nextPath, cursorPath) ||
			jsonPathIsStrictPrefix(nextPath, pagePath):
			tok, tErr := dec.Token()
			if tErr != nil {
				return tErr
			}
			if tok == nil {
				continue
			}
			if d, isDelim := tok.(json.Delim); isDelim {
				if d == '{' {
					if rErr := streamJSONObjectFields(dec, nextPath, itemPath, cursorPath, pagePath, onItem, onCursor, onPage); rErr != nil {
						return rErr
					}
				} else if d == '[' {
					if sErr := skipJSONCompositeRest(dec, d); sErr != nil {
						return sErr
					}
				}
			}
		default:
			if sErr := skipJSONValue(dec); sErr != nil {
				return sErr
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	return nil
}

// MapCLIOutputStream streams raw JSON (top-level array, object-wrapped plain ItemsPointer with optional
// cursors, or NDJSON) into NormalizedItems while capping each item body at maxBodyBytes.
func MapCLIOutputStream(r io.Reader, spec JSONMapSpec, maxBodyBytes int) ([]NormalizedItem, string, string, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()

	var (
		out        []NormalizedItem
		nextCursor string
		nextPage   string
	)
	appendNDJSON := func(obj interface{}) {
		if spec.ItemID != "" {
			if v, ok := EvalJSONPointer(obj, spec.ItemID); !ok || strings.TrimSpace(StringifyJSONValue(v)) == "" {
				return
			}
		}
		out = append(out, mapSingleRawItem(obj, spec, maxBodyBytes)...)
	}

	if strings.EqualFold(strings.TrimSpace(spec.Format), "ndjson") {
		for {
			var obj interface{}
			err := dec.Decode(&obj)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, "", "", fmt.Errorf("invalid NDJSON line: %w", err)
			}
			appendNDJSON(obj)
		}
		return out, "", "", nil
	}

	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, "", "", nil
		}
		return nil, "", "", fmt.Errorf("decode JSON stream: %w", err)
	}
	if tok == nil {
		return nil, "", "", nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil, "", "", nil
	}

	switch d {
	case '[':
		if spec.ItemsPointer != "" {
			if sErr := skipJSONCompositeRest(dec, d); sErr != nil {
				return nil, "", "", sErr
			}
			return nil, "", "", nil
		}
		for dec.More() {
			var elem interface{}
			if dErr := dec.Decode(&elem); dErr != nil {
				return nil, "", "", fmt.Errorf("decode JSON array item: %w", dErr)
			}
			out = append(out, mapSingleRawItem(elem, spec, maxBodyBytes)...)
		}
		if _, cErr := dec.Token(); cErr != nil {
			return nil, "", "", cErr
		}
		return out, "", "", nil

	case '{':
		if spec.ItemsPointer != "" {
			itemPath, ok := parsePlainJSONPointer(spec.ItemsPointer)
			if !ok {
				return nil, "", "", fmt.Errorf("unsupported streaming items_pointer %q", spec.ItemsPointer)
			}
			var cursorPath, pagePath []string
			if spec.NextCursorPointer != "" {
				cursorPath, _ = parsePlainJSONPointer(spec.NextCursorPointer)
			}
			if spec.NextPagePointer != "" {
				pagePath, _ = parsePlainJSONPointer(spec.NextPagePointer)
			}
			err := streamJSONObjectFields(dec, nil, itemPath, cursorPath, pagePath,
				func(elem interface{}) {
					out = append(out, mapSingleRawItem(elem, spec, maxBodyBytes)...)
				},
				func(cur string) { nextCursor = cur },
				func(pg string) { nextPage = pg },
			)
			if err != nil {
				return nil, "", "", err
			}
			return out, nextCursor, nextPage, nil
		}

		firstObj, fErr := decodeRestOfJSONObject(dec)
		if fErr != nil {
			return nil, "", "", fErr
		}
		var secondObj interface{}
		sErr := dec.Decode(&secondObj)
		if errors.Is(sErr, io.EOF) {
			return mapSingleRawItem(firstObj, spec, maxBodyBytes), "", "", nil
		}
		if sErr != nil {
			return nil, "", "", fmt.Errorf("invalid NDJSON line: %w", sErr)
		}
		appendNDJSON(firstObj)
		appendNDJSON(secondObj)
		for {
			var obj interface{}
			nErr := dec.Decode(&obj)
			if errors.Is(nErr, io.EOF) {
				break
			}
			if nErr != nil {
				return nil, "", "", fmt.Errorf("invalid NDJSON line: %w", nErr)
			}
			appendNDJSON(obj)
		}
		return out, "", "", nil

	default:
		return nil, "", "", fmt.Errorf("unexpected JSON root delimiter %q", d)
	}
}

// MapCLIOutput maps raw JSON (object/array) or NDJSON bytes into NormalizedItems + pagination cursors using JSONMapSpec.
func MapCLIOutput(raw []byte, spec JSONMapSpec) ([]NormalizedItem, string, string, error) {
	return MapCLIOutputWithLimit(raw, spec, JSONMapThreadPerItemBodyMax)
}

// MapCLIOutputWithLimit maps raw JSON (object/array) or NDJSON bytes into NormalizedItems while capping
// each item and child-item body at maxBodyBytes (<= 0 disables truncation).
func MapCLIOutputWithLimit(raw []byte, spec JSONMapSpec, maxBodyBytes int) ([]NormalizedItem, string, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) {
		return nil, "", "", nil
	}

	var rawItems []interface{}
	nextCursor := ""
	nextPage := ""

	isNDJSON := strings.EqualFold(strings.TrimSpace(spec.Format), "ndjson")
	if !isNDJSON {
		var root interface{}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&root); err == nil {
			// Check if there is trailing data (indicating NDJSON stream without explicit format="ndjson")
			var extra interface{}
			if dec.Decode(&extra) != io.EOF {
				isNDJSON = true
			} else {
				if spec.NextCursorPointer != "" {
					if v, ok := EvalJSONPointer(root, spec.NextCursorPointer); ok {
						nextCursor = strings.TrimSpace(StringifyJSONValue(v))
					}
				}
				if spec.NextPagePointer != "" {
					if v, ok := EvalJSONPointer(root, spec.NextPagePointer); ok {
						nextPage = strings.TrimSpace(StringifyJSONValue(v))
					}
				}
				targetNode := root
				if spec.ItemsPointer != "" {
					if sub, ok := EvalJSONPointer(root, spec.ItemsPointer); ok {
						targetNode = sub
					} else {
						targetNode = nil
					}
				}
				switch arr := targetNode.(type) {
				case []interface{}:
					rawItems = arr
				case map[string]interface{}:
					rawItems = []interface{}{arr}
				}
			}
		} else {
			isNDJSON = true
		}
	}

	if isNDJSON {
		scanner := bufio.NewScanner(bytes.NewReader(trimmed))
		scanner.Buffer(make([]byte, 64*1024), 1024*1024) // 1 MiB max line
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var obj interface{}
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			if err := dec.Decode(&obj); err != nil {
				return nil, "", "", fmt.Errorf("invalid NDJSON line: %w", err)
			}
			// Skip Gerrit-style stats footer objects without item_id when item_id pointer is set
			if spec.ItemID != "" {
				if v, ok := EvalJSONPointer(obj, spec.ItemID); !ok || strings.TrimSpace(StringifyJSONValue(v)) == "" {
					continue
				}
			}
			rawItems = append(rawItems, obj)
		}
		if err := scanner.Err(); err != nil {
			return nil, "", "", fmt.Errorf("scan NDJSON output: %w", err)
		}
	}

	var out []NormalizedItem
	for _, elem := range rawItems {
		out = append(out, mapSingleRawItem(elem, spec, maxBodyBytes)...)
	}
	return out, nextCursor, nextPage, nil
}

// RunJSONMapDriverStdio implements `hq connector-driver jsonmap` (`hq-connector-protocol/v1` over stdin/stdout).
func RunJSONMapDriverStdio(ctx context.Context, vaultDir string, r io.Reader, w io.Writer) error {
	var req ProtocolRequest
	dec := json.NewDecoder(io.LimitReader(r, 1024*1024))
	if err := dec.Decode(&req); err != nil {
		return writeProtocolError(w, "permanent", "invalid protocol/v1 request JSON: "+err.Error())
	}
	rc, err := Resolve(vaultDir, req.Connector)
	if err != nil {
		return writeProtocolError(w, "permanent", err.Error())
	}
	resp, err := evalJSONMapConnector(ctx, vaultDir, rc, req, false)
	if err != nil {
		return writeProtocolError(w, classifyErrCode(err), err.Error())
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}

func writeProtocolError(w io.Writer, code, msg string) error {
	resp := ProtocolResponse{
		ProtocolVersion: ProtocolVersionV1,
		OK:              false,
		Error:           &ProtocolError{Code: code, Message: msg},
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}
