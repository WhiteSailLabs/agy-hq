package routing

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// RateCard defines API-equivalent USD rates per 1M tokens (input, cacheRead, output).
type RateCard struct {
	Input     float64 `json:"input"`
	CacheRead float64 `json:"cacheRead"`
	Output    float64 `json:"output"`
}

// PricingResolver layers optional Vault-configured rate-card overrides (`obs.pricing` in
// `<vault>/config.yaml`) over the built-in public list-price table in ParsedModel.RatesPerMillion.
type PricingResolver struct {
	exact      map[string]RateCard
	prefixKeys []string
}

// ParseVaultPricingContent parses the optional `obs.pricing:` map from `<vault>/config.yaml`.
// Supports both indented block form:
//
//	obs:
//	  pricing:
//	    acme-deep-v2:
//	      input: 8.00
//	      cache_read: 0.20
//	      output: 40.00
//
// and inline flow-map form:
//
//	obs:
//	  pricing:
//	    auto: {input: 2.00, cache_read: 0.20, output: 12.00}
func ParseVaultPricingContent(content string) map[string]RateCard {
	out := make(map[string]RateCard)
	lines := yamlmini.Lines(content)

	inObs := false
	inPricing := false
	pricingIndent := -1
	curModel := ""
	curModelIndent := -1
	var curCard RateCard
	curHasField := false

	flushCur := func() {
		if curModel != "" && curHasField {
			out[curModel] = curCard
		}
		curModel = ""
		curModelIndent = -1
		curCard = RateCard{}
		curHasField = false
	}

	assignRateField := func(card *RateCard, k, rawVal string) bool {
		v, err := strconv.ParseFloat(strings.TrimSpace(yamlmini.UnquoteScalar(rawVal)), 64)
		if err != nil || v < 0 {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "input", "in", "input_per_m":
			card.Input = v
			return true
		case "cache_read", "cache", "cache_per_m":
			card.CacheRead = v
			return true
		case "output", "out", "output_per_m":
			card.Output = v
			return true
		default:
			return false
		}
	}

	parseInlineRateMap := func(raw string) (RateCard, bool) {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
			return RateCard{}, false
		}
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if inner == "" {
			return RateCard{}, false
		}
		var rc RateCard
		anySet := false
		for _, part := range strings.Split(inner, ",") {
			fk, fv, ok := yamlmini.SplitKV(strings.TrimSpace(part))
			if !ok {
				continue
			}
			if assignRateField(&rc, fk, fv) {
				anySet = true
			}
		}
		return rc, anySet
	}

	for _, rawLine := range lines {
		clean := yamlmini.StripComment(rawLine)
		if clean == "" {
			continue
		}
		ind := yamlmini.LeadingIndent(rawLine)
		if ind == 0 {
			flushCur()
			inPricing = false
			pricingIndent = -1
			k, _, ok := yamlmini.SplitKV(clean)
			inObs = ok && strings.EqualFold(k, "obs")
			continue
		}
		if !inObs {
			continue
		}
		if !inPricing {
			k, _, ok := yamlmini.SplitKV(clean)
			if ok && strings.EqualFold(k, "pricing") {
				inPricing = true
				pricingIndent = ind
			}
			continue
		}
		if ind <= pricingIndent {
			flushCur()
			inPricing = false
			pricingIndent = -1
			continue
		}

		// Inside obs.pricing:
		if curModel != "" && ind > curModelIndent {
			fk, fv, ok := yamlmini.SplitKV(clean)
			if ok && assignRateField(&curCard, fk, fv) {
				curHasField = true
			}
			continue
		}

		flushCur()
		mk, mv, ok := yamlmini.SplitKV(clean)
		if !ok {
			continue
		}
		normKey := strings.ToLower(strings.TrimSpace(yamlmini.UnquoteScalar(mk)))
		if normKey == "" {
			continue
		}
		if mv != "" {
			if rc, okInline := parseInlineRateMap(mv); okInline {
				out[normKey] = rc
			}
			continue
		}
		curModel = normKey
		curModelIndent = ind
	}
	flushCur()
	return out
}

// LoadVaultPricing reads optional `obs.pricing:` overrides from `<vaultDir>/config.yaml`.
func LoadVaultPricing(vaultDir string) (map[string]RateCard, bool) {
	if strings.TrimSpace(vaultDir) == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return nil, false
	}
	cards := ParseVaultPricingContent(string(data))
	return cards, len(cards) > 0
}

// NewPricingResolver constructs a zero-I/O PricingResolver backed by `<vaultDir>/config.yaml`
// overrides (returning nil when no overrides are configured).
func NewPricingResolver(vaultDir string) *PricingResolver {
	cards, ok := LoadVaultPricing(vaultDir)
	if !ok {
		return nil
	}
	return NewPricingResolverFromMap(cards)
}

// NewPricingResolverFromMap builds a PricingResolver directly from a normalized rate-card map.
func NewPricingResolverFromMap(cards map[string]RateCard) *PricingResolver {
	if len(cards) == 0 {
		return nil
	}
	exact := make(map[string]RateCard, len(cards))
	keys := make([]string, 0, len(cards))
	for rawKey, rc := range cards {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		if k == "" {
			continue
		}
		exact[k] = rc
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return &PricingResolver{
		exact:      exact,
		prefixKeys: keys,
	}
}

// Lookup resolves a Vault-configured RateCard for rawModel using:
// 1) exact normalized model ID match,
// 2) depth-stripped stem match (e.g. "acme-deep-v2" matches "acme-deep-v2-high"),
// 3) longest hyphen/underscore boundary prefix match.
func (r *PricingResolver) Lookup(rawModel string) (RateCard, bool) {
	if r == nil || len(r.exact) == 0 {
		return RateCard{}, false
	}
	norm := ParseModelID(rawModel).Normalized
	if norm == "" {
		return RateCard{}, false
	}
	if rc, ok := r.exact[norm]; ok {
		return rc, true
	}
	if stem := stripKnownDepthSuffix(norm); stem != "" && stem != norm {
		if rc, ok := r.exact[stem]; ok {
			return rc, true
		}
	}
	for _, k := range r.prefixKeys {
		if strings.HasPrefix(norm, k+"-") || strings.HasPrefix(norm, k+"_") {
			return r.exact[k], true
		}
	}
	return RateCard{}, false
}

// RatesPerMillion returns API-equivalent USD rates per 1M tokens (input, cacheRead, output),
// preferring Vault overrides over built-in public list prices.
func (r *PricingResolver) RatesPerMillion(rawModel, normalizedFallbackTier string) (inPerM, cachePerM, outPerM float64) {
	if rc, ok := r.Lookup(rawModel); ok {
		return rc.Input, rc.CacheRead, rc.Output
	}
	return ParseModelID(rawModel).RatesPerMillion(normalizedFallbackTier)
}
