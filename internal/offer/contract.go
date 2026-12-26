package offer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/zjshen14/agy-hq/internal/connector"
)

// OfferContractResult describes the pure-computation contract check result for one enabled
// connector's declared offer action (zero subprocess execution).
type OfferContractResult struct {
	Connector string `json:"connector"`
	Action    string `json:"action"`
	Verb      string `json:"verb"`
	OK        bool   `json:"ok"`
	Detail    string `json:"detail"`
}

// AutoResolvableOfferParams is the single source of truth for the CLI verb placeholder parameters
// that StageOffer is guaranteed to populate (or auto-resolve from thread/item context) for `rc`/`action`.
// Keeping this in package offer guarantees doctor/upgrade contract checks stay in lockstep with StageOffer.
func AutoResolvableOfferParams(rc connector.ResolvedConnector, action string) map[string]string {
	params := map[string]string{
		"account":    "primary",
		"thread_key": "thread-contract-probe",
		"thread":     "thread-contract-probe",
		"body":       "contract-probe-body",
	}
	oa, hasAction := rc.Manifest.Capabilities.Offers[action]
	if hasAction {
		for k, kind := range oa.RecipientParams {
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "email":
				params[k] = "alice@example.com"
			case "channel":
				params[k] = "spaces/TEST_CONTRACT_ROOM"
			default:
				params[k] = "probe-recipient"
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(rc.Manifest.ChannelKind), "email") ||
		strings.EqualFold(strings.TrimSpace(rc.ID), "gmail") {
		params["subject"] = "Re: Contract probe"
	}
	return params
}

// ValidateLiveOfferContracts validates every declared offer action across all enabled live connectors
// in vaultDir without invoking any external CLI subprocesses (safe for doctor, daemon start, pack trust,
// and Console state builds).
func ValidateLiveOfferContracts(vaultDir string) []OfferContractResult {
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return []OfferContractResult{{
			Connector: "connectors",
			OK:        false,
			Detail:    fmt.Sprintf("failed to list live connectors: %v", err),
		}}
	}
	var out []OfferContractResult
	for _, rc := range conns {
		if !rc.Instance.IsEnabled() {
			continue
		}
		if len(rc.Manifest.Capabilities.Offers) == 0 {
			continue
		}
		actions := make([]string, 0, len(rc.Manifest.Capabilities.Offers))
		for act := range rc.Manifest.Capabilities.Offers {
			actions = append(actions, act)
		}
		sort.Strings(actions)
		for _, act := range actions {
			oa := rc.Manifest.Capabilities.Offers[act]
			params := AutoResolvableOfferParams(rc, act)
			if vErr := connector.ValidateOfferVerbParams(rc, act, oa.Verb, params); vErr != nil {
				out = append(out, OfferContractResult{
					Connector: rc.ID,
					Action:    act,
					Verb:      oa.Verb,
					OK:        false,
					Detail:    vErr.Error(),
				})
				continue
			}
			out = append(out, OfferContractResult{
				Connector: rc.ID,
				Action:    act,
				Verb:      oa.Verb,
				OK:        true,
				Detail:    "verb placeholders satisfied by StageOffer contract",
			})
		}
	}
	return out
}

// BrokenOfferActions returns a map of "<connector>:<action>" -> error detail for any enabled live
// connector offer action that currently fails live manifest contract validation.
func BrokenOfferActions(vaultDir string) map[string]string {
	results := ValidateLiveOfferContracts(vaultDir)
	var broken map[string]string
	for _, r := range results {
		if r.OK {
			continue
		}
		if broken == nil {
			broken = make(map[string]string)
		}
		key := strings.ToLower(strings.TrimSpace(r.Connector)) + ":" + strings.ToLower(strings.TrimSpace(r.Action))
		broken[key] = r.Detail
	}
	return broken
}
