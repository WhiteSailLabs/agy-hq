package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
)

const researchCLIUsage = "usage: hq research [--list | --json] <verb-id> [-- <args...>]"

func parseResearchCLIArgs(args []string) (verbID string, verbArgs []string, asJSON bool, listOnly bool, showHelp bool, err error) {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-h" || a == "--help" {
			return "", nil, false, false, true, nil
		}
		if a == "--list" || a == "-l" {
			listOnly = true
			i++
			continue
		}
		if a == "--json" {
			asJSON = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--json=") {
			parsed, pErr := strconv.ParseBool(strings.TrimPrefix(a, "--json="))
			if pErr != nil {
				return "", nil, false, false, false, fmt.Errorf("invalid --json value %q", a)
			}
			asJSON = parsed
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			return "", nil, false, false, false, fmt.Errorf("unknown flag %q before <verb-id>", a)
		}
		break
	}
	if listOnly {
		return "", nil, asJSON, true, false, nil
	}
	if i >= len(args) {
		return "", nil, asJSON, false, false, fmt.Errorf("%s", researchCLIUsage)
	}
	verbID = strings.TrimSpace(args[i])
	if verbID == "" {
		return "", nil, asJSON, false, false, fmt.Errorf("%s", researchCLIUsage)
	}
	if verbID == "list" && i+1 == len(args) {
		return "", nil, asJSON, true, false, nil
	}
	rest := args[i+1:]
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	verbArgs = append([]string(nil), rest...)
	return verbID, verbArgs, asJSON, false, false, nil
}

func runResearchCLI(ctx context.Context, vaultDir, convID string, args []string, stdout, stderr io.Writer) int {
	verbID, verbArgs, asJSON, listOnly, showHelp, err := parseResearchCLIArgs(args)
	if showHelp {
		fmt.Fprintln(stdout, researchCLIUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "hq research: %v\n", err)
		return 2
	}
	if listOnly {
		verbs := extension.ListAvailableReadOnlyCLIVerbs(vaultDir)
		if asJSON {
			writeJSON(stdout, map[string]interface{}{
				"ok":    true,
				"verbs": verbs,
			})
			return 0
		}
		if len(verbs) == 0 {
			fmt.Fprintln(stdout, "No read-only research verbs available.")
			return 0
		}
		for _, v := range verbs {
			fmt.Fprintf(stdout, "%-20s [%s]  hq research %s\n", v.ID, v.Source, v.Usage)
		}
		return 0
	}
	convID = strings.TrimSpace(convID)
	if convID == "" {
		resp := kernel.ResearchRPCResponse{
			OK:        false,
			ErrorCode: "RESEARCH_INVALID_REQUEST",
			Error:     "ANTIGRAVITY_CONVERSATION_ID is required for hq research",
		}
		if asJSON {
			writeJSON(stdout, resp)
		} else {
			fmt.Fprintf(stderr, "hq research failed (%s): %s\n", resp.ErrorCode, resp.Error)
		}
		return 1
	}

	resp, submitErr := kernel.SubmitResearchRequest(ctx, vaultDir, convID, verbID, verbArgs)
	if resp.OK {
		if asJSON {
			writeJSON(stdout, resp)
			return 0
		}
		if strings.HasSuffix(resp.Output, "\n") {
			fmt.Fprint(stdout, resp.Output)
		} else {
			fmt.Fprintln(stdout, resp.Output)
		}
		return 0
	}

	if resp.ErrorCode == "RESEARCH_BROKER_UNAVAILABLE" {
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = "hq daemon is offline; research broker unavailable (proceed using offline Layer A context without BypassSandbox)"
			resp.Error = msg
		}
		if asJSON {
			writeJSON(stdout, resp)
		} else {
			fmt.Fprintf(stdout, "RESEARCH_BROKER_UNAVAILABLE: %s\n", msg)
		}
		return 0
	}

	if resp.ErrorCode == "" && submitErr != nil {
		resp.ErrorCode = "RESEARCH_ERROR"
		resp.Error = submitErr.Error()
	}
	if asJSON {
		writeJSON(stdout, resp)
	} else {
		code := resp.ErrorCode
		if code == "" {
			code = "RESEARCH_ERROR"
		}
		msg := strings.TrimSpace(resp.Error)
		if msg == "" && submitErr != nil {
			msg = submitErr.Error()
		}
		fmt.Fprintf(stderr, "hq research failed (%s): %s\n", code, msg)
	}
	return 1
}

func cmdResearch(vaultDir string, args []string) {
	convID := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID"))
	if convID == "" {
		convID = hostpaths.ResolveConversationID()
	}
	if code := runResearchCLI(context.Background(), vaultDir, convID, args, os.Stdout, os.Stderr); code != 0 {
		exitWithMetrics(code)
	}
}
