package webui

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/findings"
)

func registerFindingsRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	registerCSRFPost(mux, vaultDir, csrfToken, "/api/findings/resolve", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "finding id is required"}
		}
		f, err := findings.MarkFixed(vaultDir, id, "", time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusNotFound, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: fmt.Sprintf("Marked finding %s fixed (%s)", f.ID, f.FixedInCommit),
			Extra:   map[string]interface{}{"finding": f},
		}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/findings/dismiss", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "finding id is required"}
		}
		f, err := findings.Dismiss(vaultDir, id, time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusNotFound, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: fmt.Sprintf("Dismissed finding %s", f.ID),
			Extra:   map[string]interface{}{"finding": f},
		}
	})
}
