package openplatform_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/auditquery"
	"github.com/StuHelper/stuhelper-open-platform/httpapi"
)

func TestAdminApplicationReviewRejectsManualReasonAndAuditsDecision(t *testing.T) {
	x := setup(t)
	app := apply(t, x.s, dev, "auto-audited-app", []string{"profile"}, "public")
	h := httpapi.Handler{Service: x.s, Authenticate: func(*http.Request) (op.Principal, error) {
		return admin, nil
	}}
	path := "/api/v1/open-platform/admin/apps/" + app.ID
	review := func(method, route, key, body string, status int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, route, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		if out.Code != status {
			t.Fatalf("%s %s = %d, want %d, body %s", method, key, out.Code, status, out.Body)
		}
		return out.Body.Bytes()
	}
	request := fmt.Sprintf(`{"decision":"changes_requested","revision":%d,"approved_scopes":[]}`, app.Revision)
	for _, field := range []string{"note", "reason"} {
		obsolete := fmt.Sprintf(`%s,"%s":"obsolete"}`, strings.TrimSuffix(request, "}"), field)
		review(http.MethodPost, path+"/review", field, obsolete, http.StatusBadRequest)
	}
	out := review(http.MethodPost, path+"/review", "decision", request, http.StatusOK)
	if replay := review(http.MethodPost, path+"/review", "decision", request, http.StatusOK); !bytes.Equal(out, replay) {
		t.Fatal("the same review request did not replay its committed result")
	}
	if out := review(http.MethodGet, path, "", "", http.StatusOK); bytes.Contains(out, []byte(`"note"`)) {
		t.Fatal("Admin detail exposed the obsolete review note")
	}
	got, err := x.repo.ReadAudit(ctx, auditquery.Request{
		Scopes: []auditquery.Scope{{School: "*", Group: "*", Module: "open-platform"}},
		Target: app.ID, Action: "application_reviewed", Until: x.s.Now().Add(time.Minute), Limit: 10,
	})
	if err != nil || len(got.Records) != 1 {
		t.Fatalf("one committed review should produce one audit record: %v, %v", got, err)
	}
	row := got.Records[0]
	if row.Actor != admin.Owner || row.Target != app.ID || row.Action != "application_reviewed" || row.Reason != "changes_requested" || !row.CreatedAt.Equal(x.s.Now()) {
		t.Fatalf("audit did not record the actual decision: %+v", row)
	}
}
