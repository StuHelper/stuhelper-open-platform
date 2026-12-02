package openplatform_test

import (
	"encoding/json"
	"errors"
	"fmt"
	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/httpapi"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestApplicationReviewPolicyMatchesDecisionAndPreservesExactSeconds(t *testing.T) {
	t.Run("approval policy contract", func(t *testing.T) {
		var doc openAPIDoc
		if err := json.Unmarshal(op.OpenAPI(), &doc); err != nil {
			t.Fatal(err)
		}
		for schemaName, want := range map[string]float64{"Policy": 0, "ApprovalPolicy": 1} {
			properties, _ := doc.Components.Schemas[schemaName]["properties"].(map[string]any)
			dailyQuota, _ := properties["daily_quota"].(map[string]any)
			if dailyQuota["minimum"] != want {
				t.Errorf("%s daily quota minimum = %v, want %.0f", schemaName, dailyQuota["minimum"], want)
			}
		}
	})

	x := setup(t)
	app := apply(t, x.s, dev, "review-test", []string{"profile"}, "public")
	h := httpapi.Handler{Service: x.s, Authenticate: func(*http.Request) (op.Principal, error) {
		return admin, nil
	}}
	review := func(key, payload string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/open-platform/admin/apps/"+app.ID+"/review", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != wantStatus {
			t.Fatalf("review %s: got status %d, want %d", key, w.Code, wantStatus)
		}
		return w
	}
	review("zero-quota", fmt.Sprintf(`{"decision":"approve","revision":%d,"approved_scopes":["profile"],"policy":{"grant_seconds":637,"token_seconds":71,"daily_quota":0},"note":""}`, app.Revision), http.StatusBadRequest)
	review("no-policy", fmt.Sprintf(`{"decision":"approve","revision":%d,"approved_scopes":["profile"],"note":""}`, app.Revision), http.StatusBadRequest)
	review("token-longer-than-grant", fmt.Sprintf(`{"decision":"approve","revision":%d,"approved_scopes":["profile"],"policy":{"grant_seconds":71,"token_seconds":637,"daily_quota":1},"note":""}`, app.Revision), http.StatusBadRequest)
	review("policy-not-applicable", fmt.Sprintf(`{"decision":"changes_requested","revision":%d,"approved_scopes":[],"policy":{"grant_seconds":637,"token_seconds":71,"daily_quota":1},"note":"Clarify data usage"}`, app.Revision), http.StatusBadRequest)
	review("scopes-not-applicable", fmt.Sprintf(`{"decision":"suspend","revision":%d,"approved_scopes":["profile"],"note":"Suspended"}`, app.Revision), http.StatusBadRequest)

	originalPayload := fmt.Sprintf(`{"decision":"approve","revision":%d,"approved_scopes":["profile"],"policy":{"grant_seconds":637,"token_seconds":71,"daily_quota":1},"note":"Approved"}`, app.Revision)
	response := review("approval", originalPayload, http.StatusOK)
	if replay := review("approval", originalPayload, http.StatusOK); replay.Body.String() != response.Body.String() {
		t.Fatal("replaying the approved request changed its result")
	}
	review("approval", strings.Replace(originalPayload, `"daily_quota":1`, `"daily_quota":2`, 1), http.StatusConflict)
	current, err := x.s.AdminApplication(ctx, admin, app.ID)
	want := op.Policy{GrantSeconds: 637, TokenSeconds: 71, DailyQuota: 1}
	if err != nil || current.Revision != app.Revision+1 || current.Policy != want {
		t.Fatalf("approval must preserve second-level expiry and exact quota: %+v, err=%v", current.Policy, err)
	}
	review("rereview", fmt.Sprintf(`{"decision":"approve","revision":%d,"approved_scopes":["profile"],"policy":{"grant_seconds":637,"token_seconds":71,"daily_quota":1},"note":"Updated note"}`, current.Revision), http.StatusOK)
	current, err = x.s.AdminApplication(ctx, admin, app.ID)
	if err != nil || current.Revision != app.Revision+2 || current.Policy != want || current.Note != "Updated note" {
		t.Fatalf("reviewing the same policy with a new note changed the fields: %+v, err=%v", current, err)
	}
	review("suspension", fmt.Sprintf(`{"decision":"suspend","revision":%d,"approved_scopes":[],"note":"Suspended"}`, current.Revision), http.StatusOK)
	suspended, err := x.s.AdminApplication(ctx, admin, app.ID)
	if err != nil || suspended.State != "suspended" || suspended.Revision != app.Revision+3 || suspended.Policy != want {
		t.Fatalf("suspension must not replace the last reviewed policy: %+v, err=%v", suspended, err)
	}
}

func TestAdminApplicationFilteringOrderingAndDetailStats(t *testing.T) {
	x := setup(t)
	s := x.s
	devTwo := op.Principal{Owner: "developer-two"}

	createdT1 := time.Unix(x.clock.Load(), 0).UTC()
	app1 := apply(t, s, dev, "app-1", []string{"profile", "student_status"}, "public")

	x.clock.Add(10)
	app2 := apply(t, s, dev, "app-2", []string{"profile"}, "confidential")
	x.clock.Add(5)
	if _, e := s.Review(ctx, admin, app2.ID, "chg-2", op.ReviewInput{Revision: app2.Revision, Decision: "changes_requested", ApprovedScopes: []string{}, Note: "Clarify callback domain"}); e != nil {
		t.Fatal(e)
	}

	x.clock.Add(10)
	app3 := apply(t, s, devTwo, "app-3", []string{"profile"}, "public")
	x.clock.Add(5)
	app3 = approve(t, s, app3, []string{"profile"}, 100)
	x.clock.Add(5)
	if _, e := s.Review(ctx, admin, app3.ID, "sus-3", op.ReviewInput{Revision: app3.Revision, Decision: "suspend", ApprovedScopes: []string{}, Note: "Suspended for audit"}); e != nil {
		t.Fatal(e)
	}

	x.clock.Add(10)
	app4 := apply(t, s, devTwo, "app-4", []string{"profile"}, "public")

	// Approve app1 last so its updated_at is newest, while created_at stays createdT1.
	x.clock.Add(20)
	reviewAt := time.Unix(x.clock.Load(), 0).UTC()
	app1 = approve(t, s, app1, []string{"profile", "student_status"}, 100)

	// Grant app1 to alice and bob; verify active_grants reflects live valid grants.
	_ = tokenFor(t, s, alice, app1, "g-alice", []string{"profile", "student_status"})
	_ = tokenFor(t, s, bob, app1, "g-bob", []string{"profile"})

	detail, e := s.AdminApplication(ctx, admin, app1.ID)
	if e != nil {
		t.Fatal(e)
	}
	if detail.Owner != dev.Owner || detail.ActiveGrants != 2 || detail.ReviewedBy != admin.Owner || detail.ReviewedAt == nil || !detail.ReviewedAt.Equal(reviewAt) || !detail.CreatedAt.Equal(createdT1) || !detail.UpdatedAt.Equal(reviewAt) {
		t.Fatalf("unexpected admin application detail: %+v", detail)
	}
	pendingDetail, e := s.AdminApplication(ctx, admin, app4.ID)
	if e != nil {
		t.Fatal(e)
	}
	if pendingDetail.Owner != devTwo.Owner || pendingDetail.ReviewedBy != "" || pendingDetail.ReviewedAt != nil || pendingDetail.ActiveGrants != 0 {
		t.Fatalf("unexpected unreviewed admin application detail: %+v", pendingDetail)
	}

	// Revoking bob's grant reduces active_grants to 1 immediately.
	bobGrants, e := s.ListGrants(ctx, bob, "", "", 10)
	if e != nil || len(bobGrants.Items) != 1 {
		t.Fatal(bobGrants, e)
	}
	if _, e = s.Revoke(ctx, bob, bobGrants.Items[0].ID, "rev-bob", op.RevokeInput{Revision: bobGrants.Items[0].Revision, Scopes: []string{"profile"}}); e != nil {
		t.Fatal(e)
	}
	detailAfterRevoke, e := s.AdminApplication(ctx, admin, app1.ID)
	if e != nil || detailAfterRevoke.ActiveGrants != 1 {
		t.Fatalf("expected active_grants=1 after bob revoked, got %+v err=%v", detailAfterRevoke, e)
	}

	// Authorization boundaries for non-admin and unauthenticated callers.
	if _, e = s.AdminApplications(ctx, dev, op.AdminAppFilter{}); !errors.Is(e, op.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for developer listing admin apps, got %v", e)
	}
	if _, e = s.AdminApplication(ctx, dev, app1.ID); !errors.Is(e, op.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for developer reading admin app detail, got %v", e)
	}
	if _, e = s.AdminApplication(ctx, admin, "missing-app-id"); !errors.Is(e, op.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing admin app, got %v", e)
	}

	// Verify HTTP pagination (updated_at DESC, id DESC), state & owner filters, and detail endpoint.
	h := httpapi.Handler{Service: s, Authenticate: func(r *http.Request) (op.Principal, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer admin":
			return admin, nil
		case "Bearer dev":
			return dev, nil
		default:
			return op.Principal{}, op.ErrUnauthenticated
		}
	}}
	call := func(path, auth string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform"+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != wantStatus {
			t.Fatalf("GET %s: got %d want %d: %s", path, w.Code, wantStatus, w.Body.String())
		}
		return w
	}

	call("/admin/apps", "", http.StatusUnauthorized)
	call("/admin/apps", "Bearer dev", http.StatusForbidden)
	call("/admin/apps/"+app1.ID, "Bearer dev", http.StatusForbidden)
	call("/admin/apps?state=invalid", "Bearer admin", http.StatusBadRequest)
	call("/admin/apps?after=bad-cursor", "Bearer admin", http.StatusBadRequest)
	call("/admin/apps?unknown=1", "Bearer admin", http.StatusBadRequest)

	var all []op.AdminApplication
	after := ""
	for {
		q := "/admin/apps?limit=2"
		if after != "" {
			q += "&after=" + after
		}
		w := call(q, "Bearer admin", http.StatusOK)
		var p op.Page[op.AdminApplication]
		if e = json.Unmarshal(w.Body.Bytes(), &p); e != nil {
			t.Fatal(e)
		}
		all = append(all, p.Items...)
		if p.Next == "" {
			break
		}
		after = p.Next
	}
	wantOrder := []string{app1.ID, app4.ID, app3.ID, app2.ID}
	if len(all) != 4 {
		t.Fatalf("expected 4 apps, got %d", len(all))
	}
	for i, wantID := range wantOrder {
		if all[i].ID != wantID {
			t.Fatalf("order[%d] = %s, want %s (all=%+v)", i, all[i].ID, wantID, all)
		}
	}

	// Filter by state and owner.
	var pendingPage op.Page[op.AdminApplication]
	if e = json.Unmarshal(call("/admin/apps?state=pending", "Bearer admin", http.StatusOK).Body.Bytes(), &pendingPage); e != nil || len(pendingPage.Items) != 1 || pendingPage.Items[0].ID != app4.ID || pendingPage.Items[0].Owner != devTwo.Owner {
		t.Fatalf("unexpected pending filter result: %+v err=%v", pendingPage, e)
	}
	var ownerPage op.Page[op.AdminApplication]
	if e = json.Unmarshal(call("/admin/apps?owner=developer", "Bearer admin", http.StatusOK).Body.Bytes(), &ownerPage); e != nil || len(ownerPage.Items) != 2 || ownerPage.Items[0].ID != app1.ID || ownerPage.Items[1].ID != app2.ID {
		t.Fatalf("unexpected owner filter result: %+v err=%v", ownerPage, e)
	}
	var httpDetail op.AdminApplication
	if e = json.Unmarshal(call("/admin/apps/"+app1.ID, "Bearer admin", http.StatusOK).Body.Bytes(), &httpDetail); e != nil || httpDetail.ID != app1.ID || httpDetail.ActiveGrants != 1 || httpDetail.Owner != dev.Owner {
		t.Fatalf("unexpected HTTP admin app detail: %+v err=%v", httpDetail, e)
	}

	// Expiry drops active_grants to 0 without waiting for background Work().
	x.clock.Add(601)
	expiredDetail, e := s.AdminApplication(ctx, admin, app1.ID)
	if e != nil || expiredDetail.ActiveGrants != 0 {
		t.Fatalf("expected active_grants=0 after grant expiry, got %+v err=%v", expiredDetail, e)
	}
}
