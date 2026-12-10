package openplatform_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/httpapi"
)

func TestApplicationMetadataConditionalETagAndNoStoreBoundary(t *testing.T) {
	x := setup(t)
	s := x.s
	app := approve(t, s, apply(t, s, dev, "etag-app", []string{"profile"}, "public"), []string{"profile"}, 100)

	h := httpapi.Handler{
		Service: s,
		Authenticate: func(r *http.Request) (op.Principal, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer dev":
				return dev, nil
			case "Bearer admin":
				return admin, nil
			default:
				return op.Principal{}, op.ErrUnauthenticated
			}
		},
	}

	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/apps/"+app.ID, nil)
	req1.Header.Set("Authorization", "Bearer dev")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", w1.Code, w1.Body.String())
	}
	if cc := w1.Header().Get("Cache-Control"); cc != "private, no-cache" {
		t.Fatalf("expected private, no-cache, got %q", cc)
	}
	etag := w1.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/apps/"+app.ID, nil)
	req2.Header.Set("Authorization", "Bearer dev")
	req2.Header.Set("If-None-Match", etag)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusNotModified || w2.Body.Len() != 0 {
		t.Fatalf("expected 304 empty body, got %d len=%d", w2.Code, w2.Body.Len())
	}

	// Admin endpoint conditional ETag also short-circuits 304 and invalidates on review mutation.
	adm1 := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/admin/apps/"+app.ID, nil)
	adm1.Header.Set("Authorization", "Bearer admin")
	aw1 := httptest.NewRecorder()
	h.ServeHTTP(aw1, adm1)
	if aw1.Code != http.StatusOK || aw1.Header().Get("ETag") == "" {
		t.Fatalf("expected admin 200 with ETag, got %d etag=%q", aw1.Code, aw1.Header().Get("ETag"))
	}
	admETag := aw1.Header().Get("ETag")

	adm2 := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/admin/apps/"+app.ID, nil)
	adm2.Header.Set("Authorization", "Bearer admin")
	adm2.Header.Set("If-None-Match", admETag)
	aw2 := httptest.NewRecorder()
	h.ServeHTTP(aw2, adm2)
	if aw2.Code != http.StatusNotModified {
		t.Fatalf("expected admin 304, got %d", aw2.Code)
	}

	if _, err := s.Review(ctx, admin, app.ID, "suspend-etag", op.ReviewInput{Revision: app.Revision, Decision: "suspend", ApprovedScopes: []string{}}); err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/apps/"+app.ID, nil)
	req3.Header.Set("Authorization", "Bearer dev")
	req3.Header.Set("If-None-Match", etag)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK || w3.Header().Get("ETag") == etag {
		t.Fatalf("expected 200 with updated ETag after state change, got %d etag=%q", w3.Code, w3.Header().Get("ETag"))
	}
}
