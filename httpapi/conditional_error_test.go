package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	op "github.com/StuHelper/stuhelper-open-platform"
)

type failingAppTx struct {
	op.Transaction
	appErr error
}

func (f failingAppTx) Closed(string) (bool, error) { return false, nil }

func (f failingAppTx) AppRevisionMeta(string, string, time.Time) (op.AppRevisionMeta, error) {
	return op.AppRevisionMeta{
		Owner:    "owner-1",
		State:    "active",
		Revision: 3,
	}, nil
}

func (f failingAppTx) App(string) (op.AppRecord, error) {
	return op.AppRecord{}, f.appErr
}

func (f failingAppTx) AdminApp(string, time.Time) (op.AdminApplication, error) {
	return op.AdminApplication{}, f.appErr
}

type failingAppRepo struct {
	op.Repository
	appErr error
}

func (f failingAppRepo) Transaction(_ context.Context, _, _ string, _ bool, run func(op.Transaction) error) error {
	return run(failingAppTx{appErr: f.appErr})
}

func TestConditionalGetPreservesNativeErrorStatusWithoutDirtyETag(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "not_found", err: op.ErrNotFound, wantStatus: http.StatusNotFound},
		{name: "unavailable", err: op.ErrUnavailable, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &op.Service{
				Repo:    failingAppRepo{appErr: tc.err},
				CodeKey: bytes.Repeat([]byte{1}, 32),
				Issuer:  "https://issuer.invalid",
			}
			h := Handler{
				Service: svc,
				Authenticate: func(*http.Request) (op.Principal, error) {
					return op.Principal{Owner: "owner-1", Admin: true}, nil
				},
			}

			for _, path := range []string{"/api/v1/open-platform/apps/app-1", "/api/v1/open-platform/admin/apps/app-1"} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tc.wantStatus {
					t.Fatalf("%s: got status %d, want %d (body=%s)", path, rec.Code, tc.wantStatus, rec.Body.String())
				}
				if rec.Header().Get("ETag") != "" {
					t.Fatalf("%s: unexpected ETag on error response: %v", path, rec.Header())
				}
				if rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s: expected Cache-Control: no-store, got %q", path, rec.Header().Get("Cache-Control"))
				}
			}
		})
	}
}
