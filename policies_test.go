package openplatform_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/httpapi"
	"github.com/StuHelper/stuhelper-platform/policy"
)

type stubOpenPlatformPolicyRepo struct {
	policy.Repository
	values map[policy.Target]json.RawMessage
	revs   map[policy.Target]int64
	errs   map[string]error
	err    error
}

func (r *stubOpenPlatformPolicyRepo) Effective(_ context.Context, target policy.Target) (policy.Persisted, error) {
	if r.err != nil {
		return policy.Persisted{}, r.err
	}
	if e := r.errs[target.Key]; e != nil {
		return policy.Persisted{}, e
	}
	if v, ok := r.values[target]; ok {
		rev := r.revs[target]
		if rev <= 0 {
			rev = 1
		}
		return policy.Persisted{Target: target, Revision: policy.Revision{Revision: rev, Value: v}}, nil
	}
	return policy.Persisted{}, policy.ErrNotFound
}

func TestOpenPlatformDynamicPoliciesRateLimitAndStrictNoStore(t *testing.T) {
	reg := policy.NewPlatformRegistry()
	for _, d := range op.PolicyDescriptors() {
		if err := reg.Register(d); err != nil {
			t.Fatalf("register %s: %v", d.Key, err)
		}
	}
	policyRepo := &stubOpenPlatformPolicyRepo{
		values: map[policy.Target]json.RawMessage{},
		revs:   map[policy.Target]int64{},
		errs:   map[string]error{},
	}
	store := policy.NewStore(reg, policyRepo, time.Minute)

	// Reject out-of-range values at write time.
	for _, bad := range []struct {
		key string
		val string
	}{
		{op.PolicyAccessTokenTTLSeconds, `59`},
		{op.PolicyAccessTokenTTLSeconds, `3601`},
		{op.PolicyAppRateLimitRPM, `0`},
		{op.PolicyAppRateLimitRPM, `60001`},
	} {
		if _, err := store.Update(context.Background(), policy.Change{
			Target:         policy.Target{Key: bad.key},
			Actor:          "admin",
			IdempotencyKey: "bad-" + bad.key + "-" + bad.val,
			Reason:         "bounds check",
		}, json.RawMessage(bad.val)); !errors.Is(err, policy.ErrInvalid) {
			t.Fatalf("expected policy.ErrInvalid for %s=%s, got %v", bad.key, bad.val, err)
		}
	}

	x := setup(t)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	x.s.Now = func() time.Time { return now }
	x.s.Policies = store

	// Approve app with legacy TokenSeconds=600 and DailyQuota=100.
	app := apply(t, x.s, dev, "policy-app", []string{"profile"}, "public")
	app, err := x.s.Review(ctx, admin, app.ID, "review-policy-app", op.ReviewInput{
		Revision:       app.Revision,
		Decision:       "approve",
		ApprovedScopes: []string{"profile"},
		Policy:         &op.Policy{GrantSeconds: 86400, TokenSeconds: 600, DailyQuota: 100},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dynamic access_token_ttl_seconds is authoritative: lower to 120s, then raise to 1800s (exceeding legacy 600s).
	policyRepo.values[policy.Target{Key: op.PolicyAccessTokenTTLSeconds}] = json.RawMessage(`120`)
	policyRepo.revs[policy.Target{Key: op.PolicyAccessTokenTTLSeconds}] = 1
	store.Invalidate(op.PolicyAccessTokenTTLSeconds)
	tok1 := tokenFor(t, x.s, alice, app, "ttl-120", []string{"profile"})
	if tok1.ExpiresIn != 120 {
		t.Fatalf("expected ExpiresIn=120 under policy, got %d", tok1.ExpiresIn)
	}

	policyRepo.values[policy.Target{Key: op.PolicyAccessTokenTTLSeconds}] = json.RawMessage(`1800`)
	policyRepo.revs[policy.Target{Key: op.PolicyAccessTokenTTLSeconds}] = 2
	store.Invalidate(op.PolicyAccessTokenTTLSeconds)
	_, code2, verifier2 := consent(t, x.s, alice, app, "ttl-1800", []string{"profile"})
	tok2, err := x.s.Exchange(ctx, op.TokenInput{
		GrantType: "authorization_code", ClientID: app.ID, RedirectURI: app.RedirectURIs[0], Code: code2, Verifier: verifier2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tok2.ExpiresIn != 1800 {
		t.Fatalf("expected ExpiresIn=1800 after raising policy above legacy TokenSeconds, got %d", tok2.ExpiresIn)
	}

	// 2. Dynamic app_rate_limit_rpm=2: 2 reads succeed, 3rd returns 429 rate_limit_exceeded with dynamic Retry-After=30 and no-store.
	policyRepo.values[policy.Target{Key: op.PolicyAppRateLimitRPM}] = json.RawMessage(`2`)
	policyRepo.revs[policy.Target{Key: op.PolicyAppRateLimitRPM}] = 1
	store.Invalidate(op.PolicyAppRateLimitRPM)

	h := httpapi.Handler{
		Service: x.s,
		Authenticate: func(r *http.Request) (op.Principal, error) {
			return alice, nil
		},
	}
	readOnce := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/open-platform/data/profile", nil)
		req.Header.Set("Authorization", "Bearer "+tok2.AccessToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 2; i++ {
		w := readOnce()
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" {
			t.Fatalf("read #%d expected 200 no-store no-etag, got %d cc=%q etag=%q body=%s", i+1, w.Code, w.Header().Get("Cache-Control"), w.Header().Get("ETag"), w.Body.String())
		}
	}
	wLimited := readOnce()
	if wLimited.Code != http.StatusTooManyRequests || wLimited.Header().Get("Retry-After") != "30" || wLimited.Header().Get("Cache-Control") != "no-store" || wLimited.Header().Get("ETag") != "" {
		t.Fatalf("3rd read expected 429 Retry-After:30 no-store, got %d retry=%q cc=%q body=%s", wLimited.Code, wLimited.Header().Get("Retry-After"), wLimited.Header().Get("Cache-Control"), wLimited.Body.String())
	}
	var prob op.Problem
	if err := json.Unmarshal(wLimited.Body.Bytes(), &prob); err != nil || prob.Code != "quota_exceeded" || prob.Reason != "rate_limit_exceeded" {
		t.Fatalf("unexpected 429 problem: %+v err=%v", prob, err)
	}

	// Lowering RPM from 2 to 1 at the same timestamp must preserve consumed state (NO extra allowed read) and update Retry-After to 60.
	policyRepo.values[policy.Target{Key: op.PolicyAppRateLimitRPM}] = json.RawMessage(`1`)
	policyRepo.revs[policy.Target{Key: op.PolicyAppRateLimitRPM}] = 2
	store.Invalidate(op.PolicyAppRateLimitRPM)
	wDropped := readOnce()
	if wDropped.Code != http.StatusTooManyRequests || wDropped.Header().Get("Retry-After") != "60" {
		t.Fatalf("lowering RPM at t0 should remain throttled with Retry-After:60, got %d retry=%q body=%s", wDropped.Code, wDropped.Header().Get("Retry-After"), wDropped.Body.String())
	}

	// Advancing clock by 1 minute refills RPM bucket.
	now = now.Add(time.Minute)
	if w := readOnce(); w.Code != http.StatusOK {
		t.Fatalf("expected read to recover after 1 minute, got %d body=%s", w.Code, w.Body.String())
	}

	// 3. Replaying a consumed authorization code during a TTL policy outage must STILL revoke existing tokens!
	policyRepo.errs[op.PolicyAccessTokenTTLSeconds] = errors.New("ttl policy down")
	store.Invalidate(op.PolicyAccessTokenTTLSeconds)
	if _, err := x.s.Exchange(ctx, op.TokenInput{
		GrantType: "authorization_code", ClientID: app.ID, RedirectURI: app.RedirectURIs[0], Code: code2, Verifier: verifier2,
	}); !errors.Is(err, op.ErrUnauthenticated) {
		t.Fatalf("replayed code under TTL outage expected ErrUnauthenticated, got %v", err)
	}
	now = now.Add(time.Minute)
	if _, _, err := x.s.ReadWithQuota(ctx, tok2.AccessToken, "profile", op.Query{}); !errors.Is(err, op.ErrUnauthenticated) {
		t.Fatalf("token issued by replayed code must be revoked even during TTL outage, got %v", err)
	}

	// 4. Policy store outage fails closed on fresh Exchange and ReadWithQuota.
	policyRepo.err = errors.New("policy db down")
	store.Invalidate(op.PolicyAccessTokenTTLSeconds)
	store.Invalidate(op.PolicyAppRateLimitRPM)
	_, code, verifier := consent(t, x.s, alice, app, "outage-exchange", []string{"profile"})
	if _, err := x.s.Exchange(ctx, op.TokenInput{
		GrantType: "authorization_code", ClientID: app.ID, RedirectURI: app.RedirectURIs[0], Code: code, Verifier: verifier,
	}); !errors.Is(err, op.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable from Exchange on outage, got %v", err)
	}
	if _, _, err := x.s.ReadWithQuota(ctx, tok1.AccessToken, "profile", op.Query{}); !errors.Is(err, op.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable from ReadWithQuota on outage, got %v", err)
	}
}
