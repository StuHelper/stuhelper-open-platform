package openplatform

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
)

func (s *Service) PrepareConsent(ctx context.Context, p Principal, key string, in ConsentInput) (Consent, error) {
	var out Consent
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	var e error
	in.Scopes, e = validateScopes(in.Scopes, false)
	if e != nil || !validToken(in.ClientID, 64) || !validToken(in.RedirectURI, 2048) || in.Method != "S256" || len(in.Challenge) != 43 || len(in.State) < 16 || len(in.State) > 512 || !validLine(in.State, 512, false) {
		return out, ErrInput
	}
	b, e := base64.RawURLEncoding.DecodeString(in.Challenge)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != in.Challenge {
		return out, ErrInput
	}
	e = s.sharedTransaction(ctx, p.Owner, in.ClientID, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		var e error
		out, e = replay(t, p.Owner, key, "prepare-consent", in, s.now(), func() (Consent, auditSpec, error) {
			pending, e := t.PendingConsents(p.Owner, s.now())
			if e != nil {
				return out, auditSpec{}, e
			}
			if pending >= 100 {
				return out, auditSpec{}, WithReason(ErrConflict, "pending_consent_limit_reached")
			}
			a, e := s.validApp(t, in.ClientID)
			if e != nil {
				return out, auditSpec{}, e
			}
			if !slices.Contains(a.View.RedirectURIs, in.RedirectURI) {
				return out, auditSpec{}, WithReason(ErrForbidden, "redirect_uri_mismatch")
			}
			if !subset(in.Scopes, a.View.ApprovedScopes) {
				return out, auditSpec{}, WithReason(ErrForbidden, "scope_not_authorized")
			}
			id, e := s.random()
			if e != nil {
				return out, auditSpec{}, e
			}
			grant, reason, e := s.consentGrant(t, p.Owner, a)
			if e != nil {
				return out, auditSpec{}, e
			}
			out = Consent{
				QQTiers:             qqTiers(in.Scopes),
				ID:                  id,
				Application:         ConsentApplication{ID: a.View.ID, Name: a.View.Name, Purpose: a.View.Purpose, ClientType: a.View.ClientType, GrantSeconds: a.View.Policy.GrantSeconds},
				Scopes:              in.Scopes,
				ActiveGrantedScopes: activeGrantScopes(grant, reason, a.View.ApprovedScopes),
				RedirectURI:         in.RedirectURI,
				ExpiresAt:           s.now().Add(5 * time.Minute),
			}
			if len(out.ActiveGrantedScopes) != 0 {
				out.ActiveGrantExpiresAt = &grant.View.ExpiresAt
			}
			e = t.SaveConsent(ConsentRecord{View: out, Owner: p.Owner, AppRevision: a.View.Revision, Input: in})
			return out, auditSpec{actor: p.Owner, action: "consent_prepared", target: id}, e
		})
		return e
	})
	return out, e
}
func (s *Service) consentGrant(t Transaction, owner string, a AppRecord) (GrantRecord, string, error) {
	g, e := t.OwnerGrant(owner, a.View.ID)
	if errors.Is(e, ErrNotFound) {
		return GrantRecord{}, "", nil
	}
	if e != nil || g.View.State != "active" {
		return g, "", e
	}
	reason, e := s.grantReason(t, g, a)
	return g, reason, e
}
func activeGrantScopes(g GrantRecord, reason string, approved []string) []string {
	if g.View.State != "active" || reason != "" {
		return []string{}
	}
	return intersection(g.View.Scopes, approved)
}
func (c Consent) matchesActiveGrant(scopes []string, expiresAt time.Time) bool {
	if !slices.Equal(c.ActiveGrantedScopes, scopes) {
		return false
	}
	return len(scopes) == 0 || (c.ActiveGrantExpiresAt != nil && c.ActiveGrantExpiresAt.Equal(expiresAt))
}
func (s *Service) Consent(ctx context.Context, p Principal, id string) (Consent, error) {
	var out Consent
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !validID(id) {
		return out, ErrInput
	}
	e := s.sharedTransaction(ctx, p.Owner, "", func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		c, e := t.Consent(id)
		if e != nil {
			return e
		}
		if c.Owner != p.Owner {
			return ErrNotFound
		}
		if !s.now().Before(c.View.ExpiresAt) {
			return WithReason(ErrConflict, "consent_expired")
		}
		out = c.View
		return nil
	})
	return out, e
}
func (s *Service) Decide(ctx context.Context, p Principal, id, key string, in ConsentDecision) (AuthorizationResult, error) {
	var out AuthorizationResult
	if e := s.ready(); e != nil {
		return out, e
	}
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	mode := in.Mode
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		return out, ErrInput
	}
	in.Mode = mode
	var e error
	in.Scopes, e = validateScopes(in.Scopes, in.Decision == "deny")
	if e != nil || !validID(id) || (in.Decision != "approve" && in.Decision != "deny") || (in.Decision == "deny" && len(in.Scopes) != 0) {
		return out, ErrInput
	}
	dbCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	located, e := s.Repo.LocateConsent(dbCtx, id)
	if e != nil {
		return out, e
	}
	if located.Owner != p.Owner {
		return out, ErrNotFound
	}
	e = s.sharedTransaction(dbCtx, p.Owner, located.Input.ClientID, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		var e error
		out, e = replay(t, p.Owner, key, "decide-consent:"+id, in, s.now(), func() (AuthorizationResult, auditSpec, error) {
			c, e := t.Consent(id)
			if e != nil {
				return out, auditSpec{}, e
			}
			if c.Decision != "" {
				return out, auditSpec{}, WithReason(ErrConflict, "consent_already_decided")
			}
			if !s.now().Before(c.View.ExpiresAt) {
				return out, auditSpec{}, WithReason(ErrConflict, "consent_expired")
			}
			a, e := s.validApp(t, c.Input.ClientID)
			if e != nil {
				return out, auditSpec{}, e
			}
			if a.View.Revision != c.AppRevision {
				return out, auditSpec{}, WithReason(ErrConflict, "application_revision_changed")
			}
			u, _ := url.Parse(c.Input.RedirectURI)
			q := u.Query()
			q.Set("state", c.Input.State)
			q.Set("iss", s.Issuer)
			c.Decision = in.Decision
			c.Selected = in.Scopes
			if in.Decision == "deny" {
				q.Set("error", "access_denied")
			} else {
				now := s.now().Truncate(time.Microsecond)
				g, priorReason, e := s.consentGrant(t, p.Owner, a)
				if e != nil {
					return out, auditSpec{}, e
				}
				existingActive := activeGrantScopes(g, priorReason, a.View.ApprovedScopes)
				if !c.View.matchesActiveGrant(existingActive, g.View.ExpiresAt) {
					return out, auditSpec{}, WithReason(ErrConflict, "consent_grant_changed")
				}
				allowedScopes := c.Input.Scopes
				if mode == "replace" {
					allowedScopes = union(c.Input.Scopes, existingActive)
				}
				if !subset(in.Scopes, allowedScopes) || !subset(in.Scopes, a.View.ApprovedScopes) {
					return out, auditSpec{}, WithReason(ErrForbidden, "scope_not_authorized")
				}
				nextScopes := in.Scopes
				if mode == "merge" {
					nextScopes = union(existingActive, in.Scopes)
				}
				if g.View.ID == "" {
					gid, e := s.random()
					if e != nil {
						return out, auditSpec{}, e
					}
					subject, e := s.random()
					if e != nil {
						return out, auditSpec{}, e
					}
					g = GrantRecord{Owner: p.Owner, View: Grant{ID: gid, AppID: a.View.ID, Subject: subject, GrantedAt: now}}
				} else if g.View.State == "active" {
					removed := difference(g.View.Scopes, nextScopes)
					noticeReason := "consent_changed"
					if a.View.Revision != g.AppRevision {
						removed = g.View.Scopes
						noticeReason = "application_changed"
					} else if priorReason != "" {
						noticeReason = priorReason
					}
					if len(removed) > 0 {
						if e = s.notice(t, g, removed, noticeReason); e != nil {
							return out, auditSpec{}, e
						}
					}
				}
				if g.View.GrantedAt.IsZero() {
					g.View.GrantedAt = now
				}
				g.View.AppName = a.View.Name
				g.View.Scopes = nextScopes
				g.View.State = "active"
				g.View.TerminationReason = ""
				g.View.UpdatedAt = now
				g.View.Revision++
				g.AppRevision = a.View.Revision
				g.View.ExpiresAt = now.Add(time.Duration(a.View.Policy.GrantSeconds) * time.Second)
				g.UpdatedAt = now
				g.TerminatedAt = nil
				if e = t.SaveGrant(g); e != nil {
					return out, auditSpec{}, e
				}
				c.GrantID = g.View.ID
				c.GrantRevision = g.View.Revision
				c.CodeHash = hash(s.code(id))
				c.CodeExpiresAt = now.Add(time.Minute)
			}
			if e = t.SaveConsent(c); e != nil {
				return out, auditSpec{}, e
			}
			u.RawQuery = q.Encode()
			return AuthorizationResult{RedirectURI: u.String()}, auditSpec{actor: p.Owner, action: "consent_decided", target: id, reason: in.Decision}, nil
		})
		if e != nil {
			return e
		}
		saved, e := t.Consent(id)
		if e != nil {
			return e
		}
		if saved.Decision == "approve" {
			u, e := url.Parse(out.RedirectURI)
			if e != nil {
				return ErrUnavailable
			}
			q := u.Query()
			q.Set("code", s.code(id))
			u.RawQuery = q.Encode()
			out.RedirectURI = u.String()
		}
		return nil
	})
	return out, e
}
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}
func (s *Service) authenticateExchangeConsent(t Transaction, located ConsentRecord, in TokenInput) (ConsentRecord, AppRecord, bool, error) {
	if e := s.activeOwner(t, located.Owner); e != nil {
		return ConsentRecord{}, AppRecord{}, false, e
	}
	c, e := t.Consent(located.View.ID)
	if e != nil {
		return ConsentRecord{}, AppRecord{}, false, lookupError(e)
	}
	if c.Input.ClientID != in.ClientID {
		return ConsentRecord{}, AppRecord{}, false, ErrUnauthenticated
	}
	a, e := s.validApp(t, c.Input.ClientID)
	if e != nil {
		return ConsentRecord{}, AppRecord{}, false, e
	}
	if a.View.ClientType == "confidential" && !sameHash(a.SecretHash, hash(in.ClientSecret)) {
		return ConsentRecord{}, AppRecord{}, false, ErrClient
	}
	if a.View.ClientType == "public" && in.ClientSecret != "" {
		return ConsentRecord{}, AppRecord{}, false, ErrInput
	}
	challenge := sha256.Sum256([]byte(in.Verifier))
	if c.Decision != "approve" || c.Input.RedirectURI != in.RedirectURI || a.View.Revision != c.AppRevision || base64.RawURLEncoding.EncodeToString(challenge[:]) != c.Input.Challenge {
		return ConsentRecord{}, AppRecord{}, false, ErrUnauthenticated
	}
	if c.Consumed {
		if e := t.RevokeCodeTokens(c.View.ID, c.GrantID); e != nil {
			return ConsentRecord{}, AppRecord{}, false, e
		}
		if e := t.Event("app:"+c.Input.ClientID, "code_replay_revoked", c.GrantID, c.View.ID, "authorization_code_replayed", s.now()); e != nil {
			return ConsentRecord{}, AppRecord{}, false, e
		}
		return c, a, true, nil
	}
	return c, a, false, nil
}

func (s *Service) Exchange(ctx context.Context, in TokenInput) (Token, error) {
	var out Token
	replayed := false
	if e := s.ready(); e != nil {
		return out, e
	}
	if in.GrantType != "authorization_code" || !validToken(in.ClientID, 64) || !validToken(in.RedirectURI, 2048) || !validToken(in.Code, 160) || (in.ClientSecret != "" && !validToken(in.ClientSecret, 256)) || !validVerifier(in.Verifier) {
		return out, ErrInput
	}
	locateCtx, cancelLocate := context.WithTimeout(ctx, 5*time.Second)
	defer cancelLocate()
	located, e := s.Repo.LocateCode(locateCtx, hash(in.Code))
	if e != nil {
		return out, lookupError(e)
	}
	// Handle already-consumed authorization-code replay revocation BEFORE any
	// policy-store I/O so slow or unavailable policy reads never block revocation.
	if located.Consumed {
		e = s.sharedTransaction(locateCtx, located.Owner, located.Input.ClientID, func(t Transaction) error {
			_, _, hit, err := s.authenticateExchangeConsent(t, located, in)
			if err != nil {
				return err
			}
			replayed = hit
			return nil
		})
		if e != nil {
			return Token{}, e
		}
		if replayed {
			return Token{}, ErrUnauthenticated
		}
	}
	policyTTLSecs, hasPolicyTTL, ttlErr := s.policyAccessTokenTTLSeconds(ctx)
	if ttlErr != nil {
		// Even if TTL policy lookup failed or timed out while another concurrent
		// exchange consumed the code, re-check under a bounded non-cancelled
		// transaction so replay revocation is never skipped.
		revokeCtx, cancelRevoke := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancelRevoke()
		revokeErr := s.sharedTransaction(revokeCtx, located.Owner, located.Input.ClientID, func(t Transaction) error {
			_, _, hit, err := s.authenticateExchangeConsent(t, located, in)
			if err != nil {
				return err
			}
			replayed = hit
			return nil
		})
		if revokeErr != nil {
			return Token{}, revokeErr
		}
		if replayed {
			return Token{}, ErrUnauthenticated
		}
		return Token{}, ttlErr
	}
	txCtx, cancelTx := context.WithTimeout(ctx, 5*time.Second)
	defer cancelTx()
	e = s.sharedTransaction(txCtx, located.Owner, located.Input.ClientID, func(t Transaction) error {
		c, a, hit, err := s.authenticateExchangeConsent(t, located, in)
		if err != nil {
			return err
		}
		if hit {
			replayed = true
			return nil
		}
		if !s.now().Before(c.CodeExpiresAt) {
			return ErrUnauthenticated
		}
		g, e := t.Grant(c.GrantID)
		if e != nil {
			return lookupError(e)
		}
		reason, e := s.grantReason(t, g, a)
		if e != nil {
			return e
		}
		if g.View.Revision != c.GrantRevision || reason != "" {
			return ErrUnauthenticated
		}
		raw, e := s.random()
		if e != nil {
			return e
		}
		token := "op_" + raw
		tokenSeconds := a.View.Policy.TokenSeconds
		if hasPolicyTTL {
			tokenSeconds = policyTTLSecs
		}
		expires := s.now().Add(time.Duration(tokenSeconds) * time.Second)
		if g.View.ExpiresAt.Before(expires) {
			expires = g.View.ExpiresAt
		}
		if e = t.SaveToken(TokenRecord{Hash: hash(token), ConsentID: c.View.ID, GrantID: g.View.ID, GrantRevision: g.View.Revision, AppRevision: a.View.Revision, ExpiresAt: expires}); e != nil {
			return e
		}
		c.Consumed = true
		if e = t.SaveConsent(c); e != nil {
			return e
		}
		if e = t.Event(g.Owner, "token_issued", g.View.ID, c.View.ID, "", s.now()); e != nil {
			return e
		}
		out = Token{AccessToken: token, TokenType: "Bearer", ExpiresIn: int64(expires.Sub(s.now()).Seconds()), Scope: strings.Join(g.View.Scopes, " "), Subject: g.View.Subject}
		return nil
	})
	if e == nil && replayed {
		return Token{}, ErrUnauthenticated
	}
	return out, e
}

// qqTiers describes the precise disclosure requested on the consent page.
func qqTiers(scopes []string) []string {
	tiers := []string{}
	for _, scope := range scopes {
		switch scope {
		case "qq_binding_status":
			tiers = append(tiers, "binding_status")
		case "qq_binding_details":
			tiers = append(tiers, "binding_status_and_number")
		}
	}
	return tiers
}
