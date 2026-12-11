package openplatform

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func (s *Service) Apply(ctx context.Context, p Principal, id, key string, in ApplicationInput) (Application, error) {
	var out Application
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if id != "" && !validID(id) {
		return out, ErrInput
	}
	if e := validateApp(&in); e != nil {
		return out, e
	}
	e := s.transaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		var e error
		out, e = replay(t, p.Owner, key, "application:"+id, in, s.now(), func() (Application, auditSpec, error) {
			now := s.now().Truncate(time.Microsecond)
			var a AppRecord
			if id == "" {
				n, e := t.CountApps(p.Owner)
				if e != nil {
					return out, auditSpec{}, e
				}
				if n >= 100 {
					return out, auditSpec{}, WithReason(ErrConflict, "application_limit_reached")
				}
				id, e = s.random()
				if e != nil {
					return out, auditSpec{}, e
				}
				a = AppRecord{Owner: p.Owner, UpdatedAt: now, View: Application{ID: id, Revision: 1, CreatedAt: now, ApprovedScopes: []string{}}}
			} else {
				var e error
				a, e = t.App(id)
				if e != nil {
					return out, auditSpec{}, e
				}
				if a.Owner != p.Owner {
					return out, auditSpec{}, ErrNotFound
				}
				if (a.View.State != "pending" && a.View.State != "changes_requested") || a.View.ArchivedAt != nil {
					return out, auditSpec{}, WithReason(ErrConflict, "state_conflict")
				}
				if a.View.Revision != in.Revision {
					return out, auditSpec{}, WithReason(ErrConflict, "revision_mismatch")
				}
				a.View.Revision++
				a.View.ApprovedScopes = []string{}
				a.View.Policy = Policy{}
				a.UpdatedAt = now
			}
			if in.ClientType == "public" {
				a.SecretHash = ""
			}
			a.View.Name = in.Name
			a.View.Purpose = in.Purpose
			a.View.RedirectURIs = in.RedirectURIs
			a.View.RequestedScopes = in.RequestedScopes
			a.View.ClientType = in.ClientType
			a.View.State = "pending"
			if e := t.SaveApp(a); e != nil {
				return out, auditSpec{}, e
			}
			return a.View, auditSpec{actor: p.Owner, action: "application_submitted", target: a.View.ID}, nil
		})
		return e
	})
	return out, e
}
func (s *Service) Application(ctx context.Context, p Principal, id string) (Application, error) {
	var out Application
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !validID(id) {
		return out, ErrInput
	}
	e := s.sharedTransaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		a, e := t.App(id)
		if e != nil {
			return e
		}
		if a.Owner != p.Owner && !p.Admin {
			return ErrNotFound
		}
		used, e := t.QuotaUsed(id, s.now().Format("2006-01-02"))
		if e != nil {
			return e
		}
		out = a.View
		out.QuotaUsed = &used
		return nil
	})
	return out, e
}
func (s *Service) ApplicationETag(ctx context.Context, p Principal, id string) (string, error) {
	if !validOwner(p.Owner) {
		return "", ErrUnauthenticated
	}
	if !validID(id) {
		return "", ErrInput
	}
	var rev string
	e := s.sharedTransaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		now := s.now()
		meta, e := t.AppRevisionMeta(id, now.Format("2006-01-02"), now)
		if e != nil {
			return e
		}
		if meta.Owner != p.Owner && !p.Admin {
			return ErrNotFound
		}
		archived := int64(0)
		if meta.ArchivedAt != nil {
			archived = meta.ArchivedAt.UTC().UnixNano()
		}
		rev = fmt.Sprintf("app:%s:%d:%d:%s:%d:%d", id, meta.Revision, meta.CredentialRevision, meta.State, meta.QuotaUsed, archived)
		return nil
	})
	return rev, e
}
func parseAppCursor(after string) (AppCursor, error) {
	if after == "" {
		return AppCursor{}, nil
	}
	rawMicros, id, ok := strings.Cut(after, "|")
	if !ok || id == "" || !utf8.ValidString(id) || strings.ContainsFunc(id, unicode.IsControl) {
		return AppCursor{}, ErrInput
	}
	micros, e := strconv.ParseInt(rawMicros, 10, 64)
	if e != nil {
		return AppCursor{}, ErrInput
	}
	return AppCursor{Set: true, UpdatedAt: time.UnixMicro(micros).UTC(), ID: id}, nil
}
func formatAppCursor(a AdminApplication) string {
	return strconv.FormatInt(a.UpdatedAt.UTC().UnixMicro(), 10) + "|" + a.ID
}
func (s *Service) AdminApplication(ctx context.Context, p Principal, id string) (AdminApplication, error) {
	var out AdminApplication
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !p.Admin {
		return out, WithReason(ErrForbidden, "admin_required")
	}
	e := s.transaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		var e error
		out, e = t.AdminApp(id, s.now())
		return e
	})
	return out, e
}
func (s *Service) AdminApplicationETag(ctx context.Context, p Principal, id string) (string, error) {
	if !validOwner(p.Owner) {
		return "", ErrUnauthenticated
	}
	if !p.Admin {
		return "", WithReason(ErrForbidden, "admin_required")
	}
	if !validID(id) {
		return "", ErrInput
	}
	var rev string
	e := s.sharedTransaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		now := s.now()
		meta, e := t.AppRevisionMeta(id, now.Format("2006-01-02"), now)
		if e != nil {
			return e
		}
		reviewedAt := int64(0)
		if meta.ReviewedAt != nil {
			reviewedAt = meta.ReviewedAt.UTC().UnixNano()
		}
		archived := int64(0)
		if meta.ArchivedAt != nil {
			archived = meta.ArchivedAt.UTC().UnixNano()
		}
		rev = fmt.Sprintf("admin-app:%s:%d:%d:%s:%d:%s:%d:%d:%d",
			id, meta.Revision, meta.CredentialRevision, meta.State,
			meta.UpdatedAt.UTC().UnixNano(), meta.ReviewedBy, reviewedAt, archived, meta.ActiveGrants)
		return nil
	})
	return rev, e
}
func (s *Service) AdminApplications(ctx context.Context, p Principal, f AdminAppFilter) (Page[AdminApplication], error) {
	var out Page[AdminApplication]
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !p.Admin {
		return out, WithReason(ErrForbidden, "admin_required")
	}
	if f.State != "" && !slices.Contains([]string{"pending", "changes_requested", "active", "suspended"}, f.State) {
		return out, ErrInput
	}
	if f.Owner != "" && !validOwner(f.Owner) {
		return out, ErrInput
	}
	limit, e := pagination(f.After, f.Limit)
	if e != nil {
		return out, e
	}
	cursor, e := parseAppCursor(f.After)
	if e != nil {
		return out, e
	}
	e = s.transaction(ctx, p.Owner, "", func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		rows, e := t.AdminApps(f.State, f.Owner, s.now(), cursor, limit+1)
		if e != nil {
			return e
		}
		out = page(rows, limit, formatAppCursor)
		return nil
	})
	return out, e
}
func (s *Service) Applications(ctx context.Context, p Principal, admin bool, after string, limit int) (Page[Application], error) {
	var out Page[Application]
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if admin && !p.Admin {
		return out, WithReason(ErrForbidden, "admin_required")
	}
	limit, e := pagination(after, limit)
	if e != nil {
		return out, e
	}
	e = s.sharedTransaction(ctx, p.Owner, "", func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		rows, e := t.Apps(p.Owner, admin, after, limit+1)
		if e != nil {
			return e
		}
		items := []Application{}
		for _, a := range rows {
			items = append(items, a.View)
		}
		out = page(items, limit, func(a Application) string { return a.ID })
		return nil
	})
	return out, e
}
func (s *Service) Review(ctx context.Context, p Principal, id, key string, in ReviewInput) (Application, error) {
	var out Application
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !p.Admin {
		return out, WithReason(ErrForbidden, "admin_required")
	}
	if !validID(id) || in.Revision < 1 || (in.Decision != "approve" && in.Decision != "changes_requested" && in.Decision != "suspend") {
		return out, ErrInput
	}
	var e error
	in.ApprovedScopes, e = validateScopes(in.ApprovedScopes, in.Decision != "approve")
	if e != nil {
		return out, e
	}
	if in.Decision == "approve" {
		if in.Policy == nil || !policyValid(*in.Policy) {
			return out, ErrInput
		}
	} else if in.Policy != nil || len(in.ApprovedScopes) != 0 {
		return out, ErrInput
	}
	e = s.transaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		var e error
		out, e = replay(t, p.Owner, key, "review:"+id, in, s.now(), func() (Application, auditSpec, error) {
			a, e := t.App(id)
			if e != nil {
				return out, auditSpec{}, e
			}
			if e = s.activeOwner(t, a.Owner); e != nil {
				return out, auditSpec{}, e
			}
			if a.View.ArchivedAt != nil {
				return out, auditSpec{}, WithReason(ErrConflict, "state_conflict")
			}
			if a.View.Revision != in.Revision {
				return out, auditSpec{}, WithReason(ErrConflict, "revision_mismatch")
			}
			if !subset(in.ApprovedScopes, a.View.RequestedScopes) {
				return out, auditSpec{}, ErrInput
			}
			now := s.now().Truncate(time.Microsecond)
			switch in.Decision {
			case "approve":
				a.View.State = "active"
				a.View.ApprovedScopes = in.ApprovedScopes
				a.View.Policy = *in.Policy
				a.TerminatedAt = nil
			case "changes_requested":
				a.View.State = "changes_requested"
				a.TerminatedAt = nil
			case "suspend":
				a.View.State = "suspended"
				a.TerminatedAt = &now
			}
			a.View.Revision++
			a.View.Note = ""
			a.UpdatedAt = now
			a.ReviewedBy = p.Owner
			a.ReviewedAt = &now
			if e = t.SaveApp(a); e != nil {
				return out, auditSpec{}, e
			}
			return a.View, auditSpec{actor: p.Owner, action: "application_reviewed", target: a.View.ID, reason: in.Decision}, nil
		})
		return e
	})
	return out, e
}
func (s *Service) RotateCredential(ctx context.Context, p Principal, id, key string, revision int64) (Credential, error) {
	var out Credential
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !validID(id) || revision < 0 {
		return out, ErrInput
	}
	var secret string
	e := s.transaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		a, e := t.App(id)
		if e != nil {
			return e
		}
		if a.Owner != p.Owner {
			return ErrNotFound
		}
		out, e = replay(t, p.Owner, key, "credential:"+id, revision, s.now(), func() (Credential, auditSpec, error) {
			if a.View.CredentialRevision != revision {
				return out, auditSpec{}, WithReason(ErrConflict, "revision_mismatch")
			}
			if a.View.ClientType != "confidential" {
				return out, auditSpec{}, WithReason(ErrConflict, "state_conflict")
			}
			v, e := s.random()
			if e != nil {
				return out, auditSpec{}, e
			}
			secret = "opsecret_" + v
			a.SecretHash = hash(secret)
			a.View.CredentialRevision++
			a.UpdatedAt = s.now()
			if e = t.SaveApp(a); e != nil {
				return out, auditSpec{}, e
			}
			return Credential{AppID: id, Revision: a.View.CredentialRevision, Retrievable: false}, auditSpec{actor: p.Owner, action: "credential_rotated", target: id}, nil
		})
		return e
	})
	if e == nil && secret != "" {
		out.Secret = secret
		out.Retrievable = true
	}
	return out, e
}
func (s *Service) validApp(t Transaction, id string) (AppRecord, error) {
	a, e := t.App(id)
	if e != nil {
		return a, e
	}
	if e = s.activeOwner(t, a.Owner); e != nil {
		return a, e
	}
	if a.View.State != "active" || !policyValid(a.View.Policy) {
		return a, WithReason(ErrForbidden, "application_inactive")
	}
	return a, nil
}
func authenticatedApp(t Transaction, p Principal, id, secret string) (AppRecord, error) {
	a, e := t.App(id)
	if e != nil {
		if secret != "" {
			return a, lookupError(e)
		}
		return a, e
	}
	if secret != "" {
		if !sameHash(a.SecretHash, hash(secret)) {
			return a, ErrUnauthenticated
		}
		return a, nil
	}
	if !validOwner(p.Owner) {
		return a, ErrUnauthenticated
	}
	closed, e := t.Closed(p.Owner)
	if e != nil {
		return a, e
	}
	if closed {
		return a, WithReason(ErrForbidden, "account_closed")
	}
	if a.Owner != p.Owner {
		return a, ErrNotFound
	}
	return a, nil
}

func (s *Service) Archive(ctx context.Context, p Principal, id, key string, revision int64) (Application, error) {
	var out Application
	if !validOwner(p.Owner) {
		return out, ErrUnauthenticated
	}
	if !validID(id) || revision < 1 {
		return out, ErrInput
	}
	e := s.transaction(ctx, p.Owner, id, func(t Transaction) error {
		if e := s.activeOwner(t, p.Owner); e != nil {
			return e
		}
		a, e := t.App(id)
		if e != nil {
			return e
		}
		if a.Owner != p.Owner {
			return ErrNotFound
		}
		out, e = replay(t, p.Owner, key, "archive:"+id, revision, s.now(), func() (Application, auditSpec, error) {
			if a.View.ArchivedAt != nil || a.View.Revision != revision {
				return out, auditSpec{}, ErrConflict
			}
			now := s.now().Truncate(time.Microsecond)
			a.View.State = "suspended"
			a.View.ArchivedAt = &now
			a.TerminatedAt = &now
			a.UpdatedAt = now
			a.View.Revision++
			if e = t.SaveApp(a); e != nil {
				return out, auditSpec{}, e
			}
			return a.View, auditSpec{actor: p.Owner, action: "application_archived", target: id}, nil
		})
		return e
	})
	return out, e
}
