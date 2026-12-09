package openplatform

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func validSingle(v string, max int, empty bool) bool {
	return utf8.ValidString(v) && (empty || strings.TrimSpace(v) != "") && utf8.RuneCountInString(v) <= max && !strings.ContainsFunc(v, unicode.IsControl)
}

func stringRevision(v int64) string { return strconv.FormatInt(v, 10) }
func (s *Service) authorizeToken(t Transaction, h, scope string, count bool, rpm int, rpmRev int64, enforceRPM bool) (GrantRecord, QuotaWindow, error) {
	var empty GrantRecord
	var qw QuotaWindow
	v, e := t.Token(h)
	if e != nil {
		return empty, qw, lookupError(e)
	}
	g, e := t.Grant(v.GrantID)
	if e != nil {
		return empty, qw, lookupError(e)
	}
	a, e := t.App(g.View.AppID)
	if e != nil {
		return empty, qw, e
	}
	reason, e := s.grantReason(t, g, a)
	if e != nil {
		return empty, qw, e
	}
	if reason != "" || !s.now().Before(v.ExpiresAt) || v.GrantRevision != g.View.Revision || v.AppRevision != a.View.Revision {
		return empty, qw, ErrUnauthenticated
	}
	if !slices.Contains(g.View.Scopes, scope) || !slices.Contains(a.View.ApprovedScopes, scope) {
		return empty, qw, WithReason(ErrForbidden, "scope_not_authorized")
	}
	if count {
		if enforceRPM {
			if allowed, retryAfter := s.allowAppRPM(a.View.ID, rpm, rpmRev); !allowed {
				return empty, qw, WithReasonRetryAfter(ErrQuota, "rate_limit_exceeded", retryAfter)
			}
		}
		used, e := t.Quota(a.View.ID, s.now().Format("2006-01-02"), a.View.Policy.DailyQuota)
		rem := a.View.Policy.DailyQuota - used
		if rem < 0 {
			rem = 0
		}
		qw = QuotaWindow{Set: true, Limit: a.View.Policy.DailyQuota, Remaining: rem}
		if e != nil {
			return empty, qw, e
		}
		if e = t.Event(g.Owner, "data_requested", g.View.ID, scope, "", s.now()); e != nil {
			return empty, qw, e
		}
	}
	return g, qw, nil
}
func (s *Service) Read(ctx context.Context, token, scope string, q Query) (Data, error) {
	out, _, e := s.ReadWithQuota(ctx, token, scope, q)
	return out, e
}
func (s *Service) ReadWithQuota(ctx context.Context, token, scope string, q Query) (Data, QuotaWindow, error) {
	var out Data
	var qw QuotaWindow
	if e := s.ready(); e != nil {
		return out, qw, e
	}
	if !slices.Contains(Scopes, scope) || q.Limit < 0 || q.Limit > 100 {
		return out, qw, ErrInput
	}
	if !strings.HasPrefix(token, "op_") || !validToken(token, 100) {
		return out, qw, ErrUnauthenticated
	}
	for _, v := range []string{q.ID, q.Kind, q.Query, q.TermID, q.TargetID} {
		if !validLine(v, 500, true) {
			return out, qw, ErrInput
		}
	}
	if q.After != "" && !validToken(q.After, 2048) {
		return out, qw, ErrInput
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	if s.Source == nil {
		return out, qw, ErrUnavailable
	}
	rpm, rpmRev, enforceRPM, e := s.policyAppRateLimitRPM(ctx)
	if e != nil {
		return out, qw, e
	}
	h := hash(token)
	preCtx, preCancel := context.WithTimeout(ctx, 5*time.Second)
	defer preCancel()
	_, located, e := s.Repo.LocateToken(preCtx, h)
	if e != nil {
		return out, qw, lookupError(e)
	}
	var grant GrantRecord
	e = s.sharedTransaction(preCtx, located.Owner, located.View.AppID, func(t Transaction) error {
		var e error
		grant, qw, e = s.authorizeToken(t, h, scope, true, rpm, rpmRev, enforceRPM)
		return e
	})
	if e != nil {
		return out, qw, e
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	value, e := s.Source.Read(readCtx, grant.Owner, scope, q)
	if e != nil {
		switch {
		case errors.Is(e, ErrForbidden):
			return out, qw, WithReason(ErrForbidden, "content_admission_denied")
		case errors.Is(e, ErrNotFound):
			return out, qw, ErrNotFound
		case errors.Is(e, ErrInput):
			return out, qw, ErrInput
		default:
			return out, qw, ErrUnavailable
		}
	}
	if e = readCtx.Err(); e != nil {
		return out, qw, ErrUnavailable
	}
	value, e = project(scope, value)
	if e != nil {
		return out, qw, e
	}
	// Recheck after provider I/O. A concurrent withdrawal must discard already-fetched data.
	e = s.sharedTransaction(ctx, located.Owner, located.View.AppID, func(t Transaction) error {
		current, _, e := s.authorizeToken(t, h, scope, false, 0, 0, false)
		if e != nil {
			return e
		}
		value.Subject = current.View.Subject
		if value.Profile != nil {
			profile := *value.Profile
			profile.ID = current.View.Subject
			value.Profile = &profile
		}
		value.Scope = scope
		if e = t.TouchGrantRead(grant.View.ID, s.now().Truncate(time.Microsecond)); e != nil {
			return e
		}
		return t.Event(grant.Owner, "data_returned", grant.View.ID, scope, "", s.now())
	})
	if e != nil {
		return out, qw, e
	}
	return value, qw, nil
}
func project(scope string, v Data) (Data, error) {
	out := Data{Scope: scope, Next: v.Next}
	if len(v.Next) > 4096 || !validSingle(v.Next, 4096, true) {
		return out, ErrUnavailable
	}
	switch scope {
	case "student_status":
		if v.StudentStatus == nil || v.StudentStatus.EvaluatedAt.IsZero() {
			return out, ErrUnavailable
		}
		st := *v.StudentStatus
		out.StudentStatus = &st
	case "schools":
		if v.Schools == nil || len(*v.Schools) > 100 {
			return out, ErrUnavailable
		}
		schools := make([]School, 0, len(*v.Schools))
		for _, item := range *v.Schools {
			if !validSingle(item.ID, 128, false) || !validSingle(item.Name, 200, false) {
				return out, ErrUnavailable
			}
			schools = append(schools, item)
		}
		out.Schools = &schools
	case "qq_binding_status", "qq_binding_details":
		if v.QQBinding == nil {
			return out, ErrUnavailable
		}
		b := *v.QQBinding
		if scope == "qq_binding_status" {
			out.QQBinding = &QQBinding{Bound: b.Bound}
			break
		}
		if b.Number != "" {
			if !b.Bound || len(b.Number) < 5 || len(b.Number) > 20 || b.Number[0] == '0' {
				return out, ErrUnavailable
			}
			for _, c := range b.Number {
				if c < '0' || c > '9' {
					return out, ErrUnavailable
				}
			}
		}
		out.QQBinding = &b
	case "profile":
		if v.Profile == nil || !validLine(v.Profile.Nickname, 20, true) || !validText(v.Profile.Bio, 120, true) {
			return out, ErrUnavailable
		}
		p := *v.Profile
		out.Profile = &p
	case "schedule":
		if v.Schedule == nil || len(*v.Schedule) > 100 {
			return out, ErrUnavailable
		}
		schedule := make([]ScheduleItem, 0, len(*v.Schedule))
		for _, item := range *v.Schedule {
			if !item.Active {
				continue
			}
			if !validSingle(item.ID, 128, false) || !validSingle(item.CourseID, 128, false) || !validSingle(item.CourseName, 500, true) || !validSingle(item.TermID, 128, false) || !validSingle(item.ClassID, 128, false) || item.FetchedAt.IsZero() || len(item.Meetings) > 100 {
				return out, ErrUnavailable
			}
			meetings := make([]ScheduleMeeting, 0, len(item.Meetings))
			for _, m := range item.Meetings {
				if !validSingle(m.ID, 128, false) || !validText(m.TimeText, 2000, true) || !validSingle(m.Location, 512, true) {
					return out, ErrUnavailable
				}
				meetings = append(meetings, m)
			}
			item.Meetings = meetings
			schedule = append(schedule, item)
		}
		out.Schedule = &schedule
	case "catalog":
		if v.Catalog == nil || len(*v.Catalog) > 100 {
			return out, ErrUnavailable
		}
		catalog := make([]CatalogItem, 0, len(*v.Catalog))
		for _, item := range *v.Catalog {
			if !validSingle(item.ID, 128, false) || !validSingle(item.Kind, 40, false) || !validSingle(item.SchoolID, 128, false) || !validSingle(item.Name, 500, false) || !validSingle(item.CourseID, 128, true) || !validSingle(item.TermID, 128, true) || !validSingle(item.DepartmentID, 128, true) || !validText(item.Biography, 10000, true) || item.Revision < 0 {
				return out, ErrUnavailable
			}
			catalog = append(catalog, item)
		}
		out.Catalog = &catalog
	case "public_reviews":
		if v.Reviews == nil || len(*v.Reviews) > 100 {
			return out, ErrUnavailable
		}
		reviews := make([]ReviewItem, 0, len(*v.Reviews))
		for _, item := range *v.Reviews {
			if !validSingle(item.ID, 128, false) || !validSingle(item.Kind, 40, false) || !validSingle(item.TargetID, 128, false) || !validSingle(item.TermID, 128, true) || !validText(item.Body, 100000, false) || item.CreatedAt.IsZero() {
				return out, ErrUnavailable
			}
			for _, score := range item.Ratings {
				if score < 0 || score > 10 {
					return out, ErrUnavailable
				}
			}
			reviews = append(reviews, item)
		}
		out.Reviews = &reviews
	default:
		return out, ErrInput
	}
	b, e := json.Marshal(out)
	if e != nil || len(b) > 2*1024*1024 {
		return Data{}, ErrUnavailable
	}
	return out, nil
}
