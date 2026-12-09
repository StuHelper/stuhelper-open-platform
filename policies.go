package openplatform

import (
	"context"
	"encoding/json"
	"math"
	"strconv"

	"github.com/StuHelper/stuhelper-platform/policy"
	"golang.org/x/time/rate"
)

const (
	PolicyAccessTokenTTLSeconds = "open-platform.access_token_ttl_seconds"
	PolicyAppRateLimitRPM       = "open-platform.app_rate_limit_rpm"

	defaultAccessTokenTTLSeconds = 900
	minAccessTokenTTLSeconds     = 60
	maxAccessTokenTTLSeconds     = 3600

	defaultAppRateLimitRPM = 60
	minAppRateLimitRPM     = 1
	maxAppRateLimitRPM     = 60000
	rpmLimiterMaxApps      = 4096
)

// PolicyDescriptors returns the dynamic open-platform policies managed through
// the platform policy center.
func PolicyDescriptors() []policy.Descriptor {
	minTTL := int64(minAccessTokenTTLSeconds)
	maxTTL := int64(maxAccessTokenTTLSeconds)
	minRPM := int64(minAppRateLimitRPM)
	maxRPM := int64(maxAppRateLimitRPM)
	return []policy.Descriptor{
		{
			Key:            PolicyAccessTokenTTLSeconds,
			Module:         "open-platform",
			Scope:          policy.Global,
			ValueType:      policy.DurationSeconds,
			Unit:           "seconds",
			Default:        json.RawMessage(strconv.Itoa(defaultAccessTokenTTLSeconds)),
			Min:            &minTTL,
			Max:            &maxTTL,
			TitleKey:       "policy.open_platform.access_token_ttl_seconds.title",
			DescriptionKey: "policy.open_platform.access_token_ttl_seconds.description",
		},
		{
			Key:            PolicyAppRateLimitRPM,
			Module:         "open-platform",
			Scope:          policy.Global,
			ValueType:      policy.Int,
			Unit:           "requests/min",
			Default:        json.RawMessage(strconv.Itoa(defaultAppRateLimitRPM)),
			Min:            &minRPM,
			Max:            &maxRPM,
			TitleKey:       "policy.open_platform.app_rate_limit_rpm.title",
			DescriptionKey: "policy.open_platform.app_rate_limit_rpm.description",
		},
	}
}

func (s *Service) policyAccessTokenTTLSeconds(ctx context.Context) (int, bool, error) {
	if s.Policies == nil {
		return 0, false, nil
	}
	secs, err := (policy.Getter[int]{Store: s.Policies, Key: PolicyAccessTokenTTLSeconds}).Get(ctx, "")
	if err != nil || secs < minAccessTokenTTLSeconds || secs > maxAccessTokenTTLSeconds {
		return 0, true, ErrUnavailable
	}
	return secs, true, nil
}

func (s *Service) policyAppRateLimitRPM(ctx context.Context) (int, int64, bool, error) {
	if s.Policies == nil {
		return 0, 0, false, nil
	}
	cur, err := s.Policies.Read(ctx, PolicyAppRateLimitRPM, "")
	if err != nil {
		return 0, 0, true, ErrUnavailable
	}
	var rpm int
	if err := json.Unmarshal(cur.Value, &rpm); err != nil || rpm < minAppRateLimitRPM || rpm > maxAppRateLimitRPM {
		return 0, 0, true, ErrUnavailable
	}
	return rpm, cur.Revision, true, nil
}

func (s *Service) allowAppRPM(appID string, rpm int, rev int64) (bool, int) {
	s.rpmMu.Lock()
	defer s.rpmMu.Unlock()
	now := s.now()
	if now.Before(s.rpmLastNow) {
		now = s.rpmLastNow
	} else {
		s.rpmLastNow = now
	}
	if s.rpmBuckets == nil {
		s.rpmBuckets = make(map[string]*rate.Limiter)
	}
	if s.rpmLimit == 0 || rev > s.rpmRevision || (rev == s.rpmRevision && rpm != s.rpmLimit) {
		s.rpmLimit = rpm
		s.rpmRevision = rev
		newRate := rate.Limit(float64(rpm) / 60.0)
		// Immediately apply the new rate and burst to all live buckets at now
		// so idle buckets cannot keep refilling at an obsolete higher rate, and
		// reclaim only buckets whose window has fully recovered.
		for k, b := range s.rpmBuckets {
			if b.TokensAt(now) >= float64(b.Burst()) {
				delete(s.rpmBuckets, k)
				continue
			}
			b.SetLimitAt(now, newRate)
			b.SetBurstAt(now, rpm)
		}
	}
	effectiveRPM := s.rpmLimit
	targetRate := rate.Limit(float64(effectiveRPM) / 60.0)
	lim, ok := s.rpmBuckets[appID]
	if !ok {
		if len(s.rpmBuckets) >= rpmLimiterMaxApps {
			for k, b := range s.rpmBuckets {
				if b.TokensAt(now) >= float64(b.Burst()) {
					delete(s.rpmBuckets, k)
				}
			}
		}
		if len(s.rpmBuckets) >= rpmLimiterMaxApps {
			return false, 60
		}
		lim = rate.NewLimiter(targetRate, effectiveRPM)
		s.rpmBuckets[appID] = lim
	}
	res := lim.ReserveN(now, 1)
	if !res.OK() {
		return false, 60
	}
	if delay := res.DelayFrom(now); delay > 0 {
		res.CancelAt(now)
		secs := int(math.Ceil(delay.Seconds()))
		if secs < 1 {
			secs = 1
		}
		return false, secs
	}
	return true, 0
}
