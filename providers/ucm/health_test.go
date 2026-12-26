package ucm

import (
	"errors"
	"testing"
	"time"
)

func TestCertificateHealth(t *testing.T) {
	now := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	policy := DefaultHealthPolicy()

	day := 24 * time.Hour

	cases := []struct {
		name      string
		before    time.Duration
		after     time.Duration
		revoked   bool
		archived  bool
		malformed bool
		want      HealthStatus
		severity  HealthSeverity
	}{
		{
			"valid",
			-day, 90 * day,
			false, false, false,
			HealthValid, SeverityHealthy,
		},
		{
			"warning-boundary",
			-day, 30 * day,
			false, false, false,
			HealthExpiring, SeverityWarning,
		},
		{
			"above-warning",
			-day, 30*day + time.Second,
			false, false, false,
			HealthValid, SeverityHealthy,
		},
		{
			"expiring",
			-day, 15 * day,
			false, false, false,
			HealthExpiring, SeverityWarning,
		},
		{
			"critical-boundary",
			-day, 7 * day,
			false, false, false,
			HealthCritical, SeverityCritical,
		},
		{
			"above-critical",
			-day, 7*day + time.Second,
			false, false, false,
			HealthExpiring, SeverityWarning,
		},
		{
			"critical",
			-day, 3 * day,
			false, false, false,
			HealthCritical, SeverityCritical,
		},
		{
			"one-second-left",
			-day, time.Second,
			false, false, false,
			HealthCritical, SeverityCritical,
		},
		{
			"expiration-boundary",
			-day, 0,
			false, false, false,
			HealthExpired, SeverityCritical,
		},
		{
			"expired",
			-2 * day, -time.Second,
			false, false, false,
			HealthExpired, SeverityCritical,
		},
		{
			"not-yet-valid",
			day, 90 * day,
			false, false, false,
			HealthNotYetValid, SeverityCritical,
		},
		{
			"validity-start-boundary",
			0, 90 * day,
			false, false, false,
			HealthValid, SeverityHealthy,
		},
		{
			"revoked",
			-day, 90 * day,
			true, false, false,
			HealthRevoked, SeverityCritical,
		},
		{
			"revoked-and-expired",
			-2 * day, -day,
			true, false, false,
			HealthRevoked, SeverityCritical,
		},
		{
			"revoked-with-invalid-dates",
			-day, 90 * day,
			true, false, true,
			HealthRevoked, SeverityCritical,
		},
		{
			"archived-valid",
			-day, 90 * day,
			false, true, false,
			HealthValid, SeverityHealthy,
		},
		{
			"archived-revoked",
			-day, 90 * day,
			true, true, false,
			HealthRevoked, SeverityCritical,
		},
		{
			"invalid-dates",
			-day, 90 * day,
			false, false, true,
			HealthUnknown, SeverityUnknown,
		},
		{
			"reversed-validity",
			day, -day,
			false, false, false,
			HealthUnknown, SeverityUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			misleadingDays := 999

			cert := Certificate{
				ValidFrom: now.Add(tc.before).
					Format(time.RFC3339Nano),
				ValidTo: now.Add(tc.after).
					Format(time.RFC3339Nano),
				Revoked:        tc.revoked,
				Archived:       tc.archived,
				UpstreamStatus: "valid",
				DaysRemaining:  &misleadingDays,
			}

			if tc.malformed {
				cert.ValidTo = "invalid"
			}

			health, err := cert.HealthAt(now, policy)

			if err != nil {
				t.Fatal(err)
			}

			if health.Status != tc.want {
				t.Fatalf(
					"status=%s want=%s",
					health.Status, tc.want,
				)
			}

			if health.Severity != tc.severity {
				t.Fatalf(
					"severity=%s want=%s",
					health.Severity, tc.severity,
				)
			}

			if health.Archived != tc.archived ||
				health.Revoked != tc.revoked {
				t.Fatal("Lifecycle metadata not preserved")
			}

			if health.UpstreamStatus != "valid" {
				t.Fatal("Upstream status not preserved")
			}

			if !health.EvaluatedAt.Equal(now) {
				t.Fatal("Evaluation clock mismatch")
			}

			if health.DaysRemaining != nil &&
				*health.DaysRemaining == misleadingDays {
				t.Fatal("Upstream days remaining was trusted")
			}
		})
	}
}

func TestHealthPolicy(t *testing.T) {
	cases := []HealthPolicy{
		{},
		{
			WarningThreshold:  -time.Hour,
			CriticalThreshold: time.Hour,
		},
		{
			WarningThreshold:  time.Hour,
			CriticalThreshold: -time.Hour,
		},
		{
			WarningThreshold:  time.Hour,
			CriticalThreshold: 2 * time.Hour,
		},
	}

	for _, policy := range cases {
		if !errors.Is(
			policy.Validate(),
			ErrInvalidHealthPolicy,
		) {
			t.Fatal("Invalid health policy accepted")
		}
	}

	if err := DefaultHealthPolicy().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCustomHealthThresholds(t *testing.T) {
	now := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	cert := Certificate{
		ValidFrom: now.Add(-24 * time.Hour).
			Format(time.RFC3339),
		ValidTo: now.Add(10 * 24 * time.Hour).
			Format(time.RFC3339),
	}

	policy := HealthPolicy{
		WarningThreshold:  20 * 24 * time.Hour,
		CriticalThreshold: 12 * 24 * time.Hour,
	}

	health, err := cert.HealthAt(now, policy)

	if err != nil {
		t.Fatal(err)
	}

	if health.Status != HealthCritical {
		t.Fatal("Custom threshold not applied")
	}

	if health.DaysRemaining == nil ||
		*health.DaysRemaining != 10 {
		t.Fatal("Remaining days calculation incorrect")
	}
}

func TestHealthMissingClock(t *testing.T) {
	cert := Certificate{}

	_, err := cert.HealthAt(
		time.Time{},
		DefaultHealthPolicy(),
	)

	if !errors.Is(err, ErrMissingTimestamp) {
		t.Fatal("Missing evaluation clock accepted")
	}
}
