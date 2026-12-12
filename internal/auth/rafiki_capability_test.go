//nolint:testpackage // Exercises the structural machine-capability boundary.
package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/unlikeotherai/selkie/internal/config"
	"github.com/unlikeotherai/selkie/internal/ratelimit"
)

func TestRafikiSessionRouteRequiresDedicatedKeyAndHome(t *testing.T) {
	const path = "/api/v1/internal/rafiki-session"
	cfg := config.Config{InternalServiceKey: testServiceKey, RafikiHomeDeviceID: "home"}
	post := func(key string) int {
		h := NewCallbackHandler(nil, cfg, nil, nil, ratelimit.NewMemoryLimiter())
		return sessionPost(t, h, path, key, `{"uoaSub":"member","homeDeviceId":"other-home"}`).Code
	}
	if status := post(testServiceKey); status != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured Rafiki broker returned %d", status)
	}
	cfg.RafikiServiceKey = "dedicated-service-key"
	if status := post(testServiceKey); status != http.StatusUnauthorized {
		t.Fatalf("ordinary broker key returned %d", status)
	}
	if status := post(cfg.RafikiServiceKey); status != http.StatusForbidden {
		t.Fatalf("unconfigured home returned %d", status)
	}
}

func TestRafikiDirectCapabilityDoesNotBecomeAnAccountSession(t *testing.T) {
	now := time.Now()
	cfg := config.Config{RafikiServiceKey: "dedicated-service-key", RafikiHomeDeviceID: "home"}
	original := Claims{
		CapabilityKind: RafikiDirectCapability, Sub: "user", DirectHomeID: "home",
		Audience: []string{AudienceMobile}, ExpiresAt: now.Add(5 * time.Minute),
	}
	if !validRafikiDirect(cfg, original, now) {
		t.Fatal("configured five-minute machine grant refused")
	}
	for _, change := range []func(*Claims){
		func(c *Claims) { c.CapabilityKind = "" },
		func(c *Claims) { c.SessionID = "human-session" },
		func(c *Claims) { c.DirectHomeID = "foreign-home" },
		func(c *Claims) { c.IsSuper = true },
		func(c *Claims) { c.Audience = []string{AudienceMobile, AudienceAdmin} },
		func(c *Claims) { c.ExpiresAt = now },
		func(c *Claims) { c.ExpiresAt = now.Add(5*time.Minute + time.Second) },
	} {
		candidate := original
		change(&candidate)
		if validRafikiDirect(cfg, candidate, now) {
			t.Fatal("invalid machine authority accepted")
		}
	}
	cfg.RafikiServiceKey = ""
	if validRafikiDirect(cfg, original, now) {
		t.Fatal("disabled service accepted")
	}
}
