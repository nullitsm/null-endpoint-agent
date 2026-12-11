package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRotateAndConfirm(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/dev-1/token/rotate", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Device-Token") != "old-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid device credentials"}`))
			return
		}
		_, _ = w.Write([]byte(`{"device_token":"new-token","token_expires_at":"2027-03-11T00:00:00Z","token_generation":2,"pending_expires_at":"2026-12-11T01:00:00Z"}`))
	})
	mux.HandleFunc("/api/v1/agents/dev-1/token/rotate/confirm", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Device-Token") != "new-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid device credentials"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","already_confirmed":false,"token_generation":2,"token_expires_at":"2027-03-11T00:00:00Z"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cli, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rid, err := NewRotationID()
	if err != nil || len(rid) != 36 {
		t.Fatalf("NewRotationID = %q, %v", rid, err)
	}
	candidate, err := cli.RotateToken(context.Background(), "dev-1", "old-token", rid)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if candidate.DeviceToken != "new-token" || candidate.TokenGeneration != 2 {
		t.Fatalf("candidate mismatch: %+v", candidate)
	}
	confirmed, err := cli.ConfirmTokenRotation(context.Background(), "dev-1", candidate.DeviceToken, rid)
	if err != nil {
		t.Fatalf("ConfirmTokenRotation: %v", err)
	}
	if confirmed.TokenGeneration != 2 || confirmed.AlreadyConfirmed {
		t.Fatalf("confirm mismatch: %+v", confirmed)
	}
}

func TestTokenExpiredAndRotationConflictsMap(t *testing.T) {
	cases := []struct {
		status int
		detail string
		want   error
	}{
		{http.StatusUnauthorized, "device_token_expired", ErrTokenExpired},
		{http.StatusUnauthorized, "Invalid device credentials", ErrUnauthorized},
		{http.StatusConflict, "rotation_in_progress", ErrRotationInProgress},
		{http.StatusConflict, "device_token_rotation_too_early", ErrRotationTooEarly},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"detail":"` + tc.detail + `"}`))
		}))
		cli, err := New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cli.Heartbeat(context.Background(), "dev-1", "tok", HeartbeatRequest{Status: "online"})
		if !errors.Is(err, tc.want) {
			t.Errorf("detail %q: err = %v, want %v", tc.detail, err, tc.want)
		}
		srv.Close()
	}
	// Expired is also an unauthorized credential for stop-retrying logic.
	if !errors.Is(ErrTokenExpired, ErrUnauthorized) {
		t.Fatal("ErrTokenExpired must wrap ErrUnauthorized")
	}
}
