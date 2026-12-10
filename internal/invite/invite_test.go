package invite

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestInvitationOnlyProvisionsAfterValidPinnedRedemption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	published := make(chan Invitation, 1)
	done := make(chan error, 1)
	var calls atomic.Int32
	want := Credential{User: "test-account", Password: "test-only-password"}
	go func() {
		done <- Serve(ctx, listener, "Anime", func(i Invitation) error {
			i.Host = "127.0.0.1"
			published <- i
			return nil
		}, func(context.Context) (Credential, error) {
			calls.Add(1)
			return want, nil
		})
	}()
	var active Invitation
	select {
	case active = <-published:
	case err := <-done:
		t.Fatalf("server stopped: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	code := active.Code()
	for _, change := range []func(*Invitation){
		func(i *Invitation) { i.Pin = make([]byte, 32) },
		func(i *Invitation) { i.Secret = make([]byte, 24) },
		func(i *Invitation) { i.Share = "Other" },
		func(i *Invitation) { i.Host = "8.8.8.8" },
	} {
		modified := active
		change(&modified)
		if _, _, err := Redeem(ctx, modified.Code(), port, active.Host, active.Share); err == nil {
			t.Fatal("accepted a mismatched invitation")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated request reached provisioning")
	}
	_, got, err := Redeem(ctx, code, port, active.Host, active.Share)
	if err != nil || got != want {
		t.Fatalf("valid redemption failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, _, err := Redeem(ctx, code, port, active.Host, active.Share); err == nil {
		t.Fatal("accepted a replay")
	}
	if calls.Load() != 1 {
		t.Fatal("provisioning must execute once")
	}
}
