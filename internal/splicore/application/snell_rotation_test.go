package application_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/api"
	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
	"github.com/ike-sh/Splicore/internal/splicore/transport"
	"github.com/ike-sh/Splicore/protocol/snell/wire"
)

type snellRotationCommitFault struct {
	ports.MultiBindingRepository
	failNext, staged, uncertainNext atomic.Bool
}

func (r *snellRotationCommitFault) CommitOperation(ctx context.Context, op identity.Transaction, write func(ports.Writer) error) error {
	if r.uncertainNext.Swap(false) {
		if err := r.MultiBindingRepository.CommitOperation(ctx, op, write); err != nil {
			return err
		}
		// Model the outcome ambiguity reported to the service after the SQL
		// write. This fixture does not corrupt or manipulate the actual witness.
		return identity.Err(identity.StorageIntegrityUnverified, "synthetic Snell commit uncertainty")
	}
	if !r.failNext.Swap(false) {
		return r.MultiBindingRepository.CommitOperation(ctx, op, write)
	}
	return r.MultiBindingRepository.CommitOperation(ctx, op, func(w ports.Writer) error {
		if err := write(w); err != nil {
			return err
		}
		r.staged.Store(true)
		return errors.New("synthetic Snell rotation transaction fault")
	})
}

func TestSnellManagedBindingPSKRotation(t *testing.T) {
	for _, version := range []int{4, 5, 6} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			const oldPSK = "SyntheticSnellOriginalRotationPSK"
			const nextPSK = "SyntheticSnellReplacementRotationPSK"
			port := freePort(t)
			addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
			path := filepath.Join(t.TempDir(), "state", "state.db")
			var fault *snellRotationCommitFault
			s, store := setupProtocols(t, path, func(r ports.MultiBindingRepository) ports.Repository {
				fault = &snellRotationCommitFault{MultiBindingRepository: r}
				return fault
			}, registry.NativeCore)
			defer func() { stop(t, s, store) }()
			server := httptest.NewServer(api.Handler(s))
			defer server.Close()
			control := transport.TestClient(server.Client(), server.URL)
			defer control.Close()

			creation := doc(port, version)
			creation = append(creation[:len(creation)-1], fmt.Sprintf(`,"psk":%q}`, oldPSK)...)
			created := apply(t, s, creation)
			target := echoTarget(t, "127.0.0.1")
			payload := []byte("Snell managed TCP rotation payload")
			dialRaw := func() net.Conn {
				t.Helper()
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
				if err != nil {
					t.Fatal("managed listener not reachable", err)
				}
				if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					_ = c.Close()
					t.Fatal(err)
				}
				return c
			}
			open := func(psk string) net.Conn {
				t.Helper()
				key, err := wire.NewKey(version, psk)
				if err != nil {
					t.Fatal(err)
				}
				raw := dialRaw()
				stream, err := wire.ClientTCPNoReuse(raw, key, target)
				if err != nil {
					_ = raw.Close()
					t.Fatal(err)
				}
				return stream
			}
			checkEcho := func(c net.Conn) error {
				if n, err := c.Write(payload); err != nil {
					return err
				} else if n != len(payload) {
					return io.ErrShortWrite
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(c, got); err != nil {
					return err
				}
				if !bytes.Equal(got, payload) {
					return errors.New("echo payload mismatch")
				}
				return nil
			}
			checkRejected := func(psk string) {
				t.Helper()
				c := open(psk) // TCP dial must succeed; the Snell request must be rejected.
				defer c.Close()
				_, err := c.Write(payload)
				n := 0
				if err == nil {
					var b [1]byte
					n, err = c.Read(b[:])
				}
				var timeout net.Error
				if n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
					t.Fatal("expected Snell rejection, not a payload or a timeout")
				}
			}
			checkClosed := func(c net.Conn) {
				t.Helper()
				if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				n, err := c.Read(b[:])
				var timeout net.Error
				if n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
					t.Fatal("previous generation did not close its active connection")
				}
			}
			checkView := func() application.InboundView {
				t.Helper()
				v, err := control.Inbound(ctx, created.InboundID)
				if err != nil || v.Health != "healthy" || len(v.Bindings) != 1 || v.Bindings[0].BindingID != created.BindingID || v.Bindings[0].AccountID != created.AccountID || !v.Bindings[0].Enabled || len(v.Sessions) != 0 {
					t.Fatalf("invalid single binding view: %v", err)
				}
				b, err := json.Marshal(v)
				if err != nil || strings.Contains(string(b), oldPSK) || strings.Contains(string(b), nextPSK) || strings.Contains(string(b), `"active_sessions"`) {
					t.Fatal("management view exposed a secret or a detailed session list")
				}
				return v
			}
			checkStats := func(sessions, active, bytesEach int64) {
				t.Helper()
				want := ports.Stats{Sessions: sessions, Active: active, TCPSessions: sessions, TCPActive: active, Upload: bytesEach, Download: bytesEach}
				deadline := time.Now().Add(2 * time.Second)
				for {
					v := checkView()
					if v.Bindings[0].Stats == want && v.Stats == want {
						return
					}
					if time.Now().After(deadline) {
						t.Fatalf("unexpected binding counters: binding=%+v inbound=%+v want=%+v", v.Bindings[0].Stats, v.Stats, want)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			stored := func(psk string) (access.Binding, access.Credential) {
				t.Helper()
				b, err := store.Binding(ctx, created.InboundID)
				if err != nil {
					t.Fatal("load stored binding", err)
				}
				c, err := store.RevealCredential(ctx, b.CredentialID)
				p, ok := c.Payload.(access.PSKPayload)
				if err != nil || !ok || p.Key.Reveal() != psk || c.State != "active" {
					t.Fatal("unexpected committed credential")
				}
				return b, c
			}
			state, err := store.State(ctx)
			if err != nil {
				t.Fatal(err)
			}
			before, oldCredential := stored(oldPSK)
			request := application.BindingRequest{Action: "rotate", BindingID: created.BindingID, ResourceRevision: before.Revision, Revision: state.Revision, Credential: &application.CredentialInput{Kind: access.PSK, Value: nextPSK}}
			checkError := func(req application.BindingRequest, want identity.Code) {
				t.Helper()
				_, err := control.SetBinding(ctx, created.InboundID, req)
				var de *identity.Error
				if !errors.As(err, &de) || de.Code != want {
					t.Fatalf("unexpected binding outcome; wanted %s: %v", want, err)
				}
			}

			checkRejected(nextPSK)
			first := open(oldPSK)
			defer first.Close()
			if err = checkEcho(first); err != nil {
				t.Fatal("old credential before rotation", err)
			}
			checkStats(1, 1, int64(len(payload)))
			for _, action := range []string{"", "add", "delete", "revoke"} {
				req := request
				req.Action, req.Credential = action, nil
				checkError(req, identity.NotImplemented)
			}
			wrong := request
			wrong.ResourceRevision--
			checkError(wrong, identity.Conflict)
			wrong = request
			wrong.Revision--
			checkError(wrong, identity.Conflict)
			wrong = request
			wrong.BindingID, err = identity.NewID()
			if err != nil {
				t.Fatal(err)
			}
			checkError(wrong, identity.NotFound)
			for _, input := range []*application.CredentialInput{nil, {Kind: access.PSK, Value: oldPSK}, {Kind: access.PSK, Value: "short"}, {Kind: access.Password, Value: nextPSK}} {
				wrong = request
				wrong.Credential = input
				checkError(wrong, identity.Invalid)
			}
			checkStats(1, 1, int64(len(payload)))

			fault.failNext.Store(true)
			checkError(request, identity.Unavailable)
			checkClosed(first)
			if !fault.staged.Load() {
				t.Fatal("fault did not reach the transaction after staging rotation")
			}
			b, credential := stored(oldPSK)
			afterFault, err := store.State(ctx)
			if err != nil || afterFault.Revision != state.Revision || afterFault.PendingTransactions != 0 || b.Revision != before.Revision || credential.Revision != oldCredential.Revision {
				t.Fatal("failed rotation changed committed state")
			}
			checkStats(0, 0, 0)
			checkRejected(nextPSK)
			second := open(oldPSK)
			defer second.Close()
			if err = checkEcho(second); err != nil {
				t.Fatal("old credential did not work after rollback", err)
			}

			op, err := control.SetBinding(ctx, created.InboundID, request)
			if err != nil || op.State != identity.Committed {
				t.Fatal("rotation did not commit", err)
			}
			checkClosed(second)
			b, credential = stored(nextPSK)
			afterRotation, err := store.State(ctx)
			if err != nil || afterRotation.Revision != state.Revision+1 || afterRotation.PendingTransactions != 0 || b.ID != before.ID || b.AccountID != before.AccountID || b.CredentialID != before.CredentialID || b.Revision != before.Revision+1 || credential.Revision != oldCredential.Revision+1 {
				t.Fatal("rotation did not atomically advance the existing binding and credential")
			}
			checkStats(0, 0, 0)
			checkRejected(oldPSK)
			third := open(nextPSK)
			defer third.Close()
			if err = checkEcho(third); err != nil {
				t.Fatal("replacement credential did not relay traffic", err)
			}
			checkStats(1, 1, int64(len(payload)))
			if err = third.Close(); err != nil {
				t.Fatal(err)
			}
			checkStats(1, 0, int64(len(payload)))

			stop(t, s, store)
			assertReleased(t, port)
			if version == 5 {
				assertUDPReleased(t, port)
			}
			s, store = setupProtocols(t, path, nil, registry.NativeCore)
			stored(nextPSK)
			checkRejected(oldPSK)
			fourth := open(nextPSK)
			defer fourth.Close()
			if err = checkEcho(fourth); err != nil {
				t.Fatal("replacement credential did not survive restart", err)
			}
		})
	}
}

func TestSnellRotationUnverifiedStorageLeavesListenersClosed(t *testing.T) {
	ctx := context.Background()
	var fault *snellRotationCommitFault
	s, store := setupProtocols(t, filepath.Join(t.TempDir(), "state", "state.db"), func(r ports.MultiBindingRepository) ports.Repository {
		fault = &snellRotationCommitFault{MultiBindingRepository: r}
		return fault
	}, registry.NativeCore)
	defer stop(t, s, store)
	port := freePort(t)
	created := apply(t, s, doc(port, 5))
	const nextPSK = "SyntheticSnellCommitUncertaintyPSK"
	request := application.BindingRequest{Action: "rotate", BindingID: created.BindingID, ResourceRevision: 1, Revision: 1, Credential: &application.CredentialInput{Kind: access.PSK, Value: nextPSK}}
	fault.uncertainNext.Store(true)
	_, err := s.SetBinding(ctx, created.InboundID, request)
	var de *identity.Error
	if !errors.As(err, &de) || de.Code != identity.StorageIntegrityUnverified {
		t.Fatalf("integrity uncertainty was not preserved: %v", err)
	}
	view, err := s.Inbound(ctx, created.InboundID)
	if err != nil || view.Health != "stopped" {
		t.Fatalf("unverified generation was exposed: %v", err)
	}
	assertReleased(t, port)
	assertUDPReleased(t, port)
	binding, err := store.Binding(ctx, created.InboundID)
	if err != nil || binding.Revision != 2 {
		t.Fatalf("fixture did not exercise a committed SQL write: %v", err)
	}
	credential, err := store.RevealCredential(ctx, binding.CredentialID)
	psk, ok := credential.Payload.(access.PSKPayload)
	if err != nil || !ok || psk.Key.Reveal() != nextPSK {
		t.Fatal("fixture did not commit the replacement secret")
	}
}
