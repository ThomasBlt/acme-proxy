package externalcas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/smallstep/certificates/cas/apiv1"
)

// fakeACME serves just enough of RFC 8555 (directory, nonce, newAccount) to
// exercise account lookup and registration without a real CA.
type fakeACME struct {
	accountExists   bool
	lookupProblem   string // when set, lookups fail with this problem type
	registerProblem string // when set, registrations fail with this problem type
	lookups         int
	registrations   int
}

func newFakeACME(t *testing.T, f *fakeACME) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	// lego only speaks HTTPS and newLegoClient uses the default transport, so trust
	// the test server's certificate there. Safe because this package's tests are serial.
	defaultTransport := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = defaultTransport })

	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, acme.Directory{
			NewNonceURL:   srv.URL + "/nonce",
			NewAccountURL: srv.URL + "/account",
			NewOrderURL:   srv.URL + "/order",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			t.Fatalf("decoding JWS: %v", err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			t.Fatalf("decoding JWS payload: %v", err)
		}
		var req acme.Account
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatalf("decoding account request: %v", err)
		}

		if req.OnlyReturnExisting {
			f.lookups++
			switch {
			case f.lookupProblem != "":
				writeJSON(t, w, http.StatusForbidden, acme.ProblemDetails{Type: f.lookupProblem})
				return
			case !f.accountExists:
				writeJSON(t, w, http.StatusBadRequest, acme.ProblemDetails{Type: acme.AccountDoesNotExistErrorType})
				return
			}
		} else {
			f.registrations++
			if f.registerProblem != "" {
				writeJSON(t, w, http.StatusForbidden, acme.ProblemDetails{Type: f.registerProblem})
				return
			}
			f.accountExists = true
		}
		w.Header().Set("Location", srv.URL+"/acct/1")
		writeJSON(t, w, http.StatusOK, acme.Account{Status: acme.StatusValid})
	})
	return srv
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatalf("writing response: %v", err)
	}
}

// newTestCAS builds an ExternalCAS pointed at the fake CA, with EAB configured.
func newTestCAS(t *testing.T, srv *httptest.Server) *ExternalCAS {
	t.Helper()
	cas, err := New(context.Background(), apiv1.Options{Config: mustMarshalConfig(t, &acmeProxyConfig{
		CaURL:          srv.URL + "/directory",
		Kid:            "test-kid",
		HmacKey:        base64.RawURLEncoding.EncodeToString(make([]byte, 32)), // HS256 needs a 256-bit key
		AccountKeyFile: filepath.Join(t.TempDir(), "account.key"),
	})})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return cas
}

func TestEnsureAccount_RegistersOnceWhenAccountMissing(t *testing.T) {
	f := &fakeACME{}
	cas := newTestCAS(t, newFakeACME(t, f))

	for range 3 {
		if err := cas.ensureAccount(cas.cfg); err != nil {
			t.Fatalf("ensureAccount() error: %v", err)
		}
	}

	if f.lookups != 1 || f.registrations != 1 {
		t.Errorf("lookups=%d registrations=%d, want 1 and 1", f.lookups, f.registrations)
	}
	if got := cas.account.Registration.Location; got == "" {
		t.Error("account registration has no location")
	}
}

func TestEnsureAccount_ReusesExistingAccount(t *testing.T) {
	f := &fakeACME{accountExists: true}
	cas := newTestCAS(t, newFakeACME(t, f))

	if err := cas.ensureAccount(cas.cfg); err != nil {
		t.Fatalf("ensureAccount() error: %v", err)
	}

	if f.lookups != 1 || f.registrations != 0 {
		t.Errorf("lookups=%d registrations=%d, want 1 and 0", f.lookups, f.registrations)
	}
}

func TestEnsureAccount_LookupErrorDoesNotRegisterAndRetries(t *testing.T) {
	f := &fakeACME{lookupProblem: "urn:ietf:params:acme:error:serverInternal"}
	cas := newTestCAS(t, newFakeACME(t, f))

	if err := cas.ensureAccount(cas.cfg); err == nil {
		t.Fatal("ensureAccount() succeeded, want error")
	}
	if f.lookups != 1 || f.registrations != 0 {
		t.Fatalf("lookups=%d registrations=%d, want 1 and 0", f.lookups, f.registrations)
	}
	if cas.account.Registration != nil {
		t.Fatal("account kept after a failed lookup")
	}

	f.lookupProblem = ""
	if err := cas.ensureAccount(cas.cfg); err != nil {
		t.Fatalf("retry ensureAccount() error: %v", err)
	}
	if f.lookups != 2 || f.registrations != 1 {
		t.Errorf("lookups=%d registrations=%d, want 2 and 1", f.lookups, f.registrations)
	}
}

func TestEnsureAccount_FailureIsReturnedAndRetried(t *testing.T) {
	const unauthorized = "urn:ietf:params:acme:error:unauthorized"
	f := &fakeACME{registerProblem: unauthorized}
	cas := newTestCAS(t, newFakeACME(t, f))

	if err := cas.ensureAccount(cas.cfg); err == nil {
		t.Fatal("ensureAccount() succeeded, want error")
	}
	if cas.account.Registration != nil {
		t.Fatal("account kept after a failed registration")
	}

	f.registerProblem = ""
	if err := cas.ensureAccount(cas.cfg); err != nil {
		t.Fatalf("retry ensureAccount() error: %v", err)
	}
	if f.lookups != 2 || f.registrations != 2 {
		t.Errorf("lookups=%d registrations=%d, want 2 and 2", f.lookups, f.registrations)
	}
}

func TestLoadAccountKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))

	t.Run("no path generates a key", func(t *testing.T) {
		key, err := loadAccountKey("")
		if err != nil || key == nil {
			t.Fatalf("loadAccountKey() = %v, %v; want a key", key, err)
		}
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P384() {
			t.Errorf("key = %v, want P-384", key)
		}
	})

	t.Run("existing file is used and left untouched", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "account.key")
		if err := os.WriteFile(path, []byte(ecPEM), 0o400); err != nil {
			t.Fatal(err)
		}
		key, err := loadAccountKey(path)
		if err != nil {
			t.Fatalf("loadAccountKey() error: %v", err)
		}
		ecLoaded, ok := key.(*ecdsa.PrivateKey)
		if !ok || !ecLoaded.Equal(ecKey) {
			t.Error("loadAccountKey() returned a different key")
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != ecPEM {
			t.Errorf("key file was modified: %v", err)
		}
	})

	t.Run("missing file is created once and reused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "account.key")
		first, err := loadAccountKey(path)
		if err != nil {
			t.Fatalf("first loadAccountKey() error: %v", err)
		}
		ecFirst, ok := first.(*ecdsa.PrivateKey)
		if !ok || ecFirst.Curve != elliptic.P384() {
			t.Errorf("first.Curve = %v, want P-384", first)
		}
		second, err := loadAccountKey(path)
		if err != nil {
			t.Fatalf("second loadAccountKey() error: %v", err)
		}
		ecSecond, ok := second.(*ecdsa.PrivateKey)
		if !ok || !ecFirst.Equal(ecSecond) {
			t.Error("second start returned a different key")
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		// Windows does not map Unix permission bits, so only check them elsewhere.
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("key file mode = %v, want 0600", info.Mode().Perm())
		}
	})

	t.Run("missing directory fails", func(t *testing.T) {
		if _, err := loadAccountKey(filepath.Join(t.TempDir(), "missing", "account.key")); err == nil {
			t.Fatal("loadAccountKey() succeeded, want error")
		}
	})

	for name, value := range map[string]string{"not PEM": "not a key", "RSA key": rsaPEM} {
		t.Run(name+" fails and is kept", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "account.key")
			if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadAccountKey(path); err == nil {
				t.Fatal("loadAccountKey() succeeded, want error")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != value {
				t.Errorf("invalid key file was modified: %v", err)
			}
		})
	}

	if runtime.GOOS != "windows" {
		for _, perm := range []os.FileMode{0o644, 0o660, 0o604, 0o777} {
			t.Run(fmt.Sprintf("loose permissions %04o fail", perm), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "account.key")
				if err := os.WriteFile(path, []byte(ecPEM), perm); err != nil {
					t.Fatal(err)
				}
				if _, err := loadAccountKey(path); err == nil {
					t.Fatalf("loadAccountKey() with perm %04o succeeded, want error", perm)
				}
			})
		}
	}

	t.Run("symlink fails", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "target.key")
		if err := os.WriteFile(target, []byte(ecPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		symlink := filepath.Join(t.TempDir(), "symlink.key")
		if err := os.Symlink(target, symlink); err != nil {
			t.Skipf("symlink not supported: %v", err)
		}
		if _, err := loadAccountKey(symlink); err == nil {
			t.Fatal("loadAccountKey() on symlink succeeded, want error")
		}
	})

	t.Run("directory fails", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "keydir")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAccountKey(dir); err == nil {
			t.Fatal("loadAccountKey() on directory succeeded, want error")
		}
	})

	t.Run("curve mismatch fails", func(t *testing.T) {
		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p256DER, err := x509.MarshalECPrivateKey(p256Key)
		if err != nil {
			t.Fatal(err)
		}
		p256PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p256DER}))

		pathP256 := filepath.Join(t.TempDir(), "p256.key")
		if err := os.WriteFile(pathP256, []byte(p256PEM), 0o600); err != nil {
			t.Fatal(err)
		}
		// Asking for EC384 with a P-256 key must fail.
		if _, err := loadAccountKey(pathP256, certcrypto.EC384); err == nil {
			t.Fatal("loadAccountKey(P-256 key, EC384) succeeded, want error")
		}

		// Asking for EC256 with a P-384 key must fail.
		pathP384 := filepath.Join(t.TempDir(), "p384.key")
		if err := os.WriteFile(pathP384, []byte(ecPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAccountKey(pathP384, certcrypto.EC256); err == nil {
			t.Fatal("loadAccountKey(P-384 key, EC256) succeeded, want error")
		}
	})
}
