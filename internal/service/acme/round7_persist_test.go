package acme

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 7 bug 17: the cert/key pair was two independent atomic
// renames with no fsync — a crash between them left a new cert
// beside the old key, and neither rename was durable. Persist
// now writes a versioned generation and switches both canonical
// paths with one symlink swap, keeping the previous generation.
func TestPersistPairGenerationSwapAndPreviousKept(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, err := Persist(dir, "dns.example.com",
		[]byte("CERT-1"), []byte("KEY-1"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(certPath); string(got) != "CERT-1" {
		t.Fatalf("cert = %q", got)
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "KEY-1" {
		t.Fatalf("key = %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "dns.example.com.current")); err != nil {
		t.Fatalf("current link missing: %v", err)
	}
	// Second persist: both paths switch together, previous kept.
	if _, _, err := Persist(dir, "dns.example.com",
		[]byte("CERT-2"), []byte("KEY-2")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(certPath); string(got) != "CERT-2" {
		t.Fatalf("cert after swap = %q", got)
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "KEY-2" {
		t.Fatalf("key after swap = %q", got)
	}
	gens, _ := filepath.Glob(filepath.Join(dir, "dns.example.com.gen-*"))
	if len(gens) != 2 {
		t.Fatalf("generations kept = %d, want current+previous", len(gens))
	}
	// Third persist prunes to current+previous again.
	if _, _, err := Persist(dir, "dns.example.com",
		[]byte("CERT-3"), []byte("KEY-3")); err != nil {
		t.Fatal(err)
	}
	gens, _ = filepath.Glob(filepath.Join(dir, "dns.example.com.gen-*"))
	if len(gens) != 2 {
		t.Fatalf("generations after prune = %d", len(gens))
	}
	if got, _ := os.ReadFile(certPath); string(got) != "CERT-3" {
		t.Fatalf("cert after third = %q", got)
	}
}

func TestPersistMigratesLegacyPair(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dns.example.com.crt"),
		[]byte("OLD-CERT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dns.example.com.key"),
		[]byte("OLD-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, err := Persist(dir, "dns.example.com",
		[]byte("NEW-CERT"), []byte("NEW-KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(certPath); string(got) != "NEW-CERT" {
		t.Fatalf("cert = %q", got)
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "NEW-KEY" {
		t.Fatalf("key = %q", got)
	}
	// The legacy pair survives as the previous generation.
	found := false
	gens, _ := filepath.Glob(filepath.Join(dir, "dns.example.com.gen-*"))
	for _, gen := range gens {
		if raw, err := os.ReadFile(filepath.Join(gen, "cert.pem")); err == nil &&
			string(raw) == "OLD-CERT" {
			found = true
		}
	}
	if !found {
		t.Fatal("legacy pair not kept as previous generation")
	}
	_ = tls.Config{}
	if strings.Contains(certPath, "..") {
		t.Fatal("unsafe cert path")
	}
	if _, _, err := Persist(dir, "../evil", []byte("x"), []byte("y")); err == nil {
		t.Fatal("path-traversal domain accepted")
	}
}
