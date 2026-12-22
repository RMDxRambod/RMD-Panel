package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialStored0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node-credential.json")
	// A pre-existing loose file must end up tightened, not inherited.
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	cred := &Credential{NodeID: "node-1", Credential: "secret", InstanceID: "inst-1", JoinedAt: 1}
	if err := storeCredential(path, cred); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := loadCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	if *loaded != *cred {
		t.Fatalf("loaded credential = %+v", loaded)
	}
	if missing, err := loadCredential(filepath.Join(dir, "nope.json")); err != nil || missing != nil {
		t.Fatalf("missing credential = %v, %v", missing, err)
	}
}

func TestIdentityStableAndAppliedConfig0600(t *testing.T) {
	cfg := labConfig(t, nil)
	id1, err := loadOrCreateIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := loadOrCreateIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == "" || id1 != id2 {
		t.Fatalf("identity not stable: %q vs %q", id1, id2)
	}
	enabled := true
	if err := storeAppliedConfig(cfg, &appliedConfig{
		ConfigVersion: 7, Enabled: true,
		Config: &RemoteConfig{ConfigVersion: 7, Enabled: &enabled},
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.appliedConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("applied config mode = %o, want 600 (carries subscriber IPs)", info.Mode().Perm())
	}
	loaded, err := loadAppliedConfig(cfg)
	if err != nil || loaded.ConfigVersion != 7 || !loaded.Enabled {
		t.Fatalf("loaded applied config = %+v, %v", loaded, err)
	}
}
