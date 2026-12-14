package vault

import (
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	v := New("master-a")
	ct, err := v.Encrypt("ghp_secret_token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "enc:v1:") || strings.Contains(ct, "ghp_secret_token") {
		t.Fatalf("ciphertext leaks or lacks prefix: %q", ct)
	}
	pt, err := v.Decrypt(ct)
	if err != nil || pt != "ghp_secret_token" {
		t.Fatalf("decrypt = %q, %v", pt, err)
	}
}

func TestEncryptIsRandomized(t *testing.T) {
	v := New("master-a")
	a, _ := v.Encrypt("same")
	b, _ := v.Encrypt("same")
	if a == b {
		t.Fatal("two encryptions of the same plaintext must differ (random nonce)")
	}
}

func TestEmptyPassesThrough(t *testing.T) {
	v := New("master-a")
	if ct, err := v.Encrypt(""); ct != "" || err != nil {
		t.Fatalf("Encrypt empty = %q, %v", ct, err)
	}
	if pt, err := v.Decrypt(""); pt != "" || err != nil {
		t.Fatalf("Decrypt empty = %q, %v", pt, err)
	}
}

func TestWrongKeyAndCorruptionRejected(t *testing.T) {
	ct, _ := New("master-a").Encrypt("secret")
	if _, err := New("master-b").Decrypt(ct); err == nil {
		t.Fatal("decrypt with a different master key must fail")
	}
	if _, err := New("master-a").Decrypt(ct[:len(ct)-4] + "AAAA"); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	if _, err := New("master-a").Decrypt("plain-token"); err == nil {
		t.Fatal("unprefixed value must be rejected")
	}
	if _, err := New("master-a").Decrypt("enc:v1:AA"); err == nil {
		t.Fatal("truncated ciphertext must be rejected")
	}
}

func TestNilVaultFailsClosed(t *testing.T) {
	var v *Vault
	if _, err := v.Encrypt("x"); err == nil {
		t.Fatal("nil vault Encrypt must error")
	}
	if _, err := v.Decrypt("enc:v1:AAAA"); err == nil {
		t.Fatal("nil vault Decrypt must error")
	}
}

func TestMaskSecret(t *testing.T) {
	cases := map[string]string{"": "", "  ": "", "abc": "***", "abcdef": "***", "ghp_abcd1234": "***1234"}
	for in, want := range cases {
		if got := MaskSecret(in); got != want {
			t.Errorf("MaskSecret(%q) = %q, want %q", in, got, want)
		}
	}
}
