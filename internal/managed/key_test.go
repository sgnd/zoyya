package managed

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestKeyRoundTrip(t *testing.T) {
	k := newKey(t)
	pub := k.Public()

	text := pub.String()
	if !strings.HasPrefix(text, PublicKeyWord+" "+Alg+" ") {
		t.Fatalf("public key %.40q does not name its use and algorithm", text)
	}
	back, err := ParsePublicKey(text)
	if err != nil {
		t.Fatal(err)
	}
	if back.Fingerprint() != pub.Fingerprint() {
		t.Fatal("the fingerprint changed in a round trip")
	}
	if !strings.HasPrefix(pub.Fingerprint(), "sha256:") || len(pub.Fingerprint()) != len("sha256:")+64 {
		t.Fatalf("fingerprint %q", pub.Fingerprint())
	}

	priv, err := ParsePrivateKey(k.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if priv.Public().Fingerprint() != pub.Fingerprint() {
		t.Fatal("the private key read back has another public key")
	}
}

func TestPublicKeyRefusesAPrivateKey(t *testing.T) {
	k := newKey(t)
	if _, err := ParsePublicKey(k.Marshal()); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("err %v, want ErrPrivateKey", err)
	}
}

func TestParsePublicKeyRefuses(t *testing.T) {
	good := newKey(t).Public().String()
	f := strings.Fields(good)
	for name, s := range map[string]string{
		"empty":          "",
		"no algorithm":   f[0] + " " + f[2],
		"other alg":      f[0] + " ed25519 " + f[2],
		"other word":     "ssh-ed25519 " + f[1] + " " + f[2],
		"not base64":     f[0] + " " + f[1] + " !!!!",
		"short":          f[0] + " " + f[1] + " " + f[2][:40],
		"trailing field": good + " extra",
	} {
		if _, err := ParsePublicKey(s); err == nil {
			t.Errorf("%s: a bad key was read", name)
		}
	}
}

// A key of the wrong size names the size it needs: 32 bytes of Ed25519 and
// 1952 of ML-DSA-65 (FIPS 204) for a public key, two 32-byte seeds for a
// private key.
func TestKeySizeInTheRefusal(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 30))
	if _, err := ParsePublicKey(PublicKeyWord + " " + Alg + " " + short); err == nil ||
		err.Error() != "a "+Alg+" public key is 1984 bytes, not 30" {
		t.Fatalf("public: %v", err)
	}
	if _, err := ParsePrivateKey(PrivateKeyWord + " " + Alg + " " + short); err == nil ||
		err.Error() != "a "+Alg+" private key is 64 bytes" {
		t.Fatalf("private: %v", err)
	}
}

func TestSignatureNeedsBothHalves(t *testing.T) {
	k := newKey(t)
	msg := []byte("message")
	sig := k.sign(msg)
	if !k.Public().verify(msg, sig) {
		t.Fatal("a good signature does not verify")
	}
	if k.Public().verify([]byte("other"), sig) {
		t.Fatal("a signature of another message verifies")
	}
	other := newKey(t)
	for name, s := range map[string][]byte{
		// The classical half of one key with the post-quantum half of
		// another: each half alone is a good signature of msg.
		"classical from another key": append(other.sign(msg)[:edSigSize:edSigSize], sig[edSigSize:]...),
		"post-quantum from another":  append(sig[:edSigSize:edSigSize], other.sign(msg)[edSigSize:]...),
		"short":                      sig[:len(sig)-1],
		"long":                       append(sig[:len(sig):len(sig)], 0),
	} {
		if k.Public().verify(msg, s) {
			t.Errorf("%s: verifies", name)
		}
	}
}
