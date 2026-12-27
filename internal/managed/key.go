package managed

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Alg is the one signature scheme of this format: Ed25519 and ML-DSA-65
// (FIPS 204) together. A signature is good only when both halves verify, so
// it holds while either scheme holds. Every key and signature names it, so a
// later scheme is a new name, not a second format.
const Alg = "ed25519+ml-dsa-65"

// The first word of a key file says which half of the pair it is.
const (
	PublicKeyWord  = "zoyya-admin-key"
	PrivateKeyWord = "zoyya-signing-key"
)

// The sizes of the two halves. A private key is the two seeds, as komando
// keeps an Ed25519 private key as its seed.
const (
	edSigSize  = ed25519.SignatureSize
	edSeedSize = ed25519.SeedSize
	mlSeedSize = mldsa.PrivateKeySize
)

var mlParams = mldsa.MLDSA65()

// mlContext separates these signatures from any other use of the same key.
var mlOpts = &mldsa.Options{Context: "zoyya-managed"}

// sigSize is the size of one signature: the Ed25519 one, then the ML-DSA one.
var sigSize = edSigSize + mlParams.SignatureSize()

// ErrPrivateKey is the refusal of a private key where a public key belongs.
var ErrPrivateKey = errors.New("this is a private key; use the public key (.pub) file")

// PublicKey is an admin public key a device pins.
type PublicKey struct {
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey
	raw []byte // the Ed25519 key, then the ML-DSA key
}

// PrivateKey is an admin signing key. It never belongs on a managed device.
type PrivateKey struct {
	ed   ed25519.PrivateKey
	ml   *mldsa.PrivateKey
	seed []byte // the Ed25519 seed, then the ML-DSA seed
}

// NewKey makes a signing key.
func NewKey() (*PrivateKey, error) {
	seed := make([]byte, edSeedSize+mlSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return privateFromSeed(seed)
}

func privateFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != edSeedSize+mlSeedSize {
		return nil, fmt.Errorf("a %s private key is %d bytes", Alg, edSeedSize+mlSeedSize)
	}
	ml, err := mldsa.NewPrivateKey(mlParams, seed[edSeedSize:])
	if err != nil {
		return nil, err
	}
	return &PrivateKey{ed: ed25519.NewKeyFromSeed(seed[:edSeedSize]), ml: ml, seed: append([]byte(nil), seed...)}, nil
}

// Public is the public key of k.
func (k *PrivateKey) Public() PublicKey {
	edPub := k.ed.Public().(ed25519.PublicKey)
	mlPub := k.ml.PublicKey()
	return PublicKey{ed: edPub, ml: mlPub, raw: append(append([]byte(nil), edPub...), mlPub.Bytes()...)}
}

// Marshal is the text of a private key file: its word, Alg and the seeds in
// base64. It is not a String method, so a private key never lands in a
// message by accident.
func (k *PrivateKey) Marshal() string {
	return PrivateKeyWord + " " + Alg + " " + base64.StdEncoding.EncodeToString(k.seed)
}

func (k *PrivateKey) sign(msg []byte) []byte {
	ml, err := k.ml.SignDeterministic(msg, mlOpts)
	if err != nil {
		// The context is fixed and short and the key is valid: signing
		// cannot fail.
		panic("managed: ML-DSA signing failed: " + err.Error())
	}
	return append(ed25519.Sign(k.ed, msg), ml...)
}

// String is the text of a public key file: its word, Alg and the key in
// base64.
func (p PublicKey) String() string {
	return PublicKeyWord + " " + Alg + " " + base64.StdEncoding.EncodeToString(p.raw)
}

// Fingerprint names the key: sha256 of Alg, a zero byte and the key.
func (p PublicKey) Fingerprint() string {
	h := sha256.New()
	h.Write([]byte(Alg))
	h.Write([]byte{0})
	h.Write(p.raw)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func (p PublicKey) verify(msg, sig []byte) bool {
	if len(sig) != sigSize {
		return false
	}
	// Both halves are checked, whatever the first says.
	edOK := ed25519.Verify(p.ed, msg, sig[:edSigSize])
	mlOK := mldsa.Verify(p.ml, msg, sig[edSigSize:], mlOpts) == nil
	return edOK && mlOK
}

// ParsePublicKey reads the text of a public key file. A private key file is
// refused with ErrPrivateKey.
func ParsePublicKey(s string) (PublicKey, error) {
	raw, err := keyField(s, PublicKeyWord)
	if err != nil {
		return PublicKey{}, err
	}
	if len(raw) != ed25519.PublicKeySize+mlParams.PublicKeySize() {
		return PublicKey{}, fmt.Errorf("a %s public key is %d bytes, not %d", Alg, ed25519.PublicKeySize+mlParams.PublicKeySize(), len(raw))
	}
	ml, err := mldsa.NewPublicKey(mlParams, raw[ed25519.PublicKeySize:])
	if err != nil {
		return PublicKey{}, fmt.Errorf("the ML-DSA half of the key: %w", err)
	}
	return PublicKey{ed: ed25519.PublicKey(raw[:ed25519.PublicKeySize]), ml: ml, raw: raw}, nil
}

// ParsePrivateKey reads the text of a private key file.
func ParsePrivateKey(s string) (*PrivateKey, error) {
	seed, err := keyField(s, PrivateKeyWord)
	if err != nil {
		return nil, err
	}
	return privateFromSeed(seed)
}

// keyField checks the word and the algorithm of a key text and returns its
// key bytes.
func keyField(s, word string) ([]byte, error) {
	f := strings.Fields(s)
	if len(f) != 3 {
		return nil, fmt.Errorf("a key is three fields: %s %s <base64>", word, Alg)
	}
	switch {
	case word == PublicKeyWord && f[0] == PrivateKeyWord:
		return nil, ErrPrivateKey
	case f[0] != word:
		return nil, fmt.Errorf("the key starts with %.40q, not %s", f[0], word)
	case f[1] != Alg:
		return nil, fmt.Errorf("the key's algorithm is %.40q; this zoyya knows %s", f[1], Alg)
	}
	b, err := base64.StdEncoding.Strict().DecodeString(f[2])
	if err != nil {
		return nil, errors.New("the key is not base64")
	}
	return b, nil
}
