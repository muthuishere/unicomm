package unicomm

// Post-quantum primitives (ML-KEM, ML-DSA, AES-256-GCM, hybrid sealed box) over the native core's uni_pqc_json.
// All of it is aws-lc-rs inside the Rust core; nothing here implements cryptography. Prototype, not audited.
// Binary values are []byte in Go (base64 on the wire). Errors are *Error with Code BadInput, BadKey, AuthFailed or Crypto.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/ebitengine/purego"
)

// PQC error codes (in addition to the codes in unicomm.go).
const (
	BadKey     = "BAD_KEY"     // key of the wrong size or algorithm
	AuthFailed = "AUTH_FAILED" // decryption failed authentication: wrong key, wrong aad, or modified message
	Crypto     = "CRYPTO"      // the crypto library refused the operation
)

// Algorithm names accepted by KeyGen and friends.
const (
	MLKEM768        = "ml-kem-768"
	MLKEM1024       = "ml-kem-1024"
	MLKEM1024X25519 = "ml-kem-1024+x25519" // sealed box only
	MLDSA65         = "ml-dsa-65"
	MLDSA87         = "ml-dsa-87"
	AES256GCM       = "aes-256-gcm" // KeyGen only
)

// KeyPair is a generated key pair. For ML-DSA the private key is PKCS#8 DER (seed form); for ML-KEM the FIPS 203 decapsulation key.
type KeyPair struct {
	Alg     string
	Public  []byte
	Private []byte
}

var (
	pqcOnce sync.Once
	pqcErr  error
	pqcJSON func(string, *uintptr) int32
)

func loadPQC() error {
	if err := load(); err != nil {
		return err
	}
	pqcOnce.Do(func() {
		defer func() {
			if r := recover(); r != nil {
				pqcErr = &Error{Code: LibraryLoad, Message: "native core has no uni_pqc_json", Hint: "rebuild the core: cargo build --release in mvp/"}
			}
		}()
		purego.RegisterLibFunc(&pqcJSON, libHandle, "uni_pqc_json")
	})
	return pqcErr
}

func pqcCall(op map[string]any) (map[string]any, error) {
	if err := loadPQC(); err != nil {
		return nil, err
	}
	in, _ := json.Marshal(op)
	var out uintptr
	pqcJSON(string(in), &out)
	var r map[string]any
	if err := json.Unmarshal([]byte(takeString(out)), &r); err != nil {
		return nil, &Error{Code: Crypto, Message: "invalid reply from native core: " + err.Error()}
	}
	if ok, _ := r["ok"].(bool); !ok {
		e := &Error{Code: Crypto}
		e.Code, _ = r["error_code"].(string)
		e.Message, _ = r["error"].(string)
		e.Hint, _ = r["hint"].(string)
		return nil, e
	}
	return r, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func field(r map[string]any, k string) ([]byte, error) {
	s, _ := r[k].(string)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, &Error{Code: Crypto, Message: fmt.Sprintf("native core returned bad base64 for %q", k)}
	}
	return b, nil
}

// PQCAlgorithms returns the native description of every algorithm (names, sizes, standards, CNSA 2.0 status).
func PQCAlgorithms() ([]map[string]any, error) {
	r, err := pqcCall(map[string]any{"op": "algorithms"})
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, a := range r["algorithms"].([]any) {
		out = append(out, a.(map[string]any))
	}
	return out, nil
}

// KeyGen creates a key pair: MLKEM768, MLKEM1024, MLKEM1024X25519 (sealed-box key), MLDSA65 or MLDSA87.
func KeyGen(alg string) (*KeyPair, error) {
	r, err := pqcCall(map[string]any{"op": "keygen", "alg": alg})
	if err != nil {
		return nil, err
	}
	kp := &KeyPair{Alg: r["alg"].(string)}
	if kp.Public, err = field(r, "public_key"); err != nil {
		return nil, err
	}
	kp.Private, err = field(r, "private_key")
	return kp, err
}

// NewAESKey returns 32 random bytes for AESSeal/AESOpen.
func NewAESKey() ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "keygen", "alg": AES256GCM})
	if err != nil {
		return nil, err
	}
	return field(r, "key")
}

// KEMEncapsulate returns a ciphertext for the holder of publicKey and the shared secret (32 bytes). alg: MLKEM768 or MLKEM1024.
func KEMEncapsulate(alg string, publicKey []byte) (ciphertext, sharedSecret []byte, err error) {
	r, err := pqcCall(map[string]any{"op": "encapsulate", "alg": alg, "public_key": b64(publicKey)})
	if err != nil {
		return nil, nil, err
	}
	if ciphertext, err = field(r, "ciphertext"); err != nil {
		return nil, nil, err
	}
	sharedSecret, err = field(r, "shared_secret")
	return
}

// KEMDecapsulate recovers the shared secret. ML-KEM uses implicit rejection: a modified ciphertext yields a different secret, not an error.
func KEMDecapsulate(alg string, privateKey, ciphertext []byte) ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "decapsulate", "alg": alg, "private_key": b64(privateKey), "ciphertext": b64(ciphertext)})
	if err != nil {
		return nil, err
	}
	return field(r, "shared_secret")
}

// Sign signs message with ML-DSA (alg MLDSA65 or MLDSA87; FIPS 204 pure mode, empty context).
func Sign(alg string, privateKey, message []byte) ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "sign", "alg": alg, "private_key": b64(privateKey), "message": b64(message)})
	if err != nil {
		return nil, err
	}
	return field(r, "signature")
}

// Verify reports whether signature is valid. A malformed public key is an error; a bad signature is (false, nil).
func Verify(alg string, publicKey, message, signature []byte) (bool, error) {
	r, err := pqcCall(map[string]any{"op": "verify", "alg": alg, "public_key": b64(publicKey), "message": b64(message), "signature": b64(signature)})
	if err != nil {
		return false, err
	}
	v, _ := r["valid"].(bool)
	return v, nil
}

// AESSeal encrypts with AES-256-GCM (32-byte key, random nonce). Result = nonce || ciphertext || tag. aad is authenticated, not encrypted.
func AESSeal(key, plaintext, aad []byte) ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "aead_seal", "key": b64(key), "plaintext": b64(plaintext), "aad": b64(aad)})
	if err != nil {
		return nil, err
	}
	return field(r, "sealed")
}

// AESOpen is the inverse of AESSeal; wrong key, aad or a modified message gives an *Error with Code AuthFailed.
func AESOpen(key, sealed, aad []byte) ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "aead_open", "key": b64(key), "sealed": b64(sealed), "aad": b64(aad)})
	if err != nil {
		return nil, err
	}
	return field(r, "plaintext")
}

// BoxEncrypt seals plaintext to a recipient's PUBLIC key (ML-KEM-1024, plus X25519 when the key is a MLKEM1024X25519 key,
// then HKDF-SHA384 and AES-256-GCM). alg is MLKEM1024X25519 (default when "") or MLKEM1024 and must match the key.
func BoxEncrypt(alg string, publicKey, plaintext, aad []byte) ([]byte, error) {
	op := map[string]any{"op": "box_seal", "public_key": b64(publicKey), "plaintext": b64(plaintext), "aad": b64(aad)}
	if alg != "" {
		op["alg"] = alg
	}
	r, err := pqcCall(op)
	if err != nil {
		return nil, err
	}
	return field(r, "sealed")
}

// BoxDecrypt opens a sealed box with the recipient's private key (the suite is read from the message).
func BoxDecrypt(privateKey, sealed, aad []byte) ([]byte, error) {
	r, err := pqcCall(map[string]any{"op": "box_open", "private_key": b64(privateKey), "sealed": b64(sealed), "aad": b64(aad)})
	if err != nil {
		return nil, err
	}
	return field(r, "plaintext")
}
