package unicomm

import (
	"bytes"
	"errors"
	"testing"
)

func mustCode(t *testing.T, err error, code string) {
	t.Helper()
	var ue *Error
	if !errors.As(err, &ue) || ue.Code != code {
		t.Fatalf("want error code %s, got %v", code, err)
	}
}

func TestKEM(t *testing.T) {
	for _, alg := range []string{MLKEM768, MLKEM1024} {
		kp, err := KeyGen(alg)
		if err != nil {
			t.Fatal(err)
		}
		ct, ss, err := KEMEncapsulate(alg, kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		ss2, err := KEMDecapsulate(alg, kp.Private, ct)
		if err != nil || !bytes.Equal(ss, ss2) || len(ss) != 32 {
			t.Fatalf("%s: shared secrets differ (%v)", alg, err)
		}
	}
	kp, _ := KeyGen(MLKEM768)
	_, _, err := KEMEncapsulate(MLKEM1024, kp.Public)
	mustCode(t, err, BadKey)
}

func TestSignVerify(t *testing.T) {
	for _, alg := range []string{MLDSA65, MLDSA87} {
		kp, err := KeyGen(alg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(alg, kp.Private, []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := Verify(alg, kp.Public, []byte("hello"), sig); !ok || err != nil {
			t.Fatalf("%s: valid signature rejected (%v)", alg, err)
		}
		if ok, err := Verify(alg, kp.Public, []byte("hellp"), sig); ok || err != nil {
			t.Fatalf("%s: modified message accepted (%v)", alg, err)
		}
	}
	_, err := Verify(MLDSA87, []byte{1, 2, 3}, nil, nil)
	mustCode(t, err, BadKey)
}

func TestAES(t *testing.T) {
	key, err := NewAESKey()
	if err != nil || len(key) != 32 {
		t.Fatal(err)
	}
	sealed, err := AESSeal(key, []byte("secret"), []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := AESOpen(key, sealed, []byte("ctx"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("round trip failed: %v", err)
	}
	_, err = AESOpen(key, sealed, []byte("other"))
	mustCode(t, err, AuthFailed)
}

func TestSealedBox(t *testing.T) {
	for _, alg := range []string{MLKEM1024, MLKEM1024X25519} {
		kp, err := KeyGen(alg)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := BoxEncrypt(alg, kp.Public, []byte("hi there"), []byte("a"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := BoxDecrypt(kp.Private, sealed, []byte("a"))
		if err != nil || string(pt) != "hi there" {
			t.Fatalf("%s: round trip failed: %v", alg, err)
		}
		_, err = BoxDecrypt(kp.Private, sealed, []byte("b"))
		mustCode(t, err, AuthFailed)
		sealed[len(sealed)-1] ^= 1
		_, err = BoxDecrypt(kp.Private, sealed, []byte("a"))
		mustCode(t, err, AuthFailed)
	}
}

func TestAlgorithms(t *testing.T) {
	a, err := PQCAlgorithms()
	if err != nil || len(a) < 6 {
		t.Fatalf("algorithms: %v %d", err, len(a))
	}
}
