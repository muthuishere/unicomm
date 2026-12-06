package main

// Bundles: move a CA and issued certificates to another machine, a CI runner or teammates, via a folder or S3.
// The layout and the key encryption match the Rust unicomm CLI exactly (bundle v1), so either tool can read the other's:
//   DEST/MANIFEST, DEST/ca/ca.pem, DEST/ca/name, [DEST/ca/ca-key.pem(.enc)], DEST/certs/<name>/{cert.pem,key.pem(.enc),ca.pem}
// Encrypted file = "UNICOMM-ENC1" || salt(16) || nonce(12) || AES-256-GCM(ciphertext+tag), AAD = magic,
// key = PBKDF2-HMAC-SHA256(UNICOMM_BUNDLE_PASSPHRASE, salt, 600000). The passphrase comes only from the environment.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var magic = []byte("UNICOMM-ENC1")

func passphrase() ([]byte, error) {
	p := os.Getenv("UNICOMM_BUNDLE_PASSPHRASE")
	if p == "" {
		return nil, errors.New("set UNICOMM_BUNDLE_PASSPHRASE (for example via sec) to encrypt/decrypt keys")
	}
	if len(p) < 16 {
		return nil, errors.New("UNICOMM_BUNDLE_PASSPHRASE must be at least 16 characters")
	}
	return []byte(p), nil
}

func gcm(salt []byte) (cipher.AEAD, error) {
	pass, err := passphrase()
	if err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, string(pass), salt, 600_000, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func encrypt(data []byte) ([]byte, error) {
	salt, nonce := make([]byte, 16), make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	a, err := gcm(salt)
	if err != nil {
		return nil, err
	}
	out := append(append(append([]byte{}, magic...), salt...), nonce...)
	return a.Seal(out, nonce, data, magic), nil
}

func decrypt(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, magic) {
		return data, nil
	}
	r := data[len(magic):]
	if len(r) < 28 {
		return nil, errors.New("corrupted bundle file")
	}
	a, err := gcm(r[:16])
	if err != nil {
		return nil, err
	}
	pt, err := a.Open(nil, r[16:28], r[28:], magic)
	if err != nil {
		return nil, errors.New("wrong passphrase or corrupted bundle")
	}
	return pt, nil
}

func isKey(name string) bool { return strings.Contains(name, "key") }

// copyTree copies src into dst, mapping each file through f; key files are written 0600.
func copyTree(src, dst string, f func(name string, b []byte) (string, []byte, error)) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name, out, err := f(d.Name(), b)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		mode := fs.FileMode(0o644)
		if isKey(name) {
			mode = 0o600
		}
		return os.WriteFile(filepath.Join(dst, filepath.Dir(rel), name), out, mode)
	})
}

func s3cp(args ...string) error {
	if !have("aws") {
		return errors.New("aws CLI not found (needed for s3://). Export to a folder and upload it your way")
	}
	return run("aws", append([]string{"s3", "cp", "--recursive"}, args...)...)
}

func bundle(args []string) error {
	if len(args) < 2 || (args[0] != "export" && args[0] != "import") {
		return errors.New("usage: unicerts bundle export DEST [--encrypt] [--include-ca-key] | bundle import SRC [--out DIR] [--name CERT]   (DEST/SRC = folder or s3://bucket/prefix)")
	}
	op, loc := args[0], args[1]
	var enc, caKey bool
	var out, name string
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--encrypt":
			enc = true
		case "--include-ca-key":
			caKey = true
		case "--out":
			i++
			if i < len(args) {
				out = args[i]
			}
		case "--name":
			i++
			if i < len(args) {
				name = args[i]
			}
		default:
			return fmt.Errorf("unknown flag %s", args[i])
		}
	}
	if op == "export" {
		return bundleExport(loc, enc, caKey)
	}
	return bundleImport(loc, out, name)
}

func bundleExport(dest string, enc, includeCAKey bool) error {
	if enc {
		if _, err := passphrase(); err != nil {
			return err
		}
	}
	h := home()
	stage := dest
	if strings.HasPrefix(dest, "s3://") {
		t, err := os.MkdirTemp("", "unicerts-bundle-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(t)
		stage = t
	}
	if err := os.MkdirAll(filepath.Join(stage, "ca"), 0o755); err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(h, "ca", "ca.pem"))
	if err != nil {
		return fmt.Errorf("no CA in %s (unicerts add <name> creates one): %w", h, err)
	}
	os.WriteFile(filepath.Join(stage, "ca", "ca.pem"), ca, 0o644)
	if n, err := os.ReadFile(filepath.Join(h, "ca", "name")); err == nil {
		os.WriteFile(filepath.Join(stage, "ca", "name"), n, 0o644)
	}
	if includeCAKey {
		k, err := os.ReadFile(filepath.Join(h, "ca", "ca-key.pem"))
		if err != nil {
			return err
		}
		fn := "ca-key.pem"
		if enc {
			if k, err = encrypt(k); err != nil {
				return err
			}
			fn += ".enc"
		}
		if err := os.WriteFile(filepath.Join(stage, "ca", fn), k, 0o600); err != nil {
			return err
		}
	}
	for _, d := range certDirs() {
		err := copyTree(filepath.Join(h, d), filepath.Join(stage, "certs", d), func(n string, b []byte) (string, []byte, error) {
			if enc && n == "key.pem" {
				e, err := encrypt(b)
				return "key.pem.enc", e, err
			}
			return n, b, nil
		})
		if err != nil {
			return err
		}
	}
	host, _ := os.Hostname()
	os.WriteFile(filepath.Join(stage, "MANIFEST"), fmt.Appendf(nil, "unicomm bundle v1\nencrypted_keys=%v\nca_key_included=%v\ncreated_by=%s\n", enc, includeCAKey, host), 0o644)
	if !enc {
		fmt.Fprintln(os.Stderr, "warning: private keys are NOT encrypted in this bundle (use --encrypt for anything leaving this machine)")
	}
	if strings.HasPrefix(dest, "s3://") {
		if err := s3cp("--sse", "AES256", stage, dest); err != nil {
			return fmt.Errorf("aws s3 cp failed: %w", err)
		}
	}
	fmt.Println("exported bundle ->", dest)
	return nil
}

func bundleImport(src, out, name string) error {
	h := home()
	stage := src
	if strings.HasPrefix(src, "s3://") {
		t, err := os.MkdirTemp("", "unicerts-import-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(t)
		if err := s3cp(src, t); err != nil {
			return fmt.Errorf("aws s3 cp failed: %w", err)
		}
		stage = t
	}
	newCA, err := os.ReadFile(filepath.Join(stage, "ca", "ca.pem"))
	if err != nil {
		return fmt.Errorf("%s is not a unicomm bundle (no ca/ca.pem)", src)
	}
	if old, err := os.ReadFile(filepath.Join(h, "ca", "ca.pem")); err == nil && !bytes.Equal(old, newCA) {
		return fmt.Errorf("a different CA already exists in %s. Set UNICOMM_HOME to import into a separate home", h)
	}
	dec := func(n string, b []byte) (string, []byte, error) {
		if base, ok := strings.CutSuffix(n, ".enc"); ok {
			d, err := decrypt(b)
			return base, d, err
		}
		return n, b, nil
	}
	if err := copyTree(filepath.Join(stage, "ca"), filepath.Join(h, "ca"), dec); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Join(stage, "certs")); err == nil && st.IsDir() {
		ents, _ := os.ReadDir(filepath.Join(stage, "certs"))
		for _, e := range ents {
			if e.IsDir() {
				if err := copyTree(filepath.Join(stage, "certs", e.Name()), certDir(e.Name()), dec); err != nil {
					return err
				}
			}
		}
	}
	fmt.Println("imported into", h)
	if out == "" {
		return nil
	}
	pick := ""
	if name != "" {
		pick = certDir(name)
	} else if ds := certDirs(); len(ds) > 0 {
		pick = filepath.Join(h, ds[0])
	}
	if pick == "" {
		return errors.New("no certs in bundle")
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for _, f := range []string{"cert.pem", "key.pem", "ca.pem"} {
		b, err := os.ReadFile(filepath.Join(pick, f))
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if isKey(f) {
			mode = 0o600
		}
		if err := os.WriteFile(filepath.Join(out, f), b, mode); err != nil {
			return err
		}
	}
	fmt.Printf("placed %s -> %s\n", filepath.Base(pick), out)
	return nil
}

// importFiles: bring an existing cert/key pair (from anywhere: another CA, a server, a colleague) under $UNICOMM_HOME/certs/<name>.
func importFiles(args []string) error {
	var cert, key, ca, name string
	trustNow := false
	for i := 0; i < len(args); i++ {
		if args[i] == "--trust" {
			trustNow = true
			continue
		}
		if i+1 >= len(args) {
			break
		}
		switch args[i] {
		case "--cert":
			cert = args[i+1]
		case "--key":
			key = args[i+1]
		case "--ca":
			ca = args[i+1]
		case "--name":
			name = args[i+1]
		}
		i++
	}
	if cert == "" || key == "" {
		return errors.New("usage: unicerts import --cert cert.pem --key key.pem [--ca ca.pem [--trust]] [--name DOMAIN]")
	}
	c, cb, err := readCert(cert)
	if err != nil {
		return err
	}
	kb, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	if name == "" {
		name = c.Subject.CommonName
		if len(c.DNSNames) > 0 {
			name = c.DNSNames[0]
		}
	}
	d := certDir(name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	os.WriteFile(filepath.Join(d, "cert.pem"), cb, 0o644)
	if err := os.WriteFile(filepath.Join(d, "key.pem"), kb, 0o600); err != nil {
		return err
	}
	if ca != "" {
		b, err := os.ReadFile(ca)
		if err != nil {
			return err
		}
		os.WriteFile(filepath.Join(d, "ca.pem"), b, 0o644)
		if trustNow {
			return install(ca)
		}
	}
	fmt.Printf("imported %s -> %s (bundle export includes it; trust its CA with: unicerts install %s)\n", name, d, map[bool]string{true: ca, false: "<ca.pem>"}[ca != ""])
	return nil
}
