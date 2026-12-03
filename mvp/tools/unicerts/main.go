// unicerts: the certificate CLI (separate from the unicomm Rust library). Makes UniComm's local certificates work in your browser and on your machine.
//
//	unicerts install [CA.pem]             trust a CA (default: mvp/certs/ca.pem, the demo server's CA)
//	unicerts remove  [CA.pem]             untrust it (matched by fingerprint; nothing else is touched)
//	unicerts status  [CA.pem]             is it trusted?
//	unicerts add <name|ip>... [--out DIR] [--days N]   issue a P-384 cert from the unicomm CA ($UNICOMM_HOME or ~/.unicomm), trusting it if needed
//	unicerts list                         certificates issued into $UNICOMM_HOME/certs
//
// install/remove use the OS store: macOS System keychain, Linux anchors (Debian/Ubuntu, Fedora/RHEL), Windows Root,
// plus NSS (Chrome on Linux, Firefox profiles) when certutil is installed. They need sudo / an admin prompt.
// Private keys are never printed.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed SKILL.md
var skill string

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "setup", "install":
		err = setup(args)
	case "remove", "uninstall":
		err = removeAll(args)
	case "status":
		err = statusAll()
	case "trust":
		err = install(caArg(args))
	case "untrust":
		err = remove(caArg(args))
	case "add", "generate", "gen", "new":
		err = add(args)
	case "ca":
		err = caCmd(args)
	case "list":
		err = list()
	case "bundle":
		err = bundle(args)
	case "import":
		err = importFiles(args)
	case "help", "-h", "--help":
		usage()
	case "agent", "skill":
		fmt.Print(skill)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`unicerts: local HTTPS that your machine and every browser trust

  unicerts setup [domain...]    one step: create the CA, generate a cert (default: localhost 127.0.0.1 ::1),
                                trust it in the OS and all browsers. Files: ~/data/unicerts/<domain>/
  unicerts remove [--purge]     one step: untrust everywhere (--purge also deletes ~/data/unicerts)
  unicerts status               what is trusted and what certs exist

More (only if you need them):
  generate <name|ip>... [--out DIR] [--days N]       another cert
  import --cert F --key F [--ca F [--trust]] [--name DOMAIN]   bring a cert from anywhere
  bundle export|import <folder|s3://…> [--encrypt]   move certs between machines (UNICOMM_BUNDLE_PASSPHRASE)
  trust | untrust [CA.pem]      one specific CA      list | ca show      agent (instructions for AI agents)

setup/remove ask for sudo (admin on Windows). Restart the browser afterwards.
`)
}

// ---------- CA files ----------

func caArg(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	for _, c := range []string{"certs/ca.pem", "mvp/certs/ca.pem", "../../certs/ca.pem"} {
		if _, err := os.Stat(c); err == nil {
			p, _ := filepath.Abs(c)
			return p
		}
	}
	return "certs/ca.pem"
}

func readCert(path string) (*x509.Certificate, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("no CA at %s (start pq-mvp once, or pass a CA file): %w", path, err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("%s is not a PEM certificate", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	return c, b, err
}

func fp256(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}
func fp1(c *x509.Certificate) string {
	s := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}
func nick(c *x509.Certificate) string { return "unicomm-" + fp256(c)[:16] }

// ---------- trust store ----------

func run(name string, arg ...string) error {
	fmt.Println("  $", name, strings.Join(arg, " "))
	c := exec.Command(name, arg...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// isTTY: is stdin an interactive terminal (so sudo can prompt there)?
func isTTY() bool {
	// /dev/null is also a char device, so test for a controlling terminal sudo can actually prompt on.
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// admin runs a command with admin rights: sudo in a terminal; otherwise the OS password dialog
// (macOS osascript "with administrator privileges", Linux pkexec, Windows UAC via PowerShell RunAs).
func admin(name string, arg ...string) error {
	switch {
	case runtime.GOOS == "windows":
		if exec.Command("net", "session").Run() == nil { // already elevated
			return run(name, arg...)
		}
		q := make([]string, len(arg))
		for i, a := range arg {
			q[i] = "'" + strings.ReplaceAll(a, "'", "''") + "'"
		}
		return run("powershell", "-NoProfile", "-Command", "Start-Process -Wait -Verb RunAs -FilePath '"+name+"' -ArgumentList "+strings.Join(q, ","))
	case os.Geteuid() == 0:
		return run(name, arg...)
	case isTTY():
		return run("sudo", append([]string{name}, arg...)...)
	case runtime.GOOS == "darwin":
		cmd := shq(name)
		for _, a := range arg {
			cmd += " " + shq(a)
		}
		script := "do shell script " + strconvQuote(cmd) + " with prompt \"unicerts wants to change the certificate trust store\" with administrator privileges"
		return run("osascript", "-e", script)
	case have("pkexec"):
		return run("pkexec", append([]string{name}, arg...)...)
	default:
		return run("sudo", append([]string{name}, arg...)...)
	}
}

func strconvQuote(s string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\""
}

func inKeychain(c *x509.Certificate, kc string) bool {
	out, _ := exec.Command("security", "find-certificate", "-a", "-Z", kc).Output()
	return strings.Contains(strings.ToUpper(string(out)), fp1(c))
}

func have(name string) bool { _, err := exec.LookPath(name); return err == nil }

var linuxAnchors = []struct{ dir, refresh string }{
	{"/usr/local/share/ca-certificates", "update-ca-certificates"},
	{"/etc/pki/ca-trust/source/anchors", "update-ca-trust"},
	{"/etc/ca-certificates/trust-source/anchors", "trust"},
}

func install(path string) error {
	c, _, err := readCert(path)
	if err != nil {
		return err
	}
	fmt.Printf("trusting %q (%s)\n", c.Subject.CommonName, path)
	if !c.IsCA {
		return errors.New("that certificate is not a CA; pass the ca.pem, not a leaf")
	}
	switch runtime.GOOS {
	case "darwin":
		if isTTY() {
			err = admin("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", path)
		} else {
			// No terminal (IDE, agent, double-click): trust in the user's login keychain; macOS shows its own confirmation dialog.
			h, _ := os.UserHomeDir()
			err = run("security", "add-trusted-cert", "-r", "trustRoot", "-k", filepath.Join(h, "Library/Keychains/login.keychain-db"), path)
		}
	case "linux":
		err = errors.New("unknown distro: copy the CA into your trust anchor directory")
		for _, a := range linuxAnchors {
			if st, e := os.Stat(a.dir); e == nil && st.IsDir() {
				if err = admin("cp", path, filepath.Join(a.dir, nick(c)+".crt")); err == nil {
					if a.refresh == "trust" {
						err = admin("trust", "extract-compat")
					} else {
						err = admin(a.refresh)
					}
				}
				break
			}
		}
	case "windows":
		err = admin("certutil", "-addstore", "-f", "Root", path)
	default:
		err = fmt.Errorf("unsupported OS %s", runtime.GOOS)
	}
	if err != nil {
		return err
	}
	nss(true, path, nick(c))
	fmt.Println("done. Restart the browser (Chrome/Edge/Safari use the OS store; Firefox via NSS or security.enterprise_roots.enabled).")
	return nil
}

func remove(path string) error {
	c, _, err := readCert(path)
	if err != nil {
		return err
	}
	fmt.Printf("removing trust for %q\n", c.Subject.CommonName)
	switch runtime.GOOS {
	case "darwin":
		h, _ := os.UserHomeDir()
		login := filepath.Join(h, "Library/Keychains/login.keychain-db")
		if inKeychain(c, login) {
			exec.Command("security", "remove-trusted-cert", path).Run()
			err = run("security", "delete-certificate", "-Z", fp1(c), login)
		}
		if err == nil && inKeychain(c, "/Library/Keychains/System.keychain") {
			err = admin("security", "delete-certificate", "-t", "-Z", fp1(c), "/Library/Keychains/System.keychain")
		}
	case "linux":
		for _, a := range linuxAnchors {
			f := filepath.Join(a.dir, nick(c)+".crt")
			if _, e := os.Stat(f); e == nil {
				if err = admin("rm", f); err == nil {
					switch a.refresh {
					case "update-ca-certificates":
						err = admin(a.refresh, "--fresh")
					case "trust":
						err = admin("trust", "extract-compat")
					default:
						err = admin(a.refresh)
					}
				}
			}
		}
	case "windows":
		err = admin("certutil", "-delstore", "Root", fp1(c))
	}
	nss(false, path, nick(c))
	if err == nil {
		fmt.Println("done. Restart the browser.")
	}
	return err
}

func trusted(c *x509.Certificate) bool {
	switch runtime.GOOS {
	case "darwin":
		// trusted = macOS accepts it as an SSL root (not merely present in a keychain)
		f, err := os.CreateTemp("", "unicerts-*.pem")
		if err != nil {
			return false
		}
		defer os.Remove(f.Name())
		pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		f.Close()
		return exec.Command("security", "verify-cert", "-q", "-c", f.Name(), "-p", "ssl").Run() == nil
	case "linux":
		for _, a := range linuxAnchors {
			if _, e := os.Stat(filepath.Join(a.dir, nick(c)+".crt")); e == nil {
				return true
			}
		}
	case "windows":
		return exec.Command("certutil", "-verifystore", "Root", fp1(c)).Run() == nil
	}
	return false
}

func status(path string) error {
	c, _, err := readCert(path)
	if err != nil {
		return err
	}
	if trusted(c) {
		fmt.Printf("trusted: %s (%s)\n", c.Subject.CommonName, path)
		return nil
	}
	fmt.Printf("NOT trusted: %s (%s)  -> unicerts install\n", c.Subject.CommonName, path)
	os.Exit(1)
	return nil
}

// nss adds/removes the CA in NSS databases (Chrome/Chromium on Linux, every Firefox profile) when certutil exists.
// On Windows certutil is the OS tool, not NSS, so this is skipped there.
func nss(add bool, path, name string) {
	firefoxEnterpriseRoots(add)
	if runtime.GOOS == "windows" || !have("certutil") {
		return
	}
	home, _ := os.UserHomeDir()
	var dbs []string
	if st, e := os.Stat(filepath.Join(home, ".pki/nssdb")); e == nil && st.IsDir() {
		dbs = append(dbs, filepath.Join(home, ".pki/nssdb"))
	}
	for _, g := range []string{"Library/Application Support/Firefox/Profiles/*", ".mozilla/firefox/*", "snap/firefox/common/.mozilla/firefox/*"} {
		m, _ := filepath.Glob(filepath.Join(home, g))
		for _, p := range m {
			if _, e := os.Stat(filepath.Join(p, "cert9.db")); e == nil {
				dbs = append(dbs, p)
			}
		}
	}
	for _, d := range dbs {
		var e error
		if add {
			e = exec.Command("certutil", "-d", "sql:"+d, "-A", "-t", "C,,", "-n", name, "-i", path).Run()
		} else {
			e = exec.Command("certutil", "-d", "sql:"+d, "-D", "-n", name).Run()
		}
		if e == nil {
			fmt.Printf("  NSS: %s %s\n", map[bool]string{true: "trusted in", false: "removed from"}[add], d)
		}
	}
}

// ---------- issuing (same home layout as the unicomm CLI: ca/ca.pem, ca/ca-key.pem, certs/<name>/) ----------

// home: $UNICERTS_HOME, else ~/data/unicerts. Layout: ca/ (the local CA) and <domain>/ (cert.pem, key.pem, ca.pem) per issued or imported cert.
func home() string {
	if h := os.Getenv("UNICERTS_HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "data", "unicerts")
}

// certDir is where a domain's files live: ~/data/unicerts/<domain>/ ("*" becomes "_wildcard"; "ca" is reserved).
func certDir(domain string) string {
	d := strings.ReplaceAll(domain, "*", "_wildcard")
	if d == "ca" {
		d = "ca_domain"
	}
	return filepath.Join(home(), d)
}

// certDirs lists every domain folder (anything with a cert.pem, except ca/).
func certDirs() []string {
	ents, _ := os.ReadDir(home())
	var out []string
	for _, e := range ents {
		if e.IsDir() && e.Name() != "ca" {
			if _, err := os.Stat(filepath.Join(home(), e.Name(), "cert.pem")); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	sort.Strings(out)
	return out
}

func writeKey(path string, k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

func serial() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)); return n }

// ensureCA creates a P-384 CA in $UNICOMM_HOME/ca if none exists (no-op otherwise).
func ensureCA() (*x509.Certificate, any, string, error) {
	d := filepath.Join(home(), "ca")
	caPath, keyPath := filepath.Join(d, "ca.pem"), filepath.Join(d, "ca-key.pem")
	if _, err := os.Stat(caPath); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, nil, "", err
		}
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		host, _ := os.Hostname()
		t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "UniComm Local CA (" + host + ")", Organization: []string{"UniComm local development"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if err != nil {
			return nil, nil, "", err
		}
		if err := writeKey(keyPath, k); err != nil {
			return nil, nil, "", err
		}
		if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return nil, nil, "", err
		}
		os.WriteFile(filepath.Join(d, "name"), []byte(t.Subject.CommonName), 0o644)
		fmt.Println("created CA", caPath, "(key 0600, never share)")
	}
	ca, _, err := readCert(caPath)
	if err != nil {
		return nil, nil, "", err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("CA key missing (%s): %w", keyPath, err)
	}
	blk, _ := pem.Decode(kb)
	if blk == nil {
		return nil, nil, "", errors.New("CA key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		if ek, e2 := x509.ParseECPrivateKey(blk.Bytes); e2 == nil {
			key, err = ek, nil
		}
	}
	return ca, key, caPath, err
}

func add(args []string) error {
	var names []string
	out, days := "", 397
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--out":
			i++
			if i < len(args) {
				out = args[i]
			}
		case "--days":
			i++
			if i < len(args) {
				days, _ = strconv.Atoi(args[i])
			}
		default:
			names = append(names, args[i])
		}
	}
	if len(names) == 0 {
		return errors.New("usage: unicerts add <name|ip>... [--out DIR] [--days N]")
	}
	if days < 1 || days > 397 {
		return errors.New("--days must be 1..397 (browsers reject longer leaf lifetimes)")
	}
	ca, caKey, caPath, err := ensureCA()
	if err != nil {
		return err
	}
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: names[0]}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, days),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca, &k.PublicKey, caKey)
	if err != nil {
		return err
	}
	if out == "" {
		out = certDir(names[0])
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	caPEM, _ := os.ReadFile(caPath)
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(out, "cert.pem"), append(leaf, caPEM...), 0o644); err != nil {
		return err
	}
	if err := writeKey(filepath.Join(out, "key.pem"), k); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "ca.pem"), caPEM, 0o644); err != nil {
		return err
	}
	if store := certDir(names[0]); filepath.Clean(out) != filepath.Clean(store) {
		os.MkdirAll(store, 0o755)
		os.WriteFile(filepath.Join(store, "cert.pem"), append(leaf, caPEM...), 0o644)
		kb, _ := os.ReadFile(filepath.Join(out, "key.pem"))
		os.WriteFile(filepath.Join(store, "key.pem"), kb, 0o600)
		os.WriteFile(filepath.Join(store, "ca.pem"), caPEM, 0o644)
	}
	fmt.Printf("issued %s, valid %d days (ECDSA P-384)\n  %s/cert.pem (chain)\n  %s/key.pem (0600)\n  %s/ca.pem\n", strings.Join(names, ", "), days, out, out, out)
	if !trusted(ca) {
		fmt.Println("the unicomm CA is not trusted on this machine yet:")
		return install(caPath)
	}
	return nil
}

func list() error {
	n := 0
	for _, name := range certDirs() {
		c, _, err := readCert(filepath.Join(home(), name, "cert.pem"))
		if err != nil {
			continue
		}
		n++
		state := "valid"
		if time.Now().After(c.NotAfter) {
			state = "EXPIRED"
		}
		sans := append([]string{}, c.DNSNames...)
		for _, ip := range c.IPAddresses {
			sans = append(sans, ip.String())
		}
		fmt.Printf("%-28s %-7s until %s  %s\n", name, state, c.NotAfter.Format("2006-01-02"), strings.Join(sans, " "))
	}
	if n == 0 {
		fmt.Println("no certificates yet in", home(), "(unicerts setup)")
	}
	return nil
}

const ffLine = "user_pref(\"security.enterprise_roots.enabled\", true); // unicerts\n"

// firefoxEnterpriseRoots makes every Firefox profile on macOS/Windows trust the OS store (where install put the CA),
// so Firefox works without NSS tools. remove takes the line out again.
func firefoxEnterpriseRoots(add bool) {
	home, _ := os.UserHomeDir()
	var globs []string
	switch runtime.GOOS {
	case "darwin":
		globs = []string{"Library/Application Support/Firefox/Profiles/*"}
	case "windows":
		globs = []string{"AppData/Roaming/Mozilla/Firefox/Profiles/*"}
	default:
		return
	}
	for _, g := range globs {
		ps, _ := filepath.Glob(filepath.Join(home, g))
		for _, p := range ps {
			if st, e := os.Stat(p); e != nil || !st.IsDir() {
				continue
			}
			f := filepath.Join(p, "user.js")
			b, _ := os.ReadFile(f)
			has := strings.Contains(string(b), ffLine)
			if add && !has {
				os.WriteFile(f, append(b, ffLine...), 0o644)
				fmt.Println("  Firefox: enterprise roots on in", p)
			} else if !add && has {
				os.WriteFile(f, []byte(strings.ReplaceAll(string(b), ffLine, "")), 0o644)
				fmt.Println("  Firefox: enterprise roots line removed from", p)
			}
		}
	}
}

func caCmd(args []string) error {
	if len(args) == 0 || (args[0] != "init" && args[0] != "show") {
		return errors.New("usage: unicerts ca init | ca show")
	}
	ca, _, path, err := ensureCA()
	if err != nil {
		return err
	}
	state := "NOT trusted (unicerts install " + path + ")"
	if trusted(ca) {
		state = "trusted"
	}
	fmt.Printf("%s\n  %s\n  valid until %s, ECDSA P-384, %s\n", ca.Subject.CommonName, path, ca.NotAfter.Format("2006-01-02"), state)
	return nil
}

// demoCA is the UniComm demo server's CA when run from the repo (mvp/certs/ca.pem), else "".
func demoCA() string {
	for _, c := range []string{"certs/ca.pem", "mvp/certs/ca.pem", "../../certs/ca.pem"} {
		if _, err := os.Stat(c); err == nil {
			p, _ := filepath.Abs(c)
			return p
		}
	}
	return ""
}

func setup(args []string) error {
	domains := args
	if len(domains) == 0 {
		domains = []string{"localhost", "127.0.0.1", "::1"}
	}
	if err := add(domains); err != nil { // creates the CA if needed and trusts it if it is not yet
		return err
	}
	if d := demoCA(); d != "" {
		if c, _, err := readCert(d); err == nil && !trusted(c) {
			fmt.Println("also trusting the UniComm demo server CA:")
			if err := install(d); err != nil {
				return err
			}
		}
	}
	fmt.Println("\nsetup done. Restart the browser. Undo everything with: unicerts remove")
	return nil
}

func removeAll(args []string) error {
	purge := len(args) > 0 && args[0] == "--purge"
	cas := []string{filepath.Join(home(), "ca", "ca.pem")}
	if d := demoCA(); d != "" {
		cas = append(cas, d)
	}
	for _, p := range cas {
		c, _, err := readCert(p)
		if err != nil {
			continue
		}
		if trusted(c) {
			if err := remove(p); err != nil {
				return err
			}
		} else {
			nss(false, p, nick(c)) // clean browser stores even if the OS store no longer has it
		}
	}
	if purge {
		if err := os.RemoveAll(home()); err != nil {
			return err
		}
		fmt.Println("deleted", home())
	} else {
		fmt.Println("files kept in", home(), "(unicerts remove --purge deletes them)")
	}
	return nil
}

func statusAll() error {
	cas := []string{filepath.Join(home(), "ca", "ca.pem")}
	if d := demoCA(); d != "" {
		cas = append(cas, d)
	}
	for _, p := range cas {
		if c, _, err := readCert(p); err == nil {
			s := "NOT trusted"
			if trusted(c) {
				s = "trusted"
			}
			fmt.Printf("%-12s %s (%s)\n", s, c.Subject.CommonName, p)
		}
	}
	return list()
}
