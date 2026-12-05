package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// linkservice runs the REAL Go linkservice (read-only source dir, built into a scratch dir) against a throwaway
// Postgres container, with N active links seeded by SQL (claiming over the API is rate limited to 5/day per account).
// It is the "Go relay path" of production: websocket accept, yamux client, httputil.ReverseProxy, plus the per-request
// link lookup in Postgres, the allowlist, the per-address and per-shop rate limits and the offline/queue plumbing.
type linkservice struct {
	dir, bin, tmp, pgName, pw, dbURL string
	pgPort                           int
	procs                            []*exec.Cmd
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sh(dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %.400s", name, strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

func newLinkservice(dir string) (*linkservice, error) {
	if _, err := os.Stat(filepath.Join(dir, "cmd", "linkservice-api", "main.go")); err != nil {
		return nil, fmt.Errorf("%s is not the linkservice source dir", dir)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found (Postgres for the linkservice)")
	}
	if _, err := sh("", nil, "docker", "info"); err != nil {
		return nil, fmt.Errorf("docker daemon not running")
	}
	l := &linkservice{dir: dir, pw: randHex(12)}
	var err error
	if l.tmp, err = os.MkdirTemp("", "relaybench-ls"); err != nil {
		return nil, err
	}
	l.bin = filepath.Join(l.tmp, "linkservice-api")
	fmt.Fprintln(os.Stderr, "building linkservice-api (read-only source) ...")
	if out, err := sh(dir, []string{"CGO_ENABLED=0"}, "go", "build", "-o", l.bin, "./cmd/linkservice-api"); err != nil {
		l.close()
		return nil, fmt.Errorf("build: %s", out)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	l.pgPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	l.pgName = "relaybench-pg-" + randHex(3)
	if out, err := sh("", nil, "docker", "run", "-d", "--rm", "--name", l.pgName, "-e", "POSTGRES_PASSWORD="+l.pw,
		"-p", fmt.Sprintf("127.0.0.1:%d:5432", l.pgPort), "postgres:17-alpine", "-c", "max_connections=1000"); err != nil {
		l.close()
		return nil, fmt.Errorf("postgres container: %s", out)
	}
	ready := false
	for range 60 {
		if _, err := sh("", nil, "docker", "exec", l.pgName, "pg_isready", "-U", "postgres"); err == nil {
			// pg_isready is true during the init restart; confirm with a real query
			if _, err := sh("", nil, "docker", "exec", l.pgName, "psql", "-U", "postgres", "-c", "select 1"); err == nil {
				ready = true
				break
			}
		}
		time.Sleep(time.Second)
	}
	if !ready {
		l.close()
		return nil, fmt.Errorf("postgres did not start")
	}
	if _, err := l.psql("postgres", "CREATE DATABASE linkservice_bench"); err != nil {
		l.close()
		return nil, err
	}
	l.dbURL = fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/linkservice_bench?sslmode=disable", l.pw, l.pgPort)
	if out, err := sh("", []string{"LINKS_OWNER_DATABASE_URL=" + l.dbURL}, l.bin, "migrate"); err != nil {
		l.close()
		return nil, fmt.Errorf("migrate: %s", out)
	}
	return l, nil
}

func (l *linkservice) psql(db, sql string) (string, error) {
	cmd := exec.Command("docker", "exec", "-i", l.pgName, "psql", "-q", "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1")
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("psql: %v: %.400s", err, out)
	}
	return string(out), nil
}

func (l *linkservice) close() {
	for _, p := range l.procs {
		if p.Process != nil {
			p.Process.Kill()
		}
	}
	if l.pgName != "" {
		exec.Command("docker", "rm", "-f", l.pgName).Run()
	}
	if l.tmp != "" {
		os.RemoveAll(l.tmp)
	}
}

const lsPrefix = "zzb"

// start runs the service with the library-default pool (poolMax 0: max(4, NumCPU)) or poolMax connections.
func (l *linkservice) startPool(poolMax int) func(n int) (*instance, error) {
	return func(n int) (*instance, error) { return l.start(n, poolMax) }
}

func (l *linkservice) start(n, poolMax int) (*instance, error) {
	seed := fmt.Sprintf(`
TRUNCATE relay_routes, links, app_keys, registrations, users CASCADE;
INSERT INTO users (email, firebase_uid) SELECT 'bench'||i||'@example.com', 'bench-'||i FROM generate_series(0,%[1]d-1) i;
INSERT INTO registrations (user_id, email, shop_name, owner_name, phone, business_type, country, terms_version, terms_accepted_at)
  SELECT id, email, 'Bench', 'Bench', '+44'||lpad(substr(firebase_uid,7),9,'0'), 'test', 'GB', 'bench', now() FROM users;
INSERT INTO app_keys (user_id, key_hash, client)
  SELECT id, encode(sha256(('osk_'||encode(sha256(('benchkey-'||substr(firebase_uid,7))::bytea),'hex'))::bytea),'hex'), 'bench' FROM users;
INSERT INTO links (name, registration_id, status)
  SELECT '%[2]s'||lpad(substr(u.firebase_uid,7),5,'0'), r.id, 'active' FROM registrations r JOIN users u ON u.id=r.user_id;
`, n, lsPrefix)
	if out, err := l.psql("linkservice_bench", seed); err != nil {
		return nil, fmt.Errorf("seed: %s", out)
	}
	keys := make(map[string]string, n)
	for i := range n {
		h := sha256.Sum256([]byte(fmt.Sprintf("benchkey-%d", i)))
		keys[fmt.Sprintf("%s%05d", lsPrefix, i)] = "osk_" + hex.EncodeToString(h[:]) // the service wants osk_ + 64 hex
	}
	kb, _ := json.Marshal(keys)
	kf := filepath.Join(l.tmp, "keys.json")
	if err := os.WriteFile(kf, kb, 0o600); err != nil {
		return nil, err
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	poolURL := l.dbURL
	if poolMax > 0 {
		poolURL += "&pool_max_conns=" + strconv.Itoa(poolMax)
	}
	cmd := exec.Command(l.bin, "serve")
	cmd.Env = append(os.Environ(),
		"LINKS_OWNER_DATABASE_URL="+l.dbURL, "LINKS_DATABASE_URL="+poolURL, "LINKS_JWT_SECRET="+randHex(24),
		"LINKS_FIREBASE_PROJECT_ID=bench", "LINKS_TURNSTILE_SECRET=bench", "LINKS_TURNSTILE=off", "LINKS_INSECURE_COOKIES=1",
		"LINKS_TRUSTED_PROXIES=127.0.0.1/32", "LINKS_ADDR="+addr, "LINKS_METRICS_ADDR=off", "LINKS_INSTANCE=bench", "LOG_LEVEL=warn")
	cmd.Stdout, cmd.Stderr = io.Discard, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	l.procs = append(l.procs, cmd)
	up := false
	for range 100 {
		if res, err := http.Get("http://" + addr + "/up"); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				up = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !up {
		cmd.Process.Kill()
		return nil, fmt.Errorf("linkservice did not answer /up on %s", addr)
	}
	return &instance{ShopURL: "ws://" + addr + "/v1/relay", PID: cmd.Process.Pid, KeysFile: kf, Prefix: lsPrefix,
		Stop: func() { cmd.Process.Kill(); cmd.Wait() },
		Req: func(shop int, ip, method, path string, body io.Reader) *http.Request {
			req, _ := http.NewRequest(method, "http://"+addr+path, body)
			req.Host = fmt.Sprintf("%s%05d.ownshopai.store", lsPrefix, shop)
			req.Header.Set("CF-Connecting-IP", ip)
			return req
		}}, nil
}

var _ = strconv.Itoa
