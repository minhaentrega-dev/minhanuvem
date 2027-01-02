package fbhttp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

type qrLoginTestEnv struct {
	store   *qrLoginStore
	storage *storage.Storage
	server  *settings.Server
	token   string // JWT do usuário "u" (ID 1), como o painel teria
}

func newQRLoginTestEnv(t *testing.T) *qrLoginTestEnv {
	t.Helper()
	key := []byte("test-signing-key")
	perm := users.Permissions{Download: true}
	return &qrLoginTestEnv{
		store:   newQRLoginStore(),
		storage: scopedUserStorage(t, t.TempDir(), perm, key),
		server:  &settings.Server{},
		token:   signToken(t, perm, key),
	}
}

func (e *qrLoginTestEnv) serve(handler handleFunc, method, body, auth string) *httptest.ResponseRecorder {
	var req *http.Request
	if body == "" {
		req, _ = http.NewRequest(method, "/", http.NoBody)
	} else {
		req, _ = http.NewRequest(method, "/", strings.NewReader(body))
	}
	req.RemoteAddr = "203.0.113.7:1234"
	if auth != "" {
		req.Header.Set("X-Auth", auth)
	}
	rec := httptest.NewRecorder()
	handle(handler, "", e.storage, e.server).ServeHTTP(rec, req)
	return rec
}

func (e *qrLoginTestEnv) create(t *testing.T) qrLoginCreateResponse {
	t.Helper()
	rec := e.serve(e.store.createHandler(), http.MethodPost, "", e.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d body=%q", rec.Code, rec.Body.String())
	}
	var resp qrLoginCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("create: JSON inválido: %v body=%q", err, rec.Body.String())
	}
	return resp
}

func (e *qrLoginTestEnv) exchange(code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"code": code})
	return e.serve(e.store.exchangeHandler(time.Hour), http.MethodPost, string(body), "")
}

func TestQRLoginCreateRequiresAuth(t *testing.T) {
	env := newQRLoginTestEnv(t)
	if rec := env.serve(env.store.createHandler(), http.MethodPost, "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("create sem auth = %d, quer 401", rec.Code)
	}
	if rec := env.serve(env.store.cancelHandler(), http.MethodDelete, "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("cancel sem auth = %d, quer 401", rec.Code)
	}
}

func TestQRLoginCreateShapeAndHashOnly(t *testing.T) {
	env := newQRLoginTestEnv(t)
	before := time.Now()
	resp := env.create(t)

	if resp.Username != "u" {
		t.Errorf("username = %q, quer u", resp.Username)
	}
	raw, err := base64.RawURLEncoding.DecodeString(resp.Code)
	if err != nil || len(raw) < 32 {
		t.Errorf("code não é base64url de >=32 bytes: len=%d err=%v", len(raw), err)
	}
	expiresAt, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil {
		t.Fatalf("expiresAt não é RFC3339: %q", resp.ExpiresAt)
	}
	if expiresAt.Before(before.Add(90*time.Second)) || expiresAt.After(time.Now().Add(2*time.Minute+time.Second)) {
		t.Errorf("expiresAt = %v, quer ~2min a partir de agora", expiresAt)
	}

	// Servidor guarda só o hash: a chave é sha256(code), nunca o código.
	hash := sha256.Sum256([]byte(resp.Code))
	env.store.mu.Lock()
	_, hasHash := env.store.codes[hash]
	count := len(env.store.codes)
	env.store.mu.Unlock()
	if !hasHash || count != 1 {
		t.Errorf("store deveria ter só a entrada pelo hash (hasHash=%v count=%d)", hasHash, count)
	}

	// E o hash não vaza na resposta.
	rec := env.serve(env.store.createHandler(), http.MethodPost, "", env.token)
	var resp2 qrLoginCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	hash2 := sha256.Sum256([]byte(resp2.Code))
	body := rec.Body.String()
	if strings.Contains(body, hex.EncodeToString(hash2[:])) ||
		strings.Contains(body, base64.RawURLEncoding.EncodeToString(hash2[:])) ||
		strings.Contains(body, base64.StdEncoding.EncodeToString(hash2[:])) {
		t.Errorf("hash vazou na resposta: %q", body)
	}
}

func TestQRLoginExchangeOnceAndTokenWorks(t *testing.T) {
	env := newQRLoginTestEnv(t)
	resp := env.create(t)

	rec := env.exchange(resp.Code)
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d body=%q", rec.Code, rec.Body.String())
	}
	token := strings.TrimSpace(rec.Body.String())

	// Mesmo formato do login normal: JWT HS256 com user + claims registradas.
	var claims authToken
	parsed, err := jwt.ParseWithClaims(token, &claims, func(*jwt.Token) (interface{}, error) {
		return []byte("test-signing-key"), nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("token inválido: %v", err)
	}
	if claims.User.ID != 1 || claims.User.Username != "u" || claims.ID == "" || claims.ExpiresAt == nil {
		t.Errorf("claims inesperadas: %+v", claims)
	}

	// Token funciona numa rota autenticada.
	protected := withUser(func(w http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		_, err := w.Write([]byte("ok:" + d.user.Username))
		return 0, err
	})
	if rec := env.serve(protected, http.MethodGet, "", token); rec.Code != http.StatusOK || rec.Body.String() != "ok:u" {
		t.Errorf("rota autenticada com token do QR: %d body=%q", rec.Code, rec.Body.String())
	}

	// Reuso: 401 com motivo legível.
	rec = env.exchange(resp.Code)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "já usado") {
		t.Errorf("reuso = %d body=%q, quer 401 legível", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), resp.Code) {
		t.Errorf("erro vazou o código")
	}
}

func TestQRLoginExchangeInvalidAndExpired(t *testing.T) {
	env := newQRLoginTestEnv(t)

	if rec := env.exchange("codigo-que-nao-existe"); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "inválido") {
		t.Errorf("inválido = %d body=%q, quer 401 legível", rec.Code, rec.Body.String())
	}
	if rec := env.exchange(""); rec.Code != http.StatusUnauthorized {
		t.Errorf("vazio = %d, quer 401", rec.Code)
	}

	// Relógio injetável: gera, avança além do TTL, troca falha como expirado.
	now := time.Now()
	env.store.now = func() time.Time { return now }
	resp := env.create(t)
	now = now.Add(qrLoginTTL + time.Second)
	rec := env.exchange(resp.Code)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "expirado") {
		t.Errorf("expirado = %d body=%q, quer 401 'expirado'", rec.Code, rec.Body.String())
	}
}

func TestQRLoginCancelAndRegenerateInvalidate(t *testing.T) {
	env := newQRLoginTestEnv(t)

	resp := env.create(t)
	if rec := env.serve(env.store.cancelHandler(), http.MethodDelete, "", env.token); rec.Code != http.StatusNoContent {
		t.Fatalf("cancel = %d, quer 204", rec.Code)
	}
	if rec := env.exchange(resp.Code); rec.Code != http.StatusUnauthorized {
		t.Errorf("exchange após cancel = %d, quer 401", rec.Code)
	}

	// Gerar outro invalida o pendente anterior do mesmo usuário.
	first := env.create(t)
	second := env.create(t)
	if first.Code == second.Code {
		t.Fatal("códigos gerados iguais")
	}
	if rec := env.exchange(first.Code); rec.Code != http.StatusUnauthorized {
		t.Errorf("código anterior após gerar outro = %d, quer 401", rec.Code)
	}
	if rec := env.exchange(second.Code); rec.Code != http.StatusOK {
		t.Errorf("código novo = %d body=%q, quer 200", rec.Code, rec.Body.String())
	}
}

func TestQRLoginExchangeConcurrentSingleWinner(t *testing.T) {
	env := newQRLoginTestEnv(t)
	resp := env.create(t)

	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = env.exchange(resp.Code).Code
		}()
	}
	wg.Wait()

	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		} else if c != http.StatusUnauthorized {
			t.Errorf("status inesperado na troca concorrente: %d", c)
		}
	}
	if ok != 1 {
		t.Errorf("trocas concorrentes com sucesso = %d, quer exatamente 1", ok)
	}
}

func TestQRLoginExchangeRateLimited(t *testing.T) {
	env := newQRLoginTestEnv(t)
	for i := range 10 {
		if rec := env.exchange("errado"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("tentativa %d = %d, quer 401", i+1, rec.Code)
		}
	}
	rec := env.exchange("errado")
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("11ª tentativa = %d, quer 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Errorf("429 sem Retry-After")
	}
}
