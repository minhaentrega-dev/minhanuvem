package fbhttp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Login por QR Code (MinhaNuvem): um usuário já logado no painel gera um
// código de pareamento de uso único (POST /api/qr-login) e o app troca esse
// código por um JWT igual ao do login normal (POST /api/qr-login/exchange),
// sem senha passar pelo QR. O servidor guarda só o hash SHA-256 do código,
// em memória: restart invalida os pendentes, o que é aceitável (TTL de 2min).

const (
	qrLoginTTL       = 2 * time.Minute
	qrLoginCodeBytes = 32
	qrLoginBodySize  = 4 << 10 // 4 KiB, só {"code":"..."}
)

var (
	errQRLoginInvalid = errors.New("código inválido ou já usado, gere outro no painel")
	errQRLoginExpired = errors.New("código expirado, gere outro no painel")
)

type qrLoginEntry struct {
	userID    uint
	expiresAt time.Time
}

type qrLoginStore struct {
	mu      sync.Mutex
	codes   map[[sha256.Size]byte]qrLoginEntry
	ttl     time.Duration
	now     func() time.Time
	limiter *loginRateLimiter
}

func newQRLoginStore() *qrLoginStore {
	return &qrLoginStore{
		codes:   make(map[[sha256.Size]byte]qrLoginEntry),
		ttl:     qrLoginTTL,
		now:     time.Now,
		limiter: newLoginRateLimiter(10, time.Minute),
	}
}

func qrLoginHash(code string) [sha256.Size]byte {
	return sha256.Sum256([]byte(code))
}

// create gera um código novo para o usuário, invalidando qualquer pendente
// anterior dele e limpando os expirados. Devolve o código em claro (só vai
// na resposta) e o instante de expiração.
func (s *qrLoginStore) create(userID uint) (string, time.Time, error) {
	raw := make([]byte, qrLoginCodeBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	expiresAt := s.now().Add(s.ttl)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	for hash, entry := range s.codes {
		if entry.userID == userID {
			delete(s.codes, hash)
		}
	}
	s.codes[qrLoginHash(code)] = qrLoginEntry{userID: userID, expiresAt: expiresAt}
	return code, expiresAt, nil
}

// consume valida e queima o código atomicamente (uso único): quem troca
// primeiro ganha, reuso cai em errQRLoginInvalid.
func (s *qrLoginStore) consume(code string) (uint, error) {
	hash := qrLoginHash(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.codes[hash]
	if !ok {
		return 0, errQRLoginInvalid
	}
	delete(s.codes, hash)
	if !s.now().Before(entry.expiresAt) {
		return 0, errQRLoginExpired
	}
	return entry.userID, nil
}

func (s *qrLoginStore) cancel(userID uint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, entry := range s.codes {
		if entry.userID == userID {
			delete(s.codes, hash)
		}
	}
}

// pruneLocked remove expirados; chamador segura mu.
func (s *qrLoginStore) pruneLocked() {
	now := s.now()
	for hash, entry := range s.codes {
		if !now.Before(entry.expiresAt) {
			delete(s.codes, hash)
		}
	}
}

type qrLoginCreateResponse struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expiresAt"`
	Username  string `json:"username"`
}

// POST /api/qr-login (autenticado)
func (s *qrLoginStore) createHandler() handleFunc {
	return withUser(func(w http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		code, expiresAt, err := s.create(d.user.ID)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		err = json.NewEncoder(w).Encode(qrLoginCreateResponse{
			Code:      code,
			ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
			Username:  d.user.Username,
		})
		if err != nil {
			return http.StatusInternalServerError, err
		}
		return 0, nil
	})
}

// DELETE /api/qr-login (autenticado)
func (s *qrLoginStore) cancelHandler() handleFunc {
	return withUser(func(w http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		s.cancel(d.user.ID)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return 0, nil
	})
}

type qrLoginExchangeRequest struct {
	Code string `json:"code"`
}

// POST /api/qr-login/exchange (sem auth): troca o código pelo mesmo JWT do
// login normal (printToken: mesmas claims, expiração e revogação por jti).
// Erros são escritos aqui mesmo (retorno 0) para o corpo sair legível em
// português, e nunca contêm o código — nem no log do handle().
func (s *qrLoginStore) exchangeHandler(tokenExpireTime time.Duration) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		w.Header().Set("Cache-Control", "no-store")
		ip := clientIP(r)
		if limited, wait := s.limiter.retryAfter(ip); limited {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "muitas tentativas, aguarde um pouco e tente de novo", http.StatusTooManyRequests)
			return 0, nil
		}

		fail := func(msg string) (int, error) {
			s.limiter.recordFailure(ip)
			http.Error(w, msg, http.StatusUnauthorized)
			return 0, nil
		}

		if r.Body == nil {
			return fail(errQRLoginInvalid.Error())
		}
		r.Body = http.MaxBytesReader(w, r.Body, qrLoginBodySize)
		var req qrLoginExchangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fail(errQRLoginInvalid.Error())
		}
		code := strings.TrimSpace(req.Code)
		if code == "" {
			return fail(errQRLoginInvalid.Error())
		}

		userID, err := s.consume(code)
		if err != nil {
			return fail(err.Error())
		}

		user, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, userID)
		if err != nil {
			return fail("usuário do código não encontrado, gere outro no painel")
		}

		s.limiter.recordSuccess(ip)
		return printToken(w, r, d, user, tokenExpireTime)
	}
}
