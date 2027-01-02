package fbhttp

import (
	"io/fs"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/vault"
)

type modifyRequest struct {
	What            string   `json:"what"`             // Answer to: what data type?
	Which           []string `json:"which"`            // Answer to: which fields?
	CurrentPassword string   `json:"current_password"` // Answer to: user logged password
}

func NewHandler(
	imgSvc ImgService,
	fileCache FileCache,
	uploadCache UploadCache,
	store *storage.Storage,
	server *settings.Server,
	assetsFs fs.FS,
) (http.Handler, error) {
	server.Clean()
	server.CaseInsensitiveFs = files.CaseInsensitive(afero.NewOsFs(), server.Root)

	r := mux.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", `default-src 'self'; style-src 'unsafe-inline';`)
			next.ServeHTTP(w, r)
		})
	})
	index, static := getStaticHandlers(store, server, assetsFs)

	monkey := func(fn handleFunc, prefix string) http.Handler {
		return handle(fn, prefix, store, server)
	}

	r.HandleFunc("/health", healthHandler)
	r.PathPrefix("/static").Handler(static)
	r.NotFoundHandler = index

	api := r.PathPrefix("/api").Subrouter()

	tokenExpirationTime := server.GetTokenExpirationTime(DefaultTokenExpirationTime)
	api.Handle("/login", monkey(loginHandler(tokenExpirationTime), ""))
	api.Handle("/signup", monkey(signupHandler, ""))
	api.Handle("/logout", monkey(logoutHandler, "")).Methods("POST")
	api.Handle("/renew", monkey(renewHandler(tokenExpirationTime), ""))

	// Login por QR Code (MinhaNuvem): gerar/cancelar exige login, a troca
	// do código pelo JWT é pública (código de uso único, 2min, hash no server).
	qrLogin := newQRLoginStore()
	api.Handle("/qr-login", monkey(qrLogin.createHandler(), "")).Methods("POST")
	api.Handle("/qr-login", monkey(qrLogin.cancelHandler(), "")).Methods("DELETE")
	api.Handle("/qr-login/exchange", monkey(qrLogin.exchangeHandler(tokenExpirationTime), "")).Methods("POST")

	users := api.PathPrefix("/users").Subrouter()
	users.Handle("", monkey(usersGetHandler, "")).Methods("GET")
	users.Handle("", monkey(userPostHandler, "")).Methods("POST")
	users.Handle("/{id:[0-9]+}", monkey(userPutHandler, "")).Methods("PUT")
	users.Handle("/{id:[0-9]+}", monkey(userGetHandler, "")).Methods("GET")
	users.Handle("/{id:[0-9]+}", monkey(userDeleteHandler, "")).Methods("DELETE")

	jobMgr := newJobManager(store, server, fileCache)

	api.PathPrefix("/resources/recursive").Handler(monkey(resourceGetRecursiveHandler, "/api/resources/recursive")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(resourceGetHandler, "/api/resources")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(resourceDeleteHandler(jobMgr), "/api/resources")).Methods("DELETE")
	api.PathPrefix("/resources").Handler(monkey(resourcePostHandler(fileCache), "/api/resources")).Methods("POST")
	api.PathPrefix("/resources").Handler(monkey(resourcePutHandler, "/api/resources")).Methods("PUT")
	api.PathPrefix("/resources").Handler(monkey(resourcePatchHandler(fileCache), "/api/resources")).Methods("PATCH")

	api.PathPrefix("/tus").Handler(monkey(tusPostHandler(uploadCache), "/api/tus")).Methods("POST")
	api.PathPrefix("/tus").Handler(monkey(tusHeadHandler(uploadCache), "/api/tus")).Methods("HEAD", "GET")
	api.PathPrefix("/tus").Handler(monkey(tusPatchHandler(uploadCache), "/api/tus")).Methods("PATCH")
	api.PathPrefix("/tus").Handler(monkey(tusDeleteHandler(uploadCache), "/api/tus")).Methods("DELETE")

	api.PathPrefix("/usage").Handler(monkey(diskUsage, "/api/usage")).Methods("GET")

	api.Handle("/jobs", monkey(jobMgr.createHandler(), "")).Methods("POST")
	api.Handle("/jobs", monkey(jobMgr.listHandler(), "")).Methods("GET")
	api.Handle("/jobs/{id:[0-9a-f]+}", monkey(jobMgr.getHandler(), "")).Methods("GET")
	api.Handle("/jobs/{id:[0-9a-f]+}/cancel", monkey(jobMgr.cancelHandler(), "")).Methods("POST")
	api.Handle("/jobs/{id:[0-9a-f]+}/retry", monkey(jobMgr.retryHandler(), "")).Methods("POST")
	api.Handle("/import/browse", monkey(jobMgr.importBrowseHandler(), "")).Methods("POST")
	api.Handle("/import/estimate", monkey(jobMgr.importEstimateHandler(), "")).Methods("POST")
	api.Handle("/import", monkey(jobMgr.importCreateHandler(), "")).Methods("POST")

	// Cofre gerenciado pelo painel (MinhaNuvem): montagem rclone +
	// provedores. Desligado quando VaultStatePath está vazio.
	var vaultMgr *vault.Manager
	if server.VaultStatePath != "" {
		mgr, err := vault.New(vault.Config{
			Root:       server.Root,
			StatePath:  server.VaultStatePath,
			RunDir:     server.VaultRunDir,
			CacheDir:   server.VaultCacheDir,
			RcloneBin:  server.VaultRcloneBin,
			Bootstrap:  server.VaultBootstrap,
			AutoLockAt: server.VaultRunDir + "/autolock-at",
		})
		if err != nil {
			return nil, err
		}
		vaultMgr = mgr
		activeVault = mgr
		jobMgr.vaultMgr = mgr
		mgr.OnUnlock = func() { jobMgr.resume() } // retoma importações pausadas
		mgr.ActivityFunc = func() bool {
			jobMgr.mu.Lock()
			defer jobMgr.mu.Unlock()
			return len(jobMgr.active) > 0
		}
		mgr.Start()
	}
	api.Handle("/vault/status", monkey(vaultStatusHandler(vaultMgr), "")).Methods("GET")
	api.Handle("/vault/unlock", monkey(vaultUnlockHandler(vaultMgr), "")).Methods("POST")
	api.Handle("/vault/lock", monkey(vaultLockHandler(vaultMgr), "")).Methods("POST")
	api.Handle("/vault/remount", monkey(vaultRemountHandler(vaultMgr), "")).Methods("POST")
	api.Handle("/vault/settings", monkey(vaultSettingsHandler(vaultMgr), "")).Methods("PUT")
	api.Handle("/vault/providers", monkey(vaultProvidersListHandler(vaultMgr), "")).Methods("GET")
	api.Handle("/vault/providers", monkey(vaultProviderCreateHandler(vaultMgr), "")).Methods("POST")
	api.Handle("/vault/providers/test", monkey(vaultProviderTestHandler(vaultMgr), "")).Methods("POST")
	api.Handle("/vault/providers/{id}", monkey(vaultProviderUpdateHandler(vaultMgr), "")).Methods("PUT")
	api.Handle("/vault/providers/{id}", monkey(vaultProviderDeleteHandler(vaultMgr), "")).Methods("DELETE")
	api.Handle("/vault/oauth/start", monkey(oauthStartHandler(vaultMgr), "")).Methods("POST")
	r.HandleFunc("/api/vault/oauth/callback", oauthCallbackHandler(vaultMgr, server.BaseURL)).Methods("GET")

	jobMgr.resume() // retoma operações interrompidas por restart (após o cofre)
	api.Handle("/trash", monkey(jobMgr.trashListHandler(), "")).Methods("GET")
	api.Handle("/trash/delete", monkey(jobMgr.trashDeleteHandler(), "")).Methods("POST")
	api.Handle("/trash/empty", monkey(jobMgr.trashEmptyHandler(), "")).Methods("POST")
	api.Handle("/trash/{id:[0-9a-f]+}/restore", monkey(jobMgr.trashRestoreHandler(), "")).Methods("POST")
	jobMgr.startTrashPurge() // expurgo da lixeira: boot + de hora em hora

	api.Handle("/shares", monkey(shareListHandler, "")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(shareGetsHandler, "/api/share")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(sharePostHandler, "/api/share")).Methods("POST")
	api.PathPrefix("/share").Handler(monkey(shareDeleteHandler, "/api/share")).Methods("DELETE")

	api.Handle("/settings", monkey(settingsGetHandler, "")).Methods("GET")
	api.Handle("/settings", monkey(settingsPutHandler, "")).Methods("PUT")

	api.PathPrefix("/raw").Handler(monkey(rawHandler, "/api/raw")).Methods("GET")
	api.PathPrefix("/preview/{size}/{path:.*}").
		Handler(monkey(previewHandler(imgSvc, fileCache, server.EnableThumbnails, server.ResizePreview), "/api/preview")).Methods("GET")
	api.PathPrefix("/command").Handler(monkey(commandsHandler, "/api/command")).Methods("GET")
	api.PathPrefix("/search").Handler(monkey(searchHandler, "/api/search")).Methods("GET")
	api.PathPrefix("/subtitle").Handler(monkey(subtitleHandler, "/api/subtitle")).Methods("GET")

	public := api.PathPrefix("/public").Subrouter()
	public.PathPrefix("/dl").Handler(monkey(publicDlHandler, "/api/public/dl/")).Methods("GET")
	public.PathPrefix("/share").Handler(monkey(publicShareHandler, "/api/public/share/")).Methods("GET")

	return stripPrefix(server.BaseURL, r), nil
}
