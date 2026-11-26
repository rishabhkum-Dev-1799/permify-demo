// projects-service: a Go HTTP API whose authorization is delegated to Permify.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yourstartup/permify-poc/go-service/internal/authz"
	"github.com/yourstartup/permify-poc/go-service/internal/projects"
)

func main() {
	az, err := authz.New(authz.Config{
		Endpoint: env("PERMIFY_GRPC_ENDPOINT", "localhost:3478"),
		APIKey:   os.Getenv("PERMIFY_API_KEY"),
		TenantID: env("PERMIFY_TENANT", "t1"),
	})
	if err != nil {
		slog.Error("init authz", "err", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	projects.NewAPI(az, projects.NewStore()).Routes(mux)

	addr := env("LISTEN_ADDR", ":8080")
	srv := &http.Server{Addr: addr, Handler: authz.Authenticate(mux), ReadHeaderTimeout: 5 * time.Second}

	go func() {
		slog.Info("projects-service listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
