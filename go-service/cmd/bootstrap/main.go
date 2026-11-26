// bootstrap uploads the authorization schema to Permify and seeds the demo
// organization. Run it once after Permify starts, and again whenever
// schema.perm changes (every run creates a new schema version).
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/yourstartup/permify-poc/go-service/internal/authz"
)

func main() {
	schemaPath := flag.String("schema", "../permify/schema.perm", "path to schema file")
	seed := flag.Bool("seed", true, "seed demo organization roles")
	flag.Parse()

	schema, err := os.ReadFile(*schemaPath)
	if err != nil {
		slog.Error("read schema", "err", err)
		os.Exit(1)
	}

	az, err := authz.New(authz.Config{
		Endpoint: env("PERMIFY_GRPC_ENDPOINT", "localhost:3478"),
		APIKey:   os.Getenv("PERMIFY_API_KEY"),
		TenantID: env("PERMIFY_TENANT", "t1"),
	})
	if err != nil {
		slog.Error("init authz", "err", err)
		os.Exit(1)
	}

	// Permify may still be starting; retry the schema write for up to a minute.
	var version string
	ctx := context.Background()
	for attempt := 1; ; attempt++ {
		version, err = az.WriteSchema(ctx, string(schema))
		if err == nil {
			break
		}
		if attempt == 30 {
			slog.Error("write schema", "err", err)
			os.Exit(1)
		}
		slog.Info("waiting for permify", "attempt", attempt, "err", err)
		time.Sleep(2 * time.Second)
	}
	slog.Info("schema written", "version", version)

	if !*seed {
		return
	}

	// Demo org "acme":
	//   alice = admin, bob = member, carol = billing_manager, dave = no role
	_, err = az.WriteRelationships(ctx,
		authz.Rel("organization", "acme", "admin", "user", "alice"),
		authz.Rel("organization", "acme", "member", "user", "bob"),
		authz.Rel("organization", "acme", "billing_manager", "user", "carol"),
	)
	if err != nil {
		slog.Error("seed", "err", err)
		os.Exit(1)
	}
	slog.Info("seeded organization:acme (alice=admin, bob=member, carol=billing_manager)")
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
