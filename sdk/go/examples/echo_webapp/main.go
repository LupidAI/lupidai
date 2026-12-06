// Echo demo for the Agentum Go SDK Sprint 1.5.5 framework adapters.
//
//	export AGENTUM_API_KEY=sk-...
//	export AGENTUM_AGENT_ID=ag-webapp
//	go run ./echo_webapp
//
// Then::
//
//	curl -H 'x-user-id: alice@corp' http://localhost:3003/api/orders
//	curl -H 'x-user-id: bob@corp' -X DELETE http://localhost:3003/api/orders/42
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/labstack/echo/v4"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

var usersDir = map[string]frameworks.GuardUser{
	"alice@corp": {ID: "alice@corp", Email: "alice@corp", Trust: "verified"},
	"bob@corp":   {ID: "bob@corp", Email: "bob@corp", Trust: "trusted"},
}

func main() {
	baseURL := envOr("AGENTUM_BASE_URL", "http://localhost:7070")
	apiKey := mustEnv("AGENTUM_API_KEY")
	agentID := envOr("AGENTUM_AGENT_ID", "ag-webapp")

	client := agentum.NewClient(baseURL, agentum.WithAPIKey(apiKey))

	mw := frameworks.NewAgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			return agentID, "", nil
		},
		UserFromRequest: func(c echo.Context) (*frameworks.GuardUser, error) {
			uid := c.Request().Header.Get("x-user-id")
			if uid == "" {
				return nil, nil
			}
			u, ok := usersDir[uid]
			if !ok {
				return nil, nil
			}
			return &u, nil
		},
		Mode:     "observe",
		FailMode: frameworks.FailClosed,
	})

	e := echo.New()
	e.HideBanner = true
	e.Use(mw.Middleware())

	e.GET("/api/orders",
		func(c echo.Context) error {
			return c.JSON(http.StatusOK, map[string]any{
				"orders": []map[string]any{{"id": 1, "item": "widget"}},
			})
		},
		frameworks.EchoGuard(frameworks.GuardOptions{
			Action:   "http.get",
			Resource: "api.example.com",
			PathLike: "/api/orders",
		}),
	)

	e.DELETE("/api/orders/:id",
		func(c echo.Context) error {
			return c.JSON(http.StatusOK, map[string]string{"deleted": c.Param("id")})
		},
		frameworks.EchoGuard(frameworks.GuardOptions{
			Action:    "http.delete",
			Resource:  "api.example.com",
			SkipCache: true,
		}),
	)

	srv := &http.Server{Addr: ":3003", Handler: e, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Println("echo_webapp listening on :3003")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	mw.Close(ctx)
	fmt.Println("shutdown complete")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("missing required env var %s", k)
	}
	return v
}
