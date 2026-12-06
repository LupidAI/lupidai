// Gin demo for the Agentum Go SDK Sprint 1.5.5 framework adapters.
//
//	export AGENTUM_API_KEY=sk-...
//	export AGENTUM_AGENT_ID=ag-webapp
//	go run ./gin_webapp
//
// Then::
//
//	curl -H 'x-user-id: alice@corp' http://localhost:3001/api/orders
//	curl -H 'x-user-id: bob@corp' -X DELETE http://localhost:3001/api/orders/42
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

	"github.com/gin-gonic/gin"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

// usersDir is a stub user directory. In production this is a JWT/cookie/
// session lookup; the only contract is GuardUser.{ID,Email,Trust}.
var usersDir = map[string]frameworks.GuardUser{
	"alice@corp": {ID: "alice@corp", Email: "alice@corp", Trust: "verified"},
	"bob@corp":   {ID: "bob@corp", Email: "bob@corp", Trust: "trusted"},
}

func main() {
	baseURL := envOr("AGENTUM_BASE_URL", "http://localhost:7070")
	apiKey := mustEnv("AGENTUM_API_KEY")
	agentID := envOr("AGENTUM_AGENT_ID", "ag-webapp")

	client := agentum.NewClient(baseURL, agentum.WithAPIKey(apiKey))

	r := gin.New()
	r.Use(gin.Recovery())

	mw := frameworks.NewAgentumMiddleware(frameworks.AgentumMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c *gin.Context) (string, string, error) {
			return agentID, "", nil
		},
		UserFromRequest: func(c *gin.Context) (*frameworks.GuardUser, error) {
			uid := c.GetHeader("x-user-id")
			if uid == "" {
				return nil, nil
			}
			u, ok := usersDir[uid]
			if !ok {
				return nil, nil
			}
			return &u, nil
		},
		Mode:     "observe", // per-route Guard handles enforcement
		FailMode: frameworks.FailClosed,
	})
	r.Use(mw.HandlerFunc())

	r.GET("/api/orders",
		frameworks.Guard(frameworks.GuardOptions{
			Action:   "http.get",
			Resource: "api.example.com",
			PathLike: "/api/orders",
		}),
		func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"orders": []gin.H{{"id": 1, "item": "widget"}}})
		},
	)

	r.DELETE("/api/orders/:id",
		frameworks.Guard(frameworks.GuardOptions{
			Action:    "http.delete",
			Resource:  "api.example.com",
			SkipCache: true, // safety-critical: never serve a cached Allow
			PathFunc: func(req *http.Request) string {
				return req.URL.Path
			},
		}),
		func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"deleted": c.Param("id")})
		},
	)

	srv := &http.Server{Addr: ":3001", Handler: r, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Println("gin_webapp listening on :3001")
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
