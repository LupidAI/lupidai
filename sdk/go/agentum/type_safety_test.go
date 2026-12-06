// Package agentum_test — Sprint 1.3.7 type-safety regression guard.
//
// Enforces the runtime/admin client separation: the admin sub-APIs
// (Agents / Policies / Mcp / APIKeys) must live ONLY on
// admin.AdminClient. If anyone accidentally adds an admin sub-API
// field or method to agentum.Client, this test fails at `go test`
// time.
//
// Mirrors sdk/typescript/tests/type-safety.test.ts and
// sdk/python/tests/test_type_safety.py.
//
// Go cannot express "field X must not exist on struct Y" at compile
// time, so this test uses reflection — which runs inside the standard
// `go test` pipeline, matching the DoD ("CI fails if someone adds an
// admin method to the runtime class by accident").
package agentum_test

import (
	"reflect"
	"testing"

	"github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/admin"
)

// forbiddenOnRuntime — admin sub-API names that must not appear on
// agentum.Client, either as exported fields or as exported methods.
//
// Includes both the Go-canonical spelling (`APIKeys`, `Mcp`) and a
// few common alternatives (`ApiKeys`, `MCP`) to catch regressions
// that ship the wrong casing.
var forbiddenOnRuntime = []string{
	"Agents",
	"Policies",
	"Mcp",
	"MCP",
	"APIKeys",
	"ApiKeys",
}

// requiredOnAdmin — positive control: these fields must exist on
// admin.AdminClient. If someone removes one, this test fails and
// catches the regression in the admin surface itself.
var requiredOnAdmin = []string{"Agents", "Policies", "Mcp", "APIKeys"}

func TestClientDoesNotExposeAdminSurface(t *testing.T) {
	t.Parallel()

	clientType := reflect.TypeOf(agentum.Client{})
	clientPtrType := reflect.TypeOf(&agentum.Client{})

	for _, name := range forbiddenOnRuntime {
		if f, ok := clientType.FieldByName(name); ok {
			t.Errorf(
				"agentum.Client must not expose field %q (type %s) — admin "+
					"sub-APIs belong on admin.AdminClient only (Sprint 1.3.7)",
				name, f.Type,
			)
		}
		if m, ok := clientPtrType.MethodByName(name); ok {
			t.Errorf(
				"agentum.Client must not expose method %q (signature %s) — "+
					"admin sub-APIs belong on admin.AdminClient only (Sprint 1.3.7)",
				name, m.Type,
			)
		}
		if m, ok := clientType.MethodByName(name); ok {
			t.Errorf(
				"agentum.Client must not expose value-receiver method %q "+
					"(signature %s) — admin sub-APIs belong on admin.AdminClient "+
					"only (Sprint 1.3.7)",
				name, m.Type,
			)
		}
	}
}

func TestAdminClientExposesAllSubAPIs(t *testing.T) {
	t.Parallel()

	adminType := reflect.TypeOf(admin.AdminClient{})

	for _, name := range requiredOnAdmin {
		if _, ok := adminType.FieldByName(name); !ok {
			t.Errorf(
				"admin.AdminClient is missing required field %q — regression "+
					"in the admin SDK surface (Sprint 1.3.7)",
				name,
			)
		}
	}
}
