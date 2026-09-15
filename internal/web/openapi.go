package web

import (
	"encoding/json"
	"net/http"
)

// The contract, published by the thing that implements it. An automation
// consuming Le Videur generates its client from here rather than from a
// README that drifted.
func (s *Server) openapi(w http.ResponseWriter, _ *http.Request) {
	gates := []string{}
	for name := range s.cfg.Gates {
		gates = append(gates, name)
	}
	doc := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":       "Le Videur",
			"version":     s.version,
			"description": "SSO-gated, time-boxed, audited firewall openings. A client names a GATE — never a host, a port or a CIDR — and receives a lease that expires by itself.",
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearer": map[string]any{"type": "http", "scheme": "bearer",
					"description": "One token per automation. The token's name is what the audit records."},
			},
			"schemas": map[string]any{
				"Lease": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":         map[string]any{"type": "string"},
						"gate":       map[string]any{"type": "string", "enum": gates},
						"subject":    map[string]any{"type": "string"},
						"opened_by":  map[string]any{"type": "string"},
						"via":        map[string]any{"type": "string", "enum": []string{"token", "header", "dev"}},
						"source":     map[string]any{"type": "string", "example": "192.0.2.42/32"},
						"mac":        map[string]any{"type": "string"},
						"why":        map[string]any{"type": "string"},
						"opened":     map[string]any{"type": "string", "format": "date-time"},
						"expires":    map[string]any{"type": "string", "format": "date-time"},
						"extensions": map[string]any{"type": "integer"},
						"state":      map[string]any{"type": "string", "enum": []string{"active", "closed", "expired", "revoked"}},
					},
				},
				"Error": map[string]any{"type": "object", "properties": map[string]any{
					"error": map[string]any{"type": "string"}}},
			},
		},
		"security": []any{map[string]any{"bearer": []string{}}},
		"paths": map[string]any{
			"/api/gates": map[string]any{"get": map[string]any{
				"summary":     "The gates this caller may open — the whitelist as it sees it",
				"description": "A gate carries the target, the ports, the sources a subject may ever come from, and the ceiling. Nothing outside this list can be asked for. `public: true` marks a gate for visitors on the internet: a lease on it opens exactly one address, and it takes no hardware address.",
				"responses":   ok200("the caller's gates")}},
			"/api/leases": map[string]any{
				"get": map[string]any{
					"summary":    "Leases — its own for a client, all of them for an administrator",
					"parameters": []any{queryParam("state", "active filters to what is currently projected")},
					"responses":  ok200("leases")},
				"post": map[string]any{
					"summary":     "Open a lease",
					"description": "Fails with 403 and a reason if no policy grants the gate, if the source is outside the gate's sources or inside the deny list, if the duration exceeds the ceiling, or if the gate requires a hardware binding the device cannot prove.",
					"requestBody": body(map[string]any{
						"gate":     map[string]any{"type": "string", "enum": gates},
						"subject":  map[string]any{"type": "string", "description": "who the door is for; a client may only name itself"},
						"source":   map[string]any{"type": "string", "example": "192.0.2.42"},
						"mac":      map[string]any{"type": "string", "description": "required where the gate requires a binding"},
						"duration": map[string]any{"type": "string", "example": "2h"},
						"why":      map[string]any{"type": "string"},
					}, "gate", "source"),
					"responses": map[string]any{
						"201": ref("the lease"),
						"403": errRef("refused, with the reason"),
						"400": errRef("the request is not well formed"),
					}}},
			"/api/leases/{id}/extend": map[string]any{"post": map[string]any{
				"summary":     "Extend a lease within its ceiling",
				"description": "The ceiling is measured from the lease's start, so repeated extensions cannot walk past a maximum duration.",
				"parameters":  []any{pathParam("id")},
				"requestBody": body(map[string]any{"duration": map[string]any{"type": "string", "example": "1h"}}),
				"responses":   map[string]any{"200": ref("the extended lease"), "403": errRef("refused")}}},
			"/api/leases/{id}": map[string]any{"delete": map[string]any{
				"summary":    "Close a lease now",
				"parameters": []any{pathParam("id"), queryParam("reason", "kept in the audit trail")},
				"responses":  map[string]any{"200": ref("the closed lease"), "404": errRef("no such lease")}}},
			"/api/sets": map[string]any{"get": map[string]any{
				"summary":     "What the firewalls actually hold, read from the backends",
				"description": "Administrators only. This is how the projection is checked rather than trusted: anything here without a lease behind it is removed at the next pass and counted in videur_unleased_entries_total.",
				"responses":   ok200("live set contents")}},
			"/healthz": map[string]any{"get": map[string]any{
				"summary":     "200 while the sets are being kept honest, 503 otherwise",
				"description": "A reconcile that could not reach a backend is degraded, not healthy-with-a-warning: the sets on that backend may already be wrong.",
				"responses":   map[string]any{"200": plain("on duty"), "503": plain("degraded")}}},
			"/metrics": map[string]any{"get": map[string]any{
				"summary":   "Prometheus text exposition",
				"responses": map[string]any{"200": plain("metrics")}}},
		},
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

func ok200(desc string) map[string]any {
	return map[string]any{"200": map[string]any{"description": desc}}
}

func plain(desc string) map[string]any { return map[string]any{"description": desc} }

func ref(desc string) map[string]any {
	return map[string]any{"description": desc, "content": map[string]any{
		"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Lease"}}}}
}

func errRef(desc string) map[string]any {
	return map[string]any{"description": desc, "content": map[string]any{
		"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}}
}

func body(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{"required": true, "content": map[string]any{
		"application/json": map[string]any{"schema": schema}}}
}

func pathParam(name string) map[string]any {
	return map[string]any{"name": name, "in": "path", "required": true,
		"schema": map[string]any{"type": "string"}}
}

func queryParam(name, desc string) map[string]any {
	return map[string]any{"name": name, "in": "query", "description": desc,
		"schema": map[string]any{"type": "string"}}
}
