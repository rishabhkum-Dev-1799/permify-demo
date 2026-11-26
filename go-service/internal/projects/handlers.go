// Package projects is a sample business API that is protected by Permify.
// The data lives in memory to keep the POC small; swap Store for your DB.
package projects

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"sync"

	"github.com/yourstartup/permify-poc/go-service/internal/authz"
)

type Project struct {
	ID       string `json:"id"`
	OrgID    string `json:"org_id"`
	Name     string `json:"name"`
	OwnerID  string `json:"owner_id"`
	IsPublic bool   `json:"is_public"`
}

type Store struct {
	mu   sync.RWMutex
	byID map[string]Project
}

func NewStore() *Store { return &Store{byID: map[string]Project{}} }

type API struct {
	az    *authz.Client
	store *Store
}

func NewAPI(az *authz.Client, store *Store) *API { return &API{az: az, store: store} }

// Routes registers every endpoint. Each one declares the permission it needs.
func (a *API) Routes(mux *http.ServeMux) {
	// organization membership (written to Permify as relationships)
	mux.HandleFunc("POST /orgs/{org}/members", a.az.Require("organization", "org", "manage_members", a.addMember))
	mux.HandleFunc("DELETE /orgs/{org}/members/{user}/{role}", a.az.Require("organization", "org", "manage_members", a.removeMember))

	// projects
	mux.HandleFunc("POST /orgs/{org}/projects", a.az.Require("organization", "org", "create_project", a.createProject))
	mux.HandleFunc("GET /projects", a.listProjects) // filtered with LookupResources
	mux.HandleFunc("GET /projects/{id}", a.az.Require("project", "id", "view", a.getProject))
	mux.HandleFunc("PATCH /projects/{id}", a.az.Require("project", "id", "edit", a.renameProject))
	mux.HandleFunc("DELETE /projects/{id}", a.az.Require("project", "id", "delete", a.deleteProject))
	mux.HandleFunc("POST /projects/{id}/share", a.az.Require("project", "id", "share", a.shareProject))
	mux.HandleFunc("PUT /projects/{id}/visibility", a.az.Require("project", "id", "share", a.setVisibility))
}

// --- organization members ---------------------------------------------------

var orgRoles = map[string]bool{"admin": true, "member": true, "billing_manager": true}

func (a *API) addMember(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.UserID == "" || !orgRoles[in.Role] {
		authz.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id and role (admin|member|billing_manager) required"})
		return
	}
	org := r.PathValue("org")
	if _, err := a.az.WriteRelationships(r.Context(), authz.Rel("organization", org, in.Role, "user", in.UserID)); err != nil {
		fail(w, err)
		return
	}
	authz.WriteJSON(w, http.StatusCreated, map[string]string{"org": org, "user_id": in.UserID, "role": in.Role})
}

func (a *API) removeMember(w http.ResponseWriter, r *http.Request) {
	role := r.PathValue("role")
	if !orgRoles[role] {
		authz.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown role"})
		return
	}
	rel := authz.Rel("organization", r.PathValue("org"), role, "user", r.PathValue("user"))
	if _, err := a.az.DeleteRelationship(r.Context(), rel); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- projects -----------------------------------------------------------------

func (a *API) createProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	p := Project{ID: newID("prj"), OrgID: r.PathValue("org"), Name: in.Name, OwnerID: authz.UserID(r.Context())}

	a.store.mu.Lock()
	a.store.byID[p.ID] = p
	a.store.mu.Unlock()

	// Tell Permify who owns the new project and which org it belongs to.
	_, err := a.az.WriteRelationships(r.Context(),
		authz.Rel("project", p.ID, "org", "organization", p.OrgID),
		authz.Rel("project", p.ID, "owner", "user", p.OwnerID),
	)
	if err != nil {
		// Keep the app and Permify consistent: undo the insert.
		a.store.mu.Lock()
		delete(a.store.byID, p.ID)
		a.store.mu.Unlock()
		fail(w, err)
		return
	}
	authz.WriteJSON(w, http.StatusCreated, p)
}

func (a *API) listProjects(w http.ResponseWriter, r *http.Request) {
	ids, err := a.az.LookupResources(r.Context(), "project", "view", authz.UserID(r.Context()))
	if err != nil {
		fail(w, err)
		return
	}
	a.store.mu.RLock()
	out := make([]Project, 0, len(ids))
	for _, id := range ids {
		if p, ok := a.store.byID[id]; ok {
			out = append(out, p)
		}
	}
	a.store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	authz.WriteJSON(w, http.StatusOK, out)
}

func (a *API) getProject(w http.ResponseWriter, r *http.Request) {
	p, ok := a.find(w, r)
	if ok {
		authz.WriteJSON(w, http.StatusOK, p)
	}
}

func (a *API) renameProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	a.store.mu.Lock()
	p, ok := a.store.byID[r.PathValue("id")]
	if ok {
		p.Name = in.Name
		a.store.byID[p.ID] = p
	}
	a.store.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	authz.WriteJSON(w, http.StatusOK, p)
}

func (a *API) deleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.store.mu.Lock()
	_, ok := a.store.byID[id]
	delete(a.store.byID, id)
	a.store.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	// Remove every tuple and attribute for the project from Permify.
	if _, err := a.az.DeleteEntity(r.Context(), authz.Ref("project", id)); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) shareProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"` // viewer | editor
	}
	if !decode(w, r, &in) {
		return
	}
	if in.UserID == "" || (in.Role != "viewer" && in.Role != "editor") {
		authz.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id and role (viewer|editor) required"})
		return
	}
	if _, ok := a.find(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := a.az.WriteRelationships(r.Context(), authz.Rel("project", id, in.Role, "user", in.UserID)); err != nil {
		fail(w, err)
		return
	}
	authz.WriteJSON(w, http.StatusOK, map[string]string{"project": id, "user_id": in.UserID, "role": in.Role})
}

func (a *API) setVisibility(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IsPublic bool `json:"is_public"`
	}
	if !decode(w, r, &in) {
		return
	}
	id := r.PathValue("id")
	if _, err := a.az.WriteBoolAttribute(r.Context(), authz.Ref("project", id), "is_public", in.IsPublic); err != nil {
		fail(w, err)
		return
	}
	a.store.mu.Lock()
	p, ok := a.store.byID[id]
	if ok {
		p.IsPublic = in.IsPublic
		a.store.byID[id] = p
	}
	a.store.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	authz.WriteJSON(w, http.StatusOK, p)
}

// --- helpers --------------------------------------------------------------------

func (a *API) find(w http.ResponseWriter, r *http.Request) (Project, bool) {
	a.store.mu.RLock()
	p, ok := a.store.byID[r.PathValue("id")]
	a.store.mu.RUnlock()
	if !ok {
		notFound(w)
	}
	return p, ok
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		authz.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	return true
}

func notFound(w http.ResponseWriter) {
	authz.WriteJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func fail(w http.ResponseWriter, err error) {
	slog.Error("request failed", "err", err)
	authz.WriteJSON(w, http.StatusBadGateway, map[string]string{"error": "authorization service error"})
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}
