// Package authz is a thin wrapper around the official Permify Go client.
//
// Your Go services import this package instead of the raw SDK. It hides the
// protobuf request shapes and gives you small, intention-revealing methods:
//
//	ok, err := az.Check(ctx, authz.Ref("project", id), "edit", userID)
//	ids, err := az.LookupResources(ctx, "project", "view", userID)
//	_, err := az.WriteRelationships(ctx, authz.Rel("project", id, "owner", "user", userID))
//
// Copy this package into each Go service, or put it in a shared module.
package authz

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	basev1 "buf.build/gen/go/permifyco/permify/protocolbuffers/go/base/v1"
	permify "github.com/Permify/permify-go/grpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/anypb"
)

// Config holds connection settings for a Permify server.
type Config struct {
	Endpoint string        // gRPC address, e.g. "localhost:3478"
	APIKey   string        // preshared key; sent as "authorization: Bearer <key>"
	TenantID string        // Permify tenant; "t1" exists by default
	UseTLS   bool          // true when Permify (or a proxy in front of it) serves TLS
	Timeout  time.Duration // per-call timeout; defaults to 3s
	Depth    int32         // max graph depth for checks; defaults to 20 (minimum 3)
}

// Client is safe for concurrent use. Create one per process and share it.
type Client struct {
	p        *permify.Client
	tenantID string
	timeout  time.Duration
	depth    int32
}

// Entity identifies an object in Permify, e.g. project:42.
type Entity struct {
	Type string
	ID   string
}

// Ref is a short constructor for Entity.
func Ref(entityType, id string) Entity { return Entity{Type: entityType, ID: id} }

// Relationship is one tuple: <entity>#<relation>@<subject>[#<subjectRelation>].
type Relationship struct {
	Entity          Entity
	Relation        string
	Subject         Entity
	SubjectRelation string // optional, e.g. "member" for organization:acme#member
}

// Rel is a short constructor for a Relationship.
func Rel(entityType, entityID, relation, subjectType, subjectID string) Relationship {
	return Relationship{Entity: Ref(entityType, entityID), Relation: relation, Subject: Ref(subjectType, subjectID)}
}

// New dials Permify. The connection is lazy; the first RPC establishes it.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("authz: Endpoint is required")
	}
	if cfg.TenantID == "" {
		cfg.TenantID = "t1"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Depth < 3 {
		cfg.Depth = 20
	}

	var opts []grpc.DialOption
	if cfg.UseTLS {
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	if cfg.APIKey != "" {
		opts = append(opts, grpc.WithPerRPCCredentials(bearerToken{token: cfg.APIKey, requireTLS: cfg.UseTLS}))
	}

	p, err := permify.NewClient(permify.Config{Endpoint: cfg.Endpoint}, opts...)
	if err != nil {
		return nil, fmt.Errorf("authz: connect to permify: %w", err)
	}
	return &Client{p: p, tenantID: cfg.TenantID, timeout: cfg.Timeout, depth: cfg.Depth}, nil
}

// ---------------------------------------------------------------------------
// Reads: "can this user do X?" and "what can this user see?"
// ---------------------------------------------------------------------------

// Check returns true when subject (a user ID) has permission on entity.
func (c *Client) Check(ctx context.Context, entity Entity, permission, userID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	res, err := c.p.Permission.Check(ctx, &basev1.PermissionCheckRequest{
		TenantId:   c.tenantID,
		Metadata:   &basev1.PermissionCheckRequestMetadata{Depth: c.depth},
		Entity:     &basev1.Entity{Type: entity.Type, Id: entity.ID},
		Permission: permission,
		Subject:    &basev1.Subject{Type: "user", Id: userID},
	})
	if err != nil {
		return false, fmt.Errorf("authz: check %s:%s#%s for user:%s: %w", entity.Type, entity.ID, permission, userID, err)
	}
	return res.GetCan() == basev1.CheckResult_CHECK_RESULT_ALLOWED, nil
}

// LookupResources returns the IDs of every entityType the user has permission on.
// Use it to filter list endpoints ("show me only the projects I can view").
func (c *Client) LookupResources(ctx context.Context, entityType, permission, userID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var ids []string
	token := ""
	for {
		res, err := c.p.Permission.LookupEntity(ctx, &basev1.PermissionLookupEntityRequest{
			TenantId:        c.tenantID,
			Metadata:        &basev1.PermissionLookupEntityRequestMetadata{Depth: c.depth},
			EntityType:      entityType,
			Permission:      permission,
			Subject:         &basev1.Subject{Type: "user", Id: userID},
			PageSize:        100,
			ContinuousToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("authz: lookup %s#%s for user:%s: %w", entityType, permission, userID, err)
		}
		ids = append(ids, res.GetEntityIds()...)
		token = res.GetContinuousToken()
		if token == "" || len(res.GetEntityIds()) == 0 {
			return ids, nil
		}
	}
}

// ---------------------------------------------------------------------------
// Writes: keep Permify in sync with your application's data.
// Call these whenever ownership, membership or sharing changes.
// ---------------------------------------------------------------------------

// WriteRelationships stores one or more tuples and returns Permify's snap token.
func (c *Client) WriteRelationships(ctx context.Context, rels ...Relationship) (string, error) {
	return c.write(ctx, rels, nil)
}

// WriteBoolAttribute sets a boolean attribute, e.g. project:42$is_public = true.
func (c *Client) WriteBoolAttribute(ctx context.Context, entity Entity, attribute string, value bool) (string, error) {
	v, err := anypb.New(&basev1.BooleanValue{Data: value})
	if err != nil {
		return "", err
	}
	return c.write(ctx, nil, []*basev1.Attribute{{
		Entity:    &basev1.Entity{Type: entity.Type, Id: entity.ID},
		Attribute: attribute,
		Value:     v,
	}})
}

// DeleteRelationship removes a single tuple (e.g. revoke a role).
func (c *Client) DeleteRelationship(ctx context.Context, r Relationship) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	res, err := c.p.Data.DeleteRelationships(ctx, &basev1.RelationshipDeleteRequest{
		TenantId: c.tenantID,
		Filter: &basev1.TupleFilter{
			Entity:   &basev1.EntityFilter{Type: r.Entity.Type, Ids: []string{r.Entity.ID}},
			Relation: r.Relation,
			Subject:  &basev1.SubjectFilter{Type: r.Subject.Type, Ids: []string{r.Subject.ID}, Relation: r.SubjectRelation},
		},
	})
	if err != nil {
		return "", fmt.Errorf("authz: delete relationship: %w", err)
	}
	return res.GetSnapToken(), nil
}

// DeleteEntity removes every tuple and attribute attached to an entity.
// Call it when the object is deleted from your database.
func (c *Client) DeleteEntity(ctx context.Context, entity Entity) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	ef := &basev1.EntityFilter{Type: entity.Type, Ids: []string{entity.ID}}
	res, err := c.p.Data.Delete(ctx, &basev1.DataDeleteRequest{
		TenantId:        c.tenantID,
		TupleFilter:     &basev1.TupleFilter{Entity: ef},
		AttributeFilter: &basev1.AttributeFilter{Entity: ef},
	})
	if err != nil {
		return "", fmt.Errorf("authz: delete %s:%s: %w", entity.Type, entity.ID, err)
	}
	return res.GetSnapToken(), nil
}

// WriteSchema uploads a new version of the authorization model.
func (c *Client) WriteSchema(ctx context.Context, schema string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	res, err := c.p.Schema.Write(ctx, &basev1.SchemaWriteRequest{TenantId: c.tenantID, Schema: schema})
	if err != nil {
		return "", fmt.Errorf("authz: write schema: %w", err)
	}
	return res.GetSchemaVersion(), nil
}

func (c *Client) write(ctx context.Context, rels []Relationship, attrs []*basev1.Attribute) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	tuples := make([]*basev1.Tuple, 0, len(rels))
	for _, r := range rels {
		tuples = append(tuples, &basev1.Tuple{
			Entity:   &basev1.Entity{Type: r.Entity.Type, Id: r.Entity.ID},
			Relation: r.Relation,
			Subject:  &basev1.Subject{Type: r.Subject.Type, Id: r.Subject.ID, Relation: r.SubjectRelation},
		})
	}

	res, err := c.p.Data.Write(ctx, &basev1.DataWriteRequest{
		TenantId:   c.tenantID,
		Metadata:   &basev1.DataWriteRequestMetadata{}, // empty schema version = latest schema
		Tuples:     tuples,
		Attributes: attrs,
	})
	if err != nil {
		return "", fmt.Errorf("authz: write data: %w", err)
	}
	return res.GetSnapToken(), nil
}

// bearerToken attaches the Permify preshared key to every gRPC call.
type bearerToken struct {
	token      string
	requireTLS bool
}

func (b bearerToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + b.token}, nil
}

func (b bearerToken) RequireTransportSecurity() bool { return b.requireTLS }
