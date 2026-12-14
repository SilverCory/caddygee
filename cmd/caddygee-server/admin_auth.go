package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// adminCaller is an authenticated caller of the API key admin and debug-token
// endpoints.
type adminCaller struct {
	email string
	// project is the only project the caller may manage. Empty for an
	// operator, who may manage any project but must name it.
	project string
	// operator is set for callers in CADDYGEE_ADMIN_CALLERS.
	operator bool
}

// verifyAdminCaller authenticates the caller and checks it is allowed. It
// fails closed: a caller must be in CADDYGEE_ADMIN_CALLERS (an operator), or
// in CADDYGEE_ALLOWED_CALLERS as a service account (managing only its own
// project). With both lists empty nobody is allowed.
func (s *deployServer) verifyAdminCaller(r *http.Request) (adminCaller, error) {
	email, _, err := s.verifyDebugCaller(r)
	if err != nil {
		return adminCaller{}, err
	}
	if s.verifyToken != nil {
		// Bypass mode (tests): the token is the project ID.
		return adminCaller{email: email, project: email}, nil
	}
	lower := strings.ToLower(email)
	if s.adminCallers[lower] {
		return adminCaller{email: email, operator: true}, nil
	}
	if s.allowedCallers[lower] {
		if p := extractProjectFromEmail(email); p != "" {
			return adminCaller{email: email, project: p}, nil
		}
	}
	return adminCaller{}, fmt.Errorf("caller %q is in neither CADDYGEE_ADMIN_CALLERS nor CADDYGEE_ALLOWED_CALLERS", email)
}

func (s *deployServer) requireAuth(w http.ResponseWriter, r *http.Request) (adminCaller, bool) {
	c, err := s.verifyAdminCaller(r)
	if err != nil {
		log.Printf("admin API auth failed: %v", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return adminCaller{}, false
	}
	return c, true
}

// ownerProject is the project a new record belongs to: the caller's own
// project, which it can't change, or for an operator the project it names.
func (c adminCaller) ownerProject(requested string) (string, error) {
	if !c.operator {
		if requested != "" && requested != c.project {
			return "", fmt.Errorf("you can only manage project %q", c.project)
		}
		return c.project, nil
	}
	if !projectIDRE.MatchString(requested) {
		return "", errors.New("project is required: the GCP project whose routes this belongs to")
	}
	return requested, nil
}

var projectIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// mayManage reports whether the caller may read or change a record owned by
// project.
func (c adminCaller) mayManage(project string) bool {
	return c.operator || (c.project != "" && c.project == project)
}

// requireOwned loads collection/id and checks the caller may manage it. A
// record of another project is reported as not found, so callers can't learn
// which IDs other projects use.
func (s *deployServer) requireOwned(ctx context.Context, w http.ResponseWriter, c adminCaller, collection, id string) bool {
	snap, err := s.fsClient.Collection(collection).Doc(id).Get(ctx)
	if status.Code(err) == codes.NotFound {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	if err != nil {
		log.Printf("reading %s/%s: %v", collection, id, err)
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return false
	}
	if p, _ := snap.Data()["project"].(string); !c.mayManage(p) {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	return true
}

// existingOwnedByOther reports whether collection/id exists and belongs to a
// project the caller can't manage, so a create must not overwrite it.
func (s *deployServer) existingOwnedByOther(ctx context.Context, c adminCaller, collection, id string) bool {
	snap, err := s.fsClient.Collection(collection).Doc(id).Get(ctx)
	if err != nil {
		return false
	}
	p, _ := snap.Data()["project"].(string)
	return !c.mayManage(p)
}
