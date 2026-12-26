package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"homepki.invalid/manager/providers"
)

const (
	providerAPIListPath = "/api/providers"

	providerAPIInventoryPath = "/api/providers/inventory"

	providerAPIInventoryTimeout = 20 * time.Second

	providerAPIMaxQueryBytes = 256
)

// providerAPIAuthorizer must establish authorization
// independently of any provider credential.
//
// A nil authorization function denies every request.
//
// The existing application session token is not
// automatically accepted as administrator credentials.
type providerAPIAuthorizer func(*http.Request) bool

// providerAPI is a detached read-only HTTP handler.
//
// It must not be registered in the application until
// its deployment authorization boundary is qualified.
type providerAPI struct {
	runtime *providerRuntime

	authorize providerAPIAuthorizer

	inventorySlots chan struct{}
}

// Explicitly project public provider information.
//
// Provider configuration, upstream origins, credential
// references and transport trust paths are excluded.
type providerAPIDescriptor struct {
	Identity providers.ProviderIdentity `json:"identity"`

	Capabilities providers.CapabilitySet `json:"capabilities"`
}

type providerAPIListResponse struct {
	OK bool `json:"ok"`

	Providers []providerAPIDescriptor `json:"providers"`

	Total int `json:"total"`
}

type providerAPIInventoryResponse struct {
	OK bool `json:"ok"`

	ProviderID string `json:"provider_id"`

	Certificates []providers.CertificateRecord `json:"certificates"`

	Total int `json:"total"`

	Complete bool `json:"complete"`
}

func newProviderAPI(
	runtime *providerRuntime,
	authorize providerAPIAuthorizer,
) *providerAPI {
	return &providerAPI{
		runtime:   runtime,
		authorize: authorize,

		inventorySlots: make(
			chan struct{},
			providers.MaxConcurrentProviderScans,
		),
	}
}

func providerAPIError(
	w http.ResponseWriter,
	status int,
	message string,
) {
	reply(w, status, map[string]any{
		"ok":    false,
		"error": message,
	})
}

func (a *providerAPI) ServeHTTP(
	w http.ResponseWriter,
	r *http.Request,
) {
	if a == nil ||
		a.authorize == nil ||
		!a.authorize(r) {

		providerAPIError(
			w,
			http.StatusForbidden,
			"Provider access denied",
		)

		return
	}

	// Reject alternate encoded path representations.
	if r.URL.RawPath != "" {
		providerAPIError(
			w,
			http.StatusNotFound,
			"API endpoint unavailable",
		)

		return
	}

	switch r.URL.Path {
	case providerAPIListPath,
		providerAPIInventoryPath:

	default:
		providerAPIError(
			w,
			http.StatusNotFound,
			"API endpoint unavailable",
		)

		return
	}

	if !method(w, r, http.MethodGet) {
		return
	}

	// Provider inventory accepts no request payload,
	// including transfer-encoded request bodies.
	if r.ContentLength != 0 ||
		len(r.TransferEncoding) != 0 ||
		len(r.URL.RawQuery) > providerAPIMaxQueryBytes {

		providerAPIError(
			w,
			http.StatusBadRequest,
			"Invalid provider request",
		)

		return
	}

	switch r.URL.Path {
	case providerAPIListPath:
		a.list(w, r)

	case providerAPIInventoryPath:
		a.inventory(w, r)
	}
}

func (a *providerAPI) list(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		providerAPIError(
			w,
			http.StatusBadRequest,
			"Invalid provider request",
		)

		return
	}

	descriptors, err := a.runtime.List()

	if err != nil {
		providerAPIError(
			w,
			http.StatusServiceUnavailable,
			"Provider service unavailable",
		)

		return
	}

	projected := make(
		[]providerAPIDescriptor,
		0,
		len(descriptors),
	)

	for _, descriptor := range descriptors {
		projected = append(
			projected,
			providerAPIDescriptor{
				Identity: descriptor.Identity,

				Capabilities: descriptor.Capabilities.Clone(),
			},
		)
	}

	reply(
		w,
		http.StatusOK,
		providerAPIListResponse{
			OK:        true,
			Providers: projected,
			Total:     len(projected),
		},
	)
}

// parseProviderAPIIdentity accepts exactly one
// provider_id value and no additional parameters.
//
// The identifier is not a URL, hostname, credential
// reference, filesystem path or upstream API selector.
func parseProviderAPIIdentity(
	r *http.Request,
) (string, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)

	if err != nil || len(query) != 1 {
		return "", false
	}

	values, exists := query["provider_id"]

	if !exists || len(values) != 1 {
		return "", false
	}

	id := values[0]

	// Reuse the canonical provider ID validation.
	// The kind is only a valid placeholder for checking
	// the instance identifier's supported grammar.
	identity := providers.ProviderIdentity{
		InstanceID: id,
		Kind:       providers.KindInventory,
	}

	if identity.Validate() != nil {
		return "", false
	}

	return id, true
}

func (a *providerAPI) inventory(
	w http.ResponseWriter,
	r *http.Request,
) {
	id, valid := parseProviderAPIIdentity(r)

	if !valid {
		providerAPIError(
			w,
			http.StatusBadRequest,
			"Invalid provider request",
		)

		return
	}

	descriptors, err := a.runtime.List()

	if err != nil {
		providerAPIError(
			w,
			http.StatusServiceUnavailable,
			"Provider service unavailable",
		)

		return
	}

	found := false

	for _, descriptor := range descriptors {
		if descriptor.Identity.InstanceID == id {
			found = true
			break
		}
	}

	if !found {
		providerAPIError(
			w,
			http.StatusNotFound,
			"Provider unavailable",
		)

		return
	}

	// Reject excess HTTP inventory requests rather
	// than permitting an unbounded waiting queue.
	select {
	case a.inventorySlots <- struct{}{}:
		defer func() {
			<-a.inventorySlots
		}()

	default:
		providerAPIError(
			w,
			http.StatusTooManyRequests,
			"Provider inventory busy",
		)

		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		providerAPIInventoryTimeout,
	)

	defer cancel()

	records, err := a.runtime.Inventory(ctx, id)

	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			providerAPIError(
				w,
				http.StatusGatewayTimeout,
				"Provider inventory timed out",
			)

		case errors.Is(err, context.Canceled):
			providerAPIError(
				w,
				http.StatusRequestTimeout,
				"Provider inventory cancelled",
			)

		case errors.Is(err, errProviderRuntimeClosed):
			providerAPIError(
				w,
				http.StatusServiceUnavailable,
				"Provider service unavailable",
			)

		default:
			// No upstream error details, URLs,
			// credentials or partial inventory.
			providerAPIError(
				w,
				http.StatusBadGateway,
				"Provider inventory failed",
			)
		}

		return
	}

	if ctx.Err() != nil {
		status := http.StatusRequestTimeout
		message := "Provider inventory cancelled"

		if errors.Is(
			ctx.Err(),
			context.DeadlineExceeded,
		) {
			status = http.StatusGatewayTimeout
			message = "Provider inventory timed out"
		}

		providerAPIError(w, status, message)

		return
	}

	if records == nil {
		records = []providers.CertificateRecord{}
	}

	reply(
		w,
		http.StatusOK,
		providerAPIInventoryResponse{
			OK:           true,
			ProviderID:   id,
			Certificates: records,
			Total:        len(records),
			Complete:     true,
		},
	)
}
