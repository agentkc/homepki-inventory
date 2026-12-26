package main

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
	"homepki.invalid/manager/providers/ucmadapter"
)

var (
	errProviderRuntime = errors.New(
		"provider runtime initialization failed",
	)

	errProviderRuntimeClosed = errors.New(
		"provider runtime closed",
	)
)

type providerRuntimeTrustLoader func(
	context.Context,
	infrastructureConfig,
	string,
) (*x509.CertPool, error)

type providerRuntimeCredentialLoader func(
	context.Context,
	string,
	string,
	providerCredentialConsumer,
) error

type providerRuntimePlan struct {
	enrollment providerEnrollment
	roots      *x509.CertPool
	policy     ucm.HealthPolicy
}

// providerRuntime owns the configured provider clients,
// immutable registry and shared guarded inventory service.
//
// Construction performs no inventory requests. Runtime
// shutdown cancels active requests before closing clients.
type providerRuntime struct {
	registry *providers.Registry
	service  *providers.InventoryService

	clients []*ucm.Client

	lifetime context.Context
	cancel   context.CancelFunc

	mu        sync.Mutex
	closed    bool
	active    sync.WaitGroup
	closeOnce sync.Once
}

func closeProviderRuntimeClients(
	clients []*ucm.Client,
) {
	for index := len(clients) - 1; index >= 0; index-- {
		if clients[index] != nil {
			clients[index].Close()
		}
	}
}

// resolveProviderRuntime is the dependency-injected
// construction boundary used by isolated unit tests.
//
// All configuration and enabled trust profiles are
// resolved before credential consumption. No partially
// initialized runtime is returned on failure.
func resolveProviderRuntime(
	ctx context.Context,
	configuration providerConfig,
	infrastructure infrastructureConfig,
	credentialDirectory string,
	trustLoader providerRuntimeTrustLoader,
	credentialLoader providerRuntimeCredentialLoader,
) (*providerRuntime, error) {
	if ctx == nil ||
		trustLoader == nil ||
		credentialLoader == nil {

		return nil, errProviderRuntime
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := configuration.validate(
		infrastructure,
	); err != nil {

		return nil, errProviderRuntime
	}

	plans := make(
		[]providerRuntimePlan,
		0,
		len(configuration.Providers),
	)

	for _, enrollment := range configuration.Providers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !enrollment.Enabled {
			continue
		}

		if !validInfrastructureConfigPath(
			credentialDirectory,
		) {
			return nil, errProviderRuntime
		}

		policy, err := enrollment.HealthPolicy.policy()

		if err != nil {
			return nil, errProviderRuntime
		}

		roots, err := trustLoader(
			ctx,
			infrastructure,
			enrollment.TrustProfile,
		)

		if cancelled := ctx.Err(); cancelled != nil {
			return nil, cancelled
		}

		if err != nil || roots == nil {
			return nil, errProviderRuntime
		}

		plans = append(plans, providerRuntimePlan{
			enrollment: enrollment,
			roots:      roots.Clone(),
			policy:     policy,
		})
	}

	clients := make([]*ucm.Client, 0, len(plans))

	successful := false

	defer func() {
		if !successful {
			closeProviderRuntimeClients(clients)
		}
	}()

	implementations := make(
		[]providers.CapabilityProvider,
		0,
		len(plans),
	)

	for _, plan := range plans {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		var client *ucm.Client

		err := credentialLoader(
			ctx,
			credentialDirectory,
			plan.enrollment.CredentialRef,
			func(credential []byte) error {
				if client != nil {
					return errProviderRuntime
				}

				created, err := ucm.New(
					plan.enrollment.Origin,
					string(credential),
					plan.roots,
				)

				if err != nil {
					return errProviderRuntime
				}

				client = created

				// Register ownership immediately, even
				// if credential consumption later fails.
				clients = append(clients, created)

				return nil
			},
		)

		if cancelled := ctx.Err(); cancelled != nil {
			return nil, cancelled
		}

		if err != nil || client == nil {
			return nil, errProviderRuntime
		}

		adapter, err := ucmadapter.New(
			plan.enrollment.ID,
			client,
			plan.policy,
		)

		if err != nil {
			return nil, errProviderRuntime
		}

		implementations = append(
			implementations,
			adapter,
		)
	}

	registry, err := providers.NewRegistry(
		implementations...,
	)

	if err != nil {
		return nil, errProviderRuntime
	}

	service, err := providers.NewInventoryService(
		registry,
	)

	if err != nil {
		return nil, errProviderRuntime
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Runtime lifetime is separate from the startup
	// context so completing startup cannot cancel it.
	lifetime, cancel := context.WithCancel(
		context.Background(),
	)

	runtime := &providerRuntime{
		registry: registry,
		service:  service,
		clients:  clients,
		lifetime: lifetime,
		cancel:   cancel,
	}

	successful = true

	return runtime, nil
}

// newProviderRuntime uses the qualified production
// trust and credential loaders.
func newProviderRuntime(
	ctx context.Context,
	configuration providerConfig,
	infrastructure infrastructureConfig,
	credentialDirectory string,
) (*providerRuntime, error) {
	return resolveProviderRuntime(
		ctx,
		configuration,
		infrastructure,
		credentialDirectory,
		loadProviderTrust,
		loadProviderCredential,
	)
}

// loadProviderRuntime supports optional enrollment
// configuration. A genuinely absent optional file
// permits an empty runtime; malformed or inaccessible
// configuration must not silently disable providers.
func loadProviderRuntime(
	ctx context.Context,
	configPath string,
	credentialDirectory string,
	infrastructure infrastructureConfig,
) (*providerRuntime, error) {
	configuration, err := loadProviderConfig(
		ctx,
		configPath,
		true,
		infrastructure,
	)

	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errProviderRuntime
	}

	return newProviderRuntime(
		ctx,
		configuration,
		infrastructure,
		credentialDirectory,
	)
}

// List exposes independently owned public descriptors.
func (r *providerRuntime) List() (
	[]providers.ProviderDescriptor,
	error,
) {
	if r == nil {
		return nil, errProviderRuntime
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return nil, errProviderRuntimeClosed
	}

	if r.registry == nil {
		return nil, errProviderRuntime
	}

	return r.registry.List(), nil
}

// Inventory is the runtime's guarded read-only dispatch
// boundary. A request is cancelled by either its caller
// or runtime shutdown.
func (r *providerRuntime) Inventory(
	ctx context.Context,
	providerID string,
) ([]providers.CertificateRecord, error) {
	if r == nil || ctx == nil {
		return nil, errProviderRuntime
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	r.mu.Lock()

	if r.closed {
		r.mu.Unlock()
		return nil, errProviderRuntimeClosed
	}

	if r.service == nil || r.lifetime == nil {
		r.mu.Unlock()
		return nil, errProviderRuntime
	}

	r.active.Add(1)

	r.mu.Unlock()

	defer r.active.Done()

	requestCtx, cancel := context.WithCancel(ctx)

	stop := context.AfterFunc(
		r.lifetime,
		cancel,
	)

	defer stop()
	defer cancel()

	if r.lifetime.Err() != nil {
		cancel()
	}

	return r.service.Inventory(
		requestCtx,
		providerID,
	)
}

// Close rejects new requests, cancels active inventory
// operations, waits for dispatch completion and closes
// all owned client connections. Repeated calls are safe.
func (r *providerRuntime) Close() {
	if r == nil {
		return
	}

	r.closeOnce.Do(func() {
		r.mu.Lock()

		r.closed = true

		if r.cancel != nil {
			r.cancel()
		}

		r.mu.Unlock()

		r.active.Wait()

		closeProviderRuntimeClients(r.clients)
	})
}
