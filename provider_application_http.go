package main

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// serveProviderHTTP coordinates the HTTP listener and
// provider runtime lifecycle.
//
// Listener termination alone does not establish that
// active HTTP handlers have completed.
//
// The application waits for shutdown completion before
// returning to its caller.
func (a *app) serveProviderHTTP(
	ctx context.Context,
	server *http.Server,
	serve func() error,
) error {
	shutdownContext, cancelShutdown :=
		context.WithCancel(ctx)

	defer cancelShutdown()

	shutdownDone := make(chan error, 1)

	go func() {
		<-shutdownContext.Done()

		// Prevent new provider operations and cancel
		// outstanding provider inventory operations.
		a.closeProviderRuntime()

		graceContext, cancelGrace :=
			context.WithTimeout(
				context.Background(),
				5*time.Second,
			)

		defer cancelGrace()

		err := server.Shutdown(graceContext)

		if err != nil {
			// The graceful shutdown deadline expired.
			// Close remaining HTTP connections.
			_ = server.Close()
		}

		shutdownDone <- err
	}()

	serveErr := serve()

	// Also initiate cleanup when the listener fails
	// independently of a termination signal.
	cancelShutdown()

	shutdownErr := <-shutdownDone

	if serveErr != nil &&
		!errors.Is(serveErr, http.ErrServerClosed) {

		return serveErr
	}

	return shutdownErr
}
