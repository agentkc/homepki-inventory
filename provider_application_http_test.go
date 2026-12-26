package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestProviderHTTPGracefulShutdown(t *testing.T) {
	listener, err := net.Listen(
		"tcp",
		"127.0.0.1:0",
	)

	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	defer cancel()

	started := make(chan struct{})
	released := make(chan struct{})
	shutdownStarted := make(chan struct{})

	var releaseOnce sync.Once

	release := func() {
		releaseOnce.Do(func() {
			close(released)
		})
	}

	defer release()

	mux := http.NewServeMux()

	mux.HandleFunc(
		"/synthetic",
		func(w http.ResponseWriter, r *http.Request) {
			close(started)

			<-released

			w.WriteHeader(http.StatusOK)

			_, _ = w.Write([]byte("completed"))
		},
	)

	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       5 * time.Second,
	}

	defer server.Close()

	server.RegisterOnShutdown(func() {
		close(shutdownStarted)
	})

	a := &app{}

	serverDone := make(chan error, 1)

	go func() {
		serverDone <- a.serveProviderHTTP(
			ctx,
			server,
			func() error {
				return server.Serve(listener)
			},
		)
	}()

	type result struct {
		status int
		body   string
		err    error
	}

	requestDone := make(chan result, 1)

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},
	}

	defer client.CloseIdleConnections()

	go func() {
		response, err := client.Get(
			"http://" +
				listener.Addr().String() +
				"/synthetic",
		)

		if err != nil {
			requestDone <- result{err: err}
			return
		}

		defer response.Body.Close()

		body, err := io.ReadAll(response.Body)

		requestDone <- result{
			status: response.StatusCode,
			body:   string(body),
			err:    err,
		}
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("Synthetic handler did not start")
	}

	// Simulate an application termination signal.
	cancel()

	select {
	case <-shutdownStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP shutdown did not start")
	}

	// The listener has entered shutdown, but the
	// active handler remains deliberately blocked.
	select {
	case err := <-serverDone:
		t.Fatalf(
			"Application exited before handler completion: %v",
			err,
		)
	default:
	}

	t.Log(
		"Application waits for active HTTP handlers: PASS",
	)

	release()

	select {
	case response := <-requestDone:
		if response.err != nil {
			t.Fatal(response.err)
		}

		if response.status != http.StatusOK ||
			response.body != "completed" {

			t.Fatal("Active HTTP response interrupted")
		}

	case <-time.After(8 * time.Second):
		t.Fatal("Active HTTP response did not complete")
	}

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}

	case <-time.After(8 * time.Second):
		t.Fatal("Application did not finish shutdown")
	}

	t.Log("Active HTTP response preserved: PASS")
	t.Log("Graceful application termination: PASS")
}

func TestProviderHTTPListenerFailure(t *testing.T) {
	expected := errors.New(
		"synthetic listener failure",
	)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		3*time.Second,
	)

	defer cancel()

	server := &http.Server{}

	defer server.Close()

	a := &app{}

	err := a.serveProviderHTTP(
		ctx,
		server,
		func() error {
			return expected
		},
	)

	if !errors.Is(err, expected) {
		t.Fatal("Listener error was not preserved")
	}

	t.Log("Listener failure cleanup: PASS")
}

func TestProviderHTTPAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	listener, err := net.Listen(
		"tcp",
		"127.0.0.1:0",
	)

	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	server := &http.Server{}

	defer server.Close()

	a := &app{}

	err = a.serveProviderHTTP(
		ctx,
		server,
		func() error {
			return server.Serve(listener)
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	t.Log("Cancellation before listener startup: PASS")
}
