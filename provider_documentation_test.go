package main

import (
	"os"
	"testing"
)

func TestDocumentedProviderExample(t *testing.T) {
	data, err := os.ReadFile("docs/examples/providers.json")
	if err != nil {
		t.Fatal(err)
	}

	config, err := decodeProviderConfig(data, infrastructureConfig{})
	if err != nil {
		t.Fatal("documented provider example rejected:", err)
	}

	if len(config.Providers) != 1 {
		t.Fatal("expected exactly one example provider")
	}

	if config.Providers[0].Enabled {
		t.Fatal("example provider must be disabled by default")
	}
}
