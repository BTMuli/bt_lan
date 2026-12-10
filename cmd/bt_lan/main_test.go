package main

import (
	"bytes"
	"context"
	"testing"
)

func TestCLIValidation(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{
		{"discover", "--host", "8.8.8.8"},
		{"discover", "--port", "0"},
		{"discover", "--timeout", "10s"},
		{"serve", "--directory", "relative", "--share", "Anime"},
	} {
		if err := run(context.Background(), args, &out, &out); err == nil {
			t.Errorf("accepted invalid CLI arguments %q", args)
		}
	}
}
