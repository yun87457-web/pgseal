package main

import (
	"os"
	"strings"

	"github.com/yun87457-web/pgseal/internal/cli"
)

func envMap() map[string]string {
	m := make(map[string]string)
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

func main() {
	os.Exit(cli.Main(os.Args[1:], envMap(), os.Stdin, os.Stdout, os.Stderr, cli.DefaultDeps()))
}
