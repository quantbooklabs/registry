// Command registry is the Quantbook package registry: one binary that serves
// the registry and packs, uploads and administers packages.
//
//	registry serve -config registry.yml
//	registry pack [-o dir] [-platforms spec] [-bin platform=path] [dir...]
//	registry token create|list|revoke
package main

import (
	"fmt"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

type command struct {
	name, summary string
	run           func(args []string) int
}

var commands []command

func register(c command) { commands = append(commands, c) }

func usage() {
	fmt.Fprintln(os.Stderr, "usage: registry <command> [flags]")
	fmt.Fprintln(os.Stderr, "\ncommands:")
	for _, c := range commands {
		fmt.Fprintf(os.Stderr, "  %-8s %s\n", c.name, c.summary)
	}
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c.run(args[1:])
		}
	}
	fmt.Fprintf(os.Stderr, "registry: unknown command %q\n\n", args[0])
	usage()
	return 2
}
