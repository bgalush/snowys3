package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/bgalush/snowys3/internal/docgen"
)

func main() {
	check := flag.Bool("check", false, "verify generated documentation is up to date without writing files")
	root := flag.String("root", ".", "repository root directory")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "docgen: unexpected positional argument(s): %v\n", flag.Args())
		os.Exit(2)
	}

	err := docgen.Run(docgen.Options{
		RepoRoot: *root,
		Check:    *check,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "docgen: %v\n", err)
		os.Exit(1)
	}
}
