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
