package cli_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rogpeppe/go-internal/testscript"

	"github.com/bgalush/snowys3/internal/cli"
)

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"snowy": func() {
			os.Exit(cli.Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
		},
	})
}

func TestCLI(t *testing.T) {
	testscript.Run(t, testscript.Params{
		Dir: "testdata/script",
		Setup: func(env *testscript.Env) error {
			home := filepath.Join(env.WorkDir, "home")
			xdg := filepath.Join(env.WorkDir, "xdg-config")
			if err := os.MkdirAll(home, 0o700); err != nil {
				return err
			}
			if err := os.MkdirAll(xdg, 0o700); err != nil {
				return err
			}
			env.Setenv("HOME", home)
			env.Setenv("XDG_CONFIG_HOME", xdg)
			return nil
		},
	})
}
