package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/deps"
	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/registry"
	"github.com/llbbl/upkeep-oci/internal/tools"
	"github.com/spf13/cobra"
)

var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

func Run(args []string, out *output.Output) int {
	return runWithTools(args, out, tools.Detect)
}

func runWithTools(args []string, out *output.Output, detectTools func() tools.Result) int {
	return runWithServices(args, out, detectTools, func() deps.Registry { return registry.New(registry.Options{}) })
}

func runWithServices(args []string, out *output.Output, detectTools func() tools.Result, newRegistry func() deps.Registry) int {
	var verbose bool
	var logLevel string
	var executed bool
	var logger *slog.Logger
	var helpErr error
	var argErr error
	root := &cobra.Command{
		Use:           "upkeep-oci",
		Short:         "Maintain Dockerfiles and Compose files",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetOut(out.Stdout())
	root.SetErr(out.Stderr())
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		// Cobra renders help before it validates arguments, so positionals are checked here too.
		if argErr = positionals(root, cmd, cmd.Flags().Args()); argErr != nil {
			return
		}
		helpErr = out.Help(cmd.UsageString())
	})
	root.SetHelpCommand(&cobra.Command{
		Use: "help [command]", Short: "Help about any command",
		Args: func(_ *cobra.Command, args []string) error {
			target, remaining, err := root.Find(args)
			if err != nil {
				return err
			}
			return cobra.NoArgs(target, remaining)
		},
		RunE: func(_ *cobra.Command, args []string) error {
			target, _, _ := root.Find(args)
			target.InitDefaultHelpFlag()
			return out.Help(target.UsageString())
		},
	})
	root.PersistentFlags().BoolVar(&out.JSON, "json", false, "Write JSON output")
	root.PersistentFlags().BoolVar(&verbose, "verbose", false, "Enable debug logging")
	root.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log level (debug, info, warn, error)")
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if err := positionals(root, cmd, args); err != nil {
			return err
		}
		level := slog.LevelInfo
		switch logLevel {
		case "debug":
			level = slog.LevelDebug
		case "info":
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		default:
			return fmt.Errorf("invalid log level %q: want debug, info, warn or error", logLevel)
		}
		if verbose && !cmd.Flags().Changed("log-level") {
			level = slog.LevelDebug
		}
		logger = out.Logger(level)
		executed = true
		return nil
	}
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the build version",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return out.Version(Version, Commit, Date)
		},
	})
	root.AddCommand(detectCommand(out, detectTools))
	root.AddCommand(depsCommand(out, newRegistry))
	for _, command := range []struct{ name, short string }{
		{"lint", "Check image pinning and Dockerfile rules"},
		{"audit", "Audit referenced images for vulnerabilities"},
	} {
		root.AddCommand(&cobra.Command{
			Use: command.name, Short: command.short, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return &output.Error{Code: "not_implemented", Message: cmd.Name() + " is not implemented"}
			},
		})
	}
	root.InitDefaultHelpCmd()
	// Reject unsupported commands before Cobra installs hidden completion handlers.
	if cmd, _, err := root.Find(args); err != nil {
		out.JSON = jsonRequested(args, cmd)
		return out.Finish(err, true, cmd.UsageString())
	}
	root.SetArgs(append([]string{}, args...))
	cmd, err := root.ExecuteC()
	invalid := !executed
	var argumentError *discover.ArgumentError
	if errors.As(err, &argumentError) {
		invalid = true
	}
	if argErr != nil {
		err, invalid = argErr, true
	} else if helpErr != nil {
		// The help flag is handled before the pre-run hook, so a failed help write is not a rejected argument.
		err, invalid = helpErr, false
	}
	if cmd == nil {
		cmd = root
	}
	if err != nil && !executed {
		// Parsing can stop before a trailing --json; diagnostics must still honor it.
		out.JSON = jsonRequested(args, cmd)
	}
	// Failed JSON commands must leave stderr as a single error object.
	if err == nil && logger != nil {
		logger.Debug("command completed", "command", cmd.Name())
	}
	return out.Finish(err, invalid, cmd.UsageString())
}

// positionals rejects arguments the root cannot take. A "--" or a lone "-" keeps them out of the lookup
// that reports unknown commands, and giving the root its own validator would turn that report off.
func positionals(root, cmd *cobra.Command, args []string) error {
	if cmd != root {
		return cmd.ValidateArgs(args)
	}
	if len(args) > 0 {
		return fmt.Errorf("unknown command %q for %q", args[0], root.CommandPath())
	}
	return nil
}

func jsonRequested(args []string, cmd *cobra.Command) bool {
	enabled := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--log-level" || (arg == "--file" && cmd.Flags().Lookup("file") != nil) ||
			(arg == "--fail-on-outdated" && cmd.Flags().Lookup("fail-on-outdated") != nil) {
			i++
			continue
		}
		if arg == "--json" {
			enabled = true
		} else if value, ok := strings.CutPrefix(arg, "--json="); ok {
			if parsed, err := strconv.ParseBool(value); err == nil {
				enabled = parsed
			}
		}
	}
	return enabled
}
