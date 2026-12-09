package lint

import (
	"path"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/llbbl/upkeep-oci/internal/compose"
	"github.com/llbbl/upkeep-oci/internal/dockerfile"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func (e *engine) image(image string, resolved bool, location output.Location, compose bool) {
	if !resolved {
		e.skip(location, image)
		return
	}
	base, _, hasDigest := strings.Cut(image, "@")
	if hasDigest {
		if _, err := name.NewDigest(image); err == nil {
			return
		}
	}
	_, tag, tagged := strings.Cut(path.Base(base), ":")
	if !tagged || tag == "" || tag == "latest" {
		rule := 1
		if compose {
			rule = 10
		}
		e.emit(rule, location, image)
	}
	if tagged && tag != "" {
		e.emit(2, location, image)
	}
}

func (e *engine) compose(file *compose.File) {
	for _, service := range file.Services {
		if ref := service.Image; ref != nil {
			e.image(ref.Value, ref.Resolved, ref.Location, true)
		}
	}
}

func (e *engine) dockerfile(file *dockerfile.File) {
	for _, ref := range file.References {
		e.image(ref.Resolved, ref.IsResolved, ref.Location, false)
	}
	for index, stage := range file.Stages {
		hasUser := false
		workdir := "/"
		lockDirs := map[string]bool{}
		for _, instruction := range stage.Instructions {
			location := output.Location{File: stage.Location.File, Line: instruction.Location()[0].Start.Line}
			switch cmd := instruction.(type) {
			case *instructions.UserCommand:
				hasUser = true
			case *instructions.WorkdirCommand:
				workdir = containerPath(workdir, cmd.Path)
			case *instructions.CopyCommand:
				copyLockfiles(cmd.SourcesAndDest, workdir, lockDirs)
			case *instructions.AddCommand:
				copyLockfiles(cmd.SourcesAndDest, workdir, lockDirs)
				for _, source := range cmd.SourcePaths {
					if remoteSource(source) {
						e.emit(7, location, source)
					}
				}
			case *instructions.RunCommand:
				e.run(cmd, location, len(file.Stages) == 1, workdir, lockDirs)
			}
		}
		if index == len(file.Stages)-1 && !hasUser {
			e.emit(3, stage.Location, "")
		}
	}
}

func copyLockfiles(copy instructions.SourcesAndDest, workdir string, dirs map[string]bool) {
	dest := containerPath(workdir, copy.DestPath)
	if base := path.Base(dest); len(copy.SourcePaths) == 1 && (base == "package-lock.json" || base == "npm-shrinkwrap.json") {
		dirs[path.Dir(dest)] = true
	}
	for _, source := range copy.SourcePaths {
		for _, lock := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
			if match, _ := path.Match(path.Base(source), lock); match {
				if strings.HasSuffix(copy.DestPath, "/") || copy.DestPath == "." || copy.DestPath == ".." || dest == workdir || len(copy.SourcePaths) > 1 {
					dirs[dest] = true
				} else if base := path.Base(dest); base == "package-lock.json" || base == "npm-shrinkwrap.json" {
					dirs[path.Dir(dest)] = true
				}
			}
		}
	}
}

func containerPath(workdir, dest string) string {
	if path.IsAbs(dest) {
		return path.Clean(dest)
	}
	return path.Join(workdir, dest)
}

func remoteSource(source string) bool {
	if scheme, rest, ok := strings.Cut(source, "://"); ok {
		return (scheme == "http" || scheme == "https" || scheme == "git" || scheme == "ssh") && rest != ""
	}
	host, remotePath, ok := strings.Cut(source, ":")
	user, hostname, ssh := strings.Cut(host, "@")
	return ok && ssh && user != "" && hostname != "" && remotePath != "" && !strings.ContainsAny(host, "/ ")
}

func (e *engine) run(run *instructions.RunCommand, location output.Location, singleStage bool, workdir string, lockDirs map[string]bool) {
	commands := parsedCommands(run)
	apt, cleanup := false, false
	for _, command := range commands {
		if len(command.args) == 0 {
			continue
		}
		name := path.Base(command.args[0])
		args := command.args[1:]
		verb, rest := commandVerb(args)
		if name == "apt-get" {
			if verb == "update" || verb == "install" {
				apt = true
				cleanup = false
			}
			if verb == "install" && !slices.Contains(args, "--no-install-recommends") {
				e.emit(5, location, "")
			}
		}
		if command.previous != "||" && command.previous != "|" && command.previous != "&" && (name == "rm" && removesLists(command) || name == "find" && findDeletesLists(args)) {
			cleanup = true
		}
		if singleStage && installsToolchain(name, args) {
			e.emit(4, location, "")
		}
		if isPip(name, args) && pipVerb(name, args) == "install" && !slices.Contains(args, "--no-cache-dir") {
			e.emit(8, location, "")
		}
		if name == "cd" && len(args) == 1 {
			workdir = containerPath(workdir, args[0])
		}
		installDir, global := npmDirectory(workdir, args)
		if lockDirs[installDir] && !global && name == "npm" && verb == "install" && onlyOptions(rest) {
			e.emit(9, location, "")
		}
	}
	if apt && !cleanup {
		e.emit(6, location, "")
	}
}

func commandVerb(args []string) (string, []string) {
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if optionTakesValue(arg) {
			if len(args) > 0 {
				args = args[1:]
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			return arg, args
		}
	}
	return "", nil
}

func optionTakesValue(arg string) bool {
	return slices.Contains([]string{"-o", "--option", "-c", "--config-file", "--timeout", "--retries", "--proxy", "--cert", "--client-cert", "--cache-dir", "--log", "--exists-action", "--keyring-provider", "--python", "--omit", "--include", "--prefix", "--location", "--registry", "--cache", "--userconfig", "--workspace", "-w"}, arg)
}

func npmDirectory(workdir string, args []string) (string, bool) {
	global := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-g" || arg == "--global" || arg == "--global=true" || arg == "--location=global" {
			global = true
		}
		if arg == "--global=false" || arg == "--location=project" {
			global = false
		}
		if arg == "--prefix" && i+1 < len(args) {
			workdir = containerPath(workdir, args[i+1])
		} else if value, ok := strings.CutPrefix(arg, "--prefix="); ok {
			workdir = containerPath(workdir, value)
		}
		if arg == "--location" && i+1 < len(args) && args[i+1] == "global" {
			global = true
		}
	}
	return workdir, global
}

func pipVerb(name string, args []string) string {
	if name == "python" || name == "python3" {
		args = args[2:]
	}
	verb, _ := commandVerb(args)
	return verb
}

func onlyOptions(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			return false
		}
		if optionTakesValue(arg) {
			i++
		}
	}
	return true
}

// findDeletesLists accepts only a find that deletes everything under the lists directory: a name
// or depth filter would leave some of it behind.
func findDeletesLists(args []string) bool {
	lists, deletes, expression := false, false, false
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "/var/lib/apt/lists" || arg == "/var/lib/apt/lists/":
			// find takes its starting points first; one after an option is an error and deletes nothing.
			if expression {
				return false
			}
			lists = true
		case arg == "-delete":
			deletes, expression = true, true
		case arg == "-mindepth" && i+1 < len(args) && (args[i+1] == "0" || args[i+1] == "1"):
			i, expression = i+1, true
		case arg == "-type" && i+1 < len(args) && args[i+1] == "f":
			i, expression = i+1, true
		default:
			return false
		}
	}
	return lists && deletes
}

func removesLists(command shellCommand) bool {
	args := command.args[1:]
	recursive, lists := false, false
	for i, arg := range args {
		if arg == "--recursive" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsAny(arg[1:], "rR")) {
			recursive = true
		}
		if arg == "/var/lib/apt/lists/*" && command.shell && len(command.rawWords) > i+1 && expandsGlob(command.rawWords[i+1]) {
			lists = true
		}
		if arg == "/var/lib/apt/lists/" || arg == "/var/lib/apt/lists" {
			lists = true
		}
	}
	return recursive && lists
}

func installsToolchain(name string, args []string) bool {
	verb := "install"
	if name == "apk" {
		verb = "add"
	} else if name != "apt-get" && name != "apt" && name != "yum" && name != "dnf" {
		return false
	}
	actual, packages := commandVerb(args)
	if actual != verb {
		return false
	}
	for _, arg := range packages {
		pkg := strings.SplitN(strings.SplitN(arg, "=", 2)[0], ":", 2)[0]
		if slices.Contains([]string{"build-essential", "build-base", "gcc", "g++", "make", "cmake", "clang", "automake", "autoconf", "binutils", "rustc", "cargo", "golang", "golang-go"}, pkg) {
			return true
		}
	}
	return false
}

func isPip(name string, args []string) bool {
	return name == "pip" || name == "pip3" ||
		((name == "python" || name == "python3") && len(args) >= 2 && args[0] == "-m" && args[1] == "pip")
}
