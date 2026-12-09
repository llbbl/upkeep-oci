package cli

import "github.com/llbbl/upkeep-oci/internal/discover"

func findContainerFiles(args, files []string) (discover.Result, error) {
	root := "."
	if len(args) > 0 {
		root = args[0]
	}
	return discover.Find(root, discover.Options{Files: files})
}
