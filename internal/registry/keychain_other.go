//go:build !unix

package registry

import "os/exec"

// Without process groups only the helper itself is stopped; a descendant that keeps its pipes
// open delays the result until it exits.
func isolateHelper(*exec.Cmd) {}

func killHelperGroup(*exec.Cmd) {}
