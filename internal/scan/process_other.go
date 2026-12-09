//go:build !unix

package scan

import "os/exec"

// Without process groups only the scanner itself is stopped.
func isolate(*exec.Cmd) {}

func killGroup(*exec.Cmd) {}
