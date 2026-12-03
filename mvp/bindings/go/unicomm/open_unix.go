//go:build !windows

package unicomm

import "github.com/ebitengine/purego"

func openLibrary(p string) (uintptr, error) { return purego.Dlopen(p, purego.RTLD_NOW|purego.RTLD_GLOBAL) }
