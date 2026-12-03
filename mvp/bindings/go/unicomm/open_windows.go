//go:build windows

package unicomm

import "golang.org/x/sys/windows"

func openLibrary(p string) (uintptr, error) { h, err := windows.LoadLibrary(p); return uintptr(h), err }
