package interop

import "runtime"

func goVersion() string { return runtime.Version() }
