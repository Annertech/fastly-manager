package backend

import "runtime/debug"

// Version is set at build time: -ldflags "-X fastly-snippet-ui/backend.Version=1.0.2".
// Without it, the module version from the build info is used, then "dev".
var Version = ""

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
