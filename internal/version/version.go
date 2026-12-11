// Package version holds the program's version.
package version

import (
	"runtime/debug"
	"strings"
)

// Version is the program's version, as shown in every report and draft.
//
// Released programs have it set when they are built, with
//
//	-ldflags "-X github.com/Ehceyn/reportable/internal/version.Version=1.2.3"
//
// Otherwise it is taken, when the program starts, from what Go records in the
// program: the release for one installed with "go install ...@v1.2.3", and
// the commit for one built from a checkout.
//
// It must stay a string with a constant value here; setting it at build time
// has no effect on a variable that is initialised any other way.
var Version = ""

// Unknown is the version of a program that carries no record of what it was
// built from.
const Unknown = "dev"

func init() {
	if Version == "" {
		Version = fromBuildInfo()
	}
}

func fromBuildInfo() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Unknown
	}
	return normalise(info.Main.Version)
}

// normalise turns a module version as Go records it ("v1.2.3", or "(devel)"
// when there is none) into the form used for releases ("1.2.3").
func normalise(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "(devel)" {
		return Unknown
	}
	return strings.TrimPrefix(v, "v")
}

// UserAgent is sent with every outgoing request.
func UserAgent() string {
	return "reportable/" + Version
}
