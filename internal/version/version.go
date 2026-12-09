// Package version holds the program's version.
package version

// Version is set at build time with
//
//	-ldflags "-X github.com/Ehceyn/reportable/internal/version.Version=1.2.3"
var Version = "0.1.0-dev"

// UserAgent is sent with every outgoing request.
func UserAgent() string {
	return "reportable/" + Version
}
