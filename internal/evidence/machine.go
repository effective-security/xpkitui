package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"runtime"
	"runtime/debug"
	"strconv"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/version"
)

// Tool is the program a session ran with.
type Tool struct {
	Version string `json:"version"`
	// Go is the version of Go the program was built with, and Build the
	// settings of the build.
	Go    string            `json:"go"`
	Build map[string]string `json:"build,omitempty"`
	// SHA256 is the digest of the executable.
	SHA256 string `json:"sha256"`
	// Providers are the kinds of providers the program has.
	Providers []string `json:"providers,omitempty"`
}

// Host is the machine a session ran on.
type Host struct {
	Hostname string `json:"hostname"`
	// OS is the system and the processor: "linux/amd64".
	OS string `json:"os"`
	// User is the user of the system the program ran as.
	User string `json:"user"`
	// SoftHSMConf is the value of SOFTHSM2_CONF, and Credentials are the
	// names of the variables with the credentials of a KMS that are set.
	// Nothing else of the environment is recorded, and never the value of
	// a credential.
	SoftHSMConf string   `json:"softhsm2_conf,omitempty"`
	Credentials []string `json:"credential_variables,omitempty"`
}

const (
	// runningFile is the executable of this process on Linux, also when
	// another file was put in its place since.
	runningFile = "/proc/self/exe"

	softHSMVariable = "SOFTHSM2_CONF"
)

// credentialVariables are the variables AWS and Google Cloud take
// credentials from.
var credentialVariables = []string{
	"AWS_ACCESS_KEY_ID",
	"AWS_CONFIG_FILE",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
	"AWS_PROFILE",
	"AWS_ROLE_ARN",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
	"AWS_SHARED_CREDENTIALS_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE",
	"CLOUDSDK_AUTH_ACCESS_TOKEN",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"GOOGLE_OAUTH_ACCESS_TOKEN",
}

// ReadTool returns what this program is. providers are the kinds of
// providers it was built with.
func ReadTool(providers []string) (Tool, error) {
	path := runningFile
	if _, err := os.Stat(path); err != nil {
		if path, err = os.Executable(); err != nil {
			return Tool{}, errors.WithMessage(err, "find the executable")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return Tool{}, errors.WithMessage(err, "read the executable")
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return Tool{}, errors.WithMessage(err, "read the executable")
	}

	tool := Tool{
		Version:   version.Current().String(),
		Go:        runtime.Version(),
		SHA256:    hex.EncodeToString(sum.Sum(nil)),
		Providers: providers,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		tool.Build = make(map[string]string, len(info.Settings))
		for _, setting := range info.Settings {
			tool.Build[setting.Key] = setting.Value
		}
	}
	return tool, nil
}

// ReadHost returns what machine this is. getenv is os.Getenv, or what a
// test has in its place.
func ReadHost(getenv func(string) string) (Host, error) {
	name, err := os.Hostname()
	if err != nil {
		return Host{}, errors.WithMessage(err, "read the name of the machine")
	}
	host := Host{
		Hostname:    name,
		OS:          runtime.GOOS + "/" + runtime.GOARCH,
		User:        strconv.Itoa(os.Getuid()),
		SoftHSMConf: getenv(softHSMVariable),
	}
	// a machine may have no name for the user, as a container does
	if u, err := user.Current(); err == nil && u.Username != "" {
		host.User = u.Username
	}
	for _, variable := range credentialVariables {
		if getenv(variable) != "" {
			host.Credentials = append(host.Credentials, variable)
		}
	}
	return host, nil
}
