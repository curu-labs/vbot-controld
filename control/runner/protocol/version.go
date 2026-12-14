package protocol

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// CoreVersion is reported to runners as server_version: the vbot-runner release
// (curu-labs/agent-core, slated to rename to vbot-runner) this controld is tested
// against (pinned in CI).
const CoreVersion = "0.4.0"

// ProtocolVersion is the agent-rpc version controld speaks. A minor bump only
// adds optional fields or new capabilities; a major bump breaks compatibility.
const ProtocolVersion = "1.1"

// LegacyProtocolVersion is assumed for runners that send no version.
const LegacyProtocolVersion = "1.0"

// supportedMajor is the only runner protocol major controld accepts.
const supportedMajor = 1

// CodeProtocolUnsupported refuses runner.register from a runner of another major.
const CodeProtocolUnsupported = -32010

// EffectiveProtocolVersion maps the empty version of an old runner to 1.0.
func EffectiveProtocolVersion(v string) string {
	if v = strings.TrimSpace(v); v == "" {
		return LegacyProtocolVersion
	}
	return v
}

// parseVersion reads "MAJOR.MINOR", tolerating a leading "v" and a ".PATCH".
func parseVersion(v string) (major, minor int, err error) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) == 2 || len(parts) == 3 {
		major, err1 := strconv.Atoi(parts[0])
		minor, err2 := strconv.Atoi(parts[1])
		if err1 == nil && err2 == nil && major >= 0 && minor >= 0 {
			return major, minor, nil
		}
	}
	return 0, 0, fmt.Errorf("invalid protocol version %q: want MAJOR.MINOR", v)
}

// atLeast reports whether runner version v (empty meaning 1.0) reaches want
// within the same major.
func atLeast(v, want string) bool {
	maj, min, err := parseVersion(EffectiveProtocolVersion(v))
	wMaj, wMin, werr := parseVersion(want)
	return err == nil && werr == nil && (maj > wMaj || maj == wMaj && min >= wMin)
}

// ProtocolRejection is the data of a CodeProtocolUnsupported error.
type ProtocolRejection struct {
	RunnerProtocolVersion string `json:"runner_protocol_version"`
	ServerProtocolVersion string `json:"server_protocol_version"`
	SupportedMajors       []int  `json:"supported_majors"`
	ServerVersion         string `json:"server_version"`
	Upgrade               string `json:"upgrade"` // runner | server
}

// CheckRunnerProtocol accepts a runner of the supported major; otherwise the
// error tells the operator which side to upgrade.
func CheckRunnerProtocol(runnerVersion string) *RpcError {
	v := EffectiveProtocolVersion(runnerVersion)
	major, _, err := parseVersion(v)
	if err != nil {
		return &RpcError{Code: CodeInvalidParams, Message: err.Error()}
	}
	if major == supportedMajor {
		return nil
	}
	rej := ProtocolRejection{RunnerProtocolVersion: v, ServerProtocolVersion: ProtocolVersion, SupportedMajors: []int{supportedMajor}, ServerVersion: CoreVersion, Upgrade: "server"}
	msg := fmt.Sprintf("vbot-runner speaks agent-rpc %s but controld only supports protocol %d.x; upgrade the control plane or use vbot-runner %s", v, supportedMajor, CoreVersion)
	if major < supportedMajor {
		rej.Upgrade = "runner"
		msg = fmt.Sprintf("vbot-runner speaks agent-rpc %s but controld requires protocol %d.x; upgrade vbot-runner to %s", v, supportedMajor, CoreVersion)
	}
	data, _ := json.Marshal(rej)
	return &RpcError{Code: CodeProtocolUnsupported, Message: msg, Data: data}
}
