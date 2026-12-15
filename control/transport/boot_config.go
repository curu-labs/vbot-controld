package transport

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MinSecretBytes is the shortest accepted JWT, credential vault, or OIDC login state secret.
const MinSecretBytes = 32

// CheckServerSecrets fails closed: the server does not start without its secrets,
// and each secret protects one thing only (JWTs, the credential vault, OIDC login
// state), so one leak does not open the others.
func CheckServerSecrets(jwtSecret, vaultKey, stateSecret string, oidc bool) error {
	jwtSecret, vaultKey, stateSecret = strings.TrimSpace(jwtSecret), strings.TrimSpace(vaultKey), strings.TrimSpace(stateSecret)
	if len(jwtSecret) < MinSecretBytes {
		return fmt.Errorf("-jwt-secret (VBOT_JWT_SECRET) must be at least %d bytes", MinSecretBytes)
	}
	if len(vaultKey) < MinSecretBytes {
		return fmt.Errorf("-vault-key (VBOT_VAULT_KEY) must be at least %d bytes", MinSecretBytes)
	}
	if vaultKey == jwtSecret {
		return errors.New("-vault-key must differ from -jwt-secret")
	}
	if oidc {
		if len(stateSecret) < MinSecretBytes {
			return fmt.Errorf("-oidc-state-secret (VBOT_OIDC_STATE_SECRET) must be at least %d bytes when OIDC is configured", MinSecretBytes)
		}
		if stateSecret == jwtSecret || stateSecret == vaultKey {
			return errors.New("-oidc-state-secret must differ from -jwt-secret and -vault-key")
		}
	}
	return nil
}

// MakeLayeredGetenv returns an environment lookup function (`OS env > .env file`)
// along with the path of the `.env` file loaded (or `""` if none existed).
func MakeLayeredGetenv(explicitEnvFile string) (func(string) string, string) {
	dotEnv, loadedPath := loadDefaultDotEnv(explicitEnvFile)
	return func(key string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		if dotEnv != nil {
			return dotEnv[key]
		}
		return ""
	}, loadedPath
}

func loadDefaultDotEnv(explicitPath string) (map[string]string, string) {
	var candidates []string
	if strings.TrimSpace(explicitPath) != "" {
		candidates = []string{strings.TrimSpace(explicitPath)}
	} else {
		candidates = []string{".env", filepath.Join("..", ".env")}
	}
	for _, cand := range candidates {
		vals, err := ParseDotEnvFile(cand)
		if err == nil {
			return vals, cand
		}
	}
	return nil, ""
}

// ParseDotEnvFile parses a `KEY=VALUE` `.env` file supporting `#` comments,
// `export ` prefixes, single/double quotes, and inline ` #` comments.
func ParseDotEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "export "); ok {
			line = strings.TrimSpace(after)
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			quote := val[0]
			val = val[1 : len(val)-1]
			if quote == '"' {
				val = strings.NewReplacer(`\"`, `"`, `\n`, "\n", `\\`, `\`).Replace(val)
			}
		} else if hash := strings.Index(val, " #"); hash >= 0 {
			val = strings.TrimSpace(val[:hash])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out, scanner.Err()
}
