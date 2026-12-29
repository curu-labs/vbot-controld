package plugins

// SecretResolver resolves ${secret:...} references at execution time.
//
// The engine never touches the vault directly: the service layer injects an
// implementation that decrypts within the same scoped-callback boundary used
// by WithGrantedForgeSecret. This keeps control/plugins free of service/agent
// imports (single-direction dependency, see PR plan P2 acceptance).
type SecretResolver interface {
	// ResolveConnection returns a field of the connection bound to alias.
	// field is one of: "endpoint", "secret", "kind".
	ResolveConnection(alias, field string) (string, error)
	// ResolveConfig returns a server-side configuration value.
	ResolveConfig(key string) (string, error)
}

// SecretRefSet is the set of secret refs a tool may use, derived from the
// declaration's secret_bindings and config refs. It is checked before any
// network call so a typo fails fast instead of at request time.
type SecretRefSet struct {
	ConnectionAliases map[string]string // alias -> connection slug
	ConfigKeys        map[string]bool
}

// secretRefsFor computes the allowed refs for a plugin.
func secretRefsFor(d *PluginDecl) SecretRefSet {
	s := SecretRefSet{ConnectionAliases: map[string]string{}, ConfigKeys: map[string]bool{}}
	for alias, slug := range d.SecretBindings {
		s.ConnectionAliases[alias] = slug
	}
	return s
}

// Resolve maps a parsed SecretRef through the injected resolver.
func (s SecretRefSet) Resolve(ref SecretRef, r SecretResolver) (string, error) {
	if r == nil {
		return "", validationErrf("secret refs require a resolver but none was configured")
	}
	if ref.IsConfig {
		return r.ResolveConfig(ref.Field)
	}
	if _, bound := s.ConnectionAliases[ref.Alias]; !bound {
		return "", validationErrf("secret alias %q is not declared in secret_bindings", ref.Alias)
	}
	switch ref.Field {
	case "endpoint", "secret", "kind":
	default:
		return "", validationErrf("secret ref field %q must be endpoint | secret | kind", ref.Field)
	}
	return r.ResolveConnection(ref.Alias, ref.Field)
}
