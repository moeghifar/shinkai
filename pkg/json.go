package shinkai

// strictJSON decodes one JSON value: unknown, repeated and differently spelled fields and trailing data are errors.
// The error never holds a value from the input.
func strictJSON(b []byte, v any) error { return errTodo }

// ParseSettings reads the config file on top of the defaults.
func ParseSettings(b []byte) (*Settings, error) { return nil, errTodo }

// DefaultSettings: email and password, no MFA method.
func DefaultSettings() *Settings { return nil }

// check refuses a bad config with the name of the setting. The warnings are allowed but weaker.
func (s *Settings) check() (warnings []string, err error) { return nil, errTodo }
