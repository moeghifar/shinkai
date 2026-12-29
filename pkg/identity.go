package shinkai

type identity struct{}

func newIdentity(IdentitySettings) (*identity, error) { return nil, errTodo }

// resolve finds the login field a typed value fits, and its clean form.
func (id *identity) resolve(typed string) (field, clean string, ok bool) { return }

// typeOf is email, phone, username, text; "" = not a login field.
func (id *identity) typeOf(field string) string { return "" }

// merge applies change (null removes) to stored and returns the whole new document, cleaned and checked.
// The error is *xerr.Error CodeAccountInvalid with a pointer, never a value.
func (id *identity) merge(stored, change map[string]any) (map[string]any, error) {
	return nil, errTodo
}
