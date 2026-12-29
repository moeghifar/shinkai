package shinkai

import "errors"

var errTodo = errors.New("shinkai: not built")

func (m *messenger) wake() {}
