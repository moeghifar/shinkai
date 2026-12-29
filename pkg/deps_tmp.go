package shinkai

// Temporary: keeps go.mod complete while the files are built in parallel. Deleted at the merge.
import (
	_ "github.com/maypok86/otter/v2"
	_ "github.com/moeghifar/libgo/pkg/climd"
	_ "github.com/moeghifar/libgo/pkg/envy"
	_ "github.com/moeghifar/mainecoon/token"
	_ "github.com/santhosh-tekuri/jsonschema/v6"
	_ "golang.org/x/crypto/argon2"
	_ "golang.org/x/crypto/bcrypt"
	_ "golang.org/x/crypto/scrypt"
	_ "golang.org/x/text/language"
	_ "golang.org/x/text/unicode/norm"
)
