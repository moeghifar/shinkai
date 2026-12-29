package shinkai

import (
	"strings"

	"github.com/gofiber/fiber/v3"
	"golang.org/x/text/language"
)

// errorTitles are the built-in translations of errorTable, by base language. English is errorTable itself.
var errorTitles = map[string]map[string]string{
	"id": {
		CodeValidation:      "Data yang dikirim tidak valid",
		CodeInvalid:         "Login atau kata sandi salah",
		CodeCodeInvalid:     "Kode salah atau sudah tidak berlaku",
		CodeExpired:         "Proses login sudah kedaluwarsa, silakan mulai lagi",
		CodeMethodOff:       "Cara login ini tidak tersedia",
		CodeStepUnavailable: "Langkah yang diperlukan tidak bisa dilakukan untuk akun ini",
		CodeRateLimited:     "Terlalu banyak percobaan, silakan tunggu",
		CodeBusy:            "Server sedang sibuk, silakan coba lagi",
		CodeFailed:          "Login tidak dapat diselesaikan",
		CodeOriginForbidden: "Permintaan berasal dari situs lain",
		CodePINInvalid:      "PIN salah",
		CodePINRateLimited:  "Silakan tunggu sebelum mencoba PIN lagi",
		CodePINLocked:       "Terlalu banyak PIN yang salah, silakan login lagi",
		CodePINValidation:   "PIN ini tidak bisa digunakan",
		CodeMFAInvalid:      "Verifikasi langkah kedua salah",
		CodeMFARateLimited:  "Terlalu banyak percobaan, silakan tunggu",
		CodeMFARequired:     "Silakan konfirmasi dengan langkah kedua",
		CodeSessionInvalid:  "Anda belum login",
		CodeSessionFailed:   "Sesi tidak dapat diperiksa",
		CodeAccountInvalid:  "Data yang dikirim tidak valid",
		CodeAccountMissing:  "Akun tidak ditemukan",
		CodeAccountFailed:   "Akun tidak dapat diubah",
	},
}

// localeMatcher puts the default first: the matcher falls back to it.
func localeMatcher(set I18nSettings) ([]string, language.Matcher) {
	var names []string
	var tags []language.Tag
	for _, l := range append([]string{set.Default}, set.Locales...) {
		if t, err := language.Parse(l); err == nil {
			names, tags = append(names, l), append(tags, t)
		}
	}
	if len(names) == 0 {
		names, tags = []string{"en"}, []language.Tag{language.English}
	}
	return names, language.NewMatcher(tags)
}

// locale picks one of i18n.locales for the person.
func (g *httpGuard) locale(c fiber.Ctx) (l string) {
	l = g.locales[0]
	defer func() { _ = recover() }() // the header is from outside and this also runs while an error is written
	tags, _, err := language.ParseAcceptLanguage(strings.Join(headerLines(c, fiber.HeaderAcceptLanguage), ","))
	if err != nil || len(tags) == 0 {
		return l
	}
	_, i, _ := g.match.Match(tags...)
	return g.locales[i]
}

// title: your text, then the built-in one; in the language of the person, then the default, then English.
func (g *httpGuard) title(c fiber.Ctx, code string) string {
	for _, l := range []string{g.locale(c), g.locales[0]} {
		if t := g.s.set.Messages[l][code]; t != "" {
			return t
		}
		base, _ := language.Make(l).Base()
		if base.String() == "en" {
			break
		}
		if t := errorTitles[base.String()][code]; t != "" {
			return t
		}
	}
	return errorTable[code].Title
}
