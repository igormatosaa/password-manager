package crypto_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	vaultcrypto "github.com/igormatosaa/password-manager/internal/crypto"
)

func testDeriveKey() []byte {
	key := make([]byte, vaultcrypto.KeyLen)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

const (
	lowerSet  = "abcdefghijklmnopqrstuvwxyz"
	upperSet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitSet  = "0123456789"
	symbolSet = "!@#$%^&*()-_=+[]{};:,.?/"
)

func deriveString(t *testing.T, key []byte, params vaultcrypto.PasswordParams) string {
	t.Helper()
	pw, err := vaultcrypto.DerivePassword(key, params)
	if err != nil {
		t.Fatalf("DerivePassword: %v", err)
	}
	out := string(pw)
	vaultcrypto.Zero(pw)
	return out
}

func TestDefaultPasswordParams(t *testing.T) {
	p := vaultcrypto.DefaultPasswordParams()
	if p.Version != 1 || p.Length != 16 {
		t.Fatalf("defaults inesperados: %+v", p)
	}
	if !p.Upper || !p.Lower || !p.Digits || !p.Symbols {
		t.Fatalf("DefaultPasswordParams deveria habilitar todas as classes: %+v", p)
	}
}

func TestDerivePasswordDeterministicAndGolden(t *testing.T) {
	key := testDeriveKey()
	keyCopy := append([]byte(nil), key...)
	params := vaultcrypto.DefaultPasswordParams()
	params.Title = "Banco"
	params.Username = "titular"

	first, err := vaultcrypto.DerivePassword(key, params)
	if err != nil {
		t.Fatalf("DerivePassword 1: %v", err)
	}
	second, err := vaultcrypto.DerivePassword(key, params)
	if err != nil {
		t.Fatalf("DerivePassword 2: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("derivação não determinística: %q != %q", first, second)
	}
	if len(first) != params.Length {
		t.Fatalf("len = %d, esperado %d", len(first), params.Length)
	}
	if !bytes.Equal(key, keyCopy) {
		t.Fatal("DerivePassword não deveria alterar a chave mestra")
	}

	// Vetor fixo: detecta mudança acidental no formato da derivação.
	const golden = "M7?(uY3e7%C-N7jR"
	if string(first) != golden {
		t.Fatalf("vetor fixo mudou: got %q, esperado %q", string(first), golden)
	}
	vaultcrypto.Zero(first)
	vaultcrypto.Zero(second)
}

func TestDerivePasswordVariesWithParameters(t *testing.T) {
	key := testDeriveKey()
	base := vaultcrypto.DefaultPasswordParams()
	base.Title = "Banco"
	base.Username = "titular"
	basePW := deriveString(t, key, base)

	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 0xff
	if got := deriveString(t, otherKey, base); got == basePW {
		t.Fatal("chave mestra diferente produziu a mesma senha")
	}

	cases := []struct {
		name   string
		mutate func(*vaultcrypto.PasswordParams)
	}{
		{"título", func(p *vaultcrypto.PasswordParams) { p.Title = "Outro Banco" }},
		{"usuário", func(p *vaultcrypto.PasswordParams) { p.Username = "outro" }},
		{"versão", func(p *vaultcrypto.PasswordParams) { p.Version = base.Version + 1 }},
		{"sem maiúsculas", func(p *vaultcrypto.PasswordParams) { p.Upper = false }},
		{"sem minúsculas", func(p *vaultcrypto.PasswordParams) { p.Lower = false }},
		{"sem dígitos", func(p *vaultcrypto.PasswordParams) { p.Digits = false }},
		{"sem símbolos", func(p *vaultcrypto.PasswordParams) { p.Symbols = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mutate(&p)
			got := deriveString(t, key, p)
			if got == basePW {
				t.Fatalf("mudar %s deveria mudar a senha", tc.name)
			}
			if len(got) != p.Length {
				t.Fatalf("comprimento = %d, esperado %d", len(got), p.Length)
			}
		})
	}

	// Mudar só o comprimento também muda a senha (e o tamanho).
	p := base
	p.Length = base.Length + 1
	if got := deriveString(t, key, p); got == basePW || len(got) != p.Length {
		t.Fatalf("mudar comprimento: got len=%d, deveria diferir da senha base", len(got))
	}
}

func TestDerivePasswordLengthAndClasses(t *testing.T) {
	key := testDeriveKey()
	cases := []struct {
		name   string
		params vaultcrypto.PasswordParams
	}{
		{
			"somente minúsculas",
			vaultcrypto.PasswordParams{Title: "t", Username: "u", Version: 1, Length: 12, Lower: true},
		},
		{
			"comprimento 1",
			vaultcrypto.PasswordParams{Title: "t", Username: "u", Version: 1, Length: 1, Lower: true},
		},
		{
			"maiúsculas e dígitos no limite de classes",
			vaultcrypto.PasswordParams{Title: "t", Username: "u", Version: 1, Length: 2, Upper: true, Digits: true},
		},
		{
			"todas as classes comprimento 4",
			vaultcrypto.PasswordParams{Title: "t", Username: "u", Version: 1, Length: 4, Upper: true, Lower: true, Digits: true, Symbols: true},
		},
		{
			"todas as classes comprimento 256",
			vaultcrypto.PasswordParams{Title: "t", Username: "u", Version: 1, Length: 256, Upper: true, Lower: true, Digits: true, Symbols: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pw := deriveString(t, key, tc.params)
			if len(pw) != tc.params.Length {
				t.Fatalf("len = %d, esperado %d", len(pw), tc.params.Length)
			}
			var allowed string
			if tc.params.Lower {
				allowed += lowerSet
			}
			if tc.params.Upper {
				allowed += upperSet
			}
			if tc.params.Digits {
				allowed += digitSet
			}
			if tc.params.Symbols {
				allowed += symbolSet
			}
			for _, r := range pw {
				if !strings.ContainsRune(allowed, r) {
					t.Fatalf("caractere %q fora das classes habilitadas", r)
				}
			}
			if tc.params.Lower && !hasAny(pw, lowerSet) {
				t.Fatal("senha sem caractere minúsculo habilitado")
			}
			if tc.params.Upper && !hasAny(pw, upperSet) {
				t.Fatal("senha sem caractere maiúsculo habilitado")
			}
			if tc.params.Digits && !hasAny(pw, digitSet) {
				t.Fatal("senha sem dígito habilitado")
			}
			if tc.params.Symbols && !hasAny(pw, symbolSet) {
				t.Fatal("senha sem símbolo habilitado")
			}
		})
	}
}

func TestDerivePasswordErrors(t *testing.T) {
	key := testDeriveKey()
	valid := vaultcrypto.DefaultPasswordParams()

	badKeys := [][]byte{
		nil,
		{},
		make([]byte, vaultcrypto.KeyLen-1),
		make([]byte, vaultcrypto.KeyLen+1),
	}
	for _, k := range badKeys {
		if _, err := vaultcrypto.DerivePassword(k, valid); !errors.Is(err, vaultcrypto.ErrInvalidKey) {
			t.Errorf("chave com %d bytes: err = %v, esperado ErrInvalidKey", len(k), err)
		}
	}

	cases := []struct {
		name   string
		mutate func(*vaultcrypto.PasswordParams)
	}{
		{"versão zero", func(p *vaultcrypto.PasswordParams) { p.Version = 0 }},
		{"versão negativa", func(p *vaultcrypto.PasswordParams) { p.Version = -1 }},
		{"versão excessiva", func(p *vaultcrypto.PasswordParams) { p.Version = vaultcrypto.MaxPasswordVersion + 1 }},
		{"comprimento zero", func(p *vaultcrypto.PasswordParams) { p.Length = 0 }},
		{"comprimento negativo", func(p *vaultcrypto.PasswordParams) { p.Length = -5 }},
		{"comprimento excessivo", func(p *vaultcrypto.PasswordParams) { p.Length = vaultcrypto.MaxPasswordLength + 1 }},
		{"nenhuma classe", func(p *vaultcrypto.PasswordParams) {
			p.Upper, p.Lower, p.Digits, p.Symbols = false, false, false, false
		}},
		{"comprimento menor que classes", func(p *vaultcrypto.PasswordParams) {
			p.Upper, p.Lower, p.Digits, p.Symbols = true, true, true, true
			p.Length = 3
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid
			p.Title = "TituloSecreto"
			p.Username = "usuario-secreto"
			tc.mutate(&p)
			pw, err := vaultcrypto.DerivePassword(key, p)
			if pw != nil {
				t.Fatalf("senha devolvida em erro: %q", pw)
			}
			if !errors.Is(err, vaultcrypto.ErrInvalidPolicy) {
				t.Fatalf("err = %v, esperado ErrInvalidPolicy", err)
			}
			if strings.Contains(err.Error(), p.Title) || strings.Contains(err.Error(), p.Username) {
				t.Fatalf("erro vazou parâmetro da entrada: %v", err)
			}
		})
	}
}
