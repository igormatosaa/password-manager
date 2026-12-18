package crypto_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	vaultcrypto "github.com/igormatosaa/password-manager/internal/crypto"
)

const (
	testPassword = "correct horse battery staple"
	testSalt     = "0123456789abcdef" // 16 bytes = vaultcrypto.SaltLen
)

// mustKey deriva uma chave e agenda a limpeza dela ao fim do teste.
func mustKey(t *testing.T, password string, salt []byte) []byte {
	t.Helper()
	key, err := vaultcrypto.DeriveKey([]byte(password), salt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(key) })
	return key
}

// flipBit devolve uma cópia de b com um bit invertido na posição i.
func flipBit(b []byte, i int) []byte {
	out := append([]byte(nil), b...)
	out[i] ^= 0x01
	return out
}

func TestConstants(t *testing.T) {
	if vaultcrypto.KeyLen != 32 {
		t.Errorf("KeyLen = %d, esperado 32", vaultcrypto.KeyLen)
	}
	if vaultcrypto.SaltLen != 16 {
		t.Errorf("SaltLen = %d, esperado 16", vaultcrypto.SaltLen)
	}
	if vaultcrypto.NonceLen != 12 {
		t.Errorf("NonceLen = %d, esperado 12", vaultcrypto.NonceLen)
	}
}

func TestNewSalt(t *testing.T) {
	a, err := vaultcrypto.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}
	if len(a) != vaultcrypto.SaltLen {
		t.Fatalf("len(salt) = %d, esperado %d", len(a), vaultcrypto.SaltLen)
	}
	if bytes.Equal(a, make([]byte, vaultcrypto.SaltLen)) {
		t.Fatal("salt veio todo zero")
	}

	b, err := vaultcrypto.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("dois salts consecutivos são iguais")
	}
}

func TestDeriveKey(t *testing.T) {
	salt := []byte(testSalt)

	key1, err := vaultcrypto.DeriveKey([]byte(testPassword), salt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(key1) })

	if len(key1) != vaultcrypto.KeyLen {
		t.Fatalf("len(key) = %d, esperado %d", len(key1), vaultcrypto.KeyLen)
	}

	key2, err := vaultcrypto.DeriveKey([]byte(testPassword), salt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(key2) })

	if !bytes.Equal(key1, key2) {
		t.Fatal("DeriveKey não é determinística para a mesma senha e salt")
	}

	otherSalt := []byte("fedcba9876543210")
	key3, err := vaultcrypto.DeriveKey([]byte(testPassword), otherSalt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(key3) })

	if bytes.Equal(key1, key3) {
		t.Fatal("salts diferentes produziram a mesma chave")
	}

	otherKey, err := vaultcrypto.DeriveKey([]byte("outra senha"), salt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(otherKey) })
	if bytes.Equal(key1, otherKey) {
		t.Fatal("senhas diferentes produziram a mesma chave")
	}

	if _, err := vaultcrypto.DeriveKey(nil, salt); !errors.Is(err, vaultcrypto.ErrEmptySecret) {
		t.Errorf("senha vazia: err = %v, esperado ErrEmptySecret", err)
	}
	if _, err := vaultcrypto.DeriveKey([]byte(testPassword), nil); !errors.Is(err, vaultcrypto.ErrInvalidSalt) {
		t.Errorf("salt vazio: err = %v, esperado ErrInvalidSalt", err)
	}
	if _, err := vaultcrypto.DeriveKey([]byte(testPassword), []byte("curto")); !errors.Is(err, vaultcrypto.ErrInvalidSalt) {
		t.Errorf("salt curto: err = %v, esperado ErrInvalidSalt", err)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))

	plaintexts := map[string][]byte{
		"vazio":   {},
		"texto":   []byte("segredo"),
		"json":    []byte(`{"version":1,"entries":[{"title":"Banco — conta","password":"p@ss"}]}`),
		"binario": {0x00, 0xff, 0x10, 0x00, 0x7f},
	}

	for name, plaintext := range plaintexts {
		t.Run(name, func(t *testing.T) {
			sealed, err := vaultcrypto.Encrypt(key, plaintext)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			wantLen := vaultcrypto.NonceLen + len(plaintext) + vaultcrypto.TagLen
			if len(sealed) != wantLen {
				t.Fatalf("len(sealed) = %d, esperado %d", len(sealed), wantLen)
			}

			if len(plaintext) >= 4 && bytes.Contains(sealed, plaintext) {
				t.Fatal("texto plano apareceu em claro no ciphertext")
			}

			got, err := vaultcrypto.Decrypt(key, sealed)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			t.Cleanup(func() { vaultcrypto.Zero(got) })

			if !bytes.Equal(got, plaintext) {
				t.Fatalf("round-trip falhou: got %q, want %q", got, plaintext)
			}
		})
	}
}

func TestEncryptUniqueNoncePerCall(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))
	plaintext := []byte("mesmo conteúdo, gravações diferentes")

	first, err := vaultcrypto.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	second, err := vaultcrypto.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if bytes.Equal(first, second) {
		t.Fatal("duas cifragens do mesmo texto produziram o mesmo resultado (nonce reutilizado)")
	}
	if bytes.Equal(first[:vaultcrypto.NonceLen], second[:vaultcrypto.NonceLen]) {
		t.Fatal("nonce repetido entre duas gravações")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))
	wrongKey := mustKey(t, "senha errada", []byte(testSalt))

	plaintext := []byte("dados sigilosos")
	sealed, err := vaultcrypto.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	got, err := vaultcrypto.Decrypt(wrongKey, sealed)
	if err == nil {
		t.Fatalf("Decrypt com chave errada deveria falhar, devolveu %q", got)
	}
	if got != nil {
		t.Fatalf("Decrypt com chave errada devolveu dados: %q", got)
	}
	if !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Fatalf("err = %v, esperado ErrDecrypt", err)
	}
}

func TestDecryptTamperedSingleByte(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))
	plaintext := []byte("conteúdo autenticado pelo GCM")
	sealed, err := vaultcrypto.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	for i := range sealed {
		tampered := flipBit(sealed, i)
		got, err := vaultcrypto.Decrypt(key, tampered)
		if err == nil {
			t.Fatalf("byte %d adulterado: Decrypt aceitou os dados (got=%q)", i, got)
		}
		if !errors.Is(err, vaultcrypto.ErrDecrypt) {
			t.Fatalf("byte %d adulterado: err = %v, esperado ErrDecrypt", i, err)
		}
	}
}

func TestDecryptMalformed(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))

	cases := map[string][]byte{
		"nil":                  nil,
		"vazio":                {},
		"so nonce":             make([]byte, vaultcrypto.NonceLen),
		"sem tag":              make([]byte, vaultcrypto.NonceLen+vaultcrypto.TagLen-1),
		"apenas cabecalho gcm": make([]byte, vaultcrypto.NonceLen+vaultcrypto.TagLen),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "apenas cabecalho gcm" {
				// Tamanho mínimo válido, mas tag inválida: falha de autenticação.
				if _, err := vaultcrypto.Decrypt(key, data); !errors.Is(err, vaultcrypto.ErrDecrypt) {
					t.Fatalf("err = %v, esperado ErrDecrypt", err)
				}
				return
			}
			if _, err := vaultcrypto.Decrypt(key, data); !errors.Is(err, vaultcrypto.ErrMalformedData) {
				t.Fatalf("err = %v, esperado ErrMalformedData", err)
			}
		})
	}
}

func TestAEADInvalidKey(t *testing.T) {
	short := make([]byte, vaultcrypto.KeyLen-1)
	long := make([]byte, vaultcrypto.KeyLen+1)

	if _, err := vaultcrypto.Encrypt(short, []byte("x")); !errors.Is(err, vaultcrypto.ErrInvalidKey) {
		t.Errorf("Encrypt chave curta: err = %v, esperado ErrInvalidKey", err)
	}
	if _, err := vaultcrypto.Encrypt(long, []byte("x")); !errors.Is(err, vaultcrypto.ErrInvalidKey) {
		t.Errorf("Encrypt chave longa: err = %v, esperado ErrInvalidKey", err)
	}
	if _, err := vaultcrypto.Decrypt(short, make([]byte, vaultcrypto.NonceLen+vaultcrypto.TagLen)); !errors.Is(err, vaultcrypto.ErrInvalidKey) {
		t.Errorf("Decrypt chave curta: err = %v, esperado ErrInvalidKey", err)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	salt := []byte(testSalt)
	key := mustKey(t, testPassword, salt)
	plaintext := []byte(`{"version":1,"entries":[{"title":"E-mail","username":"user@example.com"}]}`)

	envelope, err := vaultcrypto.Seal(key, salt, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if !bytes.HasPrefix(envelope, []byte("PWMv")) {
		t.Fatalf("envelope sem magic esperado: %q", envelope[:4])
	}
	if got := envelope[len("PWMv")]; got != 1 {
		t.Fatalf("versão do envelope = %d, esperado 1", got)
	}
	if bytes.Contains(envelope, plaintext) {
		t.Fatal("texto plano apareceu em claro no envelope")
	}

	gotSalt, err := vaultcrypto.SaltOf(envelope)
	if err != nil {
		t.Fatalf("SaltOf: %v", err)
	}
	if !bytes.Equal(gotSalt, salt) {
		t.Fatalf("SaltOf = %x, esperado %x", gotSalt, salt)
	}

	got, err := vaultcrypto.Open(key, envelope)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(got) })

	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Open devolveu %q, esperado %q", got, plaintext)
	}
}

func TestSealUniquePerWrite(t *testing.T) {
	salt := []byte(testSalt)
	key := mustKey(t, testPassword, salt)
	plaintext := []byte("mesmo cofre gravado duas vezes")

	first, err := vaultcrypto.Seal(key, salt, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	second, err := vaultcrypto.Seal(key, salt, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if bytes.Equal(first, second) {
		t.Fatal("duas gravações produziram envelopes idênticos")
	}

	// O nonce fica logo após o cabeçalho fixo e deve mudar a cada gravação.
	nonceStart := vaultcrypto.EnvelopeHeaderLen
	nonceEnd := nonceStart + vaultcrypto.NonceLen
	if bytes.Equal(first[nonceStart:nonceEnd], second[nonceStart:nonceEnd]) {
		t.Fatal("nonce repetido entre duas gravações do cofre")
	}

	for i, env := range [][]byte{first, second} {
		got, err := vaultcrypto.Open(key, env)
		if err != nil {
			t.Fatalf("Open(%d): %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("Open(%d) devolveu %q", i, got)
		}
	}
}

func TestOpenWrongPassword(t *testing.T) {
	salt := []byte(testSalt)
	key := mustKey(t, testPassword, salt)
	wrongKey := mustKey(t, "senha errada", salt)

	envelope, err := vaultcrypto.Seal(key, salt, []byte("cofre"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	got, err := vaultcrypto.Open(wrongKey, envelope)
	if err == nil {
		t.Fatalf("Open com chave errada deveria falhar, devolveu %q", got)
	}
	if got != nil {
		t.Fatalf("Open com chave errada devolveu dados: %q", got)
	}
	if !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Fatalf("err = %v, esperado ErrDecrypt", err)
	}
}

func TestOpenTamperedEnvelopeSingleByte(t *testing.T) {
	salt := []byte(testSalt)
	key := mustKey(t, testPassword, salt)

	envelope, err := vaultcrypto.Seal(key, salt, []byte("conteúdo do cofre"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	headerLen := vaultcrypto.EnvelopeHeaderLen
	for i := range envelope {
		tampered := flipBit(envelope, i)
		got, err := vaultcrypto.Open(key, tampered)
		if err == nil {
			t.Fatalf("byte %d adulterado: Open aceitou o envelope (got=%q)", i, got)
		}

		// Bytes do cabeçalho (magic/versão) podem falhar na estrutura; salt,
		// nonce, ciphertext e tag precisam falhar na autenticação GCM.
		if i >= len("PWMv")+1 && i < headerLen {
			if !errors.Is(err, vaultcrypto.ErrDecrypt) {
				t.Fatalf("salt adulterado (byte %d): err = %v, esperado ErrDecrypt", i, err)
			}
			continue
		}
		if !errors.Is(err, vaultcrypto.ErrDecrypt) && !errors.Is(err, vaultcrypto.ErrMalformedData) {
			t.Fatalf("byte %d adulterado: err inesperado %v", i, err)
		}
	}
}

func TestOpenMalformedEnvelope(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))

	salt := []byte(testSalt)
	valid, err := vaultcrypto.Seal(key, salt, []byte("x"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	badVersion := append([]byte(nil), valid...)
	badVersion[len("PWMv")] = 99

	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'

	cases := map[string][]byte{
		"nil":             nil,
		"vazio":           {},
		"truncado":        valid[:vaultcrypto.EnvelopeHeaderLen+vaultcrypto.NonceLen+vaultcrypto.TagLen-1],
		"magic invalido":  badMagic,
		"versao invalida": badVersion,
	}

	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := vaultcrypto.Open(key, env); !errors.Is(err, vaultcrypto.ErrMalformedData) {
				t.Fatalf("Open: err = %v, esperado ErrMalformedData", err)
			}
		})
	}

	t.Run("SaltOf em envelope invalido", func(t *testing.T) {
		if _, err := vaultcrypto.SaltOf(badMagic); !errors.Is(err, vaultcrypto.ErrMalformedData) {
			t.Fatalf("SaltOf: err = %v, esperado ErrMalformedData", err)
		}
	})
}

func TestSealValidation(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))

	if _, err := vaultcrypto.Seal(key, []byte("curto"), []byte("x")); !errors.Is(err, vaultcrypto.ErrInvalidSalt) {
		t.Errorf("salt curto: err = %v, esperado ErrInvalidSalt", err)
	}
	if _, err := vaultcrypto.Seal(key, nil, []byte("x")); !errors.Is(err, vaultcrypto.ErrInvalidSalt) {
		t.Errorf("salt vazio: err = %v, esperado ErrInvalidSalt", err)
	}
	if _, err := vaultcrypto.Seal(make([]byte, 16), []byte(testSalt), []byte("x")); !errors.Is(err, vaultcrypto.ErrInvalidKey) {
		t.Errorf("chave invalida: err = %v, esperado ErrInvalidKey", err)
	}
}

func TestZero(t *testing.T) {
	b := []byte("segredo em texto plano")
	vaultcrypto.Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d não foi zerado: %d", i, v)
		}
	}

	// Não deve entrar em pânico com slice vazio ou nil.
	vaultcrypto.Zero(nil)
	vaultcrypto.Zero([]byte{})
}

func TestErrorsDoNotLeakSecrets(t *testing.T) {
	plaintext := []byte("senha-super-secreta-123")
	salt := []byte(testSalt)
	key := mustKey(t, testPassword, salt)

	envelope, err := vaultcrypto.Seal(key, salt, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, wrongErr := vaultcrypto.Decrypt(make([]byte, 16), []byte{})
	if wrongErr == nil {
		t.Fatal("esperava erro de chave inválida")
	}

	// Erros de autenticação/estrutura não podem carregar o conteúdo, a senha
	// nem bytes da chave.
	for _, err := range []error{wrongErr, vaultcrypto.ErrDecrypt, vaultcrypto.ErrMalformedData} {
		msg := err.Error()
		for _, secret := range []string{testPassword, string(plaintext), string(key)} {
			if strings.Contains(msg, secret) {
				t.Fatalf("mensagem de erro %q vazou segredo", msg)
			}
		}
	}

	// O envelope não contém o texto plano em claro.
	if bytes.Contains(envelope, plaintext) {
		t.Fatal("texto plano presente no envelope")
	}
}

// --- Gerador de senhas ---

const allPasswordChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?/"

func hasAny(s, set string) bool {
	return strings.ContainsAny(s, set)
}

func TestGeneratePasswordDefault(t *testing.T) {
	policy := vaultcrypto.DefaultPolicy()
	if policy.Length != 20 || !policy.Lower || !policy.Upper || !policy.Digits || !policy.Symbols {
		t.Fatalf("DefaultPolicy inesperada: %+v", policy)
	}

	for i := 0; i < 50; i++ {
		pw, err := vaultcrypto.GeneratePassword(policy)
		if err != nil {
			t.Fatalf("GeneratePassword: %v", err)
		}
		if len(pw) != policy.Length {
			t.Fatalf("len(pw) = %d, esperado %d", len(pw), policy.Length)
		}
		for _, r := range pw {
			if !strings.ContainsRune(allPasswordChars, r) {
				t.Fatalf("caractere inesperado %q na senha", r)
			}
		}
		for name, set := range map[string]string{
			"minúscula": "abcdefghijklmnopqrstuvwxyz",
			"maiúscula": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"dígito":    "0123456789",
			"símbolo":   "!@#$%^&*()-_=+[]{};:,.?/",
		} {
			if !hasAny(pw, set) {
				t.Fatalf("senha %q sem %s (política garante uma de cada classe)", pw, name)
			}
		}
	}
}

func TestGeneratePasswordPolicy(t *testing.T) {
	cases := []struct {
		name   string
		policy vaultcrypto.PasswordPolicy
		all    string
		sets   []string
	}{
		{
			name:   "somente dígitos",
			policy: vaultcrypto.PasswordPolicy{Length: 12, Digits: true},
			all:    "0123456789",
			sets:   []string{"0123456789"},
		},
		{
			name:   "somente minúsculas comprimento 1",
			policy: vaultcrypto.PasswordPolicy{Length: 1, Lower: true},
			all:    "abcdefghijklmnopqrstuvwxyz",
			sets:   []string{"abcdefghijklmnopqrstuvwxyz"},
		},
		{
			name:   "maiúsculas e dígitos no limite de classes",
			policy: vaultcrypto.PasswordPolicy{Length: 2, Upper: true, Digits: true},
			all:    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			sets:   []string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"},
		},
		{
			name:   "todas as classes em comprimento 4",
			policy: vaultcrypto.PasswordPolicy{Length: 4, Lower: true, Upper: true, Digits: true, Symbols: true},
			all:    allPasswordChars,
			sets: []string{
				"abcdefghijklmnopqrstuvwxyz",
				"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
				"0123456789",
				"!@#$%^&*()-_=+[]{};:,.?/",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 20; i++ {
				pw, err := vaultcrypto.GeneratePassword(tc.policy)
				if err != nil {
					t.Fatalf("GeneratePassword: %v", err)
				}
				if len(pw) != tc.policy.Length {
					t.Fatalf("len(pw) = %d, esperado %d", len(pw), tc.policy.Length)
				}
				for _, r := range pw {
					if !strings.ContainsRune(tc.all, r) {
						t.Fatalf("caractere %q fora do conjunto permitido", r)
					}
				}
				for _, set := range tc.sets {
					if !hasAny(pw, set) {
						t.Fatalf("senha %q não contém caractere da classe %q", pw, set)
					}
				}
			}
		})
	}
}

func TestGeneratePasswordUniqueness(t *testing.T) {
	const samples = 200
	seen := make(map[string]struct{}, samples)
	policy := vaultcrypto.DefaultPolicy()

	for i := 0; i < samples; i++ {
		pw, err := vaultcrypto.GeneratePassword(policy)
		if err != nil {
			t.Fatalf("GeneratePassword: %v", err)
		}
		if _, dup := seen[pw]; dup {
			t.Fatalf("senha repetida em %d gerações: %q", samples, pw)
		}
		seen[pw] = struct{}{}
	}
}

func TestGeneratePasswordInvalidPolicy(t *testing.T) {
	cases := []struct {
		name   string
		policy vaultcrypto.PasswordPolicy
	}{
		{"nenhuma classe", vaultcrypto.PasswordPolicy{Length: 10}},
		{"comprimento zero", vaultcrypto.PasswordPolicy{Length: 0, Lower: true}},
		{"comprimento negativo", vaultcrypto.PasswordPolicy{Length: -5, Lower: true}},
		{"curto para 2 classes", vaultcrypto.PasswordPolicy{Length: 1, Lower: true, Digits: true}},
		{"curto para 4 classes", vaultcrypto.PasswordPolicy{Length: 3, Lower: true, Upper: true, Digits: true, Symbols: true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pw, err := vaultcrypto.GeneratePassword(tc.policy)
			if err == nil {
				t.Fatalf("GeneratePassword deveria falhar, devolveu %q", pw)
			}
			if !errors.Is(err, vaultcrypto.ErrInvalidPolicy) {
				t.Fatalf("err = %v, esperado ErrInvalidPolicy", err)
			}
			if pw != "" {
				t.Fatalf("senha devolvida em erro: %q", pw)
			}
		})
	}
}
