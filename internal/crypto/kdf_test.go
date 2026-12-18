package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	vaultcrypto "github.com/igormatosaa/password-manager/internal/crypto"
)

func TestDefaultKDFParams(t *testing.T) {
	p := vaultcrypto.DefaultKDFParams()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultKDFParams inválidos: %v", err)
	}
	if p.KeyLen != vaultcrypto.KeyLen {
		t.Fatalf("KeyLen = %d, esperado %d", p.KeyLen, vaultcrypto.KeyLen)
	}
	if p.Time == 0 || p.Memory == 0 || p.Threads == 0 {
		t.Fatalf("DefaultKDFParams contém campo zerado: %+v", p)
	}
}

func TestKDFParamsValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*vaultcrypto.KDFParams)
	}{
		{"time zero", func(p *vaultcrypto.KDFParams) { p.Time = 0 }},
		{"time excessivo", func(p *vaultcrypto.KDFParams) { p.Time = 1000 }},
		{"threads zero", func(p *vaultcrypto.KDFParams) { p.Threads = 0 }},
		{"threads excessivo", func(p *vaultcrypto.KDFParams) { p.Threads = 200 }},
		{"memory zero", func(p *vaultcrypto.KDFParams) { p.Memory = 0 }},
		{"memory pequena demais", func(p *vaultcrypto.KDFParams) { p.Memory = 1024 }},
		{"memory gigantesca", func(p *vaultcrypto.KDFParams) { p.Memory = 16 * 1024 * 1024 }},
		{"memory insuficiente para threads", func(p *vaultcrypto.KDFParams) {
			p.Threads = 16
			p.Memory = 8 * 8 // menos que 8 KiB por thread
		}},
		{"key_len diferente", func(p *vaultcrypto.KDFParams) { p.KeyLen = 16 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := vaultcrypto.DefaultKDFParams()
			tc.mutate(&p)
			if err := p.Validate(); !errors.Is(err, vaultcrypto.ErrInvalidKDFParams) {
				t.Fatalf("Validate: err = %v, esperado ErrInvalidKDFParams", err)
			}
		})
	}
}

func TestDeriveKeyWithParams(t *testing.T) {
	salt := []byte(testSalt)
	// Parâmetros propositalmente leves só para o teste ficar rápido.
	light := vaultcrypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: vaultcrypto.KeyLen}
	if err := light.Validate(); err != nil {
		t.Fatalf("parâmetros de teste inválidos: %v", err)
	}

	k1, err := vaultcrypto.DeriveKeyWithParams([]byte(testPassword), salt, light)
	if err != nil {
		t.Fatalf("DeriveKeyWithParams: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(k1) })

	k2, err := vaultcrypto.DeriveKeyWithParams([]byte(testPassword), salt, light)
	if err != nil {
		t.Fatalf("DeriveKeyWithParams: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(k2) })

	if len(k1) != vaultcrypto.KeyLen {
		t.Fatalf("len(k1) = %d, esperado %d", len(k1), vaultcrypto.KeyLen)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("DeriveKeyWithParams não é determinística para os mesmos parâmetros")
	}

	// DeriveKey deve ser equivalente a DeriveKeyWithParams com os padrões.
	def1, err := vaultcrypto.DeriveKey([]byte(testPassword), salt)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(def1) })

	def2, err := vaultcrypto.DeriveKeyWithParams([]byte(testPassword), salt, vaultcrypto.DefaultKDFParams())
	if err != nil {
		t.Fatalf("DeriveKeyWithParams: %v", err)
	}
	t.Cleanup(func() { vaultcrypto.Zero(def2) })

	if !bytes.Equal(def1, def2) {
		t.Fatal("DeriveKey divergiu de DeriveKeyWithParams(DefaultKDFParams)")
	}
	if bytes.Equal(k1, def1) {
		t.Fatal("parâmetros diferentes deveriam produzir chaves diferentes")
	}

	if _, err := vaultcrypto.DeriveKeyWithParams(nil, salt, light); !errors.Is(err, vaultcrypto.ErrEmptySecret) {
		t.Errorf("senha vazia: err = %v, esperado ErrEmptySecret", err)
	}
	if _, err := vaultcrypto.DeriveKeyWithParams([]byte(testPassword), []byte("curto"), light); !errors.Is(err, vaultcrypto.ErrInvalidSalt) {
		t.Errorf("salt curto: err = %v, esperado ErrInvalidSalt", err)
	}
	bad := light
	bad.Time = 0
	if _, err := vaultcrypto.DeriveKeyWithParams([]byte(testPassword), salt, bad); !errors.Is(err, vaultcrypto.ErrInvalidKDFParams) {
		t.Errorf("parâmetros inválidos: err = %v, esperado ErrInvalidKDFParams", err)
	}
}

func TestEncryptWithAAD(t *testing.T) {
	key := mustKey(t, testPassword, []byte(testSalt))
	plaintext := []byte("payload da linha")
	aad := []byte("pwm:entries:v1|id-1|Banco")

	sealed, err := vaultcrypto.EncryptWithAAD(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptWithAAD: %v", err)
	}

	got, err := vaultcrypto.DecryptWithAAD(key, sealed, aad)
	if err != nil {
		t.Fatalf("DecryptWithAAD: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip falhou: got %q, want %q", got, plaintext)
	}

	// AAD errado/austente falha na autenticação.
	if _, err := vaultcrypto.DecryptWithAAD(key, sealed, []byte("pwm:entries:v1|id-2|Banco")); !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Errorf("AAD errado: err = %v, esperado ErrDecrypt", err)
	}
	if _, err := vaultcrypto.Decrypt(key, sealed); !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Errorf("Decrypt sem AAD: err = %v, esperado ErrDecrypt", err)
	}

	// Cifrado sem AAD não abre com AAD.
	sealedNoAAD, err := vaultcrypto.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := vaultcrypto.DecryptWithAAD(key, sealedNoAAD, aad); !errors.Is(err, vaultcrypto.ErrDecrypt) {
		t.Errorf("ciphertext sem AAD aberto com AAD: err = %v, esperado ErrDecrypt", err)
	}
}
