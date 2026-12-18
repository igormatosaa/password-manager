package storage

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/igormatosaa/password-manager/internal/crypto"
)

// Token em texto plano cifrado em vault_meta.key_check. O AES-GCM já garante
// autenticação; a comparação constante é defesa extra contra corrupção lógica.
var (
	keyCheckPlaintext = []byte("pwm:key-check:v1")
	keyCheckAAD       = []byte("pwm:vault_meta:key_check:v1")
)

// Initialized informa se o cofre já tem master password configurada
// (presença de vault_meta.key_check).
func (s *Store) Initialized() (bool, error) {
	meta, err := s.readMeta(context.Background(), metaKeyCheck)
	if err != nil {
		return false, err
	}
	_, ok := meta[metaKeyCheck]
	return ok, nil
}

// Locked informa se o cofre está bloqueado (sem chave mestra em memória).
func (s *Store) Locked() bool {
	return len(s.key) == 0
}

// Lock zera a chave mestra em memória e descarta salt/parâmetros carregados.
// Após Lock, operações de entrada devolvem ErrLocked.
func (s *Store) Lock() {
	crypto.Zero(s.key)
	s.key = nil
	s.salt = nil
	s.params = crypto.KDFParams{}
}

// Initialize configura um cofre novo: gera salt aleatório (crypto/rand),
// persiste kdf_salt, kdf_params (Argon2id) e key_check (token cifrado) em
// vault_meta dentro de uma transação, e deixa o cofre desbloqueado com a chave
// derivada da master password.
func (s *Store) Initialize(masterPassword []byte) error {
	if len(masterPassword) == 0 {
		return crypto.ErrEmptySecret
	}

	initialized, err := s.Initialized()
	if err != nil {
		return err
	}
	if initialized {
		return ErrAlreadyInitialized
	}

	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	params := crypto.DefaultKDFParams()
	key, err := crypto.DeriveKeyWithParams(masterPassword, salt, params)
	if err != nil {
		return err
	}
	// A partir daqui qualquer erro precisa zerar a chave derivada.
	keyAdopted := false
	defer func() {
		if !keyAdopted {
			crypto.Zero(key)
		}
	}()

	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("serializar parâmetros KDF: %w", err)
	}
	keyCheck, err := crypto.EncryptWithAAD(key, keyCheckPlaintext, keyCheckAAD)
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar transação de inicialização: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Revalida dentro da transação para não sobrescrever um cofre existente.
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM vault_meta WHERE key = ?`, metaKeyCheck).Scan(&count); err != nil {
		return fmt.Errorf("verificar estado do cofre: %w", err)
	}
	if count > 0 {
		return ErrAlreadyInitialized
	}

	meta := []struct {
		key   string
		value []byte
	}{
		{metaKeyKDFSalt, salt},
		{metaKeyKDFParams, paramsJSON},
		{metaKeyCheck, keyCheck},
	}
	for _, kv := range meta {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO vault_meta (key, value) VALUES (?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			kv.key, kv.value,
		); err != nil {
			return fmt.Errorf("gravar metadados do cofre: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmar inicialização do cofre: %w", err)
	}

	keyAdopted = true
	s.adoptKey(key, salt, params)

	if !isMemory(s.path) {
		if err := secureDatabaseFiles(s.path); err != nil {
			return err
		}
	}
	return nil
}

// Unlock deriva a chave mestra a partir de masterPassword usando o salt e os
// parâmetros persistidos, valida a master password contra key_check e mantém
// a chave em memória até Lock/Close.
//
// Devolve ErrNotInitialized se o cofre ainda não foi inicializado,
// ErrInvalidPassword se a senha estiver errada (autenticação AEAD do
// key_check falhou) e ErrCorruptData para metadados ausentes/inválidos.
func (s *Store) Unlock(masterPassword []byte) error {
	if len(masterPassword) == 0 {
		return crypto.ErrEmptySecret
	}

	meta, err := s.readMeta(context.Background(), metaKeyKDFSalt, metaKeyKDFParams, metaKeyCheck)
	if err != nil {
		return err
	}

	salt, okSalt := meta[metaKeyKDFSalt]
	paramsRaw, okParams := meta[metaKeyKDFParams]
	keyCheck, okCheck := meta[metaKeyCheck]
	if !okSalt && !okParams && !okCheck {
		return ErrNotInitialized
	}
	if !okSalt || !okParams || !okCheck {
		return fmt.Errorf("%w: metadados do cofre incompletos", ErrCorruptData)
	}
	if len(salt) != crypto.SaltLen {
		return fmt.Errorf("%w: salt KDF inválido", ErrCorruptData)
	}

	var params crypto.KDFParams
	if err := json.Unmarshal(paramsRaw, &params); err != nil {
		return fmt.Errorf("%w: parâmetros KDF inválidos", ErrCorruptData)
	}
	if err := params.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrCorruptData, err)
	}

	key, err := crypto.DeriveKeyWithParams(masterPassword, salt, params)
	if err != nil {
		return err
	}

	token, err := crypto.DecryptWithAAD(key, keyCheck, keyCheckAAD)
	if err != nil {
		crypto.Zero(key)
		if errors.Is(err, crypto.ErrDecrypt) {
			return ErrInvalidPassword
		}
		return fmt.Errorf("%w: token verificador inválido", ErrCorruptData)
	}
	match := subtle.ConstantTimeCompare(token, keyCheckPlaintext) == 1
	crypto.Zero(token)
	if !match {
		crypto.Zero(key)
		return ErrInvalidPassword
	}

	if err := s.migrateLegacyEntryPayloads(key); err != nil {
		crypto.Zero(key)
		return err
	}

	s.adoptKey(key, salt, params)
	return nil
}

// adoptKey substitui a chave em memória, zerando a anterior.
func (s *Store) adoptKey(key, salt []byte, params crypto.KDFParams) {
	crypto.Zero(s.key)
	s.key = key
	s.salt = salt
	s.params = params
}

// requireKey devolve a chave mestra ativa ou ErrLocked.
func (s *Store) requireKey() ([]byte, error) {
	if len(s.key) == 0 {
		return nil, ErrLocked
	}
	return s.key, nil
}

// readMeta lê as chaves pedidas de vault_meta. Chaves ausentes ficam de fora
// do mapa. A consulta é parametrizada (?) e os valores são BLOB.
func (s *Store) readMeta(ctx context.Context, keys ...string) (map[string][]byte, error) {
	out := make(map[string][]byte, len(keys))
	for _, k := range keys {
		var value []byte
		err := s.db.QueryRowContext(ctx, `SELECT value FROM vault_meta WHERE key = ?`, k).Scan(&value)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("ler metadados do cofre: %w", err)
		}
		out[k] = value
	}
	return out, nil
}
