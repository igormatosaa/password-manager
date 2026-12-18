package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Chaves de vault_meta.
const (
	metaKeySchemaVersion = "schema_version"
	metaKeyKDFSalt       = "kdf_salt"
	metaKeyKDFParams     = "kdf_params"
	metaKeyCheck         = "key_check"
)

// createVaultMetaTable precisa existir antes de ler a versão do schema.
const createVaultMetaTable = `CREATE TABLE IF NOT EXISTS vault_meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
)`

// migrations[v-1] contém os statements que levam o schema da versão v-1 para v.
// A tabela vault_meta é criada antes (para ler a versão atual); por isso a
// migration 1 cria apenas a tabela entries.
var migrations = [][]string{
	// v1
	{
		`CREATE TABLE IF NOT EXISTS entries (
			id         TEXT PRIMARY KEY,
			title      TEXT NOT NULL,
			payload    BLOB NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	},
}

// migrate aplica as migrations pendentes em uma transação e grava
// schema_version em vault_meta.
func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar migração do schema: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op depois do Commit

	if _, err := tx.ExecContext(ctx, createVaultMetaTable); err != nil {
		return fmt.Errorf("criar tabela vault_meta: %w", err)
	}

	current, err := readSchemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if current > SchemaVersion {
		return fmt.Errorf("%w: banco na versão %d, suportada até %d", ErrUnsupportedSchema, current, SchemaVersion)
	}

	for v := current + 1; v <= SchemaVersion; v++ {
		for _, stmt := range migrations[v-1] {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("aplicar migração para a versão %d: %w", v, err)
			}
		}
	}

	if current < SchemaVersion {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO vault_meta (key, value) VALUES (?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			metaKeySchemaVersion, []byte(strconv.Itoa(SchemaVersion)),
		); err != nil {
			return fmt.Errorf("gravar versão do schema: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmar migração do schema: %w", err)
	}
	return nil
}

func readSchemaVersion(ctx context.Context, tx *sql.Tx) (int, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT value FROM vault_meta WHERE key = ?`, metaKeySchemaVersion).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("ler versão do schema: %w", err)
	}

	v, err := strconv.Atoi(string(raw))
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%w: schema_version inválido", ErrCorruptData)
	}
	return v, nil
}
