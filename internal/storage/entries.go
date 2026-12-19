package storage

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/igormatosaa/password-manager/internal/crypto"
	"github.com/igormatosaa/password-manager/internal/vault"
)

// Domínio separando o AAD do payload de cada entrada.
const entryAADDomain = "pwm:entries:v1"

// entryPayloadFormat identifica o payload cifrado atual, com a senha
// aleatória da entrada. Payloads legados (formatos 0 e 2, sem senha) recebem
// uma nova senha aleatória ao serem lidos e são regravados ao desbloquear.
const entryPayloadFormat = 3

// entryPayload é o JSON em texto plano que fica dentro do BLOB cifrado da
// coluna entries.payload. O título fica na coluna title (entra como AAD).
// A senha fica apenas dentro deste payload cifrado, nunca no arquivo em claro.
type entryPayload struct {
	Format     int    `json:"format"`
	Username   string `json:"username,omitempty"`
	URL        string `json:"url,omitempty"`
	Notes      string `json:"notes,omitempty"`
	Password   string `json:"password"`
	Version    int    `json:"version"`
	Length     int    `json:"length"`
	UseUpper   bool   `json:"use_upper"`
	UseLower   bool   `json:"use_lower"`
	UseDigits  bool   `json:"use_digits"`
	UseSymbols bool   `json:"use_symbols"`
}

// SaveEntry insere ou atualiza uma entrada no cofre (upsert por id).
//
// O payload sensível é cifrado como nonce || ciphertext || tag com AES-256-GCM,
// usando o id e o título como AAD. Em conflito de id, created_at original é
// preservado. Exige cofre desbloqueado.
func (s *Store) SaveEntry(e vault.Entry) error {
	key, err := s.requireKey()
	if err != nil {
		return err
	}
	if e.ID == "" {
		return vault.ErrIDRequired
	}
	if err := e.Validate(); err != nil {
		return err
	}
	e = normalizeTimestamps(e)

	sealed, err := encryptEntry(key, e)
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(context.Background(),
		`INSERT INTO entries (id, title, payload, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		     title      = excluded.title,
		     payload    = excluded.payload,
		     updated_at = excluded.updated_at`,
		e.ID, e.Title, sealed, e.CreatedAt.UnixNano(), e.UpdatedAt.UnixNano(),
	)
	if err != nil {
		return fmt.Errorf("gravar entrada: %w", err)
	}
	return nil
}

// GetEntry lê e descriptografa a entrada com o id informado. Devolve
// vault.ErrEntryNotFound se não existir e ErrLocked se o cofre estiver fechado.
func (s *Store) GetEntry(id string) (vault.Entry, error) {
	key, err := s.requireKey()
	if err != nil {
		return vault.Entry{}, err
	}
	if id == "" {
		return vault.Entry{}, vault.ErrEntryNotFound
	}

	var (
		title     string
		payload   []byte
		createdNs int64
		updatedNs int64
	)
	err = s.db.QueryRowContext(context.Background(),
		`SELECT title, payload, created_at, updated_at FROM entries WHERE id = ?`, id,
	).Scan(&title, &payload, &createdNs, &updatedNs)
	if errors.Is(err, sql.ErrNoRows) {
		return vault.Entry{}, vault.ErrEntryNotFound
	}
	if err != nil {
		return vault.Entry{}, fmt.Errorf("ler entrada: %w", err)
	}

	e, _, err := decryptEntry(key, id, title, payload)
	if err != nil {
		return vault.Entry{}, err
	}
	e.CreatedAt = time.Unix(0, createdNs).UTC()
	e.UpdatedAt = time.Unix(0, updatedNs).UTC()
	return e, nil
}

// ListEntries lê e descriptografa todas as entradas em ordem de created_at.
func (s *Store) ListEntries() ([]vault.Entry, error) {
	key, err := s.requireKey()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(context.Background(),
		`SELECT id, title, payload, created_at, updated_at FROM entries ORDER BY created_at, id`,
	)
	if err != nil {
		return nil, fmt.Errorf("listar entradas: %w", err)
	}
	defer rows.Close()

	entries := []vault.Entry{}
	for rows.Next() {
		var (
			id, title string
			payload   []byte
			createdNs int64
			updatedNs int64
		)
		if err := rows.Scan(&id, &title, &payload, &createdNs, &updatedNs); err != nil {
			return nil, fmt.Errorf("ler entrada: %w", err)
		}
		e, _, err := decryptEntry(key, id, title, payload)
		if err != nil {
			return nil, err
		}
		e.CreatedAt = time.Unix(0, createdNs).UTC()
		e.UpdatedAt = time.Unix(0, updatedNs).UTC()
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listar entradas: %w", err)
	}
	return entries, nil
}

// DeleteEntry remove a entrada com o id informado. Devolve
// vault.ErrEntryNotFound se ela não existir.
func (s *Store) DeleteEntry(id string) error {
	if _, err := s.requireKey(); err != nil {
		return err
	}
	if id == "" {
		return vault.ErrEntryNotFound
	}

	res, err := s.db.ExecContext(context.Background(), `DELETE FROM entries WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("remover entrada: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("confirmar remoção de entrada: %w", err)
	}
	if n == 0 {
		return vault.ErrEntryNotFound
	}
	return nil
}

// LoadVault devolve o cofre completo em memória (versão atual) com todas as
// entradas descriptografadas.
func (s *Store) LoadVault() (*vault.Vault, error) {
	entries, err := s.ListEntries()
	if err != nil {
		return nil, err
	}
	return &vault.Vault{Version: vault.CurrentVersion, Entries: entries}, nil
}

// SaveVault substitui todo o conteúdo de entries pelo cofre informado, em uma
// única transação: ou a gravação inteira é confirmada, ou nada muda.
func (s *Store) SaveVault(v *vault.Vault) error {
	key, err := s.requireKey()
	if err != nil {
		return err
	}
	if v == nil {
		return vault.ErrNilVault
	}
	if err := v.Validate(); err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar transação de gravação: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM entries`); err != nil {
		return fmt.Errorf("limpar entradas: %w", err)
	}

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO entries (id, title, payload, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
	)
	if err != nil {
		return fmt.Errorf("preparar gravação de entrada: %w", err)
	}
	defer stmt.Close()

	for _, e := range v.Entries {
		e = normalizeTimestamps(e)
		sealed, err := encryptEntry(key, e)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx,
			e.ID, e.Title, sealed, e.CreatedAt.UnixNano(), e.UpdatedAt.UnixNano(),
		); err != nil {
			return fmt.Errorf("gravar entrada: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmar gravação do cofre: %w", err)
	}
	return nil
}

func normalizeTimestamps(e vault.Entry) vault.Entry {
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = e.CreatedAt
	}
	return e
}

// entryAAD amarra o ciphertext ao id e ao título da linha, de forma sem
// ambiguidade (id tem comprimento prefixado). Alterar qualquer um dos dois na
// tabela faz a autenticação GCM falhar.
func entryAAD(id, title string) []byte {
	aad := make([]byte, 0, len(entryAADDomain)+4+len(id)+len(title))
	aad = append(aad, entryAADDomain...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(id)))
	aad = append(aad, id...)
	aad = append(aad, title...)
	return aad
}

func encryptEntry(key []byte, e vault.Entry) ([]byte, error) {
	payload := entryPayload{
		Format:     entryPayloadFormat,
		Username:   e.Username,
		URL:        e.URL,
		Notes:      e.Notes,
		Password:   e.Password,
		Version:    e.Version,
		Length:     e.Length,
		UseUpper:   e.UseUpper,
		UseLower:   e.UseLower,
		UseDigits:  e.UseDigits,
		UseSymbols: e.UseSymbols,
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("serializar payload da entrada: %w", err)
	}
	defer crypto.Zero(plain)

	sealed, err := crypto.EncryptWithAAD(key, plain, entryAAD(e.ID, e.Title))
	if err != nil {
		return nil, err
	}
	return sealed, nil
}

// decryptEntry devolve a entrada descriptografada e informa se o payload era
// legado (formatos 0 ou 2). Payloads legados recebem uma nova senha aleatória
// coerente com os parâmetros (padrões para formato 0; parâmetros gravados para
// formato 2) e são sinalizados para regravação no formato atual.
func decryptEntry(key []byte, id, title string, sealed []byte) (vault.Entry, bool, error) {
	plain, err := crypto.DecryptWithAAD(key, sealed, entryAAD(id, title))
	if err != nil {
		return vault.Entry{}, false, err
	}
	defer crypto.Zero(plain)

	var p entryPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		// Sem detalhes do JSON na mensagem para não expor conteúdo.
		return vault.Entry{}, false, fmt.Errorf("%w: payload da entrada inválido", ErrCorruptData)
	}

	legacy := false
	needsPassword := false
	switch p.Format {
	case 0:
		// Formato legado: descarta a senha antiga e usa os padrões de geração.
		def := vault.DefaultGeneration()
		p.Version, p.Length = def.Version, def.Length
		p.UseUpper, p.UseLower, p.UseDigits, p.UseSymbols = def.Upper, def.Lower, def.Digits, def.Symbols
		p.Password = ""
		legacy = true
		needsPassword = true
	case 2:
		// Formato anterior sem senha persistida: mantém os parâmetros e gera
		// uma nova senha aleatória.
		p.Password = ""
		legacy = true
		needsPassword = true
	case entryPayloadFormat:
	default:
		return vault.Entry{}, false, fmt.Errorf("%w: formato de payload da entrada desconhecido", ErrCorruptData)
	}

	if needsPassword {
		pw, err := vault.GeneratePassword(vault.Generation{
			Version: p.Version,
			Length:  p.Length,
			Upper:   p.UseUpper,
			Lower:   p.UseLower,
			Digits:  p.UseDigits,
			Symbols: p.UseSymbols,
		})
		if err != nil {
			return vault.Entry{}, false, fmt.Errorf("%w: parâmetros de senha inválidos no payload", ErrCorruptData)
		}
		p.Password = pw
	}

	e := vault.Entry{
		ID:         id,
		Title:      title,
		Username:   p.Username,
		Password:   p.Password,
		URL:        p.URL,
		Notes:      p.Notes,
		Version:    p.Version,
		Length:     p.Length,
		UseUpper:   p.UseUpper,
		UseLower:   p.UseLower,
		UseDigits:  p.UseDigits,
		UseSymbols: p.UseSymbols,
	}
	if err := e.Validate(); err != nil {
		return vault.Entry{}, false, fmt.Errorf("%w: payload da entrada inválido", ErrCorruptData)
	}
	return e, legacy, nil
}

// migrateLegacyEntryPayloads regrava os payloads legados (formatos 0 e 2) no
// formato atual, gerando e persistindo cifrada uma nova senha aleatória para
// cada um. Deve ser chamada ao desbloquear, antes de adotar a chave, com a
// chave recém-derivada.
func (s *Store) migrateLegacyEntryPayloads(key []byte) error {
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, title, payload FROM entries ORDER BY created_at, id`,
	)
	if err != nil {
		return fmt.Errorf("verificar payloads legados: %w", err)
	}

	var legacy []vault.Entry
	for rows.Next() {
		var (
			id, title string
			payload   []byte
		)
		if err := rows.Scan(&id, &title, &payload); err != nil {
			_ = rows.Close()
			return fmt.Errorf("ler entrada: %w", err)
		}
		e, isLegacy, err := decryptEntry(key, id, title, payload)
		if err != nil {
			_ = rows.Close()
			return err
		}
		if isLegacy {
			legacy = append(legacy, e)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("verificar payloads legados: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("verificar payloads legados: %w", err)
	}
	if len(legacy) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar migração de payloads: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `UPDATE entries SET payload = ? WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("preparar migração de payloads: %w", err)
	}
	for _, e := range legacy {
		sealed, err := encryptEntry(key, e)
		if err != nil {
			_ = stmt.Close()
			return err
		}
		if _, err := stmt.ExecContext(ctx, sealed, e.ID); err != nil {
			_ = stmt.Close()
			return fmt.Errorf("migrar payload da entrada: %w", err)
		}
	}
	if err := stmt.Close(); err != nil {
		return fmt.Errorf("migrar payload da entrada: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmar migração de payloads: %w", err)
	}
	return nil
}
