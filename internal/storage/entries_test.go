package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/igormatosaa/password-manager/internal/crypto"
	"github.com/igormatosaa/password-manager/internal/vault"
)

func TestEntryCRUD(t *testing.T) {
	s := initTempStore(t)

	created := time.Date(2024, 3, 4, 5, 6, 7, 123456789, time.UTC)

	e1 := mustNewEntry(t, "Banco", "titular")
	e1.URL = "https://banco.example"
	e1.Notes = "agência 1234"
	e1.CreatedAt = created
	e1.UpdatedAt = created.Add(time.Hour)
	if err := s.SaveEntry(e1); err != nil {
		t.Fatalf("SaveEntry e1: %v", err)
	}

	e2 := mustNewEntryWithGeneration(t, "E-mail", "user@example.com", vault.Generation{
		Version: 3, Length: 24, Upper: true, Lower: true, Digits: true, Symbols: false,
	})
	e2.CreatedAt = created.Add(-time.Hour)
	e2.UpdatedAt = e2.CreatedAt
	if err := s.SaveEntry(e2); err != nil {
		t.Fatalf("SaveEntry e2: %v", err)
	}

	// GetEntry devolve todos os campos e timestamps originais.
	got, err := s.GetEntry(e1.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	assertEntryEqual(t, got, e1)

	// ListEntries ordena por created_at: e2 (mais antiga) antes de e1.
	list, err := s.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len(ListEntries) = %d, esperado 2", len(list))
	}
	assertEntryEqual(t, list[0], e2)
	assertEntryEqual(t, list[1], e1)

	// Upsert com o mesmo ID atualiza os campos sem duplicar a linha.
	upd := e1
	upd.Title = "Banco Atualizado"
	upd.Version = 2
	upd.Length = 20
	upd.UseSymbols = false
	upd.UpdatedAt = created.Add(2 * time.Hour)
	upd.CreatedAt = time.Time{} // zero: o created_at original deve ser preservado
	if err := s.SaveEntry(upd); err != nil {
		t.Fatalf("SaveEntry update: %v", err)
	}

	got, err = s.GetEntry(e1.ID)
	if err != nil {
		t.Fatalf("GetEntry após update: %v", err)
	}
	if got.Title != "Banco Atualizado" || got.Version != 2 || got.Length != 20 || got.UseSymbols {
		t.Fatalf("campos não atualizados: %+v", got)
	}
	if !got.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt = %v, esperado preservar %v", got.CreatedAt, created)
	}
	if !got.UpdatedAt.Equal(created.Add(2 * time.Hour)) {
		t.Fatalf("UpdatedAt = %v, esperado %v", got.UpdatedAt, created.Add(2*time.Hour))
	}

	list, err = s.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries após update: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("upsert duplicou a entrada: len = %d", len(list))
	}

	// Delete remove só a entrada pedida.
	if err := s.DeleteEntry(e1.ID); err != nil {
		t.Fatalf("DeleteEntry: %v", err)
	}
	if _, err := s.GetEntry(e1.ID); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("GetEntry após delete: err = %v, esperado vault.ErrEntryNotFound", err)
	}
	if err := s.DeleteEntry(e1.ID); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("DeleteEntry repetido: err = %v, esperado vault.ErrEntryNotFound", err)
	}

	list, err = s.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries após delete: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("len(ListEntries) = %d, esperado 1", len(list))
	}
	assertEntryEqual(t, list[0], e2)

	// IDs inexistentes/vazios.
	if _, err := s.GetEntry("nao-existe"); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("GetEntry inexistente: err = %v, esperado vault.ErrEntryNotFound", err)
	}
	if _, err := s.GetEntry(""); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("GetEntry vazio: err = %v, esperado vault.ErrEntryNotFound", err)
	}
	if err := s.DeleteEntry(""); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("DeleteEntry vazio: err = %v, esperado vault.ErrEntryNotFound", err)
	}
}

func assertEntryEqual(t *testing.T, got, want vault.Entry) {
	t.Helper()
	if got.ID != want.ID || got.Title != want.Title || got.Username != want.Username ||
		got.URL != want.URL || got.Notes != want.Notes {
		t.Fatalf("entrada diferente:\n got = %+v\nwant = %+v", got, want)
	}
	if got.Version != want.Version || got.Length != want.Length ||
		got.UseUpper != want.UseUpper || got.UseLower != want.UseLower ||
		got.UseDigits != want.UseDigits || got.UseSymbols != want.UseSymbols {
		t.Fatalf("geração diferente:\n got = %+v\nwant = %+v", got, want)
	}
	if !got.CreatedAt.Equal(want.CreatedAt) {
		t.Fatalf("CreatedAt = %v, esperado %v", got.CreatedAt, want.CreatedAt)
	}
	if !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("UpdatedAt = %v, esperado %v", got.UpdatedAt, want.UpdatedAt)
	}
}

func TestSaveEntryValidation(t *testing.T) {
	s := initTempStore(t)

	if err := s.SaveEntry(vault.Entry{Title: "Sem ID"}); !errors.Is(err, vault.ErrIDRequired) {
		t.Errorf("sem ID: err = %v, esperado vault.ErrIDRequired", err)
	}

	e := mustNewEntry(t, "Válida", "u")
	bad := e
	bad.Title = "   "
	if err := s.SaveEntry(bad); !errors.Is(err, vault.ErrTitleRequired) {
		t.Errorf("título vazio: err = %v, esperado vault.ErrTitleRequired", err)
	}

	badGen := e
	badGen.Length = 0
	if err := s.SaveEntry(badGen); !errors.Is(err, vault.ErrInvalidGeneration) {
		t.Errorf("geração inválida: err = %v, esperado vault.ErrInvalidGeneration", err)
	}

	tooLong := e
	tooLong.Notes = strings.Repeat("x", vault.MaxNotesLen+1)
	err := s.SaveEntry(tooLong)
	if !errors.Is(err, vault.ErrFieldTooLong) {
		t.Errorf("notas longas: err = %v, esperado vault.ErrFieldTooLong", err)
	}
	if strings.Contains(err.Error(), tooLong.Notes) {
		t.Error("mensagem de erro vazou o conteúdo das notas")
	}

	list, err := s.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("entradas inválidas foram gravadas: %d", len(list))
	}
}

func TestStoredPayloadHasNoPasswordField(t *testing.T) {
	s := initTempStore(t)
	e := mustNewEntry(t, "Banco", "user")
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	derived, err := s.DerivePassword(e)
	if err != nil {
		t.Fatalf("DerivePassword: %v", err)
	}
	defer crypto.Zero(derived)

	var sealed []byte
	if err := s.db.QueryRow(`SELECT payload FROM entries WHERE id = ?`, e.ID).Scan(&sealed); err != nil {
		t.Fatalf("SELECT payload: %v", err)
	}
	if bytes.Contains(sealed, derived) || bytes.Contains(sealed, []byte(e.Username)) {
		t.Fatal("payload cifrado contém senha/usuário em claro")
	}

	plain, err := crypto.DecryptWithAAD(s.key, sealed, entryAAD(e.ID, e.Title))
	if err != nil {
		t.Fatalf("DecryptWithAAD: %v", err)
	}
	defer crypto.Zero(plain)

	if bytes.Contains(plain, []byte(`"password"`)) || bytes.Contains(plain, derived) {
		t.Fatalf("payload em texto plano contém senha: %s", plain)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		t.Fatalf("payload não é JSON objeto: %v", err)
	}
	if _, hasPassword := fields["password"]; hasPassword {
		t.Fatal("payload novo não deveria ter campo password")
	}
	var format int
	if err := json.Unmarshal(fields["format"], &format); err != nil {
		t.Fatalf("format inválido no payload: %v", err)
	}
	if format != entryPayloadFormat {
		t.Fatalf("format = %d, esperado %d", format, entryPayloadFormat)
	}
	for _, key := range []string{"version", "length", "use_upper", "use_lower", "use_digits", "use_symbols"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("payload sem campo de geração %q", key)
		}
	}
}

func TestPayloadNonceUniquePerWrite(t *testing.T) {
	s := initTempStore(t)
	e := mustNewEntry(t, "Banco", "user")
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	readPayload := func() []byte {
		t.Helper()
		var payload []byte
		if err := s.db.QueryRow(`SELECT payload FROM entries WHERE id = ?`, e.ID).Scan(&payload); err != nil {
			t.Fatalf("SELECT payload: %v", err)
		}
		return payload
	}

	first := readPayload()
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry 2: %v", err)
	}
	second := readPayload()

	if len(first) < crypto.NonceLen || len(second) < crypto.NonceLen {
		t.Fatalf("payload curto demais: %d/%d bytes", len(first), len(second))
	}
	if bytes.Equal(first, second) {
		t.Fatal("duas gravações da mesma entrada produziram o mesmo payload cifrado")
	}
	if bytes.Equal(first[:crypto.NonceLen], second[:crypto.NonceLen]) {
		t.Fatal("nonce repetido entre duas gravações da mesma entrada")
	}

	// O conteúdo continua legível com a chave correta.
	got, err := s.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	assertEntryEqual(t, got, e)
}

// TestEntryPayloadAuthenticatedWithRowMetadata garante que o ciphertext está
// amarrado ao id/título (AAD): trocar/adulterar a coluna title ou o payload
// diretamente no SQLite faz a leitura falhar.
func TestEntryPayloadAuthenticatedWithRowMetadata(t *testing.T) {
	t.Run("título adulterado", func(t *testing.T) {
		s := initTempStore(t)
		e := mustNewEntry(t, "Banco", "user")
		if err := s.SaveEntry(e); err != nil {
			t.Fatalf("SaveEntry: %v", err)
		}
		if _, err := s.db.Exec(`UPDATE entries SET title = ? WHERE id = ?`, "Outro título", e.ID); err != nil {
			t.Fatalf("UPDATE title: %v", err)
		}
		if _, err := s.GetEntry(e.ID); !errors.Is(err, crypto.ErrDecrypt) {
			t.Fatalf("GetEntry: err = %v, esperado crypto.ErrDecrypt", err)
		}
		if _, err := s.ListEntries(); !errors.Is(err, crypto.ErrDecrypt) {
			t.Fatalf("ListEntries: err = %v, esperado crypto.ErrDecrypt", err)
		}
	})

	t.Run("payload adulterado", func(t *testing.T) {
		s := initTempStore(t)
		e := mustNewEntry(t, "Banco", "user")
		if err := s.SaveEntry(e); err != nil {
			t.Fatalf("SaveEntry: %v", err)
		}

		var payload []byte
		if err := s.db.QueryRow(`SELECT payload FROM entries WHERE id = ?`, e.ID).Scan(&payload); err != nil {
			t.Fatalf("SELECT payload: %v", err)
		}
		tampered := append([]byte(nil), payload...)
		tampered[len(tampered)-1] ^= 0x01
		if _, err := s.db.Exec(`UPDATE entries SET payload = ? WHERE id = ?`, tampered, e.ID); err != nil {
			t.Fatalf("UPDATE payload: %v", err)
		}

		if _, err := s.GetEntry(e.ID); !errors.Is(err, crypto.ErrDecrypt) {
			t.Fatalf("GetEntry: err = %v, esperado crypto.ErrDecrypt", err)
		}
	})

	t.Run("payload autenticado mas JSON inválido", func(t *testing.T) {
		s := initTempStore(t)
		e := mustNewEntry(t, "Banco", "user")
		if err := s.SaveEntry(e); err != nil {
			t.Fatalf("SaveEntry: %v", err)
		}

		// Cifra um conteúdo inválido com a chave e o AAD corretos para simular
		// um payload autenticado porém semanticamente corrompido.
		sealed, err := crypto.EncryptWithAAD(s.key, []byte("isto não é JSON"), entryAAD(e.ID, e.Title))
		if err != nil {
			t.Fatalf("EncryptWithAAD: %v", err)
		}
		if _, err := s.db.Exec(`UPDATE entries SET payload = ? WHERE id = ?`, sealed, e.ID); err != nil {
			t.Fatalf("UPDATE payload: %v", err)
		}

		if _, err := s.GetEntry(e.ID); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("GetEntry: err = %v, esperado ErrCorruptData", err)
		}
	})
}

func TestSaveLoadVault(t *testing.T) {
	s := initTempStore(t)

	v := vault.New()
	e1 := mustNewEntry(t, "Banco", "u1")
	e1.Version = 2
	e1.Length = 20
	e1.UseSymbols = false
	e2 := mustNewEntry(t, "E-mail", "u2")
	if err := v.Add(e1); err != nil {
		t.Fatalf("vault.Add: %v", err)
	}
	if err := v.Add(e2); err != nil {
		t.Fatalf("vault.Add: %v", err)
	}

	if err := s.SaveVault(v); err != nil {
		t.Fatalf("SaveVault: %v", err)
	}

	got, err := s.LoadVault()
	if err != nil {
		t.Fatalf("LoadVault: %v", err)
	}
	if got.Version != vault.CurrentVersion {
		t.Fatalf("Version = %d, esperado %d", got.Version, vault.CurrentVersion)
	}
	if got.Len() != 2 {
		t.Fatalf("Len = %d, esperado 2", got.Len())
	}
	assertVaultEntriesByID(t, got, v)

	// SaveVault substitui o conteúdo inteiro em uma transação.
	v2 := vault.New()
	e3 := mustNewEntry(t, "Nova", "u3")
	if err := v2.Add(e2); err != nil {
		t.Fatalf("vault.Add: %v", err)
	}
	if err := v2.Add(e3); err != nil {
		t.Fatalf("vault.Add: %v", err)
	}
	if err := s.SaveVault(v2); err != nil {
		t.Fatalf("SaveVault 2: %v", err)
	}

	got2, err := s.LoadVault()
	if err != nil {
		t.Fatalf("LoadVault 2: %v", err)
	}
	if got2.Len() != 2 {
		t.Fatalf("Len = %d, esperado 2", got2.Len())
	}
	if _, ok := findInList(got2.List(), e1.ID); ok {
		t.Fatal("entrada removida do cofre continuou no banco")
	}
	assertVaultEntriesByID(t, got2, v2)

	// Cofre inválido/nil não pode alterar nada no banco (validação antes da transação).
	bad := vault.New()
	badEnt := mustNewEntry(t, "Inválida", "u")
	if err := bad.Add(badEnt); err != nil {
		t.Fatalf("bad.Add: %v", err)
	}
	bad.Entries[0].Title = "   "
	if err := s.SaveVault(bad); !errors.Is(err, vault.ErrTitleRequired) {
		t.Fatalf("SaveVault inválido: err = %v, esperado vault.ErrTitleRequired", err)
	}
	if err := s.SaveVault(nil); !errors.Is(err, vault.ErrNilVault) {
		t.Fatalf("SaveVault nil: err = %v, esperado vault.ErrNilVault", err)
	}

	got3, err := s.LoadVault()
	if err != nil {
		t.Fatalf("LoadVault 3: %v", err)
	}
	assertVaultEntriesByID(t, got3, v2)
}

func TestParameterizedQueries(t *testing.T) {
	s := initTempStore(t)

	evilTitle := `Entrada '); DROP TABLE entries; --`
	e := mustNewEntry(t, evilTitle, "u")
	e.Notes = `' OR '1'='1`
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	got, err := s.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	if got.Title != evilTitle || got.Notes != e.Notes {
		t.Fatalf("conteúdo alterado: %+v", got)
	}

	// IDs com cara de injeção são tratados como valor literal, não SQL.
	for _, id := range []string{"' OR '1'='1", "x'; DELETE FROM entries; --", "1; DROP TABLE vault_meta; --"} {
		if _, err := s.GetEntry(id); !errors.Is(err, vault.ErrEntryNotFound) {
			t.Errorf("GetEntry(%q): err = %v, esperado vault.ErrEntryNotFound", id, err)
		}
		if err := s.DeleteEntry(id); !errors.Is(err, vault.ErrEntryNotFound) {
			t.Errorf("DeleteEntry(%q): err = %v, esperado vault.ErrEntryNotFound", id, err)
		}
	}

	// Tabelas e dados continuam intactos.
	list, err := s.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("len(ListEntries) = %d, esperado 1", len(list))
	}

	// Também exercita a busca direta por um título malicioso via LIKE/igualdade
	// parametrizada: nenhuma linha deve casar.
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM entries WHERE title = ?`, `' OR '1'='1`).Scan(&n); err != nil {
		t.Fatalf("COUNT: %v", err)
	}
	if n != 0 {
		t.Fatalf("consulta parametrizada retornou %d linhas para valor de injeção", n)
	}
}

func TestDerivePasswordDeterministicAndUsesGeneration(t *testing.T) {
	s := initTempStore(t)
	gen := vault.Generation{Version: 2, Length: 24, Upper: true, Lower: true, Digits: false, Symbols: false}
	e := mustNewEntryWithGeneration(t, "Banco", "titular", gen)
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	pw1, err := s.DerivePassword(e)
	if err != nil {
		t.Fatalf("DerivePassword 1: %v", err)
	}
	defer crypto.Zero(pw1)
	pw2, err := s.DerivePassword(e)
	if err != nil {
		t.Fatalf("DerivePassword 2: %v", err)
	}
	defer crypto.Zero(pw2)
	if !bytes.Equal(pw1, pw2) {
		t.Fatal("DerivePassword não é determinística")
	}
	if len(pw1) != gen.Length {
		t.Fatalf("len = %d, esperado %d", len(pw1), gen.Length)
	}
	for _, r := range string(pw1) {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", r) {
			t.Fatalf("caractere %q fora das classes habilitadas (sem dígitos/símbolos)", r)
		}
	}
	if !strings.ContainsAny(string(pw1), "abcdefghijklmnopqrstuvwxyz") ||
		!strings.ContainsAny(string(pw1), "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		t.Fatal("senha derivada não contém as classes habilitadas")
	}

	variants := map[string]vault.Entry{
		"versão":      func() vault.Entry { v := e; v.Version++; return v }(),
		"título":      func() vault.Entry { v := e; v.Title = "Outro Banco"; return v }(),
		"usuário":     func() vault.Entry { v := e; v.Username = "outro"; return v }(),
		"dígitos":     func() vault.Entry { v := e; v.UseDigits = true; return v }(),
		"comprimento": func() vault.Entry { v := e; v.Length = 16; return v }(),
	}
	for name, v := range variants {
		pw, err := s.DerivePassword(v)
		if err != nil {
			t.Fatalf("DerivePassword variante %s: %v", name, err)
		}
		if bytes.Equal(pw, pw1) {
			t.Fatalf("mudar %s deveria mudar a senha derivada", name)
		}
		if name == "comprimento" && len(pw) != 16 {
			t.Fatalf("comprimento da variante = %d, esperado 16", len(pw))
		}
		if name == "dígitos" && !strings.ContainsAny(string(pw), "0123456789") {
			t.Fatal("variante com dígitos habilitados deveria conter dígito")
		}
		crypto.Zero(pw)
	}
}

func TestLegacyPayloadMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), VaultFileName)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	const (
		legacyID    = "legacy-id-1"
		legacyTitle = "Banco Legado"
		legacyPass  = "senha-antiga-secreta-xyz"
		legacyUser  = "usuario-legado"
		legacyURL   = "https://legado.example"
		legacyNotes = "notas legadas"
	)
	legacyPlain := []byte(`{"username":"` + legacyUser + `","password":"` + legacyPass + `","url":"` + legacyURL + `","notes":"` + legacyNotes + `"}`)
	sealedLegacy, err := crypto.EncryptWithAAD(s.key, legacyPlain, entryAAD(legacyID, legacyTitle))
	if err != nil {
		t.Fatalf("EncryptWithAAD legado: %v", err)
	}
	created := time.Date(2023, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := created.Add(time.Hour)
	if _, err := s.db.Exec(
		`INSERT INTO entries (id, title, payload, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		legacyID, legacyTitle, sealedLegacy, created.UnixNano(), updated.UnixNano(),
	); err != nil {
		t.Fatalf("INSERT legado: %v", err)
	}

	// Leitura de payload legado descarta a senha antiga e aplica defaults.
	got, err := s.GetEntry(legacyID)
	if err != nil {
		t.Fatalf("GetEntry legado: %v", err)
	}
	if got.Title != legacyTitle || got.Username != legacyUser || got.URL != legacyURL || got.Notes != legacyNotes {
		t.Fatalf("campos legados não preservados: %+v", got)
	}
	def := vault.DefaultGeneration()
	if got.Version != def.Version || got.Length != def.Length ||
		got.UseUpper != def.Upper || got.UseLower != def.Lower ||
		got.UseDigits != def.Digits || got.UseSymbols != def.Symbols {
		t.Fatalf("payload legado deveria adotar geração padrão: %+v", got)
	}
	if !got.CreatedAt.Equal(created) || !got.UpdatedAt.Equal(updated) {
		t.Fatalf("timestamps legados: created=%v updated=%v", got.CreatedAt, got.UpdatedAt)
	}

	// Desbloquear novamente dispara a migração do payload legado.
	s.Lock()
	if err := s.Unlock([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Unlock (migração): %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	var payloadAfter []byte
	if err := s.db.QueryRow(`SELECT payload FROM entries WHERE id = ?`, legacyID).Scan(&payloadAfter); err != nil {
		t.Fatalf("SELECT payload pós-migração: %v", err)
	}
	if bytes.Equal(payloadAfter, sealedLegacy) {
		t.Fatal("payload legado não foi regravado na migração")
	}

	plainAfter, err := crypto.DecryptWithAAD(s.key, payloadAfter, entryAAD(legacyID, legacyTitle))
	if err != nil {
		t.Fatalf("DecryptWithAAD pós-migração: %v", err)
	}
	if bytes.Contains(plainAfter, []byte(legacyPass)) || bytes.Contains(plainAfter, []byte(`"password"`)) {
		crypto.Zero(plainAfter)
		t.Fatal("payload migrado ainda contém a senha antiga")
	}
	var p entryPayload
	if err := json.Unmarshal(plainAfter, &p); err != nil {
		crypto.Zero(plainAfter)
		t.Fatalf("payload migrado não é JSON válido: %v", err)
	}
	crypto.Zero(plainAfter)
	if p.Format != entryPayloadFormat {
		t.Fatalf("format pós-migração = %d, esperado %d", p.Format, entryPayloadFormat)
	}
	if p.Version != def.Version || p.Length != def.Length ||
		p.UseUpper != def.Upper || p.UseLower != def.Lower ||
		p.UseDigits != def.Digits || p.UseSymbols != def.Symbols {
		t.Fatalf("payload migrado com geração inesperada: %+v", p)
	}

	migrated, err := s.GetEntry(legacyID)
	if err != nil {
		t.Fatalf("GetEntry pós-migração: %v", err)
	}
	if migrated.Version != def.Version || migrated.Length != def.Length ||
		migrated.Username != legacyUser || migrated.URL != legacyURL || migrated.Notes != legacyNotes {
		t.Fatalf("entrada pós-migração divergente: %+v", migrated)
	}

	derivedBefore, err := s.DerivePassword(migrated)
	if err != nil {
		t.Fatalf("DerivePassword pós-migração: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reabrir e desbloquear com a mesma master password mantém a senha derivada.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Open reabertura: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if err := s2.Unlock([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Unlock reabertura: %v", err)
	}
	reopened, err := s2.GetEntry(legacyID)
	if err != nil {
		t.Fatalf("GetEntry reabertura: %v", err)
	}
	derivedAfter, err := s2.DerivePassword(reopened)
	if err != nil {
		t.Fatalf("DerivePassword reabertura: %v", err)
	}
	if !bytes.Equal(derivedBefore, derivedAfter) {
		t.Fatal("senha derivada mudou após migração/reabertura")
	}
	crypto.Zero(derivedBefore)
	crypto.Zero(derivedAfter)
}

func assertVaultEntriesByID(t *testing.T, got, want *vault.Vault) {
	t.Helper()
	if got.Len() != want.Len() {
		t.Fatalf("Len = %d, esperado %d", got.Len(), want.Len())
	}
	gotByID := make(map[string]vault.Entry, got.Len())
	for _, e := range got.List() {
		gotByID[e.ID] = e
	}
	for _, w := range want.List() {
		g, ok := gotByID[w.ID]
		if !ok {
			t.Fatalf("entrada %q ausente no cofre carregado", w.ID)
		}
		assertEntryEqual(t, g, w)
	}
}

func findInList(list []vault.Entry, id string) (vault.Entry, bool) {
	for _, e := range list {
		if e.ID == id {
			return e, true
		}
	}
	return vault.Entry{}, false
}
