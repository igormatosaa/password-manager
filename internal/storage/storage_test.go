package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/igormatosaa/password-manager/internal/crypto"
	"github.com/igormatosaa/password-manager/internal/vault"
)

const (
	testMasterPassword = "master password de teste"
)

func openTempStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), VaultFileName)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func initTempStore(t *testing.T) *Store {
	t.Helper()
	s := openTempStore(t)
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	return s
}

func mustNewEntry(t *testing.T, title, username string) vault.Entry {
	t.Helper()
	return mustNewEntryWithGeneration(t, title, username, vault.DefaultGeneration())
}

func mustNewEntryWithGeneration(t *testing.T, title, username string, g vault.Generation) vault.Entry {
	t.Helper()
	e, err := vault.NewEntry(title, username, g)
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	return e
}

// withTestGeneration ajusta os parâmetros de geração e gera uma senha
// coerente, mantendo o restante da entrada.
func withTestGeneration(t *testing.T, e vault.Entry, g vault.Generation) vault.Entry {
	t.Helper()
	pw, err := vault.GeneratePassword(g)
	if err != nil {
		t.Fatalf("GeneratePassword: %v", err)
	}
	e.Version = g.Version
	e.Length = g.Length
	e.UseUpper = g.Upper
	e.UseLower = g.Lower
	e.UseDigits = g.Digits
	e.UseSymbols = g.Symbols
	e.Password = pw
	return e
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestDefaultPath(t *testing.T) {
	path, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}

	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("UserConfigDir: %v", err)
	}
	want := filepath.Join(configDir, AppDirName, VaultFileName)
	if path != want {
		t.Fatalf("DefaultPath = %q, esperado %q", path, want)
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("DefaultPath deveria ser absoluto: %q", path)
	}
	if filepath.Base(path) != "vault.db" {
		t.Fatalf("nome do banco = %q, esperado vault.db", filepath.Base(path))
	}
	if filepath.Base(filepath.Dir(path)) != "pwm" {
		t.Fatalf("diretório do app = %q, esperado pwm", filepath.Base(filepath.Dir(path)))
	}
}

func TestOpenDefaultUsesUserConfigDir(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("UserConfigDir no macOS não segue XDG_CONFIG_HOME")
	}

	tmp := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("AppData", tmp)
	} else {
		t.Setenv("XDG_CONFIG_HOME", tmp)
	}

	s, err := OpenDefault()
	if err != nil {
		t.Fatalf("OpenDefault: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	want := filepath.Join(tmp, AppDirName, VaultFileName)
	if s.Path() != want {
		t.Fatalf("Path() = %q, esperado %q", s.Path(), want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("banco não foi criado em %q: %v", want, err)
	}
}

func TestOpenAppliesPragmas(t *testing.T) {
	s := openTempStore(t)

	var foreignKeys int
	if err := s.db.QueryRow(`PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, esperado 1 (ON)", foreignKeys)
	}

	var busyTimeout int
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, esperado 5000", busyTimeout)
	}

	var journalMode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q, esperado WAL", journalMode)
	}
}

func TestOpenCreatesSchemaAutomatically(t *testing.T) {
	s := openTempStore(t)

	tables := map[string]bool{}
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("consultar sqlite_master: %v", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		tables[name] = true
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("Close rows: %v", err)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	for _, want := range []string{"vault_meta", "entries"} {
		if !tables[want] {
			t.Errorf("tabela %q não foi criada (tabelas: %v)", want, tables)
		}
	}

	// Colunas esperadas pelo schema sugerido no AGENTS.md.
	hasColumns := func(table string, wantCols []string) {
		t.Helper()
		rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatalf("table_info(%s): %v", table, err)
		}
		defer rows.Close()
		got := map[string]bool{}
		for rows.Next() {
			var (
				cid     int
				name    string
				ctype   string
				notnull int
				dflt    sql.NullString
				pk      int
			)
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("Scan table_info: %v", err)
			}
			got[name] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows.Err: %v", err)
		}
		for _, c := range wantCols {
			if !got[c] {
				t.Errorf("%s sem coluna %q (colunas: %v)", table, c, got)
			}
		}
	}
	hasColumns("vault_meta", []string{"key", "value"})
	hasColumns("entries", []string{"id", "title", "payload", "created_at", "updated_at"})

	meta, err := s.readMeta(context.Background(), metaKeySchemaVersion)
	if err != nil {
		t.Fatalf("readMeta: %v", err)
	}
	if got := string(meta[metaKeySchemaVersion]); got != "1" {
		t.Fatalf("schema_version = %q, esperado %q", got, "1")
	}

	ok, err := s.Initialized()
	if err != nil {
		t.Fatalf("Initialized: %v", err)
	}
	if ok {
		t.Fatal("cofre novo não deveria estar inicializado antes de Initialize")
	}
	if !s.Locked() {
		t.Fatal("cofre recém-aberto deveria estar bloqueado")
	}
	if s.Path() == "" {
		t.Fatal("Path() vazio")
	}
}

func TestOpenRejectsNewerOrMalformedSchemaVersion(t *testing.T) {
	t.Run("versão mais nova", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), VaultFileName)
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		setRawSchemaVersion(t, path, []byte("999"))
		if _, err := Open(path); !errors.Is(err, ErrUnsupportedSchema) {
			t.Fatalf("Open: err = %v, esperado ErrUnsupportedSchema", err)
		}
	})

	t.Run("versão não numérica", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), VaultFileName)
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		setRawSchemaVersion(t, path, []byte("abc"))
		if _, err := Open(path); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Open: err = %v, esperado ErrCorruptData", err)
		}
	})
}

func setRawSchemaVersion(t *testing.T, path string, value []byte) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE vault_meta SET value = ? WHERE key = ?`, value, metaKeySchemaVersion); err != nil {
		t.Fatalf("UPDATE schema_version: %v", err)
	}
}

func TestOpenMemoryDatabase(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if s.Path() != ":memory:" {
		t.Fatalf("Path() = %q, esperado :memory:", s.Path())
	}
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	e := mustNewEntry(t, "Memória", "user")
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}
	got, err := s.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	assertEntryEqual(t, got, e)
}

func TestInitializeCreatesMetadata(t *testing.T) {
	s := openTempStore(t)

	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if s.Locked() {
		t.Fatal("cofre deveria ficar desbloqueado após Initialize")
	}

	ok, err := s.Initialized()
	if err != nil {
		t.Fatalf("Initialized: %v", err)
	}
	if !ok {
		t.Fatal("Initialized = false após Initialize")
	}

	meta, err := s.readMeta(context.Background(), metaKeyKDFSalt, metaKeyKDFParams, metaKeyCheck)
	if err != nil {
		t.Fatalf("readMeta: %v", err)
	}

	salt, ok := meta[metaKeyKDFSalt]
	if !ok {
		t.Fatal("kdf_salt ausente em vault_meta")
	}
	if len(salt) != crypto.SaltLen {
		t.Fatalf("len(kdf_salt) = %d, esperado %d", len(salt), crypto.SaltLen)
	}
	if allZero(salt) {
		t.Fatal("kdf_salt veio todo zero")
	}

	paramsRaw, ok := meta[metaKeyKDFParams]
	if !ok {
		t.Fatal("kdf_params ausente em vault_meta")
	}
	var params crypto.KDFParams
	if err := json.Unmarshal(paramsRaw, &params); err != nil {
		t.Fatalf("kdf_params não é JSON válido: %v", err)
	}
	if params != crypto.DefaultKDFParams() {
		t.Fatalf("kdf_params = %+v, esperado %+v", params, crypto.DefaultKDFParams())
	}

	keyCheck, ok := meta[metaKeyCheck]
	if !ok {
		t.Fatal("key_check ausente em vault_meta")
	}
	wantLen := crypto.NonceLen + len(keyCheckPlaintext) + crypto.TagLen
	if len(keyCheck) != wantLen {
		t.Fatalf("len(key_check) = %d, esperado %d (nonce + token + tag)", len(keyCheck), wantLen)
	}
	if bytes.Contains(keyCheck, keyCheckPlaintext) {
		t.Fatal("key_check contém o token em texto plano")
	}

	// Inicializar de novo precisa falhar sem tocar nos metadados.
	if err := s.Initialize([]byte("outra senha")); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("Initialize repetido: err = %v, esperado ErrAlreadyInitialized", err)
	}
	metaAfter, err := s.readMeta(context.Background(), metaKeyKDFSalt)
	if err != nil {
		t.Fatalf("readMeta: %v", err)
	}
	if !bytes.Equal(metaAfter[metaKeyKDFSalt], salt) {
		t.Fatal("Initialize repetido alterou kdf_salt")
	}
}

func TestInitializeRejectsEmptyPassword(t *testing.T) {
	s := openTempStore(t)

	for _, pw := range [][]byte{nil, {}} {
		if err := s.Initialize(pw); !errors.Is(err, crypto.ErrEmptySecret) {
			t.Fatalf("Initialize(%v): err = %v, esperado crypto.ErrEmptySecret", pw, err)
		}
	}
	ok, err := s.Initialized()
	if err != nil {
		t.Fatalf("Initialized: %v", err)
	}
	if ok {
		t.Fatal("cofre não deveria ter sido inicializado com senha vazia")
	}
	if !s.Locked() {
		t.Fatal("cofre deveria seguir bloqueado")
	}
}

func TestSaltIsUniquePerVault(t *testing.T) {
	salts := map[string][]byte{}
	for i := 0; i < 2; i++ {
		s := initTempStore(t)
		if _, ok := salts[string(s.salt)]; ok {
			t.Fatal("dois cofres inicializados com a mesma senha receberam o mesmo salt")
		}
		salts[string(s.salt)] = append([]byte(nil), s.salt...)
	}
}

func TestUnlockValidatesPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), VaultFileName)
	s1, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s1.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Open reabertura: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })

	ok, err := s2.Initialized()
	if err != nil {
		t.Fatalf("Initialized: %v", err)
	}
	if !ok {
		t.Fatal("cofre reaberto deveria estar inicializado")
	}
	if !s2.Locked() {
		t.Fatal("cofre reaberto deveria começar bloqueado")
	}

	// Senha errada: rejeitada, chave não fica em memória e erro não vaza senha.
	err = s2.Unlock([]byte("senha completamente errada"))
	if !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("Unlock senha errada: err = %v, esperado ErrInvalidPassword", err)
	}
	if strings.Contains(err.Error(), "senha completamente errada") {
		t.Fatal("mensagem de erro vazou a senha tentada")
	}
	if !s2.Locked() {
		t.Fatal("cofre desbloqueou com senha errada")
	}
	if _, err := s2.ListEntries(); !errors.Is(err, ErrLocked) {
		t.Fatalf("ListEntries após senha errada: err = %v, esperado ErrLocked", err)
	}

	// Senha vazia.
	if err := s2.Unlock(nil); !errors.Is(err, crypto.ErrEmptySecret) {
		t.Fatalf("Unlock vazio: err = %v, esperado crypto.ErrEmptySecret", err)
	}

	// Senha correta.
	if err := s2.Unlock([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if s2.Locked() {
		t.Fatal("cofre deveria estar desbloqueado")
	}

	// Cofre ainda não inicializado.
	fresh := openTempStore(t)
	if err := fresh.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Unlock em cofre novo: err = %v, esperado ErrNotInitialized", err)
	}
}

func TestLockZerosKeyAndBlocksOperations(t *testing.T) {
	s := initTempStore(t)

	if len(s.key) != crypto.KeyLen {
		t.Fatalf("len(key) = %d, esperado %d", len(s.key), crypto.KeyLen)
	}
	if allZero(s.key) {
		t.Fatal("chave em memória está toda zerada com cofre desbloqueado")
	}
	keyRef := s.key // mesmo backing array

	s.Lock()

	if !allZero(keyRef) {
		t.Fatal("Lock não zerou o buffer da chave mestra")
	}
	if s.key != nil {
		t.Fatal("Lock não descartou a referência da chave")
	}
	if !s.Locked() {
		t.Fatal("Locked = false após Lock")
	}

	if _, err := s.ListEntries(); !errors.Is(err, ErrLocked) {
		t.Errorf("ListEntries: err = %v, esperado ErrLocked", err)
	}
	if _, err := s.GetEntry("x"); !errors.Is(err, ErrLocked) {
		t.Errorf("GetEntry: err = %v, esperado ErrLocked", err)
	}
	if err := s.DeleteEntry("x"); !errors.Is(err, ErrLocked) {
		t.Errorf("DeleteEntry: err = %v, esperado ErrLocked", err)
	}
	if err := s.SaveEntry(mustNewEntry(t, "X", "u")); !errors.Is(err, ErrLocked) {
		t.Errorf("SaveEntry: err = %v, esperado ErrLocked", err)
	}
	if _, err := s.LoadVault(); !errors.Is(err, ErrLocked) {
		t.Errorf("LoadVault: err = %v, esperado ErrLocked", err)
	}
	if err := s.SaveVault(vault.New()); !errors.Is(err, ErrLocked) {
		t.Errorf("SaveVault: err = %v, esperado ErrLocked", err)
	}

	// Desbloquear de novo volta a funcionar.
	if err := s.Unlock([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Unlock após Lock: %v", err)
	}
	if _, err := s.ListEntries(); err != nil {
		t.Fatalf("ListEntries após desbloquear: %v", err)
	}
}

func TestCloseZerosKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), VaultFileName)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	keyRef := s.key

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !allZero(keyRef) {
		t.Fatal("Close não zerou a chave mestra")
	}
	if !s.Locked() {
		t.Fatal("cofre deveria estar bloqueado após Close")
	}
	// Fechar de novo é inofensivo.
	if err := s.Close(); err != nil {
		t.Fatalf("Close repetido: %v", err)
	}
}

func TestUnlockCorruptMetadata(t *testing.T) {
	t.Run("metadados parciais", func(t *testing.T) {
		s := initTempStore(t)
		if _, err := s.db.Exec(`DELETE FROM vault_meta WHERE key = ?`, metaKeyKDFParams); err != nil {
			t.Fatalf("DELETE: %v", err)
		}
		s.Lock()

		ok, err := s.Initialized()
		if err != nil || !ok {
			t.Fatalf("Initialized = %v, %v; esperado true, nil", ok, err)
		}
		if err := s.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Unlock: err = %v, esperado ErrCorruptData", err)
		}
	})

	t.Run("todos os metadados out of vault", func(t *testing.T) {
		s := initTempStore(t)
		if _, err := s.db.Exec(`DELETE FROM vault_meta WHERE key IN (?, ?, ?)`,
			metaKeyKDFSalt, metaKeyKDFParams, metaKeyCheck); err != nil {
			t.Fatalf("DELETE: %v", err)
		}
		s.Lock()

		ok, err := s.Initialized()
		if err != nil || ok {
			t.Fatalf("Initialized = %v, %v; esperado false, nil", ok, err)
		}
		if err := s.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrNotInitialized) {
			t.Fatalf("Unlock: err = %v, esperado ErrNotInitialized", err)
		}
	})

	t.Run("kdf_params não é JSON", func(t *testing.T) {
		s := initTempStore(t)
		if _, err := s.db.Exec(`UPDATE vault_meta SET value = ? WHERE key = ?`,
			[]byte("{não-json"), metaKeyKDFParams); err != nil {
			t.Fatalf("UPDATE: %v", err)
		}
		s.Lock()
		if err := s.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Unlock: err = %v, esperado ErrCorruptData", err)
		}
	})

	t.Run("kdf_params fora dos limites", func(t *testing.T) {
		s := initTempStore(t)
		bad := []byte(`{"time":0,"memory_kib":65536,"threads":4,"key_len":32}`)
		if _, err := s.db.Exec(`UPDATE vault_meta SET value = ? WHERE key = ?`, bad, metaKeyKDFParams); err != nil {
			t.Fatalf("UPDATE: %v", err)
		}
		s.Lock()
		err := s.Unlock([]byte(testMasterPassword))
		if !errors.Is(err, ErrCorruptData) || !errors.Is(err, crypto.ErrInvalidKDFParams) {
			t.Fatalf("Unlock: err = %v, esperado ErrCorruptData + ErrInvalidKDFParams", err)
		}
	})

	t.Run("kdf_salt curto", func(t *testing.T) {
		s := initTempStore(t)
		if _, err := s.db.Exec(`UPDATE vault_meta SET value = ? WHERE key = ?`,
			[]byte("curto"), metaKeyKDFSalt); err != nil {
			t.Fatalf("UPDATE: %v", err)
		}
		s.Lock()
		if err := s.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Unlock: err = %v, esperado ErrCorruptData", err)
		}
	})

	t.Run("key_check corrompido", func(t *testing.T) {
		s := initTempStore(t)
		if _, err := s.db.Exec(`UPDATE vault_meta SET value = ? WHERE key = ?`,
			[]byte("lixo"), metaKeyCheck); err != nil {
			t.Fatalf("UPDATE: %v", err)
		}
		s.Lock()
		if err := s.Unlock([]byte(testMasterPassword)); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Unlock: err = %v, esperado ErrCorruptData", err)
		}
	})
}

// TestPlaintextPasswordNeverAppearsInDatabaseFile é o requisito central de
// criptografia em repouso: nem o .db nem os arquivos auxiliares (-wal/-shm)
// podem conter a senha (ou outros campos sensíveis do payload) em claro.
func TestPlaintextPasswordNeverAppearsInDatabaseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, VaultFileName)

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	e := mustNewEntry(t, "Banco", "usuario-secreto-xyz")
	e.URL = "https://url-secreta.example/abc"
	e.Notes = "nota-secreta-999"
	if err := s.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	passwordBytes := []byte(e.Password)
	if len(passwordBytes) == 0 {
		t.Fatal("senha da entrada vazia")
	}

	secrets := [][]byte{
		passwordBytes,
		[]byte("usuario-secreto-xyz"),
		[]byte("url-secreta.example"),
		[]byte("nota-secreta-999"),
	}
	assertNoSecretsInDir := func(t *testing.T, phase string) {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(files) == 0 {
			t.Fatalf("%s: nenhum arquivo no diretório do banco", phase)
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatalf("%s: ReadFile %s: %v", phase, f.Name(), err)
			}
			for _, sec := range secrets {
				if bytes.Contains(data, sec) {
					t.Fatalf("%s: segredo %q encontrado em texto plano no arquivo %s", phase, sec, f.Name())
				}
			}
		}
	}

	// Enquanto aberto: inclui o arquivo principal e os auxiliares do WAL.
	assertNoSecretsInDir(t, "aberto")

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Após fechar: o SQLite faz checkpoint do WAL no .db principal.
	assertNoSecretsInDir(t, "fechado")

	// O conteúdo cifrado continua recuperável com a senha correta.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Open reabertura: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if err := s2.Unlock([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	got, err := s2.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	assertEntryEqual(t, got, e)
	if got.Password != e.Password {
		t.Fatal("senha persistida mudou após fechar e reabrir com a mesma master password")
	}
}

func TestDatabaseFilePermissions0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissões POSIX (0600/0700) não se aplicam ao Windows")
	}

	dir := filepath.Join(t.TempDir(), "nested", "pwm")
	path := filepath.Join(dir, VaultFileName)

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Initialize([]byte(testMasterPassword)); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if err := s.SaveEntry(mustNewEntry(t, "Banco", "u")); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("permissão do diretório = %#o, esperado 0700", perm)
	}

	// Arquivo principal e auxiliares existentes precisam estar em 0600.
	checked := 0
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("Stat %s: %v", filepath.Base(p), err)
		}
		checked++
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("permissão de %s = %#o, esperado 0600", filepath.Base(p), perm)
		}
	}
	if checked == 0 {
		t.Fatal("nenhum arquivo do banco encontrado para verificar permissões")
	}
}
