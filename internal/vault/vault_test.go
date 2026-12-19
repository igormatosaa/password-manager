package vault_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/igormatosaa/password-manager/internal/vault"
)

func entryWithGeneration(title string, g vault.Generation) vault.Entry {
	pw, err := vault.GeneratePassword(g)
	if err != nil {
		panic(err)
	}
	return vault.Entry{
		Title:      title,
		Password:   pw,
		Version:    g.Version,
		Length:     g.Length,
		UseUpper:   g.Upper,
		UseLower:   g.Lower,
		UseDigits:  g.Digits,
		UseSymbols: g.Symbols,
	}
}

func entryWithDefaults(title string) vault.Entry {
	return entryWithGeneration(title, vault.DefaultGeneration())
}

func mustNewEntry(t *testing.T, title, username string, g vault.Generation) vault.Entry {
	t.Helper()
	e, err := vault.NewEntry(title, username, g)
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	return e
}

func TestNew(t *testing.T) {
	v := vault.New()
	if v.Version != vault.CurrentVersion {
		t.Fatalf("Version = %d, esperado %d", v.Version, vault.CurrentVersion)
	}
	if v.Len() != 0 {
		t.Fatalf("Len = %d, esperado 0", v.Len())
	}
	if list := v.List(); list == nil || len(list) != 0 {
		t.Fatalf("List = %#v, esperado slice vazio não-nulo", list)
	}
	if err := v.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestNewEntry(t *testing.T) {
	e, err := vault.NewEntry("  Banco  ", "titular", vault.DefaultGeneration())
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}

	if len(e.ID) != 32 {
		t.Fatalf("len(ID) = %d, esperado 32 (16 bytes em hex)", len(e.ID))
	}
	if e.Title != "Banco" {
		t.Fatalf("Title = %q, esperado título normalizado", e.Title)
	}
	if e.Username != "titular" {
		t.Fatalf("Username = %q", e.Username)
	}
	if e.Version != 1 || e.Length != 16 || !e.UseUpper || !e.UseLower || !e.UseDigits || !e.UseSymbols {
		t.Fatalf("parâmetros padrão de geração não aplicados: %+v", e)
	}
	if len(e.Password) != 16 {
		t.Fatalf("len(Password) = %d, esperado 16", len(e.Password))
	}
	if !hasAnyChar(e.Password, "abcdefghijklmnopqrstuvwxyz") ||
		!hasAnyChar(e.Password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
		!hasAnyChar(e.Password, "0123456789") ||
		!hasAnyChar(e.Password, "!@#$%^&*()-_=+[]{};:,.?/") {
		t.Fatalf("senha gerada não contém todas as classes habilitadas: %q", e.Password)
	}
	if e.CreatedAt.IsZero() || e.UpdatedAt.IsZero() {
		t.Fatal("timestamps não preenchidos")
	}
	if !e.CreatedAt.Equal(e.UpdatedAt) {
		t.Fatalf("CreatedAt (%v) != UpdatedAt (%v) em entrada nova", e.CreatedAt, e.UpdatedAt)
	}
	if e.CreatedAt.Location() != time.UTC {
		t.Fatalf("CreatedAt deve ser UTC, veio %v", e.CreatedAt.Location())
	}
	if err := e.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	custom := vault.Generation{Version: 7, Length: 24, Upper: false, Lower: true, Digits: false, Symbols: true}
	ec, err := vault.NewEntry("E-mail", "user@example.com", custom)
	if err != nil {
		t.Fatalf("NewEntry custom: %v", err)
	}
	if ec.Version != 7 || ec.Length != 24 || ec.UseUpper || !ec.UseLower || ec.UseDigits || !ec.UseSymbols {
		t.Fatalf("parâmetros customizados não preservados: %+v", ec)
	}
	if len(ec.Password) != 24 {
		t.Fatalf("len(Password customizada) = %d, esperado 24", len(ec.Password))
	}
	for _, r := range ec.Password {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz!@#$%^&*()-_=+[]{};:,.?/", r) {
			t.Fatalf("senha customizada contém caractere de classe desabilitada: %q", r)
		}
	}
	if !hasAnyChar(ec.Password, "abcdefghijklmnopqrstuvwxyz") ||
		!hasAnyChar(ec.Password, "!@#$%^&*()-_=+[]{};:,.?/") {
		t.Fatalf("senha customizada não contém as classes habilitadas: %q", ec.Password)
	}

	if _, err := vault.NewEntry("   ", "u", vault.DefaultGeneration()); !errors.Is(err, vault.ErrTitleRequired) {
		t.Fatalf("título vazio: err = %v, esperado ErrTitleRequired", err)
	}
	if _, err := vault.NewEntry("X", "u", vault.Generation{}); !errors.Is(err, vault.ErrInvalidGeneration) {
		t.Fatalf("geração zero: err = %v, esperado ErrInvalidGeneration", err)
	}
}

func TestNewEntryIDsAreUnique(t *testing.T) {
	const n = 100
	seen := make(map[string]struct{}, n)
	for i := 0; i < n; i++ {
		e := mustNewEntry(t, "Entrada", "", vault.DefaultGeneration())
		if _, dup := seen[e.ID]; dup {
			t.Fatalf("ID repetido após %d entradas: %q", i, e.ID)
		}
		seen[e.ID] = struct{}{}
	}
}

func hasAnyChar(s, set string) bool {
	return strings.ContainsAny(s, set)
}

func TestNewEntryPasswordsAreRandom(t *testing.T) {
	g := vault.DefaultGeneration()
	seen := make(map[string]struct{}, 100)
	for i := 0; i < 100; i++ {
		// Mesmo título, usuário e parâmetros: cada entrada deve receber uma
		// senha aleatória própria (nunca derivada de forma determinística).
		e, err := vault.NewEntry("E-mail", "user@example.com", g)
		if err != nil {
			t.Fatalf("NewEntry %d: %v", i, err)
		}
		if _, dup := seen[e.Password]; dup {
			t.Fatalf("senha repetida após %d entradas: %q", i, e.Password)
		}
		seen[e.Password] = struct{}{}
	}
}

func TestRotatePassword(t *testing.T) {
	orig := mustNewEntry(t, "E-mail", "user@example.com", vault.DefaultGeneration())
	rot, err := vault.RotatePassword(orig)
	if err != nil {
		t.Fatalf("RotatePassword: %v", err)
	}
	if rot.Version != orig.Version+1 {
		t.Fatalf("Version = %d, esperado %d", rot.Version, orig.Version+1)
	}
	if rot.Password == orig.Password {
		t.Fatal("rotação deveria gerar uma nova senha aleatória")
	}
	if len(rot.Password) != orig.Length {
		t.Fatalf("len(Password rotacionada) = %d, esperado %d", len(rot.Password), orig.Length)
	}
	if err := rot.Validate(); err != nil {
		t.Fatalf("entrada rotacionada inválida: %v", err)
	}
	if rot.ID != orig.ID || rot.Title != orig.Title || rot.Username != orig.Username || !rot.CreatedAt.Equal(orig.CreatedAt) {
		t.Fatalf("rotação não deve alterar identidade/campos: %+v", rot)
	}
	if orig.Version != 1 || orig.Password == rot.Password {
		t.Fatal("rotação alterou a entrada original")
	}

	// Rotação também regenera a senha para os novos parâmetros informados.
	changed := orig
	changed.Length = 24
	changed.UseSymbols = false
	rot2, err := vault.RotatePassword(changed)
	if err != nil {
		t.Fatalf("RotatePassword com novos parâmetros: %v", err)
	}
	if rot2.Version != 2 || rot2.Length != 24 || rot2.UseSymbols {
		t.Fatalf("parâmetros pós-rotação divergentes: %+v", rot2)
	}
	if len(rot2.Password) != 24 {
		t.Fatalf("len(Password) = %d, esperado 24", len(rot2.Password))
	}
	for _, r := range rot2.Password {
		if strings.ContainsRune("!@#$%^&*()-_=+[]{};:,.?/", r) {
			t.Fatalf("senha contém símbolo apesar de desabilitado: %q", r)
		}
	}

	maxed := orig
	maxed.Version = vault.MaxPasswordVersion
	if _, err := vault.RotatePassword(maxed); !errors.Is(err, vault.ErrMaxPasswordVersion) {
		t.Fatalf("rotação na versão máxima: err = %v, esperado ErrMaxPasswordVersion", err)
	}

	noTitle := orig
	noTitle.Title = "  "
	if _, err := vault.RotatePassword(noTitle); !errors.Is(err, vault.ErrTitleRequired) {
		t.Fatalf("rotação sem título: err = %v, esperado ErrTitleRequired", err)
	}
}

func TestEntryValidate(t *testing.T) {
	t.Run("título obrigatório", func(t *testing.T) {
		for _, title := range []string{"", "   ", "\t\n"} {
			if err := (vault.Entry{Title: title, Version: 1, Length: 16, UseLower: true}).Validate(); !errors.Is(err, vault.ErrTitleRequired) {
				t.Errorf("Title %q: err = %v, esperado ErrTitleRequired", title, err)
			}
		}
	})

	t.Run("limites exatos são aceitos", func(t *testing.T) {
		atLimit := entryWithDefaults(strings.Repeat("a", vault.MaxTitleLen))
		atLimit.Username = strings.Repeat("a", vault.MaxUsernameLen)
		atLimit.URL = strings.Repeat("a", vault.MaxURLLen)
		atLimit.Notes = strings.Repeat("a", vault.MaxNotesLen)
		if err := atLimit.Validate(); err != nil {
			t.Fatalf("entrada nos limites deveria ser válida: %v", err)
		}
	})

	t.Run("limites são contados em runas", func(t *testing.T) {
		e := entryWithDefaults(strings.Repeat("é", vault.MaxTitleLen))
		if err := e.Validate(); err != nil {
			t.Fatalf("%d runas (mesmo em multibyte) deveriam caber: %v", vault.MaxTitleLen, err)
		}
	})

	overLimit := []struct {
		name  string
		entry vault.Entry
	}{
		{"título", entryWithDefaults(strings.Repeat("a", vault.MaxTitleLen+1))},
		{"usuário", func() vault.Entry {
			e := entryWithDefaults("ok")
			e.Username = strings.Repeat("a", vault.MaxUsernameLen+1)
			return e
		}()},
		{"URL", func() vault.Entry {
			e := entryWithDefaults("ok")
			e.URL = strings.Repeat("a", vault.MaxURLLen+1)
			return e
		}()},
		{"notas", func() vault.Entry {
			e := entryWithDefaults("ok")
			e.Notes = strings.Repeat("a", vault.MaxNotesLen+1)
			return e
		}()},
		{"título multibyte", entryWithDefaults(strings.Repeat("é", vault.MaxTitleLen+1))},
	}
	for _, tc := range overLimit {
		t.Run("acima do limite: "+tc.name, func(t *testing.T) {
			err := tc.entry.Validate()
			if !errors.Is(err, vault.ErrFieldTooLong) {
				t.Fatalf("err = %v, esperado ErrFieldTooLong", err)
			}
			// A mensagem identifica o campo, mas nunca pode vazar o valor.
			if tc.entry.Username != "" && len(tc.entry.Username) > 100 && strings.Contains(err.Error(), tc.entry.Username) {
				t.Fatal("mensagem de erro vazou o valor do campo")
			}
		})
	}

	t.Run("parâmetros de geração", func(t *testing.T) {
		base := entryWithDefaults("TituloSecreto")
		base.Username = "usuario-secreto"
		cases := []struct {
			name   string
			mutate func(*vault.Entry)
		}{
			{"versão zero", func(e *vault.Entry) { e.Version = 0 }},
			{"versão negativa", func(e *vault.Entry) { e.Version = -1 }},
			{"versão excessiva", func(e *vault.Entry) { e.Version = vault.MaxPasswordVersion + 1 }},
			{"comprimento zero", func(e *vault.Entry) { e.Length = 0 }},
			{"comprimento negativo", func(e *vault.Entry) { e.Length = -1 }},
			{"comprimento excessivo", func(e *vault.Entry) { e.Length = vault.MaxPasswordLength + 1 }},
			{"nenhuma classe", func(e *vault.Entry) {
				e.UseUpper, e.UseLower, e.UseDigits, e.UseSymbols = false, false, false, false
			}},
			{"comprimento menor que classes", func(e *vault.Entry) {
				e.UseUpper, e.UseLower, e.UseDigits, e.UseSymbols = true, true, true, true
				e.Length = 3
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := base
				tc.mutate(&e)
				err := e.Validate()
				if !errors.Is(err, vault.ErrInvalidGeneration) {
					t.Fatalf("err = %v, esperado ErrInvalidGeneration", err)
				}
				if strings.Contains(err.Error(), e.Title) || strings.Contains(err.Error(), e.Username) {
					t.Fatalf("erro vazou campo da entrada: %v", err)
				}
			})
		}
	})

	t.Run("senha gerada", func(t *testing.T) {
		base := entryWithDefaults("Ok")
		if err := base.Validate(); err != nil {
			t.Fatalf("senha válida rejeitada: %v", err)
		}

		missing := base
		missing.Password = ""
		if err := missing.Validate(); !errors.Is(err, vault.ErrPasswordRequired) {
			t.Fatalf("senha ausente: err = %v, esperado ErrPasswordRequired", err)
		}

		short := base
		short.Password = strings.Repeat("a", base.Length-1)
		if err := short.Validate(); !errors.Is(err, vault.ErrInvalidPassword) {
			t.Fatalf("senha curta: err = %v, esperado ErrInvalidPassword", err)
		}

		disabledClass := entryWithGeneration("Ok", vault.Generation{
			Version: 1, Length: 8, Lower: true,
		})
		disabledClass.Password = "ABCDEFGH"
		err := disabledClass.Validate()
		if !errors.Is(err, vault.ErrInvalidPassword) {
			t.Fatalf("classe desabilitada: err = %v, esperado ErrInvalidPassword", err)
		}
		if strings.Contains(err.Error(), disabledClass.Password) {
			t.Fatal("erro de senha inválida vazou o valor da senha")
		}
	})
}

func TestAdd(t *testing.T) {
	v := vault.New()

	// Sem ID/timestamps: Add gera ID e preenche datas.
	if err := v.Add(entryWithDefaults("Sem ID")); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if v.Len() != 1 {
		t.Fatalf("Len = %d, esperado 1", v.Len())
	}
	added := v.List()[0]
	if added.ID == "" {
		t.Fatal("Add não gerou ID para entrada sem ID")
	}
	if added.CreatedAt.IsZero() || added.UpdatedAt.IsZero() {
		t.Fatal("Add não preencheu timestamps")
	}

	// Com ID e datas explícitos: preserva tudo.
	created := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := created.Add(time.Hour)
	fixed := entryWithGeneration("Com ID", vault.Generation{
		Version: 3, Length: 20, Upper: true, Lower: true, Digits: true, Symbols: true,
	})
	fixed.ID = "id-fixo"
	fixed.CreatedAt = created
	fixed.UpdatedAt = updated
	if err := v.Add(fixed); err != nil {
		t.Fatalf("Add com ID: %v", err)
	}
	got, ok := v.Find("id-fixo")
	if !ok {
		t.Fatal("entrada com ID fixo não encontrada")
	}
	if !got.CreatedAt.Equal(created) || !got.UpdatedAt.Equal(updated) {
		t.Fatalf("timestamps explícitos foram alterados: %+v", got)
	}
	if got.Version != 3 || got.Length != 20 {
		t.Fatalf("geração explícita foi alterada: %+v", got)
	}

	// Título inválido não entra.
	if err := v.Add(vault.Entry{Title: "  "}); !errors.Is(err, vault.ErrTitleRequired) {
		t.Fatalf("Add sem título: err = %v, esperado ErrTitleRequired", err)
	}
	// Geração inválida não entra.
	if err := v.Add(vault.Entry{Title: "Geração inválida"}); !errors.Is(err, vault.ErrInvalidGeneration) {
		t.Fatalf("Add sem geração: err = %v, esperado ErrInvalidGeneration", err)
	}
	if v.Len() != 2 {
		t.Fatalf("entrada inválida foi inserida: Len = %d", v.Len())
	}

	// ID duplicado é rejeitado.
	dup := entryWithDefaults("Duplicada")
	dup.ID = "id-fixo"
	if err := v.Add(dup); !errors.Is(err, vault.ErrDuplicateID) {
		t.Fatalf("Add duplicado: err = %v, esperado ErrDuplicateID", err)
	}
	if v.Len() != 2 {
		t.Fatalf("duplicata foi inserida: Len = %d", v.Len())
	}
}

func TestFindListIsCopies(t *testing.T) {
	v := vault.New()
	e := mustNewEntry(t, "Original", "user", vault.DefaultGeneration())
	if err := v.Add(e); err != nil {
		t.Fatalf("Add: %v", err)
	}

	found, ok := v.Find(e.ID)
	if !ok {
		t.Fatal("Find não encontrou entrada recém-adicionada")
	}
	found.Username = "alterado"
	found.Version = 99
	if again, _ := v.Find(e.ID); again.Username != "user" || again.Version != 1 {
		t.Fatal("alterar resultado de Find afetou o cofre")
	}

	list := v.List()
	list[0].Title = "Hackeado"
	_ = append(list, vault.Entry{Title: "intruso"})
	if inside, _ := v.Find(e.ID); inside.Title != "Original" {
		t.Fatal("alterar List afetou o cofre")
	}
	if v.Len() != 1 {
		t.Fatalf("append em List afetou o cofre: Len = %d", v.Len())
	}

	if _, ok := v.Find("nao-existe"); ok {
		t.Fatal("Find encontrou ID inexistente")
	}
	if _, ok := v.Find(""); ok {
		t.Fatal("Find encontrou ID vazio")
	}
}

func TestUpdate(t *testing.T) {
	v := vault.New()
	origCreated := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC)
	origUpdated := origCreated.Add(time.Hour)
	old := entryWithDefaults("Título antigo")
	old.ID = "id-1"
	old.Version = 1
	old.Length = 16
	old.CreatedAt = origCreated
	old.UpdatedAt = origUpdated
	if err := v.Add(old); err != nil {
		t.Fatalf("Add: %v", err)
	}

	before := time.Now().UTC()
	// CreatedAt zero: Update deve preservar a data de criação original.
	newEntry := entryWithGeneration("Título novo", vault.Generation{
		Version: 2, Length: 24, Upper: true, Lower: true, Digits: true, Symbols: false,
	})
	newEntry.ID = "id-1"
	if err := v.Update(newEntry); err != nil {
		t.Fatalf("Update: %v", err)
	}
	after := time.Now().UTC()

	got, ok := v.Find("id-1")
	if !ok {
		t.Fatal("entrada não encontrada após Update")
	}
	if got.Title != "Título novo" || got.Version != 2 || got.Length != 24 || got.UseSymbols {
		t.Fatalf("campos não atualizados: %+v", got)
	}
	if !got.CreatedAt.Equal(origCreated) {
		t.Fatalf("CreatedAt = %v, esperado preservar %v", got.CreatedAt, origCreated)
	}
	if got.UpdatedAt.Before(before) || got.UpdatedAt.After(after) {
		t.Fatalf("UpdatedAt = %v, esperado entre %v e %v", got.UpdatedAt, before, after)
	}
	if v.Len() != 1 {
		t.Fatalf("Update mudou Len para %d", v.Len())
	}

	missing := entryWithDefaults("x")
	missing.ID = "nao-existe"
	if err := v.Update(missing); !errors.Is(err, vault.ErrEntryNotFound) {
		t.Fatalf("Update inexistente: err = %v, esperado ErrEntryNotFound", err)
	}
	invalid := entryWithDefaults("  ")
	invalid.ID = "id-1"
	if err := v.Update(invalid); !errors.Is(err, vault.ErrTitleRequired) {
		t.Fatalf("Update inválido: err = %v, esperado ErrTitleRequired", err)
	}
	badGen := entryWithDefaults("Outro")
	badGen.ID = "id-1"
	badGen.Length = 0
	if err := v.Update(badGen); !errors.Is(err, vault.ErrInvalidGeneration) {
		t.Fatalf("Update geração inválida: err = %v, esperado ErrInvalidGeneration", err)
	}
	if still, _ := v.Find("id-1"); still.Title != "Título novo" {
		t.Fatal("Update inválido alterou a entrada")
	}
}

func TestRemove(t *testing.T) {
	v := vault.New()
	e1 := mustNewEntry(t, "Primeira", "", vault.DefaultGeneration())
	e2 := mustNewEntry(t, "Segunda", "", vault.DefaultGeneration())
	e3 := mustNewEntry(t, "Terceira", "", vault.DefaultGeneration())
	for _, e := range []vault.Entry{e1, e2, e3} {
		if err := v.Add(e); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}

	if !v.Remove(e2.ID) {
		t.Fatal("Remove deveria devolver true para entrada existente")
	}
	if v.Len() != 2 {
		t.Fatalf("Len = %d, esperado 2", v.Len())
	}
	if _, ok := v.Find(e2.ID); ok {
		t.Fatal("entrada removida ainda está no cofre")
	}
	if v.Remove(e2.ID) {
		t.Fatal("Remove repetido deveria devolver false")
	}
	if v.Remove("nao-existe") {
		t.Fatal("Remove inexistente deveria devolver false")
	}
	if v.Remove("") {
		t.Fatal("Remove com ID vazio deveria devolver false")
	}

	// A ordem das remanescentes é preservada.
	list := v.List()
	if len(list) != 2 || list[0].ID != e1.ID || list[1].ID != e3.ID {
		t.Fatalf("ordem inesperada após Remove: %+v", list)
	}
}

func TestVaultNilSafety(t *testing.T) {
	var v *vault.Vault

	if err := v.Validate(); !errors.Is(err, vault.ErrNilVault) {
		t.Errorf("Validate: err = %v, esperado ErrNilVault", err)
	}
	if err := v.Add(vault.Entry{Title: "x"}); !errors.Is(err, vault.ErrNilVault) {
		t.Errorf("Add: err = %v, esperado ErrNilVault", err)
	}
	if err := v.Update(vault.Entry{ID: "x", Title: "x"}); !errors.Is(err, vault.ErrNilVault) {
		t.Errorf("Update: err = %v, esperado ErrNilVault", err)
	}
	if _, ok := v.Find("x"); ok {
		t.Error("Find em cofre nil deveria devolver false")
	}
	if v.Remove("x") {
		t.Error("Remove em cofre nil deveria devolver false")
	}
	if v.Len() != 0 {
		t.Error("Len em cofre nil deveria ser 0")
	}
	if list := v.List(); list == nil || len(list) != 0 {
		t.Errorf("List em cofre nil = %#v, esperado slice vazio", list)
	}
}

func TestVaultValidate(t *testing.T) {
	valid := func(t *testing.T) *vault.Vault {
		t.Helper()
		v := vault.New()
		for _, title := range []string{"A", "B"} {
			e := mustNewEntry(t, title, "", vault.DefaultGeneration())
			if err := v.Add(e); err != nil {
				t.Fatalf("Add: %v", err)
			}
		}
		return v
	}

	t.Run("válido", func(t *testing.T) {
		if err := valid(t).Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("versão não suportada", func(t *testing.T) {
		v := valid(t)
		v.Version = vault.CurrentVersion + 1
		if err := v.Validate(); !errors.Is(err, vault.ErrUnsupportedVersion) {
			t.Fatalf("err = %v, esperado ErrUnsupportedVersion", err)
		}
	})

	t.Run("versão zero", func(t *testing.T) {
		v := &vault.Vault{}
		if err := v.Validate(); !errors.Is(err, vault.ErrUnsupportedVersion) {
			t.Fatalf("err = %v, esperado ErrUnsupportedVersion", err)
		}
	})

	t.Run("ID obrigatório", func(t *testing.T) {
		v := valid(t)
		v.Entries[1].ID = ""
		if err := v.Validate(); !errors.Is(err, vault.ErrIDRequired) {
			t.Fatalf("err = %v, esperado ErrIDRequired", err)
		}
	})

	t.Run("ID duplicado", func(t *testing.T) {
		v := valid(t)
		v.Entries[1].ID = v.Entries[0].ID
		if err := v.Validate(); !errors.Is(err, vault.ErrDuplicateID) {
			t.Fatalf("err = %v, esperado ErrDuplicateID", err)
		}
	})

	t.Run("entrada inválida é identificada", func(t *testing.T) {
		v := valid(t)
		v.Entries[1].Title = "   "
		err := v.Validate()
		if !errors.Is(err, vault.ErrTitleRequired) {
			t.Fatalf("err = %v, esperado ErrTitleRequired", err)
		}
		if !strings.Contains(err.Error(), "entrada 1") {
			t.Fatalf("erro deveria indicar o índice da entrada, veio %q", err)
		}
	})

	t.Run("geração inválida é identificada", func(t *testing.T) {
		v := valid(t)
		v.Entries[1].Length = 0
		err := v.Validate()
		if !errors.Is(err, vault.ErrInvalidGeneration) {
			t.Fatalf("err = %v, esperado ErrInvalidGeneration", err)
		}
		if !strings.Contains(err.Error(), "entrada 1") {
			t.Fatalf("erro deveria indicar o índice da entrada, veio %q", err)
		}
	})
}
