package ui

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/igormatosaa/password-manager/internal/storage"
	"github.com/igormatosaa/password-manager/internal/vault"
)

const (
	testMasterPassword = "master-password-ui-teste"
	testSymbols        = "!@#$%^&*()-_=+[]{};:,.?/"
)

func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case " ", "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == len("ctrl+")+1 {
		return tea.KeyPressMsg{Code: rune(k[len("ctrl+")]), Mod: tea.ModCtrl}
	}
	r := []rune(k)
	if len(r) == 1 {
		return tea.KeyPressMsg{Code: r[0], Text: k}
	}
	panic("tecla de teste não suportada: " + k)
}

func updateModel(t *testing.T, m Model, msg tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	out, ok := next.(Model)
	if !ok {
		t.Fatalf("Update devolveu %T, esperado ui.Model", next)
	}
	return out, cmd
}

func press(t *testing.T, m Model, k string) (Model, tea.Cmd) {
	t.Helper()
	return updateModel(t, m, keyMsg(k))
}

func execCmd(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	if cmd == nil {
		t.Fatal("comando nil inesperado")
	}
	return cmd()
}

func viewContent(m Model) string {
	return m.View().Content
}

func hasAnyChar(s, set string) bool {
	return strings.ContainsAny(s, set)
}

// newUnlockedModel cria um cofre temporário pelo fluxo real de login e devolve
// o modelo já na tela de lista, com o Store aberto e desbloqueado.
func newUnlockedModel(t *testing.T, path string) Model {
	t.Helper()
	m := New(path)
	m.login.password.SetValue(testMasterPassword)
	m, _ = press(t, m, "enter")
	m.login.confirm.SetValue(testMasterPassword)
	m, cmd := press(t, m, "enter")
	raw := execCmd(t, cmd)
	auth, ok := raw.(authDoneMsg)
	if !ok || auth.err != nil {
		t.Fatalf("authCmd: %T err=%v", raw, auth.err)
	}
	m, _ = updateModel(t, m, auth)
	st := m.store
	t.Cleanup(func() {
		if st != nil {
			_ = st.Close()
		}
	})
	if m.screen != screenList || st == nil || st.Locked() {
		t.Fatalf("após criar cofre: screen=%v store=%v", m.screen, st != nil)
	}
	return m
}

func derivedPassword(t *testing.T, st *storage.Store, e vault.Entry) string {
	t.Helper()
	if st == nil {
		t.Fatal("store nil ao derivar senha de teste")
	}
	pw, err := st.DerivePassword(e)
	if err != nil {
		t.Fatalf("DerivePassword: %v", err)
	}
	s := string(pw)
	zeroBytes(pw)
	return s
}

// persistTestEntry grava uma entrada válida direto no Store e devolve-a.
func persistTestEntry(t *testing.T, st *storage.Store, title, username string, g vault.Generation) vault.Entry {
	t.Helper()
	e, err := vault.NewEntry(title, username, g)
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	if err := st.SaveEntry(e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}
	return e
}

type fakeClipboard struct {
	mu       sync.Mutex
	content  string
	readErr  error
	writeErr error
}

func (f *fakeClipboard) install(t *testing.T) {
	t.Helper()
	origWrite, origRead := clipboardWrite, clipboardRead
	clipboardWrite = func(s string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.writeErr != nil {
			return f.writeErr
		}
		f.content = s
		return nil
	}
	clipboardRead = func() (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.readErr != nil {
			return "", f.readErr
		}
		return f.content, nil
	}
	t.Cleanup(func() {
		clipboardWrite, clipboardRead = origWrite, origRead
	})
}

func (f *fakeClipboard) get() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.content
}

func (f *fakeClipboard) set(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.content = s
}

func TestNewDetectsVaultCreationOrUnlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")

	m := New(path)
	if m.screen != screenLogin || !m.creating {
		t.Fatalf("cofre inexistente: screen=%v creating=%v, esperado login/creating", m.screen, m.creating)
	}
	if m.login.password.EchoMode != textinput.EchoPassword {
		t.Fatalf("campo de master password deveria iniciar com EchoPassword")
	}
	if m.login.password.EchoCharacter != '•' {
		t.Fatalf("EchoCharacter = %q, esperado •", m.login.password.EchoCharacter)
	}

	if err := os.WriteFile(path, []byte("banco existente"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	m = New(path)
	if m.screen != screenLogin || m.creating {
		t.Fatalf("cofre existente: screen=%v creating=%v, esperado login/unlock", m.screen, m.creating)
	}

	m = New(dir)
	if m.screen != screenFatal || m.pathErr == nil {
		t.Fatalf("diretório como cofre deveria cair em tela fatal: screen=%v err=%v", m.screen, m.pathErr)
	}
}

func TestNewUsesUserConfigDirByDefault(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("UserConfigDir no macOS não segue XDG_CONFIG_HOME")
	}

	tmp := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("AppData", tmp)
	} else {
		t.Setenv("XDG_CONFIG_HOME", tmp)
	}

	m := New("")
	want := filepath.Join(tmp, storage.AppDirName, storage.VaultFileName)
	if m.path != want {
		t.Fatalf("path = %q, esperado %q", m.path, want)
	}
	if m.screen != screenLogin || !m.creating {
		t.Fatalf("cofre novo no caminho padrão: screen=%v creating=%v, esperado login/creating", m.screen, m.creating)
	}
}

func TestLoginRevealToggle(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))
	m.login.password.SetValue("segredo")
	m.login.confirm.SetValue("segredo")

	m, _ = press(t, m, "ctrl+t")
	if m.login.password.EchoMode != textinput.EchoNormal || m.login.confirm.EchoMode != textinput.EchoNormal {
		t.Fatalf("ctrl+t deveria mostrar os campos (modes=%v/%v)", m.login.password.EchoMode, m.login.confirm.EchoMode)
	}
	if m.login.password.Value() != "segredo" || m.login.confirm.Value() != "segredo" {
		t.Fatal("alternar visibilidade não pode alterar o valor digitado")
	}

	m, _ = press(t, m, "ctrl+t")
	if m.login.password.EchoMode != textinput.EchoPassword || m.login.confirm.EchoMode != textinput.EchoPassword {
		t.Fatalf("segundo ctrl+t deveria ocultar os campos (modes=%v/%v)", m.login.password.EchoMode, m.login.confirm.EchoMode)
	}
}

func TestCreationRequiresConfirmationAndClearsInputs(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))

	m.login.password.SetValue(testMasterPassword)
	m, cmd := press(t, m, "enter")
	if cmd == nil {
		t.Fatal("enter no primeiro campo deveria devolver comando de foco")
	}
	if m.login.focus != 1 || m.busy {
		t.Fatalf("enter no primeiro campo: focus=%d busy=%v, esperado focus=1 busy=false", m.login.focus, m.busy)
	}

	m.login.confirm.SetValue("senha-diferente")
	m, _ = press(t, m, "enter")
	if m.busy {
		t.Fatal("senhas divergentes não deveriam iniciar derivação")
	}
	if m.login.err == "" || !strings.Contains(m.login.err, "não conferem") {
		t.Fatalf("erro de confirmação = %q", m.login.err)
	}
	if m.login.confirm.Value() != "" {
		t.Fatal("confirmação divergente deveria ser limpa")
	}
	if m.login.focus != 1 {
		t.Fatalf("foco deveria voltar para a confirmação: %d", m.login.focus)
	}
}

func TestCreateUnlockEntriesClipboardAndCleanQuit(t *testing.T) {
	fc := &fakeClipboard{content: "anterior"}
	fc.install(t)

	path := filepath.Join(t.TempDir(), "vault.db")
	m := New(path)
	defer func() {
		if m.store != nil {
			_ = m.store.Close()
		}
	}()

	// --- Criação do cofre ---
	m.login.password.SetValue(testMasterPassword)
	m, _ = press(t, m, "enter") // avança para confirmação
	m.login.confirm.SetValue(testMasterPassword)
	m, cmd := press(t, m, "enter")
	if !m.busy {
		t.Fatal("criação deveria marcar busy durante a derivação assíncrona")
	}
	if m.login.password.Value() != "" || m.login.confirm.Value() != "" {
		t.Fatal("master password deveria ser limpa dos inputs ao iniciar a operação assíncrona")
	}
	raw := execCmd(t, cmd)
	auth, ok := raw.(authDoneMsg)
	if !ok {
		t.Fatalf("comando de criação devolveu %T", raw)
	}
	if auth.err != nil {
		t.Fatalf("authCmd criação: %v", auth.err)
	}
	m, _ = updateModel(t, m, auth)
	if m.screen != screenList || m.store == nil || m.busy {
		t.Fatalf("após criar: screen=%v store=%v busy=%v", m.screen, m.store != nil, m.busy)
	}
	if m.store.Locked() {
		t.Fatal("cofre recém-criado deveria estar desbloqueado")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("arquivo do banco não foi criado em %s: %v", path, err)
	}

	// --- Adicionar entrada via formulário (sem campo de senha) ---
	m, _ = press(t, m, "a")
	if m.screen != screenForm {
		t.Fatalf("screen após 'a' = %v, esperado formulário", m.screen)
	}
	def := vault.DefaultGeneration()
	if got := m.form.inputs[fieldLength].Value(); got != "16" {
		t.Fatalf("comprimento padrão = %q, esperado 16", got)
	}
	if got := m.form.inputs[fieldVersion].Value(); got != "1" {
		t.Fatalf("versão padrão = %q, esperado 1", got)
	}
	if m.form.toggles != [4]bool{def.Upper, def.Lower, def.Digits, def.Symbols} {
		t.Fatalf("toggles padrão = %v", m.form.toggles)
	}
	if !strings.Contains(viewContent(m), "[x]") {
		t.Fatal("formulário deveria exibir classes habilitadas como [x]")
	}
	m.form.inputs[fieldTitle].SetValue("Banco")
	m.form.inputs[fieldUsername].SetValue("titular")
	m.form.inputs[fieldURL].SetValue("https://banco.example")
	m.form.inputs[fieldNotes].SetValue("agência 1234")
	m, cmd = press(t, m, "enter")
	if !m.busy {
		t.Fatal("salvamento deveria ser assíncrono (busy=true)")
	}
	raw = execCmd(t, cmd)
	saved, ok := raw.(entrySavedMsg)
	if !ok || saved.err != nil {
		t.Fatalf("saveEntryCmd: %T err=%v", raw, saved.err)
	}
	m, _ = updateModel(t, m, saved)
	if m.screen != screenList || len(m.entries) != 1 {
		t.Fatalf("após salvar: screen=%v entries=%d", m.screen, len(m.entries))
	}
	first := m.entries[0]
	if first.Title != "Banco" || first.Username != "titular" || first.URL != "https://banco.example" || first.Notes != "agência 1234" {
		t.Fatalf("entrada salva divergente: %+v", first)
	}
	if first.Version != 1 || first.Length != 16 || !first.UseUpper || !first.UseLower || !first.UseDigits || !first.UseSymbols {
		t.Fatalf("geração padrão não persistida: %+v", first)
	}
	derived1 := derivedPassword(t, m.store, first)
	if len(derived1) != 16 {
		t.Fatalf("len(senha derivada) = %d, esperado 16", len(derived1))
	}

	// Lista oculta a senha (mostra máscara); 'p' alterna visibilidade.
	if strings.Contains(viewContent(m), derived1) {
		t.Fatal("lista não deveria exibir a senha sem revelar")
	}
	if !strings.Contains(viewContent(m), hiddenPasswordMask) {
		t.Fatal("lista oculta deveria exibir a máscara")
	}
	m, _ = press(t, m, "p")
	if !strings.Contains(viewContent(m), derived1) {
		t.Fatal("'p' deveria revelar a senha na lista")
	}
	m, _ = press(t, m, "p")
	if strings.Contains(viewContent(m), derived1) {
		t.Fatal("segundo 'p' deveria ocultar a senha na lista")
	}

	// --- Detalhes ---
	m, _ = press(t, m, "enter")
	if m.screen != screenDetail {
		t.Fatalf("screen = %v, esperado detalhes", m.screen)
	}
	if strings.Contains(viewContent(m), derived1) {
		t.Fatal("detalhes não deveriam exibir a senha sem revelar")
	}
	if !strings.Contains(viewContent(m), hiddenPasswordMask) {
		t.Fatal("detalhes ocultos deveriam exibir a máscara")
	}
	if !strings.Contains(viewContent(m), "versão 1 • comprimento 16") {
		t.Fatal("detalhes deveriam mostrar o resumo da geração")
	}
	m, _ = press(t, m, "p")
	if !strings.Contains(viewContent(m), derived1) {
		t.Fatal("'p' deveria revelar a senha nos detalhes")
	}
	m, _ = press(t, m, "space")
	if strings.Contains(viewContent(m), derived1) {
		t.Fatal("espaço deveria ocultar a senha nos detalhes")
	}
	m, _ = press(t, m, "p")
	if !strings.Contains(viewContent(m), derived1) {
		t.Fatal("'p' deveria revelar novamente a senha nos detalhes")
	}

	// --- Copiar senha com limpeza automática (sem esperar 20s no teste) ---
	if m.clipClearDelay != 20*time.Second {
		t.Fatalf("clipClearDelay = %v, esperado 20s", m.clipClearDelay)
	}
	m, cmd = press(t, m, "c")
	if cmd == nil {
		t.Fatal("'c' deveria devolver comando de cópia")
	}
	raw = execCmd(t, cmd)
	copied, ok := raw.(clipboardCopiedMsg)
	if !ok || copied.err != nil {
		t.Fatalf("cópia: %T err=%v", raw, copied.err)
	}
	if fc.get() != derived1 {
		t.Fatalf("clipboard = %q, esperado senha derivada da entrada", fc.get())
	}
	m, tickCmd := updateModel(t, m, copied)
	if tickCmd == nil {
		t.Fatal("cópia bem-sucedida deveria agendar a limpeza automática")
	}
	m, clearCmd := updateModel(t, m, clipboardClearTickMsg{seq: m.clipSeq})
	if clearCmd == nil {
		t.Fatal("tick deveria disparar a limpeza do clipboard")
	}
	raw = execCmd(t, clearCmd)
	cleared, ok := raw.(clipboardClearedMsg)
	if !ok || cleared.err != nil || !cleared.cleared {
		t.Fatalf("limpeza: %T err=%v cleared=%v", raw, cleared.err, cleared.cleared)
	}
	m, _ = updateModel(t, m, cleared)
	if fc.get() != "" {
		t.Fatalf("clipboard deveria ter sido limpo, conteúdo=%q", fc.get())
	}

	// Volta para lista e edita (alterando título, comprimento e classes).
	m, _ = press(t, m, "esc")
	if m.screen != screenList {
		t.Fatalf("esc nos detalhes deveria voltar à lista: %v", m.screen)
	}
	oldCreatedAt := m.entries[0].CreatedAt
	m, _ = press(t, m, "e")
	if m.screen != screenForm || m.form.id == "" {
		t.Fatal("'e' deveria abrir edição da entrada selecionada")
	}
	if m.form.inputs[fieldTitle].Value() != "Banco" || m.form.inputs[fieldLength].Value() != "16" ||
		m.form.inputs[fieldVersion].Value() != "1" {
		t.Fatalf("edição não pré-preencheu campos/geração: title=%q len=%q ver=%q",
			m.form.inputs[fieldTitle].Value(), m.form.inputs[fieldLength].Value(), m.form.inputs[fieldVersion].Value())
	}
	m.form.inputs[fieldTitle].SetValue("Banco Editado")
	m.form.inputs[fieldLength].SetValue("20")
	m.form.toggles[formToggleIndex(fieldSymbols)] = false
	m, cmd = press(t, m, "enter")
	raw = execCmd(t, cmd)
	saved, ok = raw.(entrySavedMsg)
	if !ok || saved.err != nil {
		t.Fatalf("save edição: %T err=%v", raw, saved.err)
	}
	m, _ = updateModel(t, m, saved)
	if len(m.entries) != 1 {
		t.Fatalf("entries=%d após edição, esperado 1", len(m.entries))
	}
	edited := m.entries[0]
	if edited.Title != "Banco Editado" || edited.Length != 20 || edited.UseSymbols || !edited.UseUpper || !edited.UseLower || !edited.UseDigits {
		t.Fatalf("edição não refletida: %+v", edited)
	}
	if !edited.CreatedAt.Equal(oldCreatedAt) {
		t.Fatal("edição deveria preservar CreatedAt")
	}
	derived2 := derivedPassword(t, m.store, edited)
	if len(derived2) != 20 {
		t.Fatalf("len(senha editada) = %d, esperado 20", len(derived2))
	}
	if derived2 == derived1 {
		t.Fatal("alterar título/comprimento/classes deveria mudar a senha derivada")
	}
	for _, r := range derived2 {
		if strings.ContainsRune(testSymbols, r) {
			t.Fatalf("senha editada contém símbolo %q apesar de símbolos desabilitados", r)
		}
	}
	if !hasAnyChar(derived2, "abcdefghijklmnopqrstuvwxyz") ||
		!hasAnyChar(derived2, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
		!hasAnyChar(derived2, "0123456789") {
		t.Fatal("senha editada deveria conter as classes habilitadas")
	}

	// --- Excluir exige confirmação ---
	m, _ = press(t, m, "d")
	if !m.deleting {
		t.Fatal("'d' deveria abrir confirmação de exclusão")
	}
	if !strings.Contains(viewContent(m), "Excluir") {
		t.Fatal("confirmação de exclusão deveria aparecer na tela")
	}
	m, _ = press(t, m, "n")
	if m.deleting || len(m.entries) != 1 {
		t.Fatal("'n' deveria cancelar a exclusão sem remover a entrada")
	}

	m, _ = press(t, m, "d")
	m, cmd = press(t, m, "y")
	if !m.busy {
		t.Fatal("exclusão confirmada deveria ser assíncrona (busy=true)")
	}
	raw = execCmd(t, cmd)
	deleted, ok := raw.(entryDeletedMsg)
	if !ok || deleted.err != nil {
		t.Fatalf("deleteEntryCmd: %T err=%v", raw, deleted.err)
	}
	m, _ = updateModel(t, m, deleted)
	if len(m.entries) != 0 || m.deleting {
		t.Fatalf("após excluir: entries=%d deleting=%v", len(m.entries), m.deleting)
	}

	// Adiciona uma entrada persistente (geração customizada) antes de sair.
	m, _ = press(t, m, "a")
	m.form.inputs[fieldTitle].SetValue("Persistida")
	m.form.inputs[fieldUsername].SetValue("user@example.com")
	m.form.inputs[fieldLength].SetValue("20")
	m.form.toggles[formToggleIndex(fieldSymbols)] = false
	m, cmd = press(t, m, "enter")
	raw = execCmd(t, cmd)
	saved, ok = raw.(entrySavedMsg)
	if !ok || saved.err != nil {
		t.Fatalf("save final: %T err=%v", raw, saved.err)
	}
	m, _ = updateModel(t, m, saved)
	if len(m.entries) != 1 {
		t.Fatalf("entries=%d, esperado 1", len(m.entries))
	}
	if m.entries[0].Length != 20 || m.entries[0].UseSymbols {
		t.Fatalf("geração persistida divergente: %+v", m.entries[0])
	}
	persistDerived := derivedPassword(t, m.store, m.entries[0])

	// --- Saída limpa com 'q' (fora de campo de texto) ---
	storeBeforeQuit := m.store
	m, cmd = press(t, m, "q")
	if !m.quitting {
		t.Fatal("'q' na lista deveria encerrar a TUI")
	}
	if m.store != nil {
		t.Fatal("quit deveria desanexar o Store do modelo")
	}
	if cmd == nil {
		t.Fatal("quit deveria devolver comando de fechamento")
	}
	raw = execCmd(t, cmd)
	if _, ok := raw.(tea.QuitMsg); !ok {
		t.Fatalf("quit devolveu %T, esperado tea.QuitMsg", raw)
	}
	if !storeBeforeQuit.Locked() {
		t.Fatal("quit deveria zerar a chave mestra (Locked=true)")
	}
	if _, err := storeBeforeQuit.DerivePassword(m.entries[0]); !errors.Is(err, storage.ErrLocked) {
		t.Fatalf("DerivePassword após quit: err=%v, esperado ErrLocked", err)
	}
	if _, err := storeBeforeQuit.ListEntries(); !errors.Is(err, storage.ErrLocked) {
		t.Fatalf("ListEntries após quit: err=%v, esperado ErrLocked", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("arquivo do banco deveria persistir: %v", err)
	}

	// --- Reabertura: senha errada, depois correta ---
	m2 := New(path)
	defer func() {
		if m2.store != nil {
			_ = m2.store.Close()
		}
	}()
	if m2.creating || m2.screen != screenLogin {
		t.Fatalf("reabertura deveria pedir unlock: creating=%v screen=%v", m2.creating, m2.screen)
	}

	m2.login.password.SetValue("senha-errada")
	m2, cmd = press(t, m2, "enter")
	raw = execCmd(t, cmd)
	auth, ok = raw.(authDoneMsg)
	if !ok {
		t.Fatalf("unlock devolveu %T", raw)
	}
	if !errors.Is(auth.err, storage.ErrInvalidPassword) {
		t.Fatalf("senha errada: err=%v, esperado ErrInvalidPassword", auth.err)
	}
	m2, _ = updateModel(t, m2, auth)
	if m2.screen != screenLogin || m2.busy {
		t.Fatalf("após senha errada: screen=%v busy=%v", m2.screen, m2.busy)
	}
	if m2.login.err != "master password incorreta" {
		t.Fatalf("erro exibido = %q", m2.login.err)
	}
	if m2.login.password.Value() != "" {
		t.Fatal("senha errada deveria ser limpa do input")
	}

	m2.login.password.SetValue(testMasterPassword)
	m2, cmd = press(t, m2, "enter")
	raw = execCmd(t, cmd)
	auth, ok = raw.(authDoneMsg)
	if !ok || auth.err != nil {
		t.Fatalf("unlock correto: %T err=%v", raw, auth.err)
	}
	m2, _ = updateModel(t, m2, auth)
	if m2.screen != screenList || len(m2.entries) != 1 {
		t.Fatalf("após unlock: screen=%v entries=%d", m2.screen, len(m2.entries))
	}
	reopened := m2.entries[0]
	if reopened.Title != "Persistida" || reopened.Username != "user@example.com" ||
		reopened.Length != 20 || reopened.UseSymbols || reopened.Version != 1 {
		t.Fatalf("entrada persistida divergente: %+v", reopened)
	}
	if got := derivedPassword(t, m2.store, reopened); got != persistDerived {
		t.Fatalf("senha derivada mudou após reabrir: got %q, esperado %q", got, persistDerived)
	}

	// Ctrl+C também faz saída limpa (inclusive a partir de campo de texto).
	m2.login.password.SetValue("abc")
	m2.screen = screenLogin
	m2, cmd = press(t, m2, "ctrl+c")
	if cmd == nil || !m2.quitting {
		t.Fatal("ctrl+c deveria encerrar com comando de fechamento")
	}
	raw = execCmd(t, cmd)
	if _, ok := raw.(tea.QuitMsg); !ok {
		t.Fatalf("ctrl+c devolveu %T, esperado tea.QuitMsg", raw)
	}
}

func TestClipboardClearsOnlyIfContentUnchanged(t *testing.T) {
	fc := &fakeClipboard{content: "conteúdo-inicial"}
	fc.install(t)

	path := filepath.Join(t.TempDir(), "vault.db")
	m := New(path)
	m.screen = screenList // sem store: cópia/quit não dependem dele

	if m.clipClearDelay != 20*time.Second {
		t.Fatalf("tempo padrão de limpeza = %v, esperado 20s", m.clipClearDelay)
	}

	// Cópia normal: conteúdo igual após o timer -> limpo.
	copyAndNotify := func(t *testing.T, m Model, secret string) Model {
		t.Helper()
		cmd := m.startCopy([]byte(secret))
		raw := execCmd(t, cmd)
		copied, ok := raw.(clipboardCopiedMsg)
		if !ok || copied.err != nil {
			t.Fatalf("cópia de %q: %T err=%v", secret, raw, copied.err)
		}
		m, tickCmd := updateModel(t, m, copied)
		if tickCmd == nil {
			t.Fatal("deveria agendar limpeza após copiar")
		}
		return m
	}

	// Usuário trocou o conteúdo antes dos 20s -> não pode apagar.
	m = copyAndNotify(t, m, "segredo-1")
	if fc.get() != "segredo-1" {
		t.Fatalf("clipboard = %q, esperado segredo-1", fc.get())
	}
	fc.set("outro-conteudo-do-usuario")
	m, clearCmd := updateModel(t, m, clipboardClearTickMsg{seq: m.clipSeq})
	if clearCmd == nil {
		t.Fatal("tick deveria verificar o clipboard")
	}
	raw := execCmd(t, clearCmd)
	cleared, ok := raw.(clipboardClearedMsg)
	if !ok || cleared.err != nil {
		t.Fatalf("verificação: %T err=%v", raw, cleared.err)
	}
	if cleared.cleared {
		t.Fatal("não deveria marcar como limpo quando o conteúdo mudou")
	}
	m, _ = updateModel(t, m, cleared)
	if fc.get() != "outro-conteudo-do-usuario" {
		t.Fatalf("conteúdo do usuário foi apagado: %q", fc.get())
	}

	// Cópia nova com conteúdo inalterado -> limpa.
	fc.set("outro-conteudo-do-usuario")
	m = copyAndNotify(t, m, "segredo-2")
	if fc.get() != "segredo-2" {
		t.Fatalf("clipboard = %q, esperado segredo-2", fc.get())
	}
	m, clearCmd = updateModel(t, m, clipboardClearTickMsg{seq: m.clipSeq})
	raw = execCmd(t, clearCmd)
	cleared, ok = raw.(clipboardClearedMsg)
	if !ok || cleared.err != nil || !cleared.cleared {
		t.Fatalf("limpeza: %T err=%v cleared=%v", raw, cleared.err, cleared.cleared)
	}
	m, _ = updateModel(t, m, cleared)
	if fc.get() != "" {
		t.Fatalf("clipboard deveria estar vazio, conteúdo=%q", fc.get())
	}

	// Timer antigo não pode apagar uma cópia mais nova.
	m = copyAndNotify(t, m, "antiga")
	oldSeq := m.clipSeq
	m = copyAndNotify(t, m, "nova")
	if fc.get() != "nova" {
		t.Fatalf("clipboard = %q, esperado nova", fc.get())
	}
	m, staleCmd := updateModel(t, m, clipboardClearTickMsg{seq: oldSeq})
	if staleCmd != nil {
		t.Fatal("tick de cópia antiga deveria ser ignorado")
	}
	if fc.get() != "nova" {
		t.Fatalf("timer antigo alterou o clipboard: %q", fc.get())
	}
	m, clearCmd = updateModel(t, m, clipboardClearTickMsg{seq: m.clipSeq})
	raw = execCmd(t, clearCmd)
	cleared, ok = raw.(clipboardClearedMsg)
	if !ok || !cleared.cleared {
		t.Fatalf("limpeza da cópia nova: %T err=%v cleared=%v", raw, cleared.err, cleared.cleared)
	}
	m, _ = updateModel(t, m, cleared)
	if fc.get() != "" {
		t.Fatalf("clipboard deveria estar vazio após cópia nova, conteúdo=%q", fc.get())
	}

	// Saída com cópia pendente: limpa se ainda for o mesmo conteúdo.
	m = copyAndNotify(t, m, "pendente")
	m, cmd := press(t, m, "ctrl+c")
	raw = execCmd(t, cmd)
	if _, ok := raw.(tea.QuitMsg); !ok {
		t.Fatalf("quit devolveu %T", raw)
	}
	if fc.get() != "" {
		t.Fatalf("quit deveria limpar clipboard pendente, conteúdo=%q", fc.get())
	}

	// Saída com clipboard já alterado pelo usuário: não sobrescreve.
	m2 := New(path)
	m2.screen = screenList
	m2 = copyAndNotify(t, m2, "pendente-2")
	fc.set("novo-conteudo")
	m2, cmd = press(t, m2, "ctrl+c")
	raw = execCmd(t, cmd)
	if _, ok := raw.(tea.QuitMsg); !ok {
		t.Fatalf("quit devolveu %T", raw)
	}
	if fc.get() != "novo-conteudo" {
		t.Fatalf("quit não deveria apagar conteúdo diferente: %q", fc.get())
	}
}

func TestListNavigationFilterAndReveal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	m := newUnlockedModel(t, path)
	m.screen = screenList
	m.width, m.height = 100, 30

	g := vault.DefaultGeneration()
	e1 := persistTestEntry(t, m.store, "Alpha", "u1", g)
	e2 := persistTestEntry(t, m.store, "Banco", "u2", g)
	e3 := persistTestEntry(t, m.store, "Beta", "u3", g)
	m.entries = []vault.Entry{e1, e2, e3}
	alphaPW := derivedPassword(t, m.store, e1)

	m, _ = press(t, m, "j")
	if m.list.cursor != 1 {
		t.Fatalf("j: cursor=%d, esperado 1", m.list.cursor)
	}
	m, _ = press(t, m, "down")
	if m.list.cursor != 2 {
		t.Fatalf("down: cursor=%d, esperado 2", m.list.cursor)
	}
	m, _ = press(t, m, "k")
	if m.list.cursor != 1 {
		t.Fatalf("k: cursor=%d, esperado 1", m.list.cursor)
	}
	m, _ = press(t, m, "up")
	if m.list.cursor != 0 {
		t.Fatalf("up: cursor=%d, esperado 0", m.list.cursor)
	}

	// Filtro por título em tempo real.
	m, _ = press(t, m, "/")
	if !m.list.filterActive {
		t.Fatal("'/' deveria ativar o campo de filtro")
	}
	for _, ch := range []string{"b", "a", "n"} {
		m, _ = press(t, m, ch)
	}
	if m.list.filter != "ban" {
		t.Fatalf("filtro = %q, esperado ban", m.list.filter)
	}
	vis := m.visibleEntries()
	if len(vis) != 1 || vis[0].Title != "Banco" {
		t.Fatalf("filtro 'ban' visíveis = %+v", vis)
	}
	if m.list.cursor != 0 {
		t.Fatalf("cursor após filtrar = %d, esperado 0", m.list.cursor)
	}

	// 'q' dentro do campo de filtro é texto, não saída.
	m, _ = press(t, m, "q")
	if m.quitting {
		t.Fatal("'q' dentro do filtro não pode encerrar o app")
	}
	m, _ = press(t, m, "backspace")
	if m.list.filter != "ban" {
		t.Fatalf("backspace no filtro: %q, esperado ban", m.list.filter)
	}
	m, _ = press(t, m, "enter")
	if m.list.filterActive || m.list.filter != "ban" {
		t.Fatalf("enter deveria manter filtro e fechar edição: active=%v filter=%q", m.list.filterActive, m.list.filter)
	}
	m, _ = press(t, m, "esc")
	if m.list.filter != "" || len(m.visibleEntries()) != 3 {
		t.Fatalf("esc deveria limpar filtro: filter=%q vis=%d", m.list.filter, len(m.visibleEntries()))
	}

	// Revelar/ocultar senha derivada em tempo real.
	if strings.Contains(viewContent(m), alphaPW) {
		t.Fatal("senha não deveria aparecer sem revelar")
	}
	if !strings.Contains(viewContent(m), hiddenPasswordMask) {
		t.Fatal("senha oculta deveria aparecer mascarada")
	}
	m, _ = press(t, m, "p")
	if !m.list.reveal || !strings.Contains(viewContent(m), alphaPW) {
		t.Fatal("'p' deveria revelar a senha na lista")
	}
	m, _ = press(t, m, "p")
	if m.list.reveal || strings.Contains(viewContent(m), alphaPW) {
		t.Fatal("segundo 'p' deveria ocultar a senha na lista")
	}
	m, _ = press(t, m, "space")
	if !m.list.reveal || !strings.Contains(viewContent(m), alphaPW) {
		t.Fatal("espaço deveria revelar a senha na lista")
	}
	m, _ = press(t, m, "space")
	if m.list.reveal || strings.Contains(viewContent(m), alphaPW) {
		t.Fatal("segundo espaço deveria ocultar a senha na lista")
	}
}

func TestFormValidationAndCancel(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))
	m.screen = screenList

	m, _ = press(t, m, "a")
	if m.screen != screenForm {
		t.Fatalf("screen = %v, esperado form", m.screen)
	}
	if m.form.focus != fieldTitle || m.form.id != "" {
		t.Fatalf("formulário novo: focus=%d id=%q", m.form.focus, m.form.id)
	}
	if m.form.inputs[fieldLength].Value() != "16" || m.form.inputs[fieldVersion].Value() != "1" {
		t.Fatalf("defaults: length=%q version=%q", m.form.inputs[fieldLength].Value(), m.form.inputs[fieldVersion].Value())
	}
	if m.form.toggles != [4]bool{true, true, true, true} {
		t.Fatalf("toggles padrão = %v, esperado todos habilitados", m.form.toggles)
	}

	m, cmd := press(t, m, "enter")
	if cmd != nil || m.busy {
		t.Fatal("formulário inválido não deveria executar comando nem ficar busy")
	}
	if !strings.Contains(m.form.err, "título") {
		t.Fatalf("erro de validação = %q, esperado mencionar título", m.form.err)
	}

	m, _ = press(t, m, "tab")
	if m.form.focus != fieldUsername {
		t.Fatalf("tab: focus=%d, esperado %d", m.form.focus, fieldUsername)
	}
	m, _ = press(t, m, "shift+tab")
	if m.form.focus != fieldTitle {
		t.Fatalf("shift+tab: focus=%d, esperado %d", m.form.focus, fieldTitle)
	}

	// Navegação até os campos de geração (4 textos + versão).
	for i := 0; i < formTextCount; i++ {
		m, _ = press(t, m, "tab")
	}
	if m.form.focus != fieldUpper {
		t.Fatalf("após %d tabs: focus=%d, esperado fieldUpper=%d", formTextCount, m.form.focus, fieldUpper)
	}

	// Espaço/enter alternam a opção sem salvar.
	m, cmd = press(t, m, "space")
	if cmd != nil || m.busy {
		t.Fatal("espaço em opção booleana não deveria salvar")
	}
	if m.form.toggles[formToggleIndex(fieldUpper)] {
		t.Fatal("espaço deveria desmarcar Maiúsculas")
	}
	if !strings.Contains(viewContent(m), "[ ]") {
		t.Fatal("opção desmarcada deveria exibir [ ]")
	}
	m, cmd = press(t, m, "enter")
	if cmd != nil || m.busy || m.screen != screenForm {
		t.Fatal("enter em opção booleana deveria apenas alternar, não salvar")
	}
	if !m.form.toggles[formToggleIndex(fieldUpper)] {
		t.Fatal("enter deveria remarcar Maiúsculas")
	}
	m, _ = press(t, m, "x")
	if !m.form.toggles[formToggleIndex(fieldUpper)] {
		t.Fatal("texto em opção booleana não deveria alterar o toggle")
	}

	// Validação de números no formulário.
	m.form.inputs[fieldTitle].SetValue("Entrada")
	m.form.focus = fieldLength
	m.form.inputs[fieldLength].SetValue("abc")
	m, cmd = press(t, m, "enter")
	if cmd != nil || !strings.Contains(m.form.err, "comprimento inválido") {
		t.Fatalf("comprimento não numérico: cmd=%v err=%q", cmd != nil, m.form.err)
	}
	m.form.inputs[fieldLength].SetValue("16")
	m.form.inputs[fieldVersion].SetValue("xyz")
	m, cmd = press(t, m, "enter")
	if cmd != nil || !strings.Contains(m.form.err, "versão inválida") {
		t.Fatalf("versão não numérica: cmd=%v err=%q", cmd != nil, m.form.err)
	}
	m.form.inputs[fieldVersion].SetValue("0")
	m, cmd = press(t, m, "enter")
	if cmd != nil || !strings.Contains(m.form.err, "versão 0") {
		t.Fatalf("versão fora do intervalo: cmd=%v err=%q", cmd != nil, m.form.err)
	}
	m.form.inputs[fieldVersion].SetValue("1")
	m.form.toggles = [4]bool{}
	m, cmd = press(t, m, "enter")
	if cmd != nil || !strings.Contains(m.form.err, "classe") {
		t.Fatalf("sem classes: cmd=%v err=%q", cmd != nil, m.form.err)
	}
	m.form.toggles = [4]bool{true, true, true, true}
	m.form.inputs[fieldLength].SetValue("3")
	m, cmd = press(t, m, "enter")
	if cmd != nil || !strings.Contains(m.form.err, "menor que o número de classes") {
		t.Fatalf("comprimento menor que classes: cmd=%v err=%q", cmd != nil, m.form.err)
	}

	// Cancelar limpa campos, toggles e erros.
	m.form.inputs[fieldLength].SetValue("16")
	m, _ = press(t, m, "esc")
	if m.screen != screenList {
		t.Fatalf("esc deveria cancelar o formulário: screen=%v", m.screen)
	}
	if m.form.inputs[fieldTitle].Value() != "" || m.form.inputs[fieldUsername].Value() != "" {
		t.Fatal("cancelar deveria limpar os campos do formulário")
	}
	if m.form.toggles != [4]bool{} || m.form.err != "" {
		t.Fatalf("cancelar deveria limpar toggles/erro: toggles=%v err=%q", m.form.toggles, m.form.err)
	}
}

func TestFormCtrlSSaves(t *testing.T) {
	m := newUnlockedModel(t, filepath.Join(t.TempDir(), "vault.db"))
	m.screen = screenList

	m, _ = press(t, m, "a")
	m.form.inputs[fieldTitle].SetValue("Atalho")
	m.form.inputs[fieldUsername].SetValue("user")
	m, cmd := press(t, m, "ctrl+s")
	if !m.busy || cmd == nil {
		t.Fatalf("ctrl+s deveria iniciar salvamento assíncrono: busy=%v cmd=%v", m.busy, cmd != nil)
	}
	raw := execCmd(t, cmd)
	saved, ok := raw.(entrySavedMsg)
	if !ok || saved.err != nil {
		t.Fatalf("save via ctrl+s: %T err=%v", raw, saved.err)
	}
	m, _ = updateModel(t, m, saved)
	if m.screen != screenList || len(m.entries) != 1 || m.entries[0].Title != "Atalho" {
		t.Fatalf("após ctrl+s: screen=%v entries=%+v", m.screen, m.entries)
	}
	if got := derivedPassword(t, m.store, m.entries[0]); len(got) != 16 {
		t.Fatalf("senha derivada deveria ter 16 caracteres, tem %d", len(got))
	}
}

func TestRotationIncrementsVersionAndChangesPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	m := newUnlockedModel(t, path)
	m.screen = screenList
	m.width, m.height = 100, 30

	e := persistTestEntry(t, m.store, "Banco", "titular", vault.DefaultGeneration())
	m.entries = []vault.Entry{e}
	pw1 := derivedPassword(t, m.store, e)
	if e.Version != 1 || len(pw1) != 16 {
		t.Fatalf("estado inicial inesperado: version=%d len(pw)=%d", e.Version, len(pw1))
	}

	// Na lista, com senha revelada, 'R' rotaciona e recalcula a exibição.
	m, _ = press(t, m, "p")
	if !strings.Contains(viewContent(m), pw1) {
		t.Fatal("senha inicial deveria aparecer revelada na lista")
	}
	m, cmd := press(t, m, "R")
	if !m.busy || cmd == nil {
		t.Fatalf("R na lista deveria iniciar rotação assíncrona: busy=%v cmd=%v", m.busy, cmd != nil)
	}
	raw := execCmd(t, cmd)
	rotated, ok := raw.(entryRotatedMsg)
	if !ok || rotated.err != nil {
		t.Fatalf("rotateEntryCmd: %T err=%v", raw, rotated.err)
	}
	if rotated.entry.Version != 2 {
		t.Fatalf("versão rotacionada = %d, esperado 2", rotated.entry.Version)
	}
	m, _ = updateModel(t, m, rotated)
	if m.busy || len(m.entries) != 1 || m.entries[0].Version != 2 {
		t.Fatalf("após rotação: busy=%v entries=%+v", m.busy, m.entries)
	}
	if !strings.Contains(m.status, "senha rotacionada") || !strings.Contains(m.status, "versão 2") {
		t.Fatalf("status pós-rotação = %q", m.status)
	}
	pw2 := derivedPassword(t, m.store, m.entries[0])
	if pw2 == pw1 {
		t.Fatal("rotação deveria mudar a senha derivada")
	}
	if len(pw2) != 16 {
		t.Fatalf("len(senha rotacionada) = %d, esperado 16", len(pw2))
	}
	view := viewContent(m)
	if strings.Contains(view, pw1) || !strings.Contains(view, pw2) {
		t.Fatal("lista revelada deveria mostrar a nova senha derivada após rotação")
	}
	stored, err := m.store.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry pós-rotação: %v", err)
	}
	if stored.Version != 2 || stored.Title != e.Title || stored.Username != e.Username {
		t.Fatalf("entrada persistida pós-rotação divergente: %+v", stored)
	}

	// Nos detalhes, 'R' rotaciona novamente; a revelação permanece ativa e
	// passa a exibir a senha derivada da nova versão.
	m, _ = press(t, m, "enter")
	if m.screen != screenDetail {
		t.Fatalf("screen = %v, esperado detalhes", m.screen)
	}
	m, _ = press(t, m, "p")
	if !strings.Contains(viewContent(m), pw2) {
		t.Fatal("detalhes deveriam revelar a senha da versão 2")
	}
	m, cmd = press(t, m, "R")
	if !m.busy || cmd == nil {
		t.Fatalf("R nos detalhes deveria iniciar rotação assíncrona: busy=%v cmd=%v", m.busy, cmd != nil)
	}
	raw = execCmd(t, cmd)
	rotated, ok = raw.(entryRotatedMsg)
	if !ok || rotated.err != nil || rotated.entry.Version != 3 {
		t.Fatalf("rotação nos detalhes: %T err=%v version=%d", raw, rotated.err, rotated.entry.Version)
	}
	m, _ = updateModel(t, m, rotated)
	if m.detail.entry.Version != 3 || len(m.entries) != 1 || m.entries[0].Version != 3 {
		t.Fatalf("após rotação nos detalhes: detail=%d entries=%+v", m.detail.entry.Version, m.entries)
	}
	if !strings.Contains(m.status, "versão 3") {
		t.Fatalf("status pós-rotação nos detalhes = %q", m.status)
	}
	pw3 := derivedPassword(t, m.store, m.detail.entry)
	if pw3 == pw2 || pw3 == pw1 {
		t.Fatal("nova rotação deveria mudar novamente a senha derivada")
	}
	view = viewContent(m)
	if strings.Contains(view, pw2) || !strings.Contains(view, pw3) {
		t.Fatal("detalhes revelados deveriam mostrar a senha da versão 3")
	}
	stored, err = m.store.GetEntry(e.ID)
	if err != nil {
		t.Fatalf("GetEntry pós-2ª rotação: %v", err)
	}
	if stored.Version != 3 {
		t.Fatalf("versão persistida = %d, esperado 3", stored.Version)
	}
	if got := derivedPassword(t, m.store, stored); got != pw3 {
		t.Fatalf("senha derivada da entrada persistida = %q, esperado %q", got, pw3)
	}

	// Na versão máxima, a rotação é recusada sem comando nem alteração.
	m.entries[0].Version = vault.MaxPasswordVersion
	m.detail.entry.Version = vault.MaxPasswordVersion
	m, cmd = press(t, m, "R")
	if cmd != nil || m.busy {
		t.Fatalf("rotação na versão máxima não deveria executar comando: busy=%v cmd=%v", m.busy, cmd != nil)
	}
	if m.detail.entry.Version != vault.MaxPasswordVersion || !strings.Contains(m.status, "versão máxima") {
		t.Fatalf("rotação na versão máxima: version=%d status=%q", m.detail.entry.Version, m.status)
	}
}

func TestRenderFrameAdaptsToWindowAndCentersContent(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))
	m.width, m.height = 41, 15

	frame := m.renderFrame("X")
	lines := strings.Split(frame, "\n")
	if len(lines) != 15 {
		t.Fatalf("altura do frame = %d linhas, esperado 15", len(lines))
	}
	for i, line := range lines {
		if w := lipgloss.Width(line); w != 41 {
			t.Fatalf("linha %d tem largura %d, esperado 41", i, w)
		}
	}

	// Conteúdo centralizado nos dois eixos.
	row := -1
	col := -1
	for i, line := range lines {
		if idx := strings.Index(line, "X"); idx >= 0 {
			row = i
			col = lipgloss.Width(line[:idx])
			break
		}
	}
	if row != 7 || col != 20 {
		t.Fatalf("conteúdo em (linha=%d, coluna=%d), esperado (7, 20)", row, col)
	}

	// Borda a uma célula das bordas do terminal.
	corners := []struct {
		row, col int
		char     string
	}{
		{1, 1, "╭"},
		{1, 39, "╮"},
		{13, 1, "╰"},
		{13, 39, "╯"},
	}
	for _, c := range corners {
		line := lines[c.row]
		idx := strings.Index(line, c.char)
		if idx < 0 {
			t.Fatalf("canto %q ausente na linha %d: %q", c.char, c.row, line)
		}
		if got := lipgloss.Width(line[:idx]); got != c.col {
			t.Fatalf("canto %q na coluna %d, esperado %d", c.char, got, c.col)
		}
	}

	// Redimensionar (WindowSizeMsg) recalcula o frame e a largura dos inputs.
	m, _ = updateModel(t, m, tea.WindowSizeMsg{Width: 61, Height: 21})
	if m.width != 61 || m.height != 21 {
		t.Fatalf("dimensões após resize = %dx%d", m.width, m.height)
	}
	if got, want := m.login.password.Width(), 46; got != want {
		t.Fatalf("largura do input após resize = %d, esperado %d", got, want)
	}
	if got, want := m.list.filterInput.Width(), 40; got != want {
		t.Fatalf("largura do filtro após resize = %d, esperado %d", got, want)
	}

	view := viewContent(m)
	viewLines := strings.Split(view, "\n")
	if len(viewLines) != 21 {
		t.Fatalf("altura da View após resize = %d linhas, esperado 21", len(viewLines))
	}
	for i, line := range viewLines {
		if w := lipgloss.Width(line); w != 61 {
			t.Fatalf("linha %d da View tem largura %d, esperado 61", i, w)
		}
	}

	frame = m.renderFrame("X")
	lines = strings.Split(frame, "\n")
	row = -1
	col = -1
	for i, line := range lines {
		if idx := strings.Index(line, "X"); idx >= 0 {
			row = i
			col = lipgloss.Width(line[:idx])
			break
		}
	}
	if row != 10 || col != 30 {
		t.Fatalf("conteúdo após resize em (linha=%d, coluna=%d), esperado (10, 30)", row, col)
	}
}

func TestFormFitsSmallStandardTerminalWithVisibleBorder(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))
	m.width, m.height = 80, 24
	m.screen = screenList
	m, _ = press(t, m, "a")

	view := viewContent(m)
	lines := strings.Split(view, "\n")
	if len(lines) != 24 {
		t.Fatalf("altura da View = %d linhas, esperado 24", len(lines))
	}
	if !strings.Contains(lines[1], "╭") || !strings.HasSuffix(strings.TrimRight(lines[1], " "), "╮") {
		t.Fatalf("borda superior ausente na linha 1: %q", lines[1])
	}
	if !strings.Contains(lines[22], "╰") || !strings.HasSuffix(strings.TrimRight(lines[22], " "), "╯") {
		t.Fatalf("borda inferior ausente na linha 22: %q", lines[22])
	}
	for _, want := range []string{"Título", "Comprimento (1-256)", "Maiúsculas", "[x]", "esc cancela"} {
		if !strings.Contains(view, want) {
			t.Fatalf("formulário compacto deveria conter %q", want)
		}
	}
}

func TestFrameStaysInsideWindowWithOversizedContentAndTinyTerminal(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "vault.db"))
	m.width, m.height = 41, 15

	// Conteúdo maior que a área útil (linhas longas sem espaços e muitas
	// linhas) não pode empurrar nem quebrar a borda.
	content := strings.Repeat("A", 200) + "\n" + strings.Repeat("linha\n", 40)
	frame := m.renderFrame(content)
	lines := strings.Split(frame, "\n")
	if len(lines) != 15 {
		t.Fatalf("altura do frame com conteúdo excessivo = %d, esperado 15", len(lines))
	}
	for i, line := range lines {
		if w := lipgloss.Width(line); w != 41 {
			t.Fatalf("linha %d tem largura %d, esperado 41", i, w)
		}
	}
	if !strings.Contains(lines[1], "╭") || !strings.Contains(lines[13], "╰") {
		t.Fatalf("borda danificada com conteúdo excessivo: %q / %q", lines[1], lines[13])
	}

	// Terminal minúsculo: padding e margem se ajustam, sem estourar a janela.
	m.width, m.height = 12, 6
	frame = m.renderFrame("conteúdo grande demais para caber")
	lines = strings.Split(frame, "\n")
	if len(lines) != 6 {
		t.Fatalf("altura do frame em terminal minúsculo = %d, esperado 6", len(lines))
	}
	for i, line := range lines {
		if w := lipgloss.Width(line); w != 12 {
			t.Fatalf("linha %d em terminal minúsculo tem largura %d, esperado 12", i, w)
		}
	}
	joined := strings.Join(lines, "\n")
	for _, corner := range []string{"╭", "╮", "╰", "╯"} {
		if !strings.Contains(joined, corner) {
			t.Fatalf("canto %q ausente em terminal minúsculo: %q", corner, frame)
		}
	}
}

func TestFilterMatchesOnlyTitle(t *testing.T) {
	m := Model{
		entries: []vault.Entry{
			{ID: "1", Title: "Banco", Username: "alpha-user"},
			{ID: "2", Title: "E-mail", Username: "banco-user"},
		},
	}
	m.list.filter = "ban"
	vis := m.visibleEntries()
	if len(vis) != 1 || vis[0].ID != "1" {
		t.Fatalf("filtro deve casar apenas por título: %+v", vis)
	}
}
