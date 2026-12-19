package ui

import (
	"errors"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/crypto"
	"github.com/igormatosaa/password-manager/internal/storage"
	"github.com/igormatosaa/password-manager/internal/vault"
)

// Resultados das operações assíncronas executadas em tea.Cmd. A derivação
// Argon2id e todo acesso ao SQLite acontecem fora do Update, para não travar a
// TUI. Nenhuma mensagem de erro carrega senha ou conteúdo descriptografado.
type authDoneMsg struct {
	store    *storage.Store
	entries  []vault.Entry
	creating bool
	err      error
}

type entriesReloadedMsg struct {
	entries []vault.Entry
	err     error
}

type entrySavedMsg struct {
	entry vault.Entry
	err   error
}

type entryRotatedMsg struct {
	entry vault.Entry
	err   error
}

type entryDeletedMsg struct {
	id  string
	err error
}

var errStoreUnavailable = errors.New("cofre não está aberto")

// authCmd abre o banco e inicializa (primeiro uso) ou desbloqueia o cofre,
// derivando a chave mestra com Argon2id. Em seguida carrega as entradas.
//
// O slice password é consumido e zerado ao final da operação.
func authCmd(path string, password []byte, creating bool) tea.Cmd {
	return func() tea.Msg {
		defer zeroBytes(password)

		st, err := storage.Open(path)
		if err != nil {
			return authDoneMsg{creating: creating, err: err}
		}

		if creating {
			err = st.Initialize(password)
		} else {
			err = st.Unlock(password)
		}
		if err != nil {
			_ = st.Close()
			return authDoneMsg{creating: creating, err: err}
		}

		entries, err := st.ListEntries()
		if err != nil {
			_ = st.Close()
			return authDoneMsg{creating: creating, err: err}
		}
		return authDoneMsg{store: st, entries: entries, creating: creating}
	}
}

func reloadEntriesCmd(st *storage.Store) tea.Cmd {
	return func() tea.Msg {
		if st == nil {
			return entriesReloadedMsg{err: errStoreUnavailable}
		}
		entries, err := st.ListEntries()
		return entriesReloadedMsg{entries: entries, err: err}
	}
}

func saveEntryCmd(st *storage.Store, e vault.Entry) tea.Cmd {
	return func() tea.Msg {
		if st == nil {
			return entrySavedMsg{entry: e, err: errStoreUnavailable}
		}
		err := st.SaveEntry(e)
		return entrySavedMsg{entry: e, err: err}
	}
}

func rotateEntryCmd(st *storage.Store, e vault.Entry) tea.Cmd {
	return func() tea.Msg {
		if st == nil {
			return entryRotatedMsg{entry: e, err: errStoreUnavailable}
		}
		return entryRotatedMsg{entry: e, err: st.SaveEntry(e)}
	}
}

func deleteEntryCmd(st *storage.Store, id string) tea.Cmd {
	return func() tea.Msg {
		if st == nil {
			return entryDeletedMsg{id: id, err: errStoreUnavailable}
		}
		return entryDeletedMsg{id: id, err: st.DeleteEntry(id)}
	}
}

// quitCmd executa a saída limpa: se havia uma senha copiada ainda dentro da
// janela de limpeza, limpa o clipboard apenas se o conteúdo ainda for o mesmo;
// zera a chave mestra (Store.Close -> Lock) e fecha a conexão SQLite; só então
// envia tea.QuitMsg.
func quitCmd(h *storeHandle, pendingClipboard []byte) tea.Cmd {
	return func() tea.Msg {
		if len(pendingClipboard) > 0 {
			_, _ = clearClipboardIfSame(pendingClipboard)
		}
		zeroBytes(pendingClipboard)
		if h != nil {
			_ = h.close()
		}
		return tea.QuitMsg{}
	}
}

// friendlyError traduz erros de domínio para mensagens curtas de interface,
// sem jamais incluir o valor de campos sensíveis.
func friendlyError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, storage.ErrInvalidPassword):
		return "master password incorreta"
	case errors.Is(err, crypto.ErrEmptySecret):
		return "a master password não pode ser vazia"
	case errors.Is(err, storage.ErrNotInitialized):
		return "cofre ainda não foi inicializado"
	case errors.Is(err, storage.ErrAlreadyInitialized):
		return "cofre já existe — reinicie para desbloquear"
	case errors.Is(err, storage.ErrUnsupportedSchema):
		return "versão de schema do banco não suportada"
	case errors.Is(err, storage.ErrCorruptData),
		errors.Is(err, crypto.ErrDecrypt),
		errors.Is(err, vault.ErrUnsupportedVersion):
		return "dados do cofre corrompidos ou adulterados"
	case errors.Is(err, storage.ErrLocked):
		return "cofre bloqueado"
	case errors.Is(err, vault.ErrTitleRequired):
		return "o título da entrada é obrigatório"
	case errors.Is(err, vault.ErrFieldTooLong):
		// A mensagem do domínio contém apenas nome do campo e contagem.
		return err.Error()
	case errors.Is(err, vault.ErrInvalidGeneration), errors.Is(err, crypto.ErrInvalidPolicy):
		// Mensagens contêm apenas limites numéricos, nunca segredos.
		return err.Error()
	case errors.Is(err, vault.ErrPasswordRequired):
		return "a senha da entrada é obrigatória"
	case errors.Is(err, vault.ErrInvalidPassword), errors.Is(err, vault.ErrMaxPasswordVersion):
		// Mensagens contêm apenas comprimento/limites, nunca o valor da senha.
		return err.Error()
	case errors.Is(err, vault.ErrEntryNotFound):
		return "entrada não encontrada"
	case errors.Is(err, crypto.ErrInvalidKDFParams):
		return "parâmetros KDF inválidos no cofre"
	case errors.Is(err, errStoreUnavailable):
		return err.Error()
	default:
		return err.Error()
	}
}
