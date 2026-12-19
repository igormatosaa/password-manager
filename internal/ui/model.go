// Package ui implementa a interface de terminal (TUI) do pwm.
//
// A arquitetura segue o modelo Elm do Bubble Tea: Model guarda o estado,
// Update devolve o novo estado e um Cmd, e View apenas renderiza. Toda operação
// de criptografia (Argon2id/AES-GCM) e de SQLite roda dentro de tea.Cmd, para
// não bloquear o loop de eventos da interface.
package ui

import (
	"errors"
	"fmt"
	"os"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/igormatosaa/password-manager/internal/storage"
	"github.com/igormatosaa/password-manager/internal/vault"
)

// Geometria da moldura: a borda fica a screenMargin células das bordas do
// terminal; boxPad* é o respiro interno entre a borda e o conteúdo.
const (
	screenMargin  = 1
	boxBorderSize = 1
	boxPadH       = 3
	boxPadV       = 1
	// maxInputWidth limita a largura visual dos campos de texto. Sem o teto o
	// input ocuparia toda a área útil e ficaria colado à esquerda; com ele a
	// linha do campo fica mais curta e é centralizada pela moldura.
	maxInputWidth = 40
)

type screen int

const (
	screenFatal screen = iota
	screenLogin
	screenList
	screenDetail
	screenForm
)

type statusKind int

const (
	statusInfo statusKind = iota
	statusSuccess
	statusError
)

type loginState struct {
	password textinput.Model
	confirm  textinput.Model
	focus    int
	reveal   bool
	err      string
}

type listState struct {
	filter       string
	filterInput  textinput.Model
	filterActive bool
	cursor       int
	offset       int
	reveal       bool
}

type detailState struct {
	entry  vault.Entry
	reveal bool
}

const (
	fieldTitle = iota
	fieldUsername
	fieldURL
	fieldNotes
	fieldLength
	fieldUpper
	fieldLower
	fieldDigits
	fieldSymbols
	formFieldCount

	// formTextCount é a quantidade de campos de texto (os primeiros do
	// formulário); os demais são opções booleanas navegadas por foco.
	formTextCount = fieldUpper
)

var formLabels = [formFieldCount]string{
	"Título",
	"Usuário",
	"URL",
	"Notas",
	"Comprimento (1-256)",
	"Maiúsculas",
	"Minúsculas",
	"Dígitos",
	"Símbolos",
}

type formState struct {
	returnTo      screen
	id            string
	createdAt     time.Time
	orig          vault.Entry
	inputs        [formTextCount]textinput.Model
	toggles       [4]bool
	focus         int
	err           string
	confirmRotate bool
}

// Model é o modelo raiz da TUI.
type Model struct {
	path     string
	pathErr  error
	creating bool
	screen   screen

	store   *storage.Store
	entries []vault.Entry
	holder  *storeHandle

	width  int
	height int

	login  loginState
	list   listState
	detail detailState
	form   formState

	busy      bool
	busyLabel string

	status     string
	statusKind statusKind

	deleting     bool
	deleteTarget vault.Entry

	clipSeq        uint64
	clipExpected   []byte
	clipClearDelay time.Duration

	quitting bool
	focusCmd tea.Cmd
}

// New cria o modelo raiz apontando para o cofre em vaultPath. Se vaultPath
// estiver vazio, usa o caminho padrão (<os.UserConfigDir()>/pwm/vault.db).
//
// A existência do arquivo é verificada antes de abrir o banco: se ainda não
// existe, o login entra em modo de criação (master password + confirmação); se
// já existe, pede a master password para desbloquear.
func New(vaultPath string) Model {
	m := Model{
		path:           vaultPath,
		width:          80,
		height:         24,
		clipClearDelay: defaultClipboardClearAfter,
		holder:         &storeHandle{},
	}

	if m.path == "" {
		p, err := storage.DefaultPath()
		if err != nil {
			m.pathErr = fmt.Errorf("descobrir caminho padrão do cofre: %w", err)
		} else {
			m.path = p
		}
	}

	if m.pathErr == nil {
		info, err := os.Stat(m.path)
		switch {
		case err == nil:
			if info.IsDir() {
				m.pathErr = fmt.Errorf("o caminho do cofre é um diretório: %s", m.path)
			} else {
				m.creating = false
			}
		case errors.Is(err, os.ErrNotExist):
			m.creating = true
		default:
			m.pathErr = fmt.Errorf("verificar arquivo do cofre: %w", err)
		}
	}

	m.login.password = newInput("master password", maxPasswordLen, true)
	m.login.confirm = newInput("repita a master password", maxPasswordLen, true)
	m.list.filterInput = newInput("filtrar por título...", vault.MaxTitleLen, false)

	limits := [formTextCount]int{
		vault.MaxTitleLen,
		vault.MaxUsernameLen,
		vault.MaxURLLen,
		vault.MaxNotesLen,
		3, // comprimento máximo 256
	}
	placeholders := [formTextCount]string{
		"ex: Banco",
		"usuário ou e-mail",
		"https://...",
		"notas",
		"16",
	}
	for i := 0; i < formTextCount; i++ {
		m.form.inputs[i] = newInput(placeholders[i], limits[i], false)
	}

	m.resizeInputs()

	if m.pathErr != nil {
		m.screen = screenFatal
	} else {
		m.screen = screenLogin
		m.focusCmd = m.login.password.Focus()
	}
	return m
}

// boxPadding devolve o padding interno efetivo da moldura. Em terminais muito
// estreitos o respiro horizontal/vertical é reduzido para a borda continuar
// cabendo na janela.
func boxPadding(w, h int) (padH, padV int) {
	padH, padV = boxPadH, boxPadV
	for padH > 0 && w < 2*(screenMargin+boxBorderSize+padH)+1 {
		padH--
	}
	for padV > 0 && h < 2*(screenMargin+boxBorderSize+padV)+1 {
		padV--
	}
	return padH, padV
}

// boxLayout devolve as dimensões externas da caixa (incluindo borda) e da
// área útil interna (onde o conteúdo é centralizado) para o tamanho atual do
// terminal. A borda acompanha a janela, ficando a uma célula das bordas.
func (m Model) boxLayout() (outerW, outerH, innerW, innerH int) {
	w, h := m.width, m.height
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}

	padH, padV := boxPadding(w, h)

	marginX, marginY := screenMargin, screenMargin
	if w < 2*marginX+2*boxBorderSize+2*padH+1 {
		marginX = 0
	}
	if h < 2*marginY+2*boxBorderSize+2*padV+1 {
		marginY = 0
	}

	outerW = w - 2*marginX
	outerH = h - 2*marginY
	innerW = outerW - 2*boxBorderSize - 2*padH
	innerH = outerH - 2*boxBorderSize - 2*padV
	if innerW < 1 {
		innerW = 1
	}
	if innerH < 1 {
		innerH = 1
	}
	return outerW, outerH, innerW, innerH
}

// inputWidth é a largura útil dos campos de texto dentro da caixa. O
// textinput ocupa um pouco mais que Width() (cursor/padding) e a linha ainda
// reserva o prompt ("> ") e um respiro simétrico à direita; por isso a área
// útil desconta 5 colunas. maxInputWidth mantém o campo curto e centralizado.
func (m Model) inputWidth() int {
	_, _, innerW, _ := m.boxLayout()
	w := innerW - 5
	if w > maxInputWidth {
		w = maxInputWidth
	}
	if w < 1 {
		w = 1
	}
	return w
}

// fieldBlockWidth é a largura do bloco que agrupa rótulos e campos. Todas as
// linhas do bloco recebem essa mesma largura; assim a moldura centraliza o
// conjunto (rótulos alinhados sobre os campos) em vez de centralizar cada
// linha isoladamente.
func (m Model) fieldBlockWidth() int {
	w := m.inputWidth() + 5 // "> " + campo (Width+1) + respiro à direita
	if w < toggleRowWidth {
		w = toggleRowWidth
	}
	if _, _, innerW, _ := m.boxLayout(); w > innerW {
		w = innerW
	}
	if w < 1 {
		w = 1
	}
	return w
}

// padLine completa uma linha até width, alinhando o conteúdo conforme align.
// É o que permite montar um bloco de largura fixa que a moldura centraliza
// como um todo.
func padLine(line string, width int, align lipgloss.Position) string {
	if width <= 0 || lipgloss.Width(line) >= width {
		return line
	}
	return lipgloss.NewStyle().
		Width(width).
		MaxWidth(width).
		Align(align, lipgloss.Top).
		Render(line)
}

// filterInputWidth reserva também o rótulo "Filtro: " exibido na mesma linha
// e aplica o mesmo teto de largura para centralizar o campo.
func (m Model) filterInputWidth() int {
	_, _, innerW, _ := m.boxLayout()
	w := innerW - 11
	if w > maxInputWidth {
		w = maxInputWidth
	}
	if w < 1 {
		w = 1
	}
	return w
}

func (m *Model) resizeInputs() {
	w := m.inputWidth()
	m.login.password.SetWidth(w)
	m.login.confirm.SetWidth(w)
	m.list.filterInput.SetWidth(m.filterInputWidth())
	for i := range m.form.inputs {
		m.form.inputs[i].SetWidth(w)
	}
}

func (m *Model) setStatus(text string, kind statusKind) {
	m.status = text
	m.statusKind = kind
}

func (m *Model) clearStatus() {
	m.status = ""
	m.statusKind = statusInfo
}

func (m Model) statusView() string {
	switch {
	case m.busy:
		if m.busyLabel != "" {
			return statusStyle.Render(m.busyLabel)
		}
		return statusStyle.Render("processando...")
	case m.status == "":
		return ""
	case m.statusKind == statusSuccess:
		return successStyle.Render(m.status)
	case m.statusKind == statusError:
		return errorStyle.Render(m.status)
	default:
		return statusStyle.Render(m.status)
	}
}

// Init implementa tea.Model.
func (m Model) Init() tea.Cmd {
	if m.screen == screenFatal {
		return nil
	}
	return m.focusCmd
}

// Update implementa tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeInputs()
		return m, nil

	case clipboardCopiedMsg:
		return m.handleClipboardCopied(msg)
	case clipboardClearTickMsg:
		return m.handleClipboardTick(msg)
	case clipboardClearedMsg:
		return m.handleClipboardCleared(msg)

	case authDoneMsg:
		return m.handleAuthDone(msg)
	case entriesReloadedMsg:
		return m.handleEntriesReloaded(msg)
	case entrySavedMsg:
		return m.handleEntrySaved(msg)
	case entryRotatedMsg:
		return m.handleEntryRotated(msg)
	case entryDeletedMsg:
		return m.handleEntryDeleted(msg)

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}

	return m.routeInputMsg(msg)
}

func (m Model) routeInputMsg(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.busy || m.quitting {
		return m, nil
	}
	var cmd tea.Cmd
	switch m.screen {
	case screenLogin:
		if m.creating && m.login.focus == 1 {
			m.login.confirm, cmd = m.login.confirm.Update(msg)
		} else {
			m.login.password, cmd = m.login.password.Update(msg)
		}
	case screenList:
		if m.list.filterActive {
			m.list.filterInput, cmd = m.list.filterInput.Update(msg)
			if v := m.list.filterInput.Value(); v != m.list.filter {
				m.list.filter = v
				m.list.cursor = 0
				m.list.offset = 0
			}
		}
	case screenForm:
		if m.form.focus < formTextCount {
			m.form.inputs[m.form.focus], cmd = m.form.inputs[m.form.focus].Update(msg)
		}
	}
	return m, cmd
}

func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.quitting {
		return m, nil
	}
	key := msg.String()
	if key == "ctrl+c" {
		return m.quit()
	}
	if m.busy {
		return m, nil
	}
	if m.deleting {
		return m.updateDeleteConfirm(msg)
	}

	switch m.screen {
	case screenFatal:
		if key == "q" || key == "esc" {
			return m.quit()
		}
	case screenLogin:
		return m.updateLogin(msg)
	case screenList:
		return m.updateList(msg)
	case screenDetail:
		return m.updateDetail(msg)
	case screenForm:
		return m.updateForm(msg)
	}
	return m, nil
}

func (m Model) handleAuthDone(msg authDoneMsg) (tea.Model, tea.Cmd) {
	m.busy = false
	m.busyLabel = ""

	if m.quitting {
		if msg.store != nil {
			_ = msg.store.Close()
		}
		return m, nil
	}

	if msg.err != nil {
		m.login.err = friendlyError(msg.err)
		m.login.password.SetValue("")
		m.login.confirm.SetValue("")
		m.login.password.Blur()
		m.login.confirm.Blur()
		cmd := m.setLoginFocus(0)
		return m, cmd
	}

	if m.login.password.Focused() {
		m.login.password.Blur()
	}
	m.login.confirm.Blur()
	m.login.password.SetValue("")
	m.login.confirm.SetValue("")
	m.login.err = ""
	m.login.reveal = false
	applyEcho(&m.login.password, false)
	applyEcho(&m.login.confirm, false)

	m.store = msg.store
	m.holder.set(msg.store)
	m.entries = msg.entries
	m.screen = screenList
	m.resetList()
	m.clearStatus()
	m.detail = detailState{}
	m.deleting = false
	m.deleteTarget = vault.Entry{}

	if msg.creating {
		m.setStatus("cofre criado e desbloqueado — "+entryCountLabel(len(m.entries)), statusSuccess)
	} else {
		m.setStatus("cofre desbloqueado — "+entryCountLabel(len(m.entries)), statusSuccess)
	}
	return m, nil
}

func (m Model) handleEntriesReloaded(msg entriesReloadedMsg) (tea.Model, tea.Cmd) {
	m.busy = false
	m.busyLabel = ""
	if msg.err != nil {
		m.setStatus(friendlyError(msg.err), statusError)
		return m, nil
	}
	m.entries = msg.entries
	m.clampList()
	m.setStatus("lista atualizada — "+entryCountLabel(len(m.entries)), statusSuccess)
	return m, nil
}

func (m Model) handleEntrySaved(msg entrySavedMsg) (tea.Model, tea.Cmd) {
	m.busy = false
	m.busyLabel = ""
	if m.quitting {
		return m, nil
	}
	if msg.err != nil {
		if m.screen == screenForm {
			m.form.err = friendlyError(msg.err)
		} else {
			m.setStatus(friendlyError(msg.err), statusError)
		}
		return m, nil
	}

	m.entries = upsertEntry(m.entries, msg.entry)
	from := m.form.returnTo
	fromDetail := m.screen == screenForm && from == screenDetail && m.detail.entry.ID == msg.entry.ID
	m.clearForm()
	m.setStatus("entrada salva", statusSuccess)
	if fromDetail {
		m.detail.entry = msg.entry
		m.screen = screenDetail
		return m, nil
	}
	m.screen = screenList
	m.selectEntry(msg.entry.ID)
	return m, nil
}

func (m Model) handleEntryRotated(msg entryRotatedMsg) (tea.Model, tea.Cmd) {
	m.busy = false
	m.busyLabel = ""
	if m.quitting {
		return m, nil
	}
	if msg.err != nil {
		if m.screen == screenForm {
			m.form.confirmRotate = false
			m.form.err = friendlyError(msg.err)
		} else {
			m.setStatus(friendlyError(msg.err), statusError)
		}
		return m, nil
	}

	m.entries = upsertEntry(m.entries, msg.entry)
	if m.screen == screenForm {
		from := m.form.returnTo
		fromDetail := from == screenDetail && m.detail.entry.ID == msg.entry.ID
		m.clearForm()
		m.setStatus(fmt.Sprintf("senha rotacionada — versão %d", msg.entry.Version), statusSuccess)
		if fromDetail {
			m.detail.entry = msg.entry
			m.screen = screenDetail
			return m, nil
		}
		m.screen = screenList
		m.selectEntry(msg.entry.ID)
		return m, nil
	}
	if m.screen == screenDetail && m.detail.entry.ID == msg.entry.ID {
		m.detail.entry = msg.entry
	}
	m.setStatus(fmt.Sprintf("senha rotacionada — versão %d", msg.entry.Version), statusSuccess)
	return m, nil
}

func (m Model) handleEntryDeleted(msg entryDeletedMsg) (tea.Model, tea.Cmd) {
	m.busy = false
	m.busyLabel = ""
	m.deleting = false
	m.deleteTarget = vault.Entry{}
	if m.quitting {
		return m, nil
	}

	if msg.err != nil {
		m.setStatus(friendlyError(msg.err), statusError)
		return m, nil
	}

	m.entries = removeEntryByID(m.entries, msg.id)
	if m.screen == screenDetail && m.detail.entry.ID == msg.id {
		m.screen = screenList
		m.detail = detailState{}
	}
	m.clampList()
	m.setStatus("entrada excluída", statusSuccess)
	return m, nil
}

func (m Model) updateDeleteConfirm(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q":
		return m.quit()
	case "y", "Y":
		m.busy = true
		m.busyLabel = "excluindo entrada..."
		return m, deleteEntryCmd(m.store, m.deleteTarget.ID)
	case "n", "N", "esc":
		m.deleting = false
		m.deleteTarget = vault.Entry{}
		m.setStatus("exclusão cancelada", statusInfo)
	}
	return m, nil
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	m.quitting = true
	m.busy = false

	// Limpa valores sensíveis ainda digitados nos campos e referências a
	// entradas descriptografadas (senhas incluídas) mantidas em memória.
	m.login.password.SetValue("")
	m.login.confirm.SetValue("")
	m.login.password.Blur()
	m.login.confirm.Blur()
	m.list.filterInput.SetValue("")
	m.list.filterInput.Blur()
	m.clearFormInputs()
	m.entries = nil
	m.detail = detailState{}
	m.deleting = false
	m.deleteTarget = vault.Entry{}

	pendingClipboard := m.clipExpected
	m.clipExpected = nil
	m.clipSeq++

	m.store = nil
	return m, quitCmd(m.holder, pendingClipboard)
}

// View implementa tea.Model.
func (m Model) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	var content string
	switch m.screen {
	case screenFatal:
		content = m.viewFatal()
	case screenLogin:
		content = m.viewLogin()
	case screenList:
		content = m.viewList()
	case screenDetail:
		content = m.viewDetail()
	case screenForm:
		content = m.viewForm()
	}

	v := tea.NewView(m.renderFrame(content))
	v.AltScreen = true
	return v
}

// renderFrame centraliza o conteúdo na área útil da caixa e posiciona a caixa
// no centro do terminal. As dimensões vêm de m.width/m.height (atualizadas por
// tea.WindowSizeMsg), então a moldura acompanha redimensionamentos.
func (m Model) renderFrame(content string) string {
	_, _, innerW, innerH := m.boxLayout()

	w, h := m.width, m.height
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}
	padH, padV := boxPadding(w, h)

	// Wrap + alinhamento horizontal/vertical na área útil. MaxWidth/MaxHeight
	// garantem que, mesmo com conteúdo maior que a janela, a borda continue
	// visível e dentro do terminal.
	inner := lipgloss.NewStyle().
		Width(innerW).
		Height(innerH).
		MaxWidth(innerW).
		MaxHeight(innerH).
		Align(lipgloss.Center, lipgloss.Center).
		Render(content)

	box := boxStyle.Padding(padV, padH).Render(inner)
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewFatal() string {
	var b []string
	b = append(b, titleStyle.Render("pwm — cofre local"))
	b = append(b, "")
	b = append(b, errorStyle.Render("não foi possível preparar o cofre"))
	if m.pathErr != nil {
		b = append(b, m.pathErr.Error())
	}
	if m.path != "" {
		b = append(b, labelStyle.Render("Caminho: ")+m.path)
	}
	b = append(b, "")
	b = append(b, helpStyle.Render("ctrl+c / q sair"))
	return joinLines(b)
}

func joinLines(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}
