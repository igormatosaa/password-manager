package ui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/igormatosaa/password-manager/internal/vault"
)

// openForm abre o formulário de nova entrada (entry == nil) ou de edição,
// lembrando a tela de origem para onde voltar ao salvar/cancelar.
func (m Model) openForm(entry *vault.Entry, from screen) (tea.Model, tea.Cmd) {
	if m.list.filterActive {
		m.list.filterActive = false
		m.list.filterInput.Blur()
	}

	m.form.returnTo = from
	m.form.id = ""
	m.form.createdAt = time.Time{}
	m.form.orig = vault.Entry{}
	m.form.confirmRotate = false
	m.form.focus = 0
	m.form.err = ""
	for i := range m.form.inputs {
		m.form.inputs[i].Blur()
		m.form.inputs[i].SetValue("")
	}

	def := vault.DefaultGeneration()
	m.form.inputs[fieldLength].SetValue(strconv.Itoa(def.Length))
	m.form.toggles = [4]bool{def.Upper, def.Lower, def.Digits, def.Symbols}

	if entry != nil {
		m.form.orig = *entry
		m.form.id = entry.ID
		m.form.createdAt = entry.CreatedAt
		m.form.inputs[fieldTitle].SetValue(entry.Title)
		m.form.inputs[fieldUsername].SetValue(entry.Username)
		m.form.inputs[fieldURL].SetValue(entry.URL)
		m.form.inputs[fieldNotes].SetValue(entry.Notes)
		if entry.Length > 0 {
			m.form.inputs[fieldLength].SetValue(strconv.Itoa(entry.Length))
		}
		m.form.toggles = [4]bool{entry.UseUpper, entry.UseLower, entry.UseDigits, entry.UseSymbols}
	}

	m.screen = screenForm
	m.busy = false
	m.busyLabel = ""
	m.clearStatus()

	cmd := m.form.inputs[0].Focus()
	return m, cmd
}

func formToggleIndex(field int) int {
	return field - fieldUpper
}

func (m Model) updateForm(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	if m.form.confirmRotate {
		switch key {
		case "y", "Y":
			return m.rotateFormEntry()
		case "n", "N", "esc":
			m.form.confirmRotate = false
			m.form.err = ""
			m.setStatus("rotação cancelada", statusInfo)
		}
		return m, nil
	}

	switch key {
	case "tab", "down":
		return m.focusFormField((m.form.focus + 1) % formFieldCount)
	case "shift+tab", "up":
		return m.focusFormField((m.form.focus - 1 + formFieldCount) % formFieldCount)

	case "esc":
		return m.cancelForm()

	case "ctrl+s":
		return m.submitForm()

	case "ctrl+r":
		// Rotação só existe na edição e exige confirmação.
		if m.form.id != "" {
			return m.requestRotation()
		}
		return m, nil
	}

	// Nas opções booleanas, espaço/enter alternam a caixa; setas
	// esquerda/direita também mudam de opção. Nos campos de texto,
	// esquerda/direita continuam movendo o cursor.
	if m.form.focus >= fieldUpper {
		switch key {
		case " ", "space", "enter":
			idx := formToggleIndex(m.form.focus)
			if idx >= 0 && idx < len(m.form.toggles) {
				m.form.toggles[idx] = !m.form.toggles[idx]
			}
		case "left":
			if m.form.focus > fieldUpper {
				return m.focusFormField(m.form.focus - 1)
			}
		case "right":
			if m.form.focus < fieldSymbols {
				return m.focusFormField(m.form.focus + 1)
			}
		}
		return m, nil
	}

	if key == "enter" {
		return m.submitForm()
	}

	var cmd tea.Cmd
	m.form.inputs[m.form.focus], cmd = m.form.inputs[m.form.focus].Update(msg)
	return m, cmd
}

func (m Model) focusFormField(idx int) (tea.Model, tea.Cmd) {
	if m.form.focus >= 0 && m.form.focus < formTextCount {
		m.form.inputs[m.form.focus].Blur()
	}
	m.form.focus = idx
	if idx >= 0 && idx < formTextCount {
		return m, m.form.inputs[idx].Focus()
	}
	return m, nil
}

// formGeneration monta os parâmetros de geração a partir dos campos atuais.
// Em edição preserva a versão original; a rotação é quem a incrementa.
func (m Model) formGeneration(length int) vault.Generation {
	version := vault.DefaultPasswordVersion
	if m.form.id != "" && m.form.orig.Version > 0 {
		version = m.form.orig.Version
	}
	return vault.Generation{
		Version: version,
		Length:  length,
		Upper:   m.form.toggles[formToggleIndex(fieldUpper)],
		Lower:   m.form.toggles[formToggleIndex(fieldLower)],
		Digits:  m.form.toggles[formToggleIndex(fieldDigits)],
		Symbols: m.form.toggles[formToggleIndex(fieldSymbols)],
	}
}

func (m Model) submitForm() (tea.Model, tea.Cmd) {
	title := strings.TrimSpace(m.form.inputs[fieldTitle].Value())
	username := m.form.inputs[fieldUsername].Value()
	url := m.form.inputs[fieldURL].Value()
	notes := m.form.inputs[fieldNotes].Value()

	length, err := strconv.Atoi(strings.TrimSpace(m.form.inputs[fieldLength].Value()))
	if err != nil {
		m.form.err = "comprimento inválido: use um número inteiro"
		return m, nil
	}
	g := m.formGeneration(length)
	if err := g.Validate(); err != nil {
		m.form.err = friendlyError(err)
		return m, nil
	}

	var e vault.Entry
	if m.form.id != "" {
		// Edição sem rotação preserva senha e versão originais. Alterar
		// comprimento/classes exigiria outra senha, então só é permitido junto
		// da rotação (ctrl+r, com confirmação).
		if length != m.form.orig.Length ||
			g.Upper != m.form.orig.UseUpper ||
			g.Lower != m.form.orig.UseLower ||
			g.Digits != m.form.orig.UseDigits ||
			g.Symbols != m.form.orig.UseSymbols {
			m.form.err = "para alterar comprimento ou classes, use ctrl+r para rotacionar a senha"
			return m, nil
		}
		e = m.form.orig
		e.Title = title
		e.Username = username
		e.URL = url
		e.Notes = notes
		e.UpdatedAt = time.Now().UTC()
		if err := e.Validate(); err != nil {
			m.form.err = friendlyError(err)
			return m, nil
		}
	} else {
		ne, err := vault.NewEntry(title, username, g)
		if err != nil {
			m.form.err = friendlyError(err)
			return m, nil
		}
		ne.URL = url
		ne.Notes = notes
		if err := ne.Validate(); err != nil {
			m.form.err = friendlyError(err)
			return m, nil
		}
		e = ne
	}

	m.form.err = ""
	m.form.confirmRotate = false
	m.busy = true
	m.busyLabel = "salvando entrada..."
	return m, saveEntryCmd(m.store, e)
}

// requestRotation valida os campos e pede confirmação antes de rotacionar a
// senha de uma entrada existente.
func (m Model) requestRotation() (tea.Model, tea.Cmd) {
	length, err := strconv.Atoi(strings.TrimSpace(m.form.inputs[fieldLength].Value()))
	if err != nil {
		m.form.err = "comprimento inválido: use um número inteiro"
		return m, nil
	}
	if strings.TrimSpace(m.form.inputs[fieldTitle].Value()) == "" {
		m.form.err = friendlyError(vault.ErrTitleRequired)
		return m, nil
	}
	if err := m.formGeneration(length).Validate(); err != nil {
		m.form.err = friendlyError(err)
		return m, nil
	}
	if m.form.orig.Version >= vault.MaxPasswordVersion {
		m.form.err = friendlyError(vault.ErrMaxPasswordVersion)
		return m, nil
	}

	m.form.err = ""
	m.form.confirmRotate = true
	m.clearStatus()
	return m, nil
}

// rotateFormEntry é chamada após a confirmação 'y': gera uma nova senha
// aleatória com os parâmetros atuais, incrementa a versão e persiste.
func (m Model) rotateFormEntry() (tea.Model, tea.Cmd) {
	length, err := strconv.Atoi(strings.TrimSpace(m.form.inputs[fieldLength].Value()))
	if err != nil {
		m.form.confirmRotate = false
		m.form.err = "comprimento inválido: use um número inteiro"
		return m, nil
	}

	e := m.form.orig
	e.Title = strings.TrimSpace(m.form.inputs[fieldTitle].Value())
	e.Username = m.form.inputs[fieldUsername].Value()
	e.URL = m.form.inputs[fieldURL].Value()
	e.Notes = m.form.inputs[fieldNotes].Value()
	g := m.formGeneration(length)
	e.Length = length
	e.UseUpper = g.Upper
	e.UseLower = g.Lower
	e.UseDigits = g.Digits
	e.UseSymbols = g.Symbols
	e.UpdatedAt = time.Now().UTC()

	rotated, err := vault.RotatePassword(e)
	if err != nil {
		m.form.confirmRotate = false
		m.form.err = friendlyError(err)
		return m, nil
	}

	m.form.err = ""
	m.form.confirmRotate = false
	m.busy = true
	m.busyLabel = "rotacionando senha..."
	return m, rotateEntryCmd(m.store, rotated)
}

func (m Model) cancelForm() (tea.Model, tea.Cmd) {
	from := m.form.returnTo
	m.clearForm()
	if from == screenDetail && m.detail.entry.ID != "" {
		m.screen = screenDetail
	} else {
		m.screen = screenList
	}
	m.setStatus("edição cancelada", statusInfo)
	return m, nil
}

// clearForm limpa os campos do formulário, os parâmetros de geração e a cópia
// local da entrada original (incluindo a senha atual em edição).
func (m *Model) clearForm() {
	for i := range m.form.inputs {
		m.form.inputs[i].SetValue("")
		m.form.inputs[i].Blur()
	}
	m.form.toggles = [4]bool{}
	m.form.id = ""
	m.form.createdAt = time.Time{}
	m.form.orig = vault.Entry{}
	m.form.focus = 0
	m.form.err = ""
	m.form.confirmRotate = false
}

func (m *Model) clearFormInputs() {
	m.clearForm()
}

func checkbox(on bool) string {
	if on {
		return "[x]"
	}
	return "[ ]"
}

// toggleCellWidth é a largura fixa de uma opção booleana (prefixo + caixa +
// rótulo, usando o maior rótulo: "Maiúsculas"/"Minúsculas").
const toggleCellWidth = 16 // "  [x] " (6) + 10

// toggleRowWidth é a largura das duas colunas de opções booleanas na mesma
// linha. Serve de piso para a largura do bloco centralizado do formulário.
const toggleRowWidth = 2*toggleCellWidth + 3

// toggleCell renderiza uma opção booleana com largura fixa para que as duas
// colunas permaneçam alinhadas quando o formulário é centralizado.
func (m Model) toggleCell(field int) string {
	idx := formToggleIndex(field)
	marker := "  "
	if m.form.focus == field {
		marker = "▸ "
	}
	text := marker + checkbox(m.form.toggles[idx]) + " " + formLabels[field]
	if pad := toggleCellWidth - lipgloss.Width(text); pad > 0 {
		text += strings.Repeat(" ", pad)
	}
	if m.form.focus == field {
		return fieldLabelStyle.Render(text)
	}
	return labelStyle.Render(text)
}

func (m Model) toggleRow(left, right int) string {
	return m.toggleCell(left) + "   " + m.toggleCell(right)
}

func (m Model) viewForm() string {
	var b strings.Builder

	heading := "Nova entrada"
	if m.form.id != "" {
		heading = fmt.Sprintf("Editar entrada — versão %d", m.form.orig.Version)
	}
	b.WriteString(titleStyle.Render(heading) + "\n\n")

	// Rótulos e campos formam um bloco de largura fixa, centralizado pela
	// moldura. O rótulo começa na mesma coluna que o texto do campo, então o
	// conjunto fica alinhado e visualmente centralizado.
	width := m.fieldBlockWidth()
	body := make([]string, 0, formTextCount*2+2)
	for i := 0; i < formTextCount; i++ {
		if i == m.form.focus {
			body = append(body, padLine(fieldLabelStyle.Render("▸ "+formLabels[i]), width, lipgloss.Left))
		} else {
			body = append(body, padLine(labelStyle.Render("  "+formLabels[i]), width, lipgloss.Left))
		}
		body = append(body, padLine(m.form.inputs[i].View()+"  ", width, lipgloss.Left))
	}

	// Em terminais estreitos as duas colunas de opções não cabem: cada opção
	// ocupa uma linha própria para não estourar o bloco.
	if width >= toggleRowWidth {
		body = append(body, padLine(m.toggleRow(fieldUpper, fieldLower), width, lipgloss.Center))
		body = append(body, padLine(m.toggleRow(fieldDigits, fieldSymbols), width, lipgloss.Center))
	} else {
		for _, field := range []int{fieldUpper, fieldLower, fieldDigits, fieldSymbols} {
			body = append(body, padLine(m.toggleCell(field), width, lipgloss.Center))
		}
	}
	b.WriteString(strings.Join(body, "\n") + "\n")

	if m.form.confirmRotate {
		b.WriteString(dangerStyle.Render("Rotacionar a senha?") + "\n")
		b.WriteString(helpStyle.Render(fmt.Sprintf(
			"Nova senha aleatória; versão %d → %d.", m.form.orig.Version, m.form.orig.Version+1,
		)) + "\n")
		b.WriteString(helpStyle.Render("y confirmar • n/esc cancelar") + "\n")
		if m.form.err != "" {
			b.WriteString(errorStyle.Render(m.form.err) + "\n")
		}
		return b.String()
	}

	if m.form.err != "" {
		b.WriteString(errorStyle.Render(m.form.err) + "\n")
	}
	if st := m.statusView(); st != "" {
		b.WriteString(st + "\n")
	}
	b.WriteString(helpStyle.Render("↑/↓ ou tab navegar • espaço/enter alterna • enter/ctrl+s salva") + "\n")
	if m.form.id != "" {
		b.WriteString(helpStyle.Render("ctrl+r rotacionar senha (com confirmação) • esc cancela"))
	} else {
		b.WriteString(helpStyle.Render("esc cancela"))
	}
	return b.String()
}
