package ui

import (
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
	m.form.focus = 0
	m.form.err = ""
	for i := range m.form.inputs {
		m.form.inputs[i].Blur()
		m.form.inputs[i].SetValue("")
	}

	def := vault.DefaultGeneration()
	m.form.inputs[fieldLength].SetValue(strconv.Itoa(def.Length))
	m.form.inputs[fieldVersion].SetValue(strconv.Itoa(def.Version))
	m.form.toggles = [4]bool{def.Upper, def.Lower, def.Digits, def.Symbols}

	if entry != nil {
		m.form.id = entry.ID
		m.form.createdAt = entry.CreatedAt
		m.form.inputs[fieldTitle].SetValue(entry.Title)
		m.form.inputs[fieldUsername].SetValue(entry.Username)
		m.form.inputs[fieldURL].SetValue(entry.URL)
		m.form.inputs[fieldNotes].SetValue(entry.Notes)
		if entry.Length > 0 {
			m.form.inputs[fieldLength].SetValue(strconv.Itoa(entry.Length))
		}
		if entry.Version > 0 {
			m.form.inputs[fieldVersion].SetValue(strconv.Itoa(entry.Version))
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
	switch key {
	case "tab":
		return m.focusFormField((m.form.focus + 1) % formFieldCount)
	case "shift+tab":
		return m.focusFormField((m.form.focus - 1 + formFieldCount) % formFieldCount)

	case "esc":
		return m.cancelForm()

	case "ctrl+s":
		return m.submitForm()
	}

	// Nas opções booleanas, espaço/enter alternam a caixa; os demais textos não
	// alteram o valor.
	if m.form.focus >= fieldUpper {
		if key == " " || key == "space" || key == "enter" {
			idx := formToggleIndex(m.form.focus)
			if idx >= 0 && idx < len(m.form.toggles) {
				m.form.toggles[idx] = !m.form.toggles[idx]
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
	version, err := strconv.Atoi(strings.TrimSpace(m.form.inputs[fieldVersion].Value()))
	if err != nil {
		m.form.err = "versão inválida: use um número inteiro"
		return m, nil
	}

	g := vault.Generation{
		Version: version,
		Length:  length,
		Upper:   m.form.toggles[formToggleIndex(fieldUpper)],
		Lower:   m.form.toggles[formToggleIndex(fieldLower)],
		Digits:  m.form.toggles[formToggleIndex(fieldDigits)],
		Symbols: m.form.toggles[formToggleIndex(fieldSymbols)],
	}

	var e vault.Entry
	if m.form.id != "" {
		e = vault.Entry{
			ID:         m.form.id,
			Title:      title,
			Username:   username,
			URL:        url,
			Notes:      notes,
			Version:    g.Version,
			Length:     g.Length,
			UseUpper:   g.Upper,
			UseLower:   g.Lower,
			UseDigits:  g.Digits,
			UseSymbols: g.Symbols,
			CreatedAt:  m.form.createdAt,
			UpdatedAt:  time.Now().UTC(),
		}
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
	m.busy = true
	m.busyLabel = "salvando entrada..."
	return m, saveEntryCmd(m.store, e)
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

// clearForm limpa os campos do formulário e os parâmetros de geração.
func (m *Model) clearForm() {
	for i := range m.form.inputs {
		m.form.inputs[i].SetValue("")
		m.form.inputs[i].Blur()
	}
	m.form.toggles = [4]bool{}
	m.form.id = ""
	m.form.createdAt = time.Time{}
	m.form.focus = 0
	m.form.err = ""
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

func (m Model) viewForm() string {
	var b strings.Builder

	heading := "Nova entrada"
	if m.form.id != "" {
		heading = "Editar entrada"
	}
	b.WriteString(titleStyle.Render(heading) + "\n")

	for i := 0; i < formTextCount; i++ {
		if i == m.form.focus {
			b.WriteString(fieldLabelStyle.Render("▸ "+formLabels[i]) + "\n")
		} else {
			b.WriteString(labelStyle.Render("  "+formLabels[i]) + "\n")
		}
		b.WriteString("  " + m.form.inputs[i].View() + "\n")
	}

	b.WriteString(m.toggleCell(fieldUpper) + "   " + m.toggleCell(fieldLower) + "\n")
	b.WriteString(m.toggleCell(fieldDigits) + "   " + m.toggleCell(fieldSymbols) + "\n")

	b.WriteString(helpStyle.Render("senha derivada da master password + parâmetros") + "\n")
	if m.form.err != "" {
		b.WriteString(errorStyle.Render(m.form.err) + "\n")
	}
	if st := m.statusView(); st != "" {
		b.WriteString(st + "\n")
	}
	b.WriteString(helpStyle.Render(
		"tab navegar • espaço/enter alterna • enter/ctrl+s salva • esc cancela",
	))
	return b.String()
}
