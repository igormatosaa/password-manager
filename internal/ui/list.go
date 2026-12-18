package ui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/vault"
)

func (m *Model) resetList() {
	m.list.filter = ""
	m.list.filterInput.SetValue("")
	m.list.filterActive = false
	m.list.filterInput.Blur()
	m.list.cursor = 0
	m.list.offset = 0
	m.list.reveal = false
}

func (m Model) visibleEntries() []vault.Entry {
	q := strings.ToLower(strings.TrimSpace(m.list.filter))
	if q == "" {
		return m.entries
	}
	out := make([]vault.Entry, 0, len(m.entries))
	for _, e := range m.entries {
		if strings.Contains(strings.ToLower(e.Title), q) {
			out = append(out, e)
		}
	}
	return out
}

func (m Model) selectedEntry() (vault.Entry, bool) {
	vis := m.visibleEntries()
	if m.list.cursor < 0 || m.list.cursor >= len(vis) {
		return vault.Entry{}, false
	}
	return vis[m.list.cursor], true
}

func (m Model) listPageSize() int {
	// 4 linhas fixas do topo + indicador de página + linha em branco +
	// status (2 linhas) + ajuda (2 linhas) = 10 linhas de moldura.
	_, _, _, innerH := m.boxLayout()
	rows := innerH - 10
	if rows < 1 {
		rows = 1
	}
	return rows
}

func (m *Model) ensureVisible(n int) {
	page := m.listPageSize()
	if page < 1 {
		page = 1
	}
	if m.list.cursor < 0 {
		m.list.cursor = 0
	}
	if m.list.cursor >= n && n > 0 {
		m.list.cursor = n - 1
	}
	if m.list.cursor < m.list.offset {
		m.list.offset = m.list.cursor
	}
	if m.list.cursor >= m.list.offset+page {
		m.list.offset = m.list.cursor - page + 1
	}
	maxOffset := n - page
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.list.offset > maxOffset {
		m.list.offset = maxOffset
	}
	if m.list.offset < 0 {
		m.list.offset = 0
	}
}

func (m *Model) clampList() {
	vis := m.visibleEntries()
	if len(vis) == 0 {
		m.list.cursor = 0
		m.list.offset = 0
		return
	}
	if m.list.cursor < 0 {
		m.list.cursor = 0
	}
	if m.list.cursor >= len(vis) {
		m.list.cursor = len(vis) - 1
	}
	m.ensureVisible(len(vis))
}

func (m *Model) moveCursor(delta int) {
	vis := m.visibleEntries()
	if len(vis) == 0 {
		m.list.cursor = 0
		m.list.offset = 0
		return
	}
	m.list.cursor += delta
	if m.list.cursor < 0 {
		m.list.cursor = 0
	}
	if m.list.cursor >= len(vis) {
		m.list.cursor = len(vis) - 1
	}
	m.ensureVisible(len(vis))
}

func (m *Model) selectEntry(id string) {
	vis := m.visibleEntries()
	found := false
	for i := range vis {
		if vis[i].ID == id {
			found = true
			break
		}
	}
	if !found && m.list.filter != "" {
		m.list.filter = ""
		m.list.filterInput.SetValue("")
		m.list.filterActive = false
		m.list.filterInput.Blur()
		vis = m.visibleEntries()
	}
	for i := range vis {
		if vis[i].ID == id {
			m.list.cursor = i
			m.ensureVisible(len(vis))
			return
		}
	}
}

func (m *Model) clearFilter() {
	m.list.filter = ""
	m.list.filterInput.SetValue("")
	m.list.cursor = 0
	m.list.offset = 0
}

func (m Model) updateList(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	if m.list.filterActive {
		switch key {
		case "esc":
			m.list.filterActive = false
			m.list.filterInput.Blur()
			m.clearFilter()
			return m, nil
		case "enter":
			m.list.filterActive = false
			m.list.filter = m.list.filterInput.Value()
			m.list.filterInput.Blur()
			m.list.cursor = 0
			m.list.offset = 0
			return m, nil
		}

		var cmd tea.Cmd
		m.list.filterInput, cmd = m.list.filterInput.Update(msg)
		if v := m.list.filterInput.Value(); v != m.list.filter {
			m.list.filter = v
			m.list.cursor = 0
			m.list.offset = 0
		}
		return m, cmd
	}

	switch key {
	case "q":
		return m.quit()

	case "/":
		m.list.filterActive = true
		m.list.filterInput.SetValue(m.list.filter)
		m.list.filterInput.CursorEnd()
		cmd := m.list.filterInput.Focus()
		return m, cmd

	case "esc":
		if m.list.filter != "" {
			m.clearFilter()
			m.setStatus("filtro limpo", statusInfo)
		}
		return m, nil

	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case "home", "g":
		m.list.cursor = 0
		m.ensureVisible(len(m.visibleEntries()))
	case "end", "G":
		if n := len(m.visibleEntries()); n > 0 {
			m.list.cursor = n - 1
			m.ensureVisible(n)
		}
	case "pgup":
		m.moveCursor(-m.listPageSize())
	case "pgdown":
		m.moveCursor(m.listPageSize())

	case "p", " ", "space":
		m.list.reveal = !m.list.reveal

	case "c":
		e, ok := m.selectedEntry()
		if !ok {
			return m, nil
		}
		return m.copyEntryPassword(e)

	case "R":
		e, ok := m.selectedEntry()
		if !ok {
			return m, nil
		}
		return m.startRotation(e)

	case "a":
		return m.openForm(nil, screenList)

	case "e":
		e, ok := m.selectedEntry()
		if !ok {
			return m, nil
		}
		return m.openForm(&e, screenList)

	case "enter", "v":
		e, ok := m.selectedEntry()
		if !ok {
			return m, nil
		}
		m.detail = detailState{entry: e}
		m.screen = screenDetail
		m.clearStatus()
		return m, nil

	case "d", "delete":
		e, ok := m.selectedEntry()
		if !ok {
			return m, nil
		}
		m.deleting = true
		m.deleteTarget = e
		m.clearStatus()
		return m, nil

	case "r":
		m.busy = true
		m.busyLabel = "atualizando lista..."
		return m, reloadEntriesCmd(m.store)
	}

	return m, nil
}

func (m Model) viewList() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render("pwm — cofre local"))
	b.WriteString("\n\n")

	if m.list.filterActive {
		b.WriteString(fieldLabelStyle.Render("Filtro: ") + m.list.filterInput.View() + "\n")
	} else if m.list.filter != "" {
		b.WriteString(labelStyle.Render("Filtro: ") + m.list.filter + "  " +
			helpStyle.Render("(esc limpar • / editar)") + "\n")
	} else {
		b.WriteString(helpStyle.Render("Filtro: / para filtrar por título") + "\n")
	}
	b.WriteString("\n")

	vis := m.visibleEntries()
	switch {
	case len(m.entries) == 0:
		b.WriteString(helpStyle.Render("Cofre vazio — pressione a para adicionar uma entrada.") + "\n")
	case len(vis) == 0:
		b.WriteString(helpStyle.Render("Nenhuma entrada corresponde ao filtro.") + "\n")
	default:
		page := m.listPageSize()
		start := m.list.offset
		if start < 0 {
			start = 0
		}
		if start > len(vis) {
			start = len(vis)
		}
		end := start + page
		if end > len(vis) {
			end = len(vis)
		}
		for i := start; i < end; i++ {
			line := m.formatListRow(vis[i], i == m.list.cursor)
			if i == m.list.cursor {
				line = selectedStyle.Render(line)
			}
			b.WriteString(line + "\n")
		}
		if len(vis) > page {
			b.WriteString(helpStyle.Render(fmt.Sprintf("  %d–%d de %d", start+1, end, len(vis))) + "\n")
		}
	}

	b.WriteString("\n")

	if m.deleting {
		b.WriteString(m.confirmDeleteView() + "\n")
		return b.String()
	}

	if st := m.statusView(); st != "" {
		b.WriteString(st + "\n\n")
	}
	b.WriteString(helpStyle.Render(
		"j/k mover • enter abrir • a nova • e editar • d excluir • / filtrar",
	) + "\n")
	b.WriteString(helpStyle.Render(
		"c copiar • p mostrar • R rotacionar • r recarregar • q sair",
	))
	return b.String()
}

func (m Model) formatListRow(e vault.Entry, selected bool) string {
	marker := "  "
	if selected {
		marker = "▸ "
	}
	parts := []string{marker + truncate(e.Title, 32)}
	if e.Username != "" {
		parts = append(parts, truncate(e.Username, 24))
	}
	parts = append(parts, truncate(m.displayPassword(e, m.list.reveal), 40))
	return strings.Join(parts, "  ")
}

func (m Model) confirmDeleteView() string {
	line := dangerStyle.Render(fmt.Sprintf("Excluir %q?  y confirmar • n/esc cancelar",
		truncate(m.deleteTarget.Title, 48)))
	if m.busy {
		if st := m.statusView(); st != "" {
			return st + "\n" + line
		}
	}
	return line
}

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

func displayOrDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func entryCountLabel(n int) string {
	if n == 1 {
		return "1 entrada"
	}
	return fmt.Sprintf("%d entradas", n)
}

func upsertEntry(entries []vault.Entry, e vault.Entry) []vault.Entry {
	out := make([]vault.Entry, 0, len(entries)+1)
	found := false
	for _, x := range entries {
		if x.ID == e.ID {
			out = append(out, e)
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func removeEntryByID(entries []vault.Entry, id string) []vault.Entry {
	out := make([]vault.Entry, 0, len(entries))
	for _, e := range entries {
		if e.ID != id {
			out = append(out, e)
		}
	}
	return out
}
