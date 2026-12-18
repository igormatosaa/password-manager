// Command pwm é o entrypoint da TUI do gerenciador de senhas.
//
// O main é deliberadamente mínimo: lê as flags, monta o modelo raiz da TUI,
// entrega o controle ao Bubble Tea e garante que o cofre seja fechado (chave
// mestra zerada e conexão SQLite encerrada) ao final, inclusive em erro ou
// interrupção por sinal. Toda a regra de negócio vive em internal/.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/ui"
)

func main() {
	if err := run(); err != nil {
		// Mensagens de erro nunca incluem segredos, apenas a causa técnica.
		fmt.Fprintln(os.Stderr, "pwm:", err)
		os.Exit(1)
	}
}

func run() (err error) {
	dbPath := flag.String("db", "", "caminho do banco SQLite do cofre (padrão: <UserConfigDir>/pwm/vault.db)")
	flag.Parse()

	model := ui.New(*dbPath)
	// O Model compartilha o Store com o Program; este defer garante a limpeza
	// mesmo se Run retornar por erro ou sinal (InterruptMsg/SIGTERM).
	defer func() {
		if cerr := model.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("fechar cofre: %w", cerr)
		}
	}()

	// A tela alternativa (alt screen) é habilitada no View do modelo, para que
	// o conteúdo do cofre não fique no scrollback do terminal.
	p := tea.NewProgram(model)
	if _, runErr := p.Run(); runErr != nil {
		if errors.Is(runErr, tea.ErrInterrupted) {
			// SIGINT/SIGTERM encerram de forma limpa; o defer acima fecha o cofre.
			return nil
		}
		return fmt.Errorf("executar interface: %w", runErr)
	}
	return nil
}
