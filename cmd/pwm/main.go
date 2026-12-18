// Command pwm é o entrypoint da TUI do gerenciador de senhas.
//
// O main é deliberadamente mínimo: lê as flags, monta o modelo raiz da TUI e
// entrega o controle ao Bubble Tea. Toda a regra de negócio vive em internal/.
package main

import (
	"flag"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/ui"
)

func main() {
	vaultPath := flag.String("vault", "vault.pwm", "caminho do arquivo do cofre criptografado")
	flag.Parse()

	// A tela alternativa (alt screen) é habilitada no View do modelo, para que
	// o conteúdo do cofre não fique no scrollback do terminal.
	p := tea.NewProgram(ui.New(*vaultPath))
	if _, err := p.Run(); err != nil {
		// Mensagens de erro nunca incluem segredos, apenas a causa técnica.
		fmt.Fprintln(os.Stderr, "erro ao iniciar a interface:", err)
		os.Exit(1)
	}
}
