package whatsmeow

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/types"
)

// parseDefaultDisappearingTimer lê a duração de `<disappearing_mode>` da
// resposta do usync de um único usuário. Sem o nó, o modo está desligado.
func parseDefaultDisappearingTimer(list *waBinary.Node) (time.Duration, error) {
	children := list.GetChildren()
	if len(children) != 1 || children[0].Tag != "user" {
		return 0, errors.New("unexpected usync response for the default disappearing timer")
	}
	mode := children[0].GetChildByTag("disappearing_mode")
	raw, _ := mode.Attrs["duration"].(string)
	if raw == "" {
		return 0, nil
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds < 0 {
		return 0, fmt.Errorf("invalid disappearing mode duration %q", raw)
	}
	return time.Duration(seconds) * time.Second, nil
}

// GetDefaultDisappearingTimer lê o timer padrão de mensagens temporárias da
// própria conta, o mesmo que SetDefaultDisappearingTimer grava.
func (cli *Client) GetDefaultDisappearingTimer(ctx context.Context) (time.Duration, error) {
	if cli == nil {
		return 0, ErrClientIsNil
	}
	if cli.Store == nil || cli.Store.ID == nil {
		return 0, ErrNotLoggedIn
	}
	list, err := cli.usync(ctx, []types.JID{cli.Store.ID.ToNonAD()}, "query", "interactive", []waBinary.Node{
		{Tag: "disappearing_mode"},
	})
	if err != nil {
		return 0, err
	}
	return parseDefaultDisappearingTimer(list)
}
