package whatsmeow

import (
	"testing"
	"time"

	waBinary "github.com/polymorfa/hypermeow/binary"
)

func usyncList(children ...waBinary.Node) *waBinary.Node {
	return &waBinary.Node{Tag: "list", Content: children}
}

func TestParseDefaultDisappearingTimer(t *testing.T) {
	user := func(mode *waBinary.Node) waBinary.Node {
		node := waBinary.Node{Tag: "user"}
		if mode != nil {
			node.Content = []waBinary.Node{*mode}
		}
		return node
	}
	mode := func(duration string) *waBinary.Node {
		return &waBinary.Node{Tag: "disappearing_mode", Attrs: waBinary.Attrs{"duration": duration, "t": "1760000000"}}
	}

	cases := map[string]struct {
		list *waBinary.Node
		want time.Duration
	}{
		"7 dias":        {usyncList(user(mode("604800"))), 604800 * time.Second},
		"90 dias":       {usyncList(user(mode("7776000"))), 7776000 * time.Second},
		"desligado":     {usyncList(user(mode("0"))), 0},
		"sem o nó":      {usyncList(user(nil)), 0},
		"duração vazia": {usyncList(user(mode(""))), 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := parseDefaultDisappearingTimer(c.list)
			if err != nil {
				t.Fatalf("erro inesperado: %v", err)
			}
			if got != c.want {
				t.Errorf("duração = %v, esperado %v", got, c.want)
			}
		})
	}

	for name, list := range map[string]*waBinary.Node{
		"sem usuário":        usyncList(),
		"duração inválida":   usyncList(user(mode("abc"))),
		"duração negativa":   usyncList(user(mode("-5"))),
		"mais de um usuário": usyncList(user(mode("0")), user(mode("0"))),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDefaultDisappearingTimer(list); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}
