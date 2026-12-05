package whatsmeow

import (
	"testing"

	"github.com/polymorfa/hypermeow/types"
)

func TestBuildBusinessProfileDeltaCategories(t *testing.T) {
	ids := []string{"1223524774332414", "2250"}
	node, err := buildBusinessProfileDelta(types.BusinessProfileUpdate{Categories: &ids})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	children := node.GetChildren()
	if len(children) != 1 || children[0].Tag != "categories" {
		t.Fatalf("filhos = %v", children)
	}
	cats := children[0].GetChildren()
	if len(cats) != 2 || cats[0].Tag != "category" || cats[0].Attrs["id"] != "1223524774332414" || cats[1].Attrs["id"] != "2250" {
		t.Errorf("categorias = %v", cats)
	}
}

func TestBuildBusinessProfileDeltaCategoriesInvalid(t *testing.T) {
	for name, ids := range map[string][]string{
		"vazia":    {},
		"quatro":   {"1", "2", "3", "4"},
		"repetida": {"1", "1"},
		"id vazio": {""},
	} {
		t.Run(name, func(t *testing.T) {
			ids := ids
			if _, err := buildBusinessProfileDelta(types.BusinessProfileUpdate{Categories: &ids}); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}
