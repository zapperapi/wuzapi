package main

import (
	"strings"
	"testing"

	"github.com/polymorfa/hypermeow/types"
)

// Spec 033, US7: mensagem de produto e de lista de produtos.

var ownBusiness = types.NewJID("5512991982175", types.DefaultUserServer)

func TestParseAmount1000(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "0": 0, "59900": 59900} {
		got, err := parseAmount1000(in)
		if err != nil || got != want {
			t.Errorf("%q = (%d, %v)", in, got, err)
		}
	}
	for _, bad := range []string{"-1", "10.5", "abc", "99999999999999999999"} {
		if _, err := parseAmount1000(bad); err == nil {
			t.Errorf("%q foi aceito", bad)
		}
	}
}

func TestProductMessageParams(t *testing.T) {
	product := types.BusinessProduct{
		ID: "99", RetailerID: "SKU-1", Name: "Camiseta", Description: "Algodão",
		Price: "59900", Currency: "BRL", URL: "https://loja.com/p/99",
		SalePrice: &types.BusinessSalePrice{Price: "49900"},
	}
	params, err := productMessageParams(ownBusiness, product, "Olha esse", "Loja", 1, nil)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if params.ProductID != "99" || params.Title != "Camiseta" || params.CurrencyCode != "BRL" ||
		params.PriceAmount1000 != 59900 || params.SalePriceAmount1000 != 49900 || !params.SalePricePresent ||
		params.RetailerID != "SKU-1" || params.Body != "Olha esse" || params.Footer != "Loja" ||
		params.ProductImageCount != 1 || params.BusinessOwnerJID.User != ownBusiness.User {
		t.Errorf("params = %+v", params)
	}

	if _, err := productMessageParams(ownBusiness, types.BusinessProduct{ID: "1", Name: "X", Price: "abc", Currency: "BRL"}, "", "", 0, nil); err == nil {
		t.Error("preço inválido foi aceito")
	}
}

func TestBuildProductListMessage(t *testing.T) {
	msg, err := buildProductListMessage(ownBusiness, productListInput{
		Title: "Novidades", Body: "Veja", Footer: "Loja", ButtonText: "Ver produtos",
		HeaderProductID: "p1",
		Sections: []productSectionInput{
			{Title: "Camisetas", ProductIDs: []string{"p1", "p2"}},
			{Title: "Calças", ProductIDs: []string{"p3"}},
		},
	})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	list := msg.GetListMessage()
	if list.GetTitle() != "Novidades" || list.GetButtonText() != "Ver produtos" {
		t.Errorf("lista = %v", list)
	}
	info := list.GetProductListInfo()
	if len(info.GetProductSections()) != 2 || len(info.GetProductSections()[0].GetProducts()) != 2 {
		t.Errorf("seções = %v", info.GetProductSections())
	}
	if info.GetHeaderImage().GetProductID() != "p1" {
		t.Errorf("produto do cabeçalho = %v", info.GetHeaderImage())
	}
}

func TestBuildProductListMessage_Recusas(t *testing.T) {
	ok := func() productListInput {
		return productListInput{
			Title: "T", Body: "B", ButtonText: "Ver", HeaderProductID: "p1",
			Sections: []productSectionInput{{Title: "S", ProductIDs: []string{"p1"}}},
		}
	}
	many := make([]string, 31)
	for i := range many {
		many[i] = "p" + strings.Repeat("x", i+1)
	}
	elevenSections := make([]productSectionInput, 11)
	for i := range elevenSections {
		elevenSections[i] = productSectionInput{Title: "S" + strings.Repeat("a", i), ProductIDs: []string{"id" + strings.Repeat("b", i)}}
	}
	cases := map[string]func(in *productListInput){
		"sem seções":              func(in *productListInput) { in.Sections = nil },
		"11 seções":               func(in *productListInput) { in.Sections = elevenSections },
		"31 produtos":             func(in *productListInput) { in.Sections = []productSectionInput{{Title: "S", ProductIDs: many}} },
		"produto repetido":        func(in *productListInput) { in.Sections[0].ProductIDs = []string{"p1", "p1"} },
		"cabeçalho fora da lista": func(in *productListInput) { in.HeaderProductID = "p9" },
		"sem cabeçalho":           func(in *productListInput) { in.HeaderProductID = "" },
		"sem botão":               func(in *productListInput) { in.ButtonText = "" },
		"botão acima de 20":       func(in *productListInput) { in.ButtonText = strings.Repeat("a", 21) },
		"título acima de 60":      func(in *productListInput) { in.Title = strings.Repeat("a", 61) },
		"seção sem produtos":      func(in *productListInput) { in.Sections[0].ProductIDs = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := ok()
			mutate(&in)
			if _, err := buildProductListMessage(ownBusiness, in); err == nil {
				t.Error("esperava erro")
			}
		})
	}

	exactly30 := make([]string, 30)
	for i := range exactly30 {
		exactly30[i] = "q" + strings.Repeat("x", i+1)
	}
	in := ok()
	in.HeaderProductID = exactly30[0]
	in.Sections = []productSectionInput{{Title: "S", ProductIDs: exactly30}}
	if _, err := buildProductListMessage(ownBusiness, in); err != nil {
		t.Errorf("30 produtos devem passar: %v", err)
	}
}
