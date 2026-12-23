package whatsmeow

import (
	"context"
	"testing"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/store"
	"github.com/polymorfa/hypermeow/types"
	waLog "github.com/polymorfa/hypermeow/util/log"
)

type selfLIDTestStore struct {
	store.NoopStore
	lids map[types.JID]types.JID
}

func (s *selfLIDTestStore) GetLIDForPN(_ context.Context, pn types.JID) (types.JID, error) {
	return s.lids[pn], nil
}

var (
	selfLIDOwnPN   = types.JID{User: "5511900000001", Server: types.DefaultUserServer, Device: 7}
	selfLIDOwnLID  = types.JID{User: "111111", Server: types.HiddenUserServer, Device: 7}
	selfLIDPeerPN  = types.NewJID("5511900000002", types.DefaultUserServer)
	selfLIDPeerLID = types.NewJID("222222", types.HiddenUserServer)
	selfLIDGroup   = types.NewJID("120363000000000001", types.GroupServer)
)

func newSelfLIDTestClient(ownLID types.JID, mapped bool) *Client {
	ownPN := selfLIDOwnPN
	lids := &selfLIDTestStore{lids: map[types.JID]types.JID{}}
	if mapped {
		lids.lids[selfLIDPeerPN] = selfLIDPeerLID
	}
	return NewClient(&store.Device{ID: &ownPN, LID: ownLID, LIDs: lids}, waLog.Noop)
}

func TestResolveSelfLIDReceiptJIDs(t *testing.T) {
	ownPNDevice3 := types.JID{User: selfLIDOwnPN.User, Server: types.DefaultUserServer, Device: 3}
	ownLIDDevice3 := types.JID{User: selfLIDOwnLID.User, Server: types.HiddenUserServer, Device: 3}
	ownPNUser := selfLIDOwnPN.ToNonAD()
	ownLIDUser := selfLIDOwnLID.ToNonAD()

	tests := []struct {
		name          string
		ownLID        types.JID
		mapped        bool
		to, recipient types.JID
		wantTo        types.JID
		wantRecipient types.JID
	}{
		{"own PN device and mapped peer", selfLIDOwnLID, true, ownPNDevice3, selfLIDPeerPN, ownLIDDevice3, selfLIDPeerLID},
		{"own PN user keeps no device", selfLIDOwnLID, true, ownPNUser, types.EmptyJID, ownLIDUser, types.EmptyJID},
		{"unmapped peer would mix PN and LID: keep original", selfLIDOwnLID, false, ownPNDevice3, selfLIDPeerPN, ownPNDevice3, selfLIDPeerPN},
		{"recipient is own PN", selfLIDOwnLID, true, selfLIDPeerLID, ownPNUser, selfLIDPeerLID, ownLIDUser},
		{"recipient own PN with PN peer would mix: keep original", selfLIDOwnLID, true, selfLIDPeerPN, ownPNUser, selfLIDPeerPN, ownPNUser},
		{"peer chat is untouched", selfLIDOwnLID, true, selfLIDPeerPN, types.EmptyJID, selfLIDPeerPN, types.EmptyJID},
		{"peer recipient untouched when to is not me", selfLIDOwnLID, true, selfLIDGroup, selfLIDPeerPN, selfLIDGroup, selfLIDPeerPN},
		{"already LID", selfLIDOwnLID, true, ownLIDDevice3, selfLIDPeerLID, ownLIDDevice3, selfLIDPeerLID},
		{"own LID unknown", types.EmptyJID, true, ownPNDevice3, selfLIDPeerPN, ownPNDevice3, selfLIDPeerPN},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := newSelfLIDTestClient(tt.ownLID, tt.mapped)
			to, recipient := cli.resolveSelfLIDReceiptJIDs(context.Background(), tt.to, tt.recipient)
			if to != tt.wantTo || recipient != tt.wantRecipient {
				t.Fatalf("got to=%s recipient=%s, want to=%s recipient=%s", to, recipient, tt.wantTo, tt.wantRecipient)
			}
		})
	}
}

func TestBuildBaseReceiptResolvesSelfLID(t *testing.T) {
	cli := newSelfLIDTestClient(selfLIDOwnLID, true)
	from := types.JID{User: selfLIDOwnPN.User, Server: types.DefaultUserServer, Device: 3}
	node := &waBinary.Node{Tag: "message", Attrs: waBinary.Attrs{"from": from, "recipient": selfLIDPeerPN}}
	attrs := cli.buildBaseReceipt(context.Background(), "ABC", node)
	wantTo := types.JID{User: selfLIDOwnLID.User, Server: types.HiddenUserServer, Device: 3}
	if attrs["to"] != wantTo || attrs["recipient"] != selfLIDPeerLID {
		t.Fatalf("attrs = %v", attrs)
	}

	group := &waBinary.Node{Tag: "message", Attrs: waBinary.Attrs{"from": selfLIDGroup, "participant": selfLIDPeerPN}}
	attrs = cli.buildBaseReceipt(context.Background(), "ABC", group)
	if attrs["to"] != selfLIDGroup || attrs["participant"] != selfLIDPeerPN {
		t.Fatalf("group attrs = %v", attrs)
	}
	if _, ok := attrs["recipient"]; ok {
		t.Fatalf("unexpected recipient: %v", attrs)
	}
}

func TestReceiptAckParticipantResolvesSelfLID(t *testing.T) {
	cli := newSelfLIDTestClient(selfLIDOwnLID, true)
	ownPNDevice3 := types.JID{User: selfLIDOwnPN.User, Server: types.DefaultUserServer, Device: 3}
	ownLIDDevice3 := types.JID{User: selfLIDOwnLID.User, Server: types.HiddenUserServer, Device: 3}

	if got := cli.receiptAckParticipant(selfLIDGroup, ownPNDevice3); got != ownLIDDevice3 {
		t.Fatalf("group: got %s", got)
	}
	if got := cli.receiptAckParticipant(selfLIDPeerLID, ownPNDevice3); got != ownLIDDevice3 {
		t.Fatalf("lid chat: got %s", got)
	}
	// Com `from` em PN o Web não converte.
	if got := cli.receiptAckParticipant(selfLIDPeerPN, ownPNDevice3); got != ownPNDevice3 {
		t.Fatalf("pn chat: got %s", got)
	}
	if got := cli.receiptAckParticipant(selfLIDGroup, selfLIDPeerPN); got != selfLIDPeerPN {
		t.Fatalf("peer participant: got %s", got)
	}
}

func TestPeerQueryJID(t *testing.T) {
	ctx := context.Background()
	cli := newSelfLIDTestClient(selfLIDOwnLID, true)
	if got := cli.peerQueryJID(ctx, selfLIDPeerPN); got != selfLIDPeerLID {
		t.Fatalf("mapped peer: got %s", got)
	}
	if got := cli.peerQueryJID(ctx, selfLIDOwnPN.ToNonAD()); got != selfLIDOwnLID.ToNonAD() {
		t.Fatalf("own PN: got %s", got)
	}
	if got := cli.peerQueryJID(ctx, selfLIDGroup); got != selfLIDGroup {
		t.Fatalf("group: got %s", got)
	}
	hosted := types.NewJID("5511900000003", types.HostedServer)
	if got := cli.peerQueryJID(ctx, hosted); got != hosted {
		t.Fatalf("hosted: got %s", got)
	}
	unmapped := newSelfLIDTestClient(selfLIDOwnLID, false)
	if got := unmapped.peerQueryJID(ctx, selfLIDPeerPN); got != selfLIDPeerPN {
		t.Fatalf("unmapped peer: got %s", got)
	}
}
