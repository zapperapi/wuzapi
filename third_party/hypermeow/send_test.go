// Testes do patch da stanza (spec 033, research R1): type, mediatype e <meta>
// dos formatos que o WhatsApp Web envia e que a biblioteca não reconhecia.
//
// Referências do bundle whatsapp-1057415513:
//   - WAWebE2EProtoUtils.js (type da stanza)
//   - WAWebBackendJobsCommon.js, função f (mediatype)
//   - WAWebSendMsgMetaNode.js (nó <meta>)

package whatsmeow

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	waBinary "github.com/polymorfa/hypermeow/binary"
	waE2E "github.com/polymorfa/hypermeow/proto/waE2E"
)

func wrapFuture(msg *waE2E.Message) *waE2E.FutureProofMessage {
	return &waE2E.FutureProofMessage{Message: msg}
}

func imageMsg() *waE2E.Message {
	return &waE2E.Message{ImageMessage: &waE2E.ImageMessage{}}
}

func secretEnc(t waE2E.SecretEncryptedMessage_SecretEncType) *waE2E.Message {
	return &waE2E.Message{SecretEncryptedMessage: &waE2E.SecretEncryptedMessage{
		SecretEncType: t.Enum(),
	}}
}

func TestGetMediaTypeFromMessageFormats(t *testing.T) {
	cases := []struct {
		name string
		msg  *waE2E.Message
		want string
	}{
		{"ptv", &waE2E.Message{PtvMessage: &waE2E.VideoMessage{}}, "ptv"},
		{"album", &waE2E.Message{AlbumMessage: &waE2E.AlbumMessage{}}, "collection"},
		{"sticker pack", &waE2E.Message{StickerPackMessage: &waE2E.StickerPackMessage{}}, "sticker_pack"},
		{"live location", &waE2E.Message{LocationMessage: &waE2E.LocationMessage{IsLive: proto.Bool(true)}}, "livelocation"},
		{"live location (liveLocationMessage)", &waE2E.Message{LiveLocationMessage: &waE2E.LiveLocationMessage{}}, "livelocation"},
		{"static location", &waE2E.Message{LocationMessage: &waE2E.LocationMessage{}}, ""},
		{"group invite", &waE2E.Message{GroupInviteMessage: &waE2E.GroupInviteMessage{}}, "url"},
		{"contacts array", &waE2E.Message{ContactsArrayMessage: &waE2E.ContactsArrayMessage{}}, "contact_array"},
		{"image", imageMsg(), "image"},
		{"spoiler wraps image", &waE2E.Message{SpoilerMessage: wrapFuture(imageMsg())}, "image"},
		{"associated child wraps image", &waE2E.Message{AssociatedChildMessage: wrapFuture(imageMsg())}, "image"},
		{"group mentioned wraps ptv", &waE2E.Message{GroupMentionedMessage: wrapFuture(&waE2E.Message{PtvMessage: &waE2E.VideoMessage{}})}, "ptv"},
		{"device sent wraps album", &waE2E.Message{DeviceSentMessage: &waE2E.DeviceSentMessage{
			Message: &waE2E.Message{AlbumMessage: &waE2E.AlbumMessage{}},
		}}, "collection"},
		{"view once wraps image", &waE2E.Message{ViewOnceMessage: wrapFuture(imageMsg())}, "image"},
		{"poll result stays without mediatype", &waE2E.Message{PollResultSnapshotMessage: &waE2E.PollResultSnapshotMessage{}}, ""},
		{"event stays without mediatype", &waE2E.Message{EventMessage: &waE2E.EventMessage{}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := getMediaTypeFromMessage(tc.msg); got != tc.want {
				t.Fatalf("mediatype = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGetTypeFromMessageFormats(t *testing.T) {
	cases := []struct {
		name string
		msg  *waE2E.Message
		want string
	}{
		{"event creation", &waE2E.Message{EventMessage: &waE2E.EventMessage{}}, "event"},
		{"event response", &waE2E.Message{EncEventResponseMessage: &waE2E.EncEventResponseMessage{}}, "event"},
		{"event edit", secretEnc(waE2E.SecretEncryptedMessage_EVENT_EDIT), "event"},
		{"poll v5", &waE2E.Message{PollCreationMessageV5: &waE2E.PollCreationMessage{}}, "poll"},
		{"poll v6", &waE2E.Message{PollCreationMessageV6: &waE2E.PollCreationMessage{}}, "poll"},
		{"poll vote", &waE2E.Message{PollUpdateMessage: &waE2E.PollUpdateMessage{}}, "poll"},
		{"poll result snapshot", &waE2E.Message{PollResultSnapshotMessage: &waE2E.PollResultSnapshotMessage{}}, "text"},
		{"ptv", &waE2E.Message{PtvMessage: &waE2E.VideoMessage{}}, "media"},
		{"album", &waE2E.Message{AlbumMessage: &waE2E.AlbumMessage{}}, "media"},
		{"sticker pack", &waE2E.Message{StickerPackMessage: &waE2E.StickerPackMessage{}}, "media"},
		{"live location", &waE2E.Message{LocationMessage: &waE2E.LocationMessage{IsLive: proto.Bool(true)}}, "media"},
		{"live location (liveLocationMessage)", &waE2E.Message{LiveLocationMessage: &waE2E.LiveLocationMessage{}}, "media"},
		{"group invite", &waE2E.Message{GroupInviteMessage: &waE2E.GroupInviteMessage{}}, "media"},
		{"spoiler wraps image", &waE2E.Message{SpoilerMessage: wrapFuture(imageMsg())}, "media"},
		{"spoiler wraps text", &waE2E.Message{SpoilerMessage: wrapFuture(&waE2E.Message{Conversation: proto.String("oi")})}, "text"},
		{"associated child wraps image", &waE2E.Message{AssociatedChildMessage: wrapFuture(imageMsg())}, "media"},
		{"group mentioned wraps event", &waE2E.Message{GroupMentionedMessage: wrapFuture(&waE2E.Message{EventMessage: &waE2E.EventMessage{}})}, "event"},
		{"plain text", &waE2E.Message{Conversation: proto.String("oi")}, "text"},
		{"reaction", &waE2E.Message{ReactionMessage: &waE2E.ReactionMessage{}}, "reaction"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := getTypeFromMessage(tc.msg); got != tc.want {
				t.Fatalf("type = %q, want %q", got, tc.want)
			}
		})
	}
}

func metaNodes(content []waBinary.Node) []waBinary.Node {
	var out []waBinary.Node
	for _, n := range content {
		if n.Tag == "meta" {
			out = append(out, n)
		}
	}
	return out
}

func contentFor(t *testing.T, msg *waE2E.Message, extra nodeExtraParams) []waBinary.Node {
	t.Helper()
	cli := &Client{}
	attrs := waBinary.Attrs{"type": getTypeFromMessage(msg)}
	return cli.getMessageContent(waBinary.Node{Tag: "participants"}, msg, attrs, false, extra)
}

func TestMessageMetaNode(t *testing.T) {
	member := func(label string) *waE2E.Message {
		return &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{
			Type:        waE2E.ProtocolMessage_GROUP_MEMBER_LABEL_CHANGE.Enum(),
			MemberLabel: &waE2E.MemberLabel{Label: proto.String(label)},
		}}
	}
	withAssociation := func(kind waE2E.MessageAssociation_AssociationType) *waE2E.Message {
		return &waE2E.Message{
			ImageMessage: &waE2E.ImageMessage{},
			MessageContextInfo: &waE2E.MessageContextInfo{
				MessageAssociation: &waE2E.MessageAssociation{AssociationType: kind.Enum()},
			},
		}
	}
	cases := []struct {
		name string
		msg  *waE2E.Message
		want map[string]string // nil = sem <meta>
	}{
		{"poll creation v6", &waE2E.Message{PollCreationMessageV6: &waE2E.PollCreationMessage{}}, map[string]string{"polltype": "creation"}},
		{"poll creation v3", &waE2E.Message{PollCreationMessageV3: &waE2E.PollCreationMessage{}}, map[string]string{"polltype": "creation"}},
		{"poll vote", &waE2E.Message{PollUpdateMessage: &waE2E.PollUpdateMessage{}}, map[string]string{"polltype": "vote"}},
		{"event creation", &waE2E.Message{EventMessage: &waE2E.EventMessage{}}, map[string]string{"event_type": "creation"}},
		{"event response", &waE2E.Message{EncEventResponseMessage: &waE2E.EncEventResponseMessage{}}, map[string]string{"event_type": "response"}},
		{"event edit", secretEnc(waE2E.SecretEncryptedMessage_EVENT_EDIT), map[string]string{"event_type": "edit"}},
		{"view once v1", &waE2E.Message{ViewOnceMessage: wrapFuture(imageMsg())}, map[string]string{"view_once": "true"}},
		{"view once v2", &waE2E.Message{ViewOnceMessageV2: wrapFuture(imageMsg())}, map[string]string{"view_once": "true"}},
		{"view once v2 extension (ptt)", &waE2E.Message{ViewOnceMessageV2Extension: wrapFuture(&waE2E.Message{AudioMessage: &waE2E.AudioMessage{PTT: proto.Bool(true)}})}, map[string]string{"view_once": "true"}},
		{"hd child", withAssociation(waE2E.MessageAssociation_HD_IMAGE_DUAL_UPLOAD), map[string]string{"message_association_type": "hd_image_dual_upload"}},
		{"album child has no association attribute", withAssociation(waE2E.MessageAssociation_MEDIA_ALBUM), nil},
		{"member label update", member("Suporte"), map[string]string{"appdata": "member_tag", "tag_reason": "user_update"}},
		{"member label delete", member(""), map[string]string{"appdata": "member_tag", "tag_reason": "user_delete"}},
		{"plain text", &waE2E.Message{Conversation: proto.String("oi")}, nil},
		{"plain image", imageMsg(), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			metas := metaNodes(contentFor(t, tc.msg, nodeExtraParams{}))
			if tc.want == nil {
				if len(metas) != 0 {
					t.Fatalf("expected no <meta>, got %d: %v", len(metas), metas)
				}
				return
			}
			if len(metas) != 1 {
				t.Fatalf("expected exactly one <meta>, got %d", len(metas))
			}
			if len(metas[0].Attrs) != len(tc.want) {
				t.Fatalf("meta attrs = %v, want %v", metas[0].Attrs, tc.want)
			}
			for k, v := range tc.want {
				if got, _ := metas[0].Attrs[k].(string); got != v {
					t.Fatalf("meta[%s] = %v, want %q (attrs %v)", k, metas[0].Attrs[k], v, metas[0].Attrs)
				}
			}
		})
	}
}

// O Web nunca manda dois <meta>: os atributos derivados da mensagem e os do
// SendRequestExtra.Meta precisam sair num nó só.
func TestMessageMetaNodeMergesWithRequestMeta(t *testing.T) {
	msg := &waE2E.Message{ViewOnceMessage: wrapFuture(imageMsg())}
	extra := nodeExtraParams{metaNode: &waBinary.Node{
		Tag:   "meta",
		Attrs: waBinary.Attrs{"is_group_status": "true"},
	}}
	metas := metaNodes(contentFor(t, msg, extra))
	if len(metas) != 1 {
		t.Fatalf("expected exactly one <meta>, got %d", len(metas))
	}
	if metas[0].Attrs["view_once"] != "true" || metas[0].Attrs["is_group_status"] != "true" {
		t.Fatalf("meta attrs not merged: %v", metas[0].Attrs)
	}
}

func TestEncMediaAttrs(t *testing.T) {
	live := &waE2E.Message{LocationMessage: &waE2E.LocationMessage{IsLive: proto.Bool(true)}}

	got := encMediaAttrs(live, 15*time.Minute)
	if got["mediatype"] != "livelocation" || got["duration"] != "900" {
		t.Fatalf("live location attrs = %v", got)
	}
	// Sem duração informada, o atributo não sai.
	if got := encMediaAttrs(live, 0); got["mediatype"] != "livelocation" || got["duration"] != nil {
		t.Fatalf("live location without duration attrs = %v", got)
	}
	// A duração só vale para localização ao vivo.
	if got := encMediaAttrs(imageMsg(), 15*time.Minute); got["mediatype"] != "image" || got["duration"] != nil {
		t.Fatalf("image attrs = %v", got)
	}
	if got := encMediaAttrs(&waE2E.Message{Conversation: proto.String("oi")}, 0); len(got) != 0 {
		t.Fatalf("text attrs = %v", got)
	}
}
