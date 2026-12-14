package share

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
	"net/url"
	"strings"
	"testing"
)

func TestReality(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private := base64.RawURLEncoding.EncodeToString(key.Bytes())
	one, two := uuid.NewString(), uuid.NewString()
	text := fmt.Sprintf(`{"inbounds":[{"protocol":"vless","tag":"edge A","port":443,"settings":{"decryption":"none","clients":[{"id":"%s","flow":"xtls-rprx-vision"},{"id":"%s"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"privateKey":"%s","shortIds":["1234"],"serverNames":["test.example"]}}}]}`, one, two, private)
	links, err := Links([]byte(text), "2001:db8::7", []Selection{{0, 0}})
	if err != nil || len(links) != 1 {
		t.Fatal(err)
	}
	if strings.Contains(links[0], two) || strings.Contains(links[0], private) {
		t.Fatal("secret or unrelated user leaked")
	}
	uri, err := url.Parse(links[0])
	if err != nil {
		t.Fatal(err)
	}
	q := uri.Query()
	if q.Get("pbk") != base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) || q.Get("flow") != "xtls-rprx-vision" || q.Get("sid") != "1234" || uri.User.Username() != one || uri.Host != "[2001:db8::7]:443" {
		t.Fatal("incomplete client parameters")
	}
	for _, s := range []string{"https://example.org", "127.0.0.1:90", "host/path"} {
		if _, err := Links([]byte(text), s, []Selection{{0, 0}}); err == nil {
			t.Fatal("invalid host")
		}
	}
	if _, err := Links([]byte(text), "test.example", []Selection{{0, 3}}); err == nil {
		t.Fatal("missing client accepted")
	}
}
func TestRejectUnsupported(t *testing.T) {
	data := []byte(`{"inbounds":[{"protocol":"trojan","settings":{"clients":[{"password":"abc"}]},"port":1234}]}`)
	if _, err := Links(data, "test.example", []Selection{{0, 0}}); err == nil {
		t.Fatal("unexpected plaintext export")
	}
}
