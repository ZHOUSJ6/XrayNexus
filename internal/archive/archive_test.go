package archive

import (
	"bytes"
	"strings"
	"testing"
)

func TestArchive(t *testing.T) {
	var key, encrypted, plain, other bytes.Buffer
	if err := Run("keygen", "", nil, &key); err != nil {
		t.Fatal(err)
	}
	Run("keygen", "", nil, &other)
	recipient := strings.TrimPrefix(strings.Split(key.String(), "\n")[0], "# public key: ")
	original := bytes.Repeat([]byte("control_and_traffic_data"), 10000)
	if err := Run("seal", recipient, bytes.NewReader(original), &encrypted); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted.Bytes(), original[:80]) {
		t.Fatal("plaintext")
	}
	if err := Run("open", key.String(), bytes.NewReader(encrypted.Bytes()), &plain); err != nil || !bytes.Equal(plain.Bytes(), original) {
		t.Fatal(err)
	}
	if err := Run("open", other.String(), bytes.NewReader(encrypted.Bytes()), &plain); err == nil {
		t.Fatal("wrong identity")
	}
	if err := Run("open", key.String(), bytes.NewReader(encrypted.Bytes()[:encrypted.Len()-1]), &plain); err == nil {
		t.Fatal("incomplete archive")
	}
	encrypted.Bytes()[encrypted.Len()-1] ^= 1
	if err := Run("open", key.String(), &encrypted, &plain); err == nil {
		t.Fatal("modified archive")
	}
}
