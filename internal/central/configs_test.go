package central

import (
	"bytes"
	"github.com/google/uuid"
	"strings"
	"testing"
)

func TestVault(t *testing.T) {
	key, err := openCipher(strings.Repeat("7c", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = openCipher("123"); err == nil {
		t.Fatal("weak key accepted")
	}
	id := uuid.New()
	plaintext := []byte("private-fixture-only")
	a := key.Seal(nil, nil, plaintext, associated(id, 1))
	b := key.Seal(nil, nil, plaintext, associated(id, 1))
	if bytes.Contains(a, plaintext) || bytes.Equal(a, b) {
		t.Fatal("ciphertext is deterministic or readable")
	}
	for _, aad := range [][]byte{associated(id, 2), associated(uuid.New(), 1)} {
		if _, err = key.Open(nil, nil, a, aad); err == nil {
			t.Fatal("ciphertext copied across versions or nodes")
		}
	}
	a[len(a)-1] ^= 1
	if _, err = key.Open(nil, nil, a, associated(id, 1)); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}
