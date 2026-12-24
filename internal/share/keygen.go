package share

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"
)

// GeneratedSecret holds only the fields for the requested credential kind.
type GeneratedSecret = map[string]string

func Generate(kind string) (map[string]string, error) {
	random := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		return b
	}
	switch kind {
	case "uuid":
		id, err := uuid.NewRandom()
		if err != nil {
			return nil, err
		}
		return GeneratedSecret{"uuid": id.String()}, nil
	case "password":
		return GeneratedSecret{"password": base64.RawURLEncoding.EncodeToString(random(24))}, nil
	case "short_id":
		return GeneratedSecret{"short_id": hex.EncodeToString(random(8))}, nil
	case "reality":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return GeneratedSecret{
			"private_key": base64.RawURLEncoding.EncodeToString(k.Bytes()),
			"public_key":  base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
			"short_id":    hex.EncodeToString(random(8)),
		}, nil
	case "ss2022_128", "ss2022_256":
		size := 16
		if kind == "ss2022_256" {
			size = 32
		}
		return GeneratedSecret{"password": base64.StdEncoding.EncodeToString(random(size))}, nil
	default:
		return nil, errors.New("不支持的密钥类型")
	}
}
