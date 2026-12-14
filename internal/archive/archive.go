// Package archive uses standard age streams. Decryption is only used with a
// protected staging file; consumers must not import anything until EOF.
package archive

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

func Run(action string, credential string, input io.Reader, output io.Writer) error {
	switch action {
	case "keygen":
		key, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "# public key: %s\n%s\n", key.Recipient(), key)
		return err
	case "seal":
		recipient, err := age.ParseX25519Recipient(strings.TrimSpace(credential))
		if err != nil {
			return errors.New("invalid backup recipient")
		}
		writer, err := age.Encrypt(output, recipient)
		if err != nil {
			return errors.New("cannot start backup encryption")
		}
		if _, err = io.Copy(writer, input); err != nil {
			return errors.New("backup input or output failed")
		}
		return writer.Close()
	case "open":
		identities, err := age.ParseIdentities(strings.NewReader(credential))
		if err != nil || len(identities) != 1 {
			return errors.New("one age identity required")
		}
		reader, err := age.Decrypt(input, identities...)
		if err != nil {
			return errors.New("invalid archive or identity")
		}
		_, err = io.Copy(output, reader)
		if err != nil {
			return errors.New("archive verification failed")
		}
		return nil
	default:
		return errors.New("expected keygen, seal or open")
	}
}
