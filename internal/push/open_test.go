package push

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"testing"

	"golang.org/x/crypto/hkdf"
)

// open decrypts the one record of a message, given the shared secret.
func open(t *testing.T, shared, auth, salt, uaPublic, asPublic, record []byte) []byte {
	t.Helper()
	info := append([]byte("WebPush: info\x00"), uaPublic...)
	info = append(info, asPublic...)
	ikm := expand(hkdf.Extract(sha256.New, shared, auth), info, 32)
	prk := hkdf.Extract(sha256.New, ikm, salt)
	block, _ := aes.NewCipher(expand(prk, []byte("Content-Encoding: aes128gcm\x00"), 16))
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, expand(prk, []byte("Content-Encoding: nonce\x00"), 12), record, nil)
	if err != nil {
		t.Fatalf("the record does not open: %v", err)
	}
	if len(plain) == 0 || plain[len(plain)-1] != 2 {
		t.Fatal("the record does not end with the delimiter")
	}
	return plain[:len(plain)-1]
}
